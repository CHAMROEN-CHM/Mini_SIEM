package monitors

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type SSHMonitor struct {
	eq *events.Queue
}

func NewSSHMonitor(eq *events.Queue) *SSHMonitor {
	return &SSHMonitor{eq: eq}
}

func (m *SSHMonitor) Start(stop <-chan struct{}) {
	logFile := config.Cfg.Paths.AuthLog
	// Prefer journald if auth.log doesn't exist
	if _, err := os.Stat(logFile); err != nil {
		logFile = "/var/log/secure" // RHEL/Fedora
	}
	if _, err := os.Stat(logFile); err != nil {
		log.Printf("[SSHMonitor] Auth log not found at %s or /var/log/secure — skipping", config.Cfg.Paths.AuthLog)
		log.Println("[SSHMonitor] Tip: run as root or add the service user to the 'adm' group.")
		return
	}
	log.Printf("[SSHMonitor] Watching %s for SSH events.", logFile)
	go m.tailLog(logFile, stop)
}

func (m *SSHMonitor) tailLog(path string, stop <-chan struct{}) {
	f, err := os.Open(path)
	if err != nil {
		log.Printf("[SSHMonitor] Cannot open %s: %v", path, err)
		return
	}
	defer f.Close()

	// Seek to end so we only process new lines
	f.Seek(0, io.SeekEnd)

	reader := bufio.NewReader(f)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			log.Println("[SSHMonitor] Stopped.")
			return
		case <-ticker.C:
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					break
				}
				m.parseLine(strings.TrimSpace(line))
			}
		}
	}
}

func (m *SSHMonitor) parseLine(line string) {
	// sudo lines are written by sudo, not sshd, so they must be checked
	// before the sshd filter below.
	if strings.Contains(line, "sudo:") && strings.Contains(line, "COMMAND=") {
		user, cmd := extractSudo(line)
		data := map[string]interface{}{
			"username": user,
			"command":  cmd,
		}
		m.eq.Put("SUDO_COMMAND", data, "medium")
		msg := alert.FormatAlert("⚡ Sudo Command Executed", "medium", data)
		alert.SendHTML(msg)
		return
	}

	if !strings.Contains(line, "sshd") {
		return
	}

	switch {
	case strings.Contains(line, "Accepted password") || strings.Contains(line, "Accepted publickey"):
		// Successful login
		user, ip := extractSSHUser(line)
		data := map[string]interface{}{
			"username":  user,
			"source_ip": ip,
			"method":    extractAuthMethod(line),
			"details":   fmt.Sprintf("SSH login from %s as %s", ip, user),
		}
		m.eq.Put("SSH_LOGIN_SUCCESS", data, "medium")
		severity := "medium"
		if user == "root" {
			severity = "critical"
			data["warning"] = "ROOT LOGIN via SSH!"
		}
		msg := alert.FormatAlert("🔐 SSH Login Successful", severity, data)
		alert.SendHTML(msg)
		log.Printf("[SSHMonitor] SSH login: %s from %s", user, ip)

	case strings.Contains(line, "Failed password") || strings.Contains(line, "Invalid user"):
		// Failed login
		user, ip := extractSSHUser(line)
		data := map[string]interface{}{
			"username":  user,
			"source_ip": ip,
			"details":   fmt.Sprintf("Failed SSH login from %s as %s", ip, user),
		}
		m.eq.Put("AUTH_FAILURE", data, "low")
		// We don't alert on each failure to avoid spam — brute force is handled by detection rules

	case strings.Contains(line, "Connection closed") && strings.Contains(line, "preauth"):
		// Possible scanning
		_, ip := extractSSHUser(line)
		if ip != "" {
			log.Printf("[SSHMonitor] Preauth disconnect from %s (possible scan)", ip)
		}
	}
}

func extractSSHUser(line string) (user, ip string) {
	// Pattern: "... for USER from IP port ..."
	parts := strings.Fields(line)
	for i, p := range parts {
		if p == "for" && i+1 < len(parts) {
			user = parts[i+1]
		}
		if p == "from" && i+1 < len(parts) {
			ip = parts[i+1]
		}
	}
	if user == "" {
		for i, p := range parts {
			if p == "user" && i+1 < len(parts) {
				user = parts[i+1]
			}
		}
	}
	return
}

func extractAuthMethod(line string) string {
	if strings.Contains(line, "publickey") {
		return "publickey"
	}
	return "password"
}

// extractSudo pulls the invoking user and the full command out of a sudo log
// line such as:
//
//	sudo:   matt : TTY=pts/0 ; PWD=/home/matt ; USER=root ; COMMAND=/usr/bin/apt update
//
// Only lines that actually carry a COMMAND= payload are treated as command
// executions; anything else (session open/close) yields empty values.
func extractSudo(line string) (user, cmd string) {
	idx := strings.Index(line, "COMMAND=")
	if idx < 0 {
		return "", ""
	}
	// Everything after COMMAND= is the command line, spaces included.
	cmd = strings.TrimSpace(line[idx+len("COMMAND="):])

	if s := strings.Index(line, "sudo:"); s >= 0 && s < idx {
		rest := strings.TrimSpace(line[s+len("sudo:"):])
		// The user is the first field; it is sometimes suffixed with " :".
		if f := strings.Fields(rest); len(f) > 0 {
			user = strings.Trim(f[0], ":")
		}
	}
	return user, cmd
}
