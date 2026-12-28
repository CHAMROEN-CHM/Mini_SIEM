package monitors

import (
	"bufio"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type PowerMonitor struct {
	eq *events.Queue
}

func NewPowerMonitor(eq *events.Queue) *PowerMonitor {
	return &PowerMonitor{eq: eq}
}

// SendPowerOnAlert fires immediately when the SIEM starts.
// This doubles as "laptop turned on" detection because the SIEM
// is configured to start at boot via systemd.
func (m *PowerMonitor) SendPowerOnAlert() {
	ifName, ip := config.PrimaryInterface()
	data := map[string]interface{}{
		"event":      "POWER_ON / SIEM started",
		"ip":         ip,
		"interface":  ifName,
		"uptime":     getUptime(),
	}
	m.eq.Put("POWER_ON", data, "low")
	msg := alert.FormatAlert("💡 Laptop Powered On", "low", data)
	alert.SendHTML(msg)
	log.Println("[PowerMonitor] Power-on alert sent.")
}

// Start watches for suspend/resume events using systemd-sleep hooks or
// /sys/power/state polling. Falls back to journald log watching if needed.
func (m *PowerMonitor) Start(stop <-chan struct{}) {
	go m.watchSuspendResume(stop)
	log.Println("[PowerMonitor] Started — watching for suspend/resume events.")
}

// watchSuspendResume tails the systemd journal for sleep/wake events.
// This is the most reliable method on modern Linux laptops.
func (m *PowerMonitor) watchSuspendResume(stop <-chan struct{}) {
	cmd := exec.Command("journalctl", "-f", "-u", "systemd-suspend", "--no-pager", "-o", "short")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		log.Printf("[PowerMonitor] journalctl pipe error: %v — falling back to polling", err)
		go m.pollPowerState(stop)
		return
	}
	if err := cmd.Start(); err != nil {
		log.Printf("[PowerMonitor] journalctl start error: %v — falling back to polling", err)
		go m.pollPowerState(stop)
		return
	}

	go func() {
		<-stop
		cmd.Process.Kill()
	}()

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Suspending system") {
			m.onSuspend()
		} else if strings.Contains(line, "System resumed") || strings.Contains(line, "Woke up") {
			m.onResume()
		}
	}
}

// pollPowerState is the fallback: check /sys/power/state existence and
// detect resume by tracking last boot vs now.
func (m *PowerMonitor) pollPowerState(stop <-chan struct{}) {
	lastUptime := getUptimeSeconds()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			current := getUptimeSeconds()
			if current < lastUptime {
				// Uptime reset — system resumed from suspend
				m.onResume()
			}
			lastUptime = current
		}
	}
}

func (m *PowerMonitor) onSuspend() {
	data := map[string]interface{}{
		"event": "System going to sleep / suspend",
	}
	m.eq.Put("POWER_SUSPEND", data, "low")
	msg := alert.FormatAlert("😴 Laptop Going to Sleep", "low", data)
	alert.SendHTML(msg)
	log.Println("[PowerMonitor] Suspend detected.")
}

func (m *PowerMonitor) onResume() {
	ifName, ip := config.PrimaryInterface()
	data := map[string]interface{}{
		"event":     "System resumed from sleep",
		"ip":        ip,
		"interface": ifName,
		"uptime":    getUptime(),
	}
	m.eq.Put("POWER_RESUME", data, "low")
	msg := alert.FormatAlert("☀️ Laptop Resumed from Sleep", "low", data)
	alert.SendHTML(msg)
	log.Println("[PowerMonitor] Resume detected.")
}

func getUptime() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "unknown"
	}
	parts := strings.Fields(string(data))
	if len(parts) == 0 {
		return "unknown"
	}
	var secs float64
	for _, p := range strings.Split(parts[0], ".") {
		_ = p
	}
	if _, err := strings.NewReader(parts[0]).Read(nil); err == nil {
		_ = secs
	}
	// Parse seconds to human-readable
	raw := parts[0]
	var totalSec float64
	for _, b := range raw {
		if b >= '0' && b <= '9' {
			totalSec = totalSec*10 + float64(b-'0')
		} else {
			break
		}
	}
	h := int(totalSec) / 3600
	m := (int(totalSec) % 3600) / 60
	return strings.TrimSpace(strings.TrimPrefix(
		strings.TrimPrefix(
			strings.Join(filterNonEmpty([]string{
				maybeH(h), maybeM(m),
			}), " "), " "), " "))
}

func getUptimeSeconds() float64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	parts := strings.Fields(string(data))
	if len(parts) == 0 {
		return 0
	}
	var secs float64
	for _, b := range parts[0] {
		if b >= '0' && b <= '9' {
			secs = secs*10 + float64(b-'0')
		} else {
			break
		}
	}
	return secs
}

func filterNonEmpty(ss []string) []string {
	var out []string
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func maybeH(h int) string {
	if h == 0 {
		return ""
	}
	return strings.TrimSpace(strings.Repeat(" ", 0) + itoa(h) + "h")
}

func maybeM(m int) string {
	if m == 0 {
		return ""
	}
	return itoa(m) + "m"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
