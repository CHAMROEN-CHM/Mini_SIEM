package monitors

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/shirou/gopsutil/v3/process"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

// Shell processes to intercept on Linux
var shellTargets = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "fish": true,
	"dash": true, "ksh": true, "tcsh": true, "csh": true,
}

// Parent processes that are whitelisted (SIEM itself, IDEs, etc.)
var shellParentWhitelist = map[string]bool{
	"python3": true, "python": true, "code": true, "goland": true,
	"idea": true, "vim": true, "nvim": true, "emacs": true,
	"siem": true, "siemtool": true, "appstreamcli": true, "packagekitd": true, "apt": true, "dpkg": true, "systemd": true,
}

type pendingShellEntry struct {
	pid       int32
	name      string
	username  string
	startedAt time.Time
	decide    chan string // buffered(1): receives "allow" or "block"
	once      sync.Once
}

// resolve records the first user decision for this shell. Later clicks are
// ignored, so a double-press cannot close a channel twice or overwrite the
// outcome chosen by the user.
func (e *pendingShellEntry) resolve(decision string) {
	e.once.Do(func() {
		e.decide <- decision
	})
}

type ShellMonitor struct {
	eq       *events.Queue
	mu       sync.Mutex
	seenPIDs map[int32]bool
	pending  map[int32]*pendingShellEntry
}

var globalShellMonitor *ShellMonitor

func NewShellMonitor(eq *events.Queue) *ShellMonitor {
	m := &ShellMonitor{
		eq:       eq,
		seenPIDs: make(map[int32]bool),
		pending:  make(map[int32]*pendingShellEntry),
	}
	globalShellMonitor = m
	return m
}

// ApplyShellDecision is called by the command handler when /allow or /block arrives.
func ApplyShellDecision(pid int32, decision string) {
	if globalShellMonitor == nil {
		return
	}
	globalShellMonitor.mu.Lock()
	entry, ok := globalShellMonitor.pending[pid]
	globalShellMonitor.mu.Unlock()
	if !ok {
		return
	}
	entry.resolve(decision)
}

func (m *ShellMonitor) Start(stop <-chan struct{}) {
	// Seed existing PIDs silently
	procs, _ := process.Processes()
	for _, p := range procs {
		m.seenPIDs[p.Pid] = true
	}
	log.Println("[ShellMonitor] Started.")

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				log.Println("[ShellMonitor] Stopped.")
				return
			case <-ticker.C:
				m.scan()
			}
		}
	}()
}

func (m *ShellMonitor) scan() {
	procs, _ := process.Processes()
	for _, p := range procs {
		m.mu.Lock()
		seen := m.seenPIDs[p.Pid]
		m.mu.Unlock()
		if seen {
			continue
		}

		name, _ := p.Name()
		nameLower := strings.ToLower(name)
		if !shellTargets[nameLower] {
			m.mu.Lock()
			m.seenPIDs[p.Pid] = true
			m.mu.Unlock()
			continue
		}

		// Skip known system maintenance cmdlines
		cmdlineStr, _ := p.Cmdline()
		skipCmds := []string{"appstreamcli", "packagekitd", "update-notifier", "apt-get", "dpkg"}
		isSysMaint := false
		for _, sc := range skipCmds {
			if strings.Contains(cmdlineStr, sc) {
				isSysMaint = true
				break
			}
		}
		if isSysMaint {
			m.mu.Lock()
			m.seenPIDs[p.Pid] = true
			m.mu.Unlock()
			continue
		}

		// Check parent whitelist
		parentProc, _ := p.Parent()
		if parentProc != nil {
			parentName, _ := parentProc.Name()
			if shellParentWhitelist[strings.ToLower(parentName)] {
				m.mu.Lock()
				m.seenPIDs[p.Pid] = true
				m.mu.Unlock()
				continue
			}
		}

		username, _ := p.Username()
		cmdline, _ := p.Cmdline()
		exe, _ := p.Exe()

		m.mu.Lock()
		m.seenPIDs[p.Pid] = true
		entry := &pendingShellEntry{
			pid:       p.Pid,
			name:      name,
			username:  username,
			startedAt: time.Now(),
			decide:    make(chan string, 1),
		}
		m.pending[p.Pid] = entry
		m.mu.Unlock()

		go m.handleShell(entry, cmdline, exe)
	}
}

func (m *ShellMonitor) handleShell(entry *pendingShellEntry, cmdline, exe string) {
	pid := entry.pid
	timeoutSec := config.Cfg.Thresholds.ShellDecisionTimeoutSec

	// If monitor mode is OFF, let shell run freely
	if !MonitorActive() {
		log.Printf("[ShellMonitor] Monitor OFF — allowing shell PID %d silently", pid)
		return
	}

	// Suspend the process
	if err := syscall.Kill(int(pid), syscall.SIGSTOP); err != nil {
		log.Printf("[ShellMonitor] SIGSTOP failed for PID %d: %v", pid, err)
	}

	data := map[string]interface{}{
		"process_name": entry.name,
		"pid":          pid,
		"username":     entry.username,
		"exe_path":     exe,
		"cmdline":      cmdline,
	}
	m.eq.Put("SHELL_EXECUTION_ATTEMPT", data, "high")

	// Build Telegram message with inline buttons
	msg := alert.FormatAlert("🐚 Shell Execution Detected", "high", data)
	msg += fmt.Sprintf("\n\n🕐 Auto-block in <b>%ds</b> if no response.", timeoutSec)

	rows := [][]tgbotapi.InlineKeyboardButton{
		{
			tgbotapi.NewInlineKeyboardButtonData(
				"✅ ALLOW", fmt.Sprintf("shell_allow:%d", pid)),
			tgbotapi.NewInlineKeyboardButtonData(
				"❌ BLOCK", fmt.Sprintf("shell_block:%d", pid)),
		},
	}
	alert.SendWithButtons(msg, rows)

	// Wait for decision or timeout
	timer := time.NewTimer(time.Duration(timeoutSec) * time.Second)
	defer timer.Stop()

	decision := "block" // auto-block on timeout
	select {
	case decision = <-entry.decide:
		// Decision received
	case <-timer.C:
	}

	m.mu.Lock()
	delete(m.pending, pid)
	m.mu.Unlock()

	if decision == "allow" {
		syscall.Kill(int(pid), syscall.SIGCONT)
		go m.watchForExit(pid)
		log.Printf("[ShellMonitor] ALLOWED PID %d (%s)", pid, entry.name)
		alert.SendHTML(fmt.Sprintf("✅ Shell <b>ALLOWED</b>: PID <code>%d</code> (%s) resumed.", pid, entry.name))
		m.eq.Put("SHELL_EXECUTION_RESOLVED", map[string]interface{}{
			"pid": pid, "decision": "allow", "process_name": entry.name,
		}, "medium")
	} else {
		// Kill the process
		if proc, err := os.FindProcess(int(pid)); err == nil {
			proc.Kill()
		}
		log.Printf("[ShellMonitor] BLOCKED PID %d (%s)", pid, entry.name)
		alert.SendHTML(fmt.Sprintf("❌ Shell <b>BLOCKED</b>: PID <code>%d</code> (%s) killed.", pid, entry.name))
		m.eq.Put("SHELL_EXECUTION_RESOLVED", map[string]interface{}{
			"pid": pid, "decision": "block", "process_name": entry.name,
		}, "high")
		m.mu.Lock()
		delete(m.seenPIDs, pid)
		m.mu.Unlock()
	}
}

// watchForExit removes the PID from seenPIDs after the process exits,
// so a NEW shell by the same user generates a fresh alert.
func (m *ShellMonitor) watchForExit(pid int32) {
	for {
		time.Sleep(2 * time.Second)
		if _, err := process.NewProcess(pid); err != nil {
			// Process gone
			m.mu.Lock()
			delete(m.seenPIDs, pid)
			m.mu.Unlock()
			return
		}
	}
}
