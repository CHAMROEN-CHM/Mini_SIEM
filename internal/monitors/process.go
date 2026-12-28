package monitors

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type ProcessMonitor struct {
	eq            *events.Queue
	seenPIDs      map[int32]bool
	alertedCPU    map[int32]bool
	mu            sync.Mutex
}

func NewProcessMonitor(eq *events.Queue) *ProcessMonitor {
	return &ProcessMonitor{
		eq:         eq,
		seenPIDs:   make(map[int32]bool),
		alertedCPU: make(map[int32]bool),
	}
}

func (m *ProcessMonitor) Start(stop <-chan struct{}) {
	// Seed existing PIDs silently on startup
	procs, _ := process.Processes()
	for _, p := range procs {
		m.seenPIDs[p.Pid] = true
	}
	log.Println("[ProcessMonitor] Started — seeded", len(m.seenPIDs), "existing PIDs")

	go func() {
		interval := time.Duration(config.Cfg.Thresholds.ScanIntervalSec) * time.Second
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				log.Println("[ProcessMonitor] Stopped.")
				return
			case <-ticker.C:
				m.scan()
			}
		}
	}()
}

func (m *ProcessMonitor) scan() {
	procs, err := process.Processes()
	if err != nil {
		return
	}

	currentPIDs := make(map[int32]bool, len(procs))
	for _, p := range procs {
		currentPIDs[p.Pid] = true

		name, _ := p.Name()
		nameLower := strings.ToLower(name)
		cpu, _ := p.CPUPercent()
		username, _ := p.Username()
		exe, _ := p.Exe()
		cmdlineSlice, _ := p.CmdlineSlice()
		cmdline := strings.Join(cmdlineSlice, " ")
		if len(cmdline) > 200 {
			cmdline = cmdline[:200] + "…"
		}

		m.mu.Lock()
		// ── New process detection ────────────────────────────────────────────
		if !m.seenPIDs[p.Pid] {
			m.seenPIDs[p.Pid] = true
			if !config.KnownProcessSet[nameLower] && name != "" && !strings.HasPrefix(name, "kworker/") && !strings.HasPrefix(name, "irq/") {
				data := map[string]interface{}{
					"process_name": name,
					"pid":          p.Pid,
					"exe_path":     exe,
					"user":         username,
					"cmdline":      cmdline,
				}
				m.eq.Put("suspicious_process", data, "high")
				msg := alert.FormatAlert("🚨 Unknown New Process", "high", data)
				alert.SendHTML(msg)
				log.Printf("[ProcessMonitor] Unknown process: %s (PID %d)", name, p.Pid)
			}
		}

		// ── High CPU detection ───────────────────────────────────────────────
		threshold := config.Cfg.Thresholds.CPUProcessPct
		if cpu > threshold && !m.alertedCPU[p.Pid] {
			m.alertedCPU[p.Pid] = true
			data := map[string]interface{}{
				"process_name": name,
				"pid":          p.Pid,
				"cpu_percent":  fmt.Sprintf("%.1f", cpu),
				"user":         username,
			}
			m.eq.Put("high_cpu_process", data, "medium")
			msg := alert.FormatAlert("⚠️ High CPU Process", "medium", data)
			// Add kill button
			killBtn := fmt.Sprintf("kill_pid:%d", p.Pid)
			rows := [][]interface{}{{map[string]string{
				"text":          fmt.Sprintf("🔴 Kill PID %d", p.Pid),
				"callback_data": killBtn,
			}}}
			_ = rows // sent as plain HTML for now; command handler handles /kill
			alert.SendHTML(msg + fmt.Sprintf("\n\n➡️ Send <code>/kill %d</code> to terminate it.", p.Pid))
		}
		m.mu.Unlock()
	}

	// Cleanup: remove exited PIDs from alerted set
	m.mu.Lock()
	for pid := range m.alertedCPU {
		if !currentPIDs[pid] {
			delete(m.alertedCPU, pid)
		}
	}
	m.mu.Unlock()
}
