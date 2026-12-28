// internal/monitors/app.go
// Active window monitor — tracks which application is in focus and sends
// a 30-minute usage summary via Telegram.
// Linux equivalent of monitors/app_monitor.py (uses xdotool/wmctrl).
package monitors

import (
	"fmt"
	"log"
	"os/exec"
	"sort"
	"strings"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
)

type AppMonitor struct{}

func NewAppMonitor() *AppMonitor { return &AppMonitor{} }

func (m *AppMonitor) Start(stop <-chan struct{}) {
	log.Println("[AppMonitor] Started.")
	go m.monitorLoop(stop)
}

func (m *AppMonitor) monitorLoop(stop <-chan struct{}) {
	usage := make(map[string]float64) // app name → seconds
	var lastApp string
	lastSwitch := time.Now()
	lastSummary := time.Now()
	summaryInterval := time.Duration(config.Cfg.Thresholds.SummaryIntervalSec) * time.Second

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			log.Println("[AppMonitor] Stopped.")
			return
		case <-ticker.C:
			app := getActiveApp()
			now := time.Now()

			if app != "" && app != lastApp {
				if lastApp != "" {
					usage[lastApp] += now.Sub(lastSwitch).Seconds()
				}
				lastApp = app
				lastSwitch = now
			}

			if time.Since(lastSummary) >= summaryInterval && len(usage) > 0 {
				sendAppSummary(usage)
				usage = make(map[string]float64)
				lastSummary = now
			}
		}
	}
}

// getActiveApp uses xdotool to get the active window's process name.
func getActiveApp() string {
	// Try xdotool first
	out, err := exec.Command("xdotool", "getactivewindow", "getwindowpid").Output()
	if err == nil {
		pid := strings.TrimSpace(string(out))
		nameOut, err2 := exec.Command("ps", "-p", pid, "-o", "comm=").Output()
		if err2 == nil {
			return strings.TrimSpace(string(nameOut))
		}
	}
	// Fallback: wmctrl
	out2, err2 := exec.Command("wmctrl", "-lp").Output()
	if err2 != nil {
		return ""
	}
	lines := strings.Split(string(out2), "\n")
	for _, line := range lines {
		if strings.Contains(line, "*active*") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				return fields[2]
			}
		}
	}
	return ""
}

type appUsage struct{ name string; secs float64 }

func sendAppSummary(usage map[string]float64) {
	var pairs []appUsage
	for n, s := range usage {
		pairs = append(pairs, appUsage{n, s})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].secs > pairs[j].secs })
	if len(pairs) > 8 {
		pairs = pairs[:8]
	}

	var lines strings.Builder
	for _, p := range pairs {
		m := int(p.secs) / 60
		s := int(p.secs) % 60
		lines.WriteString(fmt.Sprintf("  • %s: %dm %ds\n", p.name, m, s))
	}

	msg := fmt.Sprintf(
		"ℹ️ <b>App Usage Summary (last 30 min)</b>\n"+
			"────────────────────────────────\n"+
			"🕐 <code>%s</code>\n"+
			"💻 Host: <code>%s</code>\n%s",
		time.Now().Format("2006-01-02 15:04:05"),
		config.Hostname,
		lines.String(),
	)
	alert.SendHTML(msg)
}
