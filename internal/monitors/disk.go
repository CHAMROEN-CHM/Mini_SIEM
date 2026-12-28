// internal/monitors/disk.go
// NEW FEATURE: Disk space monitor — alerts when any mounted filesystem
// exceeds the configured usage threshold.
package monitors

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type DiskMonitor struct {
	eq      *events.Queue
	alerted map[string]bool
}

func NewDiskMonitor(eq *events.Queue) *DiskMonitor {
	return &DiskMonitor{eq: eq, alerted: make(map[string]bool)}
}

func (m *DiskMonitor) Start(stop <-chan struct{}) {
	log.Println("[DiskMonitor] Started.")
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		// Check immediately on start
		m.check()
		for {
			select {
			case <-stop:
				log.Println("[DiskMonitor] Stopped.")
				return
			case <-ticker.C:
				m.check()
			}
		}
	}()
}

func (m *DiskMonitor) check() {
	parts, err := disk.Partitions(false)
	if err != nil {
		return
	}
	threshold := config.Cfg.Thresholds.DiskUsagePct
	for _, p := range parts {
		// Skip pseudo filesystems
		if strings.HasPrefix(p.Fstype, "tmp") || p.Fstype == "devtmpfs" ||
			p.Fstype == "squashfs" || strings.HasPrefix(p.Mountpoint, "/sys") ||
			strings.HasPrefix(p.Mountpoint, "/proc") || strings.HasPrefix(p.Mountpoint, "/dev") {
			continue
		}
		usage, err := disk.Usage(p.Mountpoint)
		if err != nil {
			continue
		}
		pct := usage.UsedPercent
		if pct >= threshold {
			if !m.alerted[p.Mountpoint] {
				m.alerted[p.Mountpoint] = true
				data := map[string]interface{}{
					"mountpoint":   p.Mountpoint,
					"filesystem":   p.Fstype,
					"used_percent": fmt.Sprintf("%.1f%%", pct),
					"used":         fmt.Sprintf("%.1f GB", float64(usage.Used)/1e9),
					"total":        fmt.Sprintf("%.1f GB", float64(usage.Total)/1e9),
					"free":         fmt.Sprintf("%.1f GB", float64(usage.Free)/1e9),
				}
				m.eq.Put("disk_usage_critical", data, "high")
				msg := alert.FormatAlert("💾 Disk Usage Critical", "high", data)
				alert.SendHTML(msg)
				log.Printf("[DiskMonitor] High disk usage on %s: %.1f%%", p.Mountpoint, pct)
			}
		} else {
			// Reset alert when usage drops below threshold
			m.alerted[p.Mountpoint] = false
		}
	}
}
