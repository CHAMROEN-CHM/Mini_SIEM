package monitors

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/net"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type NetworkMonitor struct {
	eq               *events.Queue
	alertedConns     map[string]bool
	baselineBytesSent uint64
	baselineBytesRecv uint64
}

func NewNetworkMonitor(eq *events.Queue) *NetworkMonitor {
	return &NetworkMonitor{
		eq:           eq,
		alertedConns: make(map[string]bool),
	}
}

func (m *NetworkMonitor) Start(stop <-chan struct{}) {
	// Capture baseline IO counters
	counters, _ := net.IOCounters(false)
	if len(counters) > 0 {
		m.baselineBytesSent = counters[0].BytesSent
		m.baselineBytesRecv = counters[0].BytesRecv
	}
	log.Println("[NetworkMonitor] Started.")

	go func() {
		interval := time.Duration(config.Cfg.Thresholds.ScanIntervalSec) * time.Second
		summaryInterval := time.Duration(config.Cfg.Thresholds.SummaryIntervalSec) * time.Second
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		connCounts := make(map[string]int) // rip -> count
		lastSummary := time.Now()

		for {
			select {
			case <-stop:
				log.Println("[NetworkMonitor] Stopped.")
				return
			case <-ticker.C:
				conns, _ := net.Connections("inet")
				for _, c := range conns {
					m.checkSuspicious(c)
					if c.Raddr.IP != "" {
						connCounts[c.Raddr.IP]++
					}
				}
				if time.Since(lastSummary) >= summaryInterval {
					m.sendSummary(connCounts)
					connCounts = make(map[string]int)
					lastSummary = time.Now()
				}
			}
		}
	}()
}

func (m *NetworkMonitor) checkSuspicious(c net.ConnectionStat) {
	if c.Raddr.IP == "" || c.Status != "ESTABLISHED" {
		return
	}
	port := int(c.Raddr.Port)
	if !config.SuspiciousPortSet[port] {
		return
	}
	key := fmt.Sprintf("%s:%d", c.Raddr.IP, port)
	if m.alertedConns[key] {
		return
	}
	m.alertedConns[key] = true

	data := map[string]interface{}{
		"remote_ip":   c.Raddr.IP,
		"remote_port": port,
		"local_port":  c.Laddr.Port,
		"pid":         c.Pid,
	}
	m.eq.Put("suspicious_network", data, "critical")
	msg := alert.FormatAlert("🚨 Suspicious Network Connection", "critical", data)
	alert.SendHTML(msg)
	log.Printf("[NetworkMonitor] Suspicious connection: %s:%d", c.Raddr.IP, port)
}

type kv struct{ k string; v int }

func (m *NetworkMonitor) sendSummary(counts map[string]int) {
	counters, _ := net.IOCounters(false)
	var sentMB, recvMB float64
	if len(counters) > 0 {
		sentMB = float64(counters[0].BytesSent-m.baselineBytesSent) / 1e6
		recvMB = float64(counters[0].BytesRecv-m.baselineBytesRecv) / 1e6
		m.baselineBytesSent = counters[0].BytesSent
		m.baselineBytesRecv = counters[0].BytesRecv
	}

	// Sort top 5 destinations
	var pairs []kv
	for k, v := range counts {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].v > pairs[j].v })
	if len(pairs) > 5 {
		pairs = pairs[:5]
	}
	var top strings.Builder
	for _, p := range pairs {
		top.WriteString(fmt.Sprintf("  • %s: %d conns\n", p.k, p.v))
	}
	if top.Len() == 0 {
		top.WriteString("  None")
	}

	msg := fmt.Sprintf(
		"ℹ️ <b>Network Summary</b>\n────────────────────────\n"+
			"🕐 <code>%s</code>\n"+
			"💻 Host: <code>%s</code>\n"+
			"📤 Sent: <code>%.2f MB</code>\n"+
			"📥 Received: <code>%.2f MB</code>\n"+
			"🔗 Top destinations:\n%s",
		time.Now().Format("2006-01-02 15:04:05"),
		config.Hostname, sentMB, recvMB, top.String(),
	)
	alert.SendHTML(msg)
}
