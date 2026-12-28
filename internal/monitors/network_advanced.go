// internal/monitors/network_advanced.go
// Advanced network threat detection using gopacket (libpcap).
// Detects: port scans, suspicious outbound, DNS anomalies, traffic spikes.
// Equivalent to monitors/advanced_network_monitor.py.
package monitors

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// DNS patterns that are always benign (mDNS, QUIC discovery, reverse DNS, etc.)
var dnsWhitelistSuffixes = []string{
	"._asquic._udp.local", "._quic._udp.local",
	"._tcp.local", "._udp.local", ".local",
	"_spf.", "_dmarc.", "_domainkey.", ".arpa", ".in-addr.arpa", ".ip6.arpa",
}
var dnsWhitelistPrefixes = []string{
	"wpad.", "isatap.", "_ldap.", "_kerberos.", "_kpasswd.", "_gc.", "_msdcs.",
}

// suspicious outbound ports (attacker-favoured)
var suspiciousOutboundPorts = map[uint16]bool{
	4444: true, 5555: true, 1337: true, 31337: true,
	6666: true, 9001: true, 8888: true, 1234: true, 2222: true,
}

type AdvancedNetworkMonitor struct {
	eq *events.Queue
	mu sync.Mutex

	portScanTracker   map[string]map[uint16]float64 // src -> {port -> ts}
	trafficTracker    map[string][]float64          // src -> timestamps
	dnsTracker        map[string][]float64          // src -> timestamps
	alertedPortScan   map[string]bool
	alertedTraffic    map[string]bool
	alertedDNSFreq    map[string]bool
	alertedOutbound   map[string]bool
	alertedLongDomain map[string]float64 // key -> last alert ts
}

func NewAdvancedNetworkMonitor(eq *events.Queue) *AdvancedNetworkMonitor {
	return &AdvancedNetworkMonitor{
		eq:                eq,
		portScanTracker:   make(map[string]map[uint16]float64),
		trafficTracker:    make(map[string][]float64),
		dnsTracker:        make(map[string][]float64),
		alertedPortScan:   make(map[string]bool),
		alertedTraffic:    make(map[string]bool),
		alertedDNSFreq:    make(map[string]bool),
		alertedOutbound:   make(map[string]bool),
		alertedLongDomain: make(map[string]float64),
	}
}

func (m *AdvancedNetworkMonitor) Start(stop <-chan struct{}) {
	go m.resetLoop(stop)
	go m.captureLoop(stop)
	log.Println("[AdvNetMonitor] Started.")
}

func (m *AdvancedNetworkMonitor) captureLoop(stop <-chan struct{}) {
	handle, err := pcap.OpenLive("any", 1600, true, pcap.BlockForever)
	if err != nil {
		log.Printf("[AdvNetMonitor] pcap open failed (need root/cap_net_raw): %v", err)
		return
	}
	defer handle.Close()

	src := gopacket.NewPacketSource(handle, handle.LinkType())
	for {
		select {
		case <-stop:
			log.Println("[AdvNetMonitor] Stopped.")
			return
		case pkt, ok := <-src.Packets():
			if !ok {
				return
			}
			m.handlePacket(pkt)
		}
	}
}

func (m *AdvancedNetworkMonitor) handlePacket(pkt gopacket.Packet) {
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return
	}
	ip := ipLayer.(*layers.IPv4)
	srcIP := ip.SrcIP.String()
	dstIP := ip.DstIP.String()
	now := float64(time.Now().UnixNano()) / 1e9

	// TCP / UDP port analysis
	if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		m.checkPortScan(srcIP, uint16(tcp.DstPort), now)
		m.checkSuspiciousOutbound(srcIP, dstIP, uint16(tcp.DstPort), now)
	}
	if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		m.checkPortScan(srcIP, uint16(udp.DstPort), now)
		m.checkSuspiciousOutbound(srcIP, dstIP, uint16(udp.DstPort), now)
	}

	// DNS
	if dnsLayer := pkt.Layer(layers.LayerTypeDNS); dnsLayer != nil {
		dns := dnsLayer.(*layers.DNS)
		for _, q := range dns.Questions {
			qname := string(q.Name)
			m.checkDNSAnomaly(srcIP, qname, now)
		}
	}

	// Traffic spike
	m.checkTrafficSpike(srcIP, now)
}

// ── Port Scan ──────────────────────────────────────────────────────────────

func (m *AdvancedNetworkMonitor) checkPortScan(srcIP string, dstPort uint16, now float64) {
	cfg := config.Cfg.Thresholds
	window := float64(cfg.PortScanWindowSec)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.portScanTracker[srcIP] == nil {
		m.portScanTracker[srcIP] = make(map[uint16]float64)
	}
	tracker := m.portScanTracker[srcIP]
	tracker[dstPort] = now
	cutoff := now - window
	for p, ts := range tracker {
		if ts < cutoff {
			delete(tracker, p)
		}
	}
	if len(tracker) >= cfg.PortScanThreshold && !m.alertedPortScan[srcIP] {
		m.alertedPortScan[srcIP] = true
		data := map[string]interface{}{
			"source_ip":    srcIP,
			"unique_ports": len(tracker),
			"window_sec":   cfg.PortScanWindowSec,
			"details":      fmt.Sprintf("Source %s scanned %d ports in %ds", srcIP, len(tracker), cfg.PortScanWindowSec),
		}
		m.eq.Put("PORT_SCAN_DETECTED", data, "high")
		alert.SendHTML(alert.FormatAlert("🚨 Port Scan Detected", "high", data))
		log.Printf("[AdvNetMonitor] Port scan from %s (%d ports)", srcIP, len(tracker))
	}
}

// ── Suspicious Outbound ────────────────────────────────────────────────────

func (m *AdvancedNetworkMonitor) checkSuspiciousOutbound(srcIP, dstIP string, dstPort uint16, now float64) {
	if !suspiciousOutboundPorts[dstPort] {
		return
	}
	key := fmt.Sprintf("%s:%d", dstIP, dstPort)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alertedOutbound[key] {
		return
	}
	m.alertedOutbound[key] = true
	data := map[string]interface{}{
		"source_ip": srcIP,
		"dest_ip":   dstIP,
		"dest_port": dstPort,
		"details":   fmt.Sprintf("Outbound to %s:%d (suspicious port)", dstIP, dstPort),
	}
	m.eq.Put("SUSPICIOUS_OUTBOUND", data, "high")
	alert.SendHTML(alert.FormatAlert("🔴 Suspicious Outbound Connection", "high", data))
	log.Printf("[AdvNetMonitor] Suspicious outbound: %s:%d", dstIP, dstPort)
}

// ── DNS Anomaly ─────────────────────────────────────────────────────────────

func isDNSWhitelisted(qname string) bool {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	for _, s := range dnsWhitelistSuffixes {
		if strings.HasSuffix(q, strings.TrimPrefix(s, ".")) {
			return true
		}
	}
	for _, p := range dnsWhitelistPrefixes {
		if strings.HasPrefix(q, strings.TrimPrefix(p, ".")) {
			return true
		}
	}
	return false
}

func (m *AdvancedNetworkMonitor) checkDNSAnomaly(srcIP, qname string, now float64) {
	if isDNSWhitelisted(qname) {
		return
	}
	cfg := config.Cfg.Thresholds
	cooldown := float64(cfg.DNSAlertCooldown)
	freqWindow := float64(cfg.DNSFreqWindowSec)

	m.mu.Lock()
	defer m.mu.Unlock()

	// Long domain (possible DNS tunnelling)
	if len(qname) > cfg.DNSLongNameLen {
		key := srcIP + ":" + qname
		if len(key) > 120 {
			key = key[:120]
		}
		if now-m.alertedLongDomain[key] >= cooldown {
			m.alertedLongDomain[key] = now
			data := map[string]interface{}{
				"source_ip":  srcIP,
				"domain":     qname,
				"reason":     "long_domain",
				"domain_len": len(qname),
				"details":    fmt.Sprintf("Suspiciously long DNS query (%d chars) from %s", len(qname), srcIP),
			}
			m.eq.Put("DNS_ANOMALY", data, "medium")
			alert.SendHTML(alert.FormatAlert("🟠 DNS Anomaly — Long Domain", "medium", data))
		}
	}

	// High-frequency DNS
	ts := m.dnsTracker[srcIP]
	ts = append(ts, now)
	cutoff := now - freqWindow
	var fresh []float64
	for _, t := range ts {
		if t >= cutoff {
			fresh = append(fresh, t)
		}
	}
	m.dnsTracker[srcIP] = fresh
	if len(fresh) >= cfg.DNSFreqThreshold && !m.alertedDNSFreq[srcIP] {
		m.alertedDNSFreq[srcIP] = true
		data := map[string]interface{}{
			"source_ip":   srcIP,
			"query_count": len(fresh),
			"window_sec":  cfg.DNSFreqWindowSec,
			"reason":      "high_frequency",
			"details":     fmt.Sprintf("%s sent %d DNS queries in %ds", srcIP, len(fresh), cfg.DNSFreqWindowSec),
		}
		m.eq.Put("DNS_ANOMALY", data, "medium")
		alert.SendHTML(alert.FormatAlert("🟠 DNS Anomaly — High Frequency", "medium", data))
	}
}

func (m *AdvancedNetworkMonitor) checkTrafficSpike(srcIP string, now float64) {
	cfg := config.Cfg.Thresholds

	// Use a fixed one-second window.
	const window = 1.0

	m.mu.Lock()
	defer m.mu.Unlock()

	ts := m.trafficTracker[srcIP]
	ts = append(ts, now)

	cutoff := now - window
	fresh := make([]float64, 0, len(ts))

	for _, t := range ts {
		if t >= cutoff {
			fresh = append(fresh, t)
		}
	}

	m.trafficTracker[srcIP] = fresh

	// TrafficSpikesPPS is now only the packet threshold.
	if len(fresh) >= cfg.TrafficSpikesPPS && !m.alertedTraffic[srcIP] {
		m.alertedTraffic[srcIP] = true

		data := map[string]interface{}{
			"source_ip":       srcIP,
			"packets_per_sec": len(fresh),
			"window_sec":      1,
			"details": fmt.Sprintf(
				"Traffic spike: %d packets in the last second from %s",
				len(fresh), srcIP,
			),
		}

		m.eq.Put("TRAFFIC_SPIKE", data, "high")
		alert.SendHTML(
			alert.FormatAlert("🔴 Traffic Spike Detected", "high", data),
		)
	}
}

// ── Periodic Reset ────────────────────────────────────────────────────────

func (m *AdvancedNetworkMonitor) resetLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			m.mu.Lock()
			m.alertedPortScan = make(map[string]bool)
			m.alertedTraffic = make(map[string]bool)
			m.alertedDNSFreq = make(map[string]bool)
			m.alertedOutbound = make(map[string]bool)
			// Clean expired long-domain cooldowns
			cutoff := float64(time.Now().UnixNano())/1e9 - float64(config.Cfg.Thresholds.DNSAlertCooldown)
			for k, ts := range m.alertedLongDomain {
				if ts < cutoff {
					delete(m.alertedLongDomain, k)
				}
			}
			m.mu.Unlock()
		}
	}
}
