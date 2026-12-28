// internal/detections/network_rules.go
// Network threat correlation engine.
// Correlates AUTH_FAILURE events to detect brute-force attacks.
// Equivalent to detections/network_rules.py.
package detections

import (
	"fmt"
	"log"
	"sync"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

var severityMapNet = map[string]string{
	"PORT_SCAN_DETECTED":   "high",
	"SUSPICIOUS_OUTBOUND":  "high",
	"DNS_ANOMALY":          "medium",
	"TRAFFIC_SPIKE":        "high",
	"BRUTE_FORCE_DETECTED": "critical",
	"AUTH_FAILURE":         "low",
	"NETWORK_CONNECTION":   "low",
}

type NetworkRulesEngine struct {
	eq           *events.Queue
	sub          <-chan events.Event
	mu           sync.Mutex
	authFailures map[string][]float64 // src_ip -> timestamps
	bfAlerted    map[string]bool
}

func NewNetworkRulesEngine(eq *events.Queue) *NetworkRulesEngine {
	return &NetworkRulesEngine{
		eq:           eq,
		sub:          eq.Subscribe("network-rules"),
		authFailures: make(map[string][]float64),
		bfAlerted:    make(map[string]bool),
	}
}

func (e *NetworkRulesEngine) Start(stop <-chan struct{}) {
	go e.correlationLoop(stop)
	log.Println("[NetRules] Engine started.")
}

func (e *NetworkRulesEngine) correlationLoop(stop <-chan struct{}) {
	cfg := config.Cfg.Thresholds
	resetInterval := time.Duration(cfg.BruteForceWindowSec*2) * time.Second
	resetTicker := time.NewTicker(resetInterval)
	defer resetTicker.Stop()

	for {
		select {
		case <-stop:
			log.Println("[NetRules] Engine stopped.")
			return
		case <-resetTicker.C:
			e.mu.Lock()
			e.bfAlerted = make(map[string]bool)
			e.mu.Unlock()
		case ev, ok := <-e.sub:
			if !ok {
				return
			}
			// Correlate. Consumed events are not re-published: doing so would
			// duplicate every line in monitor.log and echo events back into
			// this very subscription.
			if sev, ok := severityMapNet[ev.EventType]; ok {
				ev.Severity = sev
			}
			if ev.EventType == "AUTH_FAILURE" {
				if corr := e.ruleBruteForce(ev); corr != nil {
					// A derived event is genuinely new and is logged once.
					e.eq.Put(corr.EventType, corr.Data, corr.Severity)
					e.sendCorrelatedAlert(*corr)
				}
			}
		}
	}
}

func (e *NetworkRulesEngine) ruleBruteForce(ev events.Event) *events.Event {
	cfg := config.Cfg.Thresholds
	srcIP, _ := ev.Data["source_ip"].(string)
	if srcIP == "" {
		srcIP, _ = ev.Data["src_ip"].(string)
	}
	username, _ := ev.Data["username"].(string)
	now := float64(time.Now().UnixNano()) / 1e9
	window := float64(cfg.BruteForceWindowSec)

	e.mu.Lock()
	defer e.mu.Unlock()

	ts := e.authFailures[srcIP]
	ts = append(ts, now)
	cutoff := now - window
	var fresh []float64
	for _, t := range ts {
		if t >= cutoff {
			fresh = append(fresh, t)
		}
	}
	e.authFailures[srcIP] = fresh
	count := len(fresh)

	if count >= cfg.BruteForceThreshold && !e.bfAlerted[srcIP] {
		e.bfAlerted[srcIP] = true
		log.Printf("[NetRules] BRUTE_FORCE_DETECTED from %s (%d failures)", srcIP, count)
		data := map[string]interface{}{
			"source_ip":     srcIP,
			"username":      username,
			"failure_count": count,
			"window_sec":    cfg.BruteForceWindowSec,
			"details": fmt.Sprintf(
				"Brute force from %s: %d failures in %ds (user: %s)",
				srcIP, count, cfg.BruteForceWindowSec, username,
			),
		}
		return &events.Event{
			EventType: "BRUTE_FORCE_DETECTED",
			Severity:  "critical",
			Data:      data,
		}
	}
	return nil
}

func (e *NetworkRulesEngine) sendCorrelatedAlert(ev events.Event) {
	msg := fmt.Sprintf(
		"🚨 <b>SIEM ALERT – CORRELATED DETECTION</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"📌 <b>Type</b>     : <code>%s</code>\n"+
			"🌐 <b>Source IP</b>: <code>%v</code>\n"+
			"📋 <b>Details</b>  : %v\n"+
			"🚨 <b>Severity</b> : <code>CRITICAL</code>\n"+
			"🕐 <b>Time</b>     : <code>%s</code>",
		ev.EventType,
		ev.Data["source_ip"],
		ev.Data["details"],
		ev.Timestamp,
	)
	alert.SendHTML(msg)
}
