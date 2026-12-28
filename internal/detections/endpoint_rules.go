// internal/detections/endpoint_rules.go
// Endpoint threat detection and correlation.
// Detects repeated shell launches and HID device bursts.
// Equivalent to detections/endpoint_rules.py.
package detections

import (
	"fmt"
	"log"
	"os/user"
	"strings"
	"sync"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

var severityMapEndpoint = map[string]string{
	"SHELL_EXECUTION_ATTEMPT":  "high",
	"SHELL_EXECUTION_RESOLVED": "medium",
	"HID_USB_DETECTED":         "critical",
	"PROCESS_HIGH_CPU":         "medium",
	"USB_CONNECTED":            "low",
	"USB_BLOCKED":              "high",
}

type EndpointRulesEngine struct {
	eq                 *events.Queue
	sub                <-chan events.Event
	mu                 sync.Mutex
	shellTracker       map[string][]float64 // username -> timestamps
	shellRepeatAlerted map[string]bool
	hidTimestamps      []float64
	hidBurstAlerted    bool
	trustedUsers       map[string]bool
}

func NewEndpointRulesEngine(eq *events.Queue) *EndpointRulesEngine {
	e := &EndpointRulesEngine{
		eq:                 eq,
		sub:                eq.Subscribe("endpoint-rules"),
		shellTracker:       make(map[string][]float64),
		shellRepeatAlerted: make(map[string]bool),
		trustedUsers:       make(map[string]bool),
	}
	e.loadTrustedUsers()
	return e
}

func (e *EndpointRulesEngine) loadTrustedUsers() {
	u, err := user.Current()
	if err == nil {
		e.trustedUsers[strings.ToLower(u.Username)] = true
		e.trustedUsers["matt"] = true
	}
	log.Printf("[EndpointRules] Trusted users: %v", e.trustedUsers)
}

func (e *EndpointRulesEngine) Start(stop <-chan struct{}) {
	go e.loop(stop)
	log.Println("[EndpointRules] Engine started.")
}

func (e *EndpointRulesEngine) loop(stop <-chan struct{}) {
	cfg := config.Cfg.Thresholds
	resetInterval := time.Duration(max(cfg.ShellRepeatWindowSec, cfg.HIDBurstWindowSec)*2) * time.Second
	resetTicker := time.NewTicker(resetInterval)
	defer resetTicker.Stop()

	for {
		select {
		case <-stop:
			log.Println("[EndpointRules] Engine stopped.")
			return
		case <-resetTicker.C:
			e.mu.Lock()
			e.shellRepeatAlerted = make(map[string]bool)
			e.hidBurstAlerted = false
			e.mu.Unlock()
		case ev, ok := <-e.sub:
			if !ok {
				return
			}
			// Only endpoint event families are interesting here. Events are
			// never re-published, so monitor.log keeps one line per event and
			// correlated detections do not loop back into this engine.
			et := ev.EventType
			if !strings.HasPrefix(et, "SHELL_") && !strings.HasPrefix(et, "HID_") &&
				!strings.HasPrefix(et, "PROCESS_") && !strings.HasPrefix(et, "USB_") {
				continue
			}
			if sev, ok := severityMapEndpoint[et]; ok {
				ev.Severity = sev
			}
			if et == "SHELL_EXECUTION_ATTEMPT" {
				if corr := e.ruleShellRepeat(ev); corr != nil {
					e.eq.Put(corr.EventType, corr.Data, corr.Severity)
					e.sendEndpointAlert(*corr)
				}
			}
			if et == "HID_USB_DETECTED" {
				if corr := e.ruleHIDBurst(ev); corr != nil {
					e.eq.Put(corr.EventType, corr.Data, corr.Severity)
					e.sendEndpointAlert(*corr)
				}
			}
		}
	}
}

func (e *EndpointRulesEngine) ruleShellRepeat(ev events.Event) *events.Event {
	cfg := config.Cfg.Thresholds
	username, _ := ev.Data["username"].(string)
	if e.trustedUsers[strings.ToLower(username)] {
		return nil
	}
	now := float64(time.Now().UnixNano()) / 1e9
	window := float64(cfg.ShellRepeatWindowSec)

	e.mu.Lock()
	defer e.mu.Unlock()

	ts := e.shellTracker[username]
	ts = append(ts, now)
	cutoff := now - window
	var fresh []float64
	for _, t := range ts {
		if t >= cutoff {
			fresh = append(fresh, t)
		}
	}
	e.shellTracker[username] = fresh
	count := len(fresh)

	if count >= cfg.ShellRepeatThreshold && !e.shellRepeatAlerted[username] {
		e.shellRepeatAlerted[username] = true
		log.Printf("[EndpointRules] REPEATED_SHELL_LAUNCH by %s (%dx)", username, count)
		data := map[string]interface{}{
			"username":     username,
			"launch_count": count,
			"window_sec":   cfg.ShellRepeatWindowSec,
			"details": fmt.Sprintf(
				"User '%s' launched a shell %d times in %ds — possible script/loop attack",
				username, count, cfg.ShellRepeatWindowSec,
			),
		}
		return &events.Event{EventType: "REPEATED_SHELL_LAUNCH", Severity: "critical", Data: data}
	}
	return nil
}

func (e *EndpointRulesEngine) ruleHIDBurst(ev events.Event) *events.Event {
	cfg := config.Cfg.Thresholds
	now := float64(time.Now().UnixNano()) / 1e9
	window := float64(cfg.HIDBurstWindowSec)

	e.mu.Lock()
	defer e.mu.Unlock()

	e.hidTimestamps = append(e.hidTimestamps, now)
	cutoff := now - window
	var fresh []float64
	for _, t := range e.hidTimestamps {
		if t >= cutoff {
			fresh = append(fresh, t)
		}
	}
	e.hidTimestamps = fresh
	count := len(fresh)

	if count >= cfg.HIDBurstThreshold && !e.hidBurstAlerted {
		e.hidBurstAlerted = true
		log.Printf("[EndpointRules] HID_DEVICE_BURST: %d in %ds", count, cfg.HIDBurstWindowSec)
		data := map[string]interface{}{
			"device_count": count,
			"window_sec":   cfg.HIDBurstWindowSec,
			"details": fmt.Sprintf(
				"%d unknown HID keyboard devices connected within %ds — possible coordinated BadUSB attack",
				count, cfg.HIDBurstWindowSec,
			),
		}
		return &events.Event{EventType: "HID_DEVICE_BURST", Severity: "critical", Data: data}
	}
	return nil
}

func (e *EndpointRulesEngine) sendEndpointAlert(ev events.Event) {
	msg := fmt.Sprintf(
		"🚨 <b>SIEM ALERT – ENDPOINT DETECTION</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"📌 <b>Type</b>    : <code>%s</code>\n"+
			"📋 <b>Details</b> : %v\n"+
			"🚨 <b>Severity</b>: <code>CRITICAL</code>\n"+
			"🕐 <b>Time</b>    : <code>%s</code>",
		ev.EventType, ev.Data["details"], ev.Timestamp,
	)
	alert.SendHTML(msg)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
