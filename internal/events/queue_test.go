package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"siemtool/config"
)

func withConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prev := config.Cfg
	config.Cfg = &config.Config{
		Paths: config.PathsCfg{
			MonitorLog: filepath.Join(dir, "monitor.log"),
		},
		Logging: config.LoggingCfg{MaxMB: 20, Keep: 3},
	}
	config.Hostname = "testhost"
	t.Cleanup(func() { config.Cfg = prev })
	return config.Cfg.Paths.MonitorLog
}

func TestPutFansOutOncePerSubscriber(t *testing.T) {
	withConfig(t)
	q := NewQueue(10)
	defer q.Close()

	a := q.Subscribe("a")
	b := q.Subscribe("b")

	q.Put("TEST_EVENT", map[string]interface{}{"k": "v"}, "low")

	for _, ch := range []<-chan Event{a, b} {
		select {
		case ev := <-ch:
			if ev.EventType != "TEST_EVENT" {
				t.Fatalf("got %q", ev.EventType)
			}
			if ev.Hostname != "testhost" {
				t.Fatalf("hostname = %q", ev.Hostname)
			}
		case <-time.After(time.Second):
			t.Fatal("subscriber did not receive the event")
		}
	}
}

func TestRequeueDoesNotDuplicateLogLines(t *testing.T) {
	path := withConfig(t)
	q := NewQueue(10)
	defer q.Close()

	for i := 0; i < 3; i++ {
		q.Put("ONE_OFF", map[string]interface{}{"i": i}, "low")
	}
	if err := q.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	lines := 0
	for _, line := range splitLines(data) {
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		lines++
	}
	if lines != 3 {
		t.Fatalf("log has %d lines, want exactly 3 (no re-queue duplication)", lines)
	}
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func TestRingIsBounded(t *testing.T) {
	withConfig(t)
	q := NewQueue(3)
	defer q.Close()

	for i := 0; i < 10; i++ {
		q.Put("EVT", map[string]interface{}{"i": i}, "low")
	}
	if q.Len() != 3 {
		t.Fatalf("Len = %d, want 3", q.Len())
	}
	recent := q.Recent()
	if len(recent) != 3 {
		t.Fatalf("Recent len = %d", len(recent))
	}
	if got := recent[2].Data["i"]; got != 9 {
		t.Fatalf("newest event = %v, want 9", got)
	}
}

func TestSlowSubscriberIsDroppedNotBlocked(t *testing.T) {
	withConfig(t)
	q := NewQueue(10)
	defer q.Close()

	// Subscribe but never read.
	_ = q.Subscribe("stalled")

	done := make(chan struct{})
	go func() {
		for i := 0; i < subscriberBuffer*2; i++ {
			q.Put("FLOOD", map[string]interface{}{"i": i}, "low")
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Put blocked on a stalled subscriber")
	}
}
