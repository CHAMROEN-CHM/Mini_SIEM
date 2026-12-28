// internal/events/queue.go
// Thread-safe event bus. Monitors publish events here; detection engines and
// any other consumer subscribe to a copy. Publishing writes each event to the
// JSONL monitor log exactly once.
package events

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"siemtool/config"
	"siemtool/internal/logging"
)

// Event is a single security event with a type, severity, and arbitrary data.
type Event struct {
	Timestamp string                 `json:"timestamp"`
	Hostname  string                 `json:"hostname"`
	EventType string                 `json:"event_type"`
	Severity  string                 `json:"severity"`
	Data      map[string]interface{} `json:"data,omitempty"`
}

// subscriberBuffer is how many events a slow consumer may fall behind before
// its copies start being dropped.
const subscriberBuffer = 512

// Queue is a bounded ring of recent events plus a fan-out bus.
type Queue struct {
	mu      sync.Mutex
	items   []Event
	maxLen  int
	logFile *logging.RotatingFile
	subs    []*subscriber
	dropped uint64
}

type subscriber struct {
	name string
	ch   chan Event
}

// NewQueue creates the bus and opens the JSONL log for writing.
func NewQueue(maxLen int) *Queue {
	q := &Queue{maxLen: maxLen}
	if maxLen <= 0 {
		q.maxLen = 500
	}
	path := config.Cfg.Paths.MonitorLog
	lc := config.Cfg.Logging
	// monitor.log holds security events, so rotated generations are archived
	// (compressed, age- and size-capped) rather than deleted. If archiving is
	// unavailable, fall back to plain rotate-and-delete so logging continues.
	f, err := logging.OpenArchived(path, lc.MaxMB, lc.Keep, logging.ArchiveOptions{
		Dir:      lc.ArchiveDir,
		KeepDays: lc.ArchiveKeepDays,
		MaxBytes: int64(lc.ArchiveMaxMB) << 20,
	})
	if err != nil {
		log.Printf("events: archive unavailable (%v) — falling back to rotate-and-delete", err)
		f, err = logging.Open(path, lc.MaxMB, lc.Keep)
	}
	if err != nil {
		log.Printf("events: cannot open log %s: %v — events will not be persisted", path, err)
	} else {
		q.logFile = f
	}
	return q
}

// Put publishes an event: it is appended to the recent-events ring, written to
// the monitor log, and copied to every subscriber exactly once.
func (q *Queue) Put(eventType string, data map[string]interface{}, severity string) Event {
	ev := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Hostname:  config.Hostname,
		EventType: eventType,
		Severity:  severity,
		Data:      data,
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	q.items = append(q.items, ev)
	if len(q.items) > q.maxLen {
		q.items = q.items[len(q.items)-q.maxLen:]
	}
	q.writeLine(ev)

	for _, s := range q.subs {
		select {
		case s.ch <- ev:
		default:
			// A stalled consumer must not block monitors. Drop and count.
			q.dropped++
			if q.dropped%100 == 1 {
				log.Printf("events: subscriber %q is not keeping up (%d events dropped)",
					s.name, q.dropped)
			}
		}
	}
	return ev
}

// Subscribe registers a consumer and returns its channel. The channel is never
// closed; consumers stop by returning from their loop.
func (q *Queue) Subscribe(name string) <-chan Event {
	q.mu.Lock()
	defer q.mu.Unlock()

	s := &subscriber{name: name, ch: make(chan Event, subscriberBuffer)}
	q.subs = append(q.subs, s)
	return s.ch
}

// Recent returns a copy of the most recent events, newest last. It does not
// consume them.
func (q *Queue) Recent() []Event {
	q.mu.Lock()
	defer q.mu.Unlock()

	out := make([]Event, len(q.items))
	copy(out, q.items)
	return out
}

// Len reports how many events are held in the recent ring.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Close flushes and closes the monitor log.
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.logFile == nil {
		return nil
	}
	return q.logFile.Close()
}

// writeLine is called with q.mu held.
func (q *Queue) writeLine(ev Event) {
	if q.logFile == nil {
		return
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	if _, err := q.logFile.Write(b); err != nil {
		log.Printf("events: log write failed: %v", err)
	}
}
