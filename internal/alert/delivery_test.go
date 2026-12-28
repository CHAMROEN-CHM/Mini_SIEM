package alert

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"siemtool/config"
)

// withConfig installs a minimal config for tests and restores the previous one.
func withConfig(t *testing.T, attempts, queueSize, minIntervalMS int) {
	t.Helper()
	prev := config.Cfg
	prevSleep := sleep
	config.Cfg = &config.Config{
		Alert: config.AlertCfg{
			MaxAttempts:   attempts,
			QueueSize:     queueSize,
			MinIntervalMS: minIntervalMS,
		},
	}
	sleep = func(time.Duration) {}
	t.Cleanup(func() {
		config.Cfg = prev
		sleep = prevSleep
	})
}

func TestClassifyRetriesTransientErrors(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		retry bool
		wait  time.Duration
	}{
		{
			name:  "flood control",
			err:   &tgbotapi.Error{Code: 429, ResponseParameters: tgbotapi.ResponseParameters{RetryAfter: 7}},
			retry: true,
			wait:  7 * time.Second,
		},
		{
			name:  "flood control without hint",
			err:   &tgbotapi.Error{Code: 429},
			retry: true,
			wait:  time.Second,
		},
		{
			name:  "server error",
			err:   &tgbotapi.Error{Code: 502, Message: "bad gateway"},
			retry: true,
		},
		{
			name:  "bad chat",
			err:   &tgbotapi.Error{Code: 400, Message: "chat not found"},
			retry: false,
		},
		{
			name:  "bot blocked",
			err:   &tgbotapi.Error{Code: 403, Message: "bot was blocked by the user"},
			retry: false,
		},
		{
			name:  "timeout",
			err:   &net.DNSError{Err: "timeout", Name: "api.telegram.org", IsTimeout: true},
			retry: true,
		},
		{
			name:  "bot not ready",
			err:   errBotNotReady,
			retry: true,
		},
		{
			name:  "plain error",
			err:   errors.New("something odd"),
			retry: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			retry, wait := classify(tc.err)
			if retry != tc.retry {
				t.Fatalf("retry = %v, want %v", retry, tc.retry)
			}
			if tc.wait != 0 && wait != tc.wait {
				t.Fatalf("wait = %s, want %s", wait, tc.wait)
			}
		})
	}
}

func TestBackoffGrowsAndCaps(t *testing.T) {
	if got := backoff(1); got != 500*time.Millisecond {
		t.Fatalf("backoff(1) = %s", got)
	}
	if got := backoff(3); got != 2*time.Second {
		t.Fatalf("backoff(3) = %s", got)
	}
	if got := backoff(10); got != 15*time.Second {
		t.Fatalf("backoff(10) = %s, want cap", got)
	}
}

func TestAttemptRetriesThenSucceeds(t *testing.T) {
	withConfig(t, 3, 4, 0)

	calls := 0
	fn := func(string, [][]tgbotapi.InlineKeyboardButton) error {
		calls++
		if calls < 3 {
			return &tgbotapi.Error{Code: 500, Message: "server error"}
		}
		return nil
	}

	if err := attempt(outgoing{text: "hi"}, fn); err != nil {
		t.Fatalf("attempt: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestAttemptStopsOnPermanentError(t *testing.T) {
	withConfig(t, 5, 4, 0)

	calls := 0
	fn := func(string, [][]tgbotapi.InlineKeyboardButton) error {
		calls++
		return &tgbotapi.Error{Code: 400, Message: "chat not found"}
	}

	if err := attempt(outgoing{text: "hi"}, fn); err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on permanent error)", calls)
	}
}

func TestAttemptHonoursRetryAfter(t *testing.T) {
	withConfig(t, 2, 4, 0)

	var waits []time.Duration
	sleep = func(d time.Duration) { waits = append(waits, d) }

	calls := 0
	fn := func(string, [][]tgbotapi.InlineKeyboardButton) error {
		calls++
		return &tgbotapi.Error{Code: 429, ResponseParameters: tgbotapi.ResponseParameters{RetryAfter: 3}}
	}

	_ = attempt(outgoing{text: "hi"}, fn)
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if len(waits) != 1 || waits[0] != 3*time.Second {
		t.Fatalf("waits = %v, want [3s]", waits)
	}
}

func TestEnqueueWithoutInitReturnsError(t *testing.T) {
	prev := workerOn
	workerOn = false
	t.Cleanup(func() { workerOn = prev })

	if err := enqueue(outgoing{text: "x"}); err == nil {
		t.Fatal("expected error when sender is not initialised")
	}
}

func TestEnqueueDeliversThroughWorker(t *testing.T) {
	withConfig(t, 2, 8, 0)

	prevOn, prevQueue, prevSender := workerOn, queue, sender
	t.Cleanup(func() {
		workerOn, queue, sender = prevOn, prevQueue, prevSender
	})

	got := make(chan string, 4)
	startWorker(func(text string, _ [][]tgbotapi.InlineKeyboardButton) error {
		got <- text
		return nil
	})

	if err := SendHTML("hello"); err != nil {
		t.Fatalf("SendHTML: %v", err)
	}
	select {
	case text := <-got:
		if text != "hello" {
			t.Fatalf("delivered %q", text)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("message was not delivered")
	}
}

func TestAttemptHoldsMessageWhileBotNotReady(t *testing.T) {
	withConfig(t, 2, 4, 0)

	calls := 0
	fn := func(string, [][]tgbotapi.InlineKeyboardButton) error {
		calls++
		if calls < 4 {
			return errBotNotReady
		}
		return nil
	}

	if err := attempt(outgoing{text: "hi"}, fn); err != nil {
		t.Fatalf("attempt: %v", err)
	}
	if calls != 4 {
		t.Fatalf("calls = %d, want 4 (bot-not-ready must not consume retries)", calls)
	}
}

func TestDrainWaitsForInFlightMessage(t *testing.T) {
	withConfig(t, 1, 4, 0)

	prevOn, prevQueue, prevSender := workerOn, queue, sender
	prevInFlight := atomic.LoadInt64(&inFlight)
	t.Cleanup(func() {
		workerOn, queue, sender = prevOn, prevQueue, prevSender
		atomic.StoreInt64(&inFlight, prevInFlight)
	})

	started := make(chan struct{})
	release := make(chan struct{})
	startWorker(func(string, [][]tgbotapi.InlineKeyboardButton) error {
		close(started)
		<-release
		return nil
	})

	if err := SendHTML("slow"); err != nil {
		t.Fatalf("SendHTML: %v", err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker never started delivering")
	}

	done := make(chan struct{})
	go func() {
		drain(2 * time.Second)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("drain returned while a message was still being delivered")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not return after delivery finished")
	}
}

func TestStripHTML(t *testing.T) {
	got := stripHTML("<b>Alert</b> from <code>host</code> &amp; more")
	if got != "Alert from host &amp; more" {
		t.Fatalf("stripHTML = %q", got)
	}
}
