package alert

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"siemtool/config"
)

// outgoing is one queued Telegram message.
type outgoing struct {
	text string
	rows [][]tgbotapi.InlineKeyboardButton
}

// senderFunc performs the actual API call. It is a variable so tests can
// substitute a fake sender.
type senderFunc func(text string, rows [][]tgbotapi.InlineKeyboardButton) error

var (
	queueMu  sync.RWMutex
	queue    chan outgoing
	sender   senderFunc
	workerOn bool

	// inFlight counts messages accepted into the queue that the worker has
	// not finished processing yet (including any retries). drain uses it to
	// distinguish "pulled off the channel" from "actually delivered".
	inFlight int64

	// sleep is injectable so retry tests do not wait in real time.
	sleep = time.Sleep
)

// startWorker launches the single delivery goroutine. One goroutine keeps
// messages ordered and gives us a natural rate limit against Telegram's
// flood control.
func startWorker(fn senderFunc) {
	queueMu.Lock()
	defer queueMu.Unlock()

	if workerOn {
		sender = fn
		return
	}
	queue = make(chan outgoing, config.Cfg.Alert.QueueSize)
	sender = fn
	workerOn = true
	go workerLoop(queue, fn)
}

func workerLoop(q chan outgoing, fn senderFunc) {
	minGap := time.Duration(config.Cfg.Alert.MinIntervalMS) * time.Millisecond
	for out := range q {
		if err := attempt(out, fn); err != nil {
			// attempt already logged the reason; make sure the alert itself is
			// not silently lost when Telegram is unreachable.
			fallbackLog(out, err)
		}
		atomic.AddInt64(&inFlight, -1)
		if minGap > 0 {
			sleep(minGap)
		}
	}
}

// attempt delivers one message, retrying transient failures with exponential
// backoff and honouring Telegram's retry_after hint. Permanent failures
// (bad chat ID, bot blocked, malformed HTML) are returned immediately.
func attempt(out outgoing, fn senderFunc) error {
	if fn == nil {
		return errors.New("alert: no sender configured")
	}
	maxAttempts := config.Cfg.Alert.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var lastErr error
	failed := 0
	for {
		err := fn(out.text, out.rows)
		if err == nil {
			if failed > 0 {
				log.Printf("alert: delivered after %d attempts", failed+1)
			}
			return nil
		}
		lastErr = err

		retry, wait := classify(err)
		if !retry {
			log.Printf("alert: permanent delivery failure: %v", err)
			return err
		}
		if errors.Is(err, errBotNotReady) {
			// Telegram isn't reachable yet (e.g. the machine booted offline).
			// Hold the message until the bot connects without consuming an
			// attempt so queued alerts survive a long outage.
			if wait <= 0 {
				wait = time.Second
			}
			sleep(wait)
			continue
		}
		failed++
		if failed >= maxAttempts {
			break
		}
		if wait <= 0 {
			wait = backoff(failed)
		}
		log.Printf("alert: send attempt %d/%d failed (%v), retrying in %s", failed, maxAttempts, err, wait)
		sleep(wait)
	}
	return fmt.Errorf("alert: giving up after %d attempts: %w", maxAttempts, lastErr)
}

// backoff returns 500ms * 2^(n-1), capped at 15s.
func backoff(attempt int) time.Duration {
	d := 500 * time.Millisecond
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= 15*time.Second {
			return 15 * time.Second
		}
	}
	return d
}

// classify decides whether an error is worth retrying and how long to wait.
func classify(err error) (retry bool, wait time.Duration) {
	if errors.Is(err, errBotNotReady) {
		return true, time.Second
	}
	var apiErr *tgbotapi.Error
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.Code == 429:
			// Flood control: wait exactly as long as Telegram asks.
			w := time.Duration(apiErr.RetryAfter) * time.Second
			if w <= 0 {
				w = time.Second
			}
			return true, w
		case apiErr.Code >= 500:
			return true, 0
		default:
			// 400/401/403/404 — bad token, bad chat, blocked bot, bad markup.
			return false, 0
		}
	}

	// Transport-level problems are worth another try.
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true, 0
	}
	msg := err.Error()
	if strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "TLS handshake") ||
		strings.Contains(msg, "no such host") {
		return true, 0
	}
	return false, 0
}

// enqueue hands a message to the worker without blocking. When the queue is
// full the alert is written to the application log instead of being dropped.
func enqueue(out outgoing) error {
	queueMu.RLock()
	q, fn, on := queue, sender, workerOn
	queueMu.RUnlock()

	if !on || q == nil || fn == nil {
		return errors.New("alert: sender not initialised")
	}
	// Count before handing the message over so drain can never observe an
	// empty channel while a message is still on its way through the worker.
	atomic.AddInt64(&inFlight, 1)
	select {
	case q <- out:
		return nil
	default:
		atomic.AddInt64(&inFlight, -1)
		err := errors.New("alert: delivery queue full")
		fallbackLog(out, err)
		return err
	}
}

// fallbackLog writes a message that could not be delivered to the app log so
// the operator can still see it via journalctl/app.log.
func fallbackLog(out outgoing, cause error) {
	if config.Cfg != nil && !config.Cfg.Alert.FallbackEnabled() {
		return
	}
	log.Printf("alert: UNDELIVERED (%v): %s", cause, stripHTML(out.text))
}

// stripHTML is a rough tag remover so the log line stays readable.
func stripHTML(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// drain waits until every queued message has been processed (delivered or
// given up on), not merely until the worker has pulled it off the channel.
// Used on shutdown so the offline notice gets a chance to leave the machine.
func drain(timeout time.Duration) {
	queueMu.RLock()
	q := queue
	queueMu.RUnlock()
	if q == nil {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if len(q) == 0 && atomic.LoadInt64(&inFlight) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}
