package alert

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"siemtool/config"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
)

var (
	// botPtr holds the connected bot once Telegram is reachable.
	botPtr atomic.Pointer[tgbotapi.BotAPI]

	// errBotNotReady is returned by sendNow while the bot is still connecting.
	// The delivery worker holds messages that hit this error instead of
	// consuming retry attempts.
	errBotNotReady = errors.New("telegram: bot not initialised yet")

	// botRetryInterval is how long to wait between connection attempts.
	// It is a variable so tests can shorten it.
	botRetryInterval = 15 * time.Second
)

// Init starts the delivery worker and connects to Telegram in the background.
// Startup never blocks on Telegram and never exits on failure: if the machine
// boots offline, the SIEM starts monitoring immediately, alerts are queued, and
// the bot keeps retrying until the API becomes reachable.
func Init() {
	// Start the worker first so alerts raised before the bot is ready are
	// queued instead of being dropped.
	startWorker(sendNow)

	go func() {
		for {
			if err := connectBot(); err == nil {
				return
			} else {
				log.Printf("telegram: cannot init bot (%v) — running offline, retrying in %s",
					err, botRetryInterval)
			}
			time.Sleep(botRetryInterval)
		}
	}()
}

// connectBot performs the getMe handshake and publishes the bot instance.
func connectBot() error {
	b, err := tgbotapi.NewBotAPI(config.Cfg.Telegram.Token)
	if err != nil {
		return err
	}
	botPtr.Store(b)
	log.Printf("telegram: authorised as @%s (token from %s)",
		b.Self.UserName, config.Cfg.SecretSource())
	return nil
}

// Bot returns the underlying bot instance, or nil while Telegram is still
// unreachable (needed by the command handler for polling).
func Bot() *tgbotapi.BotAPI { return botPtr.Load() }

// sendNow performs a single raw API call. Retries are handled by the queue
// worker in delivery.go, so this must stay a thin wrapper.
func sendNow(text string, rows [][]tgbotapi.InlineKeyboardButton) error {
	b := Bot()
	if b == nil {
		return errBotNotReady
	}
	msg := tgbotapi.NewMessage(config.Cfg.Telegram.ChatID, text)
	msg.ParseMode = "HTML"
	msg.DisableWebPagePreview = true
	if len(rows) > 0 {
		msg.ReplyMarkup = tgbotapi.NewInlineKeyboardMarkup(rows...)
	}
	_, err := b.Send(msg)
	return err
}

// SendHTML queues an HTML-formatted message for delivery to the configured
// chat. It returns immediately; callers no longer need their own goroutine.
func SendHTML(text string) error {
	return enqueue(outgoing{text: text})
}

// SendWithButtons queues a message with inline keyboard buttons.
func SendWithButtons(text string, rows [][]tgbotapi.InlineKeyboardButton) error {
	return enqueue(outgoing{text: text, rows: rows})
}

// Flush waits up to timeout for queued messages to be delivered. Call before
// exiting so a shutdown notice is not lost.
func Flush(timeout time.Duration) { drain(timeout) }

// FormatAlert builds a standard HTML alert block from a map of fields.
func FormatAlert(title, severity string, fields map[string]interface{}) string {
	icon := severityIcon(severity)
	ts := time.Now().Format("2006-01-02 15:04:05")
	s := fmt.Sprintf(
		"%s <b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n🕐 <b>Time</b> : <code>%s</code>\n💻 <b>Host</b> : <code>%s</code>\n━━━━━━━━━━━━━━━━━━━━\n",
		icon, title, ts, config.Hostname,
	)
	for k, v := range fields {
		s += fmt.Sprintf("• <b>%s</b> : <code>%v</code>\n", prettyKey(k), v)
	}
	return s
}

func severityIcon(s string) string {
	switch s {
	case "low":
		return "🟡"
	case "medium":
		return "🟠"
	case "high":
		return "🔴"
	case "critical":
		return "🚨"
	default:
		return "⚠️"
	}
}

func prettyKey(k string) string {
	out := ""
	for i, c := range k {
		if c == '_' {
			out += " "
		} else if i == 0 {
			out += string(c - 32)
		} else {
			out += string(c)
		}
	}
	return out
}

func getUptime() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "unknown"
	}
	var total float64
	fmt.Sscanf(strings.Fields(string(data))[0], "%f", &total)
	h := int(total) / 3600
	m := (int(total) % 3600) / 60
	return fmt.Sprintf("%dh %dm", h, m)
}

// SendStartup fires a nicely formatted startup alert.
func SendStartup(monitors []string) {
	ifName, ip := config.PrimaryInterface()
	lines := fmt.Sprintf(
		"🛡️ <b>SIEM MONITOR ONLINE</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"🕐 <b>Time</b>   : <code>%s</code>\n"+
			"💻 <b>Host</b>   : <code>%s</code>\n"+
			"🌐 <b>IP</b>     : <code>%s</code>\n"+
			"📡 <b>NIC</b>    : <code>%s</code>\n"+
			"⏱ <b>Uptime</b> : <code>%s</code>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━\n",
		time.Now().Format("2006-01-02 15:04:05"),
		config.Hostname, ip, ifName, getUptime(),
	)
	for _, m := range monitors {
		lines += fmt.Sprintf("✅ %s : ON\n", m)
	}
	lines += "━━━━━━━━━━━━━━━━━━━━━━━━"
	if err := SendHTML(lines); err != nil {
		log.Printf("telegram: startup alert failed: %v", err)
	}
}

// SendShutdown fires a nicely formatted shutdown alert.
func SendShutdown(monitors []string) {
	ifName, ip := config.PrimaryInterface()
	lines := fmt.Sprintf(
		"🔴 <b>SIEM MONITOR OFFLINE</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"🕐 <b>Time</b>  : <code>%s</code>\n"+
			"💻 <b>Host</b>  : <code>%s</code>\n"+
			"🌐 <b>IP</b>    : <code>%s</code>\n"+
			"📡 <b>NIC</b>   : <code>%s</code>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━\n",
		time.Now().Format("2006-01-02 15:04:05"),
		config.Hostname, ip, ifName,
	)
	for _, m := range monitors {
		lines += fmt.Sprintf("❌ %s : OFF\n", m)
	}
	lines += "━━━━━━━━━━━━━━━━━━━━━━━━\n"
	SendHTML(lines)
}
