package config

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// YAML schema
// ---------------------------------------------------------------------------

type Config struct {
	Telegram   TelegramCfg  `yaml:"telegram"`
	Thresholds ThresholdCfg `yaml:"thresholds"`
	Paths      PathsCfg     `yaml:"paths"`
	Monitors   MonitorsCfg  `yaml:"monitors"`
	Known      KnownCfg     `yaml:"known"`
	Logging    LoggingCfg   `yaml:"logging"`
	Alert      AlertCfg     `yaml:"alert"`
}

type TelegramCfg struct {
	Token  string `yaml:"token"`
	ChatID int64  `yaml:"chat_id"`

	// TokenFromEnv records that the token was supplied via SIEM_TELEGRAM_TOKEN
	// rather than the config file, so startup logs can say so.
	TokenFromEnv bool `yaml:"-"`
}

type ThresholdCfg struct {
	CPUProcessPct      float64 `yaml:"cpu_process_pct"`      // single process CPU % alert
	CPUSystemPct       float64 `yaml:"cpu_system_pct"`       // whole system CPU % alert
	RAMUsagePct        float64 `yaml:"ram_usage_pct"`        // system RAM % alert
	DiskUsagePct       float64 `yaml:"disk_usage_pct"`       // disk % alert
	TempCelsius        float64 `yaml:"temp_celsius"`         // CPU temp alert
	ScanIntervalSec    int     `yaml:"scan_interval_sec"`    // main poll interval
	SummaryIntervalSec int     `yaml:"summary_interval_sec"` // network/app summary
	SuspiciousPorts    []int   `yaml:"suspicious_ports"`
	// Advanced network
	PortScanThreshold int `yaml:"port_scan_threshold"`
	PortScanWindowSec int `yaml:"port_scan_window_sec"`
	TrafficSpikesPPS  int `yaml:"traffic_spike_pps"`
	DNSLongNameLen    int `yaml:"dns_long_name_len"`
	DNSFreqThreshold  int `yaml:"dns_freq_threshold"`
	DNSFreqWindowSec  int `yaml:"dns_freq_window_sec"`
	DNSAlertCooldown  int `yaml:"dns_alert_cooldown_sec"`
	// Brute force
	BruteForceThreshold int `yaml:"brute_force_threshold"`
	BruteForceWindowSec int `yaml:"brute_force_window_sec"`
	// Shell
	ShellDecisionTimeoutSec int `yaml:"shell_decision_timeout_sec"`
	ShellRepeatThreshold    int `yaml:"shell_repeat_threshold"`
	ShellRepeatWindowSec    int `yaml:"shell_repeat_window_sec"`
	// HID
	HIDBurstThreshold int `yaml:"hid_burst_threshold"`
	HIDBurstWindowSec int `yaml:"hid_burst_window_sec"`
}

type PathsCfg struct {
	LogFile    string `yaml:"log_file"`
	MonitorLog string `yaml:"monitor_log"`
	USBPolicy  string `yaml:"usb_policy_file"`
	AuthLog    string `yaml:"auth_log"`
}

type MonitorsCfg struct {
	Process         bool `yaml:"process"`
	Network         bool `yaml:"network"`
	NetworkAdvanced bool `yaml:"network_advanced"`
	USB             bool `yaml:"usb"`
	Shell           bool `yaml:"shell"`
	App             bool `yaml:"app"`
	Disk            bool `yaml:"disk"`
	Temperature     bool `yaml:"temperature"`
	SSH             bool `yaml:"ssh"`
	Power           bool `yaml:"power"`
}

type KnownCfg struct {
	Processes []string `yaml:"processes"` // safe process names (no alert)
}

// LoggingCfg controls size-based rotation of the app log and the JSONL
// monitor log.
type LoggingCfg struct {
	MaxMB int `yaml:"max_mb"` // rotate a log file once it exceeds this size
	Keep  int `yaml:"keep"`   // number of rotated generations to retain

	// monitor.log is the security event log, so its oldest generation is
	// gzip-compressed into ArchiveDir instead of being deleted. Archives are
	// pruned by age and by a hard size cap so disk usage stays bounded.
	ArchiveDir      string `yaml:"archive_dir"`       // default: "archive" next to monitor_log
	ArchiveKeepDays int    `yaml:"archive_keep_days"` // default 30
	ArchiveMaxMB    int    `yaml:"archive_max_mb"`    // default 512
}

// AlertCfg controls Telegram delivery retries.
type AlertCfg struct {
	MaxAttempts   int   `yaml:"max_attempts"`    // total send attempts per message
	QueueSize     int   `yaml:"queue_size"`      // pending messages buffered
	MinIntervalMS int   `yaml:"min_interval_ms"` // minimum gap between sends
	FallbackToLog *bool `yaml:"fallback_to_log"` // write undeliverable alerts to app.log (default true)
}

// FallbackEnabled reports whether undeliverable alerts should be written to
// the application log. It defaults to true when the option is omitted, and an
// explicit `fallback_to_log: false` turns it off.
func (a AlertCfg) FallbackEnabled() bool {
	return a.FallbackToLog == nil || *a.FallbackToLog
}

// ---------------------------------------------------------------------------
// Global singleton
// ---------------------------------------------------------------------------

var Cfg *Config

// Hostname of this machine
var Hostname string

// SuspiciousPortSet is a fast-lookup set built from Cfg.Thresholds.SuspiciousPorts
var SuspiciousPortSet map[int]bool

// KnownProcessSet is a fast-lookup set built from Cfg.Known.Processes
var KnownProcessSet map[string]bool

// Environment variables that override secrets in the config file.
const (
	EnvToken  = "SIEM_TELEGRAM_TOKEN"
	EnvChatID = "SIEM_TELEGRAM_CHAT_ID"
)

// LoadEnvFile reads simple KEY=VALUE pairs from path into the process
// environment. Blank lines and lines starting with '#' are ignored, an optional
// leading "export " is stripped, and matching single or double quotes around a
// value are removed. Variables that are already present in the environment are
// left untouched, so real environment variables win over .env entries. A
// missing file is not an error.
func LoadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !ok || key == "" {
			return fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, val); err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

// Load reads, applies environment overrides, validates, and installs the
// configuration. Every problem it finds is reported as a joined error and, on
// failure, Cfg is left nil so callers cannot proceed with a partial config.
//
// Telegram credentials are read from the environment, which is populated from
// a .env file next to the config file (if present) without overriding
// variables that are already set. Values in config.yaml remain a fallback.
func Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		Cfg = nil
		return fmt.Errorf("read config %s: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		Cfg = nil
		return fmt.Errorf("parse config %s: %w", path, err)
	}

	// Pick up credentials from .env next to the config file. Existing
	// environment variables (e.g. exported in the shell or by systemd) win.
	if err := LoadEnvFile(filepath.Join(filepath.Dir(path), ".env")); err != nil {
		log.Printf("config: warning: %v", err)
	}

	c.applyEnvOverrides()
	c.applyDefaults()

	if err := c.validate(); err != nil {
		// Never leave a half-valid configuration installed.
		Cfg = nil
		return fmt.Errorf("invalid config %s:\n%w", path, err)
	}

	Cfg = &c
	Hostname, _ = os.Hostname()
	buildSets(&c)
	return nil
}

// applyEnvOverrides lets secrets live in the environment instead of the file.
// The config file is still supported as a fallback for existing installs.
func (c *Config) applyEnvOverrides() {
	if v := strings.TrimSpace(os.Getenv(EnvToken)); v != "" {
		c.Telegram.Token = v
		c.Telegram.TokenFromEnv = true
	}
	if v := strings.TrimSpace(os.Getenv(EnvChatID)); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			c.Telegram.ChatID = id
		} else {
			// Validation reports the unusable value.
			c.Telegram.ChatID = 0
			log.Printf("config: %s=%q is not a valid chat ID", EnvChatID, v)
		}
	}
}

// applyDefaults fills in values that have safe, documented defaults so a
// missing section does not silently disable a feature.
func (c *Config) applyDefaults() {
	if c.Paths.LogFile == "" {
		c.Paths.LogFile = "logs/app.log"
	}
	if c.Paths.MonitorLog == "" {
		c.Paths.MonitorLog = "logs/monitor.log"
	}
	if c.Paths.USBPolicy == "" {
		c.Paths.USBPolicy = "usb_policy.json"
	}
	if c.Paths.AuthLog == "" {
		c.Paths.AuthLog = "/var/log/auth.log"
	}
	if c.Thresholds.ScanIntervalSec <= 0 {
		c.Thresholds.ScanIntervalSec = 30
	}
	if c.Thresholds.SummaryIntervalSec <= 0 {
		c.Thresholds.SummaryIntervalSec = 1800
	}
	if c.Logging.MaxMB <= 0 {
		c.Logging.MaxMB = 20
	}
	if c.Logging.Keep <= 0 {
		c.Logging.Keep = 5
	}
	if c.Logging.ArchiveDir == "" {
		c.Logging.ArchiveDir = filepath.Join(filepath.Dir(c.Paths.MonitorLog), "archive")
	}
	if c.Logging.ArchiveKeepDays <= 0 {
		c.Logging.ArchiveKeepDays = 30
	}
	if c.Logging.ArchiveMaxMB <= 0 {
		c.Logging.ArchiveMaxMB = 512
	}
	if c.Alert.MaxAttempts <= 0 {
		c.Alert.MaxAttempts = 5
	}
	if c.Alert.QueueSize <= 0 {
		c.Alert.QueueSize = 64
	}
	if c.Alert.MinIntervalMS < 0 {
		c.Alert.MinIntervalMS = 0
	}
	if c.Alert.FallbackToLog == nil {
		// Enabled by default; set fallback_to_log: false in YAML to opt out.
		enabled := true
		c.Alert.FallbackToLog = &enabled
	}
}

// validate collects every semantic problem instead of stopping at the first,
// so one run tells the operator everything that needs fixing.
func (c *Config) validate() error {
	var problems []error
	add := func(format string, args ...interface{}) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if strings.TrimSpace(c.Telegram.Token) == "" {
		add("telegram.token is empty (set %s in .env or the environment)", EnvToken)
	} else if strings.Contains(c.Telegram.Token, "REPLACE_WITH") {
		add("telegram.token is still the placeholder from .env.example / config.example.yaml")
	} else if !strings.Contains(c.Telegram.Token, ":") {
		add("telegram.token does not look like a bot token (expected <id>:<secret>)")
	}
	if c.Telegram.ChatID == 0 {
		add("telegram.chat_id is unset (message @userinfobot for your ID, or set %s in .env)", EnvChatID)
	}

	if c.Thresholds.CPUProcessPct < 0 || c.Thresholds.CPUProcessPct > 100 {
		add("thresholds.cpu_process_pct must be between 0 and 100, got %v", c.Thresholds.CPUProcessPct)
	}
	if c.Thresholds.CPUSystemPct < 0 || c.Thresholds.CPUSystemPct > 100 {
		add("thresholds.cpu_system_pct must be between 0 and 100, got %v", c.Thresholds.CPUSystemPct)
	}
	if c.Thresholds.RAMUsagePct < 0 || c.Thresholds.RAMUsagePct > 100 {
		add("thresholds.ram_usage_pct must be between 0 and 100, got %v", c.Thresholds.RAMUsagePct)
	}
	if c.Thresholds.DiskUsagePct < 0 || c.Thresholds.DiskUsagePct > 100 {
		add("thresholds.disk_usage_pct must be between 0 and 100, got %v", c.Thresholds.DiskUsagePct)
	}
	if c.Thresholds.TempCelsius <= 0 {
		add("thresholds.temp_celsius must be positive, got %v", c.Thresholds.TempCelsius)
	}

	for name, v := range map[string]int{
		"thresholds.port_scan_threshold":        c.Thresholds.PortScanThreshold,
		"thresholds.port_scan_window_sec":       c.Thresholds.PortScanWindowSec,
		"thresholds.traffic_spike_pps":          c.Thresholds.TrafficSpikesPPS,
		"thresholds.dns_long_name_len":          c.Thresholds.DNSLongNameLen,
		"thresholds.dns_freq_threshold":         c.Thresholds.DNSFreqThreshold,
		"thresholds.dns_freq_window_sec":        c.Thresholds.DNSFreqWindowSec,
		"thresholds.dns_alert_cooldown_sec":     c.Thresholds.DNSAlertCooldown,
		"thresholds.brute_force_threshold":      c.Thresholds.BruteForceThreshold,
		"thresholds.brute_force_window_sec":     c.Thresholds.BruteForceWindowSec,
		"thresholds.shell_decision_timeout_sec": c.Thresholds.ShellDecisionTimeoutSec,
		"thresholds.shell_repeat_threshold":     c.Thresholds.ShellRepeatThreshold,
		"thresholds.shell_repeat_window_sec":    c.Thresholds.ShellRepeatWindowSec,
		"thresholds.hid_burst_threshold":        c.Thresholds.HIDBurstThreshold,
		"thresholds.hid_burst_window_sec":       c.Thresholds.HIDBurstWindowSec,
	} {
		if v <= 0 {
			add("%s must be positive, got %d", name, v)
		}
	}

	for _, p := range c.Thresholds.SuspiciousPorts {
		if p < 1 || p > 65535 {
			add("thresholds.suspicious_ports contains invalid port %d", p)
		}
	}

	if c.Logging.MaxMB <= 0 {
		add("logging.max_mb must be positive, got %d", c.Logging.MaxMB)
	}
	if c.Logging.Keep <= 0 {
		add("logging.keep must be positive, got %d", c.Logging.Keep)
	}
	if c.Alert.MaxAttempts <= 0 {
		add("alert.max_attempts must be positive, got %d", c.Alert.MaxAttempts)
	}
	if c.Alert.QueueSize <= 0 {
		add("alert.queue_size must be positive, got %d", c.Alert.QueueSize)
	}

	return errors.Join(problems...)
}

func buildSets(c *Config) {
	SuspiciousPortSet = make(map[int]bool, len(c.Thresholds.SuspiciousPorts))
	for _, p := range c.Thresholds.SuspiciousPorts {
		SuspiciousPortSet[p] = true
	}
	KnownProcessSet = make(map[string]bool, len(c.Known.Processes))
	for _, p := range c.Known.Processes {
		KnownProcessSet[strings.ToLower(p)] = true
	}
}

// SecretSource describes where the Telegram token came from, for startup logs.
func (c *Config) SecretSource() string {
	if c.Telegram.TokenFromEnv {
		return "environment (" + EnvToken + ")"
	}
	return "config file"
}

// PrimaryInterface returns the name and IP of the best non-loopback interface.
func PrimaryInterface() (name, ip string) {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		n := strings.ToLower(iface.Name)
		if strings.Contains(n, "docker") || strings.Contains(n, "veth") ||
			strings.Contains(n, "virbr") || strings.Contains(n, "vbox") {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ipStr string
			switch v := addr.(type) {
			case *net.IPNet:
				ipStr = v.IP.String()
			case *net.IPAddr:
				ipStr = v.IP.String()
			}
			if ipStr == "" || strings.HasPrefix(ipStr, "127.") ||
				strings.HasPrefix(ipStr, "169.254") || strings.Contains(ipStr, ":") {
				continue
			}
			return iface.Name, ipStr
		}
	}
	return "unknown", "unknown"
}

// RedactedToken returns a token safe to print in logs: the bot ID is kept so
// the operator can tell which bot is in use, the secret is masked.
func RedactedToken(tok string) string {
	id, secret, ok := strings.Cut(tok, ":")
	if !ok {
		return "****"
	}
	if len(secret) <= 4 {
		return id + ":****"
	}
	return id + ":****" + secret[len(secret)-4:]
}
