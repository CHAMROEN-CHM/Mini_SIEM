package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// minimalYAML is a config that should pass validation untouched.
const minimalYAML = `
telegram:
  token: "123456:AAHsecretvalue"
  chat_id: 42
thresholds:
  cpu_process_pct: 80
  cpu_system_pct: 95
  ram_usage_pct: 90
  disk_usage_pct: 85
  temp_celsius: 85
  scan_interval_sec: 30
  summary_interval_sec: 1800
  suspicious_ports: [4444, 5555]
  port_scan_threshold: 20
  port_scan_window_sec: 10
  traffic_spike_pps: 1000
  dns_long_name_len: 75
  dns_freq_threshold: 30
  dns_freq_window_sec: 10
  dns_alert_cooldown_sec: 300
  brute_force_threshold: 5
  brute_force_window_sec: 60
  shell_decision_timeout_sec: 120
  shell_repeat_threshold: 10
  shell_repeat_window_sec: 60
  hid_burst_threshold: 2
  hid_burst_window_sec: 30
paths:
  log_file: "logs/app.log"
  monitor_log: "logs/monitor.log"
  usb_policy_file: "usb_policy.json"
  auth_log: "/var/log/auth.log"
monitors:
  process: true
`

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadValidConfig(t *testing.T) {
	t.Setenv(EnvToken, "")
	t.Setenv(EnvChatID, "")

	path := writeConfig(t, minimalYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Cfg == nil {
		t.Fatal("Cfg is nil after successful load")
	}
	if Cfg.Telegram.ChatID != 42 {
		t.Fatalf("chat_id = %d", Cfg.Telegram.ChatID)
	}
	if !SuspiciousPortSet[4444] {
		t.Fatal("SuspiciousPortSet missing 4444")
	}
	// Defaults applied when sections are omitted.
	if Cfg.Logging.MaxMB <= 0 || Cfg.Logging.Keep <= 0 {
		t.Fatalf("logging defaults not applied: %+v", Cfg.Logging)
	}
	if Cfg.Alert.MaxAttempts <= 0 || Cfg.Alert.QueueSize <= 0 {
		t.Fatalf("alert defaults not applied: %+v", Cfg.Alert)
	}
	if Cfg.Logging.ArchiveDir != filepath.Join("logs", "archive") {
		t.Fatalf("archive_dir default = %q", Cfg.Logging.ArchiveDir)
	}
	if Cfg.Logging.ArchiveKeepDays != 30 || Cfg.Logging.ArchiveMaxMB != 512 {
		t.Fatalf("archive defaults not applied: %+v", Cfg.Logging)
	}
}

func TestLoadReportsAllProblems(t *testing.T) {
	t.Setenv(EnvToken, "")
	t.Setenv(EnvChatID, "")

	path := writeConfig(t, `
telegram:
  token: ""
  chat_id: 0
thresholds:
  cpu_process_pct: 150
  cpu_system_pct: 95
  ram_usage_pct: 90
  disk_usage_pct: 85
  temp_celsius: 0
  port_scan_threshold: 20
  port_scan_window_sec: 10
  traffic_spike_pps: 1000
  dns_long_name_len: 75
  dns_freq_threshold: 30
  dns_freq_window_sec: 10
  dns_alert_cooldown_sec: 300
  brute_force_threshold: 5
  brute_force_window_sec: 60
  shell_decision_timeout_sec: 120
  shell_repeat_threshold: 10
  shell_repeat_window_sec: 60
  hid_burst_threshold: 2
  hid_burst_window_sec: 30
  suspicious_ports: [0, 70000]
`)
	err := Load(path)
	if err == nil {
		t.Fatal("expected validation error")
	}
	msg := err.Error()
	for _, want := range []string{
		"telegram.token is empty",
		"telegram.chat_id is unset",
		"cpu_process_pct must be between 0 and 100",
		"temp_celsius must be positive",
		"invalid port 0",
		"invalid port 70000",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error message missing %q\nfull: %s", want, msg)
		}
	}
	if Cfg != nil {
		t.Fatal("Cfg must stay nil after a failed load")
	}
}

func TestEnvOverridesTokenAndChatID(t *testing.T) {
	t.Setenv(EnvToken, "999:envsecret")
	t.Setenv(EnvChatID, "1234")

	path := writeConfig(t, strings.Replace(minimalYAML,
		`token: "123456:AAHsecretvalue"
  chat_id: 42`,
		`token: "file:token"
  chat_id: 1`, 1))

	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Cfg.Telegram.Token != "999:envsecret" {
		t.Fatalf("token = %q", Cfg.Telegram.Token)
	}
	if Cfg.Telegram.ChatID != 1234 {
		t.Fatalf("chat_id = %d", Cfg.Telegram.ChatID)
	}
	if !Cfg.Telegram.TokenFromEnv {
		t.Fatal("TokenFromEnv not set")
	}
	if src := Cfg.SecretSource(); !strings.Contains(src, EnvToken) {
		t.Fatalf("SecretSource = %q", src)
	}
}

func TestEnvChatIDInvalidFallsBackToValidation(t *testing.T) {
	t.Setenv(EnvToken, "")
	t.Setenv(EnvChatID, "not-a-number")

	path := writeConfig(t, minimalYAML)
	err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "chat_id is unset") {
		t.Fatalf("expected chat_id validation error, got %v", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("expected read error, got %v", err)
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	path := writeConfig(t, "telegram: [this is: not valid")
	err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "parse config") {
		t.Fatalf("expected parse error, got %v", err)
	}
}

// unsetEnv removes key for the duration of the test and restores it afterwards.
func unsetEnv(t *testing.T, key string) {
	t.Helper()
	prev, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if ok {
			os.Setenv(key, prev)
		} else {
			os.Unsetenv(key)
		}
	})
}

func TestLoadDotEnvSuppliesCredentials(t *testing.T) {
	unsetEnv(t, EnvToken)
	unsetEnv(t, EnvChatID)

	dir := t.TempDir()
	env := "# Telegram credentials\n" +
		"export SIEM_TELEGRAM_TOKEN=\"111:dotenvsecret\"\n" +
		"SIEM_TELEGRAM_CHAT_ID=777\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(minimalYAML,
		`token: "123456:AAHsecretvalue"
  chat_id: 42`,
		`token: ""
  chat_id: 0`, 1)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Cfg.Telegram.Token != "111:dotenvsecret" {
		t.Fatalf("token = %q", Cfg.Telegram.Token)
	}
	if Cfg.Telegram.ChatID != 777 {
		t.Fatalf("chat_id = %d", Cfg.Telegram.ChatID)
	}
	if !Cfg.Telegram.TokenFromEnv {
		t.Fatal("TokenFromEnv not set for .env-sourced token")
	}
}

func TestRealEnvOverridesDotEnv(t *testing.T) {
	unsetEnv(t, EnvChatID)
	t.Setenv(EnvToken, "999:realenv")

	dir := t.TempDir()
	env := "SIEM_TELEGRAM_TOKEN=111:dotenvsecret\nSIEM_TELEGRAM_CHAT_ID=888\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Cfg.Telegram.Token != "999:realenv" {
		t.Fatalf("token = %q, real env should win over .env", Cfg.Telegram.Token)
	}
	if Cfg.Telegram.ChatID != 888 {
		t.Fatalf("chat_id = %d, want value from .env", Cfg.Telegram.ChatID)
	}
}

func TestFallbackToLogDefaultsTrueAndCanBeDisabled(t *testing.T) {
	t.Setenv(EnvToken, "")
	t.Setenv(EnvChatID, "")

	path := writeConfig(t, minimalYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !Cfg.Alert.FallbackEnabled() {
		t.Fatal("fallback_to_log should default to true")
	}

	path = writeConfig(t, minimalYAML+"\nalert:\n  fallback_to_log: false\n")
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Cfg.Alert.FallbackEnabled() {
		t.Fatal("fallback_to_log: false was ignored")
	}
}

func TestRedactedToken(t *testing.T) {
	cases := map[string]string{
		"123456:AAHsecretvalue": "123456:****alue",
		"noseparator":           "****",
		"1:ab":                  "1:****",
	}
	for in, want := range cases {
		if got := RedactedToken(in); got != want {
			t.Errorf("RedactedToken(%q) = %q, want %q", in, got, want)
		}
	}
	if strings.Contains(RedactedToken("123456:AAHsecretvalue"), "AAHsecret") {
		t.Error("redacted token leaks the secret")
	}
}
