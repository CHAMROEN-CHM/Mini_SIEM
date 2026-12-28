package monitors

import (
	"path/filepath"
	"testing"

	"siemtool/config"
	"siemtool/internal/events"
)

func TestExtractSSHUser(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantUser string
		wantIP   string
	}{
		{
			name:     "accepted password",
			line:     "Dec  1 10:00:00 host sshd[1234]: Accepted password for matt from 192.168.1.5 port 51234 ssh2",
			wantUser: "matt",
			wantIP:   "192.168.1.5",
		},
		{
			name:     "accepted publickey",
			line:     "Dec  1 10:00:00 host sshd[1234]: Accepted publickey for deploy from 10.0.0.9 port 22 ssh2",
			wantUser: "deploy",
			wantIP:   "10.0.0.9",
		},
		{
			name:     "failed password",
			line:     "Dec  1 10:00:00 host sshd[1234]: Failed password for root from 203.0.113.7 port 40000 ssh2",
			wantUser: "root",
			wantIP:   "203.0.113.7",
		},
		{
			name:     "invalid user",
			line:     "Dec  1 10:00:00 host sshd[1234]: Invalid user admin from 198.51.100.2 port 33333",
			wantUser: "admin",
			wantIP:   "198.51.100.2",
		},
		{
			name:     "no fields",
			line:     "Dec  1 10:00:00 host sshd[1234]: Connection closed by authenticating user",
			wantUser: "",
			wantIP:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, ip := extractSSHUser(tc.line)
			if user != tc.wantUser {
				t.Errorf("user = %q, want %q", user, tc.wantUser)
			}
			if ip != tc.wantIP {
				t.Errorf("ip = %q, want %q", ip, tc.wantIP)
			}
		})
	}
}

func TestParseLineDetectsSudoCommand(t *testing.T) {
	prev := config.Cfg
	config.Cfg = &config.Config{
		Paths:   config.PathsCfg{MonitorLog: filepath.Join(t.TempDir(), "monitor.log")},
		Logging: config.LoggingCfg{MaxMB: 1, Keep: 1},
	}
	t.Cleanup(func() { config.Cfg = prev })

	q := events.NewQueue(10)
	t.Cleanup(func() { q.Close() })

	m := &SSHMonitor{eq: q}
	m.parseLine("Dec  1 10:00:00 host sudo:     matt : TTY=pts/0 ; PWD=/home/matt ; USER=root ; COMMAND=/usr/bin/apt update")

	recent := m.eq.Recent()
	if len(recent) != 1 {
		t.Fatalf("recorded %d events, want 1", len(recent))
	}
	if recent[0].EventType != "SUDO_COMMAND" {
		t.Fatalf("event type = %q, want SUDO_COMMAND", recent[0].EventType)
	}
	if got := recent[0].Data["username"]; got != "matt" {
		t.Errorf("username = %v, want matt", got)
	}
	if got := recent[0].Data["command"]; got != "/usr/bin/apt update" {
		t.Errorf("command = %v, want /usr/bin/apt update", got)
	}
}

func TestExtractAuthMethod(t *testing.T) {
	if got := extractAuthMethod("Accepted publickey for x from 1.2.3.4"); got != "publickey" {
		t.Errorf("publickey method = %q", got)
	}
	if got := extractAuthMethod("Accepted password for x from 1.2.3.4"); got != "password" {
		t.Errorf("password method = %q", got)
	}
}

func TestExtractSudo(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		wantU   string
		wantCmd string
	}{
		{
			name:    "single token command",
			line:    "Dec  1 10:00:00 host sudo:     matt : TTY=pts/0 ; PWD=/home/matt ; USER=root ; COMMAND=/usr/bin/apt update",
			wantU:   "matt",
			wantCmd: "/usr/bin/apt update",
		},
		{
			name:    "no command field",
			line:    "Dec  1 10:00:00 host sudo: pam_unix(sudo:session): session opened for user root",
			wantU:   "",
			wantCmd: "",
		},
		{
			name:    "multi word command",
			line:    "Dec  1 10:00:00 host sudo:  deploy : COMMAND=/bin/systemctl restart nginx",
			wantU:   "deploy",
			wantCmd: "/bin/systemctl restart nginx",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, cmd := extractSudo(tc.line)
			if u != tc.wantU {
				t.Errorf("user = %q, want %q", u, tc.wantU)
			}
			if cmd != tc.wantCmd {
				t.Errorf("cmd = %q, want %q", cmd, tc.wantCmd)
			}
		})
	}
}
