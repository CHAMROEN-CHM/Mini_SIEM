# SIEMTool-Go 🛡️

A lightweight Linux Security Information & Event Monitor written in Go.
Monitors your laptop in real time and sends alerts + remote control via a
Telegram bot.

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Setup](#setup)
  - [Step 1 — Create your Telegram bot](#step-1--create-your-telegram-bot)
  - [Step 2 — Install SIEMTool-Go](#step-2--install-siemtool-go)
  - [Step 3 — Verify it works](#step-3--verify-it-works)
- [Configuration](#configuration)
  - [Secrets (.env)](#secrets-env)
  - [Monitors and thresholds](#monitors-and-thresholds)
  - [Log rotation and archiving](#log-rotation-and-archiving)
  - [Config validation](#config-validation)
- [Systemd service management](#systemd-service-management)
- [Updating](#updating)
- [Uninstalling](#uninstalling)
- [Telegram Bot Commands](#telegram-bot-commands)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [Project Structure](#project-structure)
- [Notes](#notes)

---

## Features

| Monitor | What it does |
|---|---|
| 🔍 Process Monitor | Detects new/unknown processes and high CPU usage |
| 🌐 Network Monitor | Alerts on suspicious ports and sends 30-min traffic summary |
| 🔬 Advanced Network | Detects port scans, DNS anomalies, traffic spikes (needs root) |
| 🐚 Shell Monitor | Intercepts bash/sh/zsh launches — sends Allow/Block buttons |
| 🔌 USB Monitor | Alerts on USB plug events + BadUSB/HID keyboard detection |
| 📱 App Monitor | Tracks active window usage every 30 minutes |
| 💾 Disk Monitor | Alerts when any disk partition is almost full |
| 🌡️ Temperature Monitor | Alerts when CPU overheats |
| 🔐 SSH Monitor | Alerts on SSH logins, failed attempts, and sudo commands |
| ⚡ Power Monitor | Sends alert when laptop turns on, sleeps, or resumes |
| 🧠 Brute Force Detection | Correlates failed SSH logins to detect brute force attacks |
| 💣 Shell Repeat Detection | Escalates if shell is launched too many times in short window |
| 📡 HID Burst Detection | Detects multiple keyboard devices plugged in rapidly (BadUSB) |

---

## Requirements

- **Linux** (Debian/Ubuntu instructions below; RHEL/Fedora/Arch work with
  equivalent packages)
- **Root access** (`sudo`) — needed for packet capture, USB blocking, iptables
  and writing to `/opt/siemtool`
- **A Telegram bot** and your personal Telegram user/chat ID (Step 1)
- **Go 1.22 or newer**
- System packages:

| Package | Why |
|---|---|
| `golang-go` | To compile the Go source code |
| `libpcap-dev` | For advanced network packet capture |
| `xdotool` | For app usage tracking (active window detection) |
| `wmctrl` | Fallback for active window detection |
| `udev` | USB device events (usually already installed) |

Install them on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y golang-go libpcap-dev xdotool wmctrl udev
```

> The SSH monitor reads `/var/log/auth.log` on Debian/Ubuntu. On RHEL/Fedora/Arch
> change `paths.auth_log` in `config.yaml` to `/var/log/secure`.

---

## Setup

### Step 1 — Create your Telegram bot

1. Open Telegram and start a chat with **[@BotFather](https://t.me/BotFather)**.
2. Send `/newbot`, choose a name and username. BotFather replies with a token
   that looks like `123456789:AAH...` — this is **`SIEM_TELEGRAM_TOKEN`**.
3. Press **Start** in the chat with your new bot (or send it `/start`).
4. Message **[@userinfobot](https://t.me/userinfobot)** to get your numeric
   Telegram user ID — this is **`SIEM_TELEGRAM_CHAT_ID`**.

The bot only accepts commands and button presses from that chat ID, so keep the
token and ID private. Never commit them to Git.

---

### Step 2 — Install SIEMTool-Go

Pick **one** of the two options below.

#### Option A — Automatic installer (recommended)

```bash
cd SIEMTool-Go
sudo bash install.sh
```

The installer will:

1. Install system dependencies (`golang-go`, `libpcap-dev`, `xdotool`, `wmctrl`, `udev`).
2. Create `/opt/siemtool/` with `logs/` and `usb_policy.json`.
3. Build the binary to `/opt/siemtool/siemtool`.
4. Copy `config.example.yaml` to `/opt/siemtool/config.yaml` (keeps an existing config).
5. Ask for your Telegram bot token and user ID and write them to
   `/opt/siemtool/.env` with mode `0600` (root-only). If a legacy
   `/etc/siemtool/siem.env` exists it is migrated automatically.
6. Install and enable the `siem.service` systemd unit, then start it.

For a non-interactive install (e.g. automation), supply the credentials up
front:

```bash
sudo SIEM_TELEGRAM_TOKEN='123456789:AAH...' \
     SIEM_TELEGRAM_CHAT_ID='123456789' \
     bash install.sh
```

If credentials are missing, the installer enables the service but does not
start it. Fill in `/opt/siemtool/.env` and run `sudo systemctl start siem`.

#### Option B — Manual installation

From the project directory:

```bash
# 1. Dependencies
sudo apt install -y golang-go libpcap-dev xdotool wmctrl udev

# 2. Build
go mod download
go build -o siemtool .

# 3. Create your config from the template
cp config.example.yaml config.yaml

# 4. Create .env next to config.yaml and add your credentials
cp .env.example .env
chmod 600 .env
nano .env        # set SIEM_TELEGRAM_TOKEN and SIEM_TELEGRAM_CHAT_ID

# 5. Test-run in the foreground (root is needed for monitors)
sudo ./siemtool --config config.yaml
```

You should receive a startup alert in Telegram. Press `Ctrl+C` to stop.

To install it as a boot-time systemd service manually:

```bash
sudo mkdir -p /opt/siemtool/logs
sudo cp siemtool config.yaml .env /opt/siemtool/
sudo chmod 600 /opt/siemtool/.env
sudo cp siem.service /etc/systemd/system/siem.service
sudo systemctl daemon-reload
sudo systemctl enable --now siem
```

> `--config <path>` selects the config file (default: `config.yaml`). The app
> loads `.env` from the same directory as that config file.

---

### Step 3 — Verify it works

```bash
systemctl status siem                    # should be active (running)
tail -f /opt/siemtool/logs/app.log       # application log
tail -f /opt/siemtool/logs/monitor.log   # JSONL security events
```

Send `/status` or `/help` to your bot in Telegram — it should reply.
A startup alert is also sent automatically. If Telegram is temporarily
unreachable at boot, the app keeps running, retries in the background every
15 seconds, and holds queued alerts until it can deliver them.

---

## Configuration

Configuration lives in `config.yaml` (installed at `/opt/siemtool/config.yaml`).
Start from `config.example.yaml` and edit the non-secret settings:

```yaml
thresholds:
  cpu_process_pct: 80.0
  disk_usage_pct: 85.0
  temp_celsius: 85.0
  scan_interval_sec: 30

paths:
  log_file: "logs/app.log"
  monitor_log: "logs/monitor.log"
  usb_policy_file: "usb_policy.json"
  auth_log: "/var/log/auth.log"     # /var/log/secure on RHEL/Fedora/Arch

logging:
  max_mb: 20                     # rotate logs once they reach this size
  keep: 5                        # rotated generations kept as plain files
  archive_dir: "logs/archive"    # gzipped monitor.log history
  archive_keep_days: 30          # prune archives older than this
  archive_max_mb: 512            # hard size cap for the archive directory

alert:
  max_attempts: 5   # Telegram send retries per message
  queue_size: 64    # messages buffered during an outage
  min_interval_ms: 0
  fallback_to_log: true

monitors:
  process: true
  network: true
  network_advanced: true      # needs root + libpcap-dev
  usb: true
  shell: true
  app: true                   # needs xdotool / wmctrl
  disk: true
  temperature: true
  ssh: true
  power: true
```

After changing the config, restart the service:

```bash
sudo systemctl restart siem
```

### Secrets (.env)

Telegram credentials are **not** stored in `config.yaml`. They live in a `.env`
file next to the config file (`/opt/siemtool/.env` for the systemd install, or
`.env` in the project directory for a manual run). The app loads it
automatically at startup:

```bash
# .env — gitignored, never commit it
SIEM_TELEGRAM_TOKEN=123456789:AAH...
SIEM_TELEGRAM_CHAT_ID=123456789
```

| Variable | Purpose |
|---|---|
| `SIEM_TELEGRAM_TOKEN` | Bot token from `@BotFather` |
| `SIEM_TELEGRAM_CHAT_ID` | Your personal Telegram user/chat ID |

Rules and precedence:

1. Real shell environment variables override `.env`.
2. `.env` overrides the `telegram:` section in `config.yaml`.
3. The `telegram:` section in `config.yaml` is only a last-resort fallback —
   leave it empty.

Copy `.env.example` to `.env` and fill it in (`chmod 600 .env`). Keep the
secrets out of `config.yaml` so the config can be shared safely; `.env`,
`config.yaml`, the built binary, `logs/`, and `usb_policy.json` are all listed
in `.gitignore`.

### Monitors and thresholds

- Toggle any monitor by setting its entry under `monitors:` to `false`.
- Tune detection sensitivity and intervals under `thresholds:` — see the
  comments in `config.example.yaml` for every option.
- Safe/known process names (which won't raise "unknown process" alerts) are
  listed under `known.processes`.

### Log rotation and archiving

Both logs are size-capped automatically, so they cannot fill the disk:

- **`app.log`** (operational log) — rotates at `logging.max_mb` (20 MB) and
  keeps `logging.keep` (5) plain generations, deleting the oldest.
- **`monitor.log`** (security event log, JSONL) — rotates the same way, but the
  oldest generation is **gzip-compressed into `logging.archive_dir`**
  (`logs/archive/monitor-YYYYMMDDTHHMMSSZ.gz`) instead of being deleted.
  Archives are pruned by `archive_keep_days` (default 30) and by a hard total
  size cap `archive_max_mb` (default 512 MB).
  - Example: `zcat logs/archive/monitor-*.gz | grep SUDO_COMMAND`

Worst-case disk usage: `app.log` ≤ 120 MB, `monitor.log` ≤ 120 MB, archives
≤ ~512 MB — **≈ 750 MB maximum**, no matter how long it runs.

No external `logrotate` or cron job is required.

### Config validation

Startup refuses to run on a bad config and lists **every** problem at once:

```
startup failed: invalid config config.yaml:
telegram.token is empty (set SIEM_TELEGRAM_TOKEN in .env or the environment)
thresholds.cpu_process_pct must be between 0 and 100, got 150
```

---

## Systemd service management

After running `install.sh` (or the manual systemd steps), the SIEM starts
automatically on boot.

```bash
systemctl status siem        # check if running
systemctl stop siem          # stop
systemctl start siem         # start
systemctl restart siem       # restart after config/.env change
journalctl -u siem -f        # service stdout/stderr (crash traces)
tail -f /opt/siemtool/logs/app.log
```

---

## Updating

```bash
cd SIEMTool-Go
sudo systemctl stop siem
sudo bash install.sh          # rebuilds and reinstalls; keeps config.yaml and .env
```

Your existing `/opt/siemtool/config.yaml`, `.env`, logs, `usb_policy.json` and
`blocked_ips.txt` are preserved.

---

## Uninstalling

```bash
sudo systemctl disable --now siem
sudo rm -f /etc/systemd/system/siem.service
sudo systemctl daemon-reload
sudo rm -rf /opt/siemtool
```

---

## Telegram Bot Commands

Only your configured chat ID can use these:

| Command | Description |
|---|---|
| `/status` | System snapshot — CPU, RAM, disk, temp, uptime, IP |
| `/top` | Top 10 CPU-consuming processes |
| `/kill <pid>` | Kill a process by PID |
| `/killtop` | Kill the #1 CPU process instantly |
| `/netinfo` | Show all active network connections |
| `/block <ip>` | Block an IP with iptables (persisted, re-applied on boot) |
| `/unblock <ip>` | Unblock an IP |
| `/blocklist` | Show all blocked IPs |
| `/monitor` | Show current monitor mode |
| `/monitor on` | Away mode — shell + USB ask Allow/Block before proceeding |
| `/monitor off` | At-desk mode — shell + USB run freely |
| `/shutdown` | Shut down the laptop remotely |
| `/reboot` | Reboot the laptop remotely |
| `/sleep` | Suspend the laptop to RAM |
| `/logout` | Log out the current user session |
| `/help` | Show all available commands |

Interactive inline **Allow / Block** buttons are sent for shell launches, USB
devices, and IP blocks.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `telegram.token is empty` / `telegram.chat_id is unset` | Add `SIEM_TELEGRAM_TOKEN` and `SIEM_TELEGRAM_CHAT_ID` to `.env` next to `config.yaml` (or `/opt/siemtool/.env`), then restart the service. |
| Service not running after install | Check `systemctl status siem` and `journalctl -u siem -n 50`. If credentials were missing, add them to `/opt/siemtool/.env` and run `sudo systemctl start siem`. |
| Bot doesn't reply to commands | Confirm the chat ID is your own, you pressed **Start** in the bot chat, and outbound HTTPS to `api.telegram.org` is allowed. Check `app.log` for `telegram: authorised as @...`. |
| No startup alert / Telegram offline at boot | Expected to recover automatically — the bot reconnects every 15 s and queued alerts are delivered once it connects. |
| Advanced network monitor errors | Ensure `libpcap-dev` is installed and the service runs as **root**. |
| No SSH alerts | Check `paths.auth_log` (`/var/log/auth.log` on Debian/Ubuntu, `/var/log/secure` on RHEL/Fedora/Arch). |
| USB monitor does nothing | Requires root and `udevadm`; check `logs/app.log`. |
| App usage monitor not working | Install `xdotool` and/or `wmctrl`. |
| Permission denied on `.env` | `chmod 600 /opt/siemtool/.env` (owned by root). |

---

## Tests

```bash
go test ./...
go test -race ./...
```

Covers config validation, `.env`/env overrides, log rotation and gzip
archiving/retention, the event bus (including proof that events are logged
exactly once), Telegram retry/backoff classification, shutdown draining, and
the SSH/USB/DNS parsers.

---

## Project Structure

```
SIEMTool-Go/
├── main.go                        ← entry point
├── config.yaml                    ← local config (no secrets, gitignored)
├── config.example.yaml            ← template to copy from
├── .env                           ← Telegram token + user ID (gitignored)
├── .env.example                   ← credentials template
├── go.mod                         ← Go dependencies
├── siem.service                   ← systemd unit file
├── install.sh                     ← installer script
├── .gitignore                     ← excludes secrets, binary, logs
├── config/config.go               ← config loader + .env loader + validation
├── internal/
│   ├── alert/delivery.go          ← queued delivery, retry/backoff
│   ├── alert/telegram.go          ← Telegram bot + formatting
│   ├── events/queue.go            ← event bus + JSONL log
│   ├── logging/rotate.go          ← size-based rotation + gzip archiving
│   ├── monitors/                  ← all monitors
│   ├── detections/                ← correlation engines
│   └── commands/handler.go        ← bot command handler
└── logs/
    ├── app.log                    ← operational log (rotates, ≤120 MB)
    ├── monitor.log                ← JSONL security events (rotates, ≤120 MB)
    └── archive/                   ← gzipped monitor.log history (≤512 MB)
```

---

## Notes

- The advanced network monitor and USB monitor require **root** (`sudo`).
- The shell monitor uses `SIGSTOP`/`SIGCONT` to suspend/resume shell processes.
- USB block works by writing to `/sys/devices/.../authorized`.
- Blocked IPs (`/block`) are stored in `/opt/siemtool/blocked_ips.txt` and
  re-applied on startup.
- The Telegram bot connects in the background; a temporary outage at startup no
  longer stops the app, and queued alerts are held until delivery succeeds.
- Alert delivery retries transient Telegram failures (429 flood control, 5xx,
  timeouts) and falls back to `app.log` if a message cannot be delivered
  (`fallback_to_log: false` disables the fallback).
- Detection engines subscribe to the event bus rather than draining it, so each
  event is written to `monitor.log` exactly once.
- `siem.service` sends stdout/stderr to the systemd journal; `app.log` is
  written and rotated exclusively by the application.
