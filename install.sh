#!/bin/bash
# install.sh — SIEM Tool installation script for Linux
# Run as root: sudo bash install.sh

set -e

echo "═══════════════════════════════════════════════"
echo "  SIEM Tool — Linux Installer"
echo "═══════════════════════════════════════════════"

# ── Check root ───────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
  echo "❌ Please run as root: sudo bash install.sh"
  exit 1
fi

# ── Install system dependencies ───────────────────────
echo "[1/5] Installing system dependencies..."
apt-get update -q
apt-get install -y -q \
  golang-go \
  libpcap-dev \
  xdotool \
  wmctrl \
  udev \
  2>/dev/null || true

# ── Create install directory ──────────────────────────
echo "[2/5] Creating /opt/siemtool..."
mkdir -p /opt/siemtool/logs

# ── Build the binary ─────────────────────────────────
echo "[3/5] Building siemtool binary..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Download Go modules
go mod download

# Build
go build -o /opt/siemtool/siemtool .
echo "  ✅ Binary built: /opt/siemtool/siemtool"

# ── Copy config and policy files ─────────────────────
echo "[4/6] Copying config files..."
if [ ! -f /opt/siemtool/config.yaml ]; then
  cp config.example.yaml /opt/siemtool/config.yaml
  echo "  ✅ Copied config.example.yaml -> /opt/siemtool/config.yaml"
else
  echo "  ⚠️  /opt/siemtool/config.yaml already exists — not overwriting"
fi

touch /opt/siemtool/usb_policy.json
echo '{"blocked":[]}' > /opt/siemtool/usb_policy.json
touch /opt/siemtool/logs/app.log
touch /opt/siemtool/logs/monitor.log

# ── Telegram secrets ──────────────────────────────────
# Kept out of config.yaml and out of the repo, in .env next to the binary
# (mode 0600, root-only). The app loads it automatically at startup.
echo "[5/6] Configuring Telegram credentials..."
ENV_FILE=/opt/siemtool/.env
LEGACY_ENV_FILE=/etc/siemtool/siem.env
if [ -f "$ENV_FILE" ]; then
  echo "  ⚠️  $ENV_FILE already exists — not overwriting"
elif [ -f "$LEGACY_ENV_FILE" ]; then
  cp "$LEGACY_ENV_FILE" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "  ✅ Migrated $LEGACY_ENV_FILE -> $ENV_FILE (mode 0600)"
else
  # Allow non-interactive installs: SIEM_TELEGRAM_TOKEN=... sudo -E bash install.sh
  TOKEN="${SIEM_TELEGRAM_TOKEN:-}"
  CHAT_ID="${SIEM_TELEGRAM_CHAT_ID:-}"
  if [ -z "$TOKEN" ] && [ -t 0 ]; then
    read -r -p "  Telegram bot token (from @BotFather): " TOKEN
  fi
  if [ -z "$CHAT_ID" ] && [ -t 0 ]; then
    read -r -p "  Telegram user/chat ID (from @userinfobot): " CHAT_ID
  fi

  if [ -n "$TOKEN" ] && [ -n "$CHAT_ID" ]; then
    umask 077
    cat > "$ENV_FILE" <<EOF
SIEM_TELEGRAM_TOKEN=$TOKEN
SIEM_TELEGRAM_CHAT_ID=$CHAT_ID
EOF
    chmod 600 "$ENV_FILE"
    echo "  ✅ Wrote $ENV_FILE (mode 0600)"
  else
    echo "  ⚠️  No credentials supplied. Create $ENV_FILE before starting:"
    echo "       SIEM_TELEGRAM_TOKEN=<id>:<secret>"
    echo "       SIEM_TELEGRAM_CHAT_ID=<your id>"
  fi
fi

# ── Install systemd service ───────────────────────────
echo "[6/6] Installing systemd service..."
cp siem.service /etc/systemd/system/siem.service
systemctl daemon-reload
systemctl enable siem.service
if [ -f "$ENV_FILE" ] && grep -Eq '^SIEM_TELEGRAM_TOKEN=.+' "$ENV_FILE" \
   && grep -Eq '^SIEM_TELEGRAM_CHAT_ID=.+' "$ENV_FILE"; then
  systemctl restart siem.service
  echo "  ✅ SIEM started"
else
  echo "  ⏸  SIEM enabled but NOT started — credentials missing."
  echo "     Add them to $ENV_FILE, then: systemctl start siem"
fi

echo ""
echo "═══════════════════════════════════════════════"
echo "  ✅ SIEM Tool installed!"
echo "═══════════════════════════════════════════════"
echo ""
echo "  Useful commands:"
echo "    systemctl status siem      — check status"
echo "    systemctl stop siem        — stop"
echo "    systemctl restart siem     — restart"
echo "    journalctl -u siem -f      — live logs"
echo "    tail -f /opt/siemtool/logs/app.log"
echo ""
echo "  🔐 Credentials live in $ENV_FILE (not in config.yaml)."
echo "     Edit $ENV_FILE to change the Telegram token / user ID."
echo "     Edit /opt/siemtool/config.yaml for tuning/thresholds only."
echo ""
