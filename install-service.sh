#!/usr/bin/env bash
# Registers and starts the SPYWARE console as a systemd user service.
# Run from inside the bot checkout (console/install-service.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONSOLE_PORT="${CONSOLE_PORT:-8080}"
SERVICE="${SERVICE_NAME:-spyware-console}"
PYTHON="${PYTHON:-$ROOT/venv/bin/python}"

if [ ! -x "$PYTHON" ]; then
  echo "Python interpreter not found at $PYTHON" >&2
  echo "Create the venv first: python3 -m venv venv && venv/bin/pip install -r requirements.txt -r console/requirements.txt" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl not found. Start the console manually:" >&2
  echo "  cd \"$ROOT\" && \"$PYTHON\" -m console.server --root \"$ROOT\" --port $CONSOLE_PORT" >&2
  exit 1
fi

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT_FILE="$UNIT_DIR/$SERVICE.service"
mkdir -p "$UNIT_DIR"

cat > "$UNIT_FILE" <<UNIT
[Unit]
Description=SPYWARE Control Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$ROOT
ExecStart="$PYTHON" -m console.server --root "$ROOT" --port $CONSOLE_PORT
Environment=PYTHONUNBUFFERED=1
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT

systemctl --user daemon-reload
systemctl --user enable "$SERVICE.service"
systemctl --user restart "$SERVICE.service"

if command -v loginctl >/dev/null 2>&1; then
  if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true)" != "yes" ]; then
    echo "Hint: run 'loginctl enable-linger $USER' so the console starts at boot without a login session."
  fi
fi

echo "Service $SERVICE.service is running on http://127.0.0.1:$CONSOLE_PORT"
echo "Logs: journalctl --user -u $SERVICE.service -f"
