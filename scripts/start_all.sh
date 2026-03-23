#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_FILE="${PROJECT_DIR}/.env"

if [[ -f "$ENV_FILE" ]]; then
    set -a
    source "$ENV_FILE"
    set +a
fi

: "${LAN_INTERFACE:?LAN_INTERFACE not set}"
: "${GATEWAY_IP:?GATEWAY_IP not set}"

echo "[start_all] Configuring LAN interface ${LAN_INTERFACE}..."
ip addr add ${GATEWAY_IP}/24 dev ${LAN_INTERFACE} 2>/dev/null || true
ip link set ${LAN_INTERFACE} up

echo "[start_all] Ensuring firewall is initialized..."
"${SCRIPT_DIR}/firewall_init.sh"

echo "[start_all] Killing any existing gunicorn processes..."
pkill -f "gunicorn.*portal.wsgi" 2>/dev/null || true
sleep 2

echo "[start_all] Starting gunicorn..."
cd "$PROJECT_DIR"
exec "${PROJECT_DIR}/venv/bin/gunicorn" \
  --bind 127.0.0.1:8000 \
  -c "${PROJECT_DIR}/gunicorn.conf.py" \
  portal.wsgi:app