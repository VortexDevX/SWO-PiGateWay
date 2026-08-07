// temp-4/setup.sh

#!/usr/bin/env bash
set -euo pipefail

# This installer targets:
# - PROJECT_DIR=/opt/pi-gateway-v2
# - LAN_INTERFACE=eth0 (router/clients)
# - WAN_INTERFACE=wlan0 (internet uplink)
# - Gateway=172.17.1.1/24 with DHCP 172.17.1.10-200

if [[ $EUID -eq 0 ]]; then
  echo "Please run as a regular user (not root). The script will use sudo when needed."
  exit 1
fi

PROJECT_DIR="/opt/pi-gateway-v2"
VENV_DIR="${PROJECT_DIR}/venv"

echo "=== Installing Pi Gateway V2 to ${PROJECT_DIR} ==="

echo "[1/7] Installing system packages..."
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  dnsmasq nginx iptables iptables-persistent \
  python3 python3-venv python3-pip \
  git rsync qrencode curl

echo "[2/7] Creating project directory and copying files..."
sudo mkdir -p "${PROJECT_DIR}/data"
sudo rsync -a --delete "./" "${PROJECT_DIR}/"
sudo chown -R "$USER":"$USER" "${PROJECT_DIR}"

echo "[3/7] Creating Python virtual environment and installing deps..."
python3 -m venv "${VENV_DIR}"
# shellcheck source=/dev/null
source "${VENV_DIR}/bin/activate"
pip install --upgrade pip
pip install -r "${PROJECT_DIR}/requirements.txt"

echo "[4/7] Preparing .env configuration..."
ENV_FILE="${PROJECT_DIR}/.env"
EXAMPLE_ENV="${PROJECT_DIR}/.env.example"
if [ ! -f "${ENV_FILE}" ]; then
  if [ -f "${EXAMPLE_ENV}" ]; then
    cp "${EXAMPLE_ENV}" "${ENV_FILE}"
  else
    touch "${ENV_FILE}"
  fi

  # Helper to upsert key=value into .env
  upsert_env() {
    local key="$1"
    local value="$2"
    if grep -qE "^${key}=" "${ENV_FILE}"; then
      sed -i -E "s|^${key}=.*|${key}=${value}|" "${ENV_FILE}"
    else
      echo "${key}=${value}" >> "${ENV_FILE}"
    fi
  }

  upsert_env "PROJECT_DIR" "${PROJECT_DIR}"
  upsert_env "LAN_INTERFACE" "eth0"
  upsert_env "WAN_INTERFACE" "wlan0"
  upsert_env "GATEWAY_IP" "172.17.1.1"
  upsert_env "SUBNET_CIDR" "172.17.1.0/24"
  upsert_env "DHCP_START" "172.17.1.10"
  upsert_env "DHCP_END" "172.17.1.200"
  upsert_env "DHCP_LEASE" "24h"
  GENERATED_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
  upsert_env "APP_ENV" "production"
  upsert_env "SECRET_KEY" "${GENERATED_SECRET}"
  upsert_env "SESSION_COOKIE_SECURE" "true"
  upsert_env "SESSION_HOURS" "8"
  upsert_env "MAX_DEVICES_PER_USER" "2"
  upsert_env "SERVICE_USER" "pi-gateway"
  upsert_env "SERVICE_GROUP" "pi-gateway"
  upsert_env "GUNICORN_WORKERS" "2"
fi

if grep -qE '^PI_GATEWAY_API_KEY=(|replace_|generate-)' "${ENV_FILE}"; then
  echo "Set PI_GATEWAY_API_KEY in ${ENV_FILE}; it must match employee-api."
  exit 1
fi

echo "[5/7] Running system setup (IP forwarding, dnsmasq/nginx render, sudoers)..."
chmod +x "${PROJECT_DIR}/scripts/"*.sh
# Pass ENV_FILE path if needed
( cd "${PROJECT_DIR}" && ./scripts/system_setup.sh )

# Read service user/group from .env
SERVICE_USER=$(grep -E "^SERVICE_USER=" "${ENV_FILE}" | cut -d'=' -f2)
SERVICE_GROUP=$(grep -E "^SERVICE_GROUP=" "${ENV_FILE}" | cut -d'=' -f2)

echo "[6/7] Creating systemd service..."
sudo tee /etc/systemd/system/pi-gateway.service >/dev/null <<EOF
[Unit]
Description=Pi Gateway V2 (Gunicorn)
After=network-online.target nginx.service dnsmasq.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
WorkingDirectory=${PROJECT_DIR}
EnvironmentFile=${PROJECT_DIR}/.env
ExecStartPre=${PROJECT_DIR}/scripts/boot_prep.sh
ExecStart=${PROJECT_DIR}/venv/bin/gunicorn -c ${PROJECT_DIR}/gunicorn.conf.py portal.wsgi:app
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable pi-gateway

echo "[7/7] Adjusting permissions..."
sudo chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${PROJECT_DIR}"

echo ""
echo "=== Install complete ==="
echo "Next steps:"
echo "1) Verify ${ENV_FILE} values (LAN_INTERFACE=eth0, WAN_INTERFACE=wlan0, GATEWAY_IP=172.17.1.1, DHCP range)."
echo "2) Disable DHCP on your router (AP/bridge mode) and connect its LAN to eth0 of this device."
echo "3) Start services: ${PROJECT_DIR}/scripts/start_services.sh"
echo "4) First-time admin: http://172.17.1.1/admin/create_admin"
echo ""
echo "Tip: To re-run firewall rules: ${PROJECT_DIR}/scripts/firewall.sh"
