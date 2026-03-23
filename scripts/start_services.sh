#!/bin/bash
set -euo pipefail

ENV_FILE="${ENV_FILE:-.env}"
if [ -f "$ENV_FILE" ]; then
  set -a
  . "$ENV_FILE"
  set +a
else
  echo ".env not found."
  exit 1
fi

echo "[start] Configure LAN ${LAN_INTERFACE} = ${GATEWAY_IP}/24"
sudo ip addr add ${GATEWAY_IP}/24 dev ${LAN_INTERFACE} || true
sudo ip link set ${LAN_INTERFACE} up
sudo sysctl -w net.ipv4.ip_forward=1

echo "[start] Restart dnsmasq and nginx"
sudo systemctl restart dnsmasq
sudo systemctl restart nginx

echo "[start] Apply firewall"
"${PROJECT_DIR}/scripts/firewall.sh"

echo "[start] Start app service"
sudo systemctl restart pi-gateway
echo "[start] Done"