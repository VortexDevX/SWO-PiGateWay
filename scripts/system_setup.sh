#!/bin/bash
set -euo pipefail

ENV_FILE="${ENV_FILE:-.env}"

if [ ! -f "$ENV_FILE" ]; then
  echo ".env not found. Copy .env.example to .env and edit values."
  exit 1
fi

set -a
. "$ENV_FILE"
set +a

echo "[system_setup] Enable IPv4 forwarding"
sudo sysctl -w net.ipv4.ip_forward=1
sudo sed -i '/^net.ipv4.ip_forward/d' /etc/sysctl.conf
echo "net.ipv4.ip_forward=1" | sudo tee -a /etc/sysctl.conf >/dev/null

echo "[system_setup] Configure LAN interface ${LAN_INTERFACE}"
sudo ip addr flush dev "${LAN_INTERFACE}" || true
sudo ip addr add "${GATEWAY_IP}/24" dev "${LAN_INTERFACE}"
sudo ip link set "${LAN_INTERFACE}" up

echo "[system_setup] Configure dnsmasq"
sudo mkdir -p /etc/dnsmasq.d

# Ensure dnsmasq is not managed by NetworkManager
sudo mkdir -p /etc/NetworkManager/conf.d
echo -e "[main]\ndns=none" | sudo tee /etc/NetworkManager/conf.d/99-dnsmasq.conf >/dev/null
sudo systemctl reload NetworkManager || true

# Render dnsmasq config
TMP_CONF=$(mktemp)
sed \
  -e "s|{{LAN_INTERFACE}}|${LAN_INTERFACE}|g" \
  -e "s|{{GATEWAY_IP}}|${GATEWAY_IP}|g" \
  -e "s|{{DHCP_START}}|${DHCP_START}|g" \
  -e "s|{{DHCP_END}}|${DHCP_END}|g" \
  -e "s|{{DHCP_LEASE}}|${DHCP_LEASE}|g" \
  "${PROJECT_DIR}/config/dnsmasq.conf.template" > "${TMP_CONF}"

sudo mv "${TMP_CONF}" /etc/dnsmasq.d/pi-gateway.conf

echo "[system_setup] Test dnsmasq config"
sudo dnsmasq --test

echo "[system_setup] Configure nginx"
sudo cp "${PROJECT_DIR}/config/nginx.conf" /etc/nginx/sites-available/pi-gateway
sudo ln -sf /etc/nginx/sites-available/pi-gateway /etc/nginx/sites-enabled/pi-gateway
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl reload nginx

echo "[system_setup] Sudoers for ${SERVICE_USER}"
SUDOERS_FILE="/etc/sudoers.d/pi-gateway"
echo "${SERVICE_USER} ALL=(root) NOPASSWD:/usr/sbin/iptables,/usr/sbin/ip,/usr/sbin/conntrack" | sudo tee "${SUDOERS_FILE}" >/dev/null
sudo chmod 440 "${SUDOERS_FILE}"

echo "[system_setup] NOT enabling dnsmasq yet (manual start first)"
echo "[system_setup] Done"
