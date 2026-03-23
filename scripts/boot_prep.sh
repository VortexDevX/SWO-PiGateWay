set -euo pipefail

ENV_FILE="${ENV_FILE:-/opt/pi-gateway-v2/.env}"
if [ -f "$ENV_FILE" ]; then
  set -a
  . "$ENV_FILE"
  set +a
else
  echo ".env not found: $ENV_FILE"
  exit 1
fi

echo "[boot_prep] Configure LAN ${LAN_INTERFACE} = ${GATEWAY_IP}/24"
ip addr add ${GATEWAY_IP}/24 dev ${LAN_INTERFACE} 2>/dev/null || true
ip link set ${LAN_INTERFACE} up

echo "[boot_prep] Enable IP forwarding"
sysctl -w net.ipv4.ip_forward=1

echo "[boot_prep] Restart dnsmasq and nginx"
systemctl restart dnsmasq
systemctl restart nginx

echo "[boot_prep] Apply firewall"
"${PROJECT_DIR}/scripts/firewall.sh"

echo "[boot_prep] Done"