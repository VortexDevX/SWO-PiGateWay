#!/bin/bash
# scripts/firewall.sh
# Safe, idempotent firewall for Pi Gateway v2 (uses iptables-legacy when available).
# This version neutralizes iptables-nft (helps microk8s/kube-proxy interference),
# preserves SSH/Tailscale access, and sets up the captive portal NAT & forwarding rules.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_FILE="${PROJECT_DIR}/.env"

if [[ -f "$ENV_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
else
    echo "[ERROR] .env not found at $ENV_FILE"
    exit 1
fi

: "${LAN_INTERFACE:?LAN_INTERFACE not set in .env}"
: "${WAN_INTERFACE:?WAN_INTERFACE not set in .env}"

IPT_LEGACY="/usr/sbin/iptables-legacy"
IPT_NFT="/usr/sbin/iptables-nft" || true
CONNTRACK="$(command -v conntrack || true)"
PORTAL_IP="${PORTAL_IP:-172.17.1.1}"

echo "[firewall] Using: ${IPT_LEGACY}"
echo "[firewall] LAN: ${LAN_INTERFACE}, WAN: ${WAN_INTERFACE}, Portal: ${PORTAL_IP}"

# Protect SSH and loopback BEFORE we flush anything
echo "[+] Ensuring SSH access on legacy and nft tables..."
if [[ -x "$IPT_LEGACY" ]]; then
    $IPT_LEGACY -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || $IPT_LEGACY -I INPUT 1 -p tcp --dport 22 -j ACCEPT || true
fi
if [[ -x "$IPT_NFT" ]]; then
    $IPT_NFT -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || $IPT_NFT -I INPUT 1 -p tcp --dport 22 -j ACCEPT || true
fi

# If nft exists, try to neutralize its policies so it won't interfere
if [[ -x "$IPT_NFT" ]]; then
    echo "[+] Neutralizing iptables-nft (best-effort) ..."
    $IPT_NFT -P INPUT ACCEPT 2>/dev/null || true
    $IPT_NFT -P FORWARD ACCEPT 2>/dev/null || true
    $IPT_NFT -P OUTPUT ACCEPT 2>/dev/null || true
    $IPT_NFT -F 2>/dev/null || true
    $IPT_NFT -t nat -F 2>/dev/null || true
    $IPT_NFT -X 2>/dev/null || true
    $IPT_NFT -t nat -X 2>/dev/null || true
fi

# flush legacy rules and user chains (safe to run multiple times)
echo "[+] Flushing user chains and tables (filter & nat) ..."
$IPT_LEGACY -F
$IPT_LEGACY -t nat -F
$IPT_LEGACY -t mangle -F 2>/dev/null || true
$IPT_LEGACY -X AUTHENTICATED 2>/dev/null || true
$IPT_LEGACY -t nat -X CAPTIVE 2>/dev/null || true

# Default policies
echo "[+] Setting default policies..."
$IPT_LEGACY -P INPUT DROP
$IPT_LEGACY -P FORWARD DROP
$IPT_LEGACY -P OUTPUT ACCEPT

# Allow loopback and established
$IPT_LEGACY -A INPUT -i lo -j ACCEPT
$IPT_LEGACY -A OUTPUT -o lo -j ACCEPT
$IPT_LEGACY -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
$IPT_LEGACY -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow gateway services on LAN (SSH, portal HTTP/HTTPS, DNS, DHCP, ICMP)
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p tcp --dport 22 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p tcp --dport 80 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p tcp --dport 443 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p udp --dport 53 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p tcp --dport 53 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p udp --dport 67:68 --sport 67:68 -j ACCEPT
$IPT_LEGACY -A INPUT -i "$LAN_INTERFACE" -p icmp -j ACCEPT

# If tailscale0 exists allow it (helps remote admin via Tailscale)
if ip link show tailscale0 >/dev/null 2>&1; then
    echo "[+] tailscale0 detected -> allowing INPUT/OUTPUT on tailscale0 (keeps SSH via Tailscale working)"
    $IPT_LEGACY -C INPUT -i tailscale0 -j ACCEPT 2>/dev/null || $IPT_LEGACY -A INPUT -i tailscale0 -j ACCEPT || true
    $IPT_LEGACY -C OUTPUT -o tailscale0 -j ACCEPT 2>/dev/null || $IPT_LEGACY -A OUTPUT -o tailscale0 -j ACCEPT || true
    # allow typical tailscale UDP port in case peer traffic needs it
    $IPT_LEGACY -C INPUT -p udp --dport 41641 -j ACCEPT 2>/dev/null || $IPT_LEGACY -A INPUT -p udp --dport 41641 -j ACCEPT || true
    # allow Tailscale address space so peers can be reached
    $IPT_LEGACY -C INPUT -s 100.64.0.0/10 -j ACCEPT 2>/dev/null || $IPT_LEGACY -A INPUT -s 100.64.0.0/10 -j ACCEPT || true
fi

# Create or flush custom chains
$IPT_LEGACY -N AUTHENTICATED 2>/dev/null || $IPT_LEGACY -F AUTHENTICATED
$IPT_LEGACY -t nat -N CAPTIVE 2>/dev/null || $IPT_LEGACY -t nat -F CAPTIVE

# Forwarding rules: LAN -> WAN passes through AUTHENTICATED chain
$IPT_LEGACY -C FORWARD -i "$LAN_INTERFACE" -o "$WAN_INTERFACE" -j AUTHENTICATED 2>/dev/null || \
    $IPT_LEGACY -A FORWARD -i "$LAN_INTERFACE" -o "$WAN_INTERFACE" -j AUTHENTICATED

# Allow established from WAN -> LAN
$IPT_LEGACY -C FORWARD -i "$WAN_INTERFACE" -o "$LAN_INTERFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    $IPT_LEGACY -A FORWARD -i "$WAN_INTERFACE" -o "$LAN_INTERFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# If tailscale present, allow forwarding between tailscale0 and LAN as needed
if ip link show tailscale0 >/dev/null 2>&1; then
    $IPT_LEGACY -C FORWARD -i tailscale0 -o "$LAN_INTERFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
        $IPT_LEGACY -A FORWARD -i tailscale0 -o "$LAN_INTERFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || true
    $IPT_LEGACY -C FORWARD -i "$LAN_INTERFACE" -o tailscale0 -j AUTHENTICATED 2>/dev/null || \
        $IPT_LEGACY -A FORWARD -i "$LAN_INTERFACE" -o tailscale0 -j AUTHENTICATED || true
fi

# NAT masquerade outbound
$IPT_LEGACY -t nat -C POSTROUTING -o "$WAN_INTERFACE" -j MASQUERADE 2>/dev/null || \
    $IPT_LEGACY -t nat -A POSTROUTING -o "$WAN_INTERFACE" -j MASQUERADE

# NAT PREROUTING: redirect HTTP/DNS from LAN to CAPTIVE (skip portal IP)
$IPT_LEGACY -t nat -C PREROUTING -i "$LAN_INTERFACE" -p tcp --dport 80 ! -d "$PORTAL_IP" -j CAPTIVE 2>/dev/null || \
    $IPT_LEGACY -t nat -A PREROUTING -i "$LAN_INTERFACE" -p tcp --dport 80 ! -d "$PORTAL_IP" -j CAPTIVE

$IPT_LEGACY -t nat -C PREROUTING -i "$LAN_INTERFACE" -p udp --dport 53 ! -d "$PORTAL_IP" -j DNAT --to-destination "$PORTAL_IP":53 2>/dev/null || \
    $IPT_LEGACY -t nat -A PREROUTING -i "$LAN_INTERFACE" -p udp --dport 53 ! -d "$PORTAL_IP" -j DNAT --to-destination "$PORTAL_IP":53

$IPT_LEGACY -t nat -C PREROUTING -i "$LAN_INTERFACE" -p tcp --dport 53 ! -d "$PORTAL_IP" -j DNAT --to-destination "$PORTAL_IP":53 2>/dev/null || \
    $IPT_LEGACY -t nat -A PREROUTING -i "$LAN_INTERFACE" -p tcp --dport 53 ! -d "$PORTAL_IP" -j DNAT --to-destination "$PORTAL_IP":53

# CAPTIVE chain default DNAT to portal (HTTP); Python code inserts -m mac .. -j RETURN at top for allowed MACs
$IPT_LEGACY -t nat -F CAPTIVE
$IPT_LEGACY -t nat -A CAPTIVE -p tcp --dport 80 -j DNAT --to-destination "$PORTAL_IP":80

# Enable ip forwarding (best-effort)
sysctl -w net.ipv4.ip_forward=1 > /dev/null || true

# Clear conntrack table (best-effort)
if command -v conntrack >/dev/null 2>&1; then
    conntrack -F 2>/dev/null || true
fi

echo ""
echo "[✓] Firewall applied correctly"
echo ""
echo "=== FORWARD chain ==="
$IPT_LEGACY -L FORWARD -v -n || true
echo ""
echo "=== AUTHENTICATED chain ==="
$IPT_LEGACY -L AUTHENTICATED -v -n || true
echo ""
echo "=== NAT PREROUTING ==="
$IPT_LEGACY -t nat -L PREROUTING -v -n || true
echo ""
echo "=== CAPTIVE chain (nat) ==="
$IPT_LEGACY -t nat -L CAPTIVE -v -n || true
