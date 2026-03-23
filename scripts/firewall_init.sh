#!/bin/bash
# scripts/firewall_init.sh - Run ONCE at boot, not on app restarts
set -euo pipefail

MARKER="/run/pi-gateway-firewall-initialized"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "$MARKER" ]]; then
    echo "[firewall_init] Already initialized this boot cycle"
    if ! /usr/sbin/iptables-legacy -L AUTHENTICATED -n >/dev/null 2>&1; then
        echo "[firewall_init] AUTHENTICATED chain missing, re-running full init"
        rm -f "$MARKER"
    fi
fi

if [[ ! -f "$MARKER" ]]; then
    echo "[firewall_init] Running full firewall initialization..."
    "${SCRIPT_DIR}/firewall.sh"
    touch "$MARKER"
    echo "[firewall_init] Initialization complete, marker created at $MARKER"
fi