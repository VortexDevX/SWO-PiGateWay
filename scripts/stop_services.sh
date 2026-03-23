#!/bin/bash
set -euo pipefail
echo "[stop] Stopping services"
sudo systemctl stop pi-gateway || true
sudo systemctl stop nginx || true
sudo systemctl stop dnsmasq || true
echo "[stop] Done"