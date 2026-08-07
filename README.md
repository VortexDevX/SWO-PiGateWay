# Pi Gateway

Raspberry Pi captive portal and network-access controller for Employee Management. The Flask/Gunicorn application authenticates users against Employee API and manages local firewall/conntrack access.

## Important boundary

This component must be accepted on a real, safely recoverable network gateway. Unit tests do not prove DHCP, DNS, captive-portal detection, forwarding, NAT, firewall, or conntrack behavior.

The installer defaults to `/opt/pi-gateway-v2` on the target gateway and creates `pi-gateway.service`. The copy at `/opt/Employee-Management/pi-gateway` on the Ubuntu API server is source storage only and intentionally has no service.

## Target setup

```bash
cp .env.example .env
# Discover interfaces with ip link and edit every deployment-specific value.
sudo ./setup.sh
```

Before running it, confirm console/physical rollback access. The installer changes IP forwarding, dnsmasq/nginx, sudoers, systemd, and firewall state.

Required configuration includes the actual LAN/WAN interfaces/subnet, a strong unique `SECRET_KEY`, a `PI_GATEWAY_API_KEY` matching Employee API, exact browser origins, and a cookie policy that matches real HTTP/HTTPS topology.

## Local application verification

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check portal scripts tests
python -m compileall -q portal scripts
```

The target-hardware acceptance matrix and deployment rules are in the repository [Testing](../docs/TESTING.md) and [Deployment](../docs/DEPLOYMENT.md) guides.
