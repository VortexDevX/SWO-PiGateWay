# portal/utils.py

import re
import subprocess
import shutil
import logging
from typing import List, Dict, Any, Set, Optional

from flask import request, current_app

from .auth import check_device_authenticated, list_blocked_macs

logger = logging.getLogger(__name__)

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}([0-9A-Fa-f]{2})$")


def is_valid_mac(mac_address: str) -> bool:
    if not mac_address:
        return False
    return bool(MAC_RE.match(mac_address))


def normalize_mac(mac_address: Optional[str]) -> Optional[str]:
    if not mac_address:
        return None
    s = re.sub(r"[^0-9A-Fa-f]", "", mac_address).lower()
    if len(s) != 12:
        return None
    return ":".join(s[i : i + 2] for i in range(0, 12, 2))


def leases_path() -> str:
    try:
        p = current_app.config.get("DNSMASQ_LEASES")
        if p:
            return p
    except RuntimeError:
        pass
    return "/var/lib/misc/dnsmasq.leases"


def get_connected_devices() -> List[Dict[str, Any]]:
    devices: List[Dict[str, Any]] = []
    path = leases_path()
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 4:
                    mac = normalize_mac(parts[1])
                    ip = parts[2]
                    hostname = parts[3] if parts[3] != "*" else ""
                    if mac:
                        devices.append({"mac": mac, "ip": ip, "hostname": hostname})
    except FileNotFoundError:
        logger.debug("Leases file not found at %s", path)
    except Exception as e:
        logger.error("Error reading leases (%s): %s", path, e)
    return devices


def get_ip_for_mac(mac: str) -> Optional[str]:
    mac_norm = (normalize_mac(mac) or "").lower()
    if not mac_norm:
        return None
    for d in get_connected_devices():
        if d["mac"].lower() == mac_norm:
            return d["ip"]
    return None


def _neighbor_macs(lan_interface: Optional[str]) -> Set[str]:
    macs: Set[str] = set()
    if not lan_interface:
        return macs

    ip_cmd = shutil.which("ip")
    if ip_cmd:
        try:
            res = subprocess.run(
                [ip_cmd, "neigh", "show", "dev", lan_interface],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if "lladdr" in parts:
                        try:
                            idx = parts.index("lladdr")
                            raw_mac = parts[idx + 1] if idx + 1 < len(parts) else None
                            m = normalize_mac(raw_mac)
                            if m:
                                macs.add(m.lower())
                        except Exception:
                            continue
        except Exception as e:
            logger.debug("_neighbor_macs ip neigh error: %s", e)

    if not macs:
        try:
            with open("/proc/net/arp", "r", errors="ignore") as f:
                next(f, None)
                for line in f:
                    cols = [c for c in line.split() if c]
                    if len(cols) >= 6 and cols[5] == lan_interface:
                        m = normalize_mac(cols[3])
                        if m:
                            macs.add(m.lower())
        except Exception as e:
            logger.debug("_neighbor_macs error: %s", e)

    return macs


def enrich_connected_devices() -> Dict[str, Any]:
    """Enrich leases with iptables state for admin dashboard."""
    leases = get_connected_devices()

    try:
        lan_if = current_app.config.get("LAN_INTERFACE")
    except RuntimeError:
        lan_if = None

    neigh = _neighbor_macs(lan_if)
    if neigh:
        leases = [d for d in leases if d["mac"].lower() in neigh]

    blocked = list_blocked_macs()
    rows: List[Dict[str, Any]] = []
    authed_count = 0

    for ent in leases:
        mac = ent["mac"].lower()
        is_blocked = mac in blocked
        is_authed = False if is_blocked else check_device_authenticated(mac)
        if is_authed:
            authed_count += 1
        rows.append(
            {
                "ip": ent["ip"],
                "mac": mac,
                "hostname": ent["hostname"],
                "authenticated": is_authed,
                "blocked": is_blocked,
            }
        )

    return {
        "devices": rows,
        "stats": {"active_leases": len(leases), "authenticated": authed_count},
    }


def get_client_ip() -> str:
    if request.headers.get("X-Real-IP"):
        return request.headers["X-Real-IP"]
    if request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


def get_client_mac(ip: str, lan_interface: Optional[str] = None) -> Optional[str]:
    if not ip:
        return None

    try:
        cmd = ["ip", "neigh", "show", ip]
        if lan_interface:
            cmd.extend(["dev", lan_interface])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if res.returncode == 0 and res.stdout:
            parts = res.stdout.split()
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = normalize_mac(parts[idx + 1])
                    if mac:
                        return mac
    except Exception as e:
        logger.debug("get_client_mac ip neigh error: %s", e)

    try:
        with open("/proc/net/arp", "r", errors="ignore") as f:
            next(f, None)
            for line in f:
                cols = [c for c in line.split() if c]
                if len(cols) >= 6 and cols[0] == ip:
                    if lan_interface is None or cols[5] == lan_interface:
                        return normalize_mac(cols[3])
    except Exception as e:
        logger.debug("get_client_mac arp error: %s", e)

    return None
