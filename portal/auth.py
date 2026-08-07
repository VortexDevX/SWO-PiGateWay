# portal/auth.py
import subprocess
import logging
import os
import threading
from typing import Set
from flask import current_app

logger = logging.getLogger(__name__)

try:
    import fcntl
except ImportError:  # Windows test/development fallback; production gateway is Linux.
    fcntl = None

_thread_lock = threading.RLock()

# Lock file to prevent concurrent iptables edits (configurable)
LOCK_FILE = os.environ.get("IPTABLES_LOCK_FILE", "/tmp/pi-gateway-iptables.lock")
# allow override from environment so tests/other systems can use a different iptables/conntrack binaries
IPTABLES = os.environ.get("IPTABLES", "/usr/sbin/iptables-legacy")
CONNTRACK = os.environ.get("CONNTRACK", "/usr/sbin/conntrack")


def _env() -> dict:
    """Return LAN/WAN interface names from Flask config (read from .env during startup)."""
    return {
        "LAN": current_app.config.get("LAN_INTERFACE", None),
        "WAN": current_app.config.get("WAN_INTERFACE", None),
    }


def _run(
    cmd: list, log_output: bool = True, timeout: int = 8
) -> subprocess.CompletedProcess:
    """
    Run command with sudo -n (non-interactive). Returns subprocess.CompletedProcess.
    We capture output and return it for callers to inspect.
    """
    full_cmd = ["sudo", "-n"] + cmd
    cmd_str = " ".join(full_cmd)
    if log_output:
        logger.info("[IPTABLES] Running: %s", cmd_str)
    try:
        result = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=os.environ.copy(),
        )
        if log_output:
            logger.info("[IPTABLES] Result code=%d", result.returncode)
            if result.stdout:
                logger.debug("[IPTABLES] Stdout: %s", result.stdout.strip()[:1000])
            if result.stderr:
                logger.debug("[IPTABLES] Stderr: %s", result.stderr.strip()[:1000])
        return result
    except subprocess.TimeoutExpired:
        logger.error("[IPTABLES] TIMEOUT: %s", cmd_str)
        return subprocess.CompletedProcess(cmd, 1, "", "timeout")
    except Exception as e:
        logger.error("[IPTABLES] EXCEPTION: %s - %s", cmd_str, e)
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


class IptablesLock:
    """
    Simple flock-based lock ensuring only one process edits iptables at once.
    Creates containing directory for lockfile if needed.
    """

    def __init__(self):
        self.fd = None

    def __enter__(self):
        if fcntl is None:
            _thread_lock.acquire()
            return self
        try:
            os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
        except Exception:
            pass
        try:
            self.fd = open(LOCK_FILE, "w")
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except Exception as e:
            logger.error("Failed to acquire iptables lock: %s", e)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if fcntl is None:
            _thread_lock.release()
            return
        if self.fd:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                self.fd.close()
            except Exception:
                pass


def list_blocked_macs() -> Set[str]:
    """Return MACs explicitly blocked in FORWARD chain (-j DROP)."""
    macs: Set[str] = set()
    try:
        r = _run([IPTABLES, "-S", "FORWARD"], log_output=False)
        if r.returncode == 0 and r.stdout:
            for line in r.stdout.splitlines():
                if "-m mac --mac-source" in line and " -j DROP" in line:
                    parts = line.split()
                    try:
                        idx = parts.index("--mac-source")
                        mac = parts[idx + 1].lower()
                        macs.add(mac)
                    except (ValueError, IndexError):
                        continue
    except Exception as e:
        logger.error("list_blocked_macs error: %s", e)
    return macs


def _mac_in_chain(
    mac: str, chain: str, table: str = "filter", target: str = "ACCEPT"
) -> bool:
    """Generic check: does a mac rule exist in given chain/table with given target?"""
    mac = (mac or "").lower()
    try:
        if table == "filter":
            cmd = [IPTABLES, "-S", chain]
        else:
            cmd = [IPTABLES, "-t", table, "-S", chain]
        r = _run(cmd, log_output=False)
        if r.returncode == 0 and r.stdout:
            for line in r.stdout.splitlines():
                if mac in line.lower() and f" -j {target}" in line:
                    return True
    except Exception:
        pass
    return False


def _verify_rule_exists(
    mac: str, chain: str, table: str = "filter", target: str = "ACCEPT"
) -> bool:
    return _mac_in_chain(mac, chain, table, target)


def check_device_authenticated(mac_address: str) -> bool:
    """
    Return True if MAC is authenticated (either present in AUTHENTICATED chain
    or has a RETURN entry in CAPTIVE nat chain).
    """
    mac = (mac_address or "").lower()
    if not mac:
        return False
    if mac in list_blocked_macs():
        return False
    if _mac_in_chain(mac, "CAPTIVE", "nat", "RETURN"):
        return True
    if _mac_in_chain(mac, "AUTHENTICATED", "filter", "ACCEPT"):
        return True
    return False


def add_firewall_rule(mac: str) -> bool:
    """
    Add MAC to AUTHENTICATED (filter) and add RETURN entry in CAPTIVE (nat).
    Returns True on success.
    """
    mac = (mac or "").lower()
    if not mac:
        logger.warning("add_firewall_rule called with empty MAC")
        return False

    logger.info("=" * 60)
    logger.info("[ADD_RULE] Starting for MAC: %s", mac)
    ok = True

    with IptablesLock():
        # remove any existing block rules for this mac first
        _remove_block_rule(mac)

        # AUTHENTICATED chain (filter)
        already_exists = _mac_in_chain(mac, "AUTHENTICATED", "filter", "ACCEPT")
        logger.info(
            "[ADD_RULE] Rule already exists in AUTHENTICATED? %s", already_exists
        )
        if not already_exists:
            r1 = _run(
                [
                    IPTABLES,
                    "-A",
                    "AUTHENTICATED",
                    "-m",
                    "mac",
                    "--mac-source",
                    mac,
                    "-j",
                    "ACCEPT",
                ]
            )
            if r1.returncode != 0:
                logger.error(
                    "[ADD_RULE] FAILED to add AUTHENTICATED rule: %s", r1.stderr
                )
                ok = False
            else:
                if _verify_rule_exists(mac, "AUTHENTICATED", "filter", "ACCEPT"):
                    logger.info(
                        "[ADD_RULE] SUCCESS: AUTHENTICATED rule verified for %s", mac
                    )
                else:
                    logger.error("[ADD_RULE] FAILED: rule not found after adding")
                    ok = False

        # CAPTIVE chain (nat) - insert RETURN at top so it bypasses DNAT
        already_exists_captive = _mac_in_chain(mac, "CAPTIVE", "nat", "RETURN")
        logger.info(
            "[ADD_RULE] Rule already exists in CAPTIVE? %s", already_exists_captive
        )
        if not already_exists_captive:
            r2 = _run(
                [
                    IPTABLES,
                    "-t",
                    "nat",
                    "-I",
                    "CAPTIVE",
                    "1",
                    "-m",
                    "mac",
                    "--mac-source",
                    mac,
                    "-j",
                    "RETURN",
                ]
            )
            if r2.returncode != 0:
                logger.error("[ADD_RULE] FAILED to add CAPTIVE rule: %s", r2.stderr)
                ok = False
            else:
                if _verify_rule_exists(mac, "CAPTIVE", "nat", "RETURN"):
                    logger.info("[ADD_RULE] SUCCESS: CAPTIVE rule verified for %s", mac)
                else:
                    logger.error(
                        "[ADD_RULE] FAILED: CAPTIVE rule not found after adding"
                    )
                    ok = False

    logger.info(
        "[ADD_RULE] Final result for %s: %s", mac, "SUCCESS" if ok else "FAILED"
    )
    logger.info("=" * 60)
    return ok


def _remove_block_rule(mac: str) -> None:
    """Internal: remove DROP rules for this mac in FORWARD chain."""
    mac = (mac or "").lower()
    try:
        r = _run([IPTABLES, "-S", "FORWARD"], log_output=False)
        if r.returncode == 0 and r.stdout:
            for line in r.stdout.splitlines():
                if (
                    "-m mac --mac-source" in line
                    and mac in line.lower()
                    and " -j DROP" in line
                ):
                    parts = line.replace("-A", "-D").split()
                    _run([IPTABLES] + parts[1:])
    except Exception as e:
        logger.debug("_remove_block_rule error: %s", e)


def remove_firewall_rule(mac_address: str) -> bool:
    """Remove MAC from CAPTIVE (nat RETURN) and AUTHENTICATED (filter ACCEPT)."""
    mac = (mac_address or "").lower()
    if not mac:
        return False
    logger.info("[REMOVE_RULE] Removing rules for MAC: %s", mac)
    with IptablesLock():
        # Remove from CAPTIVE (nat)
        try:
            r = _run([IPTABLES, "-t", "nat", "-S", "CAPTIVE"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if mac in line.lower() and " -j RETURN" in line:
                        # -A CAPTIVE ... -> -D CAPTIVE ...
                        delete_cmd = line.replace("-A ", "-D ", 1).split()
                        _run([IPTABLES, "-t", "nat"] + delete_cmd)
        except Exception as e:
            logger.error("Error removing CAPTIVE rule: %s", e)

        # Remove from AUTHENTICATED (filter)
        try:
            r = _run([IPTABLES, "-S", "AUTHENTICATED"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if mac in line.lower() and " -j ACCEPT" in line:
                        # -A AUTHENTICATED ... -> -D AUTHENTICATED ...
                        delete_cmd = line.replace("-A ", "-D ", 1).split()
                        _run([IPTABLES] + delete_cmd)
        except Exception as e:
            logger.error("Error removing AUTHENTICATED rule: %s", e)

    logger.info("[REMOVE_RULE] Completed for %s", mac)
    return True


def block_mac(mac_address: str) -> bool:
    """Insert a DROP rule for the MAC in FORWARD chain (block internet)."""
    env = _env()
    mac = (mac_address or "").lower()
    if not mac:
        return False
    logger.info("[BLOCK] Blocking MAC: %s", mac)
    with IptablesLock():
        if mac in list_blocked_macs():
            logger.info("[BLOCK] Already blocked: %s", mac)
            return True
        remove_firewall_rule(mac)
        r = _run(
            [
                IPTABLES,
                "-I",
                "FORWARD",
                "1",
                "-i",
                env["LAN"],
                "-m",
                "mac",
                "--mac-source",
                mac,
                "-j",
                "DROP",
            ]
        )
        if r.returncode != 0:
            logger.error("[BLOCK] Failed for %s: %s", mac, r.stderr)
            return False
    logger.info("[BLOCK] Success: %s", mac)
    return True


def unblock_mac(mac_address: str) -> bool:
    """Remove DROP rule(s) for MAC in FORWARD chain."""
    mac = (mac_address or "").lower()
    if not mac:
        return False
    logger.info("[UNBLOCK] Unblocking MAC: %s", mac)
    with IptablesLock():
        _remove_block_rule(mac)
    logger.info("[UNBLOCK] Success: %s", mac)
    return True


def list_authenticated_macs() -> Set[str]:
    """Return set of MACs present in AUTHENTICATED chain."""
    macs: Set[str] = set()
    try:
        r = _run([IPTABLES, "-S", "AUTHENTICATED"], log_output=False)
        if r.returncode == 0 and r.stdout:
            for line in r.stdout.splitlines():
                if "-m mac --mac-source" in line and " -j ACCEPT" in line:
                    parts = line.split()
                    try:
                        idx = parts.index("--mac-source")
                        mac = parts[idx + 1].lower()
                        macs.add(mac)
                    except (ValueError, IndexError):
                        continue
    except Exception as e:
        logger.error("list_authenticated_macs error: %s", e)
    return macs


def kick_all() -> None:
    """Remove all AUTHENTICATED and CAPTIVE RETURN rules (force re-auth)."""
    logger.info("[KICK_ALL] Removing all auth rules")
    with IptablesLock():
        try:
            r = _run([IPTABLES, "-S", "AUTHENTICATED"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if " -j ACCEPT" in line and "-m mac --mac-source" in line:
                        parts = line.replace("-A", "-D").split()
                        _run([IPTABLES] + parts[1:])
        except Exception:
            pass
        try:
            r = _run([IPTABLES, "-t", "nat", "-S", "CAPTIVE"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if " -j RETURN" in line and "-m mac --mac-source" in line:
                        parts = line.replace("-A", "-D").split()
                        _run([IPTABLES, "-t", "nat"] + parts[1:])
        except Exception:
            pass
    logger.info("[KICK_ALL] Done")


def cleanup_inactive_rules(active_macs: Set[str]) -> None:
    """Remove auth rules for MACs not in active_macs."""
    active_macs = {m.lower() for m in active_macs}
    with IptablesLock():
        try:
            r = _run([IPTABLES, "-S", "AUTHENTICATED"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if "-m mac --mac-source" in line and " -j ACCEPT" in line:
                        parts = line.split()
                        try:
                            idx = parts.index("--mac-source")
                            mac = parts[idx + 1].lower()
                            if mac not in active_macs:
                                del_parts = line.replace("-A", "-D").split()
                                _run([IPTABLES] + del_parts[1:])
                        except (ValueError, IndexError):
                            continue
        except Exception:
            pass
        try:
            r = _run([IPTABLES, "-t", "nat", "-S", "CAPTIVE"], log_output=False)
            if r.returncode == 0 and r.stdout:
                for line in r.stdout.splitlines():
                    if "-m mac --mac-source" in line and " -j RETURN" in line:
                        parts = line.split()
                        try:
                            idx = parts.index("--mac-source")
                            mac = parts[idx + 1].lower()
                            if mac not in active_macs:
                                del_parts = line.replace("-A", "-D").split()
                                _run([IPTABLES, "-t", "nat"] + del_parts[1:])
                        except (ValueError, IndexError):
                            continue
        except Exception:
            pass


def clear_conntrack_for_ip(ip: str) -> None:
    """Clear conntrack entries for a client IP (used after changing iptables)."""
    if not ip:
        return
    logger.info("[CONNTRACK] Clearing for IP: %s", ip)
    for cmd in (
        [CONNTRACK, "-D", "-s", ip],
        [CONNTRACK, "-D", "-d", ip],
    ):
        try:
            subprocess.run(
                ["sudo", "-n"] + cmd,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except Exception:
            pass
