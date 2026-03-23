# tests/test_auth_flow.py

import types
from portal import auth


class CP:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_check_device_authenticated_blocked(monkeypatch):
    mac = "9c:fc:e8:f2:ab:de"

    def fake_run(args, capture_output=True, text=True):
        cmd = " ".join(args)
        if "-S FORWARD" in cmd:
            # Block exists
            return CP(0, f"-A FORWARD -i eth0 -m mac --mac-source {mac} -j DROP\n")
        if "-t nat -S CAPTIVE" in cmd:
            return CP(0, f"-A CAPTIVE -m mac --mac-source {mac} -j RETURN\n")
        if "-S AUTHENTICATED" in cmd:
            return CP(0, f"-A AUTHENTICATED -m mac --mac-source {mac} -j ACCEPT\n")
        return CP(0, "")

    monkeypatch.setattr(auth, "_run", lambda a: fake_run(a))
    # Blocked must force False even if allow rules exist
    assert auth.check_device_authenticated(mac) is False


def test_add_firewall_rule_unblocks_first(monkeypatch):
    mac = "aa:bb:cc:dd:ee:ff"
    calls = []

    def fake_unblock(m):
        calls.append(("unblock", m))
        return True

    def fake_run(args):
        calls.append(tuple(args))
        # simulate success
        return CP(0, "")

    monkeypatch.setattr(auth, "unblock_mac", fake_unblock)
    monkeypatch.setattr(auth, "_run", lambda a: fake_run(a))

    ok = auth.add_firewall_rule(mac)
    assert ok is True
    assert ("unblock", mac) in calls
    # AUTHENTICATED ACCEPT and CAPTIVE RETURN attempted
    cmd_strs = [" ".join(c) for c in calls if isinstance(c, tuple) and isinstance(c[0], str) and c[0].startswith("/")]
    assert any(" -S AUTHENTICATED" not in " ".join(calls) for _ in [0])  # don't care here
    assert any("iptables -A AUTHENTICATED" in s for s in cmd_strs)
    assert any("iptables -t nat -I CAPTIVE 1" in s for s in cmd_strs)