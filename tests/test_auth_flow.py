# tests/test_auth_flow.py

from portal import auth
from portal import admin
from portal import create_app

from flask import Flask, session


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

    monkeypatch.setattr(auth, "_run", lambda a, **_kwargs: fake_run(a))
    # Blocked must force False even if allow rules exist
    assert auth.check_device_authenticated(mac) is False


def test_add_firewall_rule_unblocks_first(monkeypatch):
    mac = "aa:bb:cc:dd:ee:ff"
    calls = []

    authenticated_added = False
    captive_added = False

    def fake_run(args):
        nonlocal authenticated_added, captive_added
        calls.append(tuple(args))

        if "-A" in args and "AUTHENTICATED" in args:
            authenticated_added = True
        elif "-I" in args and "CAPTIVE" in args:
            captive_added = True
        elif "-S" in args and "AUTHENTICATED" in args:
            output = (
                f"-A AUTHENTICATED -m mac --mac-source {mac} -j ACCEPT\n"
                if authenticated_added
                else ""
            )
            return CP(0, output)
        elif "-S" in args and "CAPTIVE" in args:
            output = (
                f"-A CAPTIVE -m mac --mac-source {mac} -j RETURN\n"
                if captive_added
                else ""
            )
            return CP(0, output)

        return CP(0, "")

    monkeypatch.setattr(auth, "_run", lambda a, **_kwargs: fake_run(a))

    ok = auth.add_firewall_rule(mac)
    assert ok is True
    # AUTHENTICATED ACCEPT and CAPTIVE RETURN attempted
    assert any("-A" in c and "AUTHENTICATED" in c for c in calls)
    assert any("-I" in c and "CAPTIVE" in c and "RETURN" in c for c in calls)


def test_manager_can_use_read_only_admin_views():
    app = Flask(__name__)
    app.secret_key = "test-only-secret"
    with app.test_request_context("/"):
        session.update(employee_id=2, role="manager")
        allowed, _, _ = admin._check_admin_access()
        assert allowed is True


def test_manager_cannot_run_admin_only_mutations():
    app = Flask(__name__)
    app.secret_key = "test-only-secret"
    with app.test_request_context("/"):
        session.update(employee_id=2, role="manager")
        allowed, response, status = admin._check_admin_access(admin_only=True)
        assert allowed is False
        assert status == 403
        assert response.get_json()["error"] == "Administrator role required"


def test_admin_mutation_requires_csrf_token(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "gateway.log"))
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()

    response = client.post("/admin/api/disconnect", json={"mac": "aa:bb:cc:dd:ee:ff"})

    assert response.status_code == 400
    assert b"CSRF validation failed" in response.data


def test_trusted_frontend_origin_gets_credentialed_cors_headers(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "gateway.log"))
    monkeypatch.setenv("ALLOWED_BROWSER_ORIGINS", "https://dashboard.example.com")
    app = create_app()
    app.config.update(TESTING=True)

    response = app.test_client().get(
        "/api/v1/auth/csrf", headers={"Origin": "https://dashboard.example.com"}
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == (
        "https://dashboard.example.com"
    )
    assert response.headers["Access-Control-Allow-Credentials"] == "true"


def test_admin_mutation_accepts_session_bound_csrf_then_checks_auth(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "gateway.log"))
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()
    token_response = client.get("/api/v1/auth/csrf")
    token = token_response.get_json()["csrf_token"]

    response = client.post(
        "/admin/api/disconnect",
        json={"mac": "aa:bb:cc:dd:ee:ff"},
        headers={"X-CSRFToken": token},
    )

    assert token_response.status_code == 200
    assert response.status_code == 401


def test_device_delete_cleans_remote_record_and_local_firewall(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "gateway.log"))
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()
    token = client.get("/api/v1/auth/csrf").get_json()["csrf_token"]
    with client.session_transaction() as flask_session:
        flask_session.update(
            employee_id=1,
            employee_code="ADMIN001",
            full_name="Admin",
            role="admin",
        )

    monkeypatch.setattr(
        admin.api_client,
        "get_device",
        lambda _device_id: {"mac_address": "AA:BB:CC:DD:EE:FF"},
    )
    monkeypatch.setattr(
        admin.api_client, "delete_device", lambda _device_id: {"success": True}
    )
    removed = []
    unblocked = []
    monkeypatch.setattr(admin, "remove_firewall_rule", removed.append)
    monkeypatch.setattr(admin, "unblock_mac", unblocked.append)

    response = client.delete(
        "/admin/api/devices/9/delete", headers={"X-CSRFToken": token}
    )

    assert response.status_code == 200
    assert response.get_json()["ok"] is True
    assert removed == ["aa:bb:cc:dd:ee:ff"]
    assert unblocked == ["aa:bb:cc:dd:ee:ff"]
