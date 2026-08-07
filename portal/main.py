# portal/main.py
"""
Captive Portal Routes for Pi-Gateway

This module handles:
1. Captive portal detection endpoints (for iOS, Android, Windows)
2. Form-based login/register routes (HTML templates)
3. JSON API routes (for SPA/AJAX)
4. Gateway SSO redirect to frontend dashboard
5. Session restoration from MAC for returning users
"""

from datetime import datetime, timedelta, timezone
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    current_app,
    Response,
    jsonify,
)
from flask_wtf.csrf import generate_csrf

from .utils import get_client_mac, get_client_ip, normalize_mac
from .auth import (
    add_firewall_rule,
    remove_firewall_rule,
    check_device_authenticated,
    clear_conntrack_for_ip,
)
from . import api_client, csrf

bp = Blueprint("main", __name__)


def _utcnow():
    return datetime.now(timezone.utc)


def _utcnow_iso():
    return _utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _get_mac():
    """Get client MAC using real IP (works behind nginx)."""
    ip = get_client_ip()
    lan_if = current_app.config.get("LAN_INTERFACE")
    return normalize_mac(get_client_mac(ip, lan_if))


def _session_valid() -> bool:
    """Check if current session is valid (has employee_id and not expired)."""
    employee_id = session.get("employee_id")
    if not employee_id:
        return False

    expires_at_str = session.get("auth_expires_at")
    if expires_at_str:
        try:
            expires_at = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
            if expires_at < _utcnow():
                current_app.logger.info(
                    "[SESSION] Session expired for employee_id=%s", employee_id
                )
                return False
        except (ValueError, TypeError):
            pass

    return True


def _restore_session_from_mac(mac: str) -> bool:
    """
    Try to restore Flask session from MAC address lookup.
    Called when MAC is authenticated (firewall) but Flask session is empty.

    Returns True if session was restored, False otherwise.
    """
    if not mac:
        return False

    current_app.logger.info("[SESSION] Attempting to restore session from MAC: %s", mac)

    try:
        # Look up device by MAC
        device = api_client.get_device_by_mac(mac)
        if not device:
            current_app.logger.warning("[SESSION] No device found for MAC: %s", mac)
            return False

        employee_id = device.get("employee_id")
        if not employee_id:
            current_app.logger.warning("[SESSION] Device has no employee_id")
            return False

        # Check if device is blocked
        if device.get("is_blocked"):
            current_app.logger.warning("[SESSION] Device is blocked: %s", mac)
            return False

        # Get employee info
        employee = api_client.get_employee_by_id(employee_id)
        if not employee:
            current_app.logger.warning("[SESSION] Employee not found: %s", employee_id)
            return False

        # Check if employee is active
        if not employee.get("is_active", True):
            current_app.logger.warning(
                "[SESSION] Employee is inactive: %s", employee_id
            )
            return False

        # Restore session
        session_hours = current_app.config.get("SESSION_HOURS", 24)
        expires_at = _utcnow() + timedelta(hours=session_hours)

        session["employee_id"] = employee_id
        session["employee_code"] = employee.get("employee_code", "")
        session["full_name"] = employee.get("full_name", "")
        session["role"] = employee.get("role", "employee")
        session["device_mac"] = mac
        session["auth_expires_at"] = expires_at.isoformat()
        session["session_start"] = _utcnow_iso()
        session["restored_from_mac"] = True  # Flag to indicate restored session
        session.permanent = True

        current_app.logger.info(
            "[SESSION] Session restored for %s (employee_id=%s)",
            employee.get("employee_code"),
            employee_id,
        )
        return True

    except Exception as e:
        current_app.logger.error("[SESSION] Error restoring session: %s", e)
        return False


# =============================================================================
# CAPTIVE PORTAL DETECTION ENDPOINTS
# =============================================================================


@bp.route("/generate_204")
def generate_204():
    """Android/Chrome captive portal detection."""
    mac = _get_mac()

    # If MAC is authenticated, try to ensure session exists
    if mac and check_device_authenticated(mac):
        if not _session_valid():
            _restore_session_from_mac(mac)
        return Response(status=204)

    return redirect(url_for("main.login"))


@bp.route("/gen_204")
def gen_204():
    return generate_204()


@bp.route("/connecttest.txt")
def connecttest():
    """Windows NCSI captive portal detection."""
    mac = _get_mac()

    if mac and check_device_authenticated(mac):
        if not _session_valid():
            _restore_session_from_mac(mac)
        return Response("Microsoft Connect Test", status=200, mimetype="text/plain")

    return redirect(url_for("main.login"))


@bp.route("/ncsi.txt")
def ncsi():
    return connecttest()


@bp.route("/hotspot-detect.html")
def hotspot_detect():
    """Apple/iOS captive portal detection."""
    mac = _get_mac()

    if mac and check_device_authenticated(mac):
        if not _session_valid():
            _restore_session_from_mac(mac)
        return Response(
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
            status=200,
            mimetype="text/html",
        )

    return redirect(url_for("main.login"))


@bp.route("/library/test/success.html")
def apple_success():
    return hotspot_detect()


@bp.route("/redirect")
def redirect_portal():
    return redirect(url_for("main.login"))


@bp.route("/favicon.ico")
def favicon():
    return Response(status=204)


# =============================================================================
# FORM-BASED CAPTIVE PORTAL ROUTES (HTML Templates)
# =============================================================================


@bp.route("/")
def index():
    """Landing page - redirect to login or show success if authenticated."""
    mac = _get_mac()

    # Case 1: Full auth (firewall + valid session)
    if mac and check_device_authenticated(mac) and _session_valid():
        current_app.logger.info("[INDEX] Full auth - redirecting to success")
        return redirect(url_for("main.success"))

    # Case 2: Firewall auth but no session - try to restore from MAC
    if mac and check_device_authenticated(mac):
        current_app.logger.info(
            "[INDEX] MAC authenticated but no session - trying to restore"
        )
        if _restore_session_from_mac(mac):
            current_app.logger.info("[INDEX] Session restored - redirecting to success")
            return redirect(url_for("main.success"))
        else:
            # MAC is authenticated but we can't identify the user
            # This could happen if device was registered but employee deleted
            current_app.logger.warning(
                "[INDEX] Could not restore session - showing basic success"
            )
            # Remove the orphan firewall rule
            remove_firewall_rule(mac)

    # Case 3: Not authenticated - go to login
    return redirect(url_for("main.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    """
    Captive Portal Login (Form-based)

    GET: Show login form
    POST: Process login with employee_code + TOTP
    """
    mac = _get_mac()

    # Check if already authenticated
    if mac and check_device_authenticated(mac):
        if _session_valid():
            return redirect(url_for("main.success"))
        # Try to restore session
        if _restore_session_from_mac(mac):
            return redirect(url_for("main.success"))

    if request.method == "GET":
        return render_template("login.html")

    # POST - Process login form
    employee_code = (request.form.get("employee_code") or "").strip().upper()
    password = request.form.get("password") or ""
    totp_code = (request.form.get("totp_code") or "").strip()

    current_app.logger.info("[LOGIN] Attempt for employee_code=%s", employee_code)

    # Validate input
    if not employee_code or not password:
        flash("Please enter your Employee Code and password", "error")
        return render_template("login.html")

    if not totp_code:
        flash("Please enter your TOTP code from Google Authenticator", "error")
        return render_template("login.html", employee_code=employee_code)

    # Verify both factors through the employee API.
    login_result = api_client.login_with_totp(employee_code, password, totp_code)
    if not login_result.get("success"):
        error_msg = login_result.get("error", "Invalid credentials")
        flash(
            "Authentication failed. Check your password and authenticator code.",
            "error",
        )
        current_app.logger.warning("[LOGIN] Authentication failed: %s", error_msg)
        return render_template("login.html", employee_code=employee_code)

    employee_id = login_result.get("employee_id")
    full_name = login_result.get("full_name", "")
    role = login_result.get("role", "employee")

    # Step 3: Get client info
    client_ip = get_client_ip()

    if not mac:
        current_app.logger.error("[LOGIN] Could not determine client MAC address")
        flash("Could not identify your device. Please try again.", "error")
        return render_template("login.html", employee_code=employee_code)

    # Step 4: Check/Register Device
    device = api_client.check_device_registered(employee_id, mac)

    if device is None:
        # New device - register it
        reg_result = api_client.register_device(
            employee_id=employee_id,
            mac_address=mac,
            ip_address=client_ip,
            device_name=f"Device-{mac[-5:].replace(':', '')}",
            device_type="unknown",
        )
        if not reg_result.get("success") and not reg_result.get("already_exists"):
            current_app.logger.warning(
                "[LOGIN] Device registration failed: %s", reg_result.get("error")
            )
    elif device.get("is_blocked"):
        flash("This device has been blocked. Please contact administrator.", "error")
        current_app.logger.warning(
            "[LOGIN] Blocked device attempt: mac=%s, employee=%s", mac, employee_code
        )
        return render_template("login.html", employee_code=employee_code)

    # Step 5: Add firewall rule (grant internet access)
    if not add_firewall_rule(mac):
        current_app.logger.error("[LOGIN] Failed to add firewall rule for MAC=%s", mac)
        flash("Failed to authorize network access. Please try again.", "error")
        return render_template("login.html", employee_code=employee_code)

    current_app.logger.info("[LOGIN] Firewall rule added for MAC=%s", mac)

    # Clear any stale conntrack entries
    if client_ip:
        clear_conntrack_for_ip(client_ip)

    # Step 6: Start session telemetry
    session_start = _utcnow_iso()
    api_client.start_session(employee_id, mac, session_start)

    # Step 7: Store session data
    session_hours = current_app.config.get("SESSION_HOURS", 24)
    expires_at = _utcnow() + timedelta(hours=session_hours)

    session["employee_id"] = employee_id
    session["employee_code"] = employee_code
    session["full_name"] = full_name
    session["role"] = role
    session["device_mac"] = mac
    session["auth_expires_at"] = expires_at.isoformat()
    session["session_start"] = session_start
    session["access_token"] = login_result.get("access_token")
    session.permanent = True

    current_app.logger.info(
        "[LOGIN] Session created for %s (expires: %s)",
        employee_code,
        expires_at.isoformat(),
    )

    # Step 8: Get gateway token for SSO
    current_app.logger.info(
        "[LOGIN] Getting gateway token for employee_id=%s", employee_id
    )
    gateway_token = api_client.get_gateway_token(employee_id)

    if gateway_token:
        current_app.logger.info(
            "[LOGIN] Gateway token created: %s...", gateway_token[:20]
        )
        return redirect(url_for("main.success", gateway_token=gateway_token))
    else:
        current_app.logger.warning(
            "[LOGIN] Gateway token failed - will try again on success page"
        )
        return redirect(url_for("main.success"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    """
    TOTP Registration (Form-based)

    GET: Show registration form
    POST: Process registration and show QR code
    """
    if request.method == "GET":
        return render_template("register.html")

    # POST - Process registration
    employee_code = (request.form.get("employee_code") or "").strip().upper()
    password = request.form.get("password") or ""

    if not employee_code or not password:
        flash("Please enter your Employee Code and password", "error")
        return render_template("register.html")

    current_app.logger.info("[REGISTER] Attempt for employee_code=%s", employee_code)

    employee_lookup = api_client.authenticate_user(employee_code, password)

    if not employee_lookup.get("success"):
        error_msg = employee_lookup.get("error", "Employee not found")
        if employee_lookup.get("not_found"):
            flash("Employee not found. Please check your Employee Code.", "error")
        else:
            flash(f"Error: {error_msg}", "error")
        return render_template("register.html", employee_code=employee_code)

    full_name = employee_lookup.get("full_name", "")
    setup_token = employee_lookup.get("setup_token")
    if employee_lookup.get("totp_required") or not setup_token:
        flash("TOTP is already configured. Please sign in.", "info")
        return redirect(url_for("main.login"))

    # Register for TOTP
    reg_result = api_client.register_employee(setup_token)

    if reg_result.get("success"):
        current_app.logger.info("[REGISTER] TOTP setup initiated for %s", employee_code)
        return render_template(
            "qr_setup.html",
            employee_code=employee_code,
            full_name=full_name,
            enrollment=employee_code,
            qr_code=reg_result.get("qr_code_url", "").replace(
                "data:image/png;base64,", ""
            ),
            secret=reg_result.get("totp_secret"),
            confirmation_token=reg_result.get("confirmation_token"),
        )
    elif reg_result.get("already_registered"):
        flash("You are already registered. Please login with your TOTP code.", "info")
        return redirect(url_for("main.login"))
    else:
        flash(
            f"Registration failed: {reg_result.get('error', 'Unknown error')}", "error"
        )
        return render_template("register.html", employee_code=employee_code)


@bp.route("/register/confirm", methods=["POST"])
def confirm_registration():
    """Confirm provisional TOTP setup before storing its secret."""
    confirmation_token = request.form.get("confirmation_token") or ""
    totp_code = (request.form.get("totp_code") or "").strip()
    if not confirmation_token or len(totp_code) != 6 or not totp_code.isdigit():
        flash("Enter the 6-digit code from your authenticator app.", "error")
        return redirect(url_for("main.register"))

    result = api_client.confirm_employee_totp(confirmation_token, totp_code)
    if not result.get("success"):
        flash(result.get("error", "TOTP confirmation failed"), "error")
        return redirect(url_for("main.register"))

    flash("Authenticator setup confirmed. You can now sign in.", "success")
    return redirect(url_for("main.login"))


@bp.route("/success")
def success():
    """Success page with SSO link."""
    employee_id = session.get("employee_id")
    employee_code = session.get("employee_code", "")
    full_name = session.get("full_name", "Employee")
    mac = _get_mac()

    current_app.logger.info(
        "[SUCCESS] Session data: employee_id=%s, employee_code=%s",
        employee_id,
        employee_code,
    )

    # If no valid session, try to restore from MAC
    if not employee_id and mac and check_device_authenticated(mac):
        current_app.logger.info(
            "[SUCCESS] No session but MAC authenticated - restoring"
        )
        if _restore_session_from_mac(mac):
            employee_id = session.get("employee_id")
            employee_code = session.get("employee_code", "")
            full_name = session.get("full_name", "Employee")

    # If still no session, redirect to login
    if not employee_id:
        current_app.logger.warning(
            "[SUCCESS] No employee_id in session - redirecting to login"
        )
        flash("Session expired. Please login again.", "info")
        return redirect(url_for("main.login"))

    # Check session expiration
    if not _session_valid():
        current_app.logger.warning("[SUCCESS] Session expired - redirecting to login")
        flash("Session expired. Please login again.", "info")
        return redirect(url_for("main.login"))

    # Get gateway token from URL or generate new one
    gateway_token = request.args.get("gateway_token")

    # If no token in URL, generate one now
    if not gateway_token:
        current_app.logger.info(
            "[SUCCESS] No token in URL, generating for employee_id=%s", employee_id
        )
        gateway_token = api_client.get_gateway_token(employee_id)
        if gateway_token:
            current_app.logger.info(
                "[SUCCESS] Gateway token generated: %s...", gateway_token[:20]
            )
        else:
            current_app.logger.error("[SUCCESS] Failed to generate gateway token!")
    else:
        current_app.logger.info(
            "[SUCCESS] Using token from URL: %s...", gateway_token[:20]
        )

    frontend_url = current_app.config.get("FRONTEND_URL", "http://172.17.1.1/app")
    api_base = current_app.config.get(
        "API_BASE_URL", "https://emp-manan.mvlab.cloud"
    )

    current_app.logger.info(
        "[SUCCESS] frontend_url: %s, api_base: %s", frontend_url, api_base
    )

    if gateway_token:
        dashboard_url = (
            f"{api_base}/api/v1/auth/gateway-login"
            f"?token={gateway_token}"
            f"&redirect_uri={frontend_url}"
        )
        has_sso = True
        current_app.logger.info("[SUCCESS] SSO URL created: %s", dashboard_url[:100])
    else:
        dashboard_url = frontend_url
        has_sso = False
        current_app.logger.warning("[SUCCESS] No gateway token - direct link only")

    return render_template(
        "success.html",
        employee_code=employee_code,
        full_name=full_name,
        dashboard_url=dashboard_url,
        has_sso=has_sso,
    )


@bp.route("/logout", methods=["POST"])
def logout():
    """Logout and end session - also removes firewall rule."""
    employee_id = session.get("employee_id")
    mac = session.get("device_mac")
    session_start = session.get("session_start")
    employee_code = session.get("employee_code", "unknown")

    current_app.logger.info(
        "[LOGOUT] Logging out: employee_code=%s, mac=%s", employee_code, mac
    )

    # End telemetry session
    if employee_id and mac and session_start:
        api_client.end_session(
            employee_id=employee_id,
            device_mac=mac,
            session_start=session_start,
            session_end=_utcnow_iso(),
        )
        current_app.logger.info("[LOGOUT] Telemetry session ended")

    # Remove firewall rule (revoke internet access)
    if mac:
        remove_firewall_rule(mac)
        current_app.logger.info("[LOGOUT] Firewall rule removed for MAC=%s", mac)

        # Clear conntrack for this device
        client_ip = get_client_ip()
        if client_ip:
            clear_conntrack_for_ip(client_ip)

    api_client.revoke_user_session()

    # Clear session
    session.clear()

    current_app.logger.info("[LOGOUT] Session cleared, redirecting to login")
    flash("You have been logged out.", "info")
    return redirect(url_for("main.login"))


# =============================================================================
# JSON API ROUTES (for SPA/AJAX calls)
# =============================================================================


@bp.route("/api/v1/auth/login", methods=["POST"])
@csrf.exempt
def api_login():
    """JSON Login endpoint (for SPA/frontend)"""
    data = request.json or {}
    employee_code = (data.get("employee_code") or "").strip().upper()
    password = (data.get("password") or "").strip()
    totp_code = (data.get("totp") or data.get("totp_code") or "").strip()

    current_app.logger.info("[API LOGIN] %s", employee_code)

    if not employee_code or not password:
        return jsonify({"detail": "Employee Code and Password are required"}), 400

    # 1. Resolve employee
    auth_result = api_client.authenticate_user(employee_code, password)
    if not auth_result.get("success"):
        return jsonify({"detail": auth_result.get("error", "Invalid credentials")}), 401

    employee_id = auth_result.get("employee_id")

    # 2. Check TOTP status
    if not totp_code:
        setup_token = auth_result.get("setup_token")
        if not setup_token:
            return jsonify({"detail": "TOTP setup could not be started"}), 409
        reg_result = api_client.register_employee(setup_token)

        if reg_result.get("success"):
            return jsonify(
                {
                    "status": "setup_required",
                    "qr_code_url": reg_result.get("qr_code_url"),
                    "totp_secret": reg_result.get("totp_secret"),
                    "confirmation_token": reg_result.get("confirmation_token"),
                    "detail": "TOTP setup required",
                }
            )

        if reg_result.get("already_registered"):
            return jsonify(
                {
                    "status": "totp_required",
                    "detail": "TOTP code required",
                }
            )

        return jsonify(
            {"detail": reg_result.get("error", "Failed to check TOTP status")}
        ), 500

    # 3. Full login
    login_result = api_client.login_with_totp(employee_code, password, totp_code)
    if not login_result.get("success"):
        return jsonify(
            {"detail": login_result.get("error", "Invalid credentials")}
        ), 401

    # 4. Device registration & firewall (if on captive network)
    mac = _get_mac()
    client_ip = get_client_ip()

    if mac:
        device = api_client.check_device_registered(employee_id, mac)
        if device is None:
            api_client.register_device(
                employee_id=employee_id,
                mac_address=mac,
                ip_address=client_ip,
                device_name=f"Device-{mac[-5:].replace(':', '')}",
                device_type="unknown",
            )
        elif device.get("is_blocked"):
            return jsonify({"detail": "Device is blocked"}), 403

        if not add_firewall_rule(mac):
            return jsonify({"detail": "Failed to authorize device access"}), 500

        if client_ip:
            clear_conntrack_for_ip(client_ip)

    # 5. Session telemetry
    session_start = _utcnow_iso()
    if mac:
        api_client.start_session(employee_id, mac, session_start)

    # 6. Session Cookie
    session_hours = current_app.config.get("SESSION_HOURS", 24)
    expires_at = _utcnow() + timedelta(hours=session_hours)

    session["employee_id"] = employee_id
    session["employee_code"] = employee_code
    session["full_name"] = auth_result.get("full_name")
    session["role"] = auth_result.get("role", "employee")
    session["device_mac"] = mac
    session["auth_expires_at"] = expires_at.isoformat()
    session["session_start"] = session_start
    session["access_token"] = login_result.get("access_token")
    session.permanent = True

    return jsonify(
        {
            "status": "success",
            "access_token": login_result.get("access_token"),
            "token_type": login_result.get("token_type", "bearer"),
            "employee_id": employee_id,
            "employee_code": employee_code,
            "role": auth_result.get("role", "employee"),
            "full_name": auth_result.get("full_name"),
        }
    )


@bp.route("/api/v1/auth/logout", methods=["POST"])
def api_logout():
    """JSON logout endpoint - also removes firewall rule."""
    employee_id = session.get("employee_id")
    mac = session.get("device_mac")
    session_start = session.get("session_start")

    # End telemetry
    if employee_id and mac and session_start:
        api_client.end_session(
            employee_id=employee_id,
            device_mac=mac,
            session_start=session_start,
            session_end=_utcnow_iso(),
        )

    # Remove firewall rule
    if mac:
        remove_firewall_rule(mac)
        client_ip = get_client_ip()
        if client_ip:
            clear_conntrack_for_ip(client_ip)

    api_client.revoke_user_session()

    session.clear()
    return jsonify({"success": True})


@bp.route("/api/v1/auth/confirm-totp", methods=["POST"])
@csrf.exempt
def api_confirm_totp():
    """JSON proxy for provisional TOTP confirmation."""
    data = request.json or {}
    confirmation_token = data.get("confirmation_token") or ""
    totp_code = str(data.get("totp_code") or "").strip()
    if not confirmation_token or len(totp_code) != 6 or not totp_code.isdigit():
        return jsonify({"detail": "A valid confirmation token and 6-digit code are required"}), 400
    result = api_client.confirm_employee_totp(confirmation_token, totp_code)
    if not result.get("success"):
        return jsonify({"detail": result.get("error", "TOTP confirmation failed")}), 401
    return jsonify({"message": "TOTP setup verified"})


@bp.route("/api/v1/auth/csrf")
def api_csrf_token():
    """Issue a session-bound token for same-origin JSON mutations."""
    return jsonify({"csrf_token": generate_csrf()})


@bp.route("/api/v1/auth/status")
@bp.route("/status")
def status():
    """Return JSON status for the requesting client."""
    ip = get_client_ip()
    mac = _get_mac()
    authenticated = False
    expires_at_iso = None
    employee_info = {}

    # Check session validity
    if _session_valid() and session.get("device_mac") == mac:
        authenticated = True
        expires_at_iso = session.get("auth_expires_at")
        employee_info = {
            "employee_id": session.get("employee_id"),
            "employee_code": session.get("employee_code"),
            "full_name": session.get("full_name"),
            "role": session.get("role"),
        }
    elif mac and check_device_authenticated(mac):
        # MAC is authenticated but no session - try to restore
        if _restore_session_from_mac(mac):
            authenticated = True
            expires_at_iso = session.get("auth_expires_at")
            employee_info = {
                "employee_id": session.get("employee_id"),
                "employee_code": session.get("employee_code"),
                "full_name": session.get("full_name"),
                "role": session.get("role"),
            }

    # Also check firewall (for network-level auth)
    firewall_auth = mac and check_device_authenticated(mac)

    return jsonify(
        {
            "authenticated": authenticated,
            "firewall_authenticated": firewall_auth,
            "session_valid": _session_valid(),
            "expires_at": expires_at_iso,
            "mac": mac,
            "ip": ip,
            **employee_info,
        }
    )


# =============================================================================
# HEALTH CHECK
# =============================================================================


@bp.route("/health")
def health():
    """Health check endpoint."""
    api_ok = api_client.check_api_health()
    return jsonify(
        {
            "status": "healthy" if api_ok else "degraded",
            "api_reachable": api_ok,
            "timestamp": _utcnow_iso(),
        }
    )
