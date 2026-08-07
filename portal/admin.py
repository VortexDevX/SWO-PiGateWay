# portal/admin.py
"""
Admin Panel API for Pi-Gateway

Provides JSON API endpoints for:
- Device management (disconnect, block, unblock)
- Employee management (list, block, unblock, delete)
- System monitoring (logs, stats)

Read-only endpoints allow admin/manager roles. Mutating endpoints require admin.
"""

import os
from datetime import datetime, timezone
from flask import (
    Blueprint,
    request,
    redirect,
    jsonify,
    current_app,
    session as flask_session,
)

from .auth import (
    remove_firewall_rule,
    block_mac,
    unblock_mac,
    list_authenticated_macs,
    list_blocked_macs,
    kick_all,
    clear_conntrack_for_ip,
)
from .utils import enrich_connected_devices, get_ip_for_mac, get_connected_devices
from . import api_client

bp = Blueprint("admin", __name__)


def _utcnow():
    return datetime.now(timezone.utc)


def _utcnow_iso():
    return _utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


# =============================================================================
# ACCESS CONTROL
# =============================================================================


def _check_admin_access(*, admin_only=False):
    """
    Check if the current user may access the admin panel.

    Returns:
        tuple: (is_authorized: bool, error_response: Response or None, status_code: int or None)
    """
    employee_id = flask_session.get("employee_id")

    if not employee_id:
        return False, jsonify(ok=False, error="Not authenticated"), 401

    role = flask_session.get("role", "employee")

    if role not in ("admin", "manager"):
        current_app.logger.warning(
            "[ADMIN] Unauthorized access attempt by employee_id=%s role=%s",
            employee_id,
            role,
        )
        return False, jsonify(ok=False, error="Admin access required"), 403

    if admin_only and role != "admin":
        current_app.logger.warning(
            "[ADMIN] Manager attempted an admin-only action: employee_id=%s",
            employee_id,
        )
        return False, jsonify(ok=False, error="Administrator role required"), 403

    return True, None, None


def _get_current_admin():
    """Get info about the current admin user."""
    return {
        "employee_id": flask_session.get("employee_id"),
        "employee_code": flask_session.get("employee_code"),
        "full_name": flask_session.get("full_name"),
        "role": flask_session.get("role"),
    }


# =============================================================================
# LEGACY ROUTES (Redirect to SPA)
# =============================================================================


@bp.route("/login", methods=["GET", "POST"])
def login():
    """Redirect old admin login to main login."""
    return redirect("/login")


@bp.route("/logout", methods=["POST"])
def logout():
    """Redirect old admin logout to main logout."""
    return redirect("/logout", code=307)


@bp.route("/")
def dashboard():
    """Redirect old admin dashboard to SPA dashboard."""
    return redirect("/app")


# =============================================================================
# DEVICE MANAGEMENT API
# =============================================================================


@bp.route("/api/connected")
def api_connected():
    """
    Get list of currently connected devices on the network.

    Response:
        {
            "ok": true,
            "data": {
                "devices": [
                    {
                        "ip": "172.17.1.100",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "hostname": "iPhone",
                        "authenticated": true,
                        "blocked": false,
                        "employee_id": 1,
                        "employee_code": "EMP101",
                        "full_name": "John Doe"
                    }
                ],
                "stats": {"active_leases": 5, "authenticated": 3},
                "authed_macs": ["aa:bb:cc:dd:ee:ff"],
                "blocked_macs": []
            }
        }
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    # Get enriched device list
    data = enrich_connected_devices()

    # Try to match devices with employees from remote API
    devices_with_owners = []
    for device in data.get("devices", []):
        mac = device.get("mac", "").lower()

        # Try to find owner in remote database
        device_info = api_client.get_device_by_mac(mac)
        if device_info:
            device["employee_id"] = device_info.get("employee_id")
            device["employee_code"] = device_info.get("employee_code", "")
            device["full_name"] = device_info.get("employee_name", "")
            device["device_id"] = device_info.get("id")
            device["device_name"] = device_info.get("device_name", "")
            device["is_blocked_in_db"] = device_info.get("is_blocked", False)
        else:
            device["employee_id"] = None
            device["employee_code"] = ""
            device["full_name"] = "Unknown"
            device["device_id"] = None
            device["device_name"] = ""
            device["is_blocked_in_db"] = False

        devices_with_owners.append(device)

    return jsonify(
        ok=True,
        data={
            "devices": devices_with_owners,
            "stats": data.get("stats", {}),
            "authed_macs": list(list_authenticated_macs()),
            "blocked_macs": list(list_blocked_macs()),
        },
    )


@bp.route("/api/stats")
def api_stats():
    """
    Get system statistics for admin dashboard.

    Response:
        {
            "ok": true,
            "data": {
                "authenticated_count": 3,
                "blocked_count": 1,
                "total_employees": 50,
                "active_sessions": 3,
                ...
            }
        }
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    # Get stats from remote API
    overview = api_client.get_dashboard_overview()

    # Add local firewall stats
    authed_macs = list_authenticated_macs()
    blocked_macs = list_blocked_macs()
    connected = get_connected_devices()

    return jsonify(
        ok=True,
        data={
            **overview,
            "authenticated_count": len(authed_macs),
            "blocked_count": len(blocked_macs),
            "connected_devices": len(connected),
            "timestamp": _utcnow_iso(),
        },
    )


@bp.route("/api/disconnect", methods=["POST"])
def api_disconnect():
    """
    Disconnect a device from the network.
    Removes iptables rules, clears conntrack, ends session.

    Request body:
        {
            "mac": "aa:bb:cc:dd:ee:ff",
            "employee_id": 1  (optional)
        }
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    data = request.json or {}
    mac = (data.get("mac") or "").lower().strip()
    employee_id = data.get("employee_id")

    if not mac:
        return jsonify(ok=False, error="No MAC provided"), 400

    # Remove from iptables
    remove_firewall_rule(mac)

    # Clear conntrack
    ip = get_ip_for_mac(mac)
    if ip:
        clear_conntrack_for_ip(ip)

    # End session in remote database
    if employee_id:
        api_client.end_session(
            employee_id=employee_id,
            device_mac=mac,
            session_start=_utcnow_iso(),
            session_end=_utcnow_iso(),
        )

    admin = _get_current_admin()
    current_app.logger.info(
        "[ADMIN] %s (%s) disconnected device %s",
        admin.get("employee_code"),
        admin.get("full_name"),
        mac,
    )

    return jsonify(ok=True, message=f"Disconnected {mac}")


@bp.route("/api/block", methods=["POST"])
def api_block():
    """
    Block a device by MAC address.
    Removes from authenticated, adds to blocked list.
    Optionally blocks in remote database too.

    Request body:
        {
            "mac": "aa:bb:cc:dd:ee:ff",
            "device_id": 123,  (optional - if known)
            "reason": "Suspicious activity"  (optional)
        }
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    data = request.json or {}
    mac = (data.get("mac") or "").lower().strip()
    device_id = data.get("device_id")
    reason = data.get("reason", "Blocked by admin")

    if not mac:
        return jsonify(ok=False, error="No MAC provided"), 400

    # Remove any existing auth rules
    remove_firewall_rule(mac)

    # Block in iptables
    if not block_mac(mac):
        return jsonify(ok=False, error=f"Failed to block {mac} in firewall"), 500

    # Clear conntrack
    ip = get_ip_for_mac(mac)
    if ip:
        clear_conntrack_for_ip(ip)

    # If device_id provided, block in remote database too
    if device_id:
        api_client.block_device_in_db(device_id, reason)
    else:
        # Try to find device by MAC and block it
        device_info = api_client.get_device_by_mac(mac)
        if device_info and device_info.get("id"):
            api_client.block_device_in_db(device_info["id"], reason)

    admin = _get_current_admin()
    current_app.logger.info(
        "[ADMIN] %s (%s) blocked device %s: %s",
        admin.get("employee_code"),
        admin.get("full_name"),
        mac,
        reason,
    )

    return jsonify(ok=True, message=f"Blocked {mac}")


@bp.route("/api/unblock", methods=["POST"])
def api_unblock():
    """
    Unblock a previously blocked device.
    Removes from blocked list. Device will need to re-authenticate.

    Request body:
        {
            "mac": "aa:bb:cc:dd:ee:ff",
            "device_id": 123  (optional)
        }
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    data = request.json or {}
    mac = (data.get("mac") or "").lower().strip()
    device_id = data.get("device_id")

    if not mac:
        return jsonify(ok=False, error="No MAC provided"), 400

    # Remove from blocked list in iptables
    unblock_mac(mac)

    # Unblock in remote database if device_id provided
    if device_id:
        api_client.unblock_device_in_db(device_id)
    else:
        device_info = api_client.get_device_by_mac(mac)
        if device_info and device_info.get("id"):
            api_client.unblock_device_in_db(device_info["id"])

    admin = _get_current_admin()
    current_app.logger.info(
        "[ADMIN] %s (%s) unblocked device %s",
        admin.get("employee_code"),
        admin.get("full_name"),
        mac,
    )

    return jsonify(ok=True, message=f"Unblocked {mac}")


@bp.route("/api/kick-all", methods=["POST"])
def api_kick_all():
    """
    Disconnect ALL authenticated devices.
    Forces everyone to re-authenticate.
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    kick_all()

    admin = _get_current_admin()
    current_app.logger.warning(
        "[ADMIN] %s (%s) kicked ALL devices",
        admin.get("employee_code"),
        admin.get("full_name"),
    )

    return jsonify(ok=True, message="All devices disconnected")


# =============================================================================
# EMPLOYEE MANAGEMENT API
# =============================================================================


@bp.route("/api/employees")
def api_list_employees():
    """
    Get list of all employees from remote database.

    Response:
        {
            "ok": true,
            "data": [
                {
                    "id": 1,
                    "employee_code": "EMP101",
                    "full_name": "John Doe",
                    "email": "john@company.com",
                    "role": "employee",
                    "is_active": true,
                    "department": "Engineering"
                }
            ]
        }
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    employees = api_client.get_all_employees()
    return jsonify(ok=True, data=employees)


@bp.route("/api/employees/<int:employee_id>")
def api_get_employee(employee_id):
    """
    Get details for a specific employee.
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    employee = api_client.get_employee(employee_id)
    if not employee:
        return jsonify(ok=False, error="Employee not found"), 404

    return jsonify(ok=True, data=employee)


@bp.route("/api/employees/<int:employee_id>/devices")
def api_employee_devices(employee_id):
    """
    Get all devices registered to an employee.

    Response:
        {
            "ok": true,
            "data": [
                {
                    "id": 1,
                    "mac_address": "aa:bb:cc:dd:ee:ff",
                    "device_name": "iPhone",
                    "is_blocked": false,
                    "last_seen": "2024-01-01T10:00:00Z"
                }
            ]
        }
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    devices = api_client.get_employee_devices(employee_id)

    # Enrich with current connection status
    authed_macs = list_authenticated_macs()
    blocked_macs = list_blocked_macs()

    for device in devices:
        mac = device.get("mac_address", "").lower()
        device["is_connected"] = mac in authed_macs
        device["is_blocked_firewall"] = mac in blocked_macs

    return jsonify(ok=True, data=devices)


@bp.route("/api/employees/<int:employee_id>/sessions")
def api_employee_sessions(employee_id):
    """
    Get recent sessions for an employee (telemetry).
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    limit = request.args.get("limit", 50, type=int)
    sessions = api_client.get_employee_sessions(employee_id, limit)
    return jsonify(ok=True, data=sessions)


@bp.route("/api/employees/<int:employee_id>/block", methods=["POST"])
def api_block_employee(employee_id):
    """
    Block an employee.
    - Deactivates in remote database
    - Disconnects all their devices
    - Blocks all their device MACs

    Request body:
        {
            "reason": "Policy violation"  (optional)
        }
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    # Prevent blocking yourself
    current_employee_id = flask_session.get("employee_id")
    if current_employee_id == employee_id:
        return jsonify(ok=False, error="Cannot block yourself"), 400

    data = request.json or {}
    reason = data.get("reason", "Blocked by admin")

    # 1. Get all employee's devices
    devices = api_client.get_employee_devices(employee_id)

    # 2. Block each device at firewall level
    for device in devices:
        mac = device.get("mac_address", "").lower()
        if mac:
            remove_firewall_rule(mac)
            block_mac(mac)

            ip = get_ip_for_mac(mac)
            if ip:
                clear_conntrack_for_ip(ip)

        # Also block in database
        device_id = device.get("id")
        if device_id:
            api_client.block_device_in_db(device_id, reason)

    # 3. Deactivate employee in remote database
    result = api_client.deactivate_employee(employee_id, reason)

    admin = _get_current_admin()
    current_app.logger.warning(
        "[ADMIN] %s (%s) blocked employee_id=%s: %s",
        admin.get("employee_code"),
        admin.get("full_name"),
        employee_id,
        reason,
    )

    if result.get("success"):
        return jsonify(
            ok=True, message=f"Employee blocked, {len(devices)} device(s) disconnected"
        )
    else:
        return jsonify(
            ok=False, error=result.get("error", "Failed to deactivate in database")
        ), 500


@bp.route("/api/employees/<int:employee_id>/unblock", methods=["POST"])
def api_unblock_employee(employee_id):
    """
    Unblock an employee.
    - Reactivates in remote database
    - Unblocks all their device MACs
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    # 1. Get all employee's devices
    devices = api_client.get_employee_devices(employee_id)

    # 2. Unblock each device at firewall level
    for device in devices:
        mac = device.get("mac_address", "").lower()
        if mac:
            unblock_mac(mac)

        # Also unblock in database
        device_id = device.get("id")
        if device_id:
            api_client.unblock_device_in_db(device_id)

    # 3. Activate employee in remote database
    result = api_client.activate_employee(employee_id)

    admin = _get_current_admin()
    current_app.logger.info(
        "[ADMIN] %s (%s) unblocked employee_id=%s",
        admin.get("employee_code"),
        admin.get("full_name"),
        employee_id,
    )

    if result.get("success"):
        return jsonify(
            ok=True, message=f"Employee unblocked, {len(devices)} device(s) unblocked"
        )
    else:
        return jsonify(
            ok=False, error=result.get("error", "Failed to activate in database")
        ), 500


@bp.route("/api/employees/<int:employee_id>/delete", methods=["DELETE"])
def api_delete_employee(employee_id):
    """
    Permanently delete an employee and ALL their data.

    This removes:
    - Employee record
    - All devices
    - All sessions/telemetry
    - All surveys
    - All task assignments

    WARNING: This action is IRREVERSIBLE!

    Request body:
        {
            "confirm": true  (required)
        }
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    # Prevent deleting yourself
    current_employee_id = flask_session.get("employee_id")
    if current_employee_id == employee_id:
        return jsonify(ok=False, error="Cannot delete yourself"), 400

    # Require confirmation
    data = request.json or {}
    if not data.get("confirm"):
        return jsonify(ok=False, error="Must set confirm=true to delete employee"), 400

    # 1. Get employee's devices and disconnect them
    devices = api_client.get_employee_devices(employee_id)
    for device in devices:
        mac = device.get("mac_address", "").lower()
        if mac:
            remove_firewall_rule(mac)
            unblock_mac(mac)  # Clean up any blocks

    # 2. Delete from remote database
    result = api_client.delete_employee(employee_id)

    admin = _get_current_admin()
    current_app.logger.warning(
        "[ADMIN] %s (%s) DELETED employee_id=%s and all data",
        admin.get("employee_code"),
        admin.get("full_name"),
        employee_id,
    )

    if result.get("success"):
        return jsonify(ok=True, message="Employee and all data permanently deleted")
    else:
        return jsonify(
            ok=False, error=result.get("error", "Failed to delete from database")
        ), 500


@bp.route("/api/devices/<int:device_id>/delete", methods=["DELETE"])
def api_delete_device(device_id):
    """
    Delete a specific device from the database.
    Also removes from firewall if connected.
    """
    authorized, error_response, status_code = _check_admin_access(admin_only=True)
    if not authorized:
        return error_response, status_code

    # Cache the MAC before deletion so local firewall state can be cleaned up.
    device = api_client.get_device(device_id)
    mac = str((device or {}).get("mac_address") or "").lower()

    result = api_client.delete_device(device_id)

    admin = _get_current_admin()
    current_app.logger.info(
        "[ADMIN] %s (%s) deleted device_id=%s",
        admin.get("employee_code"),
        admin.get("full_name"),
        device_id,
    )

    if result.get("success"):
        if mac:
            remove_firewall_rule(mac)
            unblock_mac(mac)
        return jsonify(ok=True, message="Device deleted")
    else:
        return jsonify(ok=False, error=result.get("error")), 500


# =============================================================================
# SYSTEM LOGS API
# =============================================================================


@bp.route("/api/logs")
def api_logs():
    """
    Get Pi-Gateway application logs.

    Query params:
        lines: Number of lines to return (default 200)
        filter: Optional text filter
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    log_file = current_app.config.get("LOG_FILE")
    lines_count = request.args.get("lines", 200, type=int)
    filter_text = request.args.get("filter", "").lower()

    lines = []

    try:
        if log_file and os.path.exists(log_file):
            with open(log_file, "r", errors="ignore") as f:
                all_lines = f.readlines()

                # Apply filter if provided
                if filter_text:
                    all_lines = [
                        line for line in all_lines if filter_text in line.lower()
                    ]

                lines = all_lines[-lines_count:]
    except Exception as e:
        lines = [f"Failed to read log file: {e}"]

    return jsonify(
        ok=True,
        data={
            "log_file": log_file,
            "lines": lines,
            "total_lines": len(lines),
        },
    )


@bp.route("/api/health")
def api_health():
    """
    Health check for admin panel.
    Shows status of local system and remote API.
    """
    authorized, error_response, status_code = _check_admin_access()
    if not authorized:
        return error_response, status_code

    # Check remote API
    api_healthy = api_client.check_api_health()

    return jsonify(
        ok=True,
        data={
            "pi_gateway": "healthy",
            "remote_api": "healthy" if api_healthy else "unreachable",
            "timestamp": _utcnow_iso(),
        },
    )
