# portal/api_client.py
"""
API client for communicating with the remote workforce management server.
All authentication, device registration, and telemetry go through this module.
"""

import os
import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
import requests

logger = logging.getLogger(__name__)

# Configuration - loaded lazily to ensure dotenv is loaded first
_config_cache = {}


def _get_config(key: str, default: str = "") -> str:
    """Get config value, loading from environment on first access."""
    if key not in _config_cache:
        _config_cache[key] = os.environ.get(key, default)
    return _config_cache[key]


def _get_api_base_url() -> str:
    return _get_config("API_BASE_URL", "https://emp-manan.mvlab.cloud")


def _get_api_key() -> str:
    return _get_config("PI_GATEWAY_API_KEY", "")


def _get_api_timeout() -> int:
    return int(_get_config("API_TIMEOUT", "10"))


def _get_gateway_name() -> str:
    return _get_config("GATEWAY_NAME", "Pi-Gateway-1")


def _headers() -> Dict[str, str]:
    """Build headers with API key."""
    api_key = _get_api_key()
    if not api_key:
        logger.warning("[API] No API key configured!")
    return {
        "X-API-Key": api_key,
        "Content-Type": "application/json",
    }


def _admin_headers() -> Dict[str, str]:
    """Use the logged-in human's JWT for authorization when available."""
    headers = _headers()
    try:
        from flask import has_request_context, session

        if has_request_context() and session.get("access_token"):
            headers["Authorization"] = f"Bearer {session['access_token']}"
    except RuntimeError:
        pass
    return headers


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class APIError(Exception):
    def __init__(self, message: str, status_code: int = 0, response: Dict = None):
        self.message = message
        self.status_code = status_code
        self.response = response or {}
        super().__init__(self.message)


def _response_json(response: requests.Response) -> Any:
    """Safely parse JSON without throwing."""
    try:
        return response.json()
    except Exception:
        return {}


def _extract_error(response: requests.Response) -> str:
    """Extract a useful error string from API responses."""
    data = _response_json(response)
    if isinstance(data, dict):
        detail = data.get("detail") or data.get("message") or data.get("error")
        if detail:
            if isinstance(detail, list):
                return "; ".join(str(d) for d in detail)
            return str(detail)
    return f"HTTP {response.status_code}"


def _normalize_list_payload(payload: Any) -> List[Dict[str, Any]]:
    """Support multiple list response shapes from upstream API."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            return payload["data"]
        if isinstance(payload.get("items"), list):
            return payload["items"]
        if isinstance(payload.get("results"), list):
            return payload["results"]
    return []


# Add this to portal/api_client.py


def get_device_by_mac(mac_address: str) -> Optional[Dict[str, Any]]:
    """
    Look up a device by MAC address.
    Returns device info including employee_id if found.
    """
    try:
        mac = mac_address.lower()
        logger.info("[API] Looking up device by MAC: %s", mac)

        response = requests.get(
            f"{_get_api_base_url()}/api/v1/devices/by-mac/{mac}",
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            data = response.json()
            logger.info("[API] Device found: employee_id=%s", data.get("employee_id"))
            return data
        elif response.status_code == 404:
            logger.info("[API] Device not found: %s", mac)
            return None
        else:
            logger.warning("[API] Device lookup failed: HTTP %s", response.status_code)
            return None

    except Exception as e:
        logger.error("[API] Error looking up device by MAC: %s", e)
        return None


def get_employee_by_id(employee_id: int) -> Optional[Dict[str, Any]]:
    """Get employee info by ID."""
    try:
        logger.info("[API] Getting employee by ID: %s", employee_id)

        response = requests.get(
            f"{_get_api_base_url()}/api/v1/employees/{employee_id}",
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            return response.json()
        return None

    except Exception as e:
        logger.error("[API] Error getting employee: %s", e)
        return None


# =============================================================================
# EMPLOYEES
# =============================================================================


def get_employee_by_code(employee_code: str) -> Dict[str, Any]:
    """
    Look up employee by their employee code (e.g., "EMP101").
    """
    try:
        employee_code = employee_code.strip().upper()
        logger.info("[API] Looking up employee by code: %s", employee_code)

        response = requests.get(
            f"{_get_api_base_url()}/api/v1/employees/by-code/{employee_code}",
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            data = response.json()
            logger.info(
                "[API] Found employee: id=%s, code=%s",
                data.get("id"),
                data.get("employee_code"),
            )
            return {
                "success": True,
                "id": data.get("id"),
                "employee_code": data.get("employee_code"),
                "full_name": data.get("full_name", ""),
                "email": data.get("email", ""),
                "role": data.get("role", "employee"),
                "is_active": data.get("is_active", True),
            }
        elif response.status_code == 404:
            logger.warning("[API] Employee not found: %s", employee_code)
            return {"success": False, "error": "Employee not found", "not_found": True}
        elif response.status_code == 403:
            logger.error("[API] Permission denied for employee lookup")
            return {
                "success": False,
                "error": "Permission denied",
                "permission_denied": True,
            }
        else:
            error_msg = response.json().get("detail", f"HTTP {response.status_code}")
            return {"success": False, "error": error_msg}

    except requests.exceptions.ConnectionError:
        logger.error("[API] Connection error during employee lookup")
        return {
            "success": False,
            "error": "Authentication server unavailable. Please try again.",
        }
    except requests.exceptions.Timeout:
        logger.error("[API] Timeout during employee lookup")
        return {"success": False, "error": "Server timeout. Please try again."}
    except Exception as e:
        logger.error("[API] Error looking up employee: %s", e)
        return {"success": False, "error": str(e)}


def get_employee(employee_id: int) -> Optional[Dict[str, Any]]:
    """Get employee information by ID."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/employees/{employee_id}",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            return response.json()
        return None

    except Exception as e:
        logger.error("[API] Error getting employee: %s", e)
        return None


def get_all_employees() -> List[Dict[str, Any]]:
    """Get all employees."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/employees/",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code == 200:
            return _normalize_list_payload(_response_json(response))
        logger.warning("[API] Failed to fetch employees: %s", _extract_error(response))
        return []
    except Exception as e:
        logger.error("[API] Error getting all employees: %s", e)
        return []


def deactivate_employee(employee_id: int, reason: str = "") -> Dict[str, Any]:
    """
    Deactivate employee account.
    Tries generic patch first, then common fallback endpoint.
    """
    payload = {"is_active": False}
    if reason:
        payload["deactivation_reason"] = reason

    try:
        response = requests.patch(
            f"{_get_api_base_url()}/api/v1/employees/{employee_id}",
            json=payload,
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 204):
            return {"success": True}

        if response.status_code in (404, 405):
            fallback = requests.post(
                f"{_get_api_base_url()}/api/v1/employees/{employee_id}/deactivate",
                json={"reason": reason} if reason else {},
                headers=_admin_headers(),
                timeout=_get_api_timeout(),
            )
            if fallback.status_code in (200, 204):
                return {"success": True}
            return {"success": False, "error": _extract_error(fallback)}

        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error deactivating employee %s: %s", employee_id, e)
        return {"success": False, "error": str(e)}


def activate_employee(employee_id: int) -> Dict[str, Any]:
    """Activate employee account."""
    try:
        response = requests.patch(
            f"{_get_api_base_url()}/api/v1/employees/{employee_id}",
            json={"is_active": True},
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 204):
            return {"success": True}

        if response.status_code in (404, 405):
            fallback = requests.post(
                f"{_get_api_base_url()}/api/v1/employees/{employee_id}/activate",
                headers=_admin_headers(),
                timeout=_get_api_timeout(),
            )
            if fallback.status_code in (200, 204):
                return {"success": True}
            return {"success": False, "error": _extract_error(fallback)}

        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error activating employee %s: %s", employee_id, e)
        return {"success": False, "error": str(e)}


def delete_employee(employee_id: int) -> Dict[str, Any]:
    """Delete employee record (and related data, if backend supports cascade)."""
    try:
        response = requests.delete(
            f"{_get_api_base_url()}/api/v1/employees/{employee_id}",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 204):
            return {"success": True}

        if response.status_code in (404, 405):
            fallback = requests.delete(
                f"{_get_api_base_url()}/api/v1/employees/{employee_id}/delete",
                headers=_admin_headers(),
                timeout=_get_api_timeout(),
            )
            if fallback.status_code in (200, 204):
                return {"success": True}
            return {"success": False, "error": _extract_error(fallback)}

        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error deleting employee %s: %s", employee_id, e)
        return {"success": False, "error": str(e)}


# =============================================================================
# AUTHENTICATION
# =============================================================================


def verify_totp(employee_id: int, totp_code: str) -> Dict[str, Any]:
    """Verify TOTP code for an employee."""
    try:
        logger.info("[API] Verifying TOTP for employee_id=%s", employee_id)
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/auth/verify",
            json={"employee_id": employee_id, "totp_code": totp_code},
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        data = response.json()

        if response.status_code == 200:
            logger.info(
                "[API] TOTP verified for employee_id=%s, role=%s",
                employee_id,
                data.get("role"),
            )
            return {
                "valid": True,
                "employee_id": data.get("employee_id"),
                "employee_code": data.get("employee_code"),
                "role": data.get("role", "employee"),
                "full_name": data.get("full_name", ""),
            }
        else:
            error_msg = data.get("detail", data.get("message", "Invalid credentials"))
            logger.warning("[API] TOTP verification failed: %s", error_msg)
            return {"valid": False, "error": error_msg}

    except requests.exceptions.ConnectionError:
        logger.error("[API] Connection error during TOTP verify")
        return {
            "valid": False,
            "error": "Authentication server unavailable. Please try again.",
        }
    except requests.exceptions.Timeout:
        logger.error("[API] Timeout during TOTP verify")
        return {"valid": False, "error": "Server timeout. Please try again."}
    except Exception as e:
        logger.error("[API] Error during TOTP verify: %s", e)
        return {"valid": False, "error": "Authentication error. Please try again."}


def authenticate_user(employee_code: str, password: str) -> Dict[str, Any]:
    """
    Verify the password and determine whether TOTP setup is required.
    """
    try:
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/auth/preflight",
            json={"employee_code": employee_code, "password": password},
            headers=_headers(),
            timeout=_get_api_timeout(),
        )
        data = _response_json(response)
        if response.status_code != 200:
            return {"success": False, "error": _extract_error(response)}
        return {
            "success": True,
            "employee_id": data.get("employee_id"),
            "employee_code": data.get("employee_code"),
            "role": data.get("role", "employee"),
            "full_name": data.get("full_name", ""),
            "totp_required": data.get("totp_required", True),
            "setup_token": data.get("setup_token"),
        }
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return {
            "success": False,
            "error": "Authentication server unavailable. Please try again.",
        }
    except Exception:
        logger.exception("[API] Authentication preflight failed")
        return {"success": False, "error": "Authentication failed"}


def register_employee(setup_token: str) -> Dict[str, Any]:
    """Register an employee for TOTP authentication."""
    try:
        logger.info("[API] Registering TOTP from a verified setup session")
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/auth/register",
            json={"setup_token": setup_token},
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        data = response.json()

        if response.status_code in (200, 201):
            logger.info("[API] TOTP registration succeeded")
            return {
                "success": True,
                "employee_id": data.get("employee_id"),
                "employee_code": data.get("employee_code"),
                "totp_secret": data.get("totp_secret"),
                "qr_code_url": data.get("qr_code_url"),
                "confirmation_token": data.get("confirmation_token"),
                "message": data.get("message", "Scan QR with Google Authenticator"),
            }
        elif response.status_code == 400:
            error_msg = data.get("detail", data.get("message", "Already registered"))
            logger.info("[API] Employee is already registered")
            return {"success": False, "error": error_msg, "already_registered": True}
        elif response.status_code == 404:
            return {"success": False, "error": "Employee not found", "not_found": True}
        else:
            error_msg = data.get("detail", f"HTTP {response.status_code}")
            return {"success": False, "error": error_msg}

    except requests.exceptions.ConnectionError:
        return {
            "success": False,
            "error": "Authentication server unavailable. Please try again.",
        }
    except requests.exceptions.Timeout:
        return {"success": False, "error": "Server timeout. Please try again."}
    except Exception as e:
        logger.error("[API] Error during registration: %s", e)
        return {"success": False, "error": str(e)}


def confirm_employee_totp(
    confirmation_token: str, totp_code: str
) -> Dict[str, Any]:
    """Persist a provisional TOTP secret only after code verification."""
    try:
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/auth/confirm-totp",
            json={
                "confirmation_token": confirmation_token,
                "totp_code": totp_code,
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code == 200:
            return {"success": True}
        return {"success": False, "error": _extract_error(response)}
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return {"success": False, "error": "Authentication server unavailable"}
    except Exception:
        logger.exception("[API] TOTP confirmation failed")
        return {"success": False, "error": "TOTP confirmation failed"}


def login_with_totp(
    employee_code: str, password: str, totp_code: str
) -> Dict[str, Any]:
    """Perform full login with employee code, password and TOTP code."""
    try:
        logger.info("[API] Logging in with TOTP for employee_code=%s", employee_code)
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/auth/login",
            json={
                "employee_code": employee_code,
                "password": password,
                "totp_code": totp_code,
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        data = response.json()

        if response.status_code == 200:
            logger.info("[API] Login successful for employee_code=%s", employee_code)
            return {
                "success": True,
                "access_token": data.get("access_token"),
                "token_type": data.get("token_type", "bearer"),
                "employee_id": data.get("employee_id"),
                "employee_code": data.get("employee_code"),
                "role": data.get("role", "employee"),
                "full_name": data.get("full_name", ""),
            }

        error_msg = data.get("detail", "Invalid credentials")
        logger.warning("[API] Login failed: %s", error_msg)
        return {"success": False, "error": error_msg}

    except requests.exceptions.ConnectionError:
        logger.error("[API] Connection error during login")
        return {
            "success": False,
            "error": "Authentication server unavailable. Please try again.",
        }
    except requests.exceptions.Timeout:
        logger.error("[API] Timeout during login")
        return {"success": False, "error": "Server timeout. Please try again."}
    except Exception as e:
        logger.error("[API] Error during login: %s", e)
        return {"success": False, "error": "Authentication error. Please try again."}


def revoke_user_session() -> None:
    """Best-effort revocation of the bearer session stored by the gateway."""
    try:
        requests.post(
            f"{_get_api_base_url()}/api/v1/auth/logout",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
    except Exception:
        logger.warning("[API] Failed to revoke remote user session", exc_info=True)


def get_qr_code(employee_id: int) -> Dict[str, Any]:
    """Get QR code for employee who lost their authenticator."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/auth/qr/{employee_id}",
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            data = response.json()
            return {
                "success": True,
                "qr_code_url": data.get("qr_code_url"),
                "totp_secret": data.get("totp_secret"),
            }
        return {"success": False, "error": "Failed to get QR code"}

    except Exception as e:
        return {"success": False, "error": str(e)}


# =============================================================================
# GATEWAY SSO TOKEN
# =============================================================================


def get_gateway_token(employee_id: int) -> Optional[str]:
    """Get a short-lived gateway token for SSO redirect."""
    try:
        api_key = _get_api_key()
        api_base = _get_api_base_url()
        gateway_name = _get_gateway_name()

        logger.info("[API] get_gateway_token called for employee_id=%s", employee_id)
        logger.info("[API] Using API base: %s, Gateway: %s", api_base, gateway_name)
        logger.info("[API] API Key: %s...", api_key[:8] if api_key else "NONE")

        if not api_key:
            logger.error("[API] Cannot get gateway token: No API key configured!")
            return None

        response = requests.post(
            f"{api_base}/api/v1/auth/gateway-token",
            json={
                "employee_id": employee_id,
                "gateway_name": gateway_name,
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        logger.info("[API] Gateway token response: status=%s", response.status_code)

        if response.status_code == 200:
            data = response.json()
            token = data.get("token")
            if token:
                logger.info("[API] Gateway token obtained: %s...", token[:20])
                return token
            else:
                logger.warning("[API] Response missing 'token': %s", data)
                return None
        else:
            try:
                error_detail = response.json().get("detail", "Unknown error")
            except Exception:
                error_detail = response.text[:200]
            logger.error(
                "[API] Gateway token failed: %s (status=%s)",
                error_detail,
                response.status_code,
            )
            return None

    except requests.exceptions.ConnectionError as e:
        logger.error("[API] Connection error: %s", e)
        return None
    except requests.exceptions.Timeout:
        logger.error("[API] Timeout getting gateway token")
        return None
    except Exception as e:
        logger.error("[API] Error getting gateway token: %s", e)
        return None


# =============================================================================
# DEVICES
# =============================================================================


def register_device(
    employee_id: int,
    mac_address: str,
    ip_address: str,
    device_name: str = "",
    device_type: str = "unknown",
) -> Dict[str, Any]:
    """Register a new device for an employee."""
    try:
        mac_address = mac_address.lower()
        if not device_name:
            device_name = f"Device-{mac_address[-5:].replace(':', '')}"

        logger.info(
            "[API] Registering device MAC=%s for employee_id=%s",
            mac_address,
            employee_id,
        )

        response = requests.post(
            f"{_get_api_base_url()}/api/v1/devices/",
            json={
                "employee_id": employee_id,
                "mac_address": mac_address,
                "ip_address": ip_address,
                "device_name": device_name,
                "device_type": device_type,
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        data = response.json()

        if response.status_code in (200, 201):
            logger.info("[API] Device registered: %s", mac_address)
            return {
                "success": True,
                "device_id": data.get("id"),
                "message": "Device registered successfully",
            }
        elif response.status_code == 400:
            error_msg = data.get("detail", "Registration failed")
            if "already" in error_msg.lower() or "exists" in error_msg.lower():
                return {"success": True, "already_exists": True, "message": error_msg}
            return {"success": False, "error": error_msg}
        else:
            error_msg = data.get("detail", f"HTTP {response.status_code}")
            return {"success": False, "error": error_msg}

    except requests.exceptions.ConnectionError:
        return {"success": False, "error": "Server unavailable"}
    except Exception as e:
        logger.error("[API] Error registering device: %s", e)
        return {"success": False, "error": str(e)}


def get_employee_devices(employee_id: int) -> List[Dict[str, Any]]:
    """Get all devices registered to an employee."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/devices/employee/{employee_id}",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            return response.json()
        return []

    except Exception as e:
        logger.error("[API] Error getting devices: %s", e)
        return []


def block_device_in_db(
    device_id: int, reason: str = "Blocked by admin"
) -> Dict[str, Any]:
    """Block a device in remote database."""
    try:
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/devices/{device_id}/block",
            params={"reason": reason},
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 201, 204):
            return {"success": True}
        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error blocking device %s: %s", device_id, e)
        return {"success": False, "error": str(e)}


def unblock_device_in_db(device_id: int) -> Dict[str, Any]:
    """Unblock a device in remote database."""
    try:
        response = requests.post(
            f"{_get_api_base_url()}/api/v1/devices/{device_id}/unblock",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 201, 204):
            return {"success": True}
        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error unblocking device %s: %s", device_id, e)
        return {"success": False, "error": str(e)}


def delete_device(device_id: int) -> Dict[str, Any]:
    """Delete device from remote database."""
    try:
        response = requests.delete(
            f"{_get_api_base_url()}/api/v1/devices/{device_id}",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code in (200, 204):
            return {"success": True}

        if response.status_code in (404, 405):
            fallback = requests.delete(
                f"{_get_api_base_url()}/api/v1/devices/{device_id}/delete",
                headers=_admin_headers(),
                timeout=_get_api_timeout(),
            )
            if fallback.status_code in (200, 204):
                return {"success": True}
            return {"success": False, "error": _extract_error(fallback)}

        return {"success": False, "error": _extract_error(response)}
    except Exception as e:
        logger.error("[API] Error deleting device %s: %s", device_id, e)
        return {"success": False, "error": str(e)}


def get_device(device_id: int) -> Optional[Dict[str, Any]]:
    """Get one device for authorized gateway-admin cleanup."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/devices/{device_id}",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code == 200:
            data = _response_json(response)
            return data if isinstance(data, dict) else None
        logger.warning(
            "[API] Device %s lookup failed before delete: HTTP %s",
            device_id,
            response.status_code,
        )
        return None
    except Exception as e:
        logger.error("[API] Error getting device %s: %s", device_id, e)
        return None


def check_device_registered(
    employee_id: int, mac_address: str
) -> Optional[Dict[str, Any]]:
    """Check if a specific device is registered to an employee."""
    devices = get_employee_devices(employee_id)
    mac_lower = mac_address.lower()

    for device in devices:
        if device.get("mac_address", "").lower() == mac_lower:
            return device

    return None


def is_device_blocked(employee_id: int, mac_address: str) -> bool:
    """Check if a device is blocked."""
    device = check_device_registered(employee_id, mac_address)
    if device:
        return device.get("is_blocked", False)
    return False


# =============================================================================
# TELEMETRY / SESSION TRACKING
# =============================================================================


def start_session(
    employee_id: int, device_mac: str, session_start: str = None
) -> Dict[str, Any]:
    """Record session start when employee connects."""
    try:
        if not session_start:
            session_start = _utcnow_iso()

        logger.info(
            "[API] Starting session for employee=%s, mac=%s", employee_id, device_mac
        )

        response = requests.post(
            f"{_get_api_base_url()}/api/v1/telemetry/sessions",
            json={
                "employee_id": employee_id,
                "device_mac": device_mac.lower(),
                "session_start": session_start,
                "session_end": None,
                "source": "pi_gateway",
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code in (200, 201):
            data = response.json()
            return {"success": True, "session_id": data.get("id")}
        return {"success": False, "error": f"HTTP {response.status_code}"}

    except Exception as e:
        logger.error("[API] Error starting session: %s", e)
        return {"success": False, "error": str(e)}


def end_session(
    employee_id: int,
    device_mac: str,
    session_start: str,
    session_end: str = None,
    active_duration_sec: int = 0,
    idle_duration_sec: int = 0,
    bytes_uploaded: int = 0,
    bytes_downloaded: int = 0,
    avg_bandwidth_kbps: float = 0.0,
) -> Dict[str, Any]:
    """Record session end when employee disconnects."""
    try:
        if not session_end:
            session_end = _utcnow_iso()

        logger.info(
            "[API] Ending session for employee=%s, mac=%s", employee_id, device_mac
        )

        response = requests.post(
            f"{_get_api_base_url()}/api/v1/telemetry/sessions",
            json={
                "employee_id": employee_id,
                "device_mac": device_mac.lower(),
                "session_start": session_start,
                "session_end": session_end,
                "active_duration_sec": active_duration_sec,
                "idle_duration_sec": idle_duration_sec,
                "bytes_uploaded": bytes_uploaded,
                "bytes_downloaded": bytes_downloaded,
                "avg_bandwidth_kbps": avg_bandwidth_kbps,
                "source": "pi_gateway",
            },
            headers=_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code in (200, 201):
            return {"success": True}
        return {"success": False, "error": f"HTTP {response.status_code}"}

    except Exception as e:
        logger.error("[API] Error ending session: %s", e)
        return {"success": False, "error": str(e)}


def get_employee_sessions(employee_id: int, limit: int = 50) -> List[Dict[str, Any]]:
    """Get recent telemetry sessions for an employee."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/telemetry/sessions",
            params={"employee_id": employee_id, "limit": limit},
            headers=_headers(),
            timeout=_get_api_timeout(),
        )
        if response.status_code == 200:
            return _normalize_list_payload(_response_json(response))

        # Fallback for APIs that expose employee sessions as path param.
        if response.status_code in (404, 405):
            fallback = requests.get(
                f"{_get_api_base_url()}/api/v1/telemetry/sessions/{employee_id}",
                params={"limit": limit},
                headers=_headers(),
                timeout=_get_api_timeout(),
            )
            if fallback.status_code == 200:
                return _normalize_list_payload(_response_json(fallback))
            logger.warning(
                "[API] Failed to fetch sessions for employee %s: %s",
                employee_id,
                _extract_error(fallback),
            )
            return []

        logger.warning(
            "[API] Failed to fetch sessions for employee %s: %s",
            employee_id,
            _extract_error(response),
        )
        return []
    except Exception as e:
        logger.error("[API] Error getting sessions for employee %s: %s", employee_id, e)
        return []


# =============================================================================
# DASHBOARD & HEALTH
# =============================================================================


def get_dashboard_overview() -> Dict[str, Any]:
    """Get overall dashboard stats for admin panel."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/dashboard/overview",
            headers=_admin_headers(),
            timeout=_get_api_timeout(),
        )

        if response.status_code == 200:
            return response.json()
        return {}

    except Exception as e:
        logger.error("[API] Error getting dashboard: %s", e)
        return {}


def check_api_health() -> bool:
    """Check if the remote API is reachable."""
    try:
        response = requests.get(
            f"{_get_api_base_url()}/api/v1/health", headers=_headers(), timeout=5
        )
        return response.status_code == 200
    except Exception:
        return False


def api_available() -> bool:
    return check_api_health()
