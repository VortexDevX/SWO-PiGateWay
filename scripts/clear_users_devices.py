#!/usr/bin/env python3
"""
Clear all users and devices from the portal database (keeps admins).
Also clears authenticated firewall rules to match DB state.

Usage:
  sudo -u <service-user> /opt/pi-gateway-v2/venv/bin/python /opt/pi-gateway-v2/scripts/clear_users_devices.py
"""
import sys
from portal import create_app, db
from portal.models import User, Device
from portal.auth import kick_all

def main():
    app = create_app()
    with app.app_context():
        # Clear firewall authenticated rules to avoid drift
        try:
            kick_all()
            app.logger.info("Firewall authenticated rules cleared.")
        except Exception as ex:
            app.logger.warning(f"kick_all failed (continuing): {ex}")

        # Delete devices then users (FK constraint)
        deleted_devices = Device.query.delete(synchronize_session=False)
        deleted_users = User.query.delete(synchronize_session=False)
        db.session.commit()
        print(f"Deleted devices: {deleted_devices}, users: {deleted_users}")

if __name__ == "__main__":
    sys.exit(main())