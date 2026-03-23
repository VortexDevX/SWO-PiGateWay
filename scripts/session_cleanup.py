#!/usr/bin/env python3
"""
Session cleanup service - removes expired firewall rules and tracks active devices.
Runs continuously and cleans up expired sessions every 60 seconds.
"""
import time
import sys
import logging
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_DIR))

log_file = PROJECT_DIR / 'data' / 'cleanup.log'
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [CLEANUP] %(message)s',
    handlers=[
        logging.FileHandler(log_file),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('session_cleanup')


def cleanup_expired_sessions():
    """Main cleanup function - runs in Flask app context."""
    from portal import create_app, db
    from portal.models import Device
    from portal.auth import remove_firewall_rule, list_authenticated_macs, clear_conntrack_for_ip
    from portal.utils import get_ip_for_mac
    
    app = create_app()
    
    with app.app_context():
        try:
            now = datetime.now(timezone.utc)
            
            active_devices = Device.query.filter(
                Device.auth_expires_at.isnot(None)
            ).all()
            
            expired_count = 0
            
            for device in active_devices:
                expires = device.auth_expires_at
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                
                if expires <= now:
                    user_info = device.user.enrollment_number if device.user else 'unknown'
                    logger.info(f"Session expired for MAC: {device.mac_address} (user: {user_info})")
                    
                    if remove_firewall_rule(device.mac_address):
                        logger.info(f"Removed firewall rules for {device.mac_address}")
                        
                        ip = get_ip_for_mac(device.mac_address)
                        if ip:
                            clear_conntrack_for_ip(ip)
                            logger.info(f"Cleared conntrack for {ip}")
                    
                    device.auth_expires_at = None
                    expired_count += 1
            
            if expired_count > 0:
                db.session.commit()
                logger.info(f"Cleaned up {expired_count} expired sessions")
            
            authed_macs = list_authenticated_macs()
            valid_macs = set()
            
            for d in Device.query.filter(Device.auth_expires_at.isnot(None)).all():
                if d.auth_expires_at:
                    exp = d.auth_expires_at
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    if exp > now:
                        valid_macs.add(d.mac_address.lower())
            
            orphaned = authed_macs - valid_macs
            if orphaned:
                logger.warning(f"Found {len(orphaned)} orphaned firewall rules, removing...")
                for mac in orphaned:
                    remove_firewall_rule(mac)
                    logger.info(f"Removed orphaned rule for {mac}")
            
            return expired_count, len(orphaned)
            
        except Exception as e:
            logger.error(f"Cleanup error: {e}", exc_info=True)
            return 0, 0


def main():
    logger.info("=" * 60)
    logger.info("Session cleanup service starting...")
    logger.info("=" * 60)
    
    time.sleep(5)
    
    try:
        expired, orphaned = cleanup_expired_sessions()
        logger.info(f"Initial cleanup: {expired} expired, {orphaned} orphaned")
    except Exception as e:
        logger.error(f"Initial cleanup failed: {e}")
    
    while True:
        try:
            time.sleep(60)
            expired, orphaned = cleanup_expired_sessions()
            if expired > 0 or orphaned > 0:
                logger.info(f"Cleanup cycle: {expired} expired, {orphaned} orphaned")
        except KeyboardInterrupt:
            logger.info("Shutdown requested")
            break
        except Exception as e:
            logger.error(f"Cleanup cycle error: {e}", exc_info=True)
            time.sleep(10)


if __name__ == "__main__":
    main()