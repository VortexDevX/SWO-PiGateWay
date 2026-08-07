#!/usr/bin/env python3
"""
Simple health monitor that runs continuously and logs status.
Usage: python3 scripts/health_monitor.py
"""
import json
import logging
import subprocess
import time
from datetime import datetime

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [HEALTH] %(message)s',
        handlers=[
            logging.FileHandler('/opt/pi-gateway-v2/data/health.log'),
            logging.StreamHandler()
        ]
    )
    return logging.getLogger('health_monitor')

def check_service(service_name):
    try:
        result = subprocess.run(
            ["systemctl", "is-active", service_name],
            capture_output=True, text=True
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def check_interface(interface):
    try:
        result = subprocess.run(
            ["ip", "link", "show", interface],
            capture_output=True, text=True
        )
        return "UP" in result.stdout
    except (OSError, subprocess.SubprocessError):
        return False

def check_connectivity():
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "3", "8.8.8.8"],
            capture_output=True, text=True
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def main():
    logger = setup_logging()
    logger.info("Health monitor started")
    
    while True:
        try:
            status = {
                'timestamp': datetime.now().isoformat(),
                'services': {
                    'dnsmasq': check_service('dnsmasq'),
                    'nginx': check_service('nginx'),
                    'pi-gateway': check_service('pi-gateway')
                },
                'network': {
                    'lan_interface': check_interface('eth0'),  # Adjust as needed
                    'wan_connectivity': check_connectivity()
                }
            }
            
            # Check if any critical component is down
            critical_down = []
            for service, active in status['services'].items():
                if not active:
                    critical_down.append(f"service:{service}")
            
            if not status['network']['lan_interface']:
                critical_down.append("network:lan_interface")
            
            if critical_down:
                logger.error(f"CRITICAL: {', '.join(critical_down)} down")
            else:
                logger.info("All systems OK")
            
            # Write status to file for web interface
            status_file = '/opt/pi-gateway-v2/data/health_status.json'
            try:
                with open(status_file, 'w') as f:
                    json.dump(status, f)
            except OSError as exc:
                logger.warning("Could not write health status: %s", exc)
                
        except Exception as e:
            logger.error(f"Health check failed: {e}")
        
        time.sleep(30)  # Check every 30 seconds

if __name__ == "__main__":
    main()
