# portal/__init__.py
"""
Flask Application Factory for Pi-Gateway Captive Portal

This module initializes:
- Flask app with configuration from environment
- CSRF protection
- Login manager (for admin sessions)
- Blueprints (main captive portal + admin dashboard)
"""

import os
import logging
from datetime import timedelta
from logging.handlers import RotatingFileHandler

from dotenv import load_dotenv
from flask import Flask, session as flask_session
from flask_login import LoginManager
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError, generate_csrf

login_manager = LoginManager()
csrf = CSRFProtect()


def create_app():
    load_dotenv()

    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )

    # ---------------- Core Configuration ----------------
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-change-me")

    # ---------------- Remote API Configuration ----------------
    app.config["API_BASE_URL"] = os.getenv("API_BASE_URL", "https://manan.digimeck.in")
    app.config["PI_GATEWAY_API_KEY"] = os.getenv("PI_GATEWAY_API_KEY", "")
    app.config["GATEWAY_NAME"] = os.getenv("GATEWAY_NAME", "Pi-Gateway-1")
    app.config["API_TIMEOUT"] = int(os.getenv("API_TIMEOUT", "10"))
    
    # Dashboard URL for SSO redirect
    app.config["DASHBOARD_URL"] = os.getenv("DASHBOARD_URL", "https://manan.digimeck.in")

    # Frontend URL (Netlify or localhost) for SSO redirect
    app.config["FRONTEND_URL"] = os.getenv("FRONTEND_URL", "http://172.17.1.1:5173")

    # ---------------- App Configuration ----------------
    app.config["SESSION_HOURS"] = int(os.getenv("SESSION_HOURS", "8"))
    app.config["MAX_DEVICES_PER_USER"] = int(os.getenv("MAX_DEVICES_PER_USER", "2"))
    app.config["LAN_INTERFACE"] = os.getenv("LAN_INTERFACE", "enx1c61b4fedbb5")
    app.config["WAN_INTERFACE"] = os.getenv("WAN_INTERFACE", "enp2s0")
    app.config["DNSMASQ_LEASES"] = os.getenv("DNSMASQ_LEASES", "/var/lib/misc/dnsmasq.leases")

    app.config["PROJECT_DIR"] = os.getenv("PROJECT_DIR", "/opt/pi-gateway/pi-gateway-v2")
    app.config["LOG_FILE"] = os.getenv("LOG_FILE", os.path.join(app.config["PROJECT_DIR"], "data", "app.log"))

    # ---------------- Cookie Configuration ----------------
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = False  # Set to True if using HTTPS
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
        hours=app.config["SESSION_HOURS"]
    )

    # ---------------- Logging Configuration ----------------
    log_level = os.getenv("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app.logger.setLevel(getattr(logging, log_level, logging.INFO))

    try:
        os.makedirs(os.path.dirname(app.config["LOG_FILE"]), exist_ok=True)
        fh = RotatingFileHandler(
            app.config["LOG_FILE"],
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
        )
        fh.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        app.logger.addHandler(fh)
        logging.getLogger("gunicorn.error").addHandler(fh)
        logging.getLogger("gunicorn.access").addHandler(fh)
    except Exception as ex:
        app.logger.warning(f"Logging setup warning: {ex}")

    # ---------------- Initialize Extensions ----------------
    csrf.init_app(app)
    login_manager.init_app(app)
    
    # FIXED: Point to correct login route
    login_manager.login_view = "main.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "info"

    # ---------------- Login User Loader ----------------
    from .models import AdminUser

    @login_manager.user_loader
    def load_user(user_id):
        """
        Load admin user from Flask session.
        user_id format: "admin_{employee_id}"
        """
        try:
            admin_data = flask_session.get("admin_user")
            if admin_data:
                stored_id = str(admin_data.get("employee_id"))
                requested_id = str(user_id).replace("admin_", "")
                if stored_id == requested_id:
                    return AdminUser(
                        employee_id=admin_data["employee_id"],
                        employee_code=admin_data.get("employee_code", ""),
                        full_name=admin_data.get("full_name", ""),
                        role=admin_data.get("role", "admin"),
                    )
        except Exception as e:
            app.logger.debug(f"user_loader error: {e}")
        return None

    # ---------------- Security Headers ----------------
    @app.after_request
    def set_security_headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-XSS-Protection"] = "1; mode=block"
        return resp

    # ---------------- Error Handlers ----------------
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        app.logger.warning(f"CSRF blocked request: {e.description}")
        return "CSRF validation failed. Please refresh the page and try again.", 400

    @app.errorhandler(404)
    def handle_404(e):
        return "Page not found", 404

    @app.errorhandler(500)
    def handle_500(e):
        app.logger.error(f"Internal server error: {e}")
        return "Internal server error. Please try again.", 500

    # ---------------- Register Blueprints ----------------
    from .main import bp as main_bp
    app.register_blueprint(main_bp)

    from .admin import bp as admin_bp
    app.register_blueprint(admin_bp, url_prefix="/admin")

    # ---------------- Template Context Processors ----------------
    @app.context_processor
    def inject_csrf():
        return dict(csrf_token=generate_csrf)

    @app.context_processor
    def inject_config():
        """Inject useful config values into templates."""
        return dict(
            gateway_name=app.config.get("GATEWAY_NAME", "Pi-Gateway"),
            dashboard_url=app.config.get("DASHBOARD_URL", "https://manan.digimeck.in"),
        )

    app.logger.info("Pi-Gateway captive portal initialized")
    return app