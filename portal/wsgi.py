# portal/wsgi.py
"""
WSGI entry point for Gunicorn.
Loads environment variables BEFORE importing the app.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env BEFORE importing anything else!
# This ensures PI_GATEWAY_API_KEY is available when api_client.py loads
env_path = Path(__file__).parent.parent / ".env"
load_dotenv(env_path)

# Debug: verify API key is loaded
api_key = os.environ.get("PI_GATEWAY_API_KEY", "")
print(f"[WSGI] API Key loaded: {api_key[:8]}..." if api_key else "[WSGI] WARNING: No API key!")
print(f"[WSGI] API Base URL: {os.environ.get('API_BASE_URL', 'NOT SET')}")
print(f"[WSGI] Frontend URL: {os.environ.get('FRONTEND_URL', 'NOT SET')}")

from portal import create_app

app = create_app()
application = app  # For gunicorn compatibility