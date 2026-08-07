# portal/wsgi.py
"""
WSGI entry point for Gunicorn.
Loads environment variables BEFORE importing the app.
"""

import logging
import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env BEFORE importing anything else!
# This ensures PI_GATEWAY_API_KEY is available when api_client.py loads
env_path = Path(__file__).parent.parent / ".env"
load_dotenv(env_path)

logger = logging.getLogger(__name__)
logger.info(
    "Pi gateway configuration loaded (API key configured=%s)",
    bool(os.environ.get("PI_GATEWAY_API_KEY")),
)

from portal import create_app  # noqa: E402

app = create_app()
application = app  # For gunicorn compatibility
