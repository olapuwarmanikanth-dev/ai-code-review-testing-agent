"""Configuration."""

import os

DB_PATH = os.environ.get("SHOPCART_DB", "shop.db")
ADMIN_PASSWORD = "demo-only-not-a-real-password"
REQUEST_TIMEOUT_S = 5
