"""
SSH Guardian — Central Configuration
=====================================
All tunable settings for the detection engine, database, alerts,
and dashboard live here so the rest of the codebase never hardcodes
a value.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ----------------------------------------------------------------------
# Log source
# ----------------------------------------------------------------------
# On a real Linux server, SSH auth events are written to /var/log/auth.log
# (Debian/Ubuntu) or /var/log/secure (RHEL/CentOS). For this project we
# default to a local simulated log so the system can be demonstrated
# safely without a live SSH server or real attacker traffic.
REAL_AUTH_LOG_PATHS = ["/var/log/auth.log", "/var/log/secure"]
SIMULATED_LOG_PATH = os.path.join(BASE_DIR, "logs", "auth.log")

# ----------------------------------------------------------------------
# Detection thresholds
# ----------------------------------------------------------------------
FAILED_ATTEMPT_THRESHOLD = 5      # failed logins from one IP ...
DETECTION_WINDOW_SECONDS = 120    # ... within this many seconds = attack
BLOCK_THRESHOLD = 10              # failed logins before auto-block kicks in
WHITELIST_IPS = {"127.0.0.1"}     # never flag or block these addresses

# ----------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------
DATABASE_PATH = os.path.join(BASE_DIR, "data", "ssh_guardian.db")

# ----------------------------------------------------------------------
# Alerts
# ----------------------------------------------------------------------
ALERTS_ENABLED = True

EMAIL_ALERTS_ENABLED = False   # flip to True and fill in details to activate
EMAIL_SMTP_HOST = "smtp.gmail.com"
EMAIL_SMTP_PORT = 587
EMAIL_SENDER = "your_email@gmail.com"
EMAIL_APP_PASSWORD = "your_app_password"     # use an app password, never your real one
EMAIL_RECIPIENT = "admin@example.com"

TELEGRAM_ALERTS_ENABLED = False  # flip to True and fill in details to activate
TELEGRAM_BOT_TOKEN = "your_bot_token"
TELEGRAM_CHAT_ID = "your_chat_id"

# ----------------------------------------------------------------------
# Auto-blocking (optional, disabled by default for safety)
# ----------------------------------------------------------------------
AUTO_BLOCK_ENABLED = False   # requires root + iptables/ufw; simulated otherwise
FIREWALL_BACKEND = "ufw"     # "ufw" or "iptables"

# ----------------------------------------------------------------------
# Dashboard
# ----------------------------------------------------------------------
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
DASHBOARD_REFRESH_SECONDS = 10
