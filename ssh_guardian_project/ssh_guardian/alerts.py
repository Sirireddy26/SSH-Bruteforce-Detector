"""
SSH Guardian — Alert Dispatcher
=================================
Sends notifications when a brute-force attack is confirmed.
Supports Email (SMTP) and Telegram out of the box; both are
disabled by default in config.py until credentials are supplied.

Every alert is also printed to the console / log file so the
system is fully demonstrable with zero external configuration.
"""

import smtplib
import ssl
import urllib.parse
import urllib.request
import json
from email.message import EmailMessage

import config


def _console_alert(ip_address, attempt_count, first_seen, last_seen):
    banner = "=" * 60
    print(banner)
    print("🚨  SSH BRUTE FORCE ATTACK DETECTED")
    print(f"    IP Address     : {ip_address}")
    print(f"    Failed Attempts: {attempt_count}")
    print(f"    First Seen     : {first_seen}")
    print(f"    Last Seen      : {last_seen}")
    print(banner)


def _send_email(subject, body):
    if not config.EMAIL_ALERTS_ENABLED:
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config.EMAIL_SENDER
    msg["To"] = config.EMAIL_RECIPIENT
    msg.set_content(body)

    context = ssl.create_default_context()
    try:
        with smtplib.SMTP(config.EMAIL_SMTP_HOST, config.EMAIL_SMTP_PORT) as server:
            server.starttls(context=context)
            server.login(config.EMAIL_SENDER, config.EMAIL_APP_PASSWORD)
            server.send_message(msg)
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"[alerts] Email send failed: {exc}")


def _send_telegram(text):
    if not config.TELEGRAM_ALERTS_ENABLED:
        return
    url = (
        f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    )
    data = urllib.parse.urlencode(
        {"chat_id": config.TELEGRAM_CHAT_ID, "text": text}
    ).encode()
    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            json.loads(resp.read().decode())
    except Exception as exc:  # pragma: no cover - network dependent
        print(f"[alerts] Telegram send failed: {exc}")


def send_attack_alert(ip_address, attempt_count, first_seen, last_seen):
    """Fan out an attack alert to every enabled channel."""
    if not config.ALERTS_ENABLED:
        return

    _console_alert(ip_address, attempt_count, first_seen, last_seen)

    subject = f"🚨 SSH Attack Detected from {ip_address}"
    body = (
        f"A possible SSH brute-force attack was detected.\n\n"
        f"IP Address     : {ip_address}\n"
        f"Failed Attempts: {attempt_count}\n"
        f"First Seen     : {first_seen}\n"
        f"Last Seen      : {last_seen}\n\n"
        f"— SSH Guardian"
    )
    _send_email(subject, body)
    _send_telegram(f"{subject}\n\n{body}")
