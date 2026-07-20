"""
SSH Guardian — Database Layer
==============================
Handles all SQLite persistence: schema creation, storing failed
attempts, recording confirmed attacks, and read helpers used by
the Flask dashboard.
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime

import config


def init_db():
    """Create tables if they do not already exist."""
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                username TEXT,
                status TEXT NOT NULL,          -- 'failed' or 'accepted'
                timestamp TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'detected',  -- detected / blocked / ignored
                notified INTEGER NOT NULL DEFAULT 0
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                blocked_at TEXT NOT NULL,
                reason TEXT
            )
        """)
        conn.commit()


@contextmanager
def get_connection():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def record_attempt(ip_address, username, status, timestamp=None):
    timestamp = timestamp or datetime.now().isoformat(timespec="seconds")
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO login_attempts (ip_address, username, status, timestamp) "
            "VALUES (?, ?, ?, ?)",
            (ip_address, username, status, timestamp),
        )
        conn.commit()


def upsert_attack(ip_address, attempt_count, first_seen, last_seen):
    """Insert a new attack record or update the existing one for this IP."""
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM attacks WHERE ip_address = ? AND status != 'blocked'",
            (ip_address,),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE attacks SET attempt_count = ?, last_seen = ? WHERE id = ?",
                (attempt_count, last_seen, existing["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO attacks (ip_address, attempt_count, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?)",
                (ip_address, attempt_count, first_seen, last_seen),
            )
        conn.commit()


def mark_notified(ip_address):
    with get_connection() as conn:
        conn.execute(
            "UPDATE attacks SET notified = 1 WHERE ip_address = ?", (ip_address,)
        )
        conn.commit()


def mark_blocked(ip_address, reason="Exceeded failed-login threshold"):
    with get_connection() as conn:
        conn.execute(
            "UPDATE attacks SET status = 'blocked' WHERE ip_address = ?", (ip_address,)
        )
        conn.execute(
            "INSERT OR IGNORE INTO blocked_ips (ip_address, blocked_at, reason) "
            "VALUES (?, ?, ?)",
            (ip_address, datetime.now().isoformat(timespec="seconds"), reason),
        )
        conn.commit()


def is_blocked(ip_address):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM blocked_ips WHERE ip_address = ?", (ip_address,)
        ).fetchone()
        return row is not None


def get_recent_attempts(limit=50):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_attacks(limit=100):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM attacks ORDER BY last_seen DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_blocked_ips():
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM blocked_ips ORDER BY blocked_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def get_stats():
    with get_connection() as conn:
        total_attempts = conn.execute(
            "SELECT COUNT(*) c FROM login_attempts"
        ).fetchone()["c"]
        failed_attempts = conn.execute(
            "SELECT COUNT(*) c FROM login_attempts WHERE status = 'failed'"
        ).fetchone()["c"]
        total_attacks = conn.execute("SELECT COUNT(*) c FROM attacks").fetchone()["c"]
        total_blocked = conn.execute(
            "SELECT COUNT(*) c FROM blocked_ips"
        ).fetchone()["c"]
        unique_ips = conn.execute(
            "SELECT COUNT(DISTINCT ip_address) c FROM login_attempts"
        ).fetchone()["c"]
        return {
            "total_attempts": total_attempts,
            "failed_attempts": failed_attempts,
            "total_attacks": total_attacks,
            "total_blocked": total_blocked,
            "unique_ips": unique_ips,
        }
