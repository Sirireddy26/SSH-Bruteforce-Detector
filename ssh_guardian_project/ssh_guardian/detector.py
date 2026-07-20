"""
SSH Guardian — Detection Engine
=================================
The brain of the project. Continuously tails the SSH log (real or
simulated), tracks failed-login counts per IP address within a
sliding time window, and triggers alerts / database records /
optional auto-blocking once a threshold is crossed.

Run directly for a live demo:

    python detector.py
"""

import os
import time
from collections import defaultdict
from datetime import datetime

import alerts
import config
import database
import firewall
import log_parser


class BruteForceDetector:
    def __init__(self, log_path=None):
        self.log_path = log_path or self._resolve_log_path()
        self._position = 0
        # ip -> list of datetime of failed attempts (sliding window)
        self._failed_attempts = defaultdict(list)

    @staticmethod
    def _resolve_log_path():
        for path in config.REAL_AUTH_LOG_PATHS:
            if os.path.exists(path):
                return path
        return config.SIMULATED_LOG_PATH

    # ------------------------------------------------------------------
    # Core loop
    # ------------------------------------------------------------------
    def run_forever(self, poll_interval=1.0):
        print(f"[detector] Watching log file: {self.log_path}")
        print(f"[detector] Threshold        : {config.FAILED_ATTEMPT_THRESHOLD} "
              f"failed attempts within {config.DETECTION_WINDOW_SECONDS}s")
        # Start at the end of the file so we only process new activity
        self._position = self._file_size()
        while True:
            self.poll_once()
            time.sleep(poll_interval)

    def poll_once(self):
        """Process any new lines appended to the log since last check."""
        lines, self._position = log_parser.tail_new_lines(self.log_path, self._position)
        for line in lines:
            event = log_parser.parse_line(line)
            if event:
                self.process_event(event)

    def _file_size(self):
        try:
            return os.path.getsize(self.log_path)
        except FileNotFoundError:
            return 0

    # ------------------------------------------------------------------
    # Event processing
    # ------------------------------------------------------------------
    def process_event(self, event):
        ip = event["ip"]
        if ip in config.WHITELIST_IPS:
            return

        database.record_attempt(ip, event["user"], event["status"], event["timestamp"].isoformat())

        if event["status"] != "failed":
            # A successful login clears suspicion for that IP
            self._failed_attempts.pop(ip, None)
            return

        self._register_failure(ip, event["timestamp"])

    def _register_failure(self, ip, timestamp):
        if database.is_blocked(ip):
            return  # already handled — no need to keep alerting

        window_start = timestamp.timestamp() - config.DETECTION_WINDOW_SECONDS
        history = [t for t in self._failed_attempts[ip] if t.timestamp() >= window_start]
        history.append(timestamp)
        self._failed_attempts[ip] = history

        count = len(history)
        if count >= config.FAILED_ATTEMPT_THRESHOLD:
            self._handle_attack(ip, count, history[0], history[-1])

    def _handle_attack(self, ip, count, first_seen, last_seen):
        first_iso = first_seen.isoformat(timespec="seconds")
        last_iso = last_seen.isoformat(timespec="seconds")

        database.upsert_attack(ip, count, first_iso, last_iso)
        alerts.send_attack_alert(ip, count, first_iso, last_iso)
        database.mark_notified(ip)

        if count >= config.BLOCK_THRESHOLD:
            firewall.block_ip(ip, reason=f"{count} failed logins within detection window")


def main():
    database.init_db()
    detector = BruteForceDetector()
    try:
        detector.run_forever()
    except KeyboardInterrupt:
        print("\n[detector] Stopped by user.")


if __name__ == "__main__":
    main()
