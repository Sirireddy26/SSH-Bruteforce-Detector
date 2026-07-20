"""
SSH Guardian — Log Parser
==========================
Parses standard Linux SSH daemon log lines (the same format used
in /var/log/auth.log on Debian/Ubuntu and /var/log/secure on
RHEL/CentOS) into structured events.

Example lines this understands:

    Jul 16 10:22:31 server sshd[1234]: Failed password for admin from 192.168.1.20 port 51322 ssh2
    Jul 16 10:22:35 server sshd[1234]: Failed password for invalid user root from 192.168.1.20 port 51340 ssh2
    Jul 16 10:23:01 server sshd[1234]: Accepted password for deploy from 10.0.0.5 port 60110 ssh2
"""

import re
from datetime import datetime

FAILED_PATTERN = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[0-9.]+) port \d+"
)
ACCEPTED_PATTERN = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>[0-9.]+) port \d+"
)
# Some servers additionally log this when a key is rejected repeatedly
INVALID_USER_PATTERN = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9.]+)"
)

SYSLOG_TIMESTAMP = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})")


def _parse_timestamp(line, fallback_year=None):
    """Best-effort parse of the leading syslog timestamp; falls back to now."""
    match = SYSLOG_TIMESTAMP.match(line)
    if not match:
        return datetime.now()
    year = fallback_year or datetime.now().year
    try:
        return datetime.strptime(f"{year} {match.group('ts')}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return datetime.now()


def parse_line(line):
    """
    Parse a single log line into a dict, or return None if the line
    is not a login-related event we care about.

    Returns: {"timestamp": datetime, "ip": str, "user": str, "status": "failed"|"accepted"}
    """
    line = line.strip()
    if not line:
        return None

    timestamp = _parse_timestamp(line)

    failed = FAILED_PATTERN.search(line)
    if failed:
        return {
            "timestamp": timestamp,
            "ip": failed.group("ip"),
            "user": failed.group("user"),
            "status": "failed",
        }

    accepted = ACCEPTED_PATTERN.search(line)
    if accepted:
        return {
            "timestamp": timestamp,
            "ip": accepted.group("ip"),
            "user": accepted.group("user"),
            "status": "accepted",
        }

    invalid = INVALID_USER_PATTERN.search(line)
    if invalid:
        return {
            "timestamp": timestamp,
            "ip": invalid.group("ip"),
            "user": invalid.group("user"),
            "status": "failed",
        }

    return None


def tail_new_lines(file_path, last_position):
    """
    Read any new lines appended to file_path since last_position.
    Returns (list_of_lines, new_position). Handles log rotation by
    resetting to 0 if the file has shrunk.
    """
    lines = []
    try:
        with open(file_path, "r", errors="ignore") as f:
            f.seek(0, 2)
            end_position = f.tell()
            if end_position < last_position:
                last_position = 0  # log was rotated/truncated
            f.seek(last_position)
            lines = f.readlines()
            new_position = f.tell()
    except FileNotFoundError:
        return [], last_position
    return lines, new_position
