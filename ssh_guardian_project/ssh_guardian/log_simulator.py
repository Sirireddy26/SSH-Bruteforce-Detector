"""
SSH Guardian — Log Simulator (Demo / Testing Tool)
====================================================
Generates realistic SSH auth-log lines and appends them to
logs/auth.log so the detection engine and dashboard can be
demonstrated end-to-end without needing a live SSH server or
real attacker traffic.

Usage:
    python log_simulator.py --scenario normal      # a few legitimate logins
    python log_simulator.py --scenario attack       # one IP brute-forcing
    python log_simulator.py --scenario mixed        # normal traffic + one attack
"""

import argparse
import random
import time
from datetime import datetime

import config

USERNAMES = ["admin", "root", "deploy", "ubuntu", "test", "oracle", "postgres"]
PASSWORDS_TRIED = ["123456", "admin", "password", "qwerty", "welcome", "root", "letmein"]
LEGIT_USERS = ["deploy", "svc_backup", "monitoring"]
LEGIT_IPS = ["10.0.0.5", "10.0.0.8", "192.168.1.50"]


def _syslog_ts():
    return datetime.now().strftime("%b %d %H:%M:%S")


def _write_line(line):
    with open(config.SIMULATED_LOG_PATH, "a") as f:
        f.write(line + "\n")


def simulate_normal_traffic(count=5):
    for _ in range(count):
        ip = random.choice(LEGIT_IPS)
        user = random.choice(LEGIT_USERS)
        _write_line(f"{_syslog_ts()} server sshd[1000]: Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2")
        time.sleep(0.2)


def simulate_attack(ip="203.0.113.77", attempts=12, delay=0.3):
    print(f"[simulator] Simulating brute-force attack from {ip} ({attempts} attempts)")
    for i in range(attempts):
        user = random.choice(USERNAMES)
        _write_line(f"{_syslog_ts()} server sshd[{2000+i}]: Failed password for {'invalid user ' if user != 'root' else ''}{user} from {ip} port {random.randint(40000,60000)} ssh2")
        time.sleep(delay)


def simulate_mixed():
    simulate_normal_traffic(3)
    simulate_attack()
    simulate_normal_traffic(2)


def main():
    parser = argparse.ArgumentParser(description="SSH Guardian log simulator")
    parser.add_argument("--scenario", choices=["normal", "attack", "mixed"], default="mixed")
    parser.add_argument("--ip", default="203.0.113.77", help="Attacker IP to simulate")
    parser.add_argument("--attempts", type=int, default=12)
    parser.add_argument("--delay", type=float, default=0.3, help="Seconds between log lines")
    args = parser.parse_args()

    import os
    os.makedirs(os.path.dirname(config.SIMULATED_LOG_PATH), exist_ok=True)

    if args.scenario == "normal":
        simulate_normal_traffic()
    elif args.scenario == "attack":
        simulate_attack(ip=args.ip, attempts=args.attempts, delay=args.delay)
    else:
        simulate_mixed()

    print(f"[simulator] Done. Log written to {config.SIMULATED_LOG_PATH}")


if __name__ == "__main__":
    main()
