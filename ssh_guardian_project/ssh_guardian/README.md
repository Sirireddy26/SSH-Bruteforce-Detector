# 🛡️ SSH Guardian — Intelligent SSH Brute-Force Detection System

An automated cybersecurity monitoring system that watches SSH login
activity on a Linux server, detects brute-force password-guessing
attacks in real time, stores incident history in a database, alerts
the administrator, displays everything on a live web dashboard, and
can optionally block attacking IP addresses.

## Features

- 📜 **Real-time log monitoring** — tails `/var/log/auth.log` (or
  `/var/log/secure`) exactly the way a Linux administrator would.
- 🧠 **Sliding-window detection engine** — flags an IP once it racks
  up N failed logins within a configurable time window.
- 🗄️ **SQLite database** — every attempt, attack, and block is
  recorded and queryable later.
- 📊 **Live web dashboard** — Flask + vanilla JS, auto-refreshing,
  no build step required.
- 📣 **Multi-channel alerts** — console, Email (SMTP), and Telegram.
- 🚫 **Optional auto-blocking** — via `ufw` or `iptables`, disabled
  by default for safety and simulated so it can be demoed anywhere.
- 🧪 **Built-in log simulator** — generates realistic SSH log traffic
  (normal logins + a brute-force attack) so the whole system can be
  demonstrated without a real attacker or a live SSH server.

## Project Structure

```
ssh_guardian/
├── app.py              # Flask dashboard + JSON API
├── detector.py         # Core detection engine (the "brain")
├── log_parser.py       # Parses raw SSH log lines into structured events
├── log_simulator.py    # Generates demo log traffic
├── database.py         # SQLite persistence layer
├── alerts.py           # Email / Telegram / console alerting
├── firewall.py         # Optional IP auto-blocking (ufw / iptables)
├── config.py           # All tunable settings in one place
├── templates/
│   └── dashboard.html  # Dashboard UI
├── logs/
│   └── auth.log        # Simulated SSH log (created at runtime)
├── data/
│   └── ssh_guardian.db # SQLite database (created at runtime)
└── requirements.txt
```

## How It Works

```
Attacker tries SSH password
        │
        ▼
Linux SSH daemon writes to auth.log
        │
        ▼
detector.py tails the log continuously
        │
        ▼
log_parser.py extracts IP, username, status
        │
        ▼
Failed attempts counted per IP in a sliding time window
        │
   ┌────┴─────┐
   │          │
Below         At/above
threshold     threshold
   │              │
  Safe      🚨 Attack confirmed
                  │
       ┌──────────┼──────────┐
       ▼          ▼          ▼
   Saved to    Alert sent   Dashboard
   database    (email/      updated
               telegram/
               console)
                  │
                  ▼
        (if configured) IP blocked
        via firewall
```

## Getting Started

```bash
pip install -r requirements.txt

# 1. Generate some demo traffic (normal logins + one brute-force attack)
python log_simulator.py --scenario mixed

# 2. Run the detection engine (in one terminal)
python detector.py

# 3. Run the dashboard (in another terminal)
python app.py
# then open http://127.0.0.1:5000
```

To simulate an attack while the detector is already running (for a
live demo), open a third terminal and run:

```bash
python log_simulator.py --scenario attack
```

Watch the detector's terminal print the alert, and refresh the
dashboard to see the attack, the recent attempts, and (once the
`BLOCK_THRESHOLD` is crossed) the blocked IP — all update within
seconds.

## Configuration

All thresholds and integrations live in `config.py`:

| Setting | Purpose |
|---|---|
| `FAILED_ATTEMPT_THRESHOLD` | Failed logins from one IP to count as an attack |
| `DETECTION_WINDOW_SECONDS` | Sliding time window for the threshold above |
| `BLOCK_THRESHOLD` | Failed logins before auto-block is triggered |
| `EMAIL_ALERTS_ENABLED` / `TELEGRAM_ALERTS_ENABLED` | Toggle real notifications |
| `AUTO_BLOCK_ENABLED` | Toggle real firewall blocking (requires root) |

## Using It On a Real Server

Point `REAL_AUTH_LOG_PATHS` at your distribution's log file (already
set for Debian/Ubuntu and RHEL/CentOS by default), fill in your SMTP
or Telegram bot credentials, flip the relevant `*_ENABLED` flags to
`True`, and run `detector.py` as a systemd service or with `nohup`.
`AUTO_BLOCK_ENABLED` requires the script to run with sufficient
privileges to call `ufw`/`iptables`.

## Tech Stack

Python · Flask · SQLite · Bootstrap-style custom CSS · SMTP · Telegram
Bot API · UFW / iptables (optional)

## Disclaimer

This project is a defensive monitoring tool built for educational
purposes. It only observes and reacts to login activity on a system
you control — it does not perform any attacks.
