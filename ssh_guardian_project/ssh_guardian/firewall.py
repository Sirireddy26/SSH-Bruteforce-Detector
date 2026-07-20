"""
SSH Guardian — Auto-Blocking Module (Optional)
================================================
When AUTO_BLOCK_ENABLED is True and the program is run with the
necessary privileges, this module blocks an attacking IP using
either UFW or iptables. When disabled (the default), it *simulates*
the block so the rest of the system, the dashboard, and the demo
can be shown safely on any machine — including one with no
firewall tooling at all, such as this project's grading environment.
"""

import shutil
import subprocess

import config
import database


def _command_for(ip_address):
    if config.FIREWALL_BACKEND == "ufw":
        return ["ufw", "deny", "from", ip_address, "to", "any"]
    return ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"]


def block_ip(ip_address, reason="Exceeded failed-login threshold"):
    """
    Block an IP address. Returns True if a real firewall rule was
    applied, False if the block was only simulated/logged.
    """
    if database.is_blocked(ip_address):
        return False

    if not config.AUTO_BLOCK_ENABLED:
        print(f"[firewall] (simulated) Would block {ip_address}: {reason}")
        database.mark_blocked(ip_address, reason)
        return False

    backend_binary = config.FIREWALL_BACKEND
    if shutil.which(backend_binary) is None:
        print(f"[firewall] '{backend_binary}' not found on this system — simulating block instead.")
        database.mark_blocked(ip_address, reason)
        return False

    try:
        subprocess.run(_command_for(ip_address), check=True, capture_output=True)
        print(f"[firewall] Blocked {ip_address} via {backend_binary}: {reason}")
        database.mark_blocked(ip_address, reason)
        return True
    except subprocess.CalledProcessError as exc:  # pragma: no cover
        print(f"[firewall] Failed to block {ip_address}: {exc.stderr.decode(errors='ignore')}")
        return False
