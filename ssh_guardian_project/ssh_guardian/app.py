"""
SSH Guardian — Web Dashboard
=============================
A lightweight Flask application that gives the administrator a
real-time view of login activity, detected attacks, and blocked
IP addresses, plus a small JSON API for programmatic access.

Run:
    python app.py
Then open http://127.0.0.1:5000
"""

from flask import Flask, jsonify, render_template

import config
import database

app = Flask(__name__)


@app.route("/")
def dashboard():
    return render_template(
        "dashboard.html",
        refresh_seconds=config.DASHBOARD_REFRESH_SECONDS,
    )


@app.route("/api/stats")
def api_stats():
    return jsonify(database.get_stats())


@app.route("/api/attacks")
def api_attacks():
    return jsonify(database.get_attacks())


@app.route("/api/attempts")
def api_attempts():
    return jsonify(database.get_recent_attempts())


@app.route("/api/blocked")
def api_blocked():
    return jsonify(database.get_blocked_ips())


if __name__ == "__main__":
    database.init_db()
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT, debug=True)
