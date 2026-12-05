"""Local Flask dashboard and read-only status endpoints."""

import time

from flask import Flask, abort, jsonify, render_template

from .monitor import Monitor


def create_app(monitor: Monitor) -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def dashboard():
        return render_template(
            "dashboard.html", root=monitor.root, rules=monitor.scorer.rules,
            canary_count=len(monitor.canary_hashes),
        )

    @app.get("/api/status")
    def status():
        current = monitor.status()
        now = time.time()
        response = jsonify(now=now, status=current, **monitor.history.snapshot(now))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/incidents/<int:incident_id>")
    def incident(incident_id):
        result = monitor.history.incident(incident_id)
        if result is None:
            abort(404)
        response = jsonify(result)
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
