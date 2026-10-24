#!/usr/bin/env python3
"""
Minimal HTTP health check server for Render web service deployment.

Runs in the background alongside the orchestrator so the platform has an HTTP
liveness/readiness surface to probe. Render assigns a port through ``PORT``;
fall back to ``HEALTH_PORT`` (set in the image) and then 8000.
"""

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's contract
        if self.path == "/health/live":
            self._respond(200, b'{"status": "ok"}')
        elif self.path == "/health/ready":
            heartbeat_path = os.environ.get(
                "WORKER_HEARTBEAT_FILE", "/tmp/droidtrace-scratch/worker-heartbeat"
            )
            if os.path.exists(heartbeat_path):
                age = time.time() - os.path.getmtime(heartbeat_path)
                if age < 90:
                    self._respond(200, b'{"status": "ready"}')
                    return
            self._respond(503, b'{"status": "not ready"}')
        else:
            self.send_response(404)
            self.end_headers()

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        # Probes would otherwise fill the platform log with one line every few
        # seconds; real worker logs carry the operational signal.
        del format, args


def run_health_server() -> None:
    port = int(os.environ.get("PORT") or os.environ.get("HEALTH_PORT") or "8000")
    HTTPServer(("0.0.0.0", port), HealthHandler).serve_forever()


if __name__ == "__main__":
    threading.Thread(target=run_health_server, daemon=True).start()
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        sys.exit(0)
