#!/usr/bin/env python3
"""
Minimal HTTP health check server for Render web service deployment.
Runs in background alongside the orchestrator.
"""
import os
import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health/live":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')
        elif self.path == "/health/ready":
            # Check if worker heartbeat file exists and is recent
            heartbeat_path = os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/droidtrace-scratch/worker-heartbeat")
            if os.path.exists(heartbeat_path):
                mtime = os.path.getmtime(heartbeat_path)
                if time.time() - mtime < 90:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"status": "ready"}')
                    return
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "not ready"}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Suppress default log messages
        pass

def run_health_server():
    port = int(os.environ.get("HEALTH_PORT", "8000"))
    server = HTTPServer(("0.0.0.0", port), HealthHandler)
    server.serve_forever()

if __name__ == "__main__":
    # Run in background thread
    thread = threading.Thread(target=run_health_server, daemon=True)
    thread.start()
    # Keep main thread alive
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        sys.exit(0)