#!/usr/bin/env python3
"""Simulated NusaPay Core Payment Ledger API (HQ), Restricted Ledger DB (HQ), and App Sandbox (Branch)."""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

START_TIME = time.time()


def make_handler(role: str):
    names = {
        "hq": "NusaPay Core Payment Ledger API",
        "db": "NusaPay Restricted Ledger DB (Tier-3)",
        "sandbox": "NusaPay Branch Staging Sandbox",
    }

    class ServiceHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in ("/health", "/"):
                payload = {
                    "service": names.get(role, role),
                    "role": role,
                    "status": "OK",
                    "uptime_sec": round(time.time() - START_TIME, 1),
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, format, *args):
            return

    return ServiceHandler


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", default="hq", choices=["hq", "db", "sandbox"])
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    server = HTTPServer(("0.0.0.0", args.port), make_handler(args.role))
    server.serve_forever()
