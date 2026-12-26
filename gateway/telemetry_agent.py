#!/usr/bin/env python3
"""Read-only telemetry agent for NusaNetWatch (port 9100).

Exposes OSPF neighbor/route state, StrongSwan IPSec SA stats,
and iptables FORWARD drop counters without exposing Docker socket.
"""

import json
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOWED_CLIENT_IPS = {"10.20.10.10", "127.0.0.1"}
ROUTER_ROLE = os.environ.get("ROUTER_ROLE", "unknown")


def run_cmd(cmd: list[str], timeout: int = 3) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def get_ospf_status() -> dict:
    peer_loopback = "10.254.0.1" if ROUTER_ROLE == "branch" else "10.254.0.2"
    neigh_out = run_cmd(["vtysh", "-c", "show ip ospf neighbor"])
    route_out = run_cmd(["ip", "route", "get", peer_loopback])

    neighbors = []
    for line in neigh_out.splitlines():
        m = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\S+)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)",
            line,
        )
        if m:
            neighbors.append(
                {
                    "neighbor_id": m.group(1),
                    "state": m.group(2),
                    "address": m.group(3),
                    "interface": m.group(4),
                }
            )

    active_path = "DOWN"
    next_hop = None
    active_iface = None
    m_via = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)", route_out)
    if m_via:
        next_hop = m_via.group(1)
        active_iface = m_via.group(2)
        if next_hop.startswith("172.16.10."):
            active_path = "ISP-A Primary"
        elif next_hop.startswith("172.16.20."):
            active_path = "ISP-B Backup"

    return {
        "active_path": active_path,
        "next_hop": next_hop,
        "active_interface": active_iface,
        "neighbors": neighbors,
    }


def get_ipsec_status() -> dict:
    sas_out = run_cmd(["swanctl", "--list-sas"])
    established = "ESTABLISHED" in sas_out
    bytes_in = 0
    bytes_out = 0
    packets_in = 0
    packets_out = 0

    m_in = re.search(r"in\s+\S+,\s+(\d+)\s+bytes,\s+(\d+)\s+packets", sas_out)
    if m_in:
        bytes_in = int(m_in.group(1))
        packets_in = int(m_in.group(2))

    m_out = re.search(r"out\s+\S+,\s+(\d+)\s+bytes,\s+(\d+)\s+packets", sas_out)
    if m_out:
        bytes_out = int(m_out.group(1))
        packets_out = int(m_out.group(2))

    return {
        "status": "ESTABLISHED" if established else "DOWN",
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "packets_in": packets_in,
        "packets_out": packets_out,
    }


def get_firewall_counters() -> dict:
    ipt_out = run_cmd(["iptables", "-L", "FORWARD", "-v", "-n", "-x"])
    counters = {
        "FW02_GUEST_TO_INTERNAL_DROP": {"packets": 0, "bytes": 0},
        "FW03_SANDBOX_TO_PROD_DROP": {"packets": 0, "bytes": 0},
        "FW99_ZERO_TRUST_DEFAULT_DROP": {"packets": 0, "bytes": 0},
    }
    for line in ipt_out.splitlines():
        for label in counters:
            if label in line:
                parts = line.split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                    counters[label] = {
                        "packets": int(parts[0]),
                        "bytes": int(parts[1]),
                    }
    return counters


class TelemetryHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        client_ip = self.client_address[0]
        if client_ip not in ALLOWED_CLIENT_IPS:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error":"forbidden"}')
            return

        if self.path != "/telemetry":
            self.send_response(404)
            self.end_headers()
            return

        payload = {
            "role": ROUTER_ROLE,
            "ospf": get_ospf_status(),
            "ipsec": get_ipsec_status(),
            "firewall": get_firewall_counters(),
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 9100), TelemetryHandler)
    server.serve_forever()
