#!/usr/bin/env python3
"""Telemetry & safe lab-control agent for NusaNetWatch (port 9100).

Exposes OSPF, BGP (AS 65001/65002), VRRP HA state, StrongSwan IPSec SA stats,
interface role mappings, and iptables FORWARD drop counters.
"""

import json
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOWED_CLIENT_IPS = {"10.20.10.10", "127.0.0.1"}
ROUTER_ROLE = os.environ.get("ROUTER_ROLE", "unknown")
HA_ROLE = os.environ.get("HA_ROLE", "MASTER")


def run_cmd(cmd: list[str], timeout: int = 3) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def get_iface_roles() -> dict[str, str]:
    out = run_cmd(["ip", "-o", "-4", "addr", "show"])
    roles: dict[str, str] = {}
    prefix_map = {
        "172.16.10.": "WAN ISP-A (Primary)",
        "172.16.20.": "WAN ISP-B (Backup)",
        "10.10.100.": "HQ App Tier",
        "10.10.200.": "HQ Restricted DB",
        "10.20.10.": "VLAN 10 NetOps",
        "10.20.20.": "VLAN 20 Staff",
        "10.20.30.": "VLAN 30 Sandbox",
        "10.20.40.": "VLAN 40 Guest",
        "10.30.10.": "SBY Branch LAN",
    }
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            iface = parts[1]
            ip_cidr = parts[3]
            for pfx, label in prefix_map.items():
                if ip_cidr.startswith(pfx):
                    roles[iface] = label
                    break
    return roles


def find_ispa_iface() -> str | None:
    for iface, role in get_iface_roles().items():
        if "ISP-A" in role:
            return iface
    try:
        with open("/etc/frr/frr.conf", "r", encoding="utf-8") as f:
            txt = f.read()
        m = re.search(r"interface\s+(\S+)\s*\n(?:[^\n]*\n)*?\s*ip ospf cost 10\b", txt)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def get_ospf_status() -> dict:
    peer_loopback = "10.254.0.1" if ROUTER_ROLE in ("branch", "branch-sby") else "10.254.0.2"
    neigh_out = run_cmd(["vtysh", "-c", "show ip ospf neighbor"])
    route_out = run_cmd(["ip", "route", "get", peer_loopback])

    neighbors = []
    for line in neigh_out.splitlines():
        m = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\S+)\s+\S+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)",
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
        "raw": neigh_out,
    }


def get_bgp_status() -> dict:
    bgp_out = run_cmd(["vtysh", "-c", "show ip bgp summary"])
    established = len(re.findall(r"6500[123]\s+\d+\s+\d+\s+\S+\s+\d+\s+\d+\s+\S+\s+\d+", bgp_out))
    asn = "AS 65001" if ROUTER_ROLE == "hq" else ("AS 65003" if ROUTER_ROLE == "branch-sby" else "AS 65002")
    return {
        "asn": asn,
        "established_peers": established,
        "raw": bgp_out,
    }


def get_vrrp_status() -> dict:
    if ROUTER_ROLE != "branch":
        return {"state": "N/A", "vip_active": False}
    addr_out = run_cmd(["ip", "-4", "addr", "show"])
    vip_active = "10.20.10.1/24" in addr_out
    return {
        "configured_role": HA_ROLE,
        "state": "MASTER" if vip_active else "BACKUP",
        "vip_active": vip_active,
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
        "raw": sas_out,
    }


def get_firewall_counters() -> dict:
    ipt_out = run_cmd(["iptables", "-L", "FORWARD", "-v", "-n", "-x"])
    counters = {
        "FW02_GUEST_TO_INTERNAL_DROP": {"packets": 0, "bytes": 0},
        "FW03_SANDBOX_TO_PROD_DROP": {"packets": 0, "bytes": 0},
        "FW99_ZERO_TRUST_DEFAULT_DROP": {"packets": 0, "bytes": 0},
        "HQ_DB_LATERAL_DROP": {"packets": 0, "bytes": 0},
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
    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.client_address[0] not in ALLOWED_CLIENT_IPS:
            self._send_json(403, {"error": "forbidden"})
            return

        if self.path != "/telemetry":
            self._send_json(404, {"error": "not_found"})
            return

        payload = {
            "role": ROUTER_ROLE,
            "ha_role": HA_ROLE,
            "iface_roles": get_iface_roles(),
            "ospf": get_ospf_status(),
            "bgp": get_bgp_status(),
            "vrrp": get_vrrp_status(),
            "ipsec": get_ipsec_status(),
            "firewall": get_firewall_counters(),
            "routing_table": run_cmd(["ip", "route", "show"]),
        }
        self._send_json(200, payload)

    def do_POST(self):
        if self.client_address[0] not in ALLOWED_CLIENT_IPS:
            self._send_json(403, {"error": "forbidden"})
            return

        if ROUTER_ROLE != "branch":
            self._send_json(400, {"error": "actions_only_supported_on_branch"})
            return

        if self.path == "/action/failover":
            iface = find_ispa_iface()
            if not iface:
                self._send_json(500, {"error": "ispa_interface_not_found"})
                return
            subprocess.run(["ip", "link", "set", iface, "down"], check=False)
            self._send_json(200, {"ok": True, "action": "failover", "interface": iface, "state": "down"})
        elif self.path == "/action/restore":
            iface = find_ispa_iface()
            if not iface:
                self._send_json(500, {"error": "ispa_interface_not_found"})
                return
            subprocess.run(["ip", "link", "set", iface, "up"], check=False)
            self._send_json(200, {"ok": True, "action": "restore", "interface": iface, "state": "up"})
        elif self.path == "/action/vrrp-failover":
            subprocess.run(["killall", "keepalived"], check=False)
            for vip in ("10.20.10.1/24", "10.20.20.1/24", "10.20.30.1/24", "10.20.40.1/24"):
                iface_out = run_cmd(["ip", "-o", "-4", "addr", "show"])
                for line in iface_out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] == vip:
                        subprocess.run(["ip", "addr", "del", vip, "dev", parts[1]], check=False)
            subprocess.run(["swanctl", "--terminate", "--ike", "hq-branch"], check=False)
            self._send_json(200, {"ok": True, "action": "vrrp-failover", "interface": "VRRP VIPs", "state": "standby"})
        elif self.path == "/action/vrrp-restore":
            subprocess.run(["keepalived", "-f", "/etc/keepalived/keepalived.conf", "-D", "-l"], check=False)
            subprocess.run(["swanctl", "--load-all"], check=False)
            subprocess.run(["swanctl", "--initiate", "--child", "hq-branch"], check=False)
            self._send_json(200, {"ok": True, "action": "vrrp-restore", "interface": "VRRP VIPs", "state": "master"})
        elif self.path == "/action/ipsec-activate":
            subprocess.run(["swanctl", "--load-all"], check=False)
            child = "hq-branch-ha" if HA_ROLE == "BACKUP" else "hq-branch"
            subprocess.run(["swanctl", "--initiate", "--child", child], check=False)
            self._send_json(200, {"ok": True, "action": "ipsec-activate", "child": child})
        elif self.path == "/action/ipsec-standby":
            ike = "hq-branch-ha" if HA_ROLE == "BACKUP" else "hq-branch"
            subprocess.run(["swanctl", "--terminate", "--ike", ike], check=False)
            self._send_json(200, {"ok": True, "action": "ipsec-standby", "ike": ike})
        elif self.path == "/action/lateral-probe":
            # Send 2 real packets from Branch Staff IP (10.20.20.2) toward HQ Restricted DB (10.10.200.10)
            subprocess.run(["ping", "-c", "2", "-W", "1", "-I", "10.20.20.2", "10.10.200.10"], check=False)
            self._send_json(200, {"ok": True, "action": "lateral-probe", "target": "10.10.200.10"})
        else:
            self._send_json(404, {"error": "unknown_action"})

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 9100), TelemetryHandler)
    server.serve_forever()
