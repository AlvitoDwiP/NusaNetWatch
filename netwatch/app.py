#!/usr/bin/env python3
"""NusaNetWatch — Senior Enterprise SNMPv2c, BGP, OSPF, VRRP, IPSec, 3-Tier Firewall & ITAM NOC."""

import asyncio
import csv
import io
import json
import os
import re
import subprocess
import time
from collections import deque
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

RTR_BRANCH_IP = os.environ.get("RTR_BRANCH_IP", "10.20.10.2")
RTR_BRANCH2_IP = os.environ.get("RTR_BRANCH2_IP", "10.20.10.3")
RTR_SBY_IP = os.environ.get("RTR_SBY_IP", "10.30.10.1")
RTR_HQ_IP = os.environ.get("RTR_HQ_IP", "10.10.100.1")
PAYMENT_API_URL = os.environ.get("PAYMENT_API_URL", "http://10.10.100.10:8080/health")
LEDGER_DB_URL = os.environ.get("LEDGER_DB_URL", "http://10.10.200.10:5432/health")
SNMP_COMMUNITY = os.environ.get("SNMP_COMMUNITY", "nusapay-ro")
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL_SEC", "2"))

BASE_DIR = Path(__file__).resolve().parent
ASSETS_FILE = Path(os.environ.get("IT_ASSETS_FILE", str(BASE_DIR / "data" / "it_assets.json")))
STATIC_DIR = BASE_DIR / "static"

VALID_ASSET_STATUSES = {"IN_USE", "STANDBY_HA", "MAINTENANCE", "IN_STOCK", "RETIRED"}

app = FastAPI(title="NusaNetWatch NOC")
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


class AssetCreate(BaseModel):
    asset_tag: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    kind: Literal["hardware", "license"]
    category: str = Field(..., min_length=2, max_length=64)
    model: str = ""
    serial_number: str = ""
    site: str = Field(..., min_length=2, max_length=64)
    ip_vlan: str = "-"
    custodian: str = "-"
    bast_number: str = "-"
    vendor: str = "-"
    expiry_date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    status: Literal["IN_USE", "STANDBY_HA", "MAINTENANCE", "IN_STOCK", "RETIRED"] = "IN_USE"
    linked_node: Optional[str] = None
    notes: str = ""


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    site: Optional[str] = None
    ip_vlan: Optional[str] = None
    custodian: Optional[str] = None
    bast_number: Optional[str] = None
    vendor: Optional[str] = None
    expiry_date: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    status: Optional[Literal["IN_USE", "STANDBY_HA", "MAINTENANCE", "IN_STOCK", "RETIRED"]] = None
    linked_node: Optional[str] = None
    notes: Optional[str] = None


class MonitorState:
    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.assets_lock = asyncio.Lock()
        self.started_at = time.time()
        self.total_polls = 0
        self.healthy_polls = 0
        self.prev_octets: dict[str, dict[str, tuple[int, int, float]]] = {}
        self.prev_wan_path: Optional[str] = None
        self.prev_vrrp_master: Optional[str] = None
        self.failover_start_ts: Optional[float] = None
        self.prev_ipsec_status: Optional[str] = None
        self.prev_fw_packets: dict[str, int] = {
            "FW02_GUEST_TO_INTERNAL_DROP": 0,
            "FW03_SANDBOX_TO_PROD_DROP": 0,
            "FW99_ZERO_TRUST_DEFAULT_DROP": 0,
            "HQ_DB_LATERAL_DROP": 0,
        }
        self.latency_history: deque[dict[str, Any]] = deque(maxlen=40)
        self.incidents: deque[dict[str, Any]] = deque(maxlen=100)
        self.latest: dict[str, Any] = {
            "timestamp": now_iso(),
            "global_status": "INITIALIZING",
            "sla_percent": 100.0,
            "routers": {},
            "wan": {"active_path": "UNKNOWN", "next_hop": None, "neighbors": []},
            "bgp": {"asn": "AS 65002", "established_peers": 0},
            "vrrp": {"active_master": "rtr-branch-1", "rtr1": "MASTER", "rtr2": "BACKUP"},
            "ipsec": {"status": "DOWN", "bytes_in": 0, "bytes_out": 0, "packets_in": 0, "packets_out": 0},
            "probe": {
                "payment_api_status": "UNKNOWN",
                "http_code": 0,
                "rtt_ms": None,
                "packet_loss_pct": 100.0,
                "ledger_db_status": "UNKNOWN",
            },
            "firewall": {
                "FW02_GUEST_TO_INTERNAL_DROP": {"packets": 0, "bytes": 0},
                "FW03_SANDBOX_TO_PROD_DROP": {"packets": 0, "bytes": 0},
                "FW99_ZERO_TRUST_DEFAULT_DROP": {"packets": 0, "bytes": 0},
                "HQ_DB_LATERAL_DROP": {"packets": 0, "bytes": 0},
            },
            "sby": {
                "ospf": {"active_path": "DOWN", "neighbors": []},
                "bgp": {"asn": "AS 65003", "established_peers": 0},
                "ipsec": {"status": "DOWN", "bytes_in": 0, "bytes_out": 0, "packets_in": 0, "packets_out": 0},
            },
            "inspector": {"ospf_raw": "", "bgp_raw": "", "ipsec_raw": "", "routing_table": ""},
            "latency_history": [],
            "incidents": [],
        }

    def add_incident(self, severity: str, category: str, message: str, rto_sec: float | None = None) -> None:
        self.incidents.appendleft(
            {
                "timestamp": now_iso(),
                "severity": severity,
                "category": category,
                "message": message,
                "rto_sec": rto_sec,
            }
        )


STATE = MonitorState()


def load_raw_assets() -> list[dict[str, Any]]:
    ASSETS_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not ASSETS_FILE.exists():
        ASSETS_FILE.write_text("[]", encoding="utf-8")
        return []
    try:
        data = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_raw_assets(assets: list[dict[str, Any]]) -> None:
    ASSETS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ASSETS_FILE.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(assets, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, ASSETS_FILE)


def enrich_asset(asset: dict[str, Any], latest: dict[str, Any]) -> dict[str, Any]:
    item = dict(asset)
    today = date.today()
    days_remaining = 999
    expiry_state = "ACTIVE"
    try:
        exp_dt = datetime.strptime(item.get("expiry_date", ""), "%Y-%m-%d").date()
        days_remaining = (exp_dt - today).days
        if days_remaining < 0:
            expiry_state = "EXPIRED"
        elif days_remaining <= 60:
            expiry_state = "EXPIRING_SOON"
        else:
            expiry_state = "ACTIVE"
    except Exception:
        days_remaining = 0
        expiry_state = "UNKNOWN"

    linked = item.get("linked_node")
    live_health = "TRACKED"
    if linked in ("rtr-hq", "rtr-branch-1", "rtr-branch-2", "rtr-branch-sby"):
        reachable = bool(latest.get("routers", {}).get(linked, {}).get("reachable", False))
        live_health = "ONLINE" if reachable else "OFFLINE"
    elif linked == "hq-payment-api":
        api_ok = latest.get("probe", {}).get("payment_api_status") == "OK"
        live_health = "ONLINE" if api_ok else "OFFLINE"

    item["days_remaining"] = days_remaining
    item["expiry_state"] = expiry_state
    item["live_health"] = live_health
    return item


def build_assets_payload(raw_assets: list[dict[str, Any]], latest: dict[str, Any]) -> dict[str, Any]:
    enriched = [enrich_asset(a, latest) for a in raw_assets]
    summary = {
        "total_assets": len(enriched),
        "hardware_count": sum(1 for a in enriched if a.get("kind") == "hardware"),
        "license_count": sum(1 for a in enriched if a.get("kind") == "license"),
        "maintenance_count": sum(1 for a in enriched if a.get("status") == "MAINTENANCE"),
        "expiring_or_expired_count": sum(1 for a in enriched if a.get("days_remaining", 999) <= 60),
    }
    return {"assets": enriched, "summary": summary}


def run_snmp_walk(host: str, oid: str) -> dict[str, str]:
    try:
        res = subprocess.run(
            ["snmpwalk", "-v2c", "-c", SNMP_COMMUNITY, "-t", "1", "-r", "1", "-On", host, oid],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode != 0:
            return {}
        out: dict[str, str] = {}
        for line in res.stdout.splitlines():
            m = re.match(r"^\.\S+\.(\d+)\s*=\s*\S+:\s*(.*)$", line)
            if m:
                out[m.group(1)] = m.group(2).strip().strip('"')
        return out
    except Exception:
        return {}


def run_snmp_get(host: str, oid: str) -> str:
    try:
        res = subprocess.run(
            ["snmpget", "-v2c", "-c", SNMP_COMMUNITY, "-t", "1", "-r", "1", "-Oqv", host, oid],
            capture_output=True,
            text=True,
            timeout=2,
        )
        return res.stdout.strip().strip('"') if res.returncode == 0 else ""
    except Exception:
        return ""


def poll_snmp_router(host: str, label: str) -> dict[str, Any]:
    sys_name = run_snmp_get(host, "1.3.6.1.2.1.1.5.0")
    sys_uptime = run_snmp_get(host, "1.3.6.1.2.1.1.3.0")
    if not sys_name:
        return {"reachable": False, "sys_name": label, "sys_uptime": "-", "interfaces": []}

    descrs = run_snmp_walk(host, "1.3.6.1.2.1.2.2.1.2")
    opers = run_snmp_walk(host, "1.3.6.1.2.1.2.2.1.8")
    in_octs = run_snmp_walk(host, "1.3.6.1.2.1.2.2.1.10")
    out_octs = run_snmp_walk(host, "1.3.6.1.2.1.2.2.1.16")

    now_ts = time.time()
    prev_router = STATE.prev_octets.setdefault(host, {})
    interfaces = []

    skip_ifaces = {"lo", "ip6tnl0", "tunl0", "sit0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "ip6gre0"}
    for idx, name in descrs.items():
        if name in skip_ifaces:
            continue
        oper_raw = opers.get(idx, "down(2)")
        oper_up = "up" in oper_raw.lower() and "down" not in oper_raw.lower()
        rx_bytes = int(in_octs.get(idx, "0") or 0)
        tx_bytes = int(out_octs.get(idx, "0") or 0)

        rx_kbps = 0.0
        tx_kbps = 0.0
        if idx in prev_router:
            p_rx, p_tx, p_ts = prev_router[idx]
            dt = max(now_ts - p_ts, 0.1)
            if rx_bytes >= p_rx:
                rx_kbps = round(((rx_bytes - p_rx) * 8) / dt / 1000.0, 2)
            if tx_bytes >= p_tx:
                tx_kbps = round(((tx_bytes - p_tx) * 8) / dt / 1000.0, 2)

        prev_router[idx] = (rx_bytes, tx_bytes, now_ts)
        interfaces.append(
            {
                "index": idx,
                "name": name,
                "role": "",
                "status": "UP" if oper_up else "DOWN",
                "rx_kbps": rx_kbps,
                "tx_kbps": tx_kbps,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
            }
        )

    return {"reachable": True, "sys_name": sys_name, "sys_uptime": sys_uptime, "interfaces": interfaces}


def ping_host(host: str) -> tuple[float | None, float]:
    try:
        res = subprocess.run(["ping", "-c", "3", "-W", "1", "-i", "0.2", host], capture_output=True, text=True, timeout=4)
        loss = 100.0
        rtt = None
        m_loss = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", res.stdout)
        if m_loss:
            loss = float(m_loss.group(1))
        m_rtt = re.search(r"(?:round-trip|rtt)\s+min/avg/max(?:/\S+)?\s*=\s*[\d.]+/([\d.]+)/", res.stdout)
        if m_rtt:
            rtt = round(float(m_rtt.group(1)), 2)
        return rtt, loss
    except Exception:
        return None, 100.0


async def fetch_telemetry(client: httpx.AsyncClient, host: str) -> dict[str, Any]:
    try:
        resp = await client.get(f"http://{host}:9100/telemetry", timeout=2.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return {}


async def probe_http(client: httpx.AsyncClient, url: str) -> tuple[str, int]:
    try:
        resp = await client.get(url, timeout=2.0)
        return ("OK" if resp.status_code == 200 else "DEGRADED"), resp.status_code
    except Exception:
        return "DOWN", 0


def attach_roles(snmp_data: dict[str, Any], roles: dict[str, str]) -> None:
    for iface in snmp_data.get("interfaces", []):
        iface["role"] = roles.get(iface["name"], "WAN ISP-A (Down)" if iface["status"] == "DOWN" else "Bridge Link")


async def poll_loop() -> None:
    STATE.add_incident("INFO", "SYSTEM", "NusaNetWatch Enterprise NOC started (BGP + OSPF + VRRP + IPSec + ITAM).")
    async with httpx.AsyncClient() as client:
        while True:
            try:
                snmp_b1, snmp_b2, snmp_sby, snmp_hq, ping_res = await asyncio.gather(
                    asyncio.to_thread(poll_snmp_router, RTR_BRANCH_IP, "rtr-branch-1"),
                    asyncio.to_thread(poll_snmp_router, RTR_BRANCH2_IP, "rtr-branch-2"),
                    asyncio.to_thread(poll_snmp_router, RTR_SBY_IP, "rtr-branch-sby"),
                    asyncio.to_thread(poll_snmp_router, RTR_HQ_IP, "rtr-hq"),
                    asyncio.to_thread(ping_host, "10.10.100.10"),
                )
                tel_b1, tel_b2, tel_sby, tel_hq, api_res, db_res = await asyncio.gather(
                    fetch_telemetry(client, RTR_BRANCH_IP),
                    fetch_telemetry(client, RTR_BRANCH2_IP),
                    fetch_telemetry(client, RTR_SBY_IP),
                    fetch_telemetry(client, RTR_HQ_IP),
                    probe_http(client, PAYMENT_API_URL),
                    probe_http(client, LEDGER_DB_URL),
                )

                attach_roles(snmp_b1, tel_b1.get("iface_roles", {}))
                attach_roles(snmp_b2, tel_b2.get("iface_roles", {}))
                attach_roles(snmp_sby, tel_sby.get("iface_roles", {}))
                attach_roles(snmp_hq, tel_hq.get("iface_roles", {}))

                rtt_ms, loss_pct = ping_res
                api_status, http_code = api_res
                db_status, _ = db_res

                vrrp1 = tel_b1.get("vrrp", {}).get("state", "DOWN")
                vrrp2 = tel_b2.get("vrrp", {}).get("state", "DOWN")
                active_master = "rtr-branch-1" if vrrp1 == "MASTER" else ("rtr-branch-2" if vrrp2 == "MASTER" else "NONE")

                # Follow active VRRP master for branch telemetry
                tel_active = tel_b2 if active_master == "rtr-branch-2" else tel_b1

                ospf = tel_active.get("ospf", {"active_path": "DOWN", "next_hop": None, "neighbors": [], "raw": ""})
                bgp = tel_active.get("bgp", {"asn": "AS 65002", "established_peers": 0, "raw": ""})
                ipsec = tel_active.get("ipsec", {"status": "DOWN", "bytes_in": 0, "bytes_out": 0, "packets_in": 0, "packets_out": 0, "raw": ""})

                if STATE.prev_vrrp_master is not None and active_master != STATE.prev_vrrp_master:
                    sev = "RESOLVED" if active_master == "rtr-branch-1" else "WARNING"
                    STATE.add_incident(sev, "VRRP_HA", f"Branch VRRP VIP (10.20.x.1) active gateway switched to {active_master}.")
                STATE.prev_vrrp_master = active_master

                fw_branch = tel_active.get("firewall", {})
                fw_hq = tel_hq.get("firewall", {})
                firewall = {
                    "FW02_GUEST_TO_INTERNAL_DROP": fw_branch.get("FW02_GUEST_TO_INTERNAL_DROP", {"packets": 0, "bytes": 0}),
                    "FW03_SANDBOX_TO_PROD_DROP": fw_branch.get("FW03_SANDBOX_TO_PROD_DROP", {"packets": 0, "bytes": 0}),
                    "FW99_ZERO_TRUST_DEFAULT_DROP": fw_branch.get("FW99_ZERO_TRUST_DEFAULT_DROP", {"packets": 0, "bytes": 0}),
                    "HQ_DB_LATERAL_DROP": fw_hq.get("HQ_DB_LATERAL_DROP", {"packets": 0, "bytes": 0}),
                }

                active_path = ospf.get("active_path", "DOWN")
                ipsec_status = ipsec.get("status", "DOWN")

                if STATE.prev_wan_path is not None and active_path != STATE.prev_wan_path:
                    if active_path == "DOWN":
                        STATE.failover_start_ts = time.time()
                        STATE.add_incident("CRITICAL", "WAN_FAILOVER", f"WAN link lost from {STATE.prev_wan_path}. BGP/OSPF reconverging...")
                    elif active_path == "ISP-B Backup":
                        rto = round(time.time() - STATE.failover_start_ts, 2) if STATE.failover_start_ts else 2.0
                        STATE.failover_start_ts = None
                        STATE.add_incident("WARNING", "WAN_FAILOVER", f"BGP/OSPF failover completed -> ISP-B Backup ({ospf.get('next_hop')}).", rto_sec=rto)
                    elif active_path == "ISP-A Primary":
                        STATE.failover_start_ts = None
                        STATE.add_incident("RESOLVED", "WAN_RECOVERY", f"Primary link restored -> ISP-A Primary ({ospf.get('next_hop')}).")
                STATE.prev_wan_path = active_path

                if STATE.prev_ipsec_status is not None and ipsec_status != STATE.prev_ipsec_status:
                    sev = "RESOLVED" if ipsec_status == "ESTABLISHED" else "CRITICAL"
                    STATE.add_incident(sev, "IPSEC_VPN", f"Site-to-Site IPSec IKEv2 tunnel is now {ipsec_status}.")
                STATE.prev_ipsec_status = ipsec_status

                for rule_id, stats in firewall.items():
                    pkt = stats.get("packets", 0)
                    prev_pkt = STATE.prev_fw_packets.get(rule_id, 0)
                    if pkt > prev_pkt:
                        delta = pkt - prev_pkt
                        STATE.add_incident("SECURITY", "FIREWALL_DROP", f"{rule_id} blocked {delta} packet(s) (total: {pkt}).")
                    STATE.prev_fw_packets[rule_id] = pkt

                STATE.total_polls += 1
                is_healthy = api_status == "OK" and ipsec_status == "ESTABLISHED" and active_path != "DOWN" and active_master != "NONE"
                if is_healthy:
                    STATE.healthy_polls += 1
                sla_pct = round((STATE.healthy_polls / STATE.total_polls) * 100.0, 2)

                if not is_healthy:
                    global_status = "CRITICAL"
                elif active_path == "ISP-B Backup" or active_master == "rtr-branch-2":
                    global_status = "FAILOVER"
                else:
                    global_status = "HEALTHY"

                STATE.latency_history.append({"time": datetime.now().strftime("%H:%M:%S"), "rtt_ms": rtt_ms if rtt_ms is not None else 0, "loss_pct": loss_pct})

                async with STATE.lock:
                    STATE.latest = {
                        "timestamp": now_iso(),
                        "global_status": global_status,
                        "sla_percent": sla_pct,
                        "routers": {"rtr-branch-1": snmp_b1, "rtr-branch-2": snmp_b2, "rtr-branch-sby": snmp_sby, "rtr-hq": snmp_hq},
                        "wan": ospf,
                        "bgp": bgp,
                        "vrrp": {"active_master": active_master, "rtr1": vrrp1, "rtr2": vrrp2},
                        "ipsec": ipsec,
                        "probe": {"payment_api_status": api_status, "http_code": http_code, "rtt_ms": rtt_ms, "packet_loss_pct": loss_pct, "ledger_db_status": db_status},
                        "firewall": firewall,
                        "sby": {
                            "ospf": tel_sby.get("ospf", {"active_path": "DOWN", "neighbors": []}),
                            "bgp": tel_sby.get("bgp", {"asn": "AS 65003", "established_peers": 0}),
                            "ipsec": tel_sby.get("ipsec", {"status": "DOWN", "bytes_in": 0, "bytes_out": 0, "packets_in": 0, "packets_out": 0}),
                        },
                        "inspector": {
                            "ospf_raw": ospf.get("raw", ""),
                            "bgp_raw": bgp.get("raw", ""),
                            "ipsec_raw": ipsec.get("raw", ""),
                            "routing_table": tel_active.get("routing_table", ""),
                        },
                        "latency_history": list(STATE.latency_history),
                        "incidents": list(STATE.incidents),
                    }
            except Exception as exc:
                STATE.add_incident("WARNING", "POLLER", f"Poll cycle error: {exc}")

            await asyncio.sleep(POLL_INTERVAL)


@app.on_event("startup")
async def startup_event() -> None:
    ASSETS_FILE.parent.mkdir(parents=True, exist_ok=True)
    asyncio.create_task(poll_loop())


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/metrics")
async def get_metrics() -> JSONResponse:
    async with STATE.lock:
        return JSONResponse(STATE.latest)


@app.get("/api/assets")
async def get_assets() -> JSONResponse:
    async with STATE.assets_lock:
        raw_assets = load_raw_assets()
    async with STATE.lock:
        latest_snap = dict(STATE.latest)
    return JSONResponse(build_assets_payload(raw_assets, latest_snap))


@app.post("/api/assets")
async def create_asset(payload: AssetCreate) -> JSONResponse:
    tag = payload.asset_tag.strip()
    async with STATE.assets_lock:
        raw_assets = load_raw_assets()
        if any(a.get("asset_tag", "").lower() == tag.lower() for a in raw_assets):
            raise HTTPException(status_code=400, detail=f"Asset tag '{tag}' already exists.")
        new_item = payload.model_dump()
        new_item["asset_tag"] = tag
        raw_assets.append(new_item)
        save_raw_assets(raw_assets)
    STATE.add_incident("INFO", "IT_ASSET", f"Registered IT asset {tag} ({payload.name}) assigned to {payload.custodian}.")
    async with STATE.lock:
        latest_snap = dict(STATE.latest)
    return JSONResponse(enrich_asset(new_item, latest_snap), status_code=201)


@app.patch("/api/assets/{asset_tag}")
async def update_asset(asset_tag: str, payload: AssetUpdate) -> JSONResponse:
    updates = payload.model_dump(exclude_unset=True)
    async with STATE.assets_lock:
        raw_assets = load_raw_assets()
        target = None
        for item in raw_assets:
            if item.get("asset_tag") == asset_tag:
                item.update(updates)
                target = item
                break
        if target is None:
            raise HTTPException(status_code=404, detail=f"Asset '{asset_tag}' not found.")
        save_raw_assets(raw_assets)
    STATE.add_incident(
        "INFO",
        "IT_ASSET",
        f"Updated IT asset {asset_tag}: status={target.get('status')}, PIC={target.get('custodian')}, BAST={target.get('bast_number')}.",
    )
    async with STATE.lock:
        latest_snap = dict(STATE.latest)
    return JSONResponse(enrich_asset(target, latest_snap))


@app.get("/api/export/assets-csv")
async def export_assets_csv() -> Response:
    async with STATE.assets_lock:
        raw_assets = load_raw_assets()
    async with STATE.lock:
        latest_snap = dict(STATE.latest)
    enriched = [enrich_asset(a, latest_snap) for a in raw_assets]

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Asset Tag",
            "Name",
            "Kind",
            "Category",
            "Model",
            "Serial Number",
            "Site",
            "IP / VLAN",
            "Custodian (PIC)",
            "BAST Number",
            "Vendor",
            "Expiry Date",
            "Days Remaining",
            "Expiry State",
            "Status",
            "Live Health",
        ]
    )
    for a in enriched:
        writer.writerow(
            [
                a.get("asset_tag", ""),
                a.get("name", ""),
                a.get("kind", ""),
                a.get("category", ""),
                a.get("model", ""),
                a.get("serial_number", ""),
                a.get("site", ""),
                a.get("ip_vlan", ""),
                a.get("custodian", ""),
                a.get("bast_number", ""),
                a.get("vendor", ""),
                a.get("expiry_date", ""),
                a.get("days_remaining", ""),
                a.get("expiry_state", ""),
                a.get("status", ""),
                a.get("live_health", ""),
            ]
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=nusanetwatch_it_assets_report.csv"},
    )


@app.post("/api/action/failover")
async def trigger_failover() -> JSONResponse:
    async with STATE.lock:
        master = STATE.latest.get("vrrp", {}).get("active_master", "rtr-branch-1")
    target_ip = RTR_BRANCH2_IP if master == "rtr-branch-2" else RTR_BRANCH_IP
    async with httpx.AsyncClient() as client:
        resp = await client.post(f"http://{target_ip}:9100/action/failover", timeout=3.0)
        data = resp.json()
    STATE.add_incident("INFO", "OPERATOR", f"Operator triggered ISP-A link down simulation on {master}.")
    return JSONResponse(data, status_code=resp.status_code)


@app.post("/api/action/restore")
async def trigger_restore() -> JSONResponse:
    async with STATE.lock:
        master = STATE.latest.get("vrrp", {}).get("active_master", "rtr-branch-1")
    target_ip = RTR_BRANCH2_IP if master == "rtr-branch-2" else RTR_BRANCH_IP
    async with httpx.AsyncClient() as client:
        resp = await client.post(f"http://{target_ip}:9100/action/restore", timeout=3.0)
        data = resp.json()
    STATE.add_incident("INFO", "OPERATOR", f"Operator restored ISP-A primary link on {master}.")
    return JSONResponse(data, status_code=resp.status_code)


@app.post("/api/action/vrrp-failover")
async def trigger_vrrp_failover() -> JSONResponse:
    async with httpx.AsyncClient() as client:
        resp = await client.post(f"http://{RTR_BRANCH_IP}:9100/action/vrrp-failover", timeout=5.0)
        data = resp.json()
        await asyncio.sleep(1.5)
        try:
            await client.post(f"http://{RTR_BRANCH2_IP}:9100/action/ipsec-activate", timeout=5.0)
        except Exception:
            pass
    STATE.add_incident("INFO", "OPERATOR", "Operator triggered VRRP failover: rtr-branch-1 -> rtr-branch-2 (IPSec hq-branch-ha activated).")
    return JSONResponse(data, status_code=resp.status_code)


@app.post("/api/action/vrrp-restore")
async def trigger_vrrp_restore() -> JSONResponse:
    async with httpx.AsyncClient() as client:
        try:
            await client.post(f"http://{RTR_BRANCH2_IP}:9100/action/ipsec-standby", timeout=5.0)
        except Exception:
            pass
        resp = await client.post(f"http://{RTR_BRANCH_IP}:9100/action/vrrp-restore", timeout=5.0)
        data = resp.json()
    STATE.add_incident("INFO", "OPERATOR", "Operator restored VRRP Master priority on rtr-branch-1 (IPSec hq-branch restored).")
    return JSONResponse(data, status_code=resp.status_code)


@app.post("/api/action/simulate-attack")
async def simulate_attack() -> JSONResponse:
    async with httpx.AsyncClient() as client:
        resp = await client.post(f"http://{RTR_BRANCH_IP}:9100/action/lateral-probe", timeout=5.0)
        data = resp.json()
    STATE.add_incident("SECURITY", "OPERATOR", "Simulated lateral movement probe toward HQ Restricted DB (10.10.200.10).")
    return JSONResponse(data, status_code=resp.status_code)


@app.post("/api/action/diagnostic")
async def run_diagnostic() -> JSONResponse:
    async with httpx.AsyncClient() as client:
        (hq_rtt, hq_loss), (lo_rtt, _), api_res, db_res = await asyncio.gather(
            asyncio.to_thread(ping_host, "10.10.100.10"),
            asyncio.to_thread(ping_host, "10.254.0.1"),
            probe_http(client, PAYMENT_API_URL),
            probe_http(client, LEDGER_DB_URL),
        )
    api_status, http_code = api_res
    db_status, _ = db_res
    STATE.add_incident("INFO", "DIAGNOSTIC", f"Probe: API HTTP {http_code} ({hq_rtt}ms), DB Tier ({db_status}), Loopback ({lo_rtt}ms).")
    return JSONResponse({"payment_api": {"status": api_status, "http_code": http_code, "rtt_ms": hq_rtt, "loss_pct": hq_loss}, "ledger_db": {"status": db_status}, "hq_loopback": {"rtt_ms": lo_rtt}})


@app.get("/api/export/csv")
async def export_csv() -> Response:
    async with STATE.lock:
        data = STATE.latest

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["NusaNetWatch Enterprise SLA & Incident Report", data["timestamp"]])
    writer.writerow(["Global Status", data["global_status"]])
    writer.writerow(["Session SLA (%)", data["sla_percent"]])
    writer.writerow(["Active WAN Path", data["wan"].get("active_path")])
    writer.writerow(["VRRP Active Master", data["vrrp"].get("active_master")])
    writer.writerow(["IPSec Tunnel", data["ipsec"].get("status")])
    writer.writerow([])
    writer.writerow(["Timestamp", "Severity", "Category", "RTO (sec)", "Message"])
    for inc in data["incidents"]:
        writer.writerow([inc["timestamp"], inc["severity"], inc["category"], inc["rto_sec"] if inc["rto_sec"] is not None else "", inc["message"]])

    return Response(content=output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=nusanetwatch_sla_report.csv"})
