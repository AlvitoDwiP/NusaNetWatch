# NusaNetWatch — Enterprise Multi-Site Network, IPSec Failover & SNMP Monitoring Lab

**NusaNetWatch** adalah laboratorium infrastruktur jaringan *multi-site* dan aplikasi pemantauan NOC (*Network Operations Center*) *real-time* menggunakan studi kasus **PT NusaPay Teknologi Finansial**.

Seluruh *routing*, enkripsi VPN, pemblokiran firewall, dan pembacaan metrik SNMP berjalan di atas **paket jaringan nyata (100% live packets, tanpa data dummy/random)**.

## Arsitektur Jaringan

```text
[HQ DATA CENTER - JAKARTA]                     [DUAL-WAN TRANSIT]                    [BRANCH OFFICE - NUSAPAY]
Subnet: 10.10.100.0/24
                                          ┌── ISP-A Primary (172.16.10.0/29) ──┐     ├── VLAN 10 NetOps  (10.20.10.0/24)
┌──────────────────────┐   ┌──────────┐   │   OSPF Cost: 10 (1s/3s timers)     │     │   └─ NusaNetWatch (10.20.10.10:8500)
│ Core Payment API     ├───┤  rtr-hq  ├───┤                                    ├───┐ │
│ 10.10.100.10:8080    │   │ Lo: .0.1 │   │   ========= IPSec IKEv2 =========  │   ├─┤ rtr-branch (FRR + Firewall + SNMP)
└──────────────────────┘   └──────────┘   │   Loopback Overlay: 10.254.0.1/2   │   │ │   Lo: 10.254.0.2
                                          └── ISP-B Backup  (172.16.20.0/29) ──┘     ├── VLAN 20 Staff   (10.20.20.0/24)
                                              OSPF Cost: 100                         ├── VLAN 30 Sandbox (10.20.30.0/24)
                                                                                     └── VLAN 40 Guest   (10.20.40.0/24)
```

## Fitur Utama
- **Site-to-Site IPSec VPN (IKEv2):** StrongSwan (`kernel-libipsec`) di atas IP Loopback OSPF (`10.254.0.1` ↔ `10.254.0.2`).
- **Dual-ISP OSPF Auto-Failover (`< 5 detik`):** Jalur utama `ISP-A` (cost 10) dan cadangan `ISP-B` (cost 100) dengan timer cepat (`hello 1s / dead 3s`).
- **Zero-Trust VLAN & Stateful Firewall:** Isolasi ketat `VLAN 40 (Guest)` dan `VLAN 30 (Sandbox)` dari `HQ Production DC` dengan pencatat *packet/byte drop counters*.
- **Dashboard NOC `NusaNetWatch` (FastAPI + SNMPv2c):** Polling setiap 2 detik untuk throughput interface, status OSPF/IPSec, *latency* ke `HQ Payment API`, log insiden otomatis, serta ekspor **CSV** dan **Print PDF SLA Report**.
- **Cisco Packet Tracer Blueprint:** Konfigurasi lengkap Switch L2 (`2960`) & Router L3 (`2911/4321`) di folder [`cisco-packet-tracer/`](cisco-packet-tracer/PACKET_TRACER_GUIDE.md).

## Quick Start

```bash
# 1. Jalankan seluruh lab (7 containers)
docker compose up -d --build

# 2. Buka NOC Dashboard di browser
open http://localhost:8500
```

## Uji Coba & Verifikasi (`lab-ctl.sh`)

```bash
# Cek status OSPF, IPSec SA, dan Firewall counters
./scripts/lab-ctl.sh status

# Uji isolasi VLAN (Guest & Sandbox harus terblokir, Staff 200 OK)
./scripts/lab-ctl.sh security-test

# Uji putus ISP-A (OSPF pindah ke ISP-B < 5 detik, koneksi Staff tetap jalan)
./scripts/lab-ctl.sh failover-test

# Pulihkan ISP-A
./scripts/lab-ctl.sh restore-isp

# Masuk ke CLI router gaya Cisco (FRRouting vtysh)
./scripts/lab-ctl.sh cisco-cli branch
```
