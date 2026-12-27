# NusaNetWatch — Enterprise 3-Building HA Network, IPSec VPN & SNMP NOC Lab

**NusaNetWatch** adalah laboratorium infrastruktur jaringan *multi-site* berarsitektur **High Availability (HA)** dan aplikasi pemantauan **Network Operations Center (NOC)** *real-time* menggunakan studi kasus **PT NusaPay Teknologi Finansial**.

Seluruh *routing* (**eBGP + OSPF**), redundansi gateway (**VRRP**), enkripsi **IPSec IKEv2**, pemblokiran **Zone-Based Firewall**, dan pembacaan metrik **SNMPv2c** berjalan di atas **paket jaringan nyata (100% live packets, tanpa data dummy/random)**.

---

## Arsitektur 3 Gedung (Hub-and-Spoke Enterprise HA)

```text
[GEDUNG 1: HQ JAKARTA — AS 65001 (HUB)]           [DUAL-ISP BGP + OSPF]         [GEDUNG 2: CABANG 1 — AS 65002 (VRRP HA)]
                                                                                ├── rtr-branch-1 (VRRP MASTER, VIP .1)
┌──────────────────────┐                                                        ├── rtr-branch-2 (VRRP BACKUP)
│ HQ Payment API (T-2) ├──┐   ┌──────────┐    ┌── ISP-A AS65100 (Cost 10)  ──┬──┤   ├─ VLAN 10 NetOps  (10.20.10.10:8500)
│ 10.10.100.10:8080    │  ├───┤  rtr-hq  ├────┤                              │  │   ├─ VLAN 20 Staff   (10.20.20.20)
└──────────────────────┘  │   │ Lo: .0.1 │    │   === IPSec IKEv2 AES256 === │  │   ├─ VLAN 30 Sandbox (10.20.30.30)
┌──────────────────────┐  │   └────┬─────┘    │                              │  │   └─ VLAN 40 Guest   (10.20.40.40 BLOCKED)
│ Ledger DB (Tier-3)   ├──┘        │          └── ISP-B AS65200 (Cost 100) ──┼──┘
│ 10.10.200.10:5432    │           │                                         │  [GEDUNG 3: CABANG 2 SURABAYA — AS 65003]
└──────────────────────┘           └────── IPSec Tunnel #2 (hq-sby) ─────────┴── rtr-branch-sby (Lo: 10.254.0.4)
                                                                                    └─ SBY Ops LAN (10.30.10.20)
```

## Fitur Utama

- **Dual-Homed eBGP + OSPF Area 0 (`< 5 detik` Failover):** `rtr-hq` (`AS 65001`), Cabang 1 (`AS 65002`), dan Cabang 2 Surabaya (`AS 65003`) menjalankan BGP + OSPF di atas Dual-ISP (`ISP-A` utama, `ISP-B` cadangan).
- **Branch Gateway Redundancy (`VRRP` via `keepalived`):** `rtr-branch-1` (`MASTER`) dan `rtr-branch-2` (`BACKUP`) berbagi Virtual IP `.1` pada 4 VLAN untuk mencegah *Single Point of Failure*.
- **Hub-and-Spoke IPSec VPN (IKEv2 `AES-256-SHA256`):** StrongSwan (`kernel-libipsec`) membangun terowongan terenkripsi di atas Loopback OSPF/BGP (`hq-branch`, `hq-branch-ha`, dan `hq-sby`).
- **3-Tier HQ & Zero-Trust VLAN Firewall (`iptables`):**
  - Isolasi ketat `VLAN 40 (Guest)` & `VLAN 30 (Sandbox)` dari HQ (`FW-02`, `FW-03`).
  - Proteksi **Ledger DB (`10.10.200.10:5432`)** di HQ agar hanya dapat diakses dari App Tier, memblokir *lateral movement* dari cabang (`HQ_DB_LATERAL_DROP`).
- **Dashboard NOC Interaktif `NusaNetWatch` (`localhost:8500`):**
  - **Peta Jaringan 3D Interaktif** untuk 3 gedung dengan aliran paket *live*, legenda garis, dan **Segment Inspector (`1 of 12`)**.
  - **Kendali Operator Langsung dari Browser:** Putus/Sambungkan `ISP-A`, Uji Failover `VRRP`, Uji Serangan ke Database, dan Cek Koneksi Pusat.
  - **Bilingual Toggle (`EN` / `ID`)**, grafik *latency* RTT (`Min / Avg / Max`), *Live Router CLI* (`BGP`, `OSPF`, `IPSec`, `Routing`), serta ekspor **CSV** & **Cetak Laporan PDF**.
- **IT Asset & License Inventory (ITAM & BAST):**
  - Inventaris perangkat keras & lisensi/kontrak ISP lintas 3 gedung (`HQ Jakarta`, `Branch 1 Ops`, `Branch 2 Surabaya`) yang menautkan status kesehatan *live* SNMP/HTTP untuk aset jaringan & server aktif.
  - Pelacakan masa berlaku garansi, SSL/domain, & kontrak ISP (`ACTIVE`, `EXPIRING_SOON <= 60 hari`, `EXPIRED`), mutasi/serah-terima PIC, ekspor CSV inventaris, serta pratinjau cetak **Berita Acara Serah Terima (BAST)** siap PDF.
- **Cisco Packet Tracer Blueprint:** Konfigurasi Switch L2 (`Catalyst 2960`) & Router L3 (`ISR 2911/4321`) tersedia di [`cisco-packet-tracer/`](cisco-packet-tracer/PACKET_TRACER_GUIDE.md).

---

## Cara Menjalankan (Quick Start)

```bash
# 1. Build & jalankan seluruh 11 container (3 gedung)
docker compose up -d --build

# 2. Buka NOC Dashboard di browser
open http://localhost:8500
```

## Uji Coba & Verifikasi CLI (`lab-ctl.sh`)

```bash
# Cek ringkasan BGP, OSPF, status VRRP Master/Backup, IPSec SA, & Firewall
./scripts/lab-ctl.sh status

# Uji isolasi Zero-Trust (Guest, Sandbox, & akses ilegal ke Ledger DB)
./scripts/lab-ctl.sh security-test

# Uji failover jalur utama ISP-A -> ISP-B dan pemulihannya
./scripts/lab-ctl.sh failover-test
./scripts/lab-ctl.sh restore-isp

# Masuk ke CLI router gaya Cisco (FRRouting vtysh)
./scripts/lab-ctl.sh cisco-cli branch-1
./scripts/lab-ctl.sh cisco-cli hq
```

