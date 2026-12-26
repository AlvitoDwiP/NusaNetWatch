# Network SOP & Troubleshooting Runbook — NusaNetWatch

## 1. Prosedur Operasional Standar (SOP)

### 1.1 Verifikasi Harian Kesehatan Jaringan
1. Buka dashboard NOC di `http://localhost:8500`.
2. Pastikan status global **`HEALTHY`**, Active WAN Path **`ISP-A Primary`**, dan IPSec Tunnel **`ESTABLISHED`**.
3. Dari CLI:
   ```bash
   ./scripts/lab-ctl.sh status
   ```

### 1.2 Uji Failover Dual-WAN Terjadwal
1. Jalankan simulasi putus jalur utama:
   ```bash
   ./scripts/lab-ctl.sh failover-test
   ```
2. Verifikasi di dashboard bahwa jalur berpindah ke **`ISP-B Backup`** dalam `< 5 detik` dan `HQ Payment API` tetap merespons `200 OK`.
3. Pulihkan jalur utama:
   ```bash
   ./scripts/lab-ctl.sh restore-isp
   ```

---

## 2. Troubleshooting Runbook

| Gejala | Kemungkinan Penyebab | Langkah Pemeriksaan & Perbaikan |
|---|---|---|
| **OSPF Neighbor tidak `FULL`** | Interface WAN mati atau hello/dead mismatch | Cek `docker exec nusanet-rtr-branch vtysh -c "show ip ospf interface"` dan `ip link show`. |
| **IPSec Tunnel `DOWN`** | Loopback `10.254.0.1/2` belum saling terjangkau | Uji `docker exec nusanet-rtr-branch ping -c 2 10.254.0.1`, lalu jalankan `swanctl --initiate --child hq-branch`. |
| **Staff gagal akses `10.10.100.10:8080`** | Tunnel IPSec belum naik atau `FW-05` terhapus | Cek `swanctl --list-sas` dan `iptables -L FORWARD -v -n`. |
| **Dashboard SNMP kosong** | `snmpd` belum jalan atau IP `netwatch` bukan `10.20.10.10` | Jalankan `docker exec nusanet-netwatch snmpget -v2c -c nusapay-ro 10.20.10.1 1.3.6.1.2.1.1.5.0`. |
