# Panduan Perakitan Topologi Cisco Packet Tracer (.pkt)

Dokumen ini memandu perakitan topologi hardware **Cisco IOS L2/L3** di **Cisco Packet Tracer** untuk melengkapi lab container Docker NusaNetWatch.

## 1. Daftar Perangkat
- **1x Cisco Catalyst 2960-24TT Switch** (`SW-Core-Branch`)
- **2x Cisco 2911 (atau ISR 4321) Router** (`RTR-Edge-Branch` dan `RTR-HQ-Jakarta`) — *pastikan modul Security (`securityk9`) aktif jika memakai 2911*
- **5x PC/Server End-Devices:**
  - `PC-NetOps` (Static IP: `10.20.10.10/24`, GW `10.20.10.1`)
  - `PC-Staff` (DHCP)
  - `Server-Sandbox` (Static IP: `10.20.30.30/24`, GW `10.20.30.1`)
  - `PC-Guest` (DHCP)
  - `Server-HQ-Payment` (Static IP: `10.10.100.10/24`, GW `10.10.100.1`)

## 2. Pengkabelan (Cabling)
1. `SW-Core-Branch (Gi0/1)` ↔ `RTR-Edge-Branch (Gi0/0)` (Copper Straight-Through)
2. `SW-Core-Branch (Fa0/1)` ↔ `PC-NetOps`
3. `SW-Core-Branch (Fa0/2)` ↔ `PC-Staff`
4. `SW-Core-Branch (Fa0/9)` ↔ `Server-Sandbox`
5. `SW-Core-Branch (Fa0/13)` ↔ `PC-Guest`
6. `RTR-Edge-Branch (Gi0/1)` ↔ `RTR-HQ-Jakarta (Gi0/1)` (Copper Cross-Over — **ISP-A**)
7. `RTR-Edge-Branch (Gi0/2)` ↔ `RTR-HQ-Jakarta (Gi0/2)` (Copper Cross-Over — **ISP-B**)
8. `RTR-HQ-Jakarta (Gi0/0)` ↔ `Server-HQ-Payment`

## 3. Penerapan Konfigurasi
Salin isi file konfigurasi ke tab **CLI** masing-masing perangkat:
1. `SW-Core-Branch.ios` → `SW-Core-Branch`
2. `RTR-Edge-Branch.ios` → `RTR-Edge-Branch`
3. `RTR-HQ-Jakarta.ios` → `RTR-HQ-Jakarta`

## 4. Perintah Verifikasi (`TC-05`)
```ios
! Pada SW-Core-Branch
show vlan brief
show interfaces trunk
show port-security

! Pada RTR-Edge-Branch
show ip ospf neighbor
show ip route ospf
show access-lists ACL-ZERO-TRUST-BRANCH
show crypto isakmp sa
show crypto ipsec sa
```
