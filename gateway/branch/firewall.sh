#!/bin/bash
set -euo pipefail

# Flush existing rules
iptables -F FORWARD
iptables -F INPUT

# --- INPUT Chain Hardening (Router Management Plane) ---
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Allow SNMPv2c & Telemetry Agent strictly from NusaNetWatch (VLAN 10)
iptables -A INPUT -s 10.20.10.10/32 -p udp --dport 161 -j ACCEPT
iptables -A INPUT -s 10.20.10.10/32 -p tcp --dport 9100 -j ACCEPT
# Drop unauthorized SNMP/Telemetry probes from other VLANs
iptables -A INPUT -p udp --dport 161 -j DROP
iptables -A INPUT -p tcp --dport 9100 -j DROP

# --- FORWARD Chain Zero-Trust Inter-VLAN & HQ Rules ---
# FW-01: Stateful established/related
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# FW-02: Guest WiFi (VLAN 40) -> Internal & HQ (DROP)
iptables -A FORWARD -s 10.20.40.0/24 -d 10.0.0.0/8 -m comment --comment "FW02_GUEST_TO_INTERNAL_DROP" -j DROP

# FW-03: App Sandbox (VLAN 30) -> HQ Production DC (DROP)
iptables -A FORWARD -s 10.20.30.0/24 -d 10.10.100.0/24 -m comment --comment "FW03_SANDBOX_TO_PROD_DROP" -j DROP

# FW-04: NetOps Monitoring (VLAN 10) -> All Subnets & Gateways
iptables -A FORWARD -s 10.20.10.0/24 -d 10.0.0.0/8 -j ACCEPT

# FW-05: Staff (VLAN 20) -> HQ Payment API (ICMP + TCP/8080 via IPSec)
iptables -A FORWARD -s 10.20.20.0/24 -d 10.10.100.10 -p icmp -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.10.100.10 -p tcp --dport 8080 -j ACCEPT

# FW-06: Staff (VLAN 20) -> App Sandbox (ICMP + TCP/8080)
iptables -A FORWARD -s 10.20.20.0/24 -d 10.20.30.30 -p icmp -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.20.30.30 -p tcp --dport 8080 -j ACCEPT

# FW-99: Zero-Trust Default Deny for remaining Branch -> Internal/HQ traffic
iptables -A FORWARD -s 10.20.0.0/16 -d 10.0.0.0/8 -m comment --comment "FW99_ZERO_TRUST_DEFAULT_DROP" -j DROP

echo "[firewall] Zero-Trust iptables rules applied on rtr-branch."
