#!/bin/bash
set -euo pipefail

iptables -F FORWARD
iptables -F INPUT

# Management plane hardening
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 10.20.10.10/32 -p udp --dport 161 -j ACCEPT
iptables -A INPUT -s 10.20.10.10/32 -p tcp --dport 9100 -j ACCEPT
iptables -A INPUT -p udp --dport 161 -j DROP
iptables -A INPUT -p tcp --dport 9100 -j DROP

# HQ Tier-3 Database Firewall (Zero-Trust Lateral Movement Prevention)
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Allow Payment API (Tier-2) -> Ledger DB (Tier-3)
iptables -A FORWARD -s 10.10.100.10/32 -d 10.10.200.10/32 -p tcp --dport 5432 -j ACCEPT
# Allow NetOps Monitoring -> Ledger DB health
iptables -A FORWARD -s 10.20.10.10/32 -d 10.10.200.10/32 -j ACCEPT
# Block all Branch / external access directly to Ledger DB
iptables -A FORWARD -d 10.10.200.0/24 -m comment --comment "HQ_DB_LATERAL_DROP" -j DROP

echo "[firewall-hq] HQ 3-Tier DB isolation rules applied."
