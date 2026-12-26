#!/bin/bash
set -euo pipefail

iptables -F FORWARD
iptables -F INPUT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 10.20.10.10/32 -p udp --dport 161 -j ACCEPT
iptables -A INPUT -s 10.20.10.10/32 -p tcp --dport 9100 -j ACCEPT
iptables -A INPUT -p udp --dport 161 -j DROP
iptables -A INPUT -p tcp --dport 9100 -j DROP

iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Allow NetOps (10.20.10.10) & SBY Ops (10.30.10.0/24) -> HQ Payment API
iptables -A FORWARD -s 10.20.10.10/32 -d 10.30.0.0/16 -j ACCEPT
iptables -A FORWARD -s 10.30.10.0/24 -d 10.10.100.10 -p icmp -j ACCEPT
iptables -A FORWARD -s 10.30.10.0/24 -d 10.10.100.10 -p tcp --dport 8080 -j ACCEPT
# Block SBY -> HQ DB Tier
iptables -A FORWARD -s 10.30.0.0/16 -d 10.10.200.0/24 -m comment --comment "SBY_DB_LATERAL_DROP" -j DROP

echo "[firewall-sby] Surabaya Branch 2 Zero-Trust rules applied."
