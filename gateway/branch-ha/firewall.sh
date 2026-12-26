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
iptables -A FORWARD -s 10.20.40.0/24 -d 10.0.0.0/8 -m comment --comment "FW02_GUEST_TO_INTERNAL_DROP" -j DROP
iptables -A FORWARD -s 10.20.30.0/24 -d 10.10.100.0/24 -m comment --comment "FW03_SANDBOX_TO_PROD_DROP" -j DROP
iptables -A FORWARD -s 10.20.10.0/24 -d 10.0.0.0/8 -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.10.100.10 -p icmp -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.10.100.10 -p tcp --dport 8080 -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.20.30.30 -p icmp -j ACCEPT
iptables -A FORWARD -s 10.20.20.0/24 -d 10.20.30.30 -p tcp --dport 8080 -j ACCEPT
iptables -A FORWARD -s 10.20.0.0/16 -d 10.0.0.0/8 -m comment --comment "FW99_ZERO_TRUST_DEFAULT_DROP" -j DROP

echo "[firewall-ha] Zero-Trust iptables rules applied on rtr-branch-2."
