#!/bin/bash
set -euo pipefail

find_ispa_iface() {
    docker exec nusanet-rtr-branch-1 sh -c "ip -o -4 addr show | awk '\$4 ~ /^172\\.16\\.10\\./ {print \$2; exit}'"
}

cmd="${1:-help}"

case "$cmd" in
  status)
    echo "=== BGP Summary (rtr-branch-1 AS 65002) ==="
    docker exec nusanet-rtr-branch-1 vtysh -c "show ip bgp summary"
    echo ""
    echo "=== OSPF Neighbors (rtr-branch-1) ==="
    docker exec nusanet-rtr-branch-1 vtysh -c "show ip ospf neighbor"
    echo ""
    echo "=== VRRP HA VIP Status (10.20.10.1) ==="
    echo -n "rtr-branch-1: "; docker exec nusanet-rtr-branch-1 sh -c "ip -4 addr show | grep -q '10.20.10.1/' && echo MASTER || echo BACKUP"
    echo -n "rtr-branch-2: "; docker exec nusanet-rtr-branch-2 sh -c "ip -4 addr show | grep -q '10.20.10.1/' && echo MASTER || echo BACKUP"
    echo ""
    echo "=== IPSec IKEv2 SA ==="
    docker exec nusanet-rtr-branch-1 swanctl --list-sas
    echo ""
    echo "=== Firewall Drop Counters ==="
    docker exec nusanet-rtr-branch-1 iptables -L FORWARD -v -n -x | grep -E "DROP|pkts"
    docker exec nusanet-rtr-hq iptables -L FORWARD -v -n -x | grep -E "HQ_DB_LATERAL_DROP" || true
    ;;

  failover-test)
    IFACE=$(find_ispa_iface)
    echo "[*] Simulating ISP-A link failure on rtr-branch-1 ($IFACE)..."
    docker exec nusanet-rtr-branch-1 ip link set "$IFACE" down
    for i in $(seq 1 10); do
        ROUTE=$(docker exec nusanet-rtr-branch-1 ip route get 10.254.0.1 2>/dev/null || true)
        if echo "$ROUTE" | grep -q "172.16.20."; then
            echo "[+] Failover complete in ~${i}s! Active path: $ROUTE"
            break
        fi
        sleep 1
    done
    docker exec nusanet-client-staff curl -s -w " (HTTP %{http_code})\n" http://10.10.100.10:8080/health
    ;;

  restore-isp)
    IFACE=$(find_ispa_iface)
    echo "[*] Restoring ISP-A ($IFACE)..."
    docker exec nusanet-rtr-branch-1 ip link set "$IFACE" up
    for i in $(seq 1 12); do
        ROUTE=$(docker exec nusanet-rtr-branch-1 ip route get 10.254.0.1 2>/dev/null || true)
        if echo "$ROUTE" | grep -q "172.16.10."; then
            echo "[+] Primary ISP-A restored in ~${i}s!"
            exit 0
        fi
        sleep 1
    done
    ;;

  security-test)
    echo "=== 1. Legitimate Traffic: Staff (VLAN 20) -> HQ Payment API ==="
    docker exec nusanet-client-staff curl -s --max-time 3 -w " (HTTP %{http_code})\n" http://10.10.100.10:8080/health

    echo "=== 2. Guest WiFi (VLAN 40) -> HQ (Expect DROP) ==="
    docker exec nusanet-client-guest ping -c 2 -W 1 10.10.100.10 >/dev/null 2>&1 && echo "FAIL" || echo "PASS: Blocked by FW-02"

    echo "=== 3. Sandbox (VLAN 30) -> HQ (Expect DROP) ==="
    docker exec nusanet-app-sandbox ping -c 2 -W 1 10.10.100.10 >/dev/null 2>&1 && echo "FAIL" || echo "PASS: Blocked by FW-03"

    echo "=== 4. Staff (VLAN 20) -> HQ Restricted DB 10.10.200.10 (Expect DROP) ==="
    docker exec nusanet-client-staff ping -c 2 -W 1 10.10.200.10 >/dev/null 2>&1 && echo "FAIL" || echo "PASS: Blocked by HQ_DB_LATERAL_DROP"
    ;;

  cisco-cli)
    TARGET="${2:-branch-1}"
    if [ "$TARGET" = "hq" ]; then
        docker exec -it nusanet-rtr-hq vtysh
    elif [ "$TARGET" = "branch-2" ]; then
        docker exec -it nusanet-rtr-branch-2 vtysh
    else
        docker exec -it nusanet-rtr-branch-1 vtysh
    fi
    ;;

  *)
    echo "Usage: $0 {status|failover-test|restore-isp|security-test|cisco-cli [branch-1|branch-2|hq]}"
    exit 1
    ;;
esac
