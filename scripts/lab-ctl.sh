#!/bin/bash
set -euo pipefail

find_ispa_iface() {
    docker exec nusanet-rtr-branch sh -c "ip -o -4 addr show | awk '\$4 ~ /^172\\.16\\.10\\./ {print \$2; exit}'"
}

cmd="${1:-help}"

case "$cmd" in
  status)
    echo "=== OSPF Neighbors (rtr-branch) ==="
    docker exec nusanet-rtr-branch vtysh -c "show ip ospf neighbor"
    echo ""
    echo "=== Active Route to HQ Loopback (10.254.0.1) ==="
    docker exec nusanet-rtr-branch ip route get 10.254.0.1
    echo ""
    echo "=== IPSec IKEv2 SA ==="
    docker exec nusanet-rtr-branch swanctl --list-sas
    echo ""
    echo "=== Firewall Drop Counters ==="
    docker exec nusanet-rtr-branch iptables -L FORWARD -v -n -x | grep -E "DROP|pkts"
    ;;

  failover-test)
    IFACE=$(find_ispa_iface)
    if [ -z "$IFACE" ]; then
        echo "ERROR: Could not locate ISP-A interface (172.16.10.x) on rtr-branch."
        exit 1
    fi
    echo "[*] Simulating ISP-A link failure on rtr-branch ($IFACE)..."
    docker exec nusanet-rtr-branch ip link set "$IFACE" down
    echo "[*] Waiting for OSPF reconvergence (< 5s)..."
    for i in $(seq 1 10); do
        ROUTE=$(docker exec nusanet-rtr-branch ip route get 10.254.0.1 2>/dev/null || true)
        if echo "$ROUTE" | grep -q "172.16.20."; then
            echo "[+] Failover complete in ~${i}s! Active path: $ROUTE"
            break
        fi
        sleep 1
    done
    echo "[*] Testing Staff (VLAN 20) -> HQ Payment API over IPSec via ISP-B..."
    docker exec nusanet-client-staff curl -s -w " (HTTP %{http_code})\n" http://10.10.100.10:8080/health
    ;;

  restore-isp)
    IFACE=$(find_ispa_iface)
    if [ -z "$IFACE" ]; then
        echo "ERROR: Could not locate ISP-A interface (172.16.10.x) on rtr-branch."
        exit 1
    fi
    echo "[*] Restoring ISP-A interface ($IFACE) on rtr-branch..."
    docker exec nusanet-rtr-branch ip link set "$IFACE" up
    echo "[*] Waiting for OSPF preemption back to ISP-A Primary..."
    for i in $(seq 1 12); do
        ROUTE=$(docker exec nusanet-rtr-branch ip route get 10.254.0.1 2>/dev/null || true)
        if echo "$ROUTE" | grep -q "172.16.10."; then
            echo "[+] Primary ISP-A restored in ~${i}s! Active path: $ROUTE"
            exit 0
        fi
        sleep 1
    done
    echo "[!] Route did not preempt within 12s; check 'status'."
    ;;

  security-test)
    echo "=== 1. Legitimate Traffic: Staff (VLAN 20) -> HQ Payment API ==="
    docker exec nusanet-client-staff curl -s --max-time 3 -w " (HTTP %{http_code})\n" http://10.10.100.10:8080/health

    echo ""
    echo "=== 2. Illegal Traffic: Guest WiFi (VLAN 40) -> HQ Payment API (Expect TIMEOUT/DROP) ==="
    if docker exec nusanet-client-guest ping -c 2 -W 1 10.10.100.10 >/dev/null 2>&1; then
        echo "FAIL: Guest reached HQ!"
        exit 1
    else
        echo "PASS: Guest -> HQ blocked by FW-02."
    fi

    echo ""
    echo "=== 3. Illegal Traffic: App Sandbox (VLAN 30) -> HQ Payment API (Expect TIMEOUT/DROP) ==="
    if docker exec nusanet-app-sandbox ping -c 2 -W 1 10.10.100.10 >/dev/null 2>&1; then
        echo "FAIL: Sandbox reached HQ Prod!"
        exit 1
    else
        echo "PASS: Sandbox -> HQ Prod blocked by FW-03."
    fi

    echo ""
    echo "=== Updated Firewall Drop Counters ==="
    docker exec nusanet-rtr-branch iptables -L FORWARD -v -n -x | grep -E "FW02|FW03|FW99"
    ;;

  cisco-cli)
    TARGET="${2:-branch}"
    if [ "$TARGET" = "hq" ]; then
        docker exec -it nusanet-rtr-hq vtysh
    else
        docker exec -it nusanet-rtr-branch vtysh
    fi
    ;;

  *)
    echo "Usage: $0 {status|failover-test|restore-isp|security-test|cisco-cli [branch|hq]}"
    exit 1
    ;;
esac
