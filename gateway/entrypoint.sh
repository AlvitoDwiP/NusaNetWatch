#!/bin/bash
set -euo pipefail

ROLE="${ROUTER_ROLE:-branch}"
CFG_DIR="/etc/nusanet/config"

# Helper: find interface name by IP prefix
find_iface_by_prefix() {
    local prefix="$1"
    ip -o -4 addr show | awk -v p="$prefix" '$4 ~ "^"p {print $2; exit}'
}

IF_ISP_A=$(find_iface_by_prefix "172\.16\.10\.")
IF_ISP_B=$(find_iface_by_prefix "172\.16\.20\.")

echo "[gateway:${ROLE}] Detected WAN interfaces: ISP-A=${IF_ISP_A}, ISP-B=${IF_ISP_B}"

# Assign loopback IP for IPSec over OSPF
if ! ip addr show dev lo | grep -q "${LOOPBACK_IP%/*}"; then
    ip addr add "${LOOPBACK_IP}" dev lo
fi

# Relax rp_filter on all interfaces for Dual-WAN asymmetric convergence
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
    echo 0 > "$f" 2>/dev/null || true
done

# Configure FRR
cp "${CFG_DIR}/daemons" /etc/frr/daemons
sed -e "s/__IF_ISP_A__/${IF_ISP_A}/g" \
    -e "s/__IF_ISP_B__/${IF_ISP_B}/g" \
    "${CFG_DIR}/frr.conf" > /etc/frr/frr.conf
chown -R frr:frr /etc/frr /var/run/frr /var/log/frr

# Start FRR (zebra + ospfd)
/usr/lib/frr/frrinit.sh start

# Enable StrongSwan kernel-libipsec for userspace TUN (ipsec0)
mkdir -p /etc/strongswan.d/charon
cat <<'EOF' > /etc/strongswan.d/charon/kernel-libipsec.conf
kernel-libipsec {
    load = yes
}
EOF

cp "${CFG_DIR}/swanctl.conf" /etc/swanctl/conf.d/nusanet.conf

# Configure SNMPv2c daemon
cp "${CFG_DIR}/snmpd.conf" /etc/snmp/snmpd.conf
snmpd -Lsd -Lf /var/log/snmpd.log -p /var/run/snmpd.pid

# Apply firewall if present (branch & hq)
if [ -f "${CFG_DIR}/firewall.sh" ]; then
    IF_VLAN10=$(find_iface_by_prefix "10\.20\.10\.")
    IF_VLAN20=$(find_iface_by_prefix "10\.20\.20\.")
    IF_VLAN30=$(find_iface_by_prefix "10\.20\.30\.")
    IF_VLAN40=$(find_iface_by_prefix "10\.20\.40\.")
    export IF_ISP_A IF_ISP_B IF_VLAN10 IF_VLAN20 IF_VLAN30 IF_VLAN40
    bash "${CFG_DIR}/firewall.sh"
fi

# Start StrongSwan charon daemon in background
/usr/lib/strongswan/charon --use-syslog &
CHARON_PID=$!

# Wait for charon socket then load swanctl config
for _ in $(seq 1 20); do
    if [ -S /var/run/charon.vici ]; then
        break
    fi
    sleep 0.5
done

# Wait briefly for OSPF to learn peer loopback before initiating IPSec
sleep 3
swanctl --load-all || true

if [ "${ROLE}" = "branch" ]; then
    # Retry initiating tunnel in background until OSPF converges
    (
        for _ in $(seq 1 15); do
            if swanctl --list-sas | grep -q "ESTABLISHED"; then
                break
            fi
            swanctl --initiate --child hq-branch >/dev/null 2>&1 || true
            sleep 2
        done
    ) &
fi

# Start read-only telemetry agent on TCP/9100
python3 /usr/local/bin/telemetry_agent.py &
AGENT_PID=$!

echo "[gateway:${ROLE}] All daemons started (charon=${CHARON_PID}, agent=${AGENT_PID})"
wait "${CHARON_PID}"
