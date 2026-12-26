#!/bin/bash
set -euo pipefail

ROLE="${ROUTER_ROLE:-branch}"
HA_ROLE="${HA_ROLE:-MASTER}"
CFG_DIR="/etc/nusanet/config"

find_iface_by_prefix() {
    local prefix="$1"
    ip -o -4 addr show | awk -v p="$prefix" '$4 ~ "^"p {print $2; exit}'
}

IF_ISP_A=$(find_iface_by_prefix "172\.16\.10\.")
IF_ISP_B=$(find_iface_by_prefix "172\.16\.20\.")

echo "[gateway:${ROLE}:${HA_ROLE}] WAN interfaces: ISP-A=${IF_ISP_A}, ISP-B=${IF_ISP_B}"

if ! ip addr show dev lo | grep -q "${LOOPBACK_IP%/*}"; then
    ip addr add "${LOOPBACK_IP}" dev lo
fi

for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
    echo 0 > "$f" 2>/dev/null || true
done

# Configure FRR (OSPF + BGP)
cp "${CFG_DIR}/daemons" /etc/frr/daemons
sed -e "s/__IF_ISP_A__/${IF_ISP_A}/g" \
    -e "s/__IF_ISP_B__/${IF_ISP_B}/g" \
    "${CFG_DIR}/frr.conf" > /etc/frr/frr.conf
chown -R frr:frr /etc/frr /var/run/frr /var/log/frr

/usr/lib/frr/frrinit.sh start

# Configure Keepalived (VRRP HA on Branch)
if [ -f "${CFG_DIR}/keepalived.conf" ]; then
    IF_VLAN10=$(find_iface_by_prefix "10\.20\.10\.")
    IF_VLAN20=$(find_iface_by_prefix "10\.20\.20\.")
    IF_VLAN30=$(find_iface_by_prefix "10\.20\.30\.")
    IF_VLAN40=$(find_iface_by_prefix "10\.20\.40\.")
    sed -e "s/__IF_VLAN10__/${IF_VLAN10}/g" \
        -e "s/__IF_VLAN20__/${IF_VLAN20}/g" \
        -e "s/__IF_VLAN30__/${IF_VLAN30}/g" \
        -e "s/__IF_VLAN40__/${IF_VLAN40}/g" \
        "${CFG_DIR}/keepalived.conf" > /etc/keepalived/keepalived.conf
    keepalived -f /etc/keepalived/keepalived.conf -D -l
fi

# Enable StrongSwan kernel-libipsec
mkdir -p /etc/strongswan.d/charon
cat <<'EOF' > /etc/strongswan.d/charon/kernel-libipsec.conf
kernel-libipsec {
    load = yes
}
EOF

cp "${CFG_DIR}/swanctl.conf" /etc/swanctl/conf.d/nusanet.conf

# Configure SNMPv2c
cp "${CFG_DIR}/snmpd.conf" /etc/snmp/snmpd.conf
snmpd -Lsd -Lf /var/log/snmpd.log -p /var/run/snmpd.pid

# Apply firewall if present
if [ -f "${CFG_DIR}/firewall.sh" ]; then
    bash "${CFG_DIR}/firewall.sh"
fi

# Start StrongSwan charon
/usr/lib/strongswan/charon --use-syslog &
CHARON_PID=$!

for _ in $(seq 1 20); do
    if [ -S /var/run/charon.vici ]; then
        break
    fi
    sleep 0.5
done

sleep 3
swanctl --load-all || true

if [ "${ROLE}" = "branch" ] && [ "${HA_ROLE}" = "MASTER" ]; then
    (
        for _ in $(seq 1 20); do
            if swanctl --list-sas | grep -q "ESTABLISHED"; then
                break
            fi
            swanctl --initiate --child hq-branch >/dev/null 2>&1 || true
            sleep 2
        done
    ) &
elif [ "${ROLE}" = "branch-sby" ]; then
    (
        for _ in $(seq 1 20); do
            if swanctl --list-sas | grep -q "ESTABLISHED"; then
                break
            fi
            swanctl --initiate --child hq-sby >/dev/null 2>&1 || true
            sleep 2
        done
    ) &
fi

python3 /usr/local/bin/telemetry_agent.py &
AGENT_PID=$!

echo "[gateway:${ROLE}:${HA_ROLE}] All daemons started (charon=${CHARON_PID}, agent=${AGENT_PID})"
wait "${CHARON_PID}"
