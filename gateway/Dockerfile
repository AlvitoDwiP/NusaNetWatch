FROM alpine:3.20

RUN sed -i 's|https://cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g; s|https://dl-cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g' /etc/apk/repositories && \
    apk add --no-cache \
    frr \
    strongswan \
    keepalived \
    net-snmp \
    net-snmp-tools \
    iptables \
    iproute2 \
    iputils \
    curl \
    python3 \
    tcpdump \
    bash

RUN mkdir -p /var/run/frr /var/log/frr /etc/swanctl/conf.d /etc/nusanet/config /etc/keepalived

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY telemetry_agent.py /usr/local/bin/telemetry_agent.py

RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/telemetry_agent.py

EXPOSE 161/udp 9100/tcp

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
