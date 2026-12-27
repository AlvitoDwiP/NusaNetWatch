FROM python:3.12-alpine

RUN sed -i 's|https://cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g; s|https://dl-cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g' /etc/apk/repositories && \
    apk add --no-cache \
    net-snmp-tools \
    iputils \
    iproute2

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN mkdir -p /app/data
COPY data /app/data
COPY app.py /app/app.py
COPY static /app/static

EXPOSE 8500

CMD ["sh", "-c", "ip route add 10.0.0.0/8 via 10.20.10.1 2>/dev/null || true; exec uvicorn app:app --host 0.0.0.0 --port 8500"]
