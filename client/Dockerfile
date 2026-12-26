FROM alpine:3.20

RUN sed -i 's|https://cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g; s|https://dl-cdn.alpinelinux.org|http://dl-cdn.alpinelinux.org|g' /etc/apk/repositories && \
    apk add --no-cache curl iputils iproute2
