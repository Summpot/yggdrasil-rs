FROM alpine:latest

RUN apk add --no-cache \
    ca-certificates \
    iproute2 \
    iptables

COPY --chmod=0755 binaries/yggdrasil /usr/local/bin/yggdrasil
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/yggdrasil-entrypoint

WORKDIR /etc/yggdrasil

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD yggdrasil --endpoint "${YGGDRASIL_ADMIN_ENDPOINT:-unix:///var/run/yggdrasil.sock}" get-self >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/yggdrasil-entrypoint"]
CMD ["run", "--config", "/etc/yggdrasil/yggdrasil.conf"]
