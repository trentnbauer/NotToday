# syntax=docker/dockerfile:1
# NotTonight's Linux module. Runs as root with NET_ADMIN only, which the firewall needs.
FROM alpine:3.25
# Optional corporate/proxy CA for networked build steps (docker build --secret id=extra_ca,src=ca.pem); never kept in a layer.
RUN --mount=type=secret,id=extra_ca \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    apk add --no-cache nftables curl
COPY docker/blocker/blocker.sh /blocker.sh
# Healthy: the loop is running. NotTonight being away is not unhealthy, because a restart would lift the blocks.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["sh", "-c", "[ $(( $(date +%s) - $(stat -c %Y /tmp/alive) )) -lt 90 ]"]
CMD ["sh", "/blocker.sh"]
