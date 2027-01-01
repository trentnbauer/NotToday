# syntax=docker/dockerfile:1
FROM cloudflare/cloudflared:2026.12.2 AS cloudflared
FROM node:22-alpine
WORKDIR /app
COPY package.json ./
# No npm install: the app has no dependencies at run time. If it gets one, add `npm ci --omit=dev` here.
# For the optional Cloudflare tunnel. Pinned; Dependabot proposes updates.
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
# ssh reads the honeypot's logs. Optional corporate/proxy CA for this step (docker build --secret id=extra_ca,src=ca.pem); never kept in a layer.
RUN --mount=type=secret,id=extra_ca \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    apk add --no-cache openssh-client-default openssh-keygen
COPY lib ./lib
COPY server ./server
COPY modules ./modules
COPY blockers ./blockers
COPY web ./web
# What the CrowdSec container next to the app starts with. The app hands it to them in a shared volume.
COPY docker/protect ./docker/protect
# The app runs as the unprivileged "node" user, so it must own the data folders (a fresh named volume copies this ownership).
RUN mkdir -p /data /backups /protection && chown node:node /data /backups /protection && chmod 0700 /backups
ARG VERSION=dev
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0 DATA_DIR=/data BACKUP_DIR=/backups APP_VERSION=$VERSION
USER node
EXPOSE 3000
VOLUME ["/data", "/backups"]
# Uses node itself, so it works on any base image (slim images have no wget or curl).
# A blocker is healthy while its loop runs. What goes wrong at its firewall shows on NotToday's Servers page.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "if(process.env.BLOCKER_MODULE)process.exit(Date.now()-require('fs').statSync('/tmp/alive').mtimeMs<180000?0:1);fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# BLOCKER_MODULE=unifi runs modules/unifi.ts instead of the app.
CMD ["sh", "-c", "run=server/index.ts; [ -z \"$BLOCKER_MODULE\" ] || run=\"modules/$BLOCKER_MODULE.ts\"; exec node --disable-warning=ExperimentalWarning \"$run\""]
