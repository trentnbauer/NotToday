#!/usr/bin/env bash
# The Cloudflare, Proxmox, UniFi, RouterOS, OPNsense and pfSense blockers from the app's own image, started with their compose files as people run them.
# Checks that they start, get healthy, reach NotToday, that the real Cloudflare answers (it refuses the made-up token), that a problem
# shows up in NotToday, and that they stop when told to. What it can't check is blocking: that needs a Cloudflare account, a Proxmox and a UniFi console.
set -euo pipefail
: "${APP_IMAGE:?set APP_IMAGE}"
export APP_IMAGE
p="nt-modules-$$" dir="$(mktemp -d)" pw="$(openssl rand -hex 16)"
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then docker logs "$p-app" 2>&1 | tail -15; for k in cloudflare proxmox unifi routeros opnsense pfsense; do docker compose -p "$p-$k" -f "blockers/$k.yaml" logs 2>&1 | tail -15; done; fi
  for k in cloudflare proxmox unifi routeros opnsense pfsense; do docker compose -p "$p-$k" -f "blockers/$k.yaml" down -v -t 1 >/dev/null 2>&1 || true; done
  docker rm -fv "$p-app" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
until_ok() { local n=$1 what=$2; shift 2; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && { echo "ok: $what"; return 0; }; sleep 1; done; echo "FAILED: $what" >&2; exit 1; }
api() { curl -fsS -b "$dir/cookies" -c "$dir/cookies" -H 'Content-Type: application/json' ${2:+-d "$2"} "http://127.0.0.1:$port$1"; }
says() { api /api/state | jq -e --arg k "$1" --arg t "$2" '.servers[] | select(.kind == $k) | .seen != null and (.problem | test($t))'; }

docker run -d --name "$p-app" --read-only --tmpfs /tmp --cap-drop ALL -p 3000 -v /data -v /backups -e APP_PASSWORD="$pw" "$APP_IMAGE" >/dev/null
port="$(docker port "$p-app" 3000 | head -1 | sed 's/.*://')"
until_ok 60 "NotToday answers" curl -fsS "http://127.0.0.1:$port/healthz"
api /api/login "{\"password\":\"$pw\"}" >/dev/null
# The default network of each compose file reaches the app through the machine it runs on.
gateway="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
export NOTTODAY_URL="http://$gateway:$port" CLOUDFLARE_API_TOKEN="$(openssl rand -hex 20)" CLOUDFLARE_ACCOUNT_ID="$(openssl rand -hex 16)" CLOUDFLARE_DOMAINS=example.com
export PROXMOX_URL="https://$gateway:1" PROXMOX_TOKEN_ID='test@pve!nottoday' PROXMOX_TOKEN_SECRET="$(openssl rand -hex 16)"
export UNIFI_URL="https://$gateway:1" UNIFI_API_KEY="$(openssl rand -hex 16)"
export ROUTEROS_URL="https://$gateway:1" ROUTEROS_USER=test ROUTEROS_PASSWORD="$(openssl rand -hex 16)"
export OPNSENSE_URL="https://$gateway:1" OPNSENSE_API_KEY=test OPNSENSE_API_SECRET="$(openssl rand -hex 16)"
export PFSENSE_URL="https://$gateway:1" PFSENSE_API_KEY="$(openssl rand -hex 16)"
for kind in cloudflare proxmox unifi routeros opnsense pfsense; do
  NOTTODAY_KEY="$(api /api/servers/add "{\"name\":\"$kind\",\"kind\":\"$kind\"}" | jq -r .key)" docker compose -p "$p-$kind" -f "blockers/$kind.yaml" up -d --quiet-pull 2>/dev/null
done
until_ok 60 "the real Cloudflare refuses a made-up token, and NotToday shows it" says cloudflare 'Cloudflare (refused|said)'
until_ok 60 "a Proxmox that can't be reached shows in NotToday" says proxmox 'Proxmox can.t be reached'
until_ok 60 "a UniFi console that can't be reached shows in NotToday" says unifi 'UniFi can.t be reached'
until_ok 60 "a RouterOS router that can't be reached shows in NotToday" says routeros 'RouterOS cannot be reached'
until_ok 60 "an OPNsense firewall that can't be reached shows in NotToday" says opnsense 'OPNsense cannot be reached'
until_ok 60 "a pfSense firewall that can't be reached shows in NotToday" says pfsense 'pfSense cannot be reached'
for kind in cloudflare proxmox unifi routeros opnsense pfsense; do
  id="$(docker compose -p "$p-$kind" -f "blockers/$kind.yaml" ps -q)"
  healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$id")" = healthy ]; }
  until_ok 60 "the $kind blocker is healthy" healthy
  start=$(date +%s); docker stop -t 60 "$id" >/dev/null
  [ $(($(date +%s) - start)) -lt 50 ] || { echo "FAILED: the $kind blocker doesn't stop" >&2; exit 1; }
  echo "ok: it stops when told to"
done
echo "All checks passed."
