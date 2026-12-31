#!/usr/bin/env bash
# The app's own image with a real Cloudflare tunnel: a throwaway one from trycloudflare.com, which needs no account.
# Checks that cloudflared in the image works, that visits through it are recognised, and that without Cloudflare Access's word they get nothing.
# What it can't check is setting up a tunnel through Cloudflare's API: that needs an account (server/tunnel.test.ts uses a pretend one).
set -euo pipefail
: "${APP_IMAGE:?set APP_IMAGE}"
name="nt-tunnel-$$" log="$(mktemp)"
cleanup() { status=$?; if [ $status -ne 0 ]; then docker logs "$name" 2>&1 | tail -20; docker exec "$name" cat /tmp/quick.log 2>/dev/null | tail -30; fi; docker rm -fv "$name" >/dev/null 2>&1 || true; rm -f "$log"; }
trap cleanup EXIT
fail() { echo "FAILED: $1" >&2; exit 1; }
# A tunnel token that Cloudflare doesn't know: it switches the app's own checks on, and shows that a tunnel that can't start is reported.
docker run -d --name "$name" --read-only --tmpfs /tmp --cap-drop ALL -v /data -e TUNNEL_ENABLED=true -e TUNNEL_TOKEN="$(openssl rand -hex 16)" \
  -e ACCESS_TEAM_DOMAIN=test.cloudflareaccess.com -e ACCESS_AUD="$(openssl rand -hex 32)" "$APP_IMAGE" >/dev/null
for _ in $(seq 30); do docker logs "$name" > "$log" 2>&1; grep -q 'cloudflared stopped' "$log" && break; sleep 1; done
grep -q 'cloudflared stopped' "$log" || fail "a token that can't work is not reported"
echo "ok: a tunnel that can't start is reported"
docker exec -d "$name" sh -c 'HOME=/tmp exec cloudflared tunnel --no-autoupdate --url http://127.0.0.1:3000 > /tmp/quick.log 2>&1'
url=''
for _ in $(seq 60); do url="$(docker exec "$name" grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/quick.log | head -1 || true)"; [ -n "$url" ] && break; sleep 1; done
[ -n "$url" ] || fail "no address from trycloudflare.com"
# Goes to Cloudflare's address for all these tunnels, so no resolver can remember the name as missing.
# Cloudflare sometimes publishes a new name 5 to 20 minutes late (github.com/cloudflare/cloudflared/issues/1835), hence the long wait.
host="${url#https://}"
# 530 is Cloudflare not knowing the name (yet): its servers learn it one by one, so any request can still get it after another got through.
deadline=$(($(date +%s) + 1500))
status() {
  local code
  while code="$(curl -sS -m 10 --connect-to "$host:443:trycloudflare.com:443" -o /dev/null -w '%{http_code}' "$url$1" 2>/tmp/nt-tunnel-curl.log || true)"; [ "$code" = 530 ] || [ "$code" = 000 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || break
    sleep 5
  done
  echo "$code"
}
code="$(status /healthz)"
[ "$code" = 200 ] || fail "/healthz can't be reached through the tunnel: $code $(cat /tmp/nt-tunnel-curl.log) DNS: $(curl -sS -m 10 -H 'accept: application/dns-json' "https://1.1.1.1/dns-query?name=$host" 2>&1 || true)"
echo "ok: the app answers through a real tunnel"
for path in / /api/signin /web/src/main.ts; do code="$(status $path)"; [ "$code" = 403 ] || fail "$path should be refused without Cloudflare Access: $code"; done
echo "ok: without Cloudflare Access's word, visits get nothing"
code="$(status /api/v1/bans)"; [ "$code" = 401 ] || fail "/api/v1 should ask for a key: $code"
echo "ok: blockers and other apps are asked for their key"
echo "All checks passed."
