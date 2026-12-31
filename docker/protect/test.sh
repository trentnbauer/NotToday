#!/usr/bin/env bash
# NotTonight protecting itself, with the real CrowdSec and the compose files as users run them, from a folder that holds nothing else.
# Checks that guessing at the sign-in gets an address banned and kept out, that others aren't, that unblocking works, and that the web firewall stops an attack.
# Usage: APP_IMAGE=… docker/protect/test.sh
set -euo pipefail
: "${APP_IMAGE:?set APP_IMAGE}"
p="nt-protect-$$" dir="$(mktemp -d)" here="$(cd "$(dirname "$0")/../.." && pwd)"
ATTACKER=203.0.113.66 BYSTANDER=203.0.113.77
pw="$(openssl rand -hex 16)"
export APP_IMAGE APP_PORT="${APP_PORT:-3998}"
cp "$here/compose.yaml" "$here/compose.crowdsec.yaml" "$dir/"
echo "APP_PASSWORD=$pw" > "$dir/.env"
# Documentation addresses, because private ones are never banned.
printf 'networks: {default: {ipam: {config: [{subnet: 203.0.113.0/24}]}}}\n' > "$dir/test.yaml"
if [ -n "${CROWDSEC_IMAGE:-}" ]; then printf 'services: {crowdsec: {image: "%s"}}\n' "$CROWDSEC_IMAGE" >> "$dir/test.yaml"; fi
dc() { docker compose -p "$p" --project-directory "$dir" -f "$dir/compose.yaml" -f "$dir/compose.crowdsec.yaml" -f "$dir/test.yaml" "$@"; }
cleanup() {
  status=$?
  [ $status -eq 0 ] || dc logs --tail 40 2>&1 || true
  docker rm -f "$p-attacker" "$p-bystander" "$p-intruder" >/dev/null 2>&1 || true
  dc down -v >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
until_ok() { local n=$1 what=$2; shift 2; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && { echo "ok: $what"; return 0; }; sleep 1; done; echo "FAILED: $what" >&2; exit 1; }
api() { curl -fsS -b "$dir/cookies" -c "$dir/cookies" -H 'Content-Type: application/json' ${2:+-d "$2"} "http://127.0.0.1:$APP_PORT$1"; }
view() { api /api/protection | jq -e "$1"; }

dc up -d --no-build >/dev/null 2>&1 || { echo "FAILED: the stack did not start" >&2; exit 1; }
app="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q app)")"
api /api/login "{\"password\":\"$pw\"}" >/dev/null
until_ok 120 "CrowdSec is watching" view '.problem == ""'
for who in attacker:$ATTACKER bystander:$BYSTANDER; do docker run -d --name "$p-${who%:*}" --network "${p}_default" --ip "${who#*:}" --entrypoint sleep "$APP_IMAGE" 600 >/dev/null; done
status() { docker exec -i "$p-$1" node -e 'const [u,b]=process.argv.slice(1);fetch(u,b?{method:"POST",headers:{"content-type":"application/json"},body:b}:{}).then(r=>console.log(r.status))' "http://$app:3000$2" "${3:-}"; }
is() { [ "$(status "$1" /)" = "$2" ]; }
until_ok 1 "the attacker sees the sign-in page at first" is attacker 200
guess() { for _ in 1 2 3 4 5 6 7; do status attacker /api/login '{"password":"a wrong guess"}'; done; sleep 3; is attacker 403; }
status bystander /api/login '{"password":"one typing mistake"}' >/dev/null
until_ok 15 "guessing passwords gets the attacker kept out" guess
until_ok 1 "someone who mistyped once is not" is bystander 200
until_ok 1 "who is signed in can still work" view ".caught == 1 and .last.address == \"$ATTACKER\""
api /api/state | jq -e ".bans[0].value == \"$ATTACKER\" and .bans[0].sources == [\"nottonight\"] and .bans[0].reasons == [\"Guessed at the NotTonight sign-in\"]" >/dev/null || { echo "FAILED: wrong ban: $(api /api/state | jq -c .bans)" >&2; exit 1; }
echo "ok: the ban can be shared with the other servers"
api /api/unblock "{\"target\":\"$ATTACKER\"}" >/dev/null
sleep 12
until_ok 5 "unblocking lets the attacker back in, and it stays that way" is attacker 200
probes() { for path in /.env /wp-login.php /.git/config /phpmyadmin; do status attacker "$path"; done; sleep 3; is attacker 403; }
until_ok 10 "looking for weak spots gets the attacker kept out again" probes
# The web firewall, with CrowdSec's own rules. NemesIIS isn't among the paths NotTonight looks out for itself, so only the firewall can stop it.
NEMESIS='/a%22,1%25)%0d%0aX' INTRUDER=203.0.113.88
docker run -d --name "$p-intruder" --network "${p}_default" --ip "$INTRUDER" --entrypoint sleep "$APP_IMAGE" 600 >/dev/null
until_ok 180 "the web firewall has its rules and works" view '.wall == ""'
until_ok 1 "a normal visit gets through it" is intruder 200
[ "$(status intruder "$NEMESIS")" = 403 ] || { echo "FAILED: NemesIIS got through" >&2; exit 1; }
echo "ok: the first try of NemesIIS is stopped"
api /api/protection | jq -e '.stopped >= 1' >/dev/null
until_ok 20 "one try is enough to be banned" is intruder 403
api /api/state | jq -e ".bans[] | select(.value == \"$INTRUDER\") | .sources == [\"nottonight\"] and (.reasons[0] | test(\"CVE-2026-142748\"))" >/dev/null || { echo "FAILED: wrong ban: $(api /api/state | jq -c .bans)" >&2; exit 1; }
echo "ok: the ban names the hole"
until_ok 1 "someone who did nothing is not banned" is bystander 200
dc stop crowdsec >/dev/null 2>&1
until_ok 5 "without CrowdSec, visitors still get in" is bystander 200
dc start crowdsec >/dev/null 2>&1
echo "PROTECTION_DISABLE=true" >> "$dir/.env"; dc up -d --no-build >/dev/null 2>&1
app="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q app)")"
until_ok 30 "PROTECTION_DISABLE lets everyone in" is attacker 200
echo "All checks passed."
