#!/usr/bin/env bash
# The whole loop against a real CrowdSec engine: an attacker touches a honeypot log, the engine bans them, NotTonight reads the ban,
# and the blocker on another "server" stops them. Checks test mode, live mode, unblocking and a stopped blocker as well.
# Needs APP_IMAGE and BLOCKER_IMAGE. Everything runs in containers on a throwaway network and is removed afterwards.
set -euo pipefail
: "${APP_IMAGE:?set APP_IMAGE}" "${BLOCKER_IMAGE:?set BLOCKER_IMAGE}"
CROWDSEC_IMAGE="${CROWDSEC_IMAGE:-crowdsecurity/crowdsec:v1.8.3}"
p="nt-test-$$" dir="$(mktemp -d)"
RETURNER=203.0.113.99 ATTACKER=203.0.113.66 BYSTANDER=203.0.113.77 SERVER=203.0.113.10
pw="$(openssl rand -hex 16)" engine_pw="$(openssl rand -hex 16)"

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then for c in engine app blocker; do echo "--- $c"; docker logs "$p-$c" 2>&1 | tail -25; done; docker exec "$p-blocker" nft list table inet nottonight 2>&1 | head -40; fi
  docker rm -fv "$p-engine" "$p-app" "$p-blocker" "$p-web" "$p-attacker" "$p-bystander" "$p-local" >/dev/null 2>&1 || true
  docker network rm "$p" "$p-land" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
until_ok() { # seconds, what, command…
  local n=$1 what=$2; shift 2
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && { echo "ok: $what"; return 0; }; sleep 1; done
  echo "FAILED: $what" >&2; exit 1
}
api() { # path, body
  curl -fsS -b "$dir/cookies" -c "$dir/cookies" -H 'Content-Type: application/json' ${2:+-d "$2"} "http://127.0.0.1:$port$1"
}
visits() { docker exec "$p-$1" wget -qO- -T 2 "http://$SERVER/"; }
blocked() { ! visits "$1"; }
has() { api /api/state | jq -e "$1"; }

# Documentation addresses, because private ones are never blocked.
docker network create --subnet 203.0.113.0/24 "$p" >/dev/null
printf 'filenames: [/logs/honeypot.json]\nlabels: {type: honeypot}\n---\nfilenames: [/logs/nginx.log]\nlabels: {type: nginx}\n' > "$dir/acquis.yaml"
awk '/^```yaml/ {on=1; next} /^```/ {on=0} on' "$(dirname "$0")/../../docs/wiki/Security-holes.md" > "$dir/nemesiis.yaml" # the rule exactly as the wiki gives it
cat > "$dir/raw.yaml" <<'EOF'
name: test/raw
filter: evt.Line.Labels.type == 'honeypot'
onsuccess: next_stage
statics: [{parsed: program, value: honeypot}]
EOF
cat > "$dir/parser.yaml" <<'EOF'
name: trentnbauer/honeypot
filter: evt.Line.Labels.type == 'honeypot' && UnmarshalJSON(evt.Line.Raw, evt.Unmarshaled, 'hp') in ['', nil]
onsuccess: next_stage
statics:
  - {meta: log_type, value: honeypot}
  - {meta: source_ip, expression: evt.Unmarshaled.hp.src_host}
  - {meta: dest_port, expression: string(int(evt.Unmarshaled.hp.dst_port))}
EOF
cat > "$dir/scenario.yaml" <<'EOF'
type: trigger
name: trentnbauer/honeypot
description: Connected to a honeypot
filter: evt.Meta.log_type == 'honeypot'
groupby: evt.Meta.source_ip
labels: {remediation: true}
EOF
cat > "$dir/profiles.yaml" <<EOF
name: short
filters: [Alert.GetValue() == '$RETURNER']
decisions: [{type: ban, duration: 25s}]
on_success: break
EOF
mkdir "$dir/logs"; touch "$dir/logs/honeypot.json" "$dir/logs/nginx.log"; chmod -R a+rX "$dir"
docker run -d --name "$p-engine" --network "$p" -e DISABLE_ONLINE_API=true -e COLLECTIONS=crowdsecurity/nginx -e AGENT_USERNAME=nottonight -e AGENT_PASSWORD="$engine_pw" \
  -v /var/lib/crowdsec/data -v "$dir/logs:/logs:ro" -v "$dir/acquis.yaml:/etc/crowdsec/acquis.d/honeypot.yaml:ro" -v "$dir/raw.yaml:/etc/crowdsec/parsers/s00-raw/test.yaml:ro" \
  -v "$dir/profiles.yaml:/etc/crowdsec/profiles.yaml.local:ro" -v "$dir/parser.yaml:/etc/crowdsec/parsers/s01-parse/honeypot.yaml:ro" -v "$dir/scenario.yaml:/etc/crowdsec/scenarios/honeypot.yaml:ro" -v "$dir/nemesiis.yaml:/etc/crowdsec/scenarios/nemesiis.yaml:ro" "$CROWDSEC_IMAGE" >/dev/null
docker run -d --name "$p-app" --network "$p" --read-only --cap-drop ALL -p 127.0.0.1::3000 -v /data -e APP_PASSWORD="$pw" \
  -e CONFIG_INSTANCES_0_LAPI_URL="http://$p-engine:8080" -e CONFIG_INSTANCES_0_ID=honeypot -e CONFIG_INSTANCES_0_NAME=Honeypot -e CONFIG_INSTANCES_0_METRICS_0_URL="http://$p-engine:6060/metrics" \
  -e CONFIG_INSTANCES_0_LAPI_AUTH_USERNAME=nottonight -e CONFIG_INSTANCES_0_LAPI_AUTH_PASSWORD="$engine_pw" "$APP_IMAGE" >/dev/null
port="$(docker port "$p-app" 3000 | head -1 | cut -d: -f2)"
until_ok 60 "the app answers" curl -fsS "http://127.0.0.1:$port/healthz"
api /api/login "{\"password\":\"$pw\"}" >/dev/null
until_ok 90 "the app signs in to the real engine" has '.engines[0].error == ""'

# The server to protect: a website, with the blocker in the same network namespace, as network_mode host is on a real server.
docker run -d --name "$p-web" --network "$p" --ip "$SERVER" nginx:alpine >/dev/null
docker run -d --name "$p-attacker" --network "$p" --ip "$ATTACKER" nginx:alpine >/dev/null
docker run -d --name "$p-bystander" --network "$p" --ip "$BYSTANDER" nginx:alpine >/dev/null
key="$(api /api/servers/add '{"name":"web"}' | jq -r .key)"
start_blocker() {
  docker run -d --name "$p-blocker" --network "container:$p-web" --cap-drop ALL --cap-add NET_ADMIN --read-only --tmpfs /tmp --security-opt no-new-privileges:true \
    -e NOTTONIGHT_URL="http://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$p-app"):3000" -e NOTTONIGHT_KEY="$key" "$BLOCKER_IMAGE" >/dev/null
}
start_blocker
until_ok 30 "the blocker reports in" has '.servers[0].seen != null and .servers[0].applied == 0'
api /api/link '{"source":"honeypot","server":1,"on":true}' >/dev/null
until_ok 10 "both can reach the website at first" visits attacker
until_ok 10 "the bystander can too" visits bystander

probe() { echo "{\"src_host\":\"$ATTACKER\",\"dst_port\":22,\"n\":$RANDOM}" >> "$dir/logs/honeypot.json"; has '.bans | length > 0'; } # the engine only reads lines written after it opened the file
until_ok 60 "the engine bans the attacker and NotTonight reads it" probe
has ".bans[0].value == \"$ATTACKER\" and .bans[0].reasons == [\"Tried SSH logins\"] and .bans[0].sources == [\"honeypot\"]" >/dev/null || { echo "FAILED: wrong ban: $(api /api/state | jq -c .bans)" >&2; exit 1; }
day="$(( ($(date +%s) - 86400) * 1000 ))"
alert() { api /api/attacks "{\"starts\":[$day]}" | jq -e ".rows[0] | .value == \"$ATTACKER\" and .banned == 1 and .reason == \"Tried SSH logins\""; }
until_ok 80 "the Alerts page has the engine's alert" alert
api /api/attacks/one "{\"id\":$(api /api/attacks "{\"starts\":[$day]}" | jq .rows[0].id)}" | jq -e '.problem == "" and ([.events[].meta[] | select(.[0] == "dest_port" and .[1] == "22")] | length > 0)' >/dev/null || { echo "FAILED: the alert has no details" >&2; exit 1; }
until_ok 30 "test mode has the attacker on its list" has '.servers[0].applied == 1'
until_ok 1 "test mode lets the attacker through" visits attacker
until_ok 30 "and counts them" has '.servers[0].stopped > 0'

api /api/servers/mode '{"id":1,"live":true}' >/dev/null
until_ok 30 "live mode blocks the attacker" blocked attacker
until_ok 1 "and not the bystander" visits bystander
until_ok 5 "the server itself can still open connections to the attacker" docker exec "$p-web" wget -qO- -T 2 "http://$ATTACKER/"

api /api/pause '{"on":true}' >/dev/null
until_ok 30 "pausing lets the attacker through" visits attacker
api /api/pause '{"on":false}' >/dev/null
until_ok 30 "and resuming blocks them again" blocked attacker

api /api/unblock "{\"target\":\"$ATTACKER\"}" >/dev/null
until_ok 30 "unblocking lets them back in" visits attacker
no_decisions() { [ "$(docker exec "$p-engine" cscli decisions list -o json)" = null ] || [ "$(docker exec "$p-engine" cscli decisions list -o json | jq length)" = 0 ]; }
until_ok 30 "and removes the ban from the engine" no_decisions

api /api/link '{"source":"@hand","server":1,"on":true}' >/dev/null
api /api/never/add "{\"target\":\"$BYSTANDER\",\"note\":\"\"}" >/dev/null
api /api/block '{"target":"203.0.113.64/26","hours":1}' >/dev/null
until_ok 30 "blocking a whole network blocks the attacker" blocked attacker
until_ok 1 "but not an address on the never-block list inside it" visits bystander
until_ok 90 "NotTonight sees that the engine reads its logs" has '.engines[0].reading.lines > 0'

api /api/unblock "{\"target\":\"203.0.113.64/26\"}" >/dev/null
until_ok 30 "lifting the network lets the attacker back in" visits attacker
list="$(api /api/lists/save "{\"name\":\"Shared\",\"use\":\"block\",\"typed\":\"$ATTACKER\\n$BYSTANDER\"}" | jq -r .id)"
api /api/link "{\"source\":\"list:$list\",\"server\":1,\"on\":true}" >/dev/null
until_ok 30 "a shared list blocks the attacker" blocked attacker
until_ok 1 "but not an address on the never-block list" visits bystander

counts() { api /api/traffic '{"days":1}' | jq -e --arg a "$1" ".rows[] | select(.value == \$a) | $2"; }
api /api/servers/traffic '{"id":1,"on":true}' >/dev/null
sleep 12
visits bystander >/dev/null; visits attacker >/dev/null || true
until_ok 100 "with counting on, the bystander is counted as let through" counts "$BYSTANDER" '.passed > 0 and .stopped == 0'
until_ok 5 "and the attacker as stopped" counts "$ATTACKER" '.passed == 0 and .stopped > 0'
until_ok 1 "and still can't get in" blocked attacker
docker exec "$p-engine" cscli allowlists create friends -d "Never ban" >/dev/null
docker exec "$p-engine" cscli allowlists add friends "$ATTACKER" >/dev/null
until_ok 80 "NotTonight reads the engine's allowlist" has ".allowlists[0].name == \"friends\" and .allowlists[0].entries[0].value == \"$ATTACKER\" and .allowlists[0].entries[0].until == 0"
until_ok 1 "which changes nothing until it is ticked" blocked attacker
api /api/allowlists/use '{"source":"honeypot","name":"friends","on":true}' >/dev/null
until_ok 30 "a ticked allowlist lets them through on every server" visits attacker
api /api/allowlists/use '{"source":"honeypot","name":"friends","on":false}' >/dev/null
until_ok 30 "and without the tick they are blocked again" blocked attacker

# Ordinary visits first, one with curly quotes in a search: only the attempt may be caught.
visit() { echo "$1 - - [$(date -u '+%d/%b/%Y:%H:%M:%S +0000')] \"GET $2 HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\"" >> "$dir/logs/nginx.log"; }
hole() {
  visit 203.0.113.87 '/search?q=%E2%80%9Ctwo%20words%E2%80%9D,%20(1)'
  visit 203.0.113.88 "/(X(A))/:%E2%80%9D,1)%E2%80%A8%23If%20P=0%E2%80%A8/.../Windows/WinSxS/x/default.aspx/$RANDOM/.."
  has '[.bans[] | select(.value == "203.0.113.88") | .reasons[]] == ["Tried a known security hole (NemesIIS, CVE-2026-142748)"]'
}
until_ok 60 "the wiki's rule catches NemesIIS in a website's log, and NotTonight names it" hole
has '[.bans[] | select(.value == "203.0.113.87")] == []' >/dev/null || { echo "FAILED: an ordinary visitor was banned" >&2; exit 1; }
tried() { api /api/holes | jq -e '.holes[0] | .id == "CVE-2026-142748" and .n > 0'; }
until_ok 80 "the Security holes page says it was tried here" tried

# A whole country, with the real list: a visitor gets an address that Andorra's list has, on a network of its own.
api /api/servers/countries '{"id":1,"countries":["AD"]}' >/dev/null
until_ok 60 "the blocker has the real networks of Andorra in place, next to its list" has '.servers[0] | .countries == ["AD"] and .lands > 10 and .lands == .networks and .applied > 0 and .problem == ""'
land="$(docker exec "$p-blocker" nft list set inet nottonight land4 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.0' | head -1)"; land="${land%.0}"
docker network create --subnet "$land.0/24" "$p-land" >/dev/null
docker network connect --ip "$land.10" "$p-land" "$p-web"
docker run -d --name "$p-local" --network "$p-land" --ip "$land.66" nginx:alpine >/dev/null
visits_land() { docker exec "$p-local" wget -qO- -T 2 "http://$land.10/"; }
no_land() { ! visits_land; }
until_ok 30 "a visitor from Andorra is running" docker exec "$p-local" wget -qO- -T 2 http://127.0.0.1/
until_ok 5 "and is blocked" no_land
until_ok 5 "the server itself can still open connections to them" docker exec "$p-web" wget -qO- -T 2 "http://$land.66/"
until_ok 1 "the bystander still gets in" visits bystander
until_ok 1 "the attacker on the list doesn't" blocked attacker
api /api/servers/mode '{"id":1,"live":false}' >/dev/null
until_ok 30 "in test mode the visitor from Andorra gets in" visits_land
api /api/servers/mode '{"id":1,"live":true}' >/dev/null
until_ok 30 "and not in live mode" no_land
api /api/never/add "{\"target\":\"$land.66\",\"note\":\"\"}" >/dev/null
until_ok 30 "unless they are on the never-block list" visits_land
api /api/never/remove "{\"target\":\"$land.66\"}" >/dev/null
until_ok 30 "and without that they are blocked again" no_land

# Someone whose bans last 25 seconds on the engine comes back after the first one.
touch_again() { echo "{\"src_host\":\"$RETURNER\",\"dst_port\":22,\"n\":$RANDOM}" >> "$dir/logs/honeypot.json"; }
returner() { has "[.bans[] | select(.value == \"$RETURNER\")] | $1"; }
touch_again
until_ok 30 "the first ban is as short as the engine says" returner 'length == 1 and .[0].times == 1 and .[0].until - .[0].since < 60000'
until_ok 60 "and ends" returner 'length == 0'
touch_again
until_ok 30 "the second lasts a day" returner '.[0].times == 2 and .[0].until - .[0].since >= 86400000'
engine_done() { ! docker exec "$p-engine" cscli decisions list -o json | grep -q "$RETURNER"; }
until_ok 60 "the engine's own ban ends" engine_done
sleep 12
until_ok 1 "and NotTonight keeps blocking them" returner 'length == 1'
api /api/unblock "{\"target\":\"$RETURNER\"}" >/dev/null
until_ok 15 "until someone unblocks them" returner 'length == 0'

docker pause "$p-app" >/dev/null; sleep 12 # it takes requests but never answers, so the blocker is waiting when it is told to stop
until_ok 1 "the countries stay too" no_land
until_ok 1 "the list stays while NotTonight is away" blocked attacker
docker stop -t 1 "$p-blocker" >/dev/null
until_ok 5 "stopping the blocker lifts every block" visits attacker
until_ok 1 "and lets the country back in" visits_land
echo "All checks passed."
