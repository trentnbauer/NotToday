#!/usr/bin/env bash
# The honeypot page with the real programs: Cowrie and OpenCanary write their logs, a real SSH server hands them over, and the old history comes
# out of a real Loki behind a real Grafana. A visitor logs in and types a command, and the app has to show it.
# Needs APP_IMAGE. Everything runs in containers on a throwaway network and is removed afterwards.
set -euo pipefail
: "${APP_IMAGE:?set APP_IMAGE}"
COWRIE=cowrie/cowrie:3.1.14 CANARY=thinkst/opencanary:0.9.10 LOKI=grafana/loki:3.7.11 GRAFANA=grafana/grafana:13.4.1
SSHD=linuxserver/openssh-server@sha256:8dd932153acfe9701ede47c0ace689f1230494f891a12171be7ac88de77b5e4d # only for its sshd and tail
p="nt-honeypot-$$" dir="$(mktemp -d)" pw="$(openssl rand -hex 16)" grafana_pw="$(openssl rand -hex 16)" word="$(openssl rand -hex 4)" # word: what the visitors try
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then api /api/state | jq -c .honeypot || true; for c in app sshd cowrie canary loki grafana; do echo "--- $c"; docker logs "$p-$c" 2>&1 | tail -15; done; fi
  for c in app sshd cowrie canary loki grafana; do docker rm -fv "$p-$c" >/dev/null 2>&1 || true; done
  docker network rm "$p" >/dev/null 2>&1 || true; docker volume rm "$p-logs" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
fail() { echo "FAILED: $1" >&2; exit 1; }
until_ok() { local n=$1 what=$2; shift 2; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && { echo "ok: $what"; return 0; }; sleep 1; done; fail "$what"; }
api() { curl -fsS -b "$dir/cookies" -c "$dir/cookies" -H 'Content-Type: application/json' ${2:+-d "$2"} "http://127.0.0.1:$port$1"; }
state() { api /api/state | jq -e "$1"; }
page() { api /api/honeypot "{\"hours\":${2:-24}}" | jq -e "$1"; }

docker network create "$p" >/dev/null
docker volume create "$p-logs" >/dev/null
docker run --rm -v "$p-logs:/logs" --user 0 --entrypoint chown "$SSHD" 999:999 /logs

# The app first: it makes its own key, and the page shows the line for the honeypot.
docker run -d --name "$p-app" --network "$p" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true -p 127.0.0.1::3000 -v /data \
  -e APP_PASSWORD="$pw" -e HONEYPOT_SSH="root@$p-sshd" -e HONEYPOT_LOGS=/logs "$APP_IMAGE" >/dev/null
port="$(docker port "$p-app" 3000 | head -1 | cut -d: -f2)"
until_ok 60 "the app answers" curl -fsS "http://127.0.0.1:$port/healthz"
api /api/login "{\"password\":\"$pw\"}" >/dev/null
line="$(api /api/honeypot/line | jq -r .line)"
until_ok 30 "a honeypot that isn't there is reported" state '.honeypot.status == "broken"'

# An SSH server that knows no key yet, then the line from the page.
docker run -d --name "$p-sshd" --network "$p" -v "$p-logs:/logs:ro" --entrypoint sh "$SSHD" -c \
  'mkdir -p /root/.ssh /run/sshd && chmod 700 /root/.ssh && touch /root/.ssh/authorized_keys && sed -i "s/^root:!/root:*/" /etc/shadow && ssh-keygen -A && exec /usr/sbin/sshd.pam -D -e -o PermitRootLogin=prohibit-password -o AuthorizedKeysFile=.ssh/authorized_keys' >/dev/null
again() { api /api/honeypot/sync '{}' >/dev/null; sleep 2; state "$1"; }
until_ok 30 "a honeypot that doesn't know the key is reported" again '.honeypot.error | contains("know NotTonight")'
docker exec -i "$p-sshd" sh -c 'cat >> /root/.ssh/authorized_keys' <<< "$line"
until_ok 30 "with the line from the page, it connects, and says that the logs are missing" again '.honeypot.status == "connected" and (.honeypot.error | contains("/logs/cowrie.json"))'

docker run -d --name "$p-cowrie" --network "$p" -v "$p-logs:/logs" -e COWRIE_HONEYPOT_LOG_PATH=/logs -e COWRIE_HONEYPOT_TTYLOG=false -e COWRIE_SSH_LISTEN_ENDPOINTS=tcp:2222:interface=0.0.0.0 "$COWRIE" >/dev/null
docker run -d --name "$p-canary" --network "$p" -v "$p-logs:/logs" --user 999:999 -e HOME=/tmp --entrypoint sh "$CANARY" -ec '
  cat > /tmp/.opencanary.conf <<EOF
{"device.node_id": "honeypot", "ftp.enabled": true, "ftp.port": 2121, "http.enabled": true, "http.port": 8080, "http.skin": "nasLogin", "logger": {"class": "PyLogger", "kwargs": {
  "formatters": {"plain": {"format": "%(message)s"}}, "handlers": {"file": {"class": "logging.FileHandler", "filename": "/logs/opencanary.json"}}}}}
EOF
  exec twistd -noy /opencanary/.venv/bin/opencanary.tac --pidfile=' >/dev/null
until_ok 60 "both logs are there, and nothing is wrong any more" state '.honeypot.status == "connected" and .honeypot.error == ""'

# An attacker: a login that Cowrie lets in, then a command with HTML in it. The password is typed by ssh itself, through SSH_ASKPASS.
visit() { docker exec -e DISPLAY=x -e SSH_ASKPASS=/tmp/word -e SSH_ASKPASS_REQUIRE=force "$p-sshd" sh -c "printf '#!/bin/sh\necho admin\n' > /tmp/word; chmod +x /tmp/word; ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 root@$p-cowrie 'echo \"<b>x</b>\"; uname -a'"; page '.commands > 0'; }
until_ok 60 "a login and a command typed in Cowrie are on the page" visit
page '.typed[0].command | contains("<b>x</b>")' >/dev/null || fail "the command is not as it was typed: $(page .typed)"
page '.usernames[0].value == "root" and .passwords[0].value == "admin"' >/dev/null || fail "wrong login: $(page .usernames) $(page .passwords)"
docker exec "$p-sshd" curl -sS -o /dev/null -d "username=boss&password=$word" "http://$p-canary:8080/index.html" || true
until_ok 30 "a login on OpenCanary's fake website is there too" page "[.tried[] | select(.username == \"boss\" and .password == \"$word\" and .port == 8080)] | length > 0"

# The key can only read the logs, whatever is asked of it. The app's own copy of it is encrypted, so this looks at what the server allows.
docker exec "$p-sshd" grep -q '^restrict,command="tail -q -n +1 -F /logs/cowrie.json /logs/opencanary.json" ssh-ed25519 ' /root/.ssh/authorized_keys || fail "the line doesn't limit the key"
before="$(page .visits)"
docker restart -t 2 "$p-sshd" >/dev/null
until_ok 60 "it connects again after the honeypot was away" again '.honeypot.status == "connected"'
sleep 3
[ "$(page .visits)" = "$before" ] || fail "reading the logs again counted them twice: $before, $(page .visits)"
echo "ok: reading the logs again counts nothing twice"

# The old history: one line that is new, and one that the app has already, in a real Loki behind a real Grafana.
docker run -d --name "$p-loki" --network "$p" -p 127.0.0.1::3100 "$LOKI" >/dev/null
printf 'apiVersion: 1\ndatasources: [{name: Loki, uid: loki, type: loki, access: proxy, url: "http://%s-loki:3100", isDefault: true}]\n' "$p" > "$dir/loki.yaml"; chmod 755 "$dir"; chmod 644 "$dir/loki.yaml"
docker run -d --name "$p-grafana" --network "$p" -e GF_SECURITY_ADMIN_PASSWORD="$grafana_pw" -v "$dir/loki.yaml:/etc/grafana/provisioning/datasources/loki.yaml:ro" "$GRAFANA" >/dev/null
loki="http://127.0.0.1:$(docker port "$p-loki" 3100 | head -1 | cut -d: -f2)"
until_ok 120 "Loki is ready" curl -fsS "$loki/ready"
old="$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%S.000000Z)" at="$(date -d '3 days ago' +%s)000000000" now="$(date +%s)000000000"
jq -cn --arg t "$old" --arg word "$word" '{session: "x", src_ip: "198.51.100.9", dst_port: 22, username: "olduser", password: $word, eventid: "cowrie.login.failed", timestamp: $t}' > "$dir/old"
docker exec "$p-sshd" grep -m1 cowrie.session.connect /logs/cowrie.json > "$dir/known"
jq -n --arg at "$at" --arg now "$now" --rawfile old "$dir/old" --rawfile known "$dir/known" '{streams: [{stream: {job: "cowrie"}, values: [
  [$at, ($old | rtrimstr("\n")), {attacker: "198.51.100.9", country: "The Netherlands"}], [$now, ($known | rtrimstr("\n")), {attacker: "172.18.0.1"}]]}]}' | curl -fsS -H 'Content-Type: application/json' -d @- "$loki/loki/api/v1/push"
visits="$(page .visits 0)"
# Loki answers for lines this old only after it has written them away, which takes it up to a minute.
written() { curl -fsS -G "$loki/loki/api/v1/query_range" --data-urlencode 'query={job="cowrie"}' -d "start=$at" -d "end=$((at + 1000000000))" | grep -q olduser; }
until_ok 120 "Loki has the old line" written
copy() { api /api/honeypot/import "{\"url\":\"http://$p-grafana:3000\",\"user\":\"admin\",\"password\":\"$1\"}"; }
until_ok 90 "Grafana lets the app at Loki" copy "$grafana_pw"
until_ok 60 "the history is copied" state '.honeypot.history.busy == false and .honeypot.history.finished > 0 and .honeypot.history.added == 1'
page '[.countries[] | select(.country == "NL")] | length == 0' 0 >/dev/null || fail "a login without a visit is on the map"
page "[.tried[] | select(.username == \"olduser\" and .password == \"$word\")] | length == 1" 0 >/dev/null || fail "the old login is not there: $(page .tried 0)"
[ "$(page .visits 0)" = "$visits" ] || fail "a visit the app had already was counted twice"
api /api/overview '{"hours":0}' | jq -e '[.countries[] | select(.country == "NL" and .n == 1)] | length == 1' >/dev/null || fail "the Overview doesn't know where the old visitor was"
echo "ok: old events are there once, with their country"
copy wrong >/dev/null 2>&1 && fail "a wrong Grafana password was accepted"
echo "All checks passed."
