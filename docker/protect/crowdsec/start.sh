#!/bin/bash
# Starts CrowdSec for NotTonight. NotTonight puts this folder in the shared volume each time it starts, so it is always the version that fits.
set -e
d=/protection/config
mkdir -p /etc/crowdsec/acquis.d /etc/crowdsec/parsers/s00-raw /etc/crowdsec/parsers/s01-parse /etc/crowdsec/scenarios
cp "$d/acquis.yaml" /etc/crowdsec/acquis.d/nottonight.yaml
cp "$d/raw.yaml" /etc/crowdsec/parsers/s00-raw/nottonight.yaml
cp "$d/parser.yaml" /etc/crowdsec/parsers/s01-parse/nottonight.yaml
cp "$d/scenarios.yaml" /etc/crowdsec/scenarios/nottonight.yaml
# NotTonight's login on this engine. The password is made once and only NotTonight can read it.
f=/protection/machine
if [ ! -s "$f" ]; then
  ( umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$f.new" )
  chown "$(stat -c %u:%g /protection/auth.log)" "$f.new"; mv "$f.new" "$f"
fi
( until cscli lapi status >/dev/null 2>&1; do sleep 2; done
  cscli machines add nottonight --password "$(cat "$f")" --force -f /dev/null >/dev/null && echo "NotTonight can sign in to this engine" ) &
exec /bin/bash /docker_start.sh
