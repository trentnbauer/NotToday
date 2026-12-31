#!/bin/bash
# Starts CrowdSec for NotTonight. NotTonight puts this folder in the shared volume each time it starts, so it is always the version that fits.
set -e
d=/protection/config
mkdir -p /etc/crowdsec/acquis.d /etc/crowdsec/parsers/s00-raw /etc/crowdsec/parsers/s01-parse /etc/crowdsec/scenarios
cp "$d/acquis.yaml" /etc/crowdsec/acquis.d/nottonight.yaml
cp "$d/raw.yaml" /etc/crowdsec/parsers/s00-raw/nottonight.yaml
cp "$d/parser.yaml" /etc/crowdsec/parsers/s01-parse/nottonight.yaml
cp "$d/scenarios.yaml" /etc/crowdsec/scenarios/nottonight.yaml
# NotTonight's login on this engine, and its key for the web firewall. Both are made once and only NotTonight can read them.
for f in machine bouncer; do
  [ -s "/protection/$f" ] && continue
  ( umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "/protection/$f.new" )
  chown "$(stat -c %u:%g /protection/auth.log)" "/protection/$f.new"; mv "/protection/$f.new" "/protection/$f"
done
( set +e
  until cscli lapi status >/dev/null 2>&1; do sleep 2; done
  cscli machines add nottonight --password "$(cat /protection/machine)" --force -f /dev/null >/dev/null && echo "NotTonight can sign in to this engine"
  cscli bouncers delete nottonight >/dev/null 2>&1; cscli bouncers add nottonight -k "$(cat /protection/bouncer)" >/dev/null
  # The web firewall (AppSec). Its rules come from the CrowdSec Hub, so it is added once they are here, and new ones are fetched every day.
  # Without the Hub the engine still bans who guesses or probes. A signal that comes before the engine reads the log would stop it.
  rules=crowdsecurity/appsec-virtual-patching
  state() { find /etc/crowdsec/hub /etc/crowdsec/acquis.d -type f ! -name .index.json -exec md5sum {} + | sort | md5sum; }
  until ls -l /proc/1/fd 2>/dev/null | grep -q auth.log; do sleep 2; done
  while sleep 5; do
    was="$(state)"
    if { cscli hub update && cscli collections install "$rules" && cscli collections upgrade "$rules"; } >/tmp/hub.log 2>&1; then
      cp "$d/appsec.yaml" /etc/crowdsec/acquis.d/nottonight-appsec.yaml
      [ "$was" = "$(state)" ] || { echo "The web firewall has new rules"; kill -HUP 1; }
      sleep 86400
    else echo "The rules of the web firewall can't be fetched, trying again in 10 minutes: $(tail -n 1 /tmp/hub.log)"; sleep 600; fi
  done ) &
exec /bin/bash /docker_start.sh
