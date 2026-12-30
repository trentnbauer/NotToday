#!/bin/sh
# The Linux module: asks NotTonight for this server's block list and enforces it with the server's own firewall (nftables).
# Everything lives in one table, "inet nottonight", which is removed when this stops.
set -u
: "${NOTTONIGHT_URL:?set NOTTONIGHT_URL in .env}" "${NOTTONIGHT_KEY:?set NOTTONIGHT_KEY in .env}"
KEEP=14400   # seconds the last list stays when NotTonight can't be reached
dir=$(mktemp -d); touch "$dir/current"
umask 077
printf 'header = "Authorization: Bearer %s"\n' "$NOTTONIGHT_KEY" > "$dir/auth"   # a file, so the key isn't in the process list
mode='' last_ok=$(date +%s) stopped=0 problem='' loaded=no

say() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }
# Says a problem once, not every ten seconds.
problem() { [ "$problem" = "$1" ] || say "$1"; problem=$1; }
clear_rules() { nft delete table inet nottonight 2>/dev/null; loaded=no; }
finish() { clear_rules; say "Stopped. All blocks are lifted."; exit 0; }
trap finish TERM INT

ask() { curl -sS --max-time 15 -K "$dir/auth" "$@" 2>"$dir/error"; }
# Adds what the firewall has counted since last time to $stopped, and sets its counter back to 0.
count() {
  [ "$loaded" = yes ] || return 0
  n=$(nft reset counter inet nottonight stopped 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p')
  stopped=$((stopped + ${n:-0}))
}
set_of() { # name, type, file
  printf 'set %s { type %s; flags interval; auto-merge;' "$1" "$2"
  [ -s "$3" ] && printf ' elements = { %s }' "$(paste -sd, "$3")"
  echo ' }'
}
# Loads a whole new table in one step, so there is never a moment without rules, and a bad list changes nothing.
load() { # list, mode
  grep -v : "$1" > "$dir/4"; grep : "$1" > "$dir/6"
  drop4='' drop6=''
  if [ "$2" = live ]; then drop4='ip saddr @block4 drop' drop6='ip6 saddr @block6 drop'; fi
  {
    echo 'table inet nottonight {}'
    echo 'delete table inet nottonight'
    echo 'table inet nottonight {'
    set_of block4 ipv4_addr "$dir/4"
    set_of block6 ipv6_addr "$dir/6"
    # prerouting sees traffic for this server and for its containers alike: published Docker ports skip the input chain.
    cat <<EOF
      counter stopped {}
      chain block {
        type filter hook prerouting priority mangle; policy accept;
        iif lo accept
        ct direction reply accept comment "answers to connections this server made itself"
        ct state related accept
        ip saddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept
        ip6 saddr { ::/127, fc00::/7, fe80::/10 } accept
        ip saddr @block4 ct state new counter name stopped
        ip6 saddr @block6 ct state new counter name stopped
        $drop4
        $drop6
      }
    }
EOF
  } > "$dir/rules"
  count
  nft -f "$dir/rules" 2>"$dir/error"
}

say "Started. Asking $NOTTONIGHT_URL for this server's list every 10 seconds."
while :; do
  touch /tmp/alive   # for the health check
  code=$(ask -D "$dir/headers" -o "$dir/body" -w '%{http_code}' "$NOTTONIGHT_URL/api/v1/blocklist")
  now=$(date +%s)
  if [ "$code" = 200 ]; then
    last_ok=$now
    new_mode=$(tr -d '\r' < "$dir/headers" | sed -n 's/^[Xx]-[Mm]ode: *//p' | tail -1)
    if { [ "$new_mode" != live ] && [ "$new_mode" != test ]; } || grep -qvE '^[0-9a-f:.]+(/[0-9]+)?$' "$dir/body"; then
      problem "What answered at $NOTTONIGHT_URL is not a NotTonight list, so nothing was changed."
    elif [ "$loaded" = yes ] && [ "$new_mode" = "$mode" ] && cmp -s "$dir/body" "$dir/current"; then
      problem=''
    elif load "$dir/body" "$new_mode"; then
      cp "$dir/body" "$dir/current"; mode=$new_mode loaded=yes problem=''
      if [ "$mode" = live ]; then say "Blocking $(wc -l < "$dir/current") addresses and networks."; else say "Test mode: $(wc -l < "$dir/current") on the list, nobody is blocked."; fi
    else
      problem "The firewall refused the new list, so the old one stays: $(head -c 300 "$dir/error")"
    fi
    count
    if [ "$loaded" = yes ]; then
      sent=$stopped
      [ "$(ask -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"applied\":$(wc -l < "$dir/current"),\"stopped\":$sent}" "$NOTTONIGHT_URL/api/v1/status")" = 200 ] && stopped=$((stopped - sent))
    fi
  elif [ "$code" = 401 ]; then
    clear_rules
    problem "NotTonight doesn't know this key: the server was removed there, or NOTTONIGHT_KEY is wrong. All blocks are lifted."
  else
    problem "Can't reach NotTonight (HTTP $code $(head -c 200 "$dir/error")). Keeping the last list for up to 4 hours."
    if [ "$loaded" = yes ] && [ $((now - last_ok)) -gt "$KEEP" ]; then
      clear_rules
      say "No contact with NotTonight for 4 hours. All blocks are lifted."
    fi
  fi
  sleep 10 & wait $!   # so a stop is handled at once
done
