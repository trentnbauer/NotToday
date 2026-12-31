#!/bin/sh
# The Linux module: asks NotTonight for this server's block list and enforces it with the server's own firewall (nftables).
# Everything lives in one table, "inet nottonight", which is removed when this stops.
set -u
: "${NOTTONIGHT_URL:?set NOTTONIGHT_URL in .env}" "${NOTTONIGHT_KEY:?set NOTTONIGHT_KEY in .env}"
KEEP=14400   # seconds the last list stays when NotTonight can't be reached
dir=$(mktemp -d); touch "$dir/current"
umask 077
printf 'header = "Authorization: Bearer %s"\n' "$NOTTONIGHT_KEY" > "$dir/auth"   # a file, so the key isn't in the process list
mode='' last_ok=$(date +%s) stopped=0 problem='' loaded=no traffic=off counted=0 lands='' refused='' loaded_lands=''
touch "$dir/seen" "$dir/lands"

say() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }
# Says a problem once, not every ten seconds.
problem() { [ "$problem" = "$1" ] || say "$1"; problem=$1; }
clear_rules() { nft delete table inet nottonight 2>/dev/null; loaded=no; }
finish() { clear_rules; say "Stopped. All blocks are lifted."; exit 0; }
trap finish TERM INT

# Puts the answer's HTTP code in $code. In the background, so a stop is handled at once: Docker kills this after 10 seconds, and then the blocks would stay.
ask() { curl -sS --max-time 15 -K "$dir/auth" -w '%{http_code}' "$@" >"$dir/code" 2>"$dir/error" & wait $!; code=$(cat "$dir/code"); }
# Adds what the firewall has counted since last time to $stopped, and sets its counter back to 0.
count() {
  [ "$loaded" = yes ] || return 0
  n=$(nft reset counter inet nottonight stopped 2>/dev/null | sed -n 's/.*packets \([0-9]*\).*/\1/p')
  stopped=$((stopped + ${n:-0}))
}
# With visitor counting on: adds what every address did since last time to the "seen" file, as "address let-through stopped".
# shortcut: a visit between reading a set and emptying it isn't counted. Read and empty in one step once every nft in use can.
collect() {
  [ "$loaded" = yes ] && [ "$traffic" = on ] || return 0
  for s in pass4 pass6 stop4 stop6; do
    nft list set inet nottonight "$s" 2>/dev/null | grep -oE '[0-9a-f.:]+ counter packets [0-9]+' | sed "s/^/${s%?} /"
    nft flush set inet nottonight "$s" 2>/dev/null
  done | awk '$1 == "pass" { p[$2] += $5; next } $1 == "stop" { s[$2] += $5; next } { p[$1] += $2; s[$1] += $3 }
    END { for (a in p) print a, p[a], s[a] + 0; for (a in s) if (!(a in p)) print a, 0, s[a] }' "$dir/seen" - | sort -k2,2nr | head -5000 > "$dir/seen.new"
  mv "$dir/seen.new" "$dir/seen"
}
# Tells NotTonight once a minute who was seen. What doesn't arrive is sent with the next.
send_seen() {
  collect; counted=$now
  [ -s "$dir/seen" ] || return 0
  awk 'BEGIN { printf "{\"visitors\":[" } { printf "%s[\"%s\",%d,%d]", (NR > 1 ? "," : ""), $1, $2, $3 } END { print "]}" }' "$dir/seen" > "$dir/seen.json"
  ask -o /dev/null -H 'Content-Type: application/json' -d "@$dir/seen.json" "$NOTTONIGHT_URL/api/v1/traffic"
  [ "$code" = 200 ] && : > "$dir/seen"
}
entries_ok() { ! grep -qvE '^[0-9a-f:.]+(/[0-9]+)?$' "$1"; }
# The networks of the countries this server blocks. They are thousands, so they are only fetched when NotTonight gives their list another name.
# When that fails, the last ones stay, and it is tried again with the next round.
fetch_lands() { # the list's name, or nothing when no country is blocked
  [ -n "$1" ] || refused=''
  if [ "$1" = "$lands" ] || { [ -n "$1" ] && [ "$1" = "$refused" ]; }; then return; fi
  : > "$dir/lands.new"
  if [ -n "$1" ]; then
    ask -o "$dir/lands.new" "$NOTTONIGHT_URL/api/v1/countries"
    if [ "$code" != 200 ] || ! entries_ok "$dir/lands.new"; then return; fi
  fi
  mv "$dir/lands.new" "$dir/lands"; lands=$1 refused=''
}
set_of() { # name, type, file
  printf 'set %s { type %s; flags interval; auto-merge;' "$1" "$2"
  [ -s "$3" ] && printf ' elements = { %s }' "$(paste -sd, "$3")"
  echo ' }'
}
# Loads a whole new table in one step, so there is never a moment without rules, and a bad list changes nothing.
load() { # list, mode, traffic
  grep -v : "$1" > "$dir/4"; grep : "$1" > "$dir/6"
  grep -v : "$dir/lands" > "$dir/land4"; grep : "$dir/lands" > "$dir/land6"
  drop=''; [ "$2" = live ] && drop=drop
  [ "$3" = on ] || : > "$dir/seen"
  sets='' stop4='' stop6='' pass4='' pass6=''
  if [ "$3" = on ]; then
    for v in 4 6; do sets="$sets set pass$v { type ipv${v}_addr; size 65535; flags dynamic; }; set stop$v { type ipv${v}_addr; size 65535; flags dynamic; };"; done
    pass4='ct state new update @pass4 { ip saddr counter }' pass6='ct state new update @pass6 { ip6 saddr counter }'
    # In test mode everyone is let through, so nobody counts as stopped.
    if [ "$2" = live ]; then stop4='ct state new update @stop4 { ip saddr counter }' stop6='ct state new update @stop6 { ip6 saddr counter }'; fi
  fi
  {
    echo 'table inet nottonight {}'
    echo 'delete table inet nottonight'
    echo 'table inet nottonight {'
    set_of block4 ipv4_addr "$dir/4"
    set_of block6 ipv6_addr "$dir/6"
    set_of land4 ipv4_addr "$dir/land4"
    set_of land6 ipv6_addr "$dir/land6"
    # prerouting sees traffic for this server and for its containers alike: published Docker ports skip the input chain.
    cat <<EOF
      counter stopped {}
      $sets
      chain listed {
        ct state new counter name stopped
        $stop4
        $stop6
        $drop
        $pass4
        $pass6
      }
      chain block {
        type filter hook prerouting priority mangle; policy accept;
        iif lo accept
        ct direction reply accept comment "answers to connections this server made itself"
        ct state related accept
        ip saddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept
        ip6 saddr { ::/127, fc00::/7, fe80::/10 } accept
        ip saddr @block4 goto listed
        ip6 saddr @block6 goto listed
        ip saddr @land4 goto listed
        ip6 saddr @land6 goto listed
        $pass4
        $pass6
      }
    }
EOF
  } > "$dir/rules"
  count; collect
  nft -f "$dir/rules" 2>"$dir/error"
}
# Thousands of networks can be more than this firewall takes. Then the list still has to get in, without them.
load_without_lands() {
  [ -s "$dir/lands" ] || return 1
  mv "$dir/lands" "$dir/lands.old"; : > "$dir/lands"
  if load "$@"; then refused=$lands lands=''; else mv "$dir/lands.old" "$dir/lands"; return 1; fi
}

say "Started. Asking $NOTTONIGHT_URL for this server's list every 10 seconds."
while :; do
  touch /tmp/alive   # for the health check
  ask -D "$dir/headers" -o "$dir/body" "$NOTTONIGHT_URL/api/v1/blocklist"
  now=$(date +%s)
  if [ "$code" = 200 ]; then
    last_ok=$now
    new_mode=$(tr -d '\r' < "$dir/headers" | sed -n 's/^[Xx]-[Mm]ode: *//p' | tail -1)
    new_traffic=$(tr -d '\r' < "$dir/headers" | grep -qi '^x-traffic: *on$' && echo on || echo off)
    if { [ "$new_mode" != live ] && [ "$new_mode" != test ]; } || ! entries_ok "$dir/body"; then
      problem "What answered at $NOTTONIGHT_URL is not a NotTonight list, so nothing was changed."
    elif fetch_lands "$(tr -d '\r' < "$dir/headers" | sed -n 's/^[Xx]-[Cc]ountries: *//p' | tail -1)"; [ "$loaded" = yes ] && [ "$new_mode$new_traffic$lands" = "$mode$traffic$loaded_lands" ] && cmp -s "$dir/body" "$dir/current"; then
      problem=''
    elif load "$dir/body" "$new_mode" "$new_traffic" || load_without_lands "$dir/body" "$new_mode" "$new_traffic"; then
      cp "$dir/body" "$dir/current"; mode=$new_mode traffic=$new_traffic loaded=yes loaded_lands=$lands problem=''
      if [ "$mode" = live ]; then say "Blocking $(wc -l < "$dir/current") addresses and networks."; else say "Test mode: $(wc -l < "$dir/current") on the list, nobody is blocked."; fi
      [ -s "$dir/lands" ] && say "Countries: $(wc -l < "$dir/lands") networks."
      [ -n "$refused" ] && say "The firewall refused the countries' networks, so only the list is used."
    else
      problem "The firewall refused the new list, so the old one stays: $(head -c 300 "$dir/error")"
    fi
    count
    if [ "$loaded" = yes ]; then
      sent=$stopped
      ask -o /dev/null -H 'Content-Type: application/json' -d "{\"applied\":$(wc -l < "$dir/current"),\"stopped\":$sent,\"countries\":$(wc -l < "$dir/lands"),\"problem\":\"${refused:+The server’s firewall refused the networks of the countries, so only its list is blocked.}\"}" "$NOTTONIGHT_URL/api/v1/status"
      [ "$code" = 200 ] && stopped=$((stopped - sent))
      [ "$traffic" = on ] && [ $((now - counted)) -ge 60 ] && send_seen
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
