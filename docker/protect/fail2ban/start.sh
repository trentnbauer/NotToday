#!/bin/sh
# Starts fail2ban for NotTonight. NotTonight puts this folder in the shared volume each time it starts, so it is always the version that fits.
set -eu
d=/protection/config
cp "$d/filter.conf" /etc/fail2ban/filter.d/nottonight.conf
cp "$d/action.py" /etc/fail2ban/action.d/nottonight.py
printf '' > /etc/fail2ban/jail.d/nottonight.conf 2>/dev/null || mkdir -p /etc/fail2ban/jail.d
cp "$d/jail.conf" /etc/fail2ban/jail.d/nottonight.conf
mkdir -p /protection/bans /run/fail2ban
rm -f /protection/bans/* # fail2ban remembers its bans and writes them again
# Tells NotTonight that fail2ban is running, and lifts the bans it asks for.
( while sleep 2; do
    fail2ban-client ping >/dev/null 2>&1 || continue
    touch /protection/alive
    for f in /protection/unban/*; do
      [ -e "$f" ] || continue
      ip="${f##*/}"
      case "$ip" in *[!0-9a-f.:]*) ;; *) fail2ban-client unban "$ip" >/dev/null ;; esac
      rm -f "$f"
    done
  done ) &
exec fail2ban-server -f -x --logtarget STDOUT start
