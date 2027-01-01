# Alerts

The **Alerts** page shows everything your CrowdSec engines caught, whether or not it led to a ban. The Decisions page only shows who is blocked right now.

- Choose a period, an engine, or search for an address, country, network or attack. *By address* makes one row of everything an address did.
- *Save this search* keeps what you typed under *Saved searches*, in that browser only. The Decisions page has its own.
- *Export* saves the rows you see as CSV or JSON. At most 50,000 alerts go in one file.
- Choose what an attacker did to get the log lines behind an alert from the engine. From there you can block or unblock the address, or [ask CrowdSec](Blocking#ask-crowdsec-about-an-address) what others reported about it.

NotToday reads new alerts once a minute and keeps them for 400 days. The first time, it reads every alert the engine still has. An engine keeps its own alerts, and with them the details, for 7 days unless you changed that, so older alerts have no log lines.

CrowdSec's community block list is left out.

## Statistics

The **Statistics** page shows the same alerts as charts. The first one counts them per hour, day or month. Point at a column to see its number, or choose *Show the numbers* for all of them. The others show the most common attacks, countries, addresses and engines. Choose one to see only its alerts.

## Delete an alert

*Delete this alert* is in its details, and *Delete these alerts* is in the details of an address, for everything it did. This also deletes them on the engine, and CrowdSec lifts the bans that came from them. It can't be undone.

CrowdSec only lets addresses it trusts delete alerts. If NotToday says so, add its address, as the engine sees it, to `config.yaml` on the engine and restart CrowdSec:

```yaml
api:
  server:
    trusted_ips:
      - 127.0.0.1
      - ::1
      - 192.0.2.5 # NotToday
```

## Allowlists

An engine never bans an address on one of its own allowlists. NotToday shows those lists on **Never block**, under *Settings → Blocking*, and reads them once a minute.

Tick *Never block these on any server* to let the addresses through on every server, not only on that engine. This is off at first. Only tick a list on an engine you trust: whoever controls the engine can add addresses to it, and a honeypot is meant to be attacked. Networks bigger than /8 (or /16 for IPv6) are ignored.

CrowdSec only lets you change an allowlist on the engine itself:

```bash
cscli allowlists create friends -d "Never ban these"
cscli allowlists add friends 203.0.113.7
```
