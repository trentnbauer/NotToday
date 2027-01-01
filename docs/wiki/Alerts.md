# Alerts

The **Alerts** page shows everything your CrowdSec engines caught, whether or not it led to a ban. The Decisions page only shows who is blocked right now.

- Choose a period, an engine, or search for an address, country, network or attack. The charts and the list all follow what you choose.
- The first chart counts alerts per hour, day or month. Point at a column to see its number, or choose *Show the numbers* for all of them.
- The other charts show the most common attacks, countries, addresses and engines. Choose one to see only its alerts.
- *Details* asks the engine for the log lines behind an alert. From there you can block or unblock the address, or [ask CrowdSec](Blocking#ask-crowdsec-about-an-address) what others reported about it.

NotToday reads new alerts once a minute and keeps them for 400 days. The first time, it reads every alert the engine still has. An engine keeps its own alerts, and with them the details, for 7 days unless you changed that, so older alerts have no log lines.

CrowdSec's community block list is left out.

## Allowlists

An engine never bans an address on one of its own allowlists. NotToday shows those lists on **Never block**, under *Settings → Blocking*, and reads them once a minute.

Tick *Never block these on any server* to let the addresses through on every server, not only on that engine. This is off at first. Only tick a list on an engine you trust: whoever controls the engine can add addresses to it, and a honeypot is meant to be attacked. Networks bigger than /8 (or /16 for IPv6) are ignored.

CrowdSec only lets you change an allowlist on the engine itself:

```bash
cscli allowlists create friends -d "Never ban these"
cscli allowlists add friends 203.0.113.7
```
