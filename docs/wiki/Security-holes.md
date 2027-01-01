# Security holes

A known security hole has a CVE number. When an attacker tries to use one, NotToday says which: *Tried a known security hole (NemesIIS, CVE-2026-142748)*. You see it on the Overview, the Decisions page, the Alerts page and in the details of a blocked address.

This is about attacks on you, and about what attackers use. It doesn't look at your own servers, so it can't see which updates they miss.

## Software you run

Press **Add software** on the Vulnerabilities page and name the products you run. NotToday warns you when:

- attackers start using a vulnerability in one of them, which means that CISA put it on its list. A hole that was listed up to 30 days before you added the software counts too;
- someone tries such a hole on you, however old it is.

The warning is on the Overview and the Decisions page, and goes out by [email](Email) and to your [phone](Phone-alerts) if you set those up. It stays until you press **I've checked this** next to the hole.

**A match is a reason to look, not proof.** Only names are compared. The lists don't say which versions are at risk in a way NotToday can use, and it doesn't know yours. Open the CVE number to see which versions have the hole, and compare.

**No warning is no proof either.** A product can be on CISA's list under another name, and holes that nobody is known to use aren't on it. The number next to each product shows how many holes fit its name:

- pick a name from the suggestions, or use a short one: *WordPress* also finds its plugins, *WordPress Core* doesn't;
- leave the version out;
- *No known vulnerability has this name* is normal for software that was never on the list.

**The list is private.** It tells an attacker what to try. It is only shown to people who are signed in, it is never sent anywhere, and warnings by email, on your phone and in the container's log don't name the software. It is in NotToday's [backups](Backups) and in the History page, so keep those private too.

## The list

The Overview shows the holes that were tried most in the period you choose there. Choose one to see it on the Vulnerabilities page. The Overview never says which of them are in software you run.

The **Vulnerabilities** page has every hole that is known to be used by attackers, whether CrowdSec has a rule that spots it, and whether it was tried on you. NotToday reads it again every day, from two places on GitHub:

- [CISA's list of known exploited vulnerabilities](https://github.com/cisagov/kev-data), for the names;
- [CrowdSec's Hub](https://github.com/crowdsecurity/hub), for the rules.

A CVE number alone doesn't say what an attack looks like. So a hole says *No rule yet* until CrowdSec publishes a rule for it.

## Where the rules run

The rules run in your CrowdSec engines, because they see your websites' logs. NotToday can't see which rules an engine has. There are two kinds:

- **In logs.** For websites, install the collection once on the engine that reads their logs: `cscli collections install crowdsecurity/base-http-scenarios`
- **With the web firewall (AppSec).** These look at each request before your website gets it, so your website or its web server has to ask CrowdSec. See [Web firewall](Web-firewall).

New rules arrive when the engine updates its Hub files. CrowdSec's Linux packages do that every day. In Docker, run this now and then, or from a daily task:

```bash
docker exec crowdsec sh -c "cscli hub update && cscli hub upgrade"
docker restart crowdsec
```

## NemesIIS

NemesIIS (CVE-2026-142748) lets anyone take over a Windows server with IIS and ASP.NET that misses Microsoft's December 2026 updates. Servers without IIS are not at risk, but they get the same requests from people who try every address.

CrowdSec's own rule needs the web firewall. If you don't use that, this rule finds the attempts in your website's logs and bans who made them. Save it on the engine as `/etc/crowdsec/scenarios/nemesiis.yaml` and restart CrowdSec:

```yaml
type: trigger
name: nottoday/nemesiis-CVE-2026-142748
description: Tried NemesIIS (CVE-2026-142748)
filter: |
  evt.Meta.service == 'http' && evt.Meta.log_type in ['http_access-log', 'http_error-log'] &&
  PathUnescape(evt.Meta.http_path) matches `(?i)(?:["\x{201c}\x{201d}\x{ff02}]|%u(?:201[cd]|ff02)|\\xe2\\x80\\x9[cd])[^,)]{0,20},[^)]{1,40}\)[^\r\n\x{85}\x{2028}\x{2029}]{0,200}?(?:[\r\n\x{85}\x{2028}\x{2029}]|%u202[89]|\\xe2\\x80\\xa[89])`
groupby: evt.Meta.source_ip
blackhole: 1m
labels:
  service: http
  confidence: 3
  spoofable: 0
  classification: [cve.CVE-2026-142748, attack.T1190]
  behavior: "http:exploit"
  label: NemesIIS
  remediation: true
```

An alert means someone tried. It doesn't mean they got in. The fix is always the update: neither rule replaces it.

NotToday also recognises NemesIIS in the log lines of any other alert, such as a visit to the honeypot.
