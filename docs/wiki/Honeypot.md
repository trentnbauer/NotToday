# Honeypot

A honeypot is a fake server that only attackers visit. NotTonight reads its logs and shows what they do: where they come from, the logins they try, and the commands they type. The *Honeypot* page has the details, and the *Overview* shows the most typed commands next to who is blocked.

It understands the JSON logs of [Cowrie](https://github.com/cowrie/cowrie) (`cowrie.json`) and [OpenCanary](https://github.com/thinkst/opencanary) (`opencanary.json`), in one folder. The [ComposeFiles](https://github.com/trentnbauer/ComposeFiles) honeypot makes both.

**Everything on these pages was typed by attackers.** NotTonight only ever shows it as text. Never run a command from it, and never open a link in it.

## Connect it

NotTonight connects to the honeypot over SSH, and the honeypot never connects back. So don't open a port towards NotTonight.

1. Under *Settings → Honeypot*, fill in the login and address, such as `root@192.0.2.10`, or `root@192.0.2.10:2222` for another port. The folder is already right for the ComposeFiles honeypot when its stack is called `honeypot`.
2. Copy the line shown there to the end of `~/.ssh/authorized_keys` for that login, on the honeypot.
3. Choose *Try again*. The page says *Connected*.

The line lets NotTonight's key read the two logs and nothing else. To also limit where the key works from, put `from="192.0.2.20",` in front of it, with the address the honeypot sees NotTonight come from.

The first time, NotTonight remembers the honeypot's host key and refuses another one after that. If you install the honeypot again, choose *Trust it again*.

## Copy the old history

If Grafana and Loki have shown your honeypot until now, copy what they have before you switch them off: *Settings → Honeypot → Copy the old history*. Give the address of Grafana and a login that is an admin there, or the address of Loki itself. Use the address on your own network, because a sign-in page in front of it stops NotTonight. The login is not saved.

It copies up to three years. Doing it again, or while the logs are read as well, adds nothing twice.

## Report attackers

[AbuseIPDB](https://www.abuseipdb.com/) is a public database of bad addresses that others use to block them. NotTonight can report who attacks your honeypot. This is off until you switch it on.

1. Add your own public addresses to the *Never block* page.
2. Make a key in [your AbuseIPDB account](https://www.abuseipdb.com/account/api).
3. Under *Settings → Honeypot → Report attackers*, save the key and tick *Report attackers, in public*.

What is reported:

- Only who tried a login or typed a command. Who only opened the fake website or scanned a port is not, because that can be a search engine or a faked address.
- Only what happens after you switch it on, from the logs NotTonight reads over SSH.
- Each address an hour after it began, and at most once a day. So you have an hour to unblock yourself after a test.
- The address, the service (such as SSH), how many logins and commands were tried, and the first and last time. Never the usernames, passwords or commands, and nothing about your honeypot. AbuseIPDB shows the name of your account with it.

Never reported: home and private addresses, the never-block list, addresses you ever unblocked, and addresses someone is signed in to NotTonight from.

A free account can send 1,000 reports a day. When that is used up, NotTonight waits until the next day. Reported someone by mistake? Remove the report in your AbuseIPDB account.

Switch it off if the honeypot was really broken into: whoever controls it can write any address in its logs.

**This has not been tried with a real key yet.** It is written from AbuseIPDB's documentation and tested against a pretend one.

## Good to know

- Countries come from your CrowdSec engines, which look up every address they ban, and from the old history. An address no engine banned is counted as an unknown place.
- The dot is in the middle of the country, not where the attacker is.
- It keeps the latest million events. The oldest go first.
- MySQL logins show only the username, because MySQL never sends the password itself.
- Backups hold this history. NotTonight's SSH key is not in them: after moving to a new server without the old data, add the new line to the honeypot.
