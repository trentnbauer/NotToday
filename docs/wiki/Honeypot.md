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

## Good to know

- Countries come from your CrowdSec engines, which look up every address they ban, and from the old history. An address no engine banned is counted as an unknown place.
- The dot is in the middle of the country, not where the attacker is.
- It keeps the latest million events. The oldest go first.
- MySQL logins show only the username, because MySQL never sends the password itself.
- Backups hold this history. NotTonight's SSH key is not in them: after moving to a new server without the old data, add the new line to the honeypot.
