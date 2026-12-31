# Protection

NotTonight can block people on all your servers, so its own sign-in is worth guarding. This page is about NotTonight itself. For your other servers, see [Blocking](Blocking).

## Always on

- **A limit on requests.** One address may make 300 requests a minute. Change it under *Settings → Protection*, or with `RATE_LIMIT`.
- **A pause after wrong passwords.** After several wrong tries, an address has to wait 15 minutes.

## Banning who keeps trying

Add one of these next to NotTonight. Use one, not both.

| | CrowdSec | fail2ban |
|---|---|---|
| File | `compose.crowdsec.yaml` | `compose.fail2ban.yaml` |
| Its bans | Show on the Blocked page, and can be shared with your other servers | Only keep people out of NotTonight |
| Memory | More: it is a whole engine | Little |

Pick CrowdSec unless you're short on memory. Download the file next to `compose.yaml`:

```bash
curl -O https://raw.githubusercontent.com/trentnbauer/NotTonight/main/compose.crowdsec.yaml
```

Then add this line to `.env`, so every `docker compose` command uses both files:

```
COMPOSE_FILE=compose.yaml:compose.crowdsec.yaml
```

And start it with `docker compose up -d`. There is nothing else to set up: the engine makes its own login for NotTonight. After a minute, *Settings → Protection* says **CrowdSec is watching**.

With CrowdSec, an engine called **NotTonight** appears on the Sharing page. Draw a line from it to your servers if they should block those addresses too.

## What gets an address banned

For 4 hours:

- more than five wrong sign-ins in a short time;
- asking for three files that attackers look for, such as `/.env` or `/wp-login.php`;
- making three times more requests than the limit.

Someone who is banned sees one line of text and no sign-in page.

*Also keep everyone out that NotTonight blocks elsewhere* does the same for addresses that your other engines banned. Be careful with it: if you set off your own honeypot, you can't sign in from there until the ban ends.

## Who is never kept out

- Home and private addresses.
- Addresses on the never-block list.
- Browsers that are signed in.
- Your other servers and apps, which come with their own key.

If NotTonight sits behind a reverse proxy, set `TRUST_PROXY=true`. Without it every visitor seems to come from the proxy's address, so nobody is ever banned.

## Locked out?

Set `PROTECTION_DISABLE=true` in `.env` and run `docker compose up -d`. That switches the limit and the bans off. Or sign in from home, where you are never blocked, and unblock the address.

## Is it working?

*Settings → Protection* shows the last bad visit, how many addresses are kept out now, and what is wrong if something is. If the engine or fail2ban stops, there is a warning on the Blocked page and by [email](Email). NotTonight itself keeps working.

Both are tested on every change with the real CrowdSec and the real fail2ban.
