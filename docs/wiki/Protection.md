# Protection

NotToday can block people on all your servers, so its own sign-in is worth guarding. This page is about NotToday itself. For your other servers, see [Blocking](Blocking).

## Always on

- **A limit on requests.** One address may make 300 requests a minute. Change it under *Settings → Blocking → Protection*, or with `RATE_LIMIT`.
- **A pause after wrong passwords.** After several wrong tries, an address has to wait 15 minutes.

## Banning who keeps trying

`compose.yaml` comes with a small CrowdSec engine that does this. There is nothing to set up: it makes its own login for NotToday. A minute after the first start, *Settings → Blocking → Protection* says **CrowdSec is watching**.

It only watches NotToday. To catch attacks on your other servers, [add their engines](Installation#add-your-engines).

**Installed before the engine was included?** Download `compose.yaml` again and run `docker compose up -d`. If you used `compose.crowdsec.yaml`, delete that file and the `COMPOSE_FILE` line in `.env` first. The engine keeps its data.

An engine called **NotToday** appears on the Servers page. Choose it there, then click the servers that should block those addresses too.

## What gets an address banned

For 4 hours, and [longer for who comes back](Blocking#who-comes-back):

- more than five wrong sign-ins in a short time;
- one request that the web firewall knows as an attack;
- asking for three files that attackers look for, such as `/.env` or `/wp-login.php`;
- making three times more requests than the limit.

Someone who is banned sees one line of text and no sign-in page.

*Also keep everyone out that NotToday blocks elsewhere* does the same for addresses that your other engines banned. Be careful with it: if you set off your own honeypot, you can't sign in from there until the ban ends.

## A check instead of a ban

*Let someone who is kept out show they are a person instead*, under *Settings → Blocking → Protection*, puts Cloudflare Turnstile in front of the sign-in page for a banned address. It is off unless you switch it on, and needs [the two Turnstile keys](Sign-in#cloudflare-turnstile).

- Whoever passes gets to the sign-in page and still has to sign in. It lasts 12 hours, for that address and browser, or until the address is banned again. A restart of NotToday asks again.
- If the check can't be done, because Cloudflare can't be reached, a key is missing, or in the first five minutes after a start, the ban stays as it is.
- It counts for every ban that keeps people out of NotToday, also the ones you made by hand.

This is only about NotToday's own pages. For your websites, see [Check for a person instead of blocking](Blocking#check-for-a-person-instead-of-blocking).

## The web firewall

The CrowdSec next to NotToday also checks each request before NotToday answers it. This is CrowdSec's web firewall (AppSec), with its rules for known security holes, [NemesIIS](Security-holes) included. An attack is stopped, and one is enough to get its address banned.

There is nothing to switch on. The rules are downloaded a moment after the engine starts, and new ones every day. *Settings → Blocking → Protection* says **The web firewall checks each request**.

It only sees the address, the method and the headers of requests from people who aren't signed in. Passwords, cookies and sign-in codes are never sent to it. If it doesn't answer, visitors get in as usual and the other checks go on.

It guards NotToday only. For your websites, see [Web firewall](Web-firewall).

## Who is never kept out

- Home and private addresses.
- Addresses on the never-block list.
- Browsers that are signed in.
- Your other servers and apps, which come with their own key.

If NotToday sits behind a reverse proxy, set `TRUST_PROXY=true`. Without it every visitor seems to come from the proxy's address, so nobody is ever banned.

## Locked out?

Set `PROTECTION_DISABLE=true` in `.env` and run `docker compose up -d`. That switches the limit, the web firewall and the bans off. Or sign in from home, where you are never blocked, and unblock the address.

## Is it working?

*Settings → Blocking → Protection* shows the last bad visit, how many attacks the web firewall stopped, how many addresses are kept out now, and what is wrong if something is. If the engine stops, or its web firewall doesn't work for ten minutes, there is a warning on the Decisions page and by [email](Email). NotToday itself keeps working.

It is tested on every change with the real CrowdSec, and the check with Cloudflare's own test keys.
