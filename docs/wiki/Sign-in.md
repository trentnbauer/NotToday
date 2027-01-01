# Signing in

Everyone with an account can see and change everything, so only add people you trust with that. To only let people look, see [Looking without signing in](#looking-without-signing-in).

## Start

1. Sign in with `APP_PASSWORD` from `.env`.
2. Under *Settings → People*, add yourself. You get a link: open it and choose a password.
3. Under *Settings → Your account*, add an authenticator app or a passkey.
4. Then you can empty `APP_PASSWORD` and restart. While it is set, it lets anyone who knows it in. Changing it signs out everyone who used the old one.

## Ways to sign in

- **Email and password.** 12 characters or more.
- **Passkey.** A fingerprint, face or PIN on your device. It counts as both steps. Browsers only allow this over https, or on the same machine, and a passkey only works at the address you made it at.
- **A provider:** Google, GitHub, Microsoft Entra, or any OpenID Connect server such as Authentik, Authelia or Keycloak. Add it under *Settings → Signing in*, which shows the redirect address to register. People are matched by email. Someone without an account is refused, unless their address or domain is under *Who may join without being added first*. For Microsoft, use the issuer address of your own directory: with the shared `common` address, anyone could claim to have your email.

- **Cloudflare Access**, when NotToday runs behind its own [Cloudflare tunnel](Cloudflare-tunnel). It counts as both steps.

## Second step

Each person can add an authenticator app and passkeys under *Your account*. The app comes with eight recovery codes, which each work once.

*Second step when signing in → Required for everyone* asks everyone to add one before they can go on. `APP_PASSWORD` stops working then, because one shared password can't have a second step. You can only turn it on once you use a second step yourself.

If someone loses their phone, *Reset second step* under *People* takes it away, once you are sure it is them.

## Looking without signing in

*Settings → Signing in → Let people look around without signing in* opens five pages to anyone who can reach NotToday: Overview, Decisions, Alerts, Statistics and Honeypot. Nobody can change anything there without signing in. It is off until you turn it on.

Visitors don't see:

- settings, keys, accounts, email addresses and the history of who did what;
- your servers, their status, the sharing between them, the countries they block, problems with an engine, and whether blocking is paused or in attack mode. Your engines' names do show, unless a name looks like an address, and so does how many connections were stopped in all, over time;
- the never-block list, your visitors' traffic, and the software you run;
- log lines, what CrowdSec knows about an address, and notes someone typed with a ban;
- anything from your own addresses: home addresses, everything on the never-block list or an engine's allowlist, and wherever someone is signed in from.

**The honeypot.** A password you typed there during a test could be a real one. So usernames, passwords, commands and requests show as `•••` until the same text has come from three different networks. Attackers share their lists, so the common ones do show. Put your public address on the never-block list before you turn this on. Then your own tests are left out altogether. The same goes for the reason of a ban: a page only a few asked the honeypot for shows as *Opened the fake website*.

**Busy visitors.** Counting alerts takes work. When visitors ask for too much of it, they have to wait a minute. Who is signed in, and your servers, are not held up.

**Cloudflare Access.** With [Access in front](Cloudflare-tunnel), people still have to sign in there first, so this changes nothing for visits through the tunnel. To open the pages to everyone, turn Access off under *Settings → Cloudflare tunnel*. The sign-in page is then open to everyone too, so use a second step and Turnstile.

Someone whose address is banned [on NotToday itself](Protection) can't look either.

## Cloudflare Turnstile

Turnstile keeps password-guessing programs off the sign-in page. Make a widget in the Cloudflare dashboard for the address you open NotToday at, then put its two keys under *Settings → Signing in*.

It starts five minutes after NotToday does. If the keys are wrong, restart and sign in within that time. If Cloudflare can't be reached, people are let in without the check.

The same keys can give someone whose address is banned [a check instead of a ban](Protection#a-check-instead-of-a-ban).

## Locked out

Put one of these in `.env`, restart, fix it, then take it out again:

- `EMERGENCY_LOGIN=true` prints a one-time code in the container's log (`docker compose logs app`). Leave the email empty and enter the code as the password within 15 minutes.
- `TURNSTILE_DISABLE=true` switches Turnstile off.
- `AUTH_DISABLE=true` switches signing in off altogether. Anyone who can reach NotToday can then use it. Only the env file, with every secret in it, can't be downloaded.

## Good to know

- After 10 wrong tries, an address waits 15 minutes. Each failed sign-in is on the History page, and in the container's log as `Failed sign-in from <address>`.
- Adding people, making a key for an app, changing settings and changing your second step need a sign-in from the last 15 minutes.
- *Your account* lists where you are signed in, and lets you sign those out.
- Passwords are stored as slow hashes. Client secrets and authenticator keys are encrypted with `APP_SECRET_KEY` and never shown again.

Tested with made-up providers and a software passkey. Turnstile is tested against Cloudflare's own test keys on every change. Google, GitHub and Microsoft themselves are untested.
