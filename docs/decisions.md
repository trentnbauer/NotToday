# Decisions

Choices that would be easy to undo by accident, and why they were made. What NotToday is for, and what its owner decided, is in [plan.md](../plan.md).

- **No packages at run time, no build step.** Node 22 has a web server, SQLite, encryption and TypeScript built in. There is nothing to update for security except Node itself, and the image holds the source that runs.
- **Bans are never copied into other engines.** The first design did that, and filled every engine with duplicates. Servers get their list from NotToday instead.
- **NotToday connects to the honeypot, never the other way round.** The honeypot is meant to be attacked, so it holds no key to anything.
- **Settings are named after their environment variable.** One name in the app, in `.env`, in the export and in the wiki. The environment always wins, so a server can be rebuilt from its `.env`.
- **A restore copies rows instead of swapping the file.** Nothing has to restart, a backup from an older version fits, and saved secrets stay.
- **The CrowdSec next to NotToday is one more engine.** Its bans arrive through the same code as every other engine's, can be shared, and are unblocked the same way.
- **That CrowdSec is part of `compose.yaml`, not an extra file.** The owner wants a new install to come with an engine that works without any setup. `PROTECTION_DISABLE=true` is the way back in.
- **People who are signed in are never kept out by a ban.** Whoever sets off their own honeypot has to be able to unblock themselves.
- **Unknown keys on `/api/v1` don't count as guessing.** A server whose key was removed keeps asking every few seconds, and would otherwise get itself banned everywhere. The keys are too long to guess.
- **What visitors see is a list of its own.** With `PUBLIC_VIEW` on, `server/open.ts` makes every answer for people who aren't signed in, from views that leave private things out. A new page or field is private until someone adds it there.
- **When Turnstile can't be asked, a ban stays a ban.** At sign-in, people are let through when Cloudflare can't be reached, because a password still guards the door. A check instead of a ban works the other way round: otherwise cutting off Cloudflare would lift every ban.
- **Countries stay out of the block list.** One country is thousands of networks, so in the list they would push out what your own engines caught, and set off the safety stop. Blockers get them through a call of their own, only when they changed. The list with where networks are registered was picked over the one with where they are used: it is a third of the size, and the other one once put large foreign ranges in Australia.
- **No fail2ban.** The template offers it as the lighter choice, but everyone who runs NotToday already uses CrowdSec. Its owner had it taken out.
- **NotToday asks the web firewall itself, and there is no proxy for the websites.** The owner ruled out a proxy between the Cloudflare tunnel and the websites. CrowdSec's AppSec only needs someone to ask it about each request, so NotToday does that for itself, and a website can do the same.
- **The web firewall never sees request bodies.** The only ones that people who aren't signed in can send hold passwords, and the firewall keeps what it stops.
- **A longer block lives in NotToday only.** CrowdSec can lengthen a ban itself, but then every engine needs the same change, and each one only counts what it saw. NotToday counts over all engines, and *Unblock* clears the count.
- **CrowdSec's CTI is only asked when someone presses the button.** A free key has 120 questions a month, and a busy honeypot catches more than that in a day. Visitors who aren't signed in can't ask.
- **Reports to AbuseIPDB say how many and when, never what was typed.** They are public. Only someone who tried a login or typed a command is reported, an hour later, so an owner who tests the honeypot can unblock themselves first.
