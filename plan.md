# NotToday: plan and handover

Written 31 December 2026 for whoever picks this up next, person or coding agent. Read [AGENTS.md](AGENTS.md), [TEMPLATE.md](TEMPLATE.md) and [DESIGN.md](DESIGN.md) as well: they hold the working rules, and this file only covers what is particular to NotToday.

## In short

NotToday is a web app for people who run [CrowdSec](https://www.crowdsec.net/) on several servers. When one server catches an attacker, the others block them too, and everything is managed from one page.

It started with one wish: anyone who touches the honeypot should be blocked on every other server. It will also replace two things in Trent's homelab: the CrowdSec Web UI, and the honeypot's Grafana dashboard.

**Where things stand**

- Parts 1 and 2 (blocking and sharing, lists and alerts) are built in this repository. They were written fresh from this plan, because the prototype's files could not be found. So are sign-in, the Cloudflare tunnel, email, backups, the env file export and protection of the app itself from the template.
- It works from start to finish with a real CrowdSec engine in a test setup (`docker/crowdsec/test.sh`). It has never run on Trent's servers.
- Trent approved the design of the Sharing page. The other pages were shown to Trent, without objections.

**Do this next**

1. Finish the repository settings (checklist in [Development](docs/wiki/Development.md)).
2. Build parts 3 to 5. Trent wants the whole app built before testing starts.
3. Publish the images, then try it on one server in test mode.

## Decisions Trent has made

| Decision | What it means |
|---|---|
| Build our own app | Not a fork of the CrowdSec Web UI, and not based on `hhftechnology/crowdsec_manager`. |
| Replace the CrowdSec Web UI and the Grafana dashboard | Both keep running until NotToday has proven it can do their job. |
| Block on each server, not at the router | The router can't do it, and CrowdSec on the UniFi gateway broke the gateway. Don't rely on either. |
| One row per attacker | An address must never show up once per engine. |
| Easy to unblock | For example, after Trent sets off the honeypot during a test. |
| Sharing goes one way | The honeypot can share with everything without anything sharing back to it. The settings page shows this as lines. |
| Modular | Other people can write modules, for example for Cloudflare, UniFi, other routers or Proxmox. |
| Block lists | Public lists, and a user's own lists, typed in or as a link to a `.txt` file. |
| Show allowed traffic | From Cloudflare's own logs. **No proxy between the Cloudflare tunnel and the websites:** Trent ruled that out. |
| Extra features | Under-attack alert, engine health alerts, forecasts, history and an API. Noise filtering was offered and not picked, so leave it out. |

## How it works

```
CrowdSec engines ──(app reads bans)──> NotToday ──(block list)──> module on each server
```

- **Engines** find attackers. NotToday signs in to each one and reads its bans every 10 seconds. It ignores CrowdSec's community list.
- **NotToday** merges the bans into one row per attacker and works out which server should block what, following the lines on the Sharing page.
- **Modules** do the blocking. Each is a small separate container that asks NotToday for its list with its own key and reports back. A module never sees an engine's login.

Why it is built this way:

- **Bans are never copied into the other engines.** The first design did that, and it filled the list with duplicates.
- **Connections only go towards the honeypot.** NotToday connects to the honeypot's engine. The honeypot server never connects to NotToday and holds no secrets, because it is meant to be attacked.
- **Block lists go to modules, not engines**, for the same reason: no duplicates.

### Safety rules to keep

- A new server starts in **test mode** with nothing shared to it. It only counts what it would have blocked.
- Home and private addresses, and replies to connections the server made itself, are always let through.
- Addresses on the never-block list always win, including against a banned network that contains them.
- **Safety stop:** if a list has more than 200 entries and has grown to more than three times its last size, new entries wait until someone accepts them. So do new large networks when a list would block more than about 2% of the internet. Removals still go through.
- Each server has a limit on list size (5,000 by default).
- If NotToday can't be reached, a server keeps its last list for up to 4 hours. If an engine can't be reached, its last known bans stay until they expire.
- Stopping the module removes all of its firewall rules.
- Unblocking works even while an engine is offline. A new attack after that bans the address again.

### API used by modules and other apps

Every call sends `Authorization: Bearer <key>`. Keys are stored only as hashes.

| Call | Key | What it does |
|---|---|---|
| `GET /api/v1/blocklist` | module | One address or network per line. The `X-Mode` header is `test` or `live`. |
| `GET /api/v1/countries` | module | The countries to block, when the list came with an `X-Countries` header. |
| `POST /api/v1/status` | module | Reports `{"applied": 6, "stopped": 41, "problem": ""}`. |
| `GET /api/v1/bans` | read or write | Every active ban as JSON. |
| `POST /api/v1/block` | write | Blocks `target` for `hours`, with a `reason`. |
| `POST /api/v1/unblock` | write | Unblocks `target` everywhere. |

## The prototype

This section describes the old prototype, kept for what it taught. The code in this repository replaces it.

Four files, about 520 lines, no npm packages:

| File | What it is |
|---|---|
| `server.js` | The app: engine polling, SQLite database, web server and API |
| `index.html` | The pages: Blocked, History, Sharing, Servers, Never block, Keys |
| `blocker.sh` | The Linux module, using the server's own firewall (`nftables`) |
| `test.js` | 12 automatic tests against a pretend engine |

**What was tested**

- All 12 automatic tests pass.
- With a real CrowdSec 1.8.3 engine, a real honeypot (OpenCanary) and the blocker, all in containers:
  - test mode counted the attacker and let them through;
  - live mode blocked the attacker and not a bystander;
  - unblocking let them back in and removed the ban from the engine;
  - blocking a whole network by hand worked;
  - an engine that couldn't be reached was reported and broke nothing else.
- The pages were checked in a browser at desktop and phone sizes, in the dark theme only.

**What was not tested**

- Trent's real servers, Portainer, or access through Cloudflare.
- Lists with thousands of entries.
- Any module other than Linux.

**Known gaps**

- IPv4 only.
- It lets you block your own public address. AGENTS.md says that must not be possible.
- Reasons show CrowdSec's raw names (`trentnbauer/honeypot`), where the design has plain words ("Tried SSH logins").
- On a phone, the last menu item is cut off, and the Sharing tick boxes sit under all the sources. In the approved design they sit right under the selected one.
- The lines on the Sharing page have no arrowheads, and the design does.

### Fitting the prototype to the template

The prototype was written before this repository existed, so it doesn't follow the template yet.

| Template rule | Change needed |
|---|---|
| TypeScript, `server/` and `web/` | Port `server.js` and `index.html`. The logic and tests can be kept. |
| `/healthz` | The prototype uses `/health`. The module needs a health check too. |
| Light and dark themes, colours from tokens | The prototype is dark only. |
| All text through `tl()` | All text is plain English in the code. |
| Secrets encrypted with `APP_SECRET_KEY` | Engine logins are only read from `.env` and never stored. Encrypt them if they can be entered on a page. |
| Shared sign-in | The prototype has one password, `APP_PASSWORD` (12 characters or more). |
| Env file export, backups, Pages demo | Built. |
| Real CrowdSec test in CI | Turn the container test above into `docker/crowdsec/test.sh`. |
| Nothing mounted from the repository | Publish the Linux module as its own image. |

### Things learned the hard way

- **Unbanning:** `DELETE /v1/decisions?value=<address>` works, but `scope=Ip` makes CrowdSec 1.8.3 answer with HTTP 500. NotToday deletes by id (`/v1/decisions/<id>`), so a ban made after the unblock survives.
- **Signing in to CrowdSec** needs a `User-Agent` such as `nottoday/1.0`.
- **Docker traffic:** published container ports skip the firewall's `input` chain. The module has to check `forward` as well, before Docker's own rules.
- **Existing setups:** the prototype reads the same `CONFIG_INSTANCES_n_…` lines as the CrowdSec Web UI, so its `.env` can be reused. When there is no password in `.env`, it uses the login that Trent's Web UI stack saved in its secrets volume.
- **`no-new-privileges` stopped a container from starting on the server NotToday is planned for** ("operation not permitted", probably because Docker was installed from snap). The template's `compose.yaml` sets it, so test this first.

## Build order

Each part should be useful on its own.

### Part 1: Blocking

- [x] Template placeholders filled in
- [x] Rebuilt in TypeScript, with the prototype's known gaps fixed
- [x] Real CrowdSec test running in CI
- [ ] App image and Linux module image published
- [ ] Trial on one server in test mode, then live, then on the other servers

### Part 2: Lists and alerts

- [x] Public block lists. Candidates are Spamhaus DROP, IPsum and blocklist.de. Check each one's terms first.
- [x] Your own lists, typed in or linked, used either to block or to never block
- [x] A preview before a list is used, bad lines pointed out, and the last good copy kept if a link breaks
- [x] Engine health alerts, such as an engine that stops answering or stops reading logs
- [x] "Am I under attack?" alert
- [x] The same alerts on a phone, through ntfy, Discord or Telegram, asked for by Trent
- [x] A weekly summary by email, asked for by Trent
- [x] A pause button, asked for by Trent: one tap puts every server in test mode, another puts each back as it was
- [x] Module tested with long lists. When a server's limit is reached, its own bans go first.

### Part 3: Honeypot page

- [x] Map, top usernames and passwords, commands typed, latest attempts
- [x] Import the existing history before Grafana, Loki and Alloy are switched off
- [x] Treat everything an attacker typed as plain text, never as HTML or as instructions

- [x] An Overview as the first page, asked for by Trent: attackers from every engine and the honeypot on one map, with what they try to run
- [x] A blocked entry opens to show everything known about it, asked for by Trent: usernames, passwords and commands, alerts and history
- [ ] Trent's own history copied from Grafana, and the numbers compared, before Grafana, Loki and Alloy go

### Part 4: The rest of the Web UI

- [x] Looking without signing in, asked for by Trent instead of view-only accounts: a switch, off by default
- [x] Alerts, charts and allowlists
- [x] Security holes, asked for by Trent: which known hole (CVE) an attacker tried, NemesIIS included, with names and detection rules read every day from CISA and CrowdSec's Hub
- [x] A private list of the software you run, asked for by Trent, with a warning when attackers use a hole in it. It compares names, not versions.
- [x] Longer blocks for who comes back, and reporting honeypot catches to AbuseIPDB, both asked for by Trent. No report has gone to the real AbuseIPDB yet.
- [x] Asking CrowdSec's CTI about an address, asked for by Trent: a button, never by itself, because a free key has 120 questions a month. Not yet tried with a real key.
- [ ] Then the old CrowdSec Web UI can go

### Part 5: Traffic and more modules

- [x] Allowed and blocked totals per visitor from the Linux module (off by default, kept for 7 days)
- [x] Website visitors from Cloudflare, read from its GraphQL analytics, which are sampled. Not yet tried on a real account.
- [x] Cloudflare module, because websites behind the tunnel are not covered by a server's firewall. Not yet tried on a real account.
- [x] Proxmox module. One covers every virtual machine. Its safety test runs against a pretend Proxmox only: Trent chose to leave a real one for later.
- [x] UniFi module, asked for by Trent as the first firewall. Other brands can come as modules from other people. Not yet tried on a real console.
- [x] A check that a visitor is a person instead of a ban, asked for by Trent as an option: Cloudflare's own check for websites behind it, Turnstile for NotToday itself. The Cloudflare one is not yet tried on a real account.
- [x] Blocking whole countries for each server, asked for by Trent: on Linux with the registries' networks, at Cloudflare in the same rule. Proxmox can't. The Cloudflare side is not yet tried on a real account.
- [x] Forecasts, such as which networks attack most
- [x] A short guide to writing a module

## Working with Trent

- **Never change Trent's compose files or documentation without asking first.** That covers the ComposeFiles and gitbook repositories.
- This repository is public. Never commit passwords, `.env` files, home addresses or real visitor addresses.
- Give one setup step at a time, then wait for the result.
- Settings go in a `.env` file next to the compose file, not in Portainer's environment variables.

## Questions still open

- Which server should be the first trial?
- Port 3010 is the default for now, because the CrowdSec Web UI uses 3000. `APP_PORT` changes it.
- Sign-in is one password (`APP_PASSWORD`) for now. Should it become the template's full version before the trial?

## Mock-ups

All data in these pictures is made up. They are in [`docs/mockups/`](docs/mockups/).

### Designs

These are drawings of where the app is heading. Some show features from later parts.

**Sharing** (approved by Trent)

![Sharing design on a computer](docs/mockups/design-sharing-desktop.png)

<img src="docs/mockups/design-sharing-phone.png" alt="Sharing design on a phone" width="300">

**Blocked**

![Blocked design on a computer](docs/mockups/design-blocked-desktop.png)

<img src="docs/mockups/design-blocked-phone.png" alt="Blocked design on a phone" width="300">

**Honeypot**

![Honeypot design on a computer](docs/mockups/design-honeypot-desktop.png)

<img src="docs/mockups/design-honeypot-phone.png" alt="Honeypot design on a phone" width="300">

The first draft of the Blocked page, from before the Honeypot page was added, is kept too: [computer](docs/mockups/design-blocked-first-draft-desktop.png), [phone](docs/mockups/design-blocked-first-draft-phone.png).

### Working prototype

These are screenshots of the prototype running.

**Blocked**

![Blocked page in the prototype on a computer](docs/mockups/prototype-blocked-desktop.png)

<img src="docs/mockups/prototype-blocked-phone.png" alt="Blocked page in the prototype on a phone" width="300">

**Sharing**

![Sharing page in the prototype on a computer](docs/mockups/prototype-sharing-desktop.png)

<img src="docs/mockups/prototype-sharing-phone.png" alt="Sharing page in the prototype on a phone" width="300">

**Servers**

![Servers page in the prototype on a computer](docs/mockups/prototype-servers-desktop.png)

<img src="docs/mockups/prototype-servers-phone.png" alt="Servers page in the prototype on a phone" width="300">
