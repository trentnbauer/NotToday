*This is a vibe coded project*
# NotToday

NotToday shares CrowdSec bans between your servers: when one catches an attacker, the others block them too.

**[Live demo](https://trentnbauer.github.io/NotToday/)** · **[Documentation](../../wiki)**

## Features
* Automatically sync decisions across multiple Crowdsec Engines / Bouncers
* Vulnerability reporting
* Custom modules for bouncers (Cloudflare, Proxmox, UniFi, OPNSense etc)
* Import your own block lists
* Support for HoneyPots with data logging
* 1 click Attack mode and pausing of blocks
* Multiuser support with optional unauthenticated read only mode

## Quick start

```bash
curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/compose.yaml
curl -o .env https://raw.githubusercontent.com/trentnbauer/NotToday/main/.env.recommended.example
docker compose up -d   # after setting APP_PASSWORD in .env
```

Then open http://localhost:3010.

## Screenshots

![Overview: where attackers come from, and what they try](docs/screenshots/overview.png)

![Decisions: one row per attacker, with what they did and who caught them](docs/screenshots/decisions.png)

![Servers: lines from what finds attackers to what blocks them](docs/screenshots/servers.png)
