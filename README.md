# NotToday

NotToday shares CrowdSec bans between your servers: when one catches an attacker, the others block them too.

**[Live demo](https://trentnbauer.github.io/NotToday/)** · **[Documentation](../../wiki)**

## Features
* Sync decisions between engines
* Support for Honeypots and reading their logs
* Under attack and pause modes
* Vulnerability monitoring
* Add your own blocklists
* Inbuilt Cloudflare tunnel
* OIDC authentication for additional users, and optional unauthenticated Overview page
* Email and app (ntfy, discord, telegram) notifications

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
