# NotTonight

NotTonight shares CrowdSec bans between your servers: when one catches an attacker, the others block them too.

**[Live demo](https://trentnbauer.github.io/NotTonight/)** · **[Documentation](../../wiki)**

## Quick start

```bash
curl -O https://raw.githubusercontent.com/trentnbauer/NotTonight/main/compose.yaml
curl -o .env https://raw.githubusercontent.com/trentnbauer/NotTonight/main/.env.recommended.example
docker compose up -d   # after setting APP_PASSWORD and your engines in .env
```

Then open http://localhost:3010.

## Screenshots

![Overview: where attackers come from, and what they try to run](docs/screenshots/overview.png)

![Blocked: one row per attacker, with what they did and who caught them](docs/screenshots/blocked.png)

![Sharing: lines from what finds attackers to what blocks them](docs/screenshots/sharing.png)

![Servers: what blocks, and whether the engines answer](docs/screenshots/servers.png)
