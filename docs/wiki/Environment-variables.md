# Environment variables

Put these in `.env` next to `compose.yaml`. Every variable in `.env` reaches the app. On/off settings are written `true` or `false`.

| Variable | Default | What it does |
|---|---|---|
| `APP_IMAGE` | `ghcr.io/trentnbauer/nottoday:latest` | The image to run. Pin a release (`…:1.2.3`) to choose when you upgrade. |
| `APP_BIND_ADDRESS` | `127.0.0.1` | Where the port is published. `0.0.0.0` reaches it from other devices; the blockers on your other servers need that. |
| `APP_PORT` | `3010` | The port on this machine. |
| `APP_PASSWORD` | empty | A first way in, 12 characters or more: sign in with it, then add accounts. You can empty it once you have your own account. See [Signing in](Sign-in). |
| `CONFIG_INSTANCES_0_LAPI_URL` | none | The address of a CrowdSec engine, such as `http://192.0.2.10:8080`. Number the engines from `0`. These are the lines the CrowdSec Web UI reads too. |
| `CONFIG_INSTANCES_0_ID` | the number | A short name that never changes. Sharing is saved under it. |
| `CONFIG_INSTANCES_0_NAME` | the ID | The name shown on the pages. |
| `CONFIG_INSTANCES_0_LAPI_AUTH_USERNAME` | none | The engine's machine login. |
| `CONFIG_INSTANCES_0_LAPI_AUTH_PASSWORD` | none | Its password. `…_LAPI_AUTH_PASSWORD_FILE` reads it from a file instead. |
| `CONFIG_INSTANCES_0_METRICS_0_URL` | none | The engine's metrics address, such as `http://192.0.2.10:6060/metrics`. With it, NotToday warns when the engine stops reading logs. |
| `CONFIG_INSTANCES_0_REPLICATE_TO` | none | Comma-separated IDs of destination CrowdSec engines. Active bans read from this engine are created as local decisions on each destination engine, where its own bouncers enforce them. The destination machine login must be allowed to create and delete decisions. Replicated decisions are marked so they are not sent back around the network. |
| `TZ` | `Etc/UTC` | Time zone, for times in logs and for when "today" starts. |
| `APP_SECRET_KEY` | empty | Encrypts saved secrets. 32 characters or more, for example from `openssl rand -hex 32`. Empty: a random key is made on first start and kept in the data volume. |
| `APP_SECRET_KEY_PREVIOUS` | empty | When you change the key, put the old one here for one start, so saved secrets move to the new one. |
| `BASE_URL` | none | Only when a reverse proxy serves NotToday under a path: `https://example.com/nottoday`, or just `/nottoday`. The proxy must pass the path on. `/healthz` stays without it. |
| `ALLOW_ENV_EXPORT` | empty | `false` locks the download of the [env file](Env-file). |
| `TRUST_PROXY` | `false` | `true` behind a reverse proxy or tunnel, so NotToday sees each visitor's own address. *Unblock me* and the check that you never block yourself depend on it. Leave it `false` when nothing sits in front: anyone could then make up an address. |
| `BLOCKING_DISABLE` | `false` | The way back in: `true` puts every server in test mode, so nobody is blocked anywhere. Restart NotToday after changing it. |
| `NO_NEW_PRIVILEGES` | `true` | A container hardening setting. `false` only if a container won't start with "operation not permitted". |

## Signing in

You can set these in the app too, under *Settings → Signing in*. A variable set here wins, and the app shows that setting as locked. See [Signing in](Sign-in).

| Variable | Default | What it does |
|---|---|---|
| `SESSION_DAYS` | `14` | Days a sign-in lasts. |
| `AUTH_2FA` | `optional` | `required` asks everyone for a second step. |
| `ACCESS_EMAILS` | empty | Who gets an account the first time they sign in with a provider: email addresses, or `@example.com` for a whole domain, with commas between them. |
| `PUBLIC_VIEW` | `false` | `true` lets people look around [without signing in](Sign-in#looking-without-signing-in). They can't change anything. |
| `AUTH_1_TYPE` | none | A sign-in provider: `google`, `microsoft`, `github` or `oidc`. Number them `1` to `4`. |
| `AUTH_1_NAME` | the provider's name | The name on its button. |
| `AUTH_1_ISSUER` | none | The provider's issuer address. Only for `oidc` and `microsoft`. |
| `AUTH_1_CLIENT_ID`, `AUTH_1_CLIENT_SECRET` | none | From registering NotToday with the provider. |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | none | Cloudflare Turnstile on the sign-in page, and for `PROTECT_CHALLENGE`. |
| `TURNSTILE_DELAY_SECONDS` | `300` | How long after a start the check stays off, as a way in when the keys are wrong. |
| `TURNSTILE_DISABLE` | `false` | `true` switches the check off. |
| `EMERGENCY_LOGIN` | `false` | `true` prints a one-time sign-in code in the container's log at each start. |
| `AUTH_DISABLE` | `false` | `true` switches signing in off altogether: anyone who can reach NotToday can use it. |

## Cloudflare tunnel

Also under *Settings → Cloudflare tunnel*. See [Cloudflare tunnel](Cloudflare-tunnel).

| Variable | Default | What it does |
|---|---|---|
| `TUNNEL_ENABLED` | `false` | Runs the tunnel. |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | none | Lets NotToday make the tunnel, the address and the login in front of it. |
| `APP_HOSTNAME` | none | The address, such as `nottoday.example.com`. Its domain has to be on that Cloudflare account. |
| `TUNNEL_NAME` | `NotToday` | The tunnel's name at Cloudflare. |
| `TUNNEL_ACCESS` | `true` | Cloudflare Access in front, for people with an account and those in `ACCESS_EMAILS`. |
| `TUNNEL_TOKEN` | none | Runs a tunnel you made yourself, instead of the lines above. |
| `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` | none | With `TUNNEL_TOKEN`: makes NotToday check that Cloudflare Access let each visitor in. |
| `TUNNEL_DISABLE` | `false` | `true` keeps the tunnel off, whatever the settings say. |

## Honeypot

Also under *Settings → Honeypot*. See [Honeypot](Honeypot).

| Variable | Default | What it does |
|---|---|---|
| `HONEYPOT_SSH` | none | The honeypot's login and address, such as `root@192.0.2.10` or `root@192.0.2.10:2222`. Empty: no honeypot is read. |
| `HONEYPOT_LOGS` | `/var/lib/docker/volumes/honeypot_logs/_data` | The folder on the honeypot with `cowrie.json` and `opencanary.json`. |
| `ABUSEIPDB_KEY` | none | Your AbuseIPDB key, to [report attackers](Honeypot#report-attackers). |
| `ABUSEIPDB_REPORT` | `false` | `true` reports who attacks the honeypot, in public. Needs the key. |

## Protection

See [Protection](Protection).

| Variable | Default | What it does |
|---|---|---|
| `CTI_KEY` | none | Your CrowdSec CTI key, to [ask what others reported](Blocking#ask-crowdsec-about-an-address) about an address. |
| `REPEAT_MAX_DAYS` | `30` | The longest [block for someone who keeps coming back](Blocking#who-comes-back), in days. `0`: never longer than the engine says. |
| `RATE_LIMIT` | `300` | Requests one address may make in a minute. `0` is no limit. |
| `PROTECT_ALL` | `false` | `true` also keeps everyone out of NotToday that your other engines banned. |
| `PROTECT_CHALLENGE` | `false` | `true` lets someone who is kept out of NotToday show they are a person instead. Needs the two `TURNSTILE_` keys. |
| `PROTECTION_DISABLE` | `false` | The way back in: `true` switches the limit and the bans off. |

## Traffic

See [Traffic](Traffic).

| Variable | Default | What it does |
|---|---|---|
| `TRAFFIC_DOMAINS` | none | Domains whose visitors are read from Cloudflare, with commas between them. Needs `CLOUDFLARE_API_TOKEN`. |

## Email and backups

Also under *Settings → General → Mail server*, *Settings → Notifications → Email* and *Settings → Backups*. See [Email](Email) and [Backups](Backups).

| Variable | Default | What it does |
|---|---|---|
| `SMTP_HOST`, `SMTP_PORT` | none, `587` | Your mail server. |
| `SMTP_SECURE` | `false` | `true` when the server wants encryption from the start, usually on port `465`. |
| `SMTP_USER`, `SMTP_PASSWORD` | none | The login, if it needs one. |
| `SMTP_FROM`, `SMTP_FROM_NAME` | none, `NotToday` | Who emails come from. |
| `ALERT_EMAILS` | none | Who gets an email when something is wrong, with commas between them. |
| `WEEKLY_SUMMARY` | `true` | Also sends them a summary every Monday at 8:00 (`TZ`). |
| `BACKUP_EVERY` | `daily` | `daily`, `weekly` or `off`. |
| `BACKUP_KEEP` | `14` | How many backups of each kind to keep. |

## Phone alerts

Also under *Settings → Phone alerts*. See [Phone alerts](Phone-alerts).

| Variable | Default | What it does |
|---|---|---|
| `NTFY_URL` | none | The topic to send to, such as `https://ntfy.sh/your-topic`. |
| `NTFY_TOKEN` | none | An ntfy access token, only for a topic that needs one. |
| `DISCORD_WEBHOOK` | none | The address of a Discord webhook. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | none | A Telegram bot, and the chat it writes to. |

## The blocker

These go in `.env` next to `linux.yaml`, on each server that blocks. NotToday shows the first two when you add a server.

| Variable | Default | What it does |
|---|---|---|
| `NOTTODAY_URL` | none | Where NotToday is, as this server reaches it. |
| `NOTTODAY_KEY` | none | This server's key. |
| `BLOCKER_IMAGE` | `ghcr.io/trentnbauer/nottoday-blocker:latest` | The image to run. |
| `TZ`, `NO_NEW_PRIVILEGES` | as above | As above. |

The Cloudflare blocker, next to `cloudflare.yaml`, takes the two `NOTTODAY_` lines and:

| Variable | Default | What it does |
|---|---|---|
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | none | See [Blocking](Blocking#websites-behind-cloudflare) for the permissions. A token of its own is safer than sharing the tunnel's. |
| `CLOUDFLARE_DOMAINS` | none | The domains to block on, with commas between them. |

The Proxmox blocker, next to `proxmox.yaml`, takes the two `NOTTODAY_` lines and:

| Variable | Default | What it does |
|---|---|---|
| `PROXMOX_URL` | none | A host's address, such as `https://192.0.2.20:8006`. |
| `PROXMOX_TOKEN_ID`, `PROXMOX_TOKEN_SECRET` | none | The API token. See [Blocking](Blocking#every-machine-on-proxmox-ve). |
| `PROXMOX_FINGERPRINT` | none | The SHA-256 fingerprint of the host's certificate, when it isn't one that is trusted everywhere. |

The UniFi blocker, next to `unifi.yaml`, takes the two `NOTTODAY_` lines and:

| Variable | Default | What it does |
|---|---|---|
| `UNIFI_URL` | none | The console's address, such as `https://192.0.2.1`. |
| `UNIFI_API_KEY` | none | The API key. See [Blocking](Blocking#your-whole-network-at-a-unifi-gateway). |
| `UNIFI_SITE` | none | The site's name, when the console has more than one. |
| `UNIFI_FINGERPRINT` | none | The SHA-256 fingerprint of the console's certificate, when it isn't one that is trusted everywhere. |

All three use `APP_IMAGE`, `TZ` and `NO_NEW_PRIVILEGES` as above. They run NotToday's own image, and `BLOCKER_MODULE` picks the blocker: `cloudflare`, `proxmox` or `unifi`. Each compose file already sets it, so it doesn't go in `.env`. Without it, the image runs NotToday itself.
