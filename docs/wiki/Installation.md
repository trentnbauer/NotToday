# Installation

You need Docker with the Compose plugin.

```bash
curl -O https://raw.githubusercontent.com/trentnbauer/NotTonight/main/compose.yaml
curl -o .env https://raw.githubusercontent.com/trentnbauer/NotTonight/main/.env.recommended.example
```

In `.env`, set `APP_PASSWORD` (12 characters or more) and add your CrowdSec engines. Each engine needs a login for NotTonight. Run this where the engine runs, and copy the name and password it prints into `.env`:

```bash
docker compose exec crowdsec cscli machines add nottonight --auto -f -
```

There are three files to start from: `.env.minimal.example` has only what is needed, `.env.recommended.example` adds what most people want, and `.env.example` lists everything.

Then start it:

```bash
docker compose up -d
```

Open http://localhost:3010. Edit `.env` first if you want another port, a pinned version or your own `APP_SECRET_KEY` (see [Environment variables](Environment-variables)).

By default the app listens on this machine only (`APP_BIND_ADDRESS=127.0.0.1`). Your other servers need to reach it for their block lists, so set `APP_BIND_ADDRESS=0.0.0.0`, or put it behind a reverse proxy or a tunnel and set `TRUST_PROXY=true`. If a tunnel asks for a sign-in of its own, let `/api/v1/` through: blockers and apps use their own keys there.

Next, [set up blocking](Blocking) on your first server.

## Coming from the CrowdSec Web UI

NotTonight reads the same `CONFIG_INSTANCES_…` lines, so you can copy them. Both can run side by side with the same logins.

An engine without a password in `.env` uses a login saved at `/run/secrets/lapi-…`, if you mount the volume that the [ComposeFiles](https://github.com/trentnbauer/ComposeFiles) version of the CrowdSec Web UI saves them in. That is untested with the real volume. NotTonight runs as an unprivileged user, so if the Servers page says the saved login can't be read, put the login in `.env` instead.

## If a container won't start

"Operation not permitted" can come from Docker installed as a snap. Set `NO_NEW_PRIVILEGES=false` in `.env` and start it again.

The container runs as an unprivileged user with a read-only filesystem and no extra Linux capabilities. Your data lives in the `data` volume; [backups](Backups) go to the `backups` volume every day. Keep using the same volumes when you update.

## Updating

```bash
docker compose pull
docker compose up -d
```
