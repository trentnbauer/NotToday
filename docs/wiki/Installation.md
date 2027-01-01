# Installation

You need Docker with the Compose plugin.

```bash
curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/compose.yaml
curl -o .env https://raw.githubusercontent.com/trentnbauer/NotToday/main/.env.recommended.example
```

In `.env`, set `APP_PASSWORD` (12 characters or more). That is all it needs: a CrowdSec engine that [guards NotToday itself](Protection) comes with it, ready to use.

There are three files to start from: `.env.minimal.example` has only what is needed, `.env.recommended.example` adds what most people want, and `.env.example` lists everything.

Then start it:

```bash
docker compose up -d
```

Open `http://` followed by this server's address and `:3010`. On the server itself, http://localhost:3010 works too. Edit `.env` first if you want another port, a pinned version or your own `APP_SECRET_KEY` (see [Environment variables](Environment-variables)).

By default the app listens on this machine only (`APP_BIND_ADDRESS=127.0.0.1`). Your other servers need to reach it for their block lists, so set `APP_BIND_ADDRESS=0.0.0.0`, or put it behind a reverse proxy or a tunnel and set `TRUST_PROXY=true`. If a tunnel asks for a sign-in of its own, let `/api/v1/` through: blockers and apps use their own keys there.

Next, [set up blocking](Blocking) on your first server. If you are replacing something that works now, follow [Trying it out](Trial).

## Add your engines

The engine that comes with NotToday only watches NotToday. Add the engines of your other servers to `.env`, by removing the `# ` in front of the `CONFIG_INSTANCES_…` lines and filling them in. Each engine needs a login for NotToday. Run this where the engine runs, in the folder of its compose file, and copy the name and password it prints into `.env`:

```bash
docker compose exec crowdsec cscli machines add nottoday --auto -f -
```

- **Managed with Portainer?** Use the container's name instead: `docker exec honeypot-crowdsec-1 cscli machines add nottoday --auto -f -`.
- **"User already exist"?** Add `--force` to replace the old login with a new password.
- **The address** for `LAPI_URL` is not the one it prints. It is the engine server's own address with the port that its compose file publishes for `8080`. With `"18087:8080"` that is `http://192.0.2.10:18087`.

Then run `docker compose up -d` again.

## Coming from the CrowdSec Web UI

NotToday reads the same `CONFIG_INSTANCES_…` lines, so you can copy them. Both can run side by side with the same logins.

An engine without a password in `.env` uses a login saved at `/run/secrets/lapi-…`, if you mount the volume that the [ComposeFiles](https://github.com/trentnbauer/ComposeFiles) version of the CrowdSec Web UI saves them in. That is untested with the real volume. NotToday runs as an unprivileged user, so if the Servers page says the saved login can't be read, put the login in `.env` instead.

## If a container won't start

**"Failed to read dockerfile"** means the image couldn't be downloaded, so Docker tried to build it instead. Look for the real reason with `docker compose pull`.

**"Operation not permitted"** usually means that Docker was installed as a snap. Check with `docker info --format '{{.DockerRootDir}}'`: a snap shows `/var/snap/docker/…`. Snap runs containers under AppArmor rules that don't go together with the `no-new-privileges` setting, a [known problem](https://bugs.launchpad.net/apparmor/+bug/1908448) that is not NotToday's. Two ways out:

- **Keep the snap.** Set `NO_NEW_PRIVILEGES=false` in `.env` and run `docker compose up -d`. Do the same in the `.env` of a blocker on such a server. This gives up one layer of protection; the ones below stay. Keep the compose files somewhere in your home folder, because a snap can't read most others.
- **Use Docker's [own packages](https://docs.docker.com/engine/install/ubuntu/) instead.** Then the setting can stay on. Moving is real work: the snap keeps its volumes in its own folder, so every container on that server has to be moved with its data. It is not worth it for NotToday alone.

NotToday and its blocker have not been tested on a snap yet.

The container runs as an unprivileged user with a read-only filesystem and no extra Linux capabilities. Your data lives in the `data` volume; [backups](Backups) go to the `backups` volume every day. Keep using the same volumes when you update.

## Updating

NotToday first:

```bash
docker compose pull
docker compose up -d
```

Servers keep blocking while it restarts. Then each blocker, in its own folder (`linux.yaml` here; use `cloudflare.yaml`, `proxmox.yaml` or `unifi.yaml` for those):

```bash
docker compose -f linux.yaml pull
docker compose -f linux.yaml up -d
```

A blocker that restarts lets everyone through for a few seconds.
