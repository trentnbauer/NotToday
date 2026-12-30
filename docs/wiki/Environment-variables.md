# Environment variables

Put these in `.env` next to `compose.yaml`. Every variable in `.env` reaches the app. On/off settings are written `true` or `false`.

| Variable | Default | What it does |
|---|---|---|
| `APP_IMAGE` | `ghcr.io/trentnbauer/nottonight:latest` | The image to run. Pin a release (`…:1.2.3`) to choose when you upgrade. |
| `APP_BIND_ADDRESS` | `127.0.0.1` | Where the port is published. `0.0.0.0` reaches it from other devices; the blockers on your other servers need that. |
| `APP_PORT` | `3010` | The port on this machine. |
| `APP_PASSWORD` | empty | The password for the web page, 12 characters or more. Nobody can sign in while it is empty or shorter. Changing it signs everyone out. |
| `CONFIG_INSTANCES_0_LAPI_URL` | none | The address of a CrowdSec engine, such as `http://192.0.2.10:8080`. Number the engines from `0`. These are the lines the CrowdSec Web UI reads too. |
| `CONFIG_INSTANCES_0_ID` | the number | A short name that never changes. Sharing is saved under it. |
| `CONFIG_INSTANCES_0_NAME` | the ID | The name shown on the pages. |
| `CONFIG_INSTANCES_0_LAPI_AUTH_USERNAME` | none | The engine's machine login. |
| `CONFIG_INSTANCES_0_LAPI_AUTH_PASSWORD` | none | Its password. `…_LAPI_AUTH_PASSWORD_FILE` reads it from a file instead. |
| `CONFIG_INSTANCES_0_METRICS_0_URL` | none | The engine's metrics address, such as `http://192.0.2.10:6060/metrics`. With it, NotTonight warns when the engine stops reading logs. |
| `TZ` | `Etc/UTC` | Time zone, for times in logs and for when "today" starts. |
| `APP_SECRET_KEY` | empty | Signs sessions. 32 characters or more, for example from `openssl rand -hex 32`. Empty: a random key is made on first start and kept in the data volume. |
| `TRUST_PROXY` | `false` | `true` behind a reverse proxy or tunnel, so NotTonight sees each visitor's own address. *Unblock me* and the check that you never block yourself depend on it. Leave it `false` when nothing sits in front: anyone could then make up an address. |
| `BLOCKING_DISABLE` | `false` | The way back in: `true` puts every server in test mode, so nobody is blocked anywhere. Restart NotTonight after changing it. |
| `NO_NEW_PRIVILEGES` | `true` | A container hardening setting. `false` only if a container won't start with "operation not permitted". |

## The blocker

These go in `.env` next to `compose.blocker.yaml`, on each server that blocks. NotTonight shows the first two when you add a server.

| Variable | Default | What it does |
|---|---|---|
| `NOTTONIGHT_URL` | none | Where NotTonight is, as this server reaches it. |
| `NOTTONIGHT_KEY` | none | This server's key. |
| `BLOCKER_IMAGE` | `ghcr.io/trentnbauer/nottonight-blocker:latest` | The image to run. |
| `TZ`, `NO_NEW_PRIVILEGES` | as above | As above. |
