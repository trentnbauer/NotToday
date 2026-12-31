# Env file

*Settings → Env file* shows every setting NotTonight runs with now, and where it comes from:

| It says | Meaning |
|---|---|
| Same in .env and the app | Both have the same value. |
| Different in the app, .env wins | The app has another value saved. It isn't used while `.env` sets this one. |
| Saved in the app only | Set on a Settings page. |
| In .env only | Set in `.env`, nothing saved in the app. |

Keys and passwords are never shown, only that they are set.

## Download it

`nottonight.env` holds all of it in one file, to use as `.env` on another server or to keep the settings with your compose file.

**It holds every secret in plain text.** So:

- downloading is off until you allow it, and you need to have signed in within the last 5 minutes;
- it goes off again after one download;
- the file contains `ALLOW_ENV_EXPORT=false`, so a server that runs on it can't give the secrets out again. Remove that line if you want to export from there later;
- while `AUTH_DISABLE=true` switches signing in off, nobody can download it;
- `ALLOW_ENV_EXPORT=false` in `.env` locks it off altogether.

Not in the file:

- `APP_SECRET_KEY`. Keep the one you have, or leave it empty on a new server.
- What you typed in for setting up the Cloudflare tunnel, unless it was in `.env` already. Two servers with the same tunnel would get in each other's way.
- Servers, sharing, lists and people. Those are in a [backup](Backups).

Variables in `.env` that look like a setting but aren't one are named in the container's log.
