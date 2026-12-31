# Development

Node 22.18 or later. The server runs TypeScript directly, and the browser gets the same files with their types taken out, so there is no build step. TypeScript is only installed to check types.

```bash
npm ci
npm run check
npm test
npm start
```

Before a pull request is ready, follow the checklist in [AGENTS.md](https://github.com/trentnbauer/NotTonight/blob/main/AGENTS.md): tests, trying it in the running app in both themes, and building the image when the Dockerfile or dependencies change (`docker build -t app:ci . && APP_IMAGE=app:ci scripts/smoke.sh`).

## The test with a real CrowdSec

`docker/crowdsec/test.sh` starts a real engine, NotTonight, the blocker and three small web servers. It lets one of them touch a honeypot log, then checks that the engine bans it, NotTonight reads that, and the blocker counts it in test mode, stops it in live mode and lets it back in after unblocking. It also checks the Alerts page and an allowlist made on the engine. It runs in CI on every pull request. To run it yourself:

```bash
docker build -t nottonight:ci .
docker build -f docker/blocker/Dockerfile -t nottonight-blocker:ci .
APP_IMAGE=nottonight:ci BLOCKER_IMAGE=nottonight-blocker:ci docker/crowdsec/test.sh
```

`docker/modules/test.sh` starts the Cloudflare and Proxmox blockers from the app's image. It checks that they run and report to NotTonight, not that they block.

## The test with a real honeypot

`docker/honeypot/test.sh` starts Cowrie, OpenCanary, an SSH server, Loki and Grafana. A visitor logs in and types a command, and the app has to show it, connect again after the honeypot was away, and copy the old history without counting anything twice. It runs in CI on every pull request: `APP_IMAGE=nottonight:ci docker/honeypot/test.sh`.

## The test of NotTonight's own protection

`docker/protect/test.sh crowdsec` and `docker/protect/test.sh fail2ban` start the compose files the way users do, from a folder with nothing else in it. One visitor guesses passwords and gets banned, another mistypes once and doesn't. It also runs in CI:

```bash
APP_IMAGE=nottonight:ci docker/protect/test.sh crowdsec
```

What the two containers start with is in `docker/protect/`. It ships in NotTonight's image, which copies it to the shared volume at every start, so users never download it.

## Setting up a new repository from the template

GitHub copies the files but not the settings. Once, after *Use this template*:

1. **Placeholders**: done. `TEMPLATE.md` keeps them on purpose, because it describes every app.
2. **Labels**: create `release: fix`, `release: minor`, `release: major` and `release: none`.
3. **Settings → General**: allow squash merging and auto-merge; turn on the wiki.
4. **Code security**: turn on CodeQL default setup, Code Quality and Dependabot alerts; install the GitGuardian app on the repository.
5. **Branch rules**: import `.github/rulesets/main.json` (Settings → Rules → Rulesets → Import), or `gh api -X POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json`. Do this after step 4, or the required checks can never pass.
6. **Pages**: Settings → Pages → Source: **GitHub Actions**, for the demo.
7. **Packages**: after the first release, make both `ghcr.io` packages (`nottonight` and `nottonight-blocker`) public if people should pull it without signing in.
8. Create the wiki's first page by hand once (GitHub needs it before the *Publish wiki* workflow can push).
9. **Issue forms**: the bug report and feature request in `.github/ISSUE_TEMPLATE/` fit every app. Add a form for each kind of suggestion this app's users will make (for example, Garage's *Request a reminder template*), asking for what you'd need to add it.
