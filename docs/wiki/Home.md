# NotTonight

NotTonight shares CrowdSec bans between your servers: when one catches an attacker, the others block them too.

It does not replace the CrowdSec engines that find attackers. It reads their bans, and a small blocker on each server enforces them.

**[Try the demo](https://trentnbauer.github.io/NotTonight/)**, with a made-up homelab.

- [Installation](Installation): run it with Docker Compose.
- [Trying it out](Trial): start next to what you have now, one step at a time, and switch the old pages off safely.
- [Blocking](Blocking): add a server, Cloudflare or Proxmox, test mode, sharing and the safety rules.
- [Traffic](Traffic): who visits, who was stopped, and what to expect.
- [Alerts](Alerts): what your engines caught, the charts, and the engines' allowlists.
- [Security holes](Security-holes): known holes attackers use, such as NemesIIS, the rules that spot them, and a warning when one is in software you run.
- [Web firewall](Web-firewall): stop those attacks before your website answers, without a proxy in front of it.
- [Honeypot](Honeypot): see what attackers try, and copy the old history from Grafana.
- [Signing in](Sign-in): accounts, passkeys, providers, and what to do when locked out.
- [Cloudflare tunnel](Cloudflare-tunnel): reach NotTonight from anywhere, with a login in front.
- [Protection](Protection): keep password guessers away from NotTonight itself.
- [Phone alerts](Phone-alerts): warnings through ntfy, Discord or Telegram.
- [Email](Email): sign-in links, warnings and a weekly summary by email.
- [Backups](Backups): what is in them, and going back to one.
- [Env file](Env-file): every setting in one file, to move or keep.
- [API](API): for other apps.
- [Writing a blocker](Writing-a-blocker): make a router or another firewall follow the list.
- [Environment variables](Environment-variables): every setting you can put in `.env`.
- [Versions and releases](Versions-and-releases): how versions are numbered and how to update.
- [Translating](Translating): add a language, and write text that can be translated.
- [Demo pages](Demo-pages): the online demo, and how it is made.
- [Development](Development): working on the code, and setting up a new repository from the template.
