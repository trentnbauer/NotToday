# Writing a blocker

A blocker makes one firewall match NotToday's list. There are seven: Linux, Cloudflare, Proxmox VE, UniFi, MikroTik RouterOS, OPNsense and pfSense. This is how to add another, for example for a firewall of another brand. `modules/unifi.ts` is a complete example. Pull requests are welcome, and a blocker of your own can also live outside this repository.

## The two calls

Every 10 seconds, with the key that *Add a server* shows as `Authorization: Bearer <key>`:

1. `GET /api/v1/blocklist` gives one address or network per line, IPv4 and IPv6. The `X-Mode` header is `test` or `live`.
2. `POST /api/v1/status` says what you did:

| Field | What it is |
|---|---|
| `applied` | How many entries are in place now. |
| `stopped` | New connections stopped **since your last report**. In test mode, how many you would have stopped. Leave it out if your firewall can't tell. |
| `problem` | What is wrong, in one sentence, or empty. People see it on the Servers page, and get an alert when it lasts. |

If your firewall can count per address, there is an optional third call for the [Traffic](Traffic) page: `POST /api/v1/traffic`, once a minute, only while the list comes with `X-Traffic: on`. See the [API](API).

If what you write for can show web pages, it can also check for a person instead of blocking. Add its kind to `CAN_ASK` in `server/bans.ts`. The list then comes with `X-Action: challenge` when someone picked that, and `sync` gets `true` as its third argument. Anything else means block.

If it can take thousands of networks, or knows by itself which country a visitor is in, it can also block whole countries. Add its kind to `CAN_COUNTRY` in `server/bans.ts`. The list then comes with an `X-Countries` header when someone chose countries. Its value changes when anything about them does, so ask `GET /api/v1/countries` only then. A Linux server gets one network per line, with the never-block addresses already cut out. Every other kind gets the two-letter codes, and after them the addresses that must get in anyway: `sync` gets both as its fourth argument. No header means no countries. Say how many entries are in place as `countries` in the status call.

## The rules

- Block only when `X-Mode` is `live`.
- Only stop who starts a connection, never the answers to what the server itself asked for. In [attack mode](Blocking#attack-mode) the list holds almost the whole internet.
- Check the answer before you use it: the header is there, and every line is an address. A sign-in page is not a list.
- The list already leaves out private and never-block addresses. Refuse a list that has one anyway.
- When NotToday can't be reached, keep the last list for 4 hours, then lift everything.
- On HTTP 401 the server was removed: lift everything.
- When you are stopped, lift everything, also what an earlier run left behind.
- Mark what you make, and never touch anything else.
- Never switch a firewall on. That can lock people out.

## In this repository

`modules/module.ts` does the calls and the rules. You write two functions:

```ts
import { need, run } from './module.ts';

run('My router', {
  // Make the firewall match. Called every 10 seconds, so do nothing when nothing changed.
  async sync(entries, live) {
    await router.setList(live ? entries : []);
    return { applied: live ? entries.length : 0 };
  },
  // Lift every block, also those of an earlier run.
  async lift() { await router.setList([]); },
});
```

An error you throw is shown as the problem and tried again a minute later. `need('ROUTER_URL')` reads a setting that has to be there. `secure()` connects to a firewall that made its own certificate, and checks its fingerprint first.

Then:

1. Add its name to `KINDS` in `server/bans.ts` and `web/src/ui.ts`, and its settings to `EXTRA` in `web/src/main.ts`, where the table names it too. Then run `npm run i18n`.
2. Copy `blockers/proxmox.yaml` for it, set `BLOCKER_MODULE` to your file's name in `modules/` without `.ts`, and add it to `docker/modules/test.sh`. It runs from NotToday's own image, so there is nothing else to publish.
3. Test it in `modules/modules.test.ts` against a pretend firewall that keeps what it is told, including the case where a mistake would lock someone out.
4. Describe it on the [Blocking](Blocking) page, and say what it was tested on.

A blocker outside this repository only needs the two calls. `docker/blocker/blocker.sh`, the Linux one, is a complete example in shell.
