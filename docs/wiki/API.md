# API

Every call needs `Authorization: Bearer <key>`. Make a key for an app under **Settings**. A blocker's key comes from *Add a server*. Keys are shown once and stored only as hashes.

| Call | Key | What it does |
|---|---|---|
| `GET /api/v1/bans` | see bans, or block | Every active ban, one per attacker, as JSON. `times` is how often they were caught again after an earlier block, counting the first. |
| `POST /api/v1/block` | block | Bans `target` for `hours` (up to 8760), with an optional `reason`. |
| `POST /api/v1/unblock` | block | Lifts every ban that covers `target`, everywhere. Answers with the list, `lifted`. |
| `GET /api/v1/blocklist` | blocker | What this server should block: one address or network per line, IPv4 and IPv6. The `X-Mode` header is `test` or `live`. With `X-Traffic: on`, someone wants this server's visitors counted. With `X-Action: challenge`, visitors should get a check that they are a person instead of a block. Only a Cloudflare blocker is ever sent that. In [attack mode](Blocking#attack-mode) it holds almost the whole internet, in networks of /8 and smaller (/16 in IPv6). |
| `GET /api/v1/countries` | blocker | The [countries](Blocking#block-whole-countries) this server should block. Ask only when the block list's `X-Countries` header has a new value. A Linux server gets every network, one per line. Cloudflare gets country codes, and then the addresses to let through anyway. |
| `POST /api/v1/status` | blocker | What the blocker did: `{"applied": 6, "stopped": 41, "problem": ""}`. A blocker that can block countries adds how much of them is in place, such as `"countries": 30`. |
| `POST /api/v1/traffic` | blocker | New connections per address since the last report, as address, let through, stopped: `{"visitors": [["203.0.113.7", 12, 0]]}`. Up to 5,000 at a time. |

Bodies are JSON, sent with `Content-Type: application/json`. Errors are `{"error": "…"}` with a 4xx status.

```bash
curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"target": "203.0.113.7", "hours": 24, "reason": "Guessed passwords"}' https://nottoday.example/api/v1/block
```

The History page names the key that blocked or unblocked someone. Bans made with `block` reach the servers that *Blocked by hand* is shared with on the Servers page, which are also the ones ticked last in *Block an address*.

To make something else block, see [Writing a blocker](Writing-a-blocker).
