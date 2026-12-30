# API

Every call needs `Authorization: Bearer <key>`. Make a key for an app under **Settings**. A blocker's key comes from *Add a server*. Keys are shown once and stored only as hashes.

| Call | Key | What it does |
|---|---|---|
| `GET /api/v1/bans` | see bans, or block | Every active ban, one per attacker, as JSON. |
| `POST /api/v1/block` | block | Bans `target` for `hours` (up to 8760), with an optional `reason`. |
| `POST /api/v1/unblock` | block | Lifts every ban that covers `target`, everywhere. Answers with the list, `lifted`. |
| `GET /api/v1/blocklist` | blocker | What this server should block: one address or network per line, IPv4 and IPv6. The `X-Mode` header is `test` or `live`. |
| `POST /api/v1/status` | blocker | What the blocker did: `{"applied": 6, "stopped": 41}`. |

Bodies are JSON, sent with `Content-Type: application/json`. Errors are `{"error": "…"}` with a 4xx status.

```bash
curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"target": "203.0.113.7", "hours": 24, "reason": "Guessed passwords"}' https://nottonight.example/api/v1/block
```

Bans made with `block` reach the servers that *Blocked by hand* is shared with on the Sharing page.

## Writing your own blocker

Ask for the list every 10 seconds or so, make your firewall match it, then report:

- `applied`: how many entries are in place now.
- `stopped`: how many new connections you stopped **since your last report**. In test mode, how many you would have stopped.

Block only when `X-Mode` is `live`. The list already leaves out private and never-block addresses. When NotTonight can't be reached, keep the last list for up to 4 hours. On HTTP 401 the server was removed: lift everything.
