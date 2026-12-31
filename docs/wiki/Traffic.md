# Traffic

Who visits your servers and websites, who was stopped, and which networks are likely to attack again. Counting visitors is off until you switch it on.

## Count connections on a Linux server

On the **Traffic** page, tick the server under *What is counted*. Its blocker then counts new connections per address and sends the numbers once a minute.

- In test mode nobody is stopped, so everyone counts as let through.
- Home and private addresses are not counted.
- Websites behind Cloudflare are not in these numbers, because their visitors arrive from Cloudflare.

A blocker from before this feature has to be updated first: `docker compose -f compose.blocker.yaml pull`, then `up -d`.

## Count visitors of websites behind Cloudflare

1. Give the API token under *Settings → Cloudflare tunnel* two permissions: **Zone (Read)** and **Analytics (Read)**. No tunnel is needed for this.
2. On the **Traffic** page, enter your domains. Subdomains are included and listed by name.

NotTonight asks Cloudflare every 5 minutes. The first time it goes back one day. Cloudflare works these numbers out from a sample, so they are estimates. If your plan doesn't say what was blocked, every visit counts as let through, and the page says so.

This was tested against a pretend Cloudflare only, not yet with a real account.

## What is kept

One line per address, per day and per place, for 7 days. Of one day, the 50,000 busiest are kept. It is left out of backups. Removing a server removes what it counted.

## Forecast

The forecast counts the bans of the last 4 weeks. It is plain counting, without AI, and it needs a week of bans first.

- **Next 24 hours** is the average of the past week, with the range most days fall in.
- **Busiest time** only shows when three hours clearly stand out.
- **Networks likely to attack again** are those that came back in more than one week, or sent three or more attackers. Under the title you can read how well the list would have done a week ago.

Blocking a network also blocks everyone else in it, so pick a time limit.
