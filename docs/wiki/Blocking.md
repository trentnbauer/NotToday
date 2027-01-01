# Blocking

NotToday reads the bans from your CrowdSec engines every 10 seconds and works out what each server should block. A small container on each server, the **blocker**, asks for that list and enforces it with the server's own firewall (nftables).

### Share decisions between CrowdSec engines

A source engine can publish its active bans into one or more destination engines. Set `CONFIG_INSTANCES_n_REPLICATE_TO` on the source engine to a comma-separated list of destination engine IDs (the `CONFIG_INSTANCES_n_ID` values). NotToday creates a corresponding decision in each destination LAPI; that engine's own bouncers then enforce it. When the source ban expires or is lifted, NotToday removes its mirrored decision. Replicated decisions are marked and are not forwarded again, so engines do not form a replication loop.

The destination must also be configured as an engine in NotToday, with a machine login and password. Machine credentials can create and delete decisions; bouncer API keys are read-only. Keep the login private. The destination machine login must be approved on its CrowdSec engine. This is separate from sharing bans with NotToday's custom blockers below.

## Add a server

1. Add your own public address on **Never block**, under *Settings → Blocking*, first.
2. On the **Servers** page, choose *Add a server*. NotToday shows two lines with the server's key, once.
3. On that server, put the two lines in a `.env` file and start the blocker next to it:

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/linux.yaml
   docker compose -f linux.yaml up -d
   ```

4. On the **Servers** page, choose which engines share their bans with it.
5. It is now in **test mode**: it counts what it would have stopped and blocks nobody. When the numbers look right, choose *Start blocking* on the Servers page.

The server needs Linux with nftables, which every current distribution has. The blocker covers the server itself and its Docker containers.

Websites behind Cloudflare are not covered: their visitors arrive from Cloudflare, so the server's firewall never sees the real address. The Cloudflare blocker below does that.

## Websites behind Cloudflare

One blocker covers every domain on your Cloudflare account. It runs on any machine with Docker.

1. [Make an API token](https://dash.cloudflare.com/profile/api-tokens) with these permissions:

   | Scope | Permission | Level |
   |---|---|---|
   | Account | Account Filter Lists | Edit |
   | Zone | Zone WAF | Edit |
   | Zone | Zone | Read |
   | Zone | Analytics | Read (only to count visits) |

2. On the **Servers** page, choose *Add a server*, and *Cloudflare* as what does the blocking.
3. Put the lines it shows in `.env`, with the token, your account ID (in the dashboard's address, after `dash.cloudflare.com/`) and your domains with commas between them. Then:

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/cloudflare.yaml
   docker compose -f cloudflare.yaml up -d
   ```

4. Share engines with it and start blocking, as with any server.

It makes one list called `nottoday` on the account, and one rule on each domain, *Blocked by NotToday*, that goes first. In test mode the rule is there but switched off. It changes nothing else at Cloudflare.

- The Free plan has room for one list. If you already use yours, the blocker says so on the Servers page.
- A change reaches Cloudflare within a minute.
- The counts are Cloudflare's estimates and run a few minutes behind.
- Stopping the blocker removes the rules. If it was killed instead, delete the rule in the dashboard under *Security*.

This is tested against a pretend account, not yet against a real one. CI only checks that the real Cloudflare answers.

### Check for a person instead of blocking

Tick this under a Cloudflare server on the *Servers* page, and Cloudflare shows visitors on the list its own check page (a *Managed Challenge*) instead of blocking them. Most people pass without doing anything, and most programs don't. It suits long shared lists, where a real visitor may be on by accident. Blocking stays the default.

| What does the blocking | Can it check for a person? |
|---|---|
| Cloudflare | Yes, for websites behind it. |
| Linux server, Proxmox VE, UniFi | No, only block. A firewall stops a visitor before there is a page to show. |
| NotToday's own pages | Yes, with [Turnstile](Protection#a-check-instead-of-a-ban). |

- It needs no Turnstile keys and no extra permission on the token.
- Who passes is let in for 30 minutes. Change that at Cloudflare, under *Challenge Passage* in the domain's security settings.
- Apps, feeds, webhooks and other programs can't pass, so for them it is a block. Parts of a website that load data in the background can fail too, until the visitor has passed on a normal page.
- *Stopped* counts the visits that were asked and didn't pass. If your plan doesn't tell NotToday who passed, no count is shown.
- The Cloudflare blocker has to be as new as NotToday. An older one keeps blocking.

## Every machine on Proxmox VE

One blocker covers every host, virtual machine and container of a cluster, through Proxmox's own firewall.

**Read this first.** Proxmox's firewall is off until you switch it on, and switching it on closes every host to everything but your local network. Keep an SSH session open while you do it, and read [Proxmox's firewall guide](https://pve.proxmox.com/wiki/Firewall). NotToday never switches it on or off.

1. In Proxmox, make a role with `Sys.Audit` and `Sys.Modify`, a user, and an API token for that user, and give both the role on `/`. `Sys.Modify` can change more than the firewall, so keep the token safe.
2. On the **Servers** page, choose *Add a server*, and *Proxmox VE* as what does the blocking.
3. Put the lines it shows in `.env`:
   - `PROXMOX_URL`: such as `https://192.0.2.20:8006`;
   - `PROXMOX_TOKEN_ID`: such as `nottoday@pve!blocker`, and its secret;
   - `PROXMOX_FINGERPRINT`: the SHA-256 fingerprint of the host's certificate, unless it has a trusted one. `pvenode cert info` shows it.

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/proxmox.yaml
   docker compose -f proxmox.yaml up -d
   ```

4. Share engines with it. In test mode it writes nothing at Proxmox. *Start blocking* when you are ready.

It adds the addresses to the datacenter's `blacklist` IP set, marked *NotToday*. Entries of your own stay. The addresses of the hosts and those in the `management` IP set, aliases included, are never added. A machine is only covered when the firewall is on for the datacenter, for the machine and on its network card.

- A long list takes a few minutes the first time, because Proxmox takes one address at a time.
- Proxmox can't tell how many visits it stopped, so no count is shown.
- Stopping the blocker removes its entries.

**This has never run on a real Proxmox.** It is written from Proxmox's source code and tested against a pretend one. Try it on a machine you can reach without the network.

## Your whole network, at a UniFi gateway

One blocker covers everything behind a UniFi gateway. It uses UniFi's official API and the zone-based firewall, so it needs both: UniFi Network 10.1 or later on a console with UniFi OS, and the zone-based firewall switched on. NotToday never switches it on.

1. In UniFi Network, open *Integrations* and make an API key, as an admin who may change the firewall. The key can do everything that admin can, so keep it safe.
2. On the **Servers** page, choose *Add a server*, and *UniFi* as what does the blocking.
3. Put the lines it shows in `.env`:
   - `UNIFI_URL`: the console's address, such as `https://192.0.2.1`;
   - `UNIFI_API_KEY`: the key;
   - `UNIFI_SITE`: the site's name, only when the console has more than one;
   - `UNIFI_FINGERPRINT`: the SHA-256 fingerprint of the console's certificate, unless it has a trusted one. This shows it:

   ```bash
   openssl s_client -connect 192.0.2.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/unifi.yaml
   docker compose -f unifi.yaml up -d
   ```

4. Share engines with it. In test mode it writes nothing at UniFi. *Start blocking* when you are ready.

It makes lists named *NotToday IPv4 1* and so on, and for each list one policy per zone that drops what comes from *External*. Lists and policies of your own stay.

- **UniFi goes through its policies in order, and the first one that fits wins.** If you have a policy of your own that allows visitors from *External*, check that NotToday's come before it. Otherwise that policy still lets blocked addresses in. NotToday doesn't check this.
- Devices on your network can't get an answer from a blocked address either.
- New bans are gathered for up to a minute, because each change makes the gateway load its firewall again.
- UniFi doesn't tell NotToday how many visits it stopped, so no count is shown.
- Stopping the blocker removes its lists and policies.
- How many addresses a gateway can take depends on the model. *Most it can take* starts at 5,000: look at the gateway's memory before you raise it.

**This has never run on a real UniFi console.** It is written from Ubiquiti's description of the API and tested against a pretend one. Try it at a moment when you can reach the console from inside your network.

## Your whole network, at a MikroTik RouterOS router

One blocker covers IPv4 and IPv6 traffic behind a RouterOS 7 router. It uses the RouterOS REST API and two address lists, one for each IP family. It does not create or change firewall rules.

1. In RouterOS, create a dedicated user with REST API read and write permissions. Enable `www-ssl`; do not expose the REST API over plain HTTP.
2. Create the two drop rules once, in a terminal. Change `WAN` if your WAN interface list has another name:

   ```routeros
   /ip/firewall/raw/add chain=prerouting action=drop in-interface-list=WAN src-address-list=nottoday comment="NotToday IPv4"
/ipv6/firewall/raw/add chain=prerouting action=drop in-interface-list=WAN src-address-list=nottoday comment="NotToday IPv6"
   ```

3. On the **Servers** page, choose *Add a server*, and *MikroTik RouterOS* as what does the blocking. Put the lines it shows in `.env`:
   - `ROUTEROS_URL`: the router's HTTPS address, such as `https://192.0.2.1`;
   - `ROUTEROS_USER` and `ROUTEROS_PASSWORD`: the dedicated API user;
   - `ROUTEROS_FINGERPRINT`: the SHA-256 fingerprint of its certificate, unless it has a trusted one;
   - `ROUTEROS_LIST`: optional address-list name, default `nottoday`.

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/routeros.yaml
   docker compose -f routeros.yaml up -d
   ```

4. Share engines with it. In test mode it writes no new entries to RouterOS. *Start blocking* when you are ready.

NotToday marks its own entries with the comment *NotToday*, and only removes those. Your other entries stay. IPv4 and IPv6 are kept in their respective RouterOS address-list menus. The firewall rules above drop traffic arriving from the WAN; they also affect replies from those addresses to connections your LAN opened, as RouterOS raw rules run before connection tracking.

- **Put the public address you use to manage the router on Never block first.** Otherwise a ban could cut off your management connection.
- The blocker does not create or enable firewall rules. You must create both rules yourself and check their interface list and order.
- This has been tested against a pretend RouterOS API, not a physical router. Try it when you have another way to reach the router.

## Your whole network, at an OPNsense firewall

One blocker updates a dedicated *External* alias through OPNsense's firewall API. Create the alias and the firewall rule yourself; the blocker changes only the alias entries.

1. In OPNsense, create an API key for a user with access to **Firewall: Alias utilities**.
2. Under **Firewall → Aliases**, create an alias named `NOTTODAY` (or another name you set in `OPNSENSE_ALIAS`) with type **External (advanced)**. Keep it dedicated to NotToday.
3. Create a firewall rule that blocks traffic from this alias on the WAN interface. Put it above broad allow rules. Do not enable or change the firewall on NotToday's behalf.
4. On the **Servers** page, choose *Add a server*, and *OPNsense* as what does the blocking. Set `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, and optionally `OPNSENSE_FINGERPRINT` and `OPNSENSE_ALIAS` in `.env`.

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/opnsense.yaml
   docker compose -f opnsense.yaml up -d
   ```

5. Share engines with it. In test mode it removes entries from the dedicated alias, but does not add any. *Start blocking* when you are ready.

The External alias is intentionally separate from normal configured aliases: its contents are populated at runtime and are not persisted as a normal static alias. The blocker owns the whole alias, so **do not put your own addresses in it**. Only the dedicated alias should be referenced by the NotToday firewall rule.

- Put the public address you use to manage the firewall on **Never block** first.
- The blocker does not create, enable or reorder firewall rules. Confirm the rule matches both IPv4 and IPv6 traffic and is placed correctly.
- This is tested against a pretend API, not a physical OPNsense firewall. Test it with another management path available.

## Your whole network, at a pfSense firewall

This blocker uses the community **pfSense-pkg-RESTAPI v2** package to update a dedicated Network alias. The API package is not part of the base pfSense installation.

1. Install and enable **pfSense-pkg-RESTAPI v2**. Create an API key for a user with privileges to read and update firewall aliases and apply firewall changes.
2. Under **Firewall → Aliases**, create a Network alias named `NOTTODAY` (or the name set in `PFSENSE_ALIAS`). Keep it dedicated to NotToday.
3. Create a firewall rule that blocks traffic from this alias on the WAN interface. Put it above broad allow rules. Do not ask NotToday to create or enable firewall rules.
4. On the **Servers** page, choose *Add a server*, and *pfSense* as what does the blocking. Set `PFSENSE_URL`, `PFSENSE_API_KEY`, and optionally `PFSENSE_FINGERPRINT` and `PFSENSE_ALIAS` in `.env`.

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotToday/main/blockers/pfsense.yaml
   docker compose -f pfsense.yaml up -d
   ```

5. Share engines with it. In test mode the dedicated alias is emptied, so the rule matches nobody. *Start blocking* when ready.

The blocker replaces the address and detail arrays of the dedicated alias and asks pfSense to apply the change. **Do not put your own addresses or other entries in this alias.** Your firewall rule and all other aliases are left alone.

- Put the public address you use to manage the firewall on **Never block** first.
- The blocker does not create, enable or reorder firewall rules. Confirm the rule matches IPv4 and IPv6 and is placed correctly.
- This has mock API tests only; it has not been tested on a physical pfSense installation. Try it with another management path available.

## Block whole countries

Choose *Countries* next to a server on the **Servers** page, and nobody from the countries you tick gets into that server. Each server has its own choice, and a server in test mode only counts them, so you can see first how many visitors it would stop.

| What does the blocking | How it blocks a country |
|---|---|
| Linux server | With every network registered in that country, from a list that is read again every day. |
| Cloudflare | With Cloudflare's own knowledge of where a visitor is, in the same rule as the block list. With *Check for a person* ticked, these visitors get the check too. |
| Proxmox VE | It can't. Proxmox takes one address at a time, and a country has thousands of networks. |
| UniFi | It can't yet. UniFi has its own country blocking, in its own settings. |

**Don't lock yourself out.** Put your own public address on **Never block**, under *Settings → Blocking*, first. NotToday warns you when you choose the country you are in:

- When it sees your public address, it puts that address on the never-block list by itself. Your phone, or a new address from your provider, is still blocked.
- When you are at home it can't see your public address, so it goes by your browser's clock, or only reminds you.

If it goes wrong, *Pause blocking* in the menu under your name, `BLOCKING_DISABLE=true` or stopping the blocker lifts it. Home and private addresses always get in.

What to know before you use it:

- The never-block list and ticked allowlists always win. Answers to connections the server made itself get through, so updates and downloads from a blocked country keep working.
- **Services count as visitors.** The United States holds more than a third of all IPv4 addresses, including most cloud services: blocking it also blocks outside monitoring, webhooks and the checks some certificate providers make.
- It is not exact. The Linux list says where a network is registered, which isn't always where it is used, and anyone can use a VPN in another country. Cloudflare may put an address in another country than the list does.
- Countries don't count towards a server's limit and don't set off the safety stop, because you chose them yourself. A server takes up to 100,000 networks of countries. The United States, China, Russia and Brazil together have about 74,000.
- When a country's list suddenly grows by more than half, or can't be read, the last good copy stays in use and you get an alert.
- Cloudflare's rule has room for about 200 never-block addresses. With more, it blocks no country and says so.
- The blocker has to be as new as NotToday. The Servers page says when it is too old.

The networks come from [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks), which is free to use for anything (CC0) and made from what the five internet registries publish. NotToday fetches only the countries you chose, from GitHub.

The Linux side is tested in CI with a real firewall and the real list. The Cloudflare side is tested against a pretend account, not yet against a real one.

## Look at one country, scenario or engine

Choose a country on the map of the *Overview*, or a CrowdSec scenario under it, and the whole page is about those attackers. Choose it again, or *Show everything*, to go back. The engine you choose in the top bar also counts on the *Decisions* and *Alerts* pages.

The headline then counts attackers and not connections, because servers only report how many connections they stopped, not whose. How many were stopped over time is kept for 400 days. It is counted by the hour from the version that added this. Days before that are shown as far as they were kept, which was 30 days.

## Block an address by hand

*Block an address* on the *Decisions* page asks for the address or network, for how long, and where to block it. The next block starts with the same servers ticked, and the *Blocked by hand* lines on the *Servers* page change along. Blocks you made earlier stay where they are. Changing those lines on the *Servers* page does move the earlier ones.

Next to the search you can choose to see only what was blocked by hand, or also the blocks of the last 30 days that ended.

## See what a blocked address did

Choose an address on the *Decisions* page, or an address under *Latest blocks* on the *Overview*. It shows who caught it and how often it was blocked, the usernames, passwords and commands it tried on the [honeypot](Honeypot), your engines' alerts about it with their log lines, and its history. For a blocked network it shows this for all its addresses together.

Usernames and commands come from the honeypot. For an address only another engine caught, *Log lines* shows what that engine wrote down, as long as it keeps it.

## Ask CrowdSec about an address

CrowdSec collects reports from everyone who runs it. With a key for its CTI (threat intelligence), the details of a blocked address, and of an alert, get an *Ask CrowdSec* button. It shows whether CrowdSec finds the address malicious and how sure it is, what others reported it for, whose network it is in, and whether it may be harmless, such as a known scanner.

1. Sign in at [app.crowdsec.net](https://app.crowdsec.net/), open *Settings → CTI API Keys* and make a key. The free plan includes one.
2. Save it in NotToday under *Settings → General → CrowdSec CTI*, or as `CTI_KEY` in `.env`.

- **The limit.** A free key has [120 questions a month](https://docs.crowdsec.net/u/cti_api/intro). So NotToday only asks when you press the button, or use *Check IP* in the menu under your name. It shows the last answer until then, and asks about the same address once a day at most. Answers are kept for 90 days.
- **What CrowdSec sees.** The address you ask about, and your key. Nothing else about you or your servers.
- **It blocks nobody.** It only helps you decide. Networks and home addresses can't be asked about.
- People who [look without signing in](Sign-in#looking-without-signing-in) see neither the button nor the answers.

**This has not been tried with a real key yet.** It is written from CrowdSec's documentation and tested against a pretend one.

## Share bans between CrowdSec engines

On the **Servers** page, *Syncing* lets you choose which CrowdSec engines share decisions with one another, alongside the existing selectors for your blockers. Select an engine on the left, then select only the destination engines that should receive its bans. NotToday creates a local decision on each selected destination engine, so that engine's own bouncers enforce it. It keeps the remaining block time, removes the mirrored decision when the source ban is lifted or expires, and marks mirrored decisions so they are not sent back around the network.

The destination engine's machine login must be able to create and delete decisions. A bouncer key is not sufficient. Engines are not linked automatically: no decisions are copied until you select a destination.

## Who comes back

An engine usually bans someone for 4 hours. Many attackers just wait and return, so NotToday blocks them for longer each time they are caught again after a block ended, on every server that gets that engine's bans:

| Caught | Blocked for at least |
|---|---|
| The first time | as long as the engine says |
| The second time | 1 day |
| The third time | 7 days |
| The fourth time | 30 days |
| After that | the longest block, 30 days unless you change it |

- Change the longest block under *Settings → General*, or with `REPEAT_MAX_DAYS`. `0` switches this off, also for who is blocked now.
- Being caught by several engines, or again while still blocked, counts as one time. It does start the block afresh.
- *Unblock* works as always, and starts their count again. So a test of yours doesn't count.
- If you lift a ban on the engine itself, with `cscli`, NotToday lifts it too. That only works until the engine's own ban ends. After that, unblock them in NotToday.
- Bans made by hand keep the time you chose. Networks and never-block addresses are never blocked for longer.
- Someone who stays away for 90 days after their last block starts over, because by then the address may be someone else's.
- The longer block is kept in NotToday. If you connect one CrowdSec engine to another on the **Servers** page, NotToday also writes the selected bans to the destination engine as local decisions. Its own bouncers then enforce them. Other engines receive nothing unless you select them.

## Unblock someone

*Unblock* lifts a ban on every engine and server. If an engine is offline, it is told once it answers. A new attack after that bans the address again, as soon as the engine reports it. Some scenarios wait before they report the same address again: the [ComposeFiles](https://github.com/trentnbauer/ComposeFiles) honeypot waits an hour. Unblocking one address also lifts a banned network that contains it.

*Unblock me* does this for the address you are visiting from. From home NotToday usually sees your private address, so find your public one in the list instead.

## Lists

A list is a set of addresses and networks that you didn't catch yourself. Add one on the **Servers** page to block it, or on **Never block**, under *Settings → Blocking*, to always let it through.

- Pick a ready-made list, paste a link, or type the addresses in. A link can be plain text, CSV or the JSON that Spamhaus uses.
- NotToday shows what it read before you save, and points out lines it can't read.
- A new block list blocks nobody until you share it with a server.
- Linked lists are read again once a day. If a link breaks, the last good copy stays in use and you get an alert.
- When a server's limit is reached, its own bans go first and shared lists fill what is left.

The ready-made lists are [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), networks run by criminals, and [IPsum](https://github.com/stamparm/ipsum), addresses that five or more public lists name.

## Warnings

The **Decisions** page shows a notice when:

- far more attackers than usual were caught in the last hour: at least 20, and five times the normal hour of the past week;
- an engine or a blocker has not answered for 5 minutes;
- an engine has read no log line for 24 hours. This needs the engine's metrics address, see `CONFIG_INSTANCES_0_METRICS_0_URL` in [Environment variables](Environment-variables);
- a blocker has reported a problem for 5 minutes, such as a refused API token;
- a linked list, or the list of a country you block, can't be read.

## Check an address

*Check IP* in the menu under your name says whether an address is blocked, since when and why, or whether it is on one of your lists or the never-block list. From there you can block it, unblock it or see the details. With a [CrowdSec key](#ask-crowdsec-about-an-address), CrowdSec is asked as well.

## Pause blocking

If something is blocked by mistake, choose *Pause blocking*. It is in the menu under your name, on every page. Every server goes into test mode on its next check, usually within half a minute, and nobody is blocked anywhere. As long as it lasts, every page says so at the top.

*Resume blocking* puts each server back as it was, so one that was already in test mode stays there. To keep one server from blocking after that, choose *Back to test mode* for it on the Servers page before you resume.

- Attackers are still caught and added to the list during a pause.
- A pause survives a restart, and restoring a backup doesn't end or start one. The weekly summary mentions it.
- A server that can't reach NotToday doesn't hear about the pause, and keeps its last list for up to 4 hours. Stop its blocker instead.
- Who is kept out of NotToday itself doesn't change. That has a [switch of its own](Protection).

## Attack mode

When you are under attack and the list can't keep up, choose *Under Attack?* in the top bar and confirm. On its next check, usually within half a minute, every server blocks everyone, also servers in test mode. Your websites stop working for visitors until you choose *Turn off attack mode*, which is at the top of every page for as long as it lasts. Then each server goes back to its own list and mode. These still get in:

- home and private addresses;
- the address of whoever turned it on, when NotToday sees a public one. In IPv6 that is the whole home (its /64);
- the never-block list, and [allowlists](Alerts#allowlists) you ticked;
- your other servers, at the address they ask NotToday from, so they hear that it is over.

Answers to connections a server made itself get through too, so it can still download and send mail.

- **Turning it off from outside.** If your address changes, or you reach NotToday through a proxy such as Cloudflare's, you may be shut out as well. Use your home network, or put the proxy's or your VPN's address on the never-block list beforehand. A [Cloudflare Tunnel](Cloudflare-tunnel) keeps working. `BLOCKING_DISABLE=true` in `.env` also ends it.
- **Engines on other networks.** When NotToday reads an engine over the internet, put NotToday's public address on the never-block list, or the engine's server blocks it meanwhile.
- **MikroTik RouterOS.** Attack mode leaves it out, and it keeps its normal list. Its rules drop traffic before the router knows what is an answer, so your own network would lose the internet.
- **UniFi.** Update the UniFi blocker first. An older one keeps its normal list in attack mode, because its rules would also stop the answers that devices at home are waiting for.
- CrowdSec's own bouncers aren't run by NotToday, so they only keep blocking what they did.
- It survives a restart, and restoring a backup doesn't end or start it. The weekly summary mentions it. It can't be combined with a pause.

## Safety rules

- Home and private addresses, and answers to connections the server made itself, are always let through.
- The never-block list always wins, and so do [allowlists](Alerts#allowlists) you ticked. If a banned network contains an address on it, everything around that address is still blocked.
- You can't block your own address by hand. NotToday can only tell when it sees your public address.
- **Safety stop:** when a list has more than 200 entries and has grown to more than three times its last size, the new entries wait until you accept them. Removals still go through. Large networks also wait when the whole list would block more than four /8 networks (2% of the internet), or four /16 networks in IPv6. So a broken list or a hacked engine can't shut out most of the internet with a few lines. Sharing a busy engine with a new server sets this off too.
- Each server has a limit on its list, 5,000 by default. The newest bans go first.
- When NotToday can't be reached, a server keeps its last list for up to 4 hours, then lifts every block.
- When an engine can't be reached, its last known bans stay until they expire.
- **Pause blocking** puts every server in test mode with one tap, see below.
- `BLOCKING_DISABLE=true` in NotToday's `.env` puts every server back in test mode at once.
- Stopping a blocker lifts every block. If the Linux one was killed instead, `sudo nft delete table inet nottoday` does the same.

CrowdSec's community block list is not used, only what your own engines caught and the lists you add. Lists that were loaded into an engine, with `cscli decisions import` or crowdsec-blocklist-import, are left out too: they would fill every server's list. Add such a list on the Servers page instead.
