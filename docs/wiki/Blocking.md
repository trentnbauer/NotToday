# Blocking

NotTonight reads the bans from your CrowdSec engines every 10 seconds and works out what each server should block. A small container on each server, the **blocker**, asks for that list and enforces it with the server's own firewall (nftables).

## Add a server

1. Add your own public address on the **Never block** page first.
2. On the **Servers** page, choose *Add a server*. NotTonight shows two lines with the server's key, once.
3. On that server, put the two lines in a `.env` file and start the blocker next to it:

   ```bash
   curl -O https://raw.githubusercontent.com/trentnbauer/NotTonight/main/compose.blocker.yaml
   docker compose -f compose.blocker.yaml up -d
   ```

4. On the **Sharing** page, choose which engines share their bans with it.
5. It is now in **test mode**: it counts what it would have stopped and blocks nobody. When the numbers look right, choose *Start blocking* on the Servers page.

The server needs Linux with nftables, which every current distribution has. The blocker covers the server itself and its Docker containers.

Websites behind a Cloudflare tunnel are not covered: their visitors arrive from Cloudflare, so the server's firewall never sees the real address.

## Unblock someone

*Unblock* lifts a ban on every engine and server. If an engine is offline, it is told once it answers. A new attack after that bans the address again. Unblocking one address also lifts a banned network that contains it.

*Unblock me* does this for the address you are visiting from. From home NotTonight usually sees your private address, so find your public one in the list instead.

## Safety rules

- Home and private addresses, and answers to connections the server made itself, are always let through.
- The never-block list always wins. If a banned network contains an address on it, everything around that address is still blocked.
- You can't block your own address by hand. NotTonight can only tell when it sees your public address.
- **Safety stop:** when a list has more than 200 entries and has grown to more than three times its last size, the new entries wait until you accept them. Removals still go through. Sharing a busy engine with a new server sets this off too.
- Each server has a limit on its list, 5,000 by default. The newest bans go first.
- When NotTonight can't be reached, a server keeps its last list for up to 4 hours, then lifts every block.
- When an engine can't be reached, its last known bans stay until they expire.
- `BLOCKING_DISABLE=true` in NotTonight's `.env` puts every server back in test mode at once.
- Stopping the blocker lifts every block. If it was killed instead, `sudo nft delete table inet nottonight` does the same.

CrowdSec's community block list is not used, only what your own engines caught.
