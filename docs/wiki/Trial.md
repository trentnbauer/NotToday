# Trying it out

A careful way to start with NotToday next to what you have now. Do one step, check it, and only then do the next. Nothing is blocked before step 6, and your old pages keep running until step 10.

These steps were practised on four pretend servers, one with the [ComposeFiles](https://github.com/trentnbauer/ComposeFiles) honeypot. They have not been done on real servers yet.

## 1. Check that the image can be downloaded

On the server that will run NotToday:

```bash
docker pull ghcr.io/trentnbauer/nottoday:latest
docker info --format '{{.DockerRootDir}}'
```

**Good:** the first one ends with *Downloaded newer image*. *Denied* means that no version has been published yet, or that the package is still private on GitHub.

If the second one shows `/var/snap/docker/…`, Docker came from snap. Read [If a container won't start](Installation#if-a-container-wont-start) before you go on.

## 2. Install it with one engine

Follow [Installation](Installation), and [add only one of your engines](Installation#add-your-engines). Leave the honeypot for step 7.

**Good:** `docker compose ps` says *healthy*, and the Servers page says *Connected* next to that engine and next to *NotToday*, the one it comes with.

## 3. Put your own addresses on the never-block list

Add your public address at home on *Never block*, under *Settings → Blocking*, and any other place you sign in from. Mobile phones change address all the time, so leave yours off: you need it for the test in step 6.

**Good:** your home address is in the list. A site such as [ifconfig.me](https://ifconfig.me) shows which one it is.

## 4. Add one server

Pick one that you can also reach another way than over the internet, such as from home. [Add it](Blocking#add-a-server), and share your engine with it on the Servers page.

**Good:** within half a minute the Servers page says *Test mode, not blocking*, and *On its list* is about the number of addresses on the Decisions page.

## 5. Leave it in test mode for a few days

Look at the Decisions page once a day.

**Good:** every address on it is a stranger. If you see one you know, choose *Unblock* and add it to the never-block list.

If new entries are *waiting*, the safety stop did its work. That is normal the first time you share an engine with more than 200 bans. Look at them, then choose *Accept them*.

## 6. Start blocking, and try it

On the Servers page, choose *Start blocking* for this one server. Then test it with a phone on mobile data, with Wi-Fi off:

1. Open something on that server that is not behind Cloudflare. It loads.
2. Find the phone's address at [ifconfig.me](https://ifconfig.me), and block it for one hour on the Decisions page. *Blocked by hand* has to be shared with the server on the Servers page.
3. Wait half a minute and open it again. It doesn't load any more.
4. Choose *Unblock*. Within half a minute it loads again.

**Good:** all four happen. Always do the last one: a mobile address is often shared with other people.

If something goes wrong, choose *Pause blocking*, which is on every page, or *Back to test mode* for this one server. Without NotToday, `docker compose -f compose.blocker.yaml down` on the server lifts every block.

## 7. Add the honeypot

Add its engine to `.env`, run `docker compose up -d`, and share it with the server. Then let NotToday [read its logs](Honeypot#connect-it). Don't put a blocker on the honeypot, and don't let it reach NotToday.

Touch the honeypot with the phone on mobile data, as an attacker would.

**Good:** the phone is on the Decisions page within half a minute, with what it did, and the server no longer answers it. Unblock it afterwards.

To try again, use another address or wait an hour. The ComposeFiles honeypot reports each address at most once an hour, so a second touch right after unblocking does nothing.

## 8. Add your other servers

One at a time: add it, share with it, a day in test mode, then *Start blocking*. Do the same for the other engines.

**Good:** the Servers page shows every server and engine without a warning.

## 9. Test the way back

1. Under *Settings → Backups*, make a backup and download it. Keep it on another machine.
2. Restart one server.

**Good:** you have the file, and a minute after the restart the server is back on the Servers page with its list.

## 10. Switch the old pages off

Do this when NotToday has run for two weeks without a surprise.

### The CrowdSec Web UI

Compare these for the last 24 hours, one engine at a time:

| In the Web UI | In NotToday | They should |
|---|---|---|
| Alerts | *Alerts*, with that engine chosen | Be the same, apart from imported lists |
| Active decisions | *Decisions* | Have the same addresses. NotToday shows an address once, also when several engines caught it |

NotToday leaves out CrowdSec's community list and lists that were loaded into an engine, so the Web UI can show thousands more. It also leaves out private addresses.

Then stop it with `docker compose down`, without `-v`, so that `docker compose up -d` brings it back.

### Grafana, Loki and Alloy

[Copy the old history](Honeypot#copy-the-old-history) first. Then compare the four numbers at the top of both pages, each for the last 24 hours and the last 30 days:

| In Grafana | On the Honeypot page |
|---|---|
| Visits | visits |
| Different addresses | different addresses |
| Logins tried | logins tried |
| Commands typed | commands typed |

They count the same things, and were equal in practice with the same logs. A small difference is fine when a page was opened a little later. If they are far apart, copy the history again: nothing is counted twice. Also compare *Top usernames* and *Top passwords*.

The map can look different: Grafana places a dot per city, NotToday one per country.

Then stop it with `docker compose down`, without `-v`. Keep its volumes for a month: they are the only other copy of the old history. After that, also remove the old `logpull` line from `authorized_keys` on the honeypot.
