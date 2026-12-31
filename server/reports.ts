// Reports who attacked the honeypot to AbuseIPDB, a public database of bad addresses. Off until there is a key and someone switches it on.
// A report is public, so it holds counts and times only: nothing an attacker typed, and nothing about the honeypot itself.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { contains, isPrivate, parseNet } from '../lib/net.ts';
import { log, neverNets } from './bans.ts';
import { explain } from './engines.ts';
import type { Settings } from './settings.ts';

const URL = 'https://api.abuseipdb.com/api/v2/report', HOUR = 3_600_000, DAY = 24 * HOUR;
/** What was attacked, with AbuseIPDB's numbers for it (abuseipdb.com/categories). Cowrie's own ports are here too. */
const SSH: [string, number[]] = ['SSH', [18, 22]], TELNET: [string, number[]] = ['Telnet', [18, 23]], WEB: [string, number[]] = ['web login', [18, 21]];
const SERVICES: Record<number, [string, number[]]> = { 21: ['FTP', [5, 18]], 22: SSH, 2222: SSH, 23: TELNET, 2223: TELNET, 80: WEB, 443: WEB, 1433: ['Microsoft SQL', [18]], 3306: ['MySQL', [18]], 3389: ['Remote Desktop', [18]], 5900: ['VNC', [18]], 6379: ['Redis', [15]] };
// Someone who tried a login or typed a command. Only looking isn't enough: search engines look too. It also proves that the address is real,
// which AbuseIPDB asks for: a port scan or a UDP packet can carry anybody's address.
const TRIED = "(username <> '' OR password <> '' OR command <> '' OR (port = 6379 AND detail <> ''))";

type Catch = { ip: string; logins: number; commands: number; first: number; last: number; ports: string };
export function reportOf(c: Catch): { ip: string; categories: string; comment: string; timestamp: string } {
  const services = [...new Set(c.ports.split(',').map((p) => SERVICES[Number(p)]).filter(Boolean))], time = (t: number) => new Date(t).toISOString().slice(0, 16).replace('T', ' ');
  const categories = new Set([...services.flatMap(([, n]) => n), ...(c.commands ? [15] : []), ...(c.logins ? [18] : [])]);
  return {
    ip: c.ip, categories: [...categories].sort((a, b) => a - b).join(','), timestamp: new Date(c.last).toISOString(),
    comment: `Honeypot${services.length ? ` (${services.map(([name]) => name).join(', ')})` : ''}: login attempts ${c.logins}, commands ${c.commands}. First ${time(c.first)}, last ${time(c.last)} UTC.`,
  };
}

export function createReports(db: DatabaseSync, settings: Settings, doFetch: typeof fetch = fetch) {
  let busy = false, problem = '', pause = 0, paused = '';
  const key = () => settings.get('ABUSEIPDB_KEY'), on = () => settings.on('ABUSEIPDB_REPORT') && !!key();
  const done = db.prepare('INSERT OR REPLACE INTO reports VALUES (?, ?)');

  /** Who to report now: each address once a day at most, and an hour after it began, so there is time to unblock whoever was only testing. */
  function due(now: number): Catch[] {
    db.prepare("INSERT OR IGNORE INTO reports VALUES ('', ?)").run(now); // when it was switched on: what happened before is not reported
    db.prepare("DELETE FROM reports WHERE ip <> '' AND at <= ?").run(now - DAY);
    const from = Math.max(now - DAY, (db.prepare("SELECT at FROM reports WHERE ip = ''").get() as { at: number }).at);
    const rows = db.prepare(`SELECT ip, count(CASE WHEN command = '' AND port <> 6379 AND ${TRIED} THEN 1 END) AS logins, count(CASE WHEN command <> '' OR (port = 6379 AND detail <> '') THEN 1 END) AS commands,
      min(CASE WHEN ${TRIED} THEN at END) AS first, max(CASE WHEN ${TRIED} THEN at END) AS last, coalesce(group_concat(DISTINCT CASE WHEN ${TRIED} OR port IN (22, 23, 2222, 2223) THEN port END), '') AS ports
      FROM honeypot WHERE at > ? AND at <= ? AND ip NOT IN (SELECT ip FROM reports) GROUP BY ip HAVING first <= ? ORDER BY first`).all(from, now, now - HOUR) as Catch[];
    if (!rows.length) return rows;
    // Never someone who is always let through, was unblocked by hand, or signed in to NotTonight from there.
    const people = [...(db.prepare('SELECT target AS ip FROM unblocks').all() as { ip: string }[]), ...(db.prepare('SELECT ip FROM sessions').all() as { ip: string }[])].map((x) => parseNet(x.ip)).filter((n) => n !== null);
    const spared = [...neverNets(db), ...people];
    return rows.filter(({ ip }) => { const net = parseNet(ip); return net && !isPrivate(net) && !spared.some((n) => contains(n, net)); });
  }

  /** Sends one report. False: stop for now. */
  async function send(c: Catch, now: number): Promise<boolean> {
    const wait = (text: string, ms: number) => { if (text !== problem) console.log(`AbuseIPDB: ${text}`); problem = text; pause = now + ms; paused = key(); return false; };
    let r: Response;
    try {
      r = await doFetch(URL, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { Key: key(), accept: 'application/json', 'user-agent': 'nottonight' }, body: new URLSearchParams(reportOf(c)) });
      await r.body?.cancel();
    } catch (e) { return wait(explain(e, 10), 10 * 60_000); }
    if (r.status === 401) return wait(tx('AbuseIPDB refused the key.'), HOUR);
    if (r.status === 403) return wait(tx('AbuseIPDB doesn’t let this account report.'), HOUR);
    if (r.status === 429 && r.headers.has('retry-after')) return wait(tx('Today’s limit at AbuseIPDB is reached. The rest waits until it lifts.'), Math.min(DAY, Math.max(60, Number(r.headers.get('retry-after')) || 3600) * 1000));
    if (r.status >= 500) return wait(tx('It answered with an error ({status}).', { status: r.status }), 10 * 60_000);
    done.run(c.ip, now); // also when this one was turned down (reported a moment ago, or not valid): asking again changes nothing
    problem = '';
    if (r.ok) log(db, c.ip, tx('Reported to AbuseIPDB'), '');
    else console.log(`AbuseIPDB: a report was turned down (HTTP ${r.status})`);
    return true;
  }

  return {
    /** Runs every minute. Never throws. */
    async tick(now = Date.now()): Promise<void> {
      if (busy) return;
      busy = true;
      try {
        if (!on()) { problem = ''; pause = 0; db.prepare("DELETE FROM reports WHERE ip = ''").run(); return; }
        if (now < pause && paused === key()) return;
        for (const c of due(now).slice(0, 30)) if (!on() || !await send(c, now)) return;
      } catch (e) { console.error(e); } finally { busy = false; }
    },
    view: () => ({ on: on(), problem, ...db.prepare("SELECT count(*) AS today, max(at) AS last FROM reports WHERE ip <> '' AND at > ?").get(Date.now() - DAY) as { today: number; last: number | null } }),
  };
}
export type Reports = ReturnType<typeof createReports>;
