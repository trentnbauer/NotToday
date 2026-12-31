// Who visits: per address and day, counted by the Linux blockers and by Cloudflare. Kept for 7 days, and off until someone switches it on.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { allowIndex, formatNet, isPrivate, parseNet } from '../lib/net.ts';
import { activeBans, UserError } from './bans.ts';
import { cloudflare, zoneFor } from './cloudflare.ts';
import { transaction } from './db.ts';
import type { Settings } from './settings.ts';
import { type Extra, MOST, visitors } from './visitors.ts';

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
/** Days that are kept, today included. */
export const DAYS = 7;
/** Addresses kept per day and the most one may count to, so a flood from made-up addresses can't fill the disk and sums stay exact. */
export const ROWS = 50_000, TOP = 1e9;
/** Cloudflare's numbers are complete a few minutes after the visit. */
const LAG = 3 * MIN, EVERY = 5 * MIN;
const dayOf = (at: number) => new Date(at).toLocaleDateString('sv'); // the server's own day (TZ), as 2026-12-31
type Site = { domain: string; problem: string; read: number | null; missing: Extra[]; full: boolean };
type Count = { value: string; country: string; passed: number; stopped: number };

export function createTraffic(db: DatabaseSync, settings: Settings, { doFetch = fetch, now = Date.now }: { doFetch?: typeof fetch; now?: () => number } = {}) {
  const sites = new Map<string, Site>(), zones = new Map<string, string>();
  let next = 0, asked = '', busy: Promise<void> | undefined;

  function add(day: string, source: string, counts: Count[]): void {
    const put = db.prepare(`INSERT INTO traffic VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (day, source, value) DO UPDATE SET passed = min(passed + excluded.passed, ${TOP}), stopped = min(stopped + excluded.stopped, ${TOP}), country = CASE WHEN excluded.country = '' THEN country ELSE excluded.country END`);
    for (const c of counts) put.run(day, source, c.value, c.country, Math.min(c.passed, TOP), Math.min(c.stopped, TOP));
    db.prepare('DELETE FROM traffic WHERE rowid IN (SELECT rowid FROM traffic WHERE day = ? ORDER BY passed + stopped DESC LIMIT -1 OFFSET ?)').run(day, ROWS); // the quietest go
  }
  const cursor = (zone: string) => `state:traffic:${zone}`;
  /** One domain, from where the last read ended, at most an hour at a time and a day back. */
  async function read(site: Site, token: string): Promise<void> {
    const zone = zones.get(site.domain) ?? (await zoneFor(cloudflare(token, doFetch), site.domain)).id, end = now() - LAG;
    zones.set(site.domain, zone);
    const saved = Number((db.prepare('SELECT value FROM settings WHERE name = ?').get(cursor(zone)) as { value: string } | undefined)?.value ?? 0);
    site.full = false;
    for (let from = Math.max(saved, end - DAY); end - from >= MIN;) {
      const to = Math.min(from + HOUR, end), got = await visitors(token, zone, from, to, ['host', 'country', 'action'], doFetch);
      const bySource = new Map<string, Count[]>();
      for (const v of got.rows) {
        const net = parseNet(v.ip);
        if (!net) continue;
        const source = `site:${v.host || site.domain}`, stopped = v.action === 'block' ? v.n : 0;
        bySource.set(source, [...(bySource.get(source) ?? []), { value: formatNet(net), country: /^[A-Z]{2}$/.test(v.country) ? v.country : '', passed: v.n - stopped, stopped }]);
      }
      // The counts and the place to go on from are saved together, so nothing is counted twice.
      transaction(db, () => {
        for (const [source, counts] of bySource) add(dayOf(from), source, counts);
        db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(cursor(zone), String(to));
      });
      site.missing = got.missing; site.full ||= got.rows.length >= MOST;
      from = to;
    }
    site.read = now(); site.problem = '';
  }

  async function round(): Promise<void> {
    db.prepare('DELETE FROM traffic WHERE day <= ?').run(dayOf(now() - DAYS * DAY));
    const domains = settings.list('TRAFFIC_DOMAINS'), token = settings.get('CLOUDFLARE_API_TOKEN'), print = JSON.stringify([domains, token]);
    if (print !== asked) { asked = print; next = 0; zones.clear(); for (const d of sites.keys()) if (!domains.includes(d)) sites.delete(d); }
    if (now() < next) return;
    next = now() + EVERY;
    const done = new Set<string>(); // two names on one domain are read once
    for (const domain of domains) {
      const site = sites.get(domain) ?? { domain, problem: '', read: null, missing: [], full: false };
      sites.set(domain, site);
      try {
        if (!token) throw new UserError(tx('Enter an API token under Settings, Cloudflare tunnel, first.'));
        if (zones.has(domain) && done.has(zones.get(domain)!)) { site.read = now(); continue; }
        await read(site, token);
        done.add(zones.get(domain)!);
      } catch (e) {
        if (!(e instanceof UserError)) console.error(e);
        if (site.problem !== (e as Error).message) console.log(`Visitors of ${domain}: ${(e as Error).message}`);
        site.problem = (e as Error).message;
      }
    }
  }

  return {
    /** Runs every minute. Never throws. */
    tick: (): Promise<void> => busy ??= round().catch((e) => console.error(e)).finally(() => { busy = undefined; }),
    /** What a Linux blocker counted: [address, let through, stopped]. */
    report(server: number, list: unknown): void {
      const whole = (n: unknown): n is number => Number.isInteger(n) && (n as number) >= 0 && (n as number) <= 1e12;
      if (!Array.isArray(list) || list.length > 5000) throw new UserError(tx('Send up to 5,000 visitors at a time.'));
      const counts = list.map((x): Count => {
        const net = Array.isArray(x) && typeof x[0] === 'string' ? parseNet(x[0]) : null;
        if (!net || net.len !== (net.v === 4 ? 32 : 128) || !whole(x[1]) || !whole(x[2])) throw new UserError(tx('A visitor is an address, how often it was let through, and how often it was stopped.'));
        return { value: isPrivate(net) ? '' : formatNet(net), country: '', passed: x[1], stopped: x[2] };
      }).filter((c) => c.value);
      transaction(db, () => add(dayOf(now()), `server:${server}`, counts));
    },
    forget: (server: number): void => { db.prepare('DELETE FROM traffic WHERE source = ?').run(`server:${server}`); },
    view(b: Record<string, unknown>) {
      const days = b.days === 7 ? 7 : 1, since = dayOf(now() - (days - 1) * DAY), source = typeof b.source === 'string' ? b.source : '', find = typeof b.find === 'string' ? b.find.trim().toLowerCase().slice(0, 60) : '';
      const all = db.prepare('SELECT source, count(DISTINCT value) AS visitors, sum(passed) AS passed, sum(stopped) AS stopped FROM traffic WHERE day >= ? GROUP BY source ORDER BY sum(passed + stopped) DESC').all(since);
      const rows = db.prepare(`SELECT value, max(country) AS country, sum(passed) AS passed, sum(stopped) AS stopped, json_group_array(DISTINCT source) AS sources FROM traffic
        WHERE day >= ? AND (? = '' OR source = ?) AND (? = '' OR instr(value, ?) > 0) GROUP BY value ORDER BY sum(passed + stopped) DESC, value LIMIT 201`).all(since, source, source, find, find) as (Count & { sources: string })[];
      const banned = allowIndex(activeBans(db).map((x) => parseNet(x.value)!));
      return { totals: all, more: rows.length > 200, rows: rows.slice(0, 200).map((r) => ({ ...r, sources: JSON.parse(r.sources) as string[], blocked: banned(parseNet(r.value)!).length > 0 })), sites: [...sites.values()] };
    },
  };
}
export type Traffic = ReturnType<typeof createTraffic>;
