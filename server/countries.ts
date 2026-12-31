// Blocking whole countries, chosen for each server. Which networks belong to a country is read every day from ipverse's country-ip-blocks (CC0),
// made from what the five internet registries publish. These networks are thousands, so they stay out of the ban list, its limit and its safety stop:
// a server's blocker fetches them apart, and only when they changed.
import type { DatabaseSync } from 'node:sqlite';
import { tl, tx } from '../lib/i18n.ts';
import { allowIndex, contains, formatNet, isPrivate, type Net, parseNet, PRIVATE, sizeOf, subtract } from '../lib/net.ts';
import { sha256 } from './auth.ts';
import { CAN_COUNTRY, log, neverNets, type Server, UserError } from './bans.ts';
import { download } from './lists.ts';

const SOURCE = 'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country';
const HOUR = 3_600_000, DAY = 24 * HOUR;
/** The most networks one server gets. Half a second for its firewall, and some 100 MB while it loads them. */
export const MOST = 100_000;

type Land = { entries: string[]; v4: number; v6: number };
export type Countries = ReturnType<typeof createCountries>;
const chosen = (s: Pick<Server, 'countries'>) => s.countries.split(',').filter(Boolean);
/** A country's name for the history and alerts, which are kept in English. */
const nameOf = (code: string, l = 'en') => { try { return new Intl.DisplayNames([l], { type: 'region' }).of(code) ?? code; } catch { return code; } };
const names = (codes: string[]) => codes.map((c) => nameOf(c)).join(', ');

/** One country's file. A single line that can't be right, such as half the internet, and none of it is used. */
export function readCountry(code: string, text: string): Land {
  const wrong = () => new UserError(tx('The list of networks for {country} can’t be read.', { country: nameOf(code) }));
  let nets: (Net | null)[];
  try {
    const o = JSON.parse(text) as { countryCode: string; prefixes: { ipv4: string[]; ipv6: string[] } };
    if (o.countryCode !== code) throw wrong();
    nets = [...o.prefixes.ipv4, ...o.prefixes.ipv6].map((x) => parseNet(String(x)));
  } catch { throw wrong(); }
  if (!nets.length || !nets.every((n): n is Net => !!n && n.len >= (n.v === 4 ? 6 : 12))) throw wrong();
  const entries = nets.filter((n) => !isPrivate(n)).map(formatNet), size = (v6: boolean) => entries.reduce((n, x) => n + (x.includes(':') === v6 ? sizeOf(x) : 0), 0);
  return { entries, v4: size(false), v6: size(true) };
}

export function createCountries(db: DatabaseSync, doFetch: typeof fetch = fetch) {
  // What was just looked at is what gets saved.
  const fresh = new Map<string, { at: number; land: Land }>(), bodies = new Map<number, { version: string; body: string }>();
  let busy = false;

  async function get(code: string): Promise<Land> {
    const had = fresh.get(code);
    if (had && Date.now() - had.at < 10 * 60_000) return had.land;
    let text: string;
    try { text = await download(`${SOURCE}/${code.toLowerCase()}/aggregated.json`, doFetch); } catch (e) {
      throw new UserError(tx('The networks of {country} can’t be fetched from GitHub right now, or there are none.', { country: nameOf(code) }), (e as UserError).status);
    }
    const land = readCountry(code, text);
    fresh.set(code, { at: Date.now(), land });
    return land;
  }
  const store = (code: string, l: Land) => db.prepare("INSERT OR REPLACE INTO countries VALUES (?, ?, ?, ?, ?, ?, ?, '')").run(code, l.entries.join('\n'), l.entries.length, l.v4, l.v6, Date.now(), Date.now() + DAY);

  async function read(v: unknown): Promise<{ codes: string[]; lands: Land[] }> {
    if (!Array.isArray(v) || v.length > 300 || !v.every((x) => typeof x === 'string' && /^[A-Z]{2}$/.test(x))) throw new UserError(tx('Choose countries from the list.'));
    const codes = [...new Set(v as string[])].sort(), lands: Land[] = [];
    for (let i = 0; i < codes.length; i += 8) lands.push(...await Promise.all(codes.slice(i, i + 8).map(get)));
    return { codes, lands };
  }
  /** Whether someone's own address would be blocked with these. */
  const covers = (lands: Land[], me: Net | null): boolean => !!me && !isPrivate(me) && !neverNets(db).some((n) => contains(n, me)) && lands.some((l) => l.entries.some((x) => contains(parseNet(x)!, me)));

  return {
    /** What choosing these would mean, before it is saved. `v4` is the share of all IPv4 addresses. */
    async look(v: unknown, me: Net | null) {
      const { lands } = await read(v);
      return { networks: lands.reduce((n, l) => n + l.entries.length, 0), v4: lands.reduce((n, l) => n + l.v4, 0) / 256, own: covers(lands, me) ? formatNet(me!) : '' };
    },
    async save(s: Server, v: unknown, me: Net | null): Promise<void> {
      if (!CAN_COUNTRY.includes(s.kind)) throw new UserError(tx('Proxmox takes one address at a time, which is too slow for a whole country.'));
      const { codes, lands } = await read(v), n = lands.reduce((sum, l) => sum + l.entries.length, 0);
      if (s.kind === 'linux' && n > MOST) throw new UserError(tx('Those countries have {n} networks together. The most one server can take is {max}, so choose fewer.', { n, max: MOST }));
      // Nobody can block themselves, not even with the country they are in.
      if (covers(lands, me)) { db.prepare('INSERT OR IGNORE INTO never VALUES (?, ?)').run(formatNet(me!), tl('Your own address, kept when you blocked its country')); log(db, formatNet(me!), tx('Added to the never-block list')); }
      codes.forEach((c, i) => store(c, lands[i]));
      db.prepare('UPDATE servers SET countries = ? WHERE id = ?').run(codes.join(','), s.id);
      log(db, s.name, codes.length ? tx('Countries it blocks: {list}', { list: names(codes) }) : tx('No longer blocks any country'));
    },
    /** For the pages: which countries, and how many networks they have. */
    view: (s: Server) => ({ countries: chosen(s), networks: chosen(s).length ? (db.prepare('SELECT coalesce(sum(n), 0) AS n FROM countries WHERE code IN (SELECT value FROM json_each(?))').get(JSON.stringify(chosen(s))) as { n: number }).n : 0, lands: s.lands }),
    /**
     * What the blocker needs. Linux gets every network, without the ones that are never blocked. Cloudflare knows by itself where an address is,
     * so it gets the countries' codes, and then the addresses to let through anyway. The version changes when any of it does.
     */
    list(s: Server): { version: string; body: string } | null {
      const codes = chosen(s);
      if (!codes.length || !CAN_COUNTRY.includes(s.kind)) return null;
      const rows = db.prepare('SELECT code, read FROM countries WHERE code IN (SELECT value FROM json_each(?)) ORDER BY code').all(JSON.stringify(codes)), never = neverNets(db), keep = [...new Set(never.map(formatNet))].sort();
      const version = sha256(JSON.stringify([s.kind, codes, s.kind === 'linux' && rows, keep])).slice(0, 16), had = bodies.get(s.id);
      if (had?.version === version) return had;
      let lines = [...codes, ...keep];
      if (s.kind === 'linux') {
        const allowed = allowIndex([...PRIVATE, ...never]), text = db.prepare('SELECT entries FROM countries WHERE code = ?');
        lines = rows.flatMap((r) => (text.get(r.code as string) as { entries: string }).entries.split('\n')).flatMap((x) => { const net = parseNet(x)!; return subtract(net, allowed(net)); }).map(formatNet);
      }
      const out = { version, body: lines.map((x) => `${x}\n`).join('') };
      bodies.set(s.id, out);
      return out;
    },
    /** Every minute: reads the countries in use that are due, once a day. Never throws. */
    async tick(now = Date.now()): Promise<void> {
      if (busy) return;
      busy = true;
      try {
        const used = new Set((db.prepare("SELECT countries FROM servers WHERE countries <> ''").all() as { countries: string }[]).flatMap(chosen));
        db.prepare('DELETE FROM countries WHERE code NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify([...used]));
        for (const code of used) {
          const old = db.prepare('SELECT v4, v6, next, error FROM countries WHERE code = ?').get(code) as { v4: number; v6: number; next: number; error: string } | undefined;
          if (old && old.next > now) continue;
          try {
            fresh.delete(code);
            const land = await get(code);
            // The safety stop: a country doesn't suddenly grow by half. A list that does is broken, or someone got into it. Someone has to look first.
            if (old && (land.v4 > old.v4 * 1.5 + .02 || land.v6 > old.v6 * 1.5 + .02)) throw new UserError(tx('{country} suddenly has far more networks, so the last good copy is used. Choose the countries again on the Servers page to accept them.', { country: nameOf(code) }));
            store(code, land);
          } catch (e) {
            if (!(e instanceof UserError)) console.error(e);
            db.prepare('UPDATE countries SET error = ?, next = ? WHERE code = ?').run(e instanceof UserError ? e.message : String(e), now + HOUR, code);
          }
        }
      } catch (e) { console.error(e); } finally { busy = false; }
    },
    problems: (): [string, string][] => (db.prepare("SELECT code, error FROM countries WHERE error <> ''").all() as { code: string; error: string }[]).map((x) => [`country:${x.code}`, x.error]),
  };
}
