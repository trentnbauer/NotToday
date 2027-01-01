// What people see who aren't signed in, when PUBLIC_VIEW is on. Private is the default: they get the answers made in this file and
// nothing else, and those only read the open_… views below, which leave out or cover what could be about the people here.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { allowIndex, contains, type Net, parseNet, PRIVATE } from '../lib/net.ts';
import { known } from './address.ts';
import { openAlerts, pace } from './alerts.ts';
import { allowlists } from './allowlists.ts';
import { attacks } from './attacks.ts';
import { activeBans, BY_HAND, neverNets, UserError } from './bans.ts';
import type { Engine } from './engines.ts';
import { COVERED, honeypotPage, overviewPage, picks, recount } from './honeypot.ts';
import { PLAIN, RULE } from './reasons.ts';
import { stops } from './stops.ts';

/** From how many different networks something has to be typed at the honeypot before visitors see it. Passwords that attackers share
 * are tried from everywhere. One that only came from one place may be a real one, typed during a test. */
const NETWORKS = 3;
const TYPED = ['username', 'password', 'command', 'detail'];
/** The periods the pages offer. Others would each be counted afresh, which takes seconds on a big honeypot. */
const HOURS = [24, 168, 720, 8760, 0];
/** How long counting for visitors may keep everyone else waiting: this many milliseconds at once, and SHARE of the time after that. */
const BURST = 3000, SHARE = .1;

const VIEWS = `
  CREATE TEMP TABLE IF NOT EXISTS open_own (ip TEXT PRIMARY KEY) WITHOUT ROWID;
  CREATE TEMP TRIGGER IF NOT EXISTS open_visit AFTER INSERT ON main.honeypot WHEN NOT open_address(new.ip) BEGIN INSERT OR IGNORE INTO open_own VALUES (new.ip); END;
  CREATE TEMP TABLE IF NOT EXISTS open_typed (kind TEXT, value TEXT, PRIMARY KEY (kind, value)) WITHOUT ROWID;
  CREATE TEMP VIEW IF NOT EXISTS open_bans AS SELECT open_source(source) AS source, value, until, since, iif(source = '${BY_HAND}', '${tx('Blocked by hand')}', open_reason(reason)) AS reason, open_rule(scenario) AS scenario, attempts, country FROM main.bans WHERE open_address(value);
  CREATE TEMP VIEW IF NOT EXISTS open_catches AS SELECT at, open_source(source) AS source, value, country, open_reason(reason) AS reason, open_rule(scenario) AS scenario FROM main.catches WHERE open_address(value);
  CREATE TEMP VIEW IF NOT EXISTS open_attacks AS SELECT id, open_source(source) AS source, at, value, country, network, open_reason(reason) AS reason, open_rule(scenario) AS scenario, attempts, banned, cve FROM main.attacks WHERE open_address(value);
  CREATE TEMP VIEW IF NOT EXISTS open_honeypot AS SELECT key, at, ip, port, visit, ${TYPED.map((c) => `iif(${c} = '' OR ${c} IN (SELECT value FROM open_typed WHERE kind = '${c}'), ${c}, '${COVERED}') AS ${c}`).join(', ')} FROM main.honeypot WHERE ip NOT IN (SELECT ip FROM open_own);`;

// The honeypot can hold a million visits, so its own visitors are looked up in a table (open_own, kept by a trigger) and not worked out for each row.
export function createOpen(db: DatabaseSync, engines: Engine[]) {
  let allowed: (net: Net) => Net[] = () => [], print = '', next = 0, ready = false;
  const seen = new Map<string, number>();
  let paths = new Set<string>(), spent = 0, at = Date.now();
  const sources = new Map([[BY_HAND, BY_HAND], ...engines.map((e, i): [string, string] => [e.id, `e${i}`])]); // an engine's ID can be its address
  const text = (v: unknown) => String(v ?? '');
  /** Not the people here: home addresses, the never-block list, every allowlist, and wherever someone is signed in from. */
  const address = (v: unknown): number => {
    const s = text(v), was = seen.get(s);
    if (was !== undefined) return was;
    const net = parseNet(s), ok = Number(!!net && !allowed(net).some((a) => contains(a, net)));
    if (seen.size > 500_000) seen.clear();
    seen.set(s, ok);
    return ok;
  };
  const home = (ip: string) => { const n = parseNet(ip); return n ? [n.v === 6 ? parseNet(`${ip}/64`)! : n] : []; }; // one home has a whole /64
  function own(): Net[] {
    const people = db.prepare("SELECT DISTINCT ip FROM sessions WHERE ip <> ''").all() as { ip: string }[];
    return [...PRIVATE, ...neverNets(db), ...allowlists(db).flatMap((l) => l.entries.flatMap((x) => parseNet(x.value) ?? [])), ...people.flatMap((x) => home(x.ip))];
  }

  /** Before every answer: a new never-block address is left out at once. What was typed is looked at again now and then, and is covered until then. */
  function refresh(): void {
    if (!ready) {
      db.function('open_address', address);
      db.function('open_source', (v) => sources.get(text(v)) ?? '');
      db.function('open_rule', (v) => (RULE.test(text(v)) ? text(v) : ''));
      db.function('open_reason', (v) => {
        const s = text(v), path = /^Asked for ([^]*)$/.exec(s)?.[1];
        if (path !== undefined) return paths.has(path) ? s : tx('Opened the fake website'); // typed at the honeypot too, so it is covered like the rest
        return RULE.test(s) || PLAIN.test(s) ? s : tx('Caught by an engine');
      });
      db.exec(VIEWS);
      ready = true;
    }
    const nets = own(), now = nets.map((n) => `${n.v}/${n.start}/${n.len}`).join();
    if (now !== print) { print = now; allowed = allowIndex(nets); seen.clear(); next = 0; db.exec('DELETE FROM open_own; INSERT INTO open_own SELECT ip FROM (SELECT DISTINCT ip FROM main.honeypot) WHERE NOT open_address(ip)'); }
    const began = Date.now();
    if (began < next) return;
    db.exec('DELETE FROM open_typed');
    // An address's network, roughly: its /24, or everything before the first colon in IPv6. Too wide only covers more.
    for (const c of TYPED) db.prepare(`INSERT INTO open_typed SELECT '${c}', ${c} FROM main.honeypot WHERE ${c} <> '' AND ip NOT IN (SELECT ip FROM open_own) GROUP BY ${c} HAVING count(DISTINCT iif(instr(ip, ':'), substr(ip, 1, instr(ip, ':')), rtrim(ip, '0123456789'))) >= ${NETWORKS}`).run();
    paths = new Set((db.prepare("SELECT value FROM open_typed WHERE kind = 'detail'").all() as { value: string }[]).map((x) => x.value.slice(0, 80))); // as long as reasons.ts keeps them
    recount(db, 'open_');
    next = Date.now() + Math.max(5 * 60_000, (Date.now() - began) * 200);
  }

  const hours = (v: unknown): number => { if (!HOURS.includes(v as number)) throw new UserError(tx('Choose a period.')); return v as number; };
  const bans = () => activeBans(db, undefined, 'open_');
  /** Everything there is without signing in, by its route. Add to it with care: whatever is here can be read by anyone. */
  const routes: Record<string, (b: Record<string, unknown>) => unknown> = {
    'GET /api/state': () => {
      const { hour, normal } = pace(db), today = new Date().toLocaleDateString('sv');
      return {
        guest: true, now: Date.now(), bans: bans(), pace: { hour, normal }, alerts: openAlerts(db).filter((a) => a.key === 'attack'),
        engines: engines.map((e, i) => ({ id: `e${i}`, name: /[.:/@]/.test(e.name) ? tx('Engine {n}', { n: i + 1 }) : e.name })), // a name can be an address too
        stopped: (db.prepare("SELECT coalesce(sum(stopped), 0) AS n FROM servers WHERE day = ? AND mode = 'live'").get(today) as { n: number }).n,
        honeypot: { last: (db.prepare('SELECT max(at) AS at FROM open_honeypot').get() as { at: number | null }).at },
      };
    },
    'POST /api/overview': (b) => overviewPage(db, hours(b.hours), 'open_', picks(b)),
    'POST /api/stopped': (b) => stops(db, b.starts),
    'POST /api/honeypot': (b) => honeypotPage(db, hours(b.hours), 'open_'),
    'POST /api/attacks': (b) => attacks(db, b, 'open_'),
    'POST /api/address': (b) => {
      if (!bans().some((x) => x.value === b.target)) throw new UserError(tx('That address isn’t blocked.'), 404); // also keeps anyone from asking about huge networks
      return { ...known(db, b.target, 'open_'), history: [] }; // it says who did what
    },
  };
  /** The Overview (of everyone) and Honeypot keep their answers for a while. The others are counted each time, and nothing else is answered meanwhile, so visitors together get a small share of the time. */
  function answer(route: string, body: Record<string, unknown>): unknown {
    refresh();
    if ((route === 'POST /api/overview' && !Object.values(picks(body)).some(Boolean)) || route === 'POST /api/honeypot') return routes[route](body);
    const began = Date.now();
    spent = Math.max(0, spent - (began - at) * SHARE); at = began;
    if (spent > BURST) throw new UserError(tx('Too many people are looking right now. Try again in a minute.'), 429);
    try { return routes[route](body); } finally { spent += Date.now() - began; }
  }
  return { answer, has: (route: string) => Object.hasOwn(routes, route) };
}
