// What attackers do on the honeypot: Cowrie's and OpenCanary's log lines, kept in the database and counted for the pages.
// Everything in them was typed by attackers. It is only ever kept and shown as text.
import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { formatNet, parseNet } from '../lib/net.ts';
import { holeTitle } from './cves.ts';
import { transaction } from './db.ts';

export type Event = { key: bigint; at: number; ip: string; port: number; visit: number; username: string; password: string; command: string; detail: string };

/** Text as an attacker sent it, cut short, with characters that could hide or reorder what is shown made visible. */
const clean = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v).slice(0, 500).replace(/[\0-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '\ufffd') : '');

/** One log line as an event, or null when it says nothing about a visitor. */
export function parseLine(line: string, now = Date.now()): Event | null {
  let o: Record<string, unknown>;
  try { o = JSON.parse(line); } catch { return null; }
  if (typeof o !== 'object' || o === null) return null;
  const net = parseNet(String(o.src_ip ?? o.src_host ?? '')), kind = String(o.eventid ?? '');
  if (!net || (kind && !/^cowrie\.(session\.connect|login\.(success|failed)|command\.input)$/.test(kind))) return null;
  const time = Date.parse(typeof o.timestamp === 'string' ? o.timestamp : `${String(o.utc_time ?? o.local_time ?? '').replace(' ', 'T')}Z`);
  const e: Event = {
    key: createHash('sha256').update(line).digest().readBigInt64BE(), // the same line, read again or found in the old history, is the same event
    at: time > 0 && time < now + 3_600_000 ? time : now, ip: formatNet(net), port: Number(o.dst_port) || 0, visit: Number(!kind || kind === 'cowrie.session.connect'), username: '', password: '', command: '', detail: '',
  };
  if (kind) return { ...e, username: clean(o.username), password: clean(o.password), command: kind === 'cowrie.command.input' ? clean(o.input) : '' };
  const d = (typeof o.logdata === 'object' && o.logdata !== null ? o.logdata : {}) as Record<string, unknown>;
  return {
    ...e, username: clean(d.USERNAME ?? d.UserName),
    password: e.port === 3306 ? '' : clean(d.PASSWORD), // MySQL sends a scrambled password, different every time
    detail: d.CMD ? clean(`${clean(d.CMD)} ${clean(d.ARGS)}`.trim()) : clean(d.PATH),
  };
}

/** Keeps the lines that are new, and answers how many there were. */
export function keep(db: DatabaseSync, lines: string[]): number {
  const add = db.prepare('INSERT OR IGNORE INTO honeypot (key, at, ip, port, visit, username, password, command, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
  return transaction(db, () => lines.reduce((n, line) => {
    const e = parseLine(line);
    return e ? n + Number(add.run(e.key, e.at, e.ip, e.port, e.visit, e.username, e.password, e.command, e.detail).changes) : n;
  }, 0));
}

/** The most events kept, so an attacker who never stops can't fill the disk. The oldest go first. */
export const MOST = 1_000_000;
export function trim(db: DatabaseSync, most = MOST): void {
  const over = (db.prepare('SELECT count(*) AS n FROM honeypot').get() as { n: number }).n - most;
  if (over > 0) db.prepare('DELETE FROM honeypot WHERE key IN (SELECT key FROM honeypot ORDER BY at LIMIT ?)').run(over);
}

// ---- Counting for the pages ----

/** What visitors see in place of something typed that may be private (open.ts). */
export const COVERED = '•••';
type From = '' | 'open_';
type Top = { value: string; n: number };
export type Tried = { id: string; name: string; n: number; addresses: number; last: number };
const since = (hours: number) => (hours ? Date.now() - hours * 3_600_000 : 0);
// Long periods count every event, so their answer is used again for a while: longer when it took longer.
// shortcut: a year of a million events takes 3 seconds, in which nothing else is answered; count per day in a table of its own when that hurts.
const cached = new WeakMap<DatabaseSync, Map<string, { until: number; value: unknown }>>();
function once<T>(db: DatabaseSync, name: string, hours: number, make: () => T): T {
  const always = name.startsWith('open_'); // anyone can ask, so counted once a minute at most
  const all = cached.get(db) ?? new Map<string, { until: number; value: unknown }>(), old = all.get(name + hours);
  if (all.size > 100) for (const [k, v] of all) if (v.until < Date.now()) all.delete(k);
  cached.set(db, all);
  if (old && old.until > Date.now()) return old.value as T;
  const began = Date.now(), value = make();
  if (always || !hours || hours > 24) all.set(name + hours, { until: Date.now() + Math.max(60_000, (Date.now() - began) * 200), value });
  return value;
}
/** Counts long periods afresh, after old history came in. */
export const recount = (db: DatabaseSync, of: From = ''): void => { const all = cached.get(db); for (const k of all?.keys() ?? []) if (k.startsWith(of)) all!.delete(k); };
const top = (db: DatabaseSync, column: 'username' | 'password', from: number, most: number, of: From) => db.prepare(`SELECT ${column} AS value, count(*) AS n FROM ${of}honeypot WHERE at > ? AND ${column} NOT IN ('', '${COVERED}') GROUP BY ${column} ORDER BY n DESC, value LIMIT ?`).all(from, most) as Top[];
const latest = (db: DatabaseSync, where: string, from: number, of: From) => db.prepare(`SELECT at, ip, port, username, password, command, detail FROM ${of}honeypot WHERE at > ? AND ${where} ORDER BY at DESC LIMIT 50`).all(from);

/** The numbers and lists of the Honeypot page, over the last hours. 0 is everything. */
export const honeypotPage = (db: DatabaseSync, hours: number, of: From = '') => once(db, `${of}honeypot`, hours, () => {
  const from = since(hours);
  return {
    ...db.prepare(`SELECT coalesce(sum(visit), 0) AS visits, count(DISTINCT ip) AS addresses, count(CASE WHEN username <> '' OR password <> '' THEN 1 END) AS logins, count(CASE WHEN command <> '' THEN 1 END) AS commands FROM ${of}honeypot WHERE at > ?`).get(from) as { visits: number; addresses: number; logins: number; commands: number },
    countries: db.prepare(`SELECT coalesce(p.country, '') AS country, sum(h.n) AS n FROM (SELECT ip, sum(visit) AS n FROM ${of}honeypot WHERE at > ? GROUP BY ip) h LEFT JOIN places p ON p.ip = h.ip GROUP BY 1 HAVING sum(h.n) > 0 ORDER BY n DESC`).all(from) as { country: string; n: number }[],
    usernames: top(db, 'username', from, 5, of), passwords: top(db, 'password', from, 5, of),
    typed: latest(db, "command <> ''", from, of), tried: latest(db, "command = '' AND (username <> '' OR password <> '' OR detail <> '')", from, of),
  };
});

/** Which attackers the Overview is about. Empty is everyone. */
export type Picks = { country: string; scenario: string; source: string };
export const picks = (b: Record<string, unknown>): Picks => { const text = (v: unknown) => (typeof v === 'string' ? v.slice(0, 200) : ''); return { country: text(b.country), scenario: text(b.scenario), source: text(b.source) }; };

/** The Overview: everyone an engine caught or who touched the honeypot, each address counted once. With picks, everything in it is about
 * the attackers that fit. Only the lists someone picks from, countries and scenarios, still show what else there is to pick. */
export const overviewPage = (db: DatabaseSync, hours: number, of: From = '', { country, scenario, source }: Picks = { country: '', scenario: '', source: '' }) => once(db, `${of}overview${country || scenario || source ? JSON.stringify([country, scenario, source]) : ''}`, hours, () => {
  const from = since(hours);
  db.exec('CREATE TEMP TABLE IF NOT EXISTS people (ip TEXT, country TEXT, source TEXT, scenario TEXT, reason TEXT); CREATE TEMP TABLE IF NOT EXISTS picked (ip TEXT PRIMARY KEY) WITHOUT ROWID; DELETE FROM people; DELETE FROM picked');
  db.prepare(`INSERT INTO people SELECT DISTINCT c.value, coalesce(nullif(c.country, ''), p.country, ''), c.source, coalesce(nullif(c.scenario, ''), c.reason), c.reason FROM ${of}catches c LEFT JOIN places p ON p.ip = c.value WHERE c.at > ?1
    UNION ALL SELECT h.ip, coalesce(p.country, ''), '', '', '' FROM (SELECT DISTINCT ip FROM ${of}honeypot WHERE at > ?1) h LEFT JOIN places p ON p.ip = h.ip`).run(from);
  const caught = "ip IN (SELECT ip FROM people WHERE (? = '' OR scenario = ?) AND (? = '' OR source = ?))", there = "(? = '' OR ip IN (SELECT ip FROM people WHERE country = ?))";
  const countries = db.prepare(`SELECT country, count(*) AS n FROM (SELECT ip, max(country) AS country FROM people WHERE ${caught} GROUP BY ip) GROUP BY 1 ORDER BY n DESC, 1`).all(scenario, scenario, source, source) as { country: string; n: number }[];
  db.prepare(`INSERT INTO picked SELECT DISTINCT ip FROM people WHERE ${caught} AND ${there}`).run(scenario, scenario, source, source, country, country);
  const count = (sql: string, ...a: (string | number)[]) => (db.prepare(`SELECT count(*) AS n FROM ${sql}`).get(...a) as { n: number }).n, mine = (ip: string) => (country || scenario || source ? `AND ${ip} IN (SELECT ip FROM picked)` : '');
  // Each scenario, with the most common things it caught people doing.
  const by = `FROM people WHERE scenario <> '' AND (? = '' OR source = ?) AND ${there} GROUP BY scenario`, args = [source, source, country, country];
  const scenarios = db.prepare(`SELECT scenario AS value, count(DISTINCT ip) AS n ${by} ORDER BY n DESC, 1 LIMIT 12`).all(...args) as Top[];
  const did = db.prepare(`SELECT scenario, reason ${by}, reason ORDER BY count(DISTINCT ip) DESC, reason`).all(...args) as { scenario: string; reason: string }[];
  return {
    countries, addresses: count('picked'), commands: count(`${of}honeypot WHERE at > ? AND command <> '' ${mine('ip')}`, from),
    scenarios: scenarios.map((s) => ({ ...s, did: did.filter((d) => d.scenario === s.value).slice(0, 3).map((d) => d.reason) })), kinds: count(`(SELECT 1 ${by})`, ...args),
    logins: db.prepare(`SELECT username, password, count(*) AS n FROM ${of}honeypot WHERE at > ? AND username || password <> '' AND '${COVERED}' NOT IN (username, password) ${mine('ip')} GROUP BY 1, 2 ORDER BY n DESC, 1, 2 LIMIT 5`).all(from) as { username: string; password: string; n: number }[],
    // Which holes attackers tried, and never which of them are in software people here run: that is only on the Vulnerabilities page.
    holes: (db.prepare(`SELECT a.cve AS id, coalesce(c.name, (SELECT max(about) FROM cve_rules WHERE cve = a.cve), '') AS name, count(*) AS n, count(DISTINCT a.value) AS addresses, max(a.at) AS last
      FROM ${of}attacks a LEFT JOIN cves c ON c.id = a.cve WHERE a.at > ? AND a.cve <> '' ${mine('a.value')} GROUP BY a.cve ORDER BY n DESC, last DESC LIMIT 5`).all(from) as Tried[]).map((x) => ({ ...x, name: holeTitle(x.id, x.name) })),
  };
});
