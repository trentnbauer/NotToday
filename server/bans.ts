import { AsyncLocalStorage } from 'node:async_hooks';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { allowIndex, contains, formatNet, isPrivate, type Net, parseNet, PRIVATE, sizeOf, subtract, tooBroad } from '../lib/net.ts';
import { transaction } from './db.ts';
import { allowlistNets } from './allowlists.ts';
import { allLists, netsOf, sourceOf } from './lists.ts';

/** An error whose message is meant for the person who asked. */
export class UserError extends Error {
  status: number;
  constructor(message: string, status = 400) { super(message); this.status = status; }
}

/** The source of bans made in NotToday itself, next to the engines. */
export const BY_HAND = '@hand';
export type Ban = { source: string; value: string; until: number; since: number; reason: string; scenario: string; attempts: number; country: string };
export type Row = { value: string; until: number; since: number; reasons: string[]; scenarios: string[]; sources: string[]; attempts: number; country: string; times: number };
export type Server = { id: number; name: string; mode: 'test' | 'live'; max: number; served: string; seen: number | null; applied: number | null; stopped: number; day: string | null; kind: string; counts: number; problem: string; trouble: number | null; traffic: number; challenge: number; countries: string; lands: number | null; addr: string; able: number };
/** What can do the blocking: a server's own firewall, or a service with a blocker of its own (modules/). */
export const KINDS = ['linux', 'cloudflare', 'proxmox', 'unifi', 'routeros', 'opnsense', 'pfsense'];
/** Which of them can show a web page, so they can check for a person instead of blocking. A firewall works before there is any page. */
export const CAN_ASK = ['cloudflare'];
/** Which of them can take a whole country. Proxmox takes one address at a time, and a UniFi console is too small for a country's thousands of networks. */
export const CAN_COUNTRY = ['linux', 'cloudflare'];

/** Who is making the change, for the history. */
export const actor = new AsyncLocalStorage<string>();
export function log(db: DatabaseSync, target: string, text: string, who = actor.getStore() ?? ''): void {
  db.prepare('INSERT INTO history (at, target, text, who) VALUES (?, ?, ?, ?)').run(Date.now(), target, text, who);
  db.exec('DELETE FROM history WHERE id <= (SELECT max(id) FROM history) - 5000');
}

/** Since when blocking is paused everywhere, or 0. The servers keep their own mode, so resuming puts each back as it was. A `state:` row is left alone by a restore. */
export const pausedSince = (db: DatabaseSync) => Number((db.prepare("SELECT value FROM settings WHERE name = 'state:paused'").get() as { value: string } | undefined)?.value ?? 0);
export function pause(db: DatabaseSync, on: boolean): void {
  if (on === !!pausedSince(db)) return;
  if (on && attackMode(db)) throw new UserError(tx('Turn off attack mode first.'), 409);
  if (on) db.prepare("INSERT INTO settings VALUES ('state:paused', ?)").run(String(Date.now()));
  else db.exec("DELETE FROM settings WHERE name = 'state:paused'");
  log(db, '', on ? tx('Blocking paused on every server') : tx('Blocking resumed'));
}

/** Attack mode: every server blocks everyone. Since when, and who turned it on from where, or null. Servers keep their own mode and list, as with a pause. */
export const attackMode = (db: DatabaseSync): { at: number; me: string } | null => JSON.parse((db.prepare("SELECT value FROM settings WHERE name = 'state:attack'").get() as { value: string } | undefined)?.value ?? 'null');
export function setAttackMode(db: DatabaseSync, on: boolean, me: Net | null): void {
  if (on === !!attackMode(db)) return;
  if (on) { pause(db, false); db.prepare("INSERT INTO settings VALUES ('state:attack', ?)").run(JSON.stringify({ at: Date.now(), me: me && !isPrivate(me) ? formatNet(me) : '' })); }
  else db.exec("DELETE FROM settings WHERE name = 'state:attack'");
  log(db, '', on ? tx('Attack mode turned on') : tx('Attack mode turned off'));
}
/** A UniFi blocker from before attack mode would also stop the answers to what people at home ask for, so it keeps its own list. */
/** RouterOS drops before it knows what is an answer, so blocking everyone would also stop the answers to what people at home ask for. It keeps its own list. */
export const NO_ATTACK = ['routeros'];
/** A UniFi blocker from before attack mode would also stop the answers that devices at home are waiting for, so it keeps its own list. */
export const inAttack = (db: DatabaseSync, s: Server): boolean => !!attackMode(db) && !NO_ATTACK.includes(s.kind) && (s.kind !== 'unifi' || !!s.able);

/** The whole internet, in the biggest networks a blocker takes: every public /8, and the /16s that IANA has given out of IPv6. */
const V6 = ['2001', '2002', '2003', '2610', '2620', ...['240', '241', '260', '263', '280', '2a0', '2a1', '2c0'].flatMap((x) => Array.from({ length: 16 }, (_, i) => x + i.toString(16)))];
const EVERYONE = [...Array.from({ length: 223 }, (_, i) => `${i + 1}.0.0.0/8`), ...V6.map((x) => `${x}::/16`)].map((x) => parseNet(x)!);
/** One home has a whole /64 in IPv6, and its devices change address within it. */
const homeOf = (ip: string): Net[] => { const n = parseNet(ip); return n ? [n.v === 6 && n.len > 64 ? parseNet(`${ip.split('/')[0]}/64`)! : n] : []; };
/** What a server blocks in attack mode: everyone, except who turned it on, the never-block list, and the other servers, or they could not hear that it is over. */
export function everyone(db: DatabaseSync, server: Server): { entries: string[]; over: number } {
  const servers = (db.prepare("SELECT addr FROM servers WHERE addr <> ''").all() as { addr: string }[]).map((x) => x.addr);
  const allowed = allowIndex([...PRIVATE, ...neverNets(db), ...[attackMode(db)?.me ?? '', ...servers].flatMap(homeOf)]);
  // The biggest first: when a server can't take them all, the smallest holes stay open.
  const all = EVERYONE.flatMap((net) => subtract(net, allowed(net))).sort((a, b) => a.len / (a.v === 4 ? 1 : 2) - b.len / (b.v === 4 ? 1 : 2)).map(formatNet);
  return { entries: all.slice(0, server.max), over: Math.max(0, all.length - server.max) };
}

const DAY = 24 * 3_600_000, STEPS = [1, 7, 30];
/** How long someone is blocked at least, the nth time they are caught. The first time the engine decides alone. `longest` is REPEAT_MAX_DAYS. */
export const lasts = (times: number, longest: number): number => (times < 2 ? 0 : Math.min(STEPS[times - 2] ?? longest, longest) * DAY);
/** Someone who stayed away this long after their last block starts over: by then the address may belong to someone else. */
export const forgetRepeats = (db: DatabaseSync, now = Date.now()) => db.prepare('DELETE FROM repeats WHERE until < ?').run(now - 90 * DAY);

/** Active bans, one row per attacker, newest first. With a server, only from the sources shared with it. `from` is open_ for people who aren't signed in (open.ts). */
export function activeBans(db: DatabaseSync, server?: number, from: '' | 'open_' = ''): Row[] {
  const SELECT = `SELECT *, coalesce((SELECT max(times) FROM repeats WHERE value = bans.value), 1) AS times FROM ${from}bans AS bans`;
  const bans = (server === undefined
    ? db.prepare(`${SELECT} WHERE until > ? ORDER BY since DESC, value`).all(Date.now())
    : db.prepare(`${SELECT} WHERE until > ? AND CASE WHEN source = '${BY_HAND}' AND value IN (SELECT value FROM aims) THEN ? IN (SELECT j.value FROM aims, json_each(aims.servers) AS j WHERE aims.value = bans.value)
      ELSE source IN (SELECT source FROM links WHERE server = ?) END ORDER BY since DESC, value`).all(Date.now(), server, server)) as (Ban & { times: number })[];
  const rows = new Map<string, Row>();
  for (const b of bans) {
    const r = rows.get(b.value);
    if (!r) { rows.set(b.value, { value: b.value, until: b.until, since: b.since, reasons: [b.reason], scenarios: [b.scenario], sources: [b.source], attempts: b.attempts, country: b.country, times: b.times }); continue; }
    r.until = Math.max(r.until, b.until);
    r.attempts += b.attempts;
    r.country ||= b.country;
    r.sources.push(b.source);
    if (!r.reasons.includes(b.reason)) r.reasons.push(b.reason);
    if (!r.scenarios.includes(b.scenario)) r.scenarios.push(b.scenario);
  }
  return [...rows.values()];
}

export const neverNets = (db: DatabaseSync) => [...(db.prepare('SELECT target FROM never').all() as { target: string }[]).map((x) => parseNet(x.target)!), ...allLists(db).filter((l) => l.use === 'never').flatMap(netsOf), ...allowlistNets(db)];

/** The safety stop for size: a list may hold this much without asking (four /8 networks, 2% of the internet). Past that, new networks of WIDE or bigger wait. */
const MOST = 4, WIDE = 2 ** -8; // a /16, or a /24 for IPv6

/** What a server should block now. `held` new entries wait for someone to accept them (the safety stop); `over` didn't fit its limit. */
export function listFor(db: DatabaseSync, server: Server): { entries: string[]; wanted: string[]; held: number; over: number } {
  const allowed = allowIndex([...PRIVATE, ...neverNets(db)]);
  const shared = new Set((db.prepare('SELECT source FROM links WHERE server = ?').all(server.id) as { source: string }[]).map((x) => x.source));
  // What your own engines caught comes first, so a long public list never pushes it out.
  const nets = [...activeBans(db, server.id).map((b) => parseNet(b.value)!), ...allLists(db).filter((l) => l.use === 'block' && shared.has(sourceOf(l.id))).flatMap(netsOf)];
  const all = new Set(nets.flatMap((net) => subtract(net, allowed(net))).map(formatNet));
  const wanted = [...all].slice(0, server.max), over = all.size - wanted.length;
  const served = new Set(JSON.parse(server.served) as string[]);
  const many = wanted.length > 200 && wanted.length > served.size * 3, big = wanted.reduce((n, x) => n + sizeOf(x), 0) > MOST;
  if (!many && !big) return { entries: wanted, wanted, held: 0, over };
  const entries = wanted.filter((x) => served.has(x) || (!many && sizeOf(x) < WIDE));
  return { entries, wanted, held: wanted.length - entries.length, over };
}

export type Checked = { value: string; home: boolean; never: boolean; bans: Row[]; lists: string[] };
/** Whether an address is blocked, and by what: bans that cover it, and block lists that hold it. */
export function check(db: DatabaseSync, target: unknown): Checked {
  const net = parseNet(String(target ?? ''));
  if (!net || net.len !== (net.v === 4 ? 32 : 128)) throw new UserError(tx('That isn’t an IP address. Write it like 203.0.113.67.'));
  const covers = (x: Net | null) => !!x && contains(x, net);
  return {
    value: formatNet(net), home: isPrivate(net), never: neverNets(db).some(covers),
    bans: activeBans(db).filter((b) => covers(parseNet(b.value))), lists: allLists(db).filter((l) => l.use === 'block' && netsOf(l).some(covers)).map((l) => l.name),
  };
}

/** Which servers got each block made by hand. One without its own choice follows the lines on the Servers page. */
export const aims = (db: DatabaseSync): Record<string, number[]> => Object.fromEntries((db.prepare('SELECT value, servers FROM aims').all() as { value: string; servers: string }[]).map((x) => [x.value, JSON.parse(x.servers) as number[]]));
const handLinks = (db: DatabaseSync) => (db.prepare('SELECT server FROM links WHERE source = ?').all(BY_HAND) as { server: number }[]).map((x) => x.server);
/** A line from "Blocked by hand" on the Servers page is for every block made by hand, also those with a choice of their own. */
export function aimAll(db: DatabaseSync, server: number, on: boolean): void {
  for (const [value, servers] of Object.entries(aims(db))) db.prepare('UPDATE aims SET servers = ? WHERE value = ?').run(JSON.stringify([...servers.filter((x) => x !== server), ...(on ? [server] : [])]), value);
}
/** Sends one block to these servers, and the next ones too. Earlier blocks stay where they are. */
function aim(db: DatabaseSync, value: string, servers: unknown): void {
  const all = (db.prepare('SELECT id FROM servers').all() as { id: number }[]).map((x) => x.id);
  if (!Array.isArray(servers) || servers.some((x) => !all.includes(x as number)) || (all.length && !servers.length)) throw new UserError(tx('Choose at least one server.'));
  const before = JSON.stringify(handLinks(db));
  db.prepare(`DELETE FROM aims WHERE value NOT IN (SELECT value FROM bans WHERE source = '${BY_HAND}' AND until > ?)`).run(Date.now());
  db.prepare(`INSERT OR IGNORE INTO aims SELECT value, ? FROM bans WHERE source = '${BY_HAND}' AND until > ? AND value <> ?`).run(before, Date.now(), value);
  db.prepare('INSERT OR REPLACE INTO aims VALUES (?, ?)').run(value, JSON.stringify(servers));
  db.prepare('DELETE FROM links WHERE source = ?').run(BY_HAND);
  for (const s of servers) db.prepare('INSERT OR IGNORE INTO links VALUES (?, ?)').run(BY_HAND, s as number);
}

/** Who was blocked in the last 30 days and isn't any more, newest first. */
export function ended(db: DatabaseSync, now = Date.now()): { value: string; at: number; country: string; reason: string; scenario: string; source: string }[] {
  return db.prepare(`SELECT value, max(at) AS at, country, reason, scenario, source FROM catches WHERE at > ? AND value NOT IN (SELECT value FROM bans WHERE until > ?) GROUP BY value ORDER BY at DESC LIMIT 1000`).all(now - 30 * DAY, now) as ReturnType<typeof ended>;
}

/** Bans an address or network by hand. `servers` are where to, or else where the last choice was. `me` is the address of whoever asks: nobody can block themselves. */
export function block(db: DatabaseSync, target: unknown, hours: unknown, reason: unknown, me: Net | null, servers?: unknown): string {
  const net = parseNet(String(target ?? ''));
  if (!net) throw new UserError(tx('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
  if (tooBroad(net)) throw new UserError(tx('That network is too big to block. The biggest is /8, or /16 for IPv6.'));
  if (isPrivate(net)) throw new UserError(tx('Home and private addresses are always let through, so they can’t be blocked.'));
  if (neverNets(db).some((n) => contains(n, net))) throw new UserError(tx('That address is on the never-block list. Take it off the list first.'));
  if (me && contains(net, me)) throw new UserError(tx('That would block your own address, {address}.', { address: formatNet(me) }));
  if (typeof hours !== 'number' || !(hours > 0 && hours <= 8760)) throw new UserError(tx('Choose between 0 and 8760 hours (one year).'));
  if (reason !== undefined && (typeof reason !== 'string' || reason.length > 200)) throw new UserError(tx('Keep the reason under 200 characters.'));
  const value = formatNet(net), now = Date.now(), why = (reason as string | undefined)?.trim() || tx('Blocked by hand');
  transaction(db, () => {
    if (servers === undefined) db.prepare('DELETE FROM aims WHERE value = ?').run(value); else aim(db, value, servers);
    db.prepare('INSERT OR REPLACE INTO bans VALUES (?, ?, ?, ?, ?, ?, 0, ?)').run(BY_HAND, value, Math.round(now + hours * 3_600_000), now, why, '', '');
    log(db, value, tx('Blocked by hand'));
  });
  return value;
}

/**
 * Lifts every ban that covers the target, on every engine. Engines are told on their next poll, so this works while one is offline:
 * the time is kept, and only bans made after it count again.
 */
export function unblock(db: DatabaseSync, target: unknown): string[] {
  const net = parseNet(String(target ?? ''));
  if (!net) throw new UserError(tx('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
  return transaction(db, () => {
    const hit = activeBans(db).map((b) => b.value).filter((v) => contains(parseNet(v)!, net));
    // The target itself is always kept too: an engine that is offline may hold a ban that was never read.
    for (const v of new Set([...hit, formatNet(net)])) {
      db.prepare('INSERT OR REPLACE INTO unblocks VALUES (?, ?)').run(v, Date.now());
      db.prepare('DELETE FROM repeats WHERE value = ?').run(v); // a mistake or a test doesn't count against them
    }
    for (const v of hit) {
      db.prepare('DELETE FROM bans WHERE value = ?').run(v);
      log(db, v, tx('Unblocked'));
    }
    return hit;
  });
}
