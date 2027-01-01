import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { allowIndex, formatNet, isPrivate, parseNet, tooBroad } from '../lib/net.ts';
import { type Ban, BY_HAND, lasts, log, neverNets } from './bans.ts';
import { transaction } from './db.ts';
import { reason } from './reasons.ts';

export type Engine = { id: string; name: string; url: string; user: string; password: string; error: string; answered: number | null; metrics: string; reading?: { lines: number; at: number }; file?: string; token?: string; polling?: Promise<void>; lastRead?: number; deepRead?: number; behind?: string };

/** The engine that guards NotToday itself. */
export const OWN = 'nottoday';

/** The engines in the environment: the same CONFIG_INSTANCES_n_… lines the CrowdSec Web UI reads. */
export function enginesFromEnv(env: NodeJS.ProcessEnv, secrets = '/run/secrets'): Engine[] {
  const found = Object.keys(env).map((k) => /^CONFIG_INSTANCES_(\d+)_LAPI_URL$/.exec(k)?.[1]).filter((n) => n !== undefined && env[`CONFIG_INSTANCES_${n}_LAPI_URL`]).sort((a, b) => Number(a) - Number(b)) as string[];
  const ids = new Set<string>(env.PROTECTION?.trim().toLowerCase() === 'crowdsec' ? [OWN] : []);
  const listed = found.map((n) => {
    const get = (k: string) => env[`CONFIG_INSTANCES_${n}_${k}`] ?? '';
    const e: Engine = { id: get('ID') || n, name: get('NAME') || get('ID') || `Engine ${n}`, url: get('LAPI_URL'), user: get('LAPI_AUTH_USERNAME'), password: get('LAPI_AUTH_PASSWORD'), metrics: get('METRICS_0_URL'), error: tx('Not contacted yet'), answered: null };
    if (ids.has(e.id) || e.id === BY_HAND) throw new Error(`CONFIG_INSTANCES_${n}_ID: "${e.id}" is already used. Give every engine its own ID.`);
    ids.add(e.id);
    if (!/^https?:$/.test(URL.canParse(e.url) ? new URL(e.url).protocol : '')) throw new Error(`CONFIG_INSTANCES_${n}_LAPI_URL must be an address such as http://192.0.2.10:8080`);
    try {
      if (!e.password) e.file = get('LAPI_AUTH_PASSWORD_FILE');
      if (e.file) e.password = readFileSync(e.file, 'utf8').trim();
      // The login the CrowdSec Web UI stack saved for this engine: its name and password, one per line.
      if (!e.password) [e.user, e.password] = readFileSync(join(secrets, `lapi-${createHash('sha256').update(e.url).digest('hex').slice(0, 16)}`), 'utf8').split('\n');
    } catch (err) {
      const denied = (err as NodeJS.ErrnoException).code === 'EACCES';
      e.password = '';
      e.error = denied ? tx('The saved login can’t be read by this container. Put the login in .env instead.') : tx('No login found. Add its LAPI_AUTH_USERNAME and LAPI_AUTH_PASSWORD to .env.');
    }
    return e;
  });
  // The engine that compose.yaml puts next to the app. It makes this login itself, once it runs.
  const own: Engine = { id: OWN, name: 'NotToday', url: 'http://crowdsec:8080', user: 'nottoday', password: '', file: join(env.PROTECTION_DIR || '/protection', 'machine'), metrics: 'http://crowdsec:6060/metrics', error: tx('Not contacted yet'), answered: null };
  return ids.has(OWN) && !listed.some((e) => e.id === OWN) ? [...listed, own] : listed;
}

/** Milliseconds in a Go duration such as "3h59m58.2s" or "-5s". */
export function goDuration(s: string): number {
  const m = /^(-?)(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)s)?/.exec(s);
  if (!m) return 0;
  return (m[1] ? -1 : 1) * (Number(m[2] ?? 0) * 3_600_000 + Number(m[3] ?? 0) * 60_000 + Number(m[4] ?? 0) * 1000);
}

/** A ban that came from a list somebody else keeps: CrowdSec's community list, or one loaded into the engine (cscli decisions import, crowdsec-blocklist-import). */
export const fromList = (origin: unknown) => /^(CAPI$|lists|cscli-import$|blocklist-import$)/.test(String(origin));

type Decision = { id: number; origin: string; type: string; value: string; duration: string; simulated?: boolean };
export type Alert = { id?: number; created_at: string; start_at?: string; stop_at?: string; message?: string; scenario?: string; events_count?: number; source?: { cn?: string; value?: string; ip?: string; as_name?: string }; decisions?: Decision[] | null; events?: { timestamp?: string; meta?: { key: string; value: string }[] | null }[] | null };

/** The most one answer may hold. An engine sits next to a honeypot, so it can be broken into: it mustn't be able to fill the memory. */
const MOST = 100_000_000;
export function capped(r: Response, most = MOST): Response {
  let size = 0;
  return new Response(r.body?.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({ transform(part, out) { if ((size += part.length) > most) throw new Error(tx('The engine sent too much data.')); out.enqueue(part); } })), r);
}

async function call(e: Engine, method: string, path: string, body?: unknown, wait = 8000): Promise<Response> {
  return capped(await fetch(new URL(path, e.url), {
    method, redirect: 'error', signal: AbortSignal.timeout(wait),
    headers: { 'user-agent': `nottoday/${process.env.APP_VERSION || 'dev'}`, 'content-type': 'application/json', ...(e.token ? { authorization: `Bearer ${e.token}` } : {}) }, // CrowdSec refuses a login without a versioned User-Agent
    ...(body ? { body: JSON.stringify(body) } : {}),
  }));
}

/** A call with this engine's login, signing in first when needed. */
export async function authed(e: Engine, method: string, path: string, wait?: number, body?: unknown): Promise<Response> {
  if (e.token) {
    const r = await call(e, method, path, body, wait);
    if (r.status !== 401) return r;
    e.token = undefined;
  }
  const r = await call(e, 'POST', '/v1/watchers/login', { machine_id: e.user, password: e.password });
  if (r.status === 401 || r.status === 403) throw new Error(tx('The engine refused the login. If it is new, approve it on the engine with: cscli machines validate {user}', { user: e.user }));
  if (!r.ok) throw new Error(tx('The engine answered with an error ({status}).', { status: r.status }));
  e.token = (await r.json() as { token: string }).token;
  return call(e, method, path, body, wait);
}

/** How far the engine's clock is ahead of ours. */
export const clockOff = (r: Response, now: number) => (Date.parse(r.headers.get('date') ?? '') || now) - now;

/** Why a call to an engine failed, in plain words. */
export function explain(err: unknown, seconds = 8): string {
  const x = err as Error & { cause?: { code?: string } };
  return x.name === 'TimeoutError' ? tx('No answer within {n} seconds', { n: seconds }) : x.name === 'TypeError' ? tx('Can’t be reached ({code})', { code: x.cause?.code ?? x.message }) : x.message;
}

/** Reads the engine's bans into the database. On any failure its last known bans stay until they expire. Who comes back is kept longer than the engine does, up to `longest` days. */
async function read(db: DatabaseSync, e: Engine, longest: number, allEngines: Engine[]): Promise<void> {
  const r = await authed(e, 'GET', '/v1/alerts?has_active_decision=true&include_capi=false&limit=0');
  if (!r.ok) throw new Error(tx('The engine answered with an error ({status}).', { status: r.status }));
  const alerts = (await r.json() ?? []) as Alert[];
  if (!Array.isArray(alerts)) throw new Error(tx('The engine sent something that is not a list of bans.'));
  const now = Date.now(), off = clockOff(r, now);
  const skew = Math.abs(off) > 5000 ? off : 0; // an engine whose clock is wrong still orders bans and unblocks correctly
  const unblocks = new Map((db.prepare('SELECT * FROM unblocks').all() as { target: string; at: number }[]).map((u) => [u.target, u.at]));
  const bans = new Map<string, Ban>(), caught = new Set<string>(), lifted: number[] = [];
  for (const a of alerts) {
    if (a.scenario === 'nottoday/replicated') continue; // A replicated decision must never be sent back around the engine network.
    const since = Date.parse(a.created_at) - skew;
    for (const d of a.decisions ?? []) {
      const net = parseNet(String(d.value)), left = goDuration(String(d.duration));
      if (!net || d.type !== 'ban' || d.simulated || left <= 0 || fromList(d.origin) || tooBroad(net) || isPrivate(net)) continue;
      const value = formatNet(net);
      if (since <= (unblocks.get(value) ?? -Infinity) + 1000) { lifted.push(d.id); continue; } // CrowdSec's times are whole seconds
      if (!/^(cscli|console)$/.test(d.origin)) caught.add(value); // not a ban made by hand: whoever made that chose how long
      const b = bans.get(value), attempts = Number(a.events_count) || 0;
      if (b) { b.until = Math.max(b.until, now + left); b.attempts += attempts; if (since > b.since) b.since = since; continue; }
      bans.set(value, { source: e.id, value, until: Math.round(now + left), since, reason: reason(a, d.origin), scenario: String(a.scenario ?? '').slice(0, 200), attempts, country: /^[A-Z]{2}$/.exec(String(a.source?.cn))?.[0] ?? '' });
    }
  }
  transaction(db, () => {
    const known = new Set((db.prepare('SELECT value FROM bans WHERE source = ?').all(e.id) as { value: string }[]).map((x) => x.value));
    const allowed = allowIndex(neverNets(db)), alone = (value: string) => !value.includes('/') && !allowed(parseNet(value)!).length; // only single addresses, and never one that is let through
    const past = db.prepare('SELECT max(times) AS times, max(until) AS until FROM repeats WHERE value = ?'), remember = db.prepare('INSERT OR REPLACE INTO repeats VALUES (?, ?, ?, ?, ?)');
    for (const b of bans.values()) {
      const since = Math.min(b.since, now);
      if (!caught.has(b.value) || !alone(b.value) || !Number.isFinite(since)) continue;
      const p = past.get(b.value) as { times: number | null; until: number | null }, back = p.times !== null && since + 2000 > p.until!, /* CrowdSec's times are whole seconds */ times = (p.times ?? 1) + Number(back), own = b.until;
      b.until = Math.max(own, since + lasts(times, longest)); // counted once: from now on the block lasts past `since`
      remember.run(b.value, e.id, times, b.until, own);
      if (back) log(db, b.value, tx('Came back after a block ended. Caught {n} times now', { n: times }));
    }
    // Bans the engine has ended by itself, but that last longer here. One that went before its time was lifted on the engine, so it goes here too.
    for (const { times, own, ...b } of db.prepare('SELECT bans.*, times, own FROM bans JOIN repeats USING (source, value) WHERE source = ? AND own >= since').all(e.id) as (Ban & { times: number; own: number })[]) {
      if (bans.has(b.value)) continue;
      if (own > now + 30_000) { db.prepare('DELETE FROM repeats WHERE value = ? AND source = ?').run(b.value, e.id); continue; }
      const until = Math.min(b.since, now) + lasts(times, longest);
      if (until > now && alone(b.value)) bans.set(b.value, { ...b, until });
    }
    db.prepare('DELETE FROM bans WHERE source = ?').run(e.id);
    const add = db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for (const b of bans.values()) {
      add.run(b.source, b.value, b.until, b.since, b.reason, b.scenario, b.attempts, b.country);
      db.prepare('INSERT OR IGNORE INTO catches VALUES (?, ?, ?, ?, ?, ?)').run(b.since, e.id, b.value, b.country, b.reason, b.scenario);
      if (b.country) db.prepare('INSERT OR REPLACE INTO places VALUES (?, ?)').run(b.value, b.country); // tells the Honeypot page where its visitors are
      if (!known.has(b.value)) log(db, b.value, tx('Caught by {engine}: {reason}', { engine: e.name, reason: b.reason }));
    }
  });
  const targets = (db.prepare('SELECT destination FROM engine_links WHERE source = ?').all(e.id) as { destination: string }[]).map((x) => x.destination);
  if (targets.length) await replicate(db, e, bans, targets, now, allEngines);
  for (const id of lifted) {
    const del = await authed(e, 'DELETE', `/v1/decisions/${id}`);
    if (!del.ok) console.error(`${e.name}: could not remove ban ${id} (HTTP ${del.status}), trying again on the next read`);
  }
}

/** Mirrors this source engine's active bans into the selected destination engines. A stored decision ID makes each mirror idempotent and lets a lifted source ban be removed remotely. */
async function replicate(db: DatabaseSync, source: Engine, bans: Map<string, Ban>, targets: string[], now: number, allEngines: Engine[]): Promise<void> {
  for (const id of targets) {
    const destination = allEngines.find((e) => e.id === id);
    if (!destination || destination.id === source.id || !destination.password) continue;
    const existing = db.prepare('SELECT value, decision, until FROM replicated WHERE source = ? AND destination = ?').all(source.id, id) as { value: string; decision: number; until: number }[];
    for (const row of existing) {
      const ban = bans.get(row.value);
      if (!ban || ban.until <= now) {
        const del = await authed(destination, 'DELETE', `/v1/decisions/${row.decision}`);
        if (del.ok || del.status === 404) db.prepare('DELETE FROM replicated WHERE source = ? AND destination = ? AND value = ?').run(source.id, id, row.value);
      } else if (ban.until > row.until + 5000) {
        const del = await authed(destination, 'DELETE', `/v1/decisions/${row.decision}`);
        if (del.ok || del.status === 404) db.prepare('DELETE FROM replicated WHERE source = ? AND destination = ? AND value = ?').run(source.id, id, row.value);
      }
    }
    for (const ban of bans.values()) {
      if (ban.until <= now || existing.some((x) => x.value === ban.value && x.until >= ban.until - 5000)) continue;
      const duration = `${Math.max(1, Math.ceil((ban.until - now) / 1000))}s`;
      const response = await authed(destination, 'POST', '/v1/decisions', 8000, {
        duration, reason: `NotToday: ${ban.reason}`, ip: ban.value, scenario: 'nottoday/replicated',
      });
      if (!response.ok) throw new Error(tx('The engine answered with an error ({status}).', { status: response.status }));
      const result = await response.json() as { id?: number };
      const decisionId = result.id;
      if (typeof decisionId !== 'number' || !Number.isInteger(decisionId)) throw new Error(tx('The engine sent something that is not a list of bans.'));
      db.prepare('INSERT OR REPLACE INTO replicated (source, destination, value, decision, until) VALUES ($source, $destination, $value, $decision, $until)').run({ $source: source.id, $destination: id, $value: ban.value, $decision: decisionId, $until: ban.until });
    }
  }
}

/** Whether the engine still reads its logs: CrowdSec counts every line, on its metrics address. */
export async function readMetrics(e: Engine, now = Date.now()): Promise<void> {
  if (!URL.canParse(e.metrics)) return;
  try {
    const u = new URL(e.metrics);
    if (u.pathname === '/') u.pathname = '/metrics';
    const r = capped(await fetch(u, { redirect: 'error', signal: AbortSignal.timeout(8000) }));
    if (!r.ok) return;
    let lines = 0;
    for (const m of (await r.text()).matchAll(/^cs_\w+_hits_total(?:\{[^}]*\})? ([\d.e+]+)$/gm)) if (/^cs_\w*source_hits_total/.test(m[0])) lines += Number(m[1]);
    // A lower count is a restart, not a line.
    e.reading = { lines, at: !e.reading || lines > e.reading.lines ? now : e.reading.at };
  } catch { /* an engine that doesn't answer has its own alert */ }
}

/** One read of one engine. Never throws; a read already under way is shared. */
export function poll(db: DatabaseSync, e: Engine, longest = 0, allEngines: Engine[] = [e]): Promise<void> {
  if (e.file) try { e.password = readFileSync(e.file, 'utf8').trim(); } catch { /* not made yet, or gone for now */ }
  if (!e.password) return Promise.resolve();
  return e.polling ??= (async () => {
    const before = e.error;
    try {
      await read(db, e, longest, allEngines);
      e.error = '';
      e.answered = Date.now();
    } catch (err) {
      e.error = explain(err);
    }
    if (e.error !== before) console.log(e.error ? `${e.name}: ${e.error}` : `${e.name}: connected, reading its bans`);
  })().finally(() => { e.polling = undefined; });
}
