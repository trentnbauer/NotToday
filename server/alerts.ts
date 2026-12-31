import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { log, type Server } from './bans.ts';
import type { Engine } from './engines.ts';
import { allLists } from './lists.ts';

export type Alert = { key: string; text: string; since: number };
const MIN = 60_000, HOUR = 60 * MIN;

/** Bans caught in the last hour, and what a normal hour looks like over the week before it. */
export function pace(db: DatabaseSync, now = Date.now()): { hour: number; normal: number; attack: boolean } {
  const count = (from: number, to: number) => (db.prepare('SELECT count(*) AS n FROM catches WHERE at > ? AND at <= ?').get(from, to) as { n: number }).n;
  const first = (db.prepare('SELECT min(at) AS at FROM catches WHERE at > ?').get(now - 169 * HOUR) as { at: number | null }).at ?? now;
  const hours = Math.max(1, (now - HOUR - first) / HOUR), hour = count(now - HOUR, now), normal = count(now - 169 * HOUR, now - HOUR) / hours;
  return { hour, normal, attack: hour >= Math.max(20, normal * 5) };
}

/** Everything that is wrong now, as [key, text]. */
export function problems(db: DatabaseSync, engines: Engine[], started: number, now = Date.now()): [string, string][] {
  const out: [string, string][] = [];
  const p = pace(db, now);
  if (p.attack) out.push(['attack', tx('You are under attack: {n} new bans in the last hour', { n: p.hour })]);
  for (const e of engines) {
    if (e.error && now - (e.answered ?? started) > 5 * MIN) out.push([`engine:${e.id}`, tx('{engine} has stopped answering', { engine: e.name })]);
    else if (e.metrics && e.reading && now - e.reading.at > 24 * HOUR) out.push([`logs:${e.id}`, tx('{engine} has not read a log line for a day', { engine: e.name })]);
  }
  for (const s of db.prepare('SELECT * FROM servers WHERE seen IS NOT NULL').all() as Server[]) {
    if (now - Math.max(s.seen!, started) > 5 * MIN) out.push([`server:${s.id}`, tx('The blocker on {server} has gone quiet', { server: s.name })]);
    else if (s.trouble && now - s.trouble > 5 * MIN) out.push([`blocker:${s.id}`, tx('{server} can’t block properly: {details}', { server: s.name, details: s.problem })]);
  }
  for (const l of allLists(db)) if (l.error) out.push([`list:${l.id}`, tx('{list} can’t be read, so its last good copy is used', { list: l.name })]);
  return out;
}

/** Compares what is wrong now with a minute ago. Gives back the alerts that are new. */
export function checkAlerts(db: DatabaseSync, engines: Engine[], started: number, now = Date.now(), more: [string, string][] = []): Alert[] {
  const current = [...problems(db, engines, started, now), ...more], keys = new Set(current.map(([k]) => k)), fresh: Alert[] = [];
  for (const a of openAlerts(db)) if (!keys.has(a.key)) { db.prepare('DELETE FROM alerts WHERE key = ?').run(a.key); if (!current.some(([, t]) => t === a.text)) log(db, '', tx('Over: {alert}', { alert: a.text })); }
  for (const [key, text] of current) {
    if (db.prepare('UPDATE alerts SET text = ? WHERE key = ?').run(text, key).changes) continue;
    db.prepare('INSERT INTO alerts VALUES (?, ?, ?)').run(key, text, now);
    if (fresh.some((a) => a.text === text)) continue; // said once is enough, such as for several security holes
    log(db, '', text);
    fresh.push({ key, text, since: now });
  }
  return fresh;
}
export const openAlerts = (db: DatabaseSync) => db.prepare('SELECT * FROM alerts ORDER BY since').all() as Alert[];
