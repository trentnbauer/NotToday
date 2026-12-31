import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { formatNet, type Net, parseNet, tooBroad } from '../lib/net.ts';
import { log, UserError } from './bans.ts';
import { transaction } from './db.ts';
import { authed, type Engine } from './engines.ts';

/** An engine's own allowlist: who that engine never bans. It can only be changed on the engine. With `used`, no server blocks them either. */
export type Allowlist = { source: string; name: string; note: string; entries: { value: string; note: string; until: number }[]; used: boolean };
type Row = Omit<Allowlist, 'entries' | 'used'> & { entries: string; used: number };
type Sent = { name?: unknown; description?: unknown; items?: { value?: unknown; description?: unknown; expiration?: unknown }[] | null };

export const allowlists = (db: DatabaseSync): Allowlist[] => (db.prepare('SELECT * FROM allowlists ORDER BY source, name').all() as Row[])
  .map((l) => ({ ...l, used: !!l.used, entries: (JSON.parse(l.entries) as Allowlist['entries']).filter((x) => !x.until || x.until > Date.now()) }));

/** The networks in the allowlists that count everywhere. */
export const allowlistNets = (db: DatabaseSync): Net[] => allowlists(db).filter((l) => l.used).flatMap((l) => l.entries.map((x) => parseNet(x.value)!));

/** Reads an engine's allowlists. On any failure the last known ones stay. */
export async function readAllowlists(db: DatabaseSync, e: Engine): Promise<void> {
  const r = await authed(e, 'GET', '/v1/allowlists?with_content=true');
  if (!r.ok && r.status !== 404) throw new Error(tx('The engine answered with an error ({status}).', { status: r.status })); // 404: a CrowdSec from before allowlists
  const sent = (r.ok ? await r.json() ?? [] : []) as Sent[];
  if (!Array.isArray(sent)) throw new Error(tx('The engine sent something that is not a list of allowlists.'));
  const now = new Map(sent.filter((l) => typeof l?.name === 'string' && l.name).map((l) => [String(l.name).slice(0, 200), {
    note: String(l.description ?? '').slice(0, 200),
    entries: (Array.isArray(l.items) ? l.items : []).flatMap((x) => {
      const net = parseNet(String(x?.value ?? '')), until = Date.parse(String(x?.expiration ?? ''));
      // One entry this wide would switch blocking off everywhere, and an engine can be broken into.
      return net && !tooBroad(net) ? [{ value: formatNet(net), note: String(x.description ?? '').slice(0, 200), until: until > 0 ? until : 0 }] : []; // no end date is sent as the year 1
    }),
  }]));
  transaction(db, () => {
    for (const l of db.prepare('SELECT * FROM allowlists WHERE source = ?').all(e.id) as Row[]) {
      if (now.has(l.name)) continue;
      db.prepare('DELETE FROM allowlists WHERE source = ? AND name = ?').run(e.id, l.name);
      if (l.used) log(db, l.name, tx('Allowlist removed on {engine}, so it no longer counts here', { engine: e.name }));
    }
    for (const [name, l] of now) db.prepare('INSERT INTO allowlists (source, name, note, entries) VALUES (?, ?, ?, ?) ON CONFLICT (source, name) DO UPDATE SET note = excluded.note, entries = excluded.entries').run(e.id, name, l.note, JSON.stringify(l.entries));
  });
}

export function useAllowlist(db: DatabaseSync, b: Record<string, unknown>): void {
  const on = b.on === true;
  if (!db.prepare('UPDATE allowlists SET used = ? WHERE source = ? AND name = ?').run(Number(on), String(b.source), String(b.name)).changes) throw new UserError(tx('That allowlist no longer exists.'), 404);
  log(db, String(b.name), on ? tx('Allowlist now counts on every server') : tx('Allowlist no longer counts on every server'));
}
