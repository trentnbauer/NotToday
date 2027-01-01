// How many connections the servers stopped, and when. Blockers only send totals, so nobody knows who they came from.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';

const QUARTER = 900_000, KEEP = 400 * 86_400_000; // every time zone's hours and days begin on a quarter of an hour

export const addStops = (db: DatabaseSync, server: number, n: number, now = Date.now()): void => { db.prepare('INSERT INTO stops VALUES (?, ?, ?) ON CONFLICT (at, server) DO UPDATE SET n = min(n + excluded.n, 9007199254740991)').run(now - (now % QUARTER), server, n); };
export const forgetStops = (db: DatabaseSync, now = Date.now()): void => { db.prepare('DELETE FROM stops WHERE at < ?').run(now - KEEP); };

/** One number per column of the chart. `starts` are when the columns begin, in the reader's own time zone. `since` is when counting began. */
export function stops(db: DatabaseSync, starts: unknown): { counts: number[]; since: number | null } {
  if (!Array.isArray(starts) || !starts.length || starts.length > 400 || starts.some((x, i) => !Number.isSafeInteger(x) || (i > 0 && x <= starts[i - 1]))) throw new UserError(tx('Choose a period.'));
  const counts: number[] = starts.map(() => 0);
  for (const { at, n } of db.prepare('SELECT at, sum(n) AS n FROM stops WHERE at >= ? GROUP BY at').all(starts[0]) as { at: number; n: number }[]) counts[starts.findLastIndex((s) => s <= at)] += n;
  return { counts, since: (db.prepare('SELECT min(at) AS at FROM stops').get() as { at: number | null }).at };
}
