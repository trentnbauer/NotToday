import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { formatNet, isPrivate, type Net, parseNet, tooBroad } from '../lib/net.ts';
import { log, UserError } from './bans.ts';

/** A block list: typed in, or a link that is read once a day. Its entries are used to block, or to never block. */
export type List = { id: number; name: string; use: 'block' | 'never'; url: string; typed: string; entries: string; bad: number; read: number | null; next: number; error: string };
const DAY = 24 * 3_600_000, MAX_BYTES = 5_000_000;

/** Public lists offered in the app. Spamhaus asks for at most one read an hour; every list here is read once a day. */
export const PRESETS = [
  { name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v4.json' },
  { name: 'Spamhaus DROP IPv6', url: 'https://www.spamhaus.org/drop/drop_v6.json' },
  { name: 'IPsum (on 5 or more lists)', url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt' },
];

export type Parsed = { entries: string[]; bad: { line: number; text: string }[]; badCount: number };
/** Reads one address or network per line. What follows it, comments, and Spamhaus's JSON lines are understood; other lines are pointed out. */
export function parseList(text: string): Parsed {
  const entries = new Set<string>(), bad: Parsed['bad'] = [];
  let badCount = 0;
  text.split(/\r?\n/).forEach((raw, i) => {
    let line = raw.replace(/(^|\s)(#|;|\/\/).*$/, '').trim();
    if (line.startsWith('{')) {
      try { const o = JSON.parse(line); if (o.type === 'metadata') return; line = String(o.cidr ?? line); } catch { /* counted as bad below */ }
    }
    if (!line) return;
    const net = parseNet(line.split(/[\s,;]/)[0]);
    if (net && !tooBroad(net)) { if (!isPrivate(net)) entries.add(formatNet(net)); return; }
    badCount++;
    if (bad.length < 10) bad.push({ line: i + 1, text: raw.trim().slice(0, 100) });
  });
  return { entries: [...entries], bad, badCount };
}

export async function download(url: string, doFetch: typeof fetch = fetch): Promise<string> {
  let r: Response;
  try {
    r = await doFetch(url, { signal: AbortSignal.timeout(20_000), headers: { 'user-agent': `nottonight/${process.env.APP_VERSION || 'dev'}` } });
  } catch { throw new UserError(tx('The link can’t be reached.')); }
  if (!r.ok || !r.body) throw new UserError(tx('The link answered with an error ({status}).', { status: r.status }));
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    for await (const part of r.body) { if ((size += part.length) > MAX_BYTES) break; parts.push(part); }
  } catch { throw new UserError(tx('The link stopped before the end of the list.')); }
  if (size > MAX_BYTES) throw new UserError(tx('That list is too big. The most is 5 MB.'));
  return Buffer.concat(parts).toString('utf8');
}

/** What a list holds, before it is used. */
export async function preview(url: unknown, typed: unknown): Promise<Parsed> {
  let text = String(typed ?? '');
  if (url) {
    if (typeof url !== 'string' || url.length > 1000 || !URL.canParse(url) || !/^https?:$/.test(new URL(url).protocol)) throw new UserError(tx('That is not a link. It should start with https://.'));
    text = await download(url);
  }
  const p = parseList(text);
  if (!p.entries.length) throw new UserError(p.badCount ? tx('There is no address in it. The first line that can’t be read is “{text}”.', { text: p.bad[0].text }) : tx('There is no address in it.'));
  return p;
}

// The entries as numbers, kept while they don't change: they are needed for every server every few seconds.
const cache = new Map<string, Net[]>();
export function netsOf(l: Pick<List, 'entries'>): Net[] {
  let nets = cache.get(l.entries);
  if (!nets) {
    if (cache.size > 100) cache.clear();
    cache.set(l.entries, nets = (JSON.parse(l.entries) as string[]).map((x) => parseNet(x)!));
  }
  return nets;
}
export const allLists = (db: DatabaseSync) => db.prepare('SELECT * FROM lists ORDER BY name').all() as List[];
export const sourceOf = (id: number) => `list:${id}`;

/** Only while the list still has the link this was read from: someone can change it in the meantime. */
const store = (db: DatabaseSync, id: number, url: string, p: Parsed) =>
  db.prepare("UPDATE lists SET entries = ?, bad = ?, read = ?, next = ?, error = '' WHERE id = ? AND url = ?").run(JSON.stringify(p.entries), p.badCount, Date.now(), Date.now() + DAY, id, url);

/** Adds a list, or changes the one with this id. */
export async function saveList(db: DatabaseSync, b: Record<string, unknown>): Promise<number> {
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  if (!name || name.length > 60) throw new UserError(tx('Give it a name of up to 60 characters.'));
  if (b.use !== 'block' && b.use !== 'never') throw new UserError(tx('Choose what the list is for.'));
  const url = typeof b.url === 'string' ? b.url.trim() : '', typed = url ? '' : String(b.typed ?? '');
  const p = await preview(url, typed);
  try {
    const old = b.id === undefined ? undefined : db.prepare('SELECT * FROM lists WHERE id = ?').get(Number(b.id)) as List | undefined;
    if (b.id !== undefined && !old) throw new UserError(tx('That list no longer exists.'), 404);
    const id = old ? old.id : Number(db.prepare("INSERT INTO lists (name, use, url, typed) VALUES (?, ?, ?, ?)").run(name, b.use, url, typed).lastInsertRowid);
    if (old) db.prepare('UPDATE lists SET name = ?, use = ?, url = ?, typed = ? WHERE id = ?').run(name, b.use, url, typed, id);
    if (b.use === 'never') db.prepare('DELETE FROM links WHERE source = ?').run(sourceOf(id));
    store(db, id, url, p);
    log(db, name, old ? tx('List changed') : tx('List added'));
    return id;
  } catch (e) {
    if (/UNIQUE/.test((e as Error).message)) throw new UserError(tx('That name is already used.'), 409);
    throw e;
  }
}

/** Reads the links that are due. A link that breaks, or suddenly holds nothing, keeps its last good copy and is tried again in an hour. */
export async function refreshLists(db: DatabaseSync, only?: number): Promise<void> {
  for (const l of allLists(db)) {
    if (!l.url || (only === undefined ? l.next > Date.now() : l.id !== only)) continue;
    try { store(db, l.id, l.url, await preview(l.url, '')); } catch (e) {
      if (!(e instanceof UserError)) console.error(e);
      db.prepare('UPDATE lists SET error = ?, next = ? WHERE id = ? AND url = ?').run(e instanceof UserError ? e.message : String(e), Date.now() + 3_600_000, l.id, l.url);
      if (!l.error) console.log(`${l.name}: ${(e as Error).message} The last good copy stays in use.`);
    }
  }
}
