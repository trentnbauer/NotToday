// What CrowdSec's own network knows about an address (its CTI). Only asked when someone presses the button or checks an address: a free key has 120 questions a month.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { formatNet, isPrivate, parseNet } from '../lib/net.ts';
import { UserError } from './bans.ts';
import { capped, explain } from './engines.ts';
import type { Settings } from './settings.ts';

const URL = 'https://cti.api.crowdsec.net/v2/smoke/', DAY = 86_400_000;
const REPUTATIONS = ['malicious', 'suspicious', 'known', 'safe', 'benign', 'unknown'], LEVELS = ['high', 'medium', 'low', 'none'];
export type Report = { reputation: string; confidence: string; noise: string; network: string; host: string; first: number | null; last: number | null; did: string[]; tags: string[]; harmless: string[]; cves: string[] };
export type Cti = { set: boolean; at: number | null; report: Report | null };

const obj = (v: unknown) => (typeof v === 'object' && v !== null ? v : {}) as Record<string, unknown>, text = (v: unknown) => (typeof v === 'string' ? v.slice(0, 200) : '');
const list = (v: unknown, of: (x: unknown) => string) => [...new Set((Array.isArray(v) ? v : []).map(of).filter(Boolean))].slice(0, 12);
const label = (x: unknown) => text(obj(x).label) || text(obj(x).name);
/** CrowdSec writes "2026-12-01T10:00:00+00:00", and leaves the zone out in places. */
const time = (v: unknown) => { const s = text(v), t = Date.parse(/T[\d:.]+$/.test(s) ? `${s}Z` : s); return Number.isFinite(t) ? t : null; };
/** Only what the pages show, whatever CrowdSec sends. */
export function reportOf(raw: unknown): Report {
  const x = obj(raw), kinds = obj(x.classifications), seen = obj(x.history), one = (v: unknown, from: string[], or: string) => (from.includes(v as string) ? v as string : or);
  return {
    reputation: one(x.reputation, REPUTATIONS, 'unknown'), confidence: one(x.confidence, LEVELS, 'none'), noise: one(x.background_noise, LEVELS, 'none'), network: text(x.as_name), host: text(x.reverse_dns), first: time(seen.first_seen), last: time(seen.last_seen),
    did: list(x.behaviors, label), tags: list(kinds.classifications, label), harmless: list(kinds.false_positives, label), cves: list(x.cves, text),
  };
}

/** The reputation of every address CrowdSec was asked about, for the lists. */
export const ratings = (db: DatabaseSync): Record<string, string> => Object.fromEntries((db.prepare("SELECT ip, json_extract(report, '$.reputation') AS r FROM cti WHERE at > ?").all(Date.now() - 90 * DAY) as { ip: string; r: string }[]).map((x) => [x.ip, x.r]));

export function createCti(db: DatabaseSync, settings: Settings, doFetch: typeof fetch = fetch) {
  /** The answer kept for an address. With `ask`, CrowdSec is asked, unless its last answer is less than a day old. */
  return async function look(target: unknown, ask: boolean, now = Date.now()): Promise<Cti> {
    const net = parseNet(String(target ?? '')), ip = net ? formatNet(net) : '', key = settings.get('CTI_KEY');
    if (!net || ip.includes('/') || isPrivate(net)) throw new UserError(tx('CrowdSec can only be asked about one public address.'));
    const row = db.prepare('SELECT at, report FROM cti WHERE ip = ?').get(ip) as { at: number; report: string } | undefined;
    const kept = { set: !!key, at: row?.at ?? null, report: row ? JSON.parse(row.report) as Report : null };
    if (!ask || (row && now - row.at < DAY)) return kept;
    if (!key) throw new UserError(tx('Add a CrowdSec CTI key in Settings first.'), 409);
    let r: Response, body: unknown = {};
    try {
      r = await doFetch(URL + encodeURIComponent(ip), { redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { 'x-api-key': key, accept: 'application/json', 'user-agent': `nottoday/${process.env.APP_VERSION || 'dev'}` } });
      if (r.ok) body = await capped(r, 1_000_000).json(); else await r.body?.cancel();
    } catch (e) { throw new UserError(tx('CrowdSec didn’t answer: {details}', { details: explain(e, 10) }), 502); }
    if (r.status === 401 || r.status === 403) throw new UserError(tx('CrowdSec refused the CTI key.'), 502); // never 401: the pages would ask to sign in
    if (r.status === 429) throw new UserError(tx('The limit of your CrowdSec CTI key is reached. A free key has 120 questions a month.'), 429);
    if (!r.ok && r.status !== 404) throw new UserError(tx('CrowdSec answered with an error ({status}).', { status: r.status }), 502); // 404: it never heard of the address, which is an answer too
    const report = reportOf(body);
    db.prepare('INSERT OR REPLACE INTO cti VALUES (?, ?, ?)').run(ip, now, JSON.stringify(report));
    db.prepare('DELETE FROM cti WHERE at < ?').run(now - 90 * DAY);
    return { set: true, at: now, report };
  };
}
