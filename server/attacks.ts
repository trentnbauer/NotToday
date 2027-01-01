import type { DatabaseSync } from 'node:sqlite';
import { locale, tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { log, UserError } from './bans.ts';
import { transaction } from './db.ts';
import { type Alert, authed, clockOff, type Engine, explain, fromList } from './engines.ts';
import { holeOf } from './cves.ts';
import { reason } from './reasons.ts';

// CrowdSec's alerts, one per time an engine caught someone, whether or not it led to a ban. NotToday keeps them longer than an engine
// does (7 days by default), and asks the engine for the details only when someone opens one. Its own warnings are in alerts.ts.

export type Attack = { id: number; source: string; alert: number; at: number; value: string; country: string; network: string; reason: string; scenario: string; attempts: number; banned: number; service?: string; n?: number; reasons?: string };
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR, KEEP = 400 * DAY;
const text = (v: unknown, max = 200) => (typeof v === 'string' || typeof v === 'number' ? String(v).slice(0, max) : '');

/** What was attacked, such as ssh or http: the engine's parsers write it in the log lines. */
const serviceOf = (a: Alert) => text(a.events?.flatMap((x) => x?.meta ?? []).find((m) => m?.key === 'service')?.value, 40);

/** Reads the engine's new alerts. The first read asks for everything it still has, later ones for what came since, with some overlap. */
export async function readAttacks(db: DatabaseSync, e: Engine, now = Date.now()): Promise<void> {
  // An alert is found by when its attack began, which can be long before it was raised. So once an hour the read looks a day further back.
  const deep = now - (e.deepRead ?? 0) > HOUR, back = e.lastRead === undefined ? KEEP : now - e.lastRead + (deep ? DAY : 15 * MIN);
  const r = await authed(e, 'GET', `/v1/alerts?include_capi=false&limit=0&since=${Math.ceil(back / MIN)}m`, 60_000);
  if (!r.ok) throw new Error(tx('The engine answered with an error ({status}).', { status: r.status }));
  const alerts = (await r.json() ?? []) as Alert[];
  if (!Array.isArray(alerts)) throw new Error(tx('The engine sent something that is not a list of alerts.'));
  const skew = clockOff(r, now);
  transaction(db, () => {
    const add = db.prepare(`INSERT INTO attacks (source, alert, at, value, country, network, reason, scenario, attempts, banned, raised, cve, service) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (source, alert, raised) DO UPDATE SET attempts = excluded.attempts, banned = max(banned, excluded.banned), cve = excluded.cve, service = excluded.service`);
    for (const a of alerts) {
      const raised = Date.parse(a?.created_at), at = raised - (Math.abs(skew) > 5000 ? skew : 0), decisions = a?.decisions ?? [];
      if (!Number.isSafeInteger(a?.id) || !Number.isFinite(at) || at < now - KEEP) continue;
      if (decisions.some((d) => fromList(d.origin))) continue; // a list, not something this engine caught
      const value = text(a.source?.value || a.source?.ip), net = parseNet(value);
      // The engine's own time is part of the key: numbers start again when it is installed again, and our corrected time differs a little on every read.
      add.run(e.id, a.id!, Math.round(at), net ? formatNet(net) : value, text(a.source?.cn, 2), text(a.source?.as_name), reason(a, decisions[0]?.origin ?? ''), text(a.scenario), Math.max(0, Math.trunc(Number(a.events_count)) || 0),
        Number(decisions.some((d) => d.type === 'ban' && !d.simulated)), text(a.created_at), holeOf(a), serviceOf(a));
    }
  });
  e.lastRead = now;
  if (deep) e.deepRead = now;
}

/** One read of the alerts. Never throws. */
export async function pollAttacks(db: DatabaseSync, e: Engine): Promise<void> {
  if (!e.password) return;
  const before = e.behind;
  try { await readAttacks(db, e); e.behind = ''; } catch (err) { e.behind = explain(err, 60); }
  if (e.behind && e.behind !== before && !e.error) console.log(`${e.name}: its alerts can't be read. ${e.behind}`);
}
/** The most rows kept of what engines send, so one that was broken into can't fill the disk. The oldest go first. */
const MOST = 1_000_000;
export function forgetAttacks(db: DatabaseSync, most = MOST): void {
  for (const t of ['attacks', 'catches']) db.prepare(`DELETE FROM ${t} WHERE at < ?`).run(Date.now() - KEEP);
  for (const t of ['attacks', 'catches', 'places']) db.prepare(`DELETE FROM ${t} WHERE rowid IN (SELECT rowid FROM ${t} ORDER BY rowid LIMIT max(0, (SELECT count(*) FROM ${t}) - ?))`).run(most);
}

type Count = { key: string; n: number };
/** What the Alerts page shows. `starts` are when the chart's columns begin, in the reader's own time zone: everything is counted from the first one on. */
export function attacks(db: DatabaseSync, b: Record<string, unknown>, from: '' | 'open_' = ''): { total: number; addresses: number; rows: Attack[]; counts: number[]; top: Record<'reason' | 'country' | 'value' | 'source', Count[]> } {
  const starts = b.starts as number[];
  if (!Array.isArray(starts) || !starts.length || starts.length > 400 || starts.some((x, i) => !Number.isSafeInteger(x) || (i > 0 && x <= starts[i - 1]))) throw new UserError(tx('Choose a period.'));
  const source = text(b.source), q = text(b.q).trim().toLowerCase(), limit = Math.min(from ? 1000 : 50_000, Math.max(1, Math.trunc(Number(b.limit)) || 50));
  const names = new Intl.DisplayNames([locale()], { type: 'region' });
  const named = (code: string) => { try { return names.of(code) ?? code; } catch { return code; } };
  const countries = q ? (db.prepare(`SELECT DISTINCT country FROM ${from}attacks`).all() as { country: string }[]).map((x) => x.country).filter((c) => c && named(c).toLowerCase().includes(q)) : [];
  const where = "at >= ? AND (? = '' OR source = ?) AND (? = '' OR instr(lower(value || char(10) || network || char(10) || reason || char(10) || scenario), ?) OR country IN (SELECT value FROM json_each(?)))";
  const args = [starts[0], source, source, q, q, JSON.stringify(countries)];
  const { total, addresses } = db.prepare(`SELECT count(*) AS total, count(DISTINCT value) AS addresses FROM ${from}attacks WHERE ${where}`).get(...args) as { total: number; addresses: number };
  const counts = starts.map(() => 0);
  // Counted per quarter of an hour first: every time zone's hours and days begin on one.
  for (const { t, n } of db.prepare(`SELECT at / 900000 * 900000 AS t, count(*) AS n FROM ${from}attacks WHERE ${where} GROUP BY t ORDER BY t`).all(...args) as { t: number; n: number }[]) counts[Math.max(0, starts.findLastIndex((s) => s <= t))] += n;
  const top = (col: string) => db.prepare(`SELECT ${col} AS key, count(*) AS n FROM ${from}attacks WHERE ${where} AND ${col} != '' GROUP BY key ORDER BY n DESC, key LIMIT 6`).all(...args) as Count[];
  // By address: one row for each, the newest alert with how many there were and everything they did. SQLite fills in the rest of the row from the newest one.
  const rows = b.by === 'address' ? `SELECT *, max(at) AS at, count(*) AS n, json_group_array(DISTINCT reason) AS reasons FROM ${from}attacks WHERE ${where} GROUP BY value` : `SELECT * FROM ${from}attacks WHERE ${where}`;
  return { total, addresses, counts, rows: db.prepare(`${rows} ORDER BY at DESC, id DESC LIMIT ?`).all(...args, limit) as Attack[], top: { reason: top('reason'), country: top('country'), value: top('value'), source: top('source') } };
}

/** Deletes one alert, or all alerts of one address, here and on the engine. There a block that came from an alert goes with it: CrowdSec keeps them together. */
export async function deleteAttacks(db: DatabaseSync, engines: Engine[], b: Record<string, unknown>): Promise<{ deleted: number; left: number }> {
  const all = (b.address === undefined ? db.prepare('SELECT * FROM attacks WHERE id = ?').all(Number(b.id)) : db.prepare('SELECT * FROM attacks WHERE value = ? ORDER BY at DESC').all(text(b.address))) as Attack[];
  if (!all.length) throw new UserError(tx('That alert no longer exists.'), 404);
  let deleted = 0;
  try {
    for (const a of all.slice(0, 200)) {
      const e = engines.find((x) => x.id === a.source);
      if (e?.password) {
        const path = `/v1/alerts/${a.alert}`, there = await authed(e, 'GET', path);
        // An engine that was installed again starts counting from 1, so the same number can be someone else.
        if (there.ok ? text((await there.json() as Alert)?.scenario) === a.scenario : there.status !== 404) {
          const r = there.ok ? await authed(e, 'DELETE', path) : there;
          if (r.status === 403) throw new UserError(tx('{engine} doesn’t let NotToday delete alerts. Add NotToday’s address to api.server.trusted_ips in its config.yaml.', { engine: e.name }), 409);
          if (!r.ok) throw new UserError(tx('The engine answered with an error ({status}).', { status: r.status }), 502);
        }
      }
      db.prepare('DELETE FROM attacks WHERE id = ?').run(a.id);
      deleted++;
    }
  } catch (err) { throw err instanceof UserError ? err : new UserError(explain(err), 502); } finally { if (deleted) log(db, all[0].value, deleted === 1 ? tx('1 alert deleted') : tx('{n} alerts deleted', { n: deleted })); }
  return { deleted, left: all.length - deleted };
}

export type Detail = { problem: string; message: string; began: number | null; ended: number | null; events: { at: number | null; meta: [string, string][] }[]; more: number };
/** What the engine still knows about one alert. Most of it was written by the attacker. */
export async function attack(db: DatabaseSync, engines: Engine[], id: unknown): Promise<Detail> {
  const a = db.prepare('SELECT * FROM attacks WHERE id = ?').get(Number(id)) as Attack | undefined;
  if (!a) throw new UserError(tx('That alert no longer exists.'), 404);
  const none = (problem: string): Detail => ({ problem, message: '', began: null, ended: null, events: [], more: 0 });
  const e = engines.find((x) => x.id === a.source);
  if (!e?.password) return none(tx('The engine that raised this alert is no longer connected.'));
  let got: Alert;
  try {
    const r = await authed(e, 'GET', `/v1/alerts/${a.alert}`);
    if (r.status === 404) return none(tx('The engine has already thrown away the details. It keeps them for 7 days, unless you set it otherwise.'));
    if (!r.ok) return none(tx('The engine answered with an error ({status}).', { status: r.status }));
    got = await r.json() as Alert;
  } catch (err) { return none(explain(err)); }
  // An engine that was installed again starts counting from 1, so the same number can be someone else.
  if (text(got?.scenario) !== a.scenario) return none(tx('The engine has already thrown away the details. It keeps them for 7 days, unless you set it otherwise.'));
  const time = (v: unknown) => { const t = Date.parse(String(v)); return t > 0 ? t : null; };
  const events = Array.isArray(got.events) ? got.events : [];
  return {
    problem: '', message: text(got.message, 500), began: time(got.start_at), ended: time(got.stop_at), more: Math.max(0, events.length - 50),
    events: events.slice(0, 50).map((x) => ({ at: time(x?.timestamp), meta: (x?.meta ?? []).slice(0, 40).map((m): [string, string] => [text(m.key, 60), text(m.value, 500)]).filter(([, v]) => v) })),
  };
}
