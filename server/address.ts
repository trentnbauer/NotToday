import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { contains, formatNet, parseNet } from '../lib/net.ts';
import type { Attack } from './attacks.ts';
import { UserError } from './bans.ts';

type Top = { value: string; n: number };
export type Known = {
  blocked: number; network: string; visits: number; first: number | null; last: number | null; usernames: Top[]; passwords: Top[]; commands: (Top & { at: number })[]; asked: (Top & { at: number })[];
  alerts: Attack[]; alertCount: number; history: { at: number; text: string; who: string }[];
};

/** Everything NotTonight knows about one blocked address, or about every address in a blocked network. */
export function known(db: DatabaseSync, target: unknown, from: '' | 'open_' = ''): Known {
  const net = parseNet(String(target ?? ''));
  if (!net) throw new UserError(tx('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
  const value = formatNet(net);
  // Whichever of a table's addresses are the one asked for, or inside it.
  const inside = (table: 'honeypot' | 'attacks' | 'catches', column: 'ip' | 'value') => JSON.stringify(!value.includes('/') ? [value]
    : (db.prepare(`SELECT DISTINCT ${column} AS ip FROM ${from}${table}`).all() as { ip: string }[]).filter(({ ip }) => { const n = parseNet(ip); return n && contains(net, n); }).map(({ ip }) => ip));
  const visitors = inside('honeypot', 'ip'), raised = inside('attacks', 'value'), IN = 'IN (SELECT value FROM json_each(?))';
  const tried = (column: 'username' | 'password') => db.prepare(`SELECT ${column} AS value, count(*) AS n FROM ${from}honeypot WHERE ip ${IN} AND ${column} <> '' GROUP BY ${column} ORDER BY n DESC, value LIMIT 10`).all(visitors) as Top[];
  const lines = (column: 'command' | 'detail') => db.prepare(`SELECT ${column} AS value, count(*) AS n, max(at) AS at FROM ${from}honeypot WHERE ip ${IN} AND ${column} <> '' GROUP BY ${column} ORDER BY at DESC, value LIMIT 50`).all(visitors) as Known['commands'];
  const alerts = db.prepare(`SELECT * FROM ${from}attacks WHERE value ${IN} ORDER BY at DESC, id DESC LIMIT 20`).all(raised) as Attack[];
  return {
    ...db.prepare(`SELECT coalesce(sum(visit), 0) AS visits, min(at) AS first, max(at) AS last FROM ${from}honeypot WHERE ip ${IN}`).get(visitors) as Pick<Known, 'visits' | 'first' | 'last'>,
    usernames: tried('username'), passwords: tried('password'), commands: lines('command'), asked: lines('detail'),
    alerts, alertCount: (db.prepare(`SELECT count(*) AS n FROM ${from}attacks WHERE value ${IN}`).get(raised) as { n: number }).n, network: value.includes('/') ? '' : alerts.find((a) => a.network)?.network ?? '',
    blocked: (db.prepare(`SELECT count(DISTINCT at) AS n FROM ${from}catches WHERE value ${IN}`).get(inside('catches', 'value')) as { n: number }).n,
    history: db.prepare('SELECT at, text, who FROM history WHERE target = ? ORDER BY id DESC LIMIT 20').all(value) as Known['history'],
  };
}
