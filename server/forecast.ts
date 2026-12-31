// What to expect from what was caught before: how many attackers, when, and which networks are likely to be back. Plain counting, no AI.
import type { DatabaseSync } from 'node:sqlite';
import { allowIndex, formatNet, type Net, parseNet } from '../lib/net.ts';
import { activeBans } from './bans.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, WEEKS = 4;
type Catch = { at: number; value: string; country: string };
type Group = { net: string; country: string; attackers: Set<string>; weeks: Set<number>; last: number };

/** The network an address belongs to: its /24, or /48 in IPv6. A ban of a whole network stays as it is. */
export function networkOf(value: string): string {
  const n = parseNet(value)!, len = Math.min(n.len, n.v === 4 ? 24 : 48), host = BigInt((n.v === 4 ? 32 : 128) - len);
  return formatNet({ v: n.v, len, start: (n.start >> host) << host } as Net);
}
/** Networks that keep coming back, or send many attackers. `weeks` counts how many of the last weeks each was active in. */
function regulars(rows: Catch[], now: number): Group[] {
  const all = new Map<string, Group>();
  for (const r of rows) {
    const net = networkOf(r.value), g = all.get(net) ?? { net, country: '', attackers: new Set(), weeks: new Set(), last: 0 };
    all.set(net, g);
    g.attackers.add(r.value); g.weeks.add(Math.floor((now - r.at) / (7 * DAY))); g.last = Math.max(g.last, r.at); g.country ||= r.country;
  }
  return [...all.values()].filter((g) => g.weeks.size > 1 || g.attackers.size > 2).sort((a, b) => b.weeks.size - a.weeks.size || b.attackers.size - a.attackers.size || b.last - a.last);
}

export function forecast(db: DatabaseSync, now = Date.now()) {
  const rows = db.prepare('SELECT DISTINCT at, value, country FROM catches WHERE at > ? AND at <= ? ORDER BY at').all(now - WEEKS * 7 * DAY, now) as Catch[];
  const days = rows.length ? Math.min(WEEKS * 7, Math.floor((now - rows[0].at) / DAY)) : 0;
  if (days < 7) return { ready: false as const, days };
  // Attackers per 24 hours, counted back from now. One that several engines caught counts once.
  const perDay = Array.from({ length: days }, () => new Set<string>()), hours = Array<number>(24).fill(0);
  for (const r of rows) { perDay[Math.floor((now - r.at) / DAY)]?.add(r.value); hours[new Date(r.at).getHours()]++; }
  const counts = perDay.map((s) => s.size), sorted = [...counts].sort((a, b) => a - b), mean = (x: number[]) => x.reduce((a, b) => a + b, 0) / (x.length || 1);
  const at = (p: number) => sorted[Math.round(p * (days - 1))];
  const three = hours.map((_, h) => hours[h] + hours[(h + 1) % 24] + hours[(h + 2) % 24]), peak = three.indexOf(Math.max(...three)), share = three[peak] / rows.length;
  // How far to trust the list below: what the same rule would have named a week ago, and how many of those came back since.
  const week = new Set(rows.filter((r) => r.at > now - 7 * DAY).map((r) => networkOf(r.value))), named = days >= 14 ? regulars(rows.filter((r) => r.at <= now - 7 * DAY), now - 7 * DAY) : [];
  const banned = allowIndex(activeBans(db).map((b) => parseNet(b.value)!)), found = regulars(rows, now);
  return {
    ready: true as const, days, weeks: Math.ceil(days / 7),
    next: { expect: Math.round(mean(counts.slice(0, 7))), low: at(0.1), high: at(0.9) },
    before: days >= 14 ? { week: mean(counts.slice(0, 7)), last: mean(counts.slice(7, 14)) } : null,
    peak: rows.length >= 50 && share >= 0.1875 ? { from: peak, to: (peak + 3) % 24, share } : null, // half as much again as three average hours
    named: named.length, back: named.filter((g) => week.has(g.net)).length,
    networks: found.slice(0, 20).map((g) => { const n = parseNet(g.net)!; return { net: g.net, country: g.country, attackers: g.attackers.size, weeks: g.weeks.size, last: g.last, blocked: banned(n).some((b) => b.len <= n.len) }; }),
  };
}
export type Forecast = ReturnType<typeof forecast>;
