// The weekly summary by email: who attacked, what was blocked, and anything unusual. Plain counting over what is in the database.
import type { DatabaseSync } from 'node:sqlite';
import { inLang, langOf, locale, tl, tlog } from '../lib/i18n.ts';
import { activeBans, attackMode, pausedSince, type Server } from './bans.ts';
import { holeName } from './cves.ts';
import { appLink, type Mail } from './mail.ts';
import { envBool, type Settings } from './settings.ts';

const HOUR = 3_600_000, WEEK = 7 * 24 * HOUR;
const dayOf = (at: number) => new Date(at).toLocaleDateString('sv'); // the server's own day (TZ), as in servers.day
const num = (n: number) => n.toLocaleString(locale());

/** The summary of the 7 days before `to`, in the language in force. */
export function weekText(db: DatabaseSync, settings: Settings, to = Date.now()): string {
  const from = to - WEEK, all = <T>(sql: string, ...args: (string | number)[]) => db.prepare(sql).all(...args) as T[];
  const attackers = (a: number, b: number) => all<{ n: number }>('SELECT count(DISTINCT value) AS n FROM catches WHERE at > ? AND at <= ?', a, b)[0].n;
  const top = (what: 'country' | 'reason') => all<{ value: string; n: number }>(`SELECT ${what} AS value, count(DISTINCT value) AS n FROM catches WHERE at > ? AND at <= ? AND ${what} <> '' GROUP BY 1 ORDER BY n DESC, 1 LIMIT 5`, from, to);
  const names = new Intl.DisplayNames([locale()], { type: 'region' }), country = (c: string) => { try { return names.of(c) ?? c; } catch { return c; } };
  const row = (name: string, n: number) => `  ${tl('{name}: {n}', { name, n: num(n) })}`;
  const part = (title: string, rows: string[]) => (rows.length ? ['', title, ...rows] : []);

  const n = attackers(from, to), first = all<{ at: number | null }>('SELECT min(at) AS at FROM catches')[0].at ?? to, compare = first <= from - WEEK, before = attackers(from - WEEK, from);
  const pot = all<{ visits: number; commands: number }>("SELECT coalesce(sum(visit), 0) AS visits, count(CASE WHEN command <> '' THEN 1 END) AS commands FROM honeypot WHERE at > ? AND at <= ?", from, to)[0];

  const testing = envBool(settings.env.BLOCKING_DISABLE), stopped = new Map(all<{ server: number; n: number }>('SELECT server, sum(n) AS n FROM stopped WHERE day > ? AND day <= ? GROUP BY server', dayOf(from), dayOf(to)).map((x) => [x.server, x.n]));
  const servers = all<Server>('SELECT * FROM servers ORDER BY name').map((s) => (testing || s.mode === 'test' ? `  ${tl('{server} is in test mode, so it blocks nobody', { server: s.name })}`
    : s.counts ? row(s.name, stopped.get(s.id) ?? 0) : `  ${tl('{server} can’t count what it stops', { server: s.name })}`));

  const odd = [
    ...(attackMode(db) ? [tl('Attack mode is on, so every server blocks everyone')] : []),
    ...(pausedSince(db) ? [tl('Blocking is paused, so nobody is blocked on any server')] : []),
    ...(compare && n >= 20 && n >= before * 2 ? [tl('At least twice as many attackers as the week before')] : []),
    ...all<{ cve: string; n: number }>("SELECT cve, count(DISTINCT value) AS n FROM attacks WHERE cve <> '' AND at > ? AND at <= ? GROUP BY cve ORDER BY n DESC, cve LIMIT 5", from, to).map((x) => tl('Someone tried a known security hole: {name}', { name: holeName(x.cve) })),
    // Paths they asked for are left out: there is always a new one.
    ...(compare ? all<{ reason: string }>("SELECT reason FROM catches WHERE at <= ?2 AND reason <> '' AND reason NOT LIKE 'Asked for %' AND reason NOT LIKE 'Tried a known security hole%' GROUP BY reason HAVING min(at) > ?1 ORDER BY count(*) DESC LIMIT 5", from, to).map((x) => tl('Not seen before: {what}', { what: tlog(x.reason) })) : []),
    // Warnings are the only things in the history without a target or a person.
    ...all<{ text: string }>("SELECT text FROM history WHERE target = '' AND who = '' AND text NOT LIKE 'Over: %' AND at > ? AND at <= ? GROUP BY text ORDER BY max(at) DESC LIMIT 10", from, to).map((x) => tl('Warning: {text}', { text: tlog(x.text) })),
  ].map((x) => `  ${x}`);

  const link = appLink(settings), day = (at: number) => new Date(at).toLocaleDateString(locale(), { dateStyle: 'medium' });
  return [
    tl('Your servers from {from} to {to}', { from: day(from), to: day(to) }), '',
    compare ? tl('Attackers caught: {n} (the week before: {before})', { n: num(n), before: num(before) }) : tl('Attackers caught: {n}', { n: num(n) }),
    ...(pot.visits ? [tl('Visits to the honeypot: {n}, commands typed: {commands}', { n: num(pot.visits), commands: num(pot.commands) })] : []),
    tl('Blocked right now: {n}', { n: num(activeBans(db).length) }),
    ...part(tl('Where they came from'), top('country').map((x) => row(country(x.value), x.n))),
    ...part(tl('What they tried'), top('reason').map((x) => row(tlog(x.value), x.n))),
    ...part(tl('Connections stopped'), servers),
    ...part(tl('Unusual this week'), odd.length ? odd : [`  ${tl('Nothing')}`]),
    ...(link ? ['', link] : []),
  ].join('\n');
}

/** The last Monday, 8 in the morning, in the server's time zone. */
export function lastMonday(now: number): number {
  const d = new Date(now);
  d.setHours(8, 0, 0, 0);
  d.setDate(d.getDate() - (d.getDay() + 6) % 7);
  if (d.getTime() > now) d.setDate(d.getDate() - 7);
  return d.getTime();
}

export function createWeekly(db: DatabaseSync, settings: Settings, mail: Mail) {
  const NAME = 'state:weekly', done = new Set<string>();
  let retry = 0;
  const send = (to: string, until?: number): Promise<void> => {
    const [l, l2] = langOf(db.prepare('SELECT lang, locale FROM users WHERE email = ?').get(to) as { lang: string; locale: string } | undefined);
    return inLang(l, l2, async () => mail.send(to, tl('NotToday weekly summary'), weekText(db, settings, until)));
  };
  return {
    send,
    /** Runs every minute, and sends once a week. What can't be sent is tried again every hour, for two days. Never throws. */
    async tick(now = Date.now()): Promise<void> {
      if (now < retry) return;
      const due = lastMonday(now), last = Number((db.prepare('SELECT value FROM settings WHERE name = ?').get(NAME) as { value: string } | undefined)?.value ?? 0), to = settings.list('ALERT_EMAILS');
      if (last >= due) return;
      // The first start, or nothing to send with: this week is skipped, so switching it on later doesn't send an old one.
      if (last && settings.on('WEEKLY_SUMMARY') && mail.ready() && now - due < 48 * HOUR) {
        await Promise.all(to.filter((x) => !done.has(x)).map((x) => send(x, due).then(() => { done.add(x); }, (e: Error) => console.log(`The weekly summary could not be emailed: ${e.message}`))));
        if (to.some((x) => !done.has(x))) { retry = now + HOUR; return; }
      }
      done.clear();
      db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(NAME, String(due));
    },
  };
}
export type Weekly = ReturnType<typeof createWeekly>;
