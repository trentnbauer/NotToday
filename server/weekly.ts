import type { DatabaseSync } from 'node:sqlite';
import { inLang, langOf, locale, tl, tlog } from '../lib/i18n.ts';
import { activeBans, attackMode, pausedSince, type Server } from './bans.ts';
import { holeName } from './cves.ts';
import { appLink, type Mail } from './mail.ts';
import {
  renderWeeklyEmail,
  type NamedCount,
  type ServerStopRow,
  type WeeklyEmailData,
} from './mail-templates.ts';
import { envBool, type Settings } from './settings.ts';

const WEEK_MS = 7 * 24 * 3600 * 1000;
const HOUR_MS = 3600 * 1000;

export function lastMonday(now: number): number {
  const d = new Date(now);
  const day = (d.getDay() + 6) % 7; // Mon = 0
  d.setHours(8, 0, 0, 0);
  d.setDate(d.getDate() - day);
  if (d.getTime() > now) d.setDate(d.getDate() - 7);
  return d.getTime();
}

const fmtDate = (ms: number) =>
  new Intl.DateTimeFormat(locale(), { day: 'numeric', month: 'short' }).format(new Date(ms));

const fmtNum = (n: number) => new Intl.NumberFormat(locale()).format(n);

/**
 * Collects structured weekly summary metrics shared by both plain-text and HTML emails.
 */
export function weekData(
  db: DatabaseSync,
  settings: Settings,
  to = Date.now(),
  lang?: string,
): WeeklyEmailData {
  const from = to - WEEK_MS;
  const previousFrom = from - WEEK_MS;
  const all = <T>(sql: string, ...args: (string | number)[]) => db.prepare(sql).all(...args) as T[];
  const attackers = (a: number, b: number) =>
    all<{ n: number }>('SELECT count(DISTINCT value) AS n FROM catches WHERE at > ? AND at <= ?', a, b)[0].n;
  const caught = attackers(from, to);
  const first = all<{ at: number | null }>('SELECT min(at) AS at FROM catches')[0].at ?? to;
  const compare = first <= previousFrom;
  const before = attackers(previousFrom, from);
  const top = (what: 'country' | 'reason') =>
    all<{ name: string; n: number }>(
      `SELECT ${what} AS name, count(DISTINCT value) AS n
       FROM catches WHERE at > ? AND at <= ? AND ${what} <> ''
       GROUP BY 1 ORDER BY n DESC, 1 LIMIT 5`,
      from,
      to,
    );
  const names = new Intl.DisplayNames([locale()], { type: 'region' });
  const country = (code: string) => {
    try { return names.of(code) ?? code; } catch { return code; }
  };
  const countries: NamedCount[] = top('country').map((x) => ({
    name: country(x.name),
    count: fmtNum(x.n),
  }));
  const reasons: NamedCount[] = top('reason').map((x) => ({
    name: tlog(x.name),
    count: fmtNum(x.n),
  }));

  const pot = all<{ visits: number; commands: number }>(
    "SELECT coalesce(sum(visit), 0) AS visits, count(CASE WHEN command <> '' THEN 1 END) AS commands FROM honeypot WHERE at > ? AND at <= ?",
    from,
    to,
  )[0];
  const dayOf = (at: number) => new Date(at).toLocaleDateString('sv');
  const stopped = new Map(
    all<{ server: number; n: number }>(
      'SELECT server, sum(n) AS n FROM stopped WHERE day > ? AND day <= ? GROUP BY server',
      dayOf(from),
      dayOf(to),
    ).map((x) => [x.server, x.n]),
  );
  const testing = envBool(settings.env.BLOCKING_DISABLE);
  const servers: ServerStopRow[] = all<Server>('SELECT * FROM servers ORDER BY name').map((server) => {
    if (testing || server.mode === 'test') {
      return {
        name: server.name,
        value: tl('{server} is in test mode, so it blocks nobody', { server: server.name }),
        muted: true,
      };
    }
    if (!server.counts) {
      return {
        name: server.name,
        value: tl('{server} can’t count what it stops', { server: server.name }),
        muted: true,
      };
    }
    return { name: server.name, value: fmtNum(stopped.get(server.id) ?? 0) };
  });

  const unusual: string[] = [];
  if (attackMode(db)) unusual.push(tl('Attack mode is on, so every server blocks everyone'));
  if (pausedSince(db)) unusual.push(tl('Blocking is paused, so nobody is blocked on any server'));
  if (compare && caught >= 20 && caught >= before * 2) {
    unusual.push(tl('At least twice as many attackers as the week before'));
  }
  const cves = all<{ cve: string }>(
    "SELECT cve FROM attacks WHERE cve <> '' AND at > ? AND at <= ? GROUP BY cve ORDER BY count(DISTINCT value) DESC, cve LIMIT 5",
    from,
    to,
  );
  for (const item of cves) {
    unusual.push(tl('Someone tried a known security hole: {name}', { name: holeName(item.cve) }));
  }
  if (compare) {
    const fresh = all<{ reason: string }>(
      "SELECT reason FROM catches WHERE at <= ?2 AND reason <> '' AND reason NOT LIKE 'Asked for %' AND reason NOT LIKE 'Tried a known security hole%' GROUP BY reason HAVING min(at) > ?1 ORDER BY count(*) DESC LIMIT 5",
      from,
      to,
    );
    for (const item of fresh) unusual.push(tl('Not seen before: {what}', { what: tlog(item.reason) }));
  }
  const warnings = all<{ text: string }>(
    "SELECT text FROM history WHERE target = '' AND who = '' AND text NOT LIKE 'Over: %' AND at > ? AND at <= ? GROUP BY text ORDER BY max(at) DESC LIMIT 10",
    from,
    to,
  );
  for (const warning of warnings) unusual.push(tl('Warning: {text}', { text: tlog(warning.text) }));

  const link = appLink(settings);
  return {
    subject: tl('NotToday weekly summary'),
    from: new Intl.DateTimeFormat(locale(), { dateStyle: 'medium' }).format(new Date(from)),
    to: new Intl.DateTimeFormat(locale(), { dateStyle: 'medium' }).format(new Date(to)),
    attackersCaught: fmtNum(caught),
    attackersBefore: compare ? fmtNum(before) : undefined,
    blockedNow: fmtNum(activeBans(db).length),
    honeypot: pot.visits > 0 ? { visits: fmtNum(pot.visits), commands: fmtNum(pot.commands) } : undefined,
    countries,
    reasons,
    servers,
    unusual,
    link: link || undefined,
    lang,
  };
}

/**
 * Plain-text fallback generator (kept compatible with existing tests and callers).
 */
export function weekText(db: DatabaseSync, settings: Settings, to = Date.now()): string {
  const d = weekData(db, settings, to);
  const lines: string[] = [
    tl('Your servers from {from} to {to}', { from: d.from, to: d.to }),
    '',
    d.attackersBefore
      ? tl('Attackers caught: {n} (the week before: {before})', {
          n: d.attackersCaught,
          before: d.attackersBefore,
        })
      : tl('Attackers caught: {n}', { n: d.attackersCaught }),
  ];

  if (d.honeypot) {
    lines.push(
      tl('Visits to the honeypot: {n}, commands typed: {commands}', {
        n: d.honeypot.visits,
        commands: d.honeypot.commands,
      }),
    );
  }
  lines.push(tl('Blocked right now: {n}', { n: d.blockedNow }));

  if (d.countries.length > 0) {
    lines.push('', tl('Where they came from'));
    for (const c of d.countries) lines.push(`  ${c.name}: ${c.count}`);
  }
  if (d.reasons.length > 0) {
    lines.push('', tl('What they tried'));
    for (const r of d.reasons) lines.push(`  ${r.name}: ${r.count}`);
  }
  if (d.servers.length > 0) {
    lines.push('', tl('Connections stopped'));
    for (const s of d.servers) {
      lines.push(`  ${s.muted ? s.value : `${s.name}: ${s.value}`}`);
    }
  }

  lines.push('', tl('Unusual this week'));
  if (d.unusual.length === 0) lines.push(tl('Nothing'));
  else for (const u of d.unusual) lines.push(`  ${u}`);

  if (d.link) lines.push('', d.link);
  return lines.join('\n');
}

export function weekHtml(
  db: DatabaseSync,
  settings: Settings,
  to = Date.now(),
  lang?: string,
): string {
  return renderWeeklyEmail(weekData(db, settings, to, lang));
}

export function createWeekly(db: DatabaseSync, settings: Settings, mail: Mail) {
  const send = async (to: string, until = Date.now()): Promise<void> => {
    const row = db
      .prepare('SELECT lang, locale FROM users WHERE lower(email) = lower(?)')
      .get(to) as { lang?: string; locale?: string } | undefined;
    const [lang, userLocale] = langOf(row);

    await inLang(lang, userLocale, async () => {
      const subject = tl('NotToday weekly summary');
      const text = weekText(db, settings, until);
      const html = weekHtml(db, settings, until, lang);
      await mail.send(to, subject, text, html);
    });
  };

  const NAME = 'state:weekly';
  const done = new Set<string>();
  let retry = 0;

  return {
    send,
    async tick(now = Date.now()): Promise<void> {
      if (now < retry) return;
      const monday = lastMonday(now);
      const last = Number(
        (db.prepare('SELECT value FROM settings WHERE name = ?').get(NAME) as { value: string } | undefined)?.value ?? 0,
      );
      const recipients = settings.list('ALERT_EMAILS');

      if (last >= monday) return;
      // On first start, establish the baseline rather than sending an old summary.
      if (last && envBool(settings.get('WEEKLY_SUMMARY')) && mail.ready() && now - monday < 48 * HOUR_MS) {
        await Promise.all(
          recipients.filter((to) => !done.has(to)).map((to) =>
            send(to, monday).then(
              () => done.add(to),
              (e: Error) => console.log(`The weekly summary could not be emailed: ${e.message}`),
            ),
          ),
        );
        if (recipients.some((to) => !done.has(to))) {
          retry = now + HOUR_MS;
          return;
        }
      }

      done.clear();
      db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(NAME, String(monday));
    },
  };
}

export type Weekly = ReturnType<typeof createWeekly>;