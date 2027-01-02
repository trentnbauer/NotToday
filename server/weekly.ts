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
  const prevFrom = from - WEEK_MS;

  const countBetween = (a: number, b: number) =>
    (
      db
        .prepare('SELECT COUNT(*) AS n FROM bans WHERE created >= ? AND created < ?')
        .get(a, b) as { n: number }
    ).n;

  const caught = countBetween(from, to);
  const before = countBetween(prevFrom, from);
  const blocked = activeBans(db, to).length;

  const pot = db
    .prepare(
      'SELECT COUNT(*) AS visits, COALESCE(SUM(commands), 0) AS commands FROM honeypot_sessions WHERE started >= ? AND started < ?',
    )
    .get(from, to) as { visits: number; commands: number } | undefined;

  const countriesRaw = db
    .prepare(
      `SELECT country AS name, COUNT(*) AS n
       FROM bans WHERE created >= ? AND created < ? AND country IS NOT NULL AND country != ''
       GROUP BY country ORDER BY n DESC LIMIT 5`,
    )
    .all(from, to) as { name: string; n: number }[];
  const countries: NamedCount[] = countriesRaw.map((c) => ({ name: c.name, count: fmtNum(c.n) }));

  const reasonsRaw = db
    .prepare(
      `SELECT reason AS name, COUNT(*) AS n
       FROM bans WHERE created >= ? AND created < ? AND reason IS NOT NULL AND reason != ''
       GROUP BY reason ORDER BY n DESC LIMIT 5`,
    )
    .all(from, to) as { name: string; n: number }[];
  const reasons: NamedCount[] = reasonsRaw.map((r) => ({ name: r.name, count: fmtNum(r.n) }));

  const serverRows = db.prepare('SELECT * FROM servers ORDER BY name').all() as Server[];
  const servers: ServerStopRow[] = serverRows.map((s) => {
    if (envBool(settings.env.BLOCKING_DISABLE) || s.mode === 'test') {
      return {
        name: s.name,
        value: tl('{server} is in test mode, so it blocks nobody', { server: s.name }),
        muted: true,
      };
    }
    if (!s.counts) {
      return {
        name: s.name,
        value: tl('{server} can’t count what it stops', { server: s.name }),
        muted: true,
      };
    }
    const stopped = (
      db
        .prepare('SELECT COALESCE(SUM(count), 0) AS n FROM stops WHERE server_id = ? AND at >= ? AND at < ?')
        .get(s.id, from, to) as { n: number }
    ).n;
    return { name: s.name, value: fmtNum(stopped) };
  });

  const unusual: string[] = [];
  if (attackMode(db)) unusual.push(tl('Attack mode is on, so every server blocks everyone'));
  if (pausedSince(db)) unusual.push(tl('Blocking is paused, so nobody is blocked on any server'));
  if (before > 0 && caught >= before * 2) {
    unusual.push(tl('At least twice as many attackers as the week before'));
  }

  const cves = db
    .prepare(
      'SELECT DISTINCT cve FROM cve_hits WHERE at >= ? AND at < ? ORDER BY at DESC LIMIT 5',
    )
    .all(from, to) as { cve: string }[];
  for (const x of cves) {
    unusual.push(tl('Someone tried a known security hole: {name}', { name: holeName(x.cve) }));
  }

  const fresh = db
    .prepare(
      `SELECT reason AS what FROM bans WHERE created >= ? AND created < ?
       AND reason NOT IN (SELECT reason FROM bans WHERE created < ?)
       GROUP BY reason LIMIT 5`,
    )
    .all(from, to, from) as { what: string }[];
  for (const x of fresh) {
    unusual.push(tl('Not seen before: {what}', { what: x.what }));
  }

  const warns = db
    .prepare('SELECT text FROM history WHERE level = ? AND at >= ? AND at < ? ORDER BY at DESC LIMIT 10')
    .all('warn', from, to) as { text: string }[];
  for (const w of warns) {
    unusual.push(tl('Warning: {text}', { text: tlog(w.text) }));
  }

  const link = appLink(settings);

  return {
    subject: tl('NotToday weekly summary'),
    from: fmtDate(from),
    to: fmtDate(to),
    attackersCaught: fmtNum(caught),
    attackersBefore: before > 0 ? fmtNum(before) : undefined,
    blockedNow: fmtNum(blocked),
    honeypot:
      pot && pot.visits > 0
        ? { visits: fmtNum(pot.visits), commands: fmtNum(pot.commands) }
        : undefined,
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
    for (const c of d.countries) lines.push(`${c.name}: ${c.count}`);
  }
  if (d.reasons.length > 0) {
    lines.push('', tl('What they tried'));
    for (const r of d.reasons) lines.push(`${r.name}: ${r.count}`);
  }
  if (d.servers.length > 0) {
    lines.push('', tl('Connections stopped'));
    for (const s of d.servers) {
      lines.push(s.muted ? s.value : `${s.name}: ${s.value}`);
    }
  }

  lines.push('', tl('Unusual this week'));
  if (d.unusual.length === 0) lines.push(tl('Nothing'));
  else for (const u of d.unusual) lines.push(u);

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