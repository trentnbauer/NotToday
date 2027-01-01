import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkAlerts } from './alerts.ts';
import { openDb } from './db.ts';
import type { Mail } from './mail.ts';
import { createPhone } from './phone.ts';
import { openSettings, openVault } from './settings.ts';
import { createWeekly, lastMonday, weekText } from './weekly.ts';
import { pause } from './bans.ts';

const DAY = 86_400_000, NUMBER = '1'.repeat(9), WORD = 'x'.repeat(20);
const setup = (saved: Record<string, unknown>, env = {}) => { const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'k'.repeat(32))); settings.save(saved); return { db, settings }; };
const HOOK = `https://discord.com/api/webhooks/${NUMBER}/${WORD}`, BOT = `${NUMBER}:${WORD}`;

test('phone alerts: each service gets what it expects, and nobody is called by a name', async () => {
  const { db, settings } = setup({ NTFY_URL: 'https://ntfy.example.com/home', NTFY_TOKEN: WORD, DISCORD_WEBHOOK: HOOK, TELEGRAM_BOT_TOKEN: BOT, TELEGRAM_CHAT_ID: '-42', TUNNEL_ENABLED: true, APP_HOSTNAME: 'nt.example.com' });
  const got = new Map<string, { body: Record<string, unknown>; auth: string | null }>();
  const phone = createPhone(db, settings, (async (url: string, init: RequestInit) => { got.set(url, { body: JSON.parse(String(init.body)), auth: new Headers(init.headers).get('authorization') }); return new Response(null, { status: 204 }); }) as typeof fetch);
  await phone.tell([{ key: 'a', text: '@everyone *Wings* has stopped answering', since: 1 }]);
  assert.deepEqual(got.get('https://ntfy.example.com/'), { auth: `Bearer ${WORD}`, body: { topic: 'home', title: 'NotToday', message: '@everyone *Wings* has stopped answering', click: 'https://nt.example.com/' } });
  assert.deepEqual(got.get(HOOK), { auth: null, body: { content: '**NotToday**\n@everyone \\*Wings\\* has stopped answering\nhttps://nt.example.com/', allowed_mentions: { parse: [] } } });
  assert.equal(got.get(`https://api.telegram.org/bot${BOT}/sendMessage`)!.body.chat_id, '-42');
  assert.equal(got.size, 3);
  got.clear();
  await phone.tell([]);
  assert.equal(got.size, 0);
  await phone.tell([{ key: 'a', text: '*'.repeat(9000), since: 1 }]);
  assert.ok((got.get(HOOK)!.body.content as string).length <= 2000);
  for (const bad of [{ NTFY_URL: 'https://ntfy.sh' }, { DISCORD_WEBHOOK: `https://example.com/api/webhooks/${NUMBER}/${WORD}` }, { TELEGRAM_BOT_TOKEN: `${BOT}/../x` }]) assert.throws(() => settings.save(bad), /not a value/);
});

test('phone alerts: tried again while the alert lasts, reported without the key, and a refusal is not repeated', async () => {
  const { db, settings } = setup({ DISCORD_WEBHOOK: HOOK }), sent: string[] = [];
  let answer = (): Response => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }); };
  const phone = createPhone(db, settings, (async (_: string, init: RequestInit) => { const r = answer(); sent.push(JSON.parse(String(init.body)).content); return r; }) as typeof fetch), now = Date.now();
  const minute = (...wrong: string[]) => phone.tell(checkAlerts(db, [], now, now, [...wrong.map((x): [string, string] => [x, `${x} is wrong`]), ...phone.problems()]));
  await minute('one', 'two');
  assert.deepEqual(phone.problems(), [['phone:discord', 'Alerts through Discord don’t arrive: Can’t be reached (ENOTFOUND)']]);
  answer = () => new Response(null, { status: 204 });
  await minute('two', 'three'); // the first is over
  assert.deepEqual(sent, ['**NotToday**\ntwo is wrong\nthree is wrong']);
  assert.deepEqual(phone.problems(), []);
  await minute('two', 'three');
  assert.equal(sent.length, 1);
  answer = () => Response.json({ message: 'Unknown Webhook' }, { status: 404 });
  await minute('four');
  await minute('four');
  assert.equal(sent.length, 2);
  assert.match(phone.problems()[0][1], /Unknown Webhook/);
  await assert.rejects(phone.test('discord'), /Unknown Webhook/);
  await assert.rejects(phone.test('ntfy'), /Fill this in/);
  await assert.rejects(phone.test('constructor'), /Fill this in/);
  settings.save({ DISCORD_WEBHOOK: `${HOOK}y` });
  assert.deepEqual(phone.problems(), []);
});

test('weekly summary: counts one week, compares it with the last, and names what is unusual', () => {
  const { db, settings } = setup({}), to = new Date(2026, 5, 15, 8).getTime(), add = db.prepare('INSERT INTO catches (at, source, value, country, reason) VALUES (?, ?, ?, ?, ?)');
  for (let i = 0; i < 30; i++) { add.run(to - DAY - i, 'e', `203.0.113.${i}`, 'NL', 'Tried SSH logins'); add.run(to - DAY - i, 'f', `203.0.113.${i}`, 'NL', 'Tried VNC'); }
  add.run(to + 5, 'e', '198.51.100.1', 'BR', 'Tried FTP'); // after the week
  assert.match(weekText(db, settings, to), /Attackers caught: 30\n/); // nothing to compare with yet
  assert.doesNotMatch(weekText(db, settings, to), /Not seen before|twice/);
  for (let i = 0; i < 10; i++) add.run(to - 8 * DAY - i, 'e', `198.51.100.${i}`, 'BR', 'Tried SSH logins');
  add.run(to - 15 * DAY, 'e', '198.51.100.99', 'BR', 'Tried SSH logins');
  db.exec("INSERT INTO servers (id, name, mode) VALUES (1, 'Latte', 'live'), (2, 'Mocha', 'test')");
  db.exec("INSERT INTO stopped VALUES ('2026-06-14', 1, 1200), ('2026-06-09', 1, 34), ('2026-06-08', 1, 9000), ('2026-06-16', 1, 9000)");
  db.prepare("INSERT INTO attacks (source, alert, at, value, raised, cve) VALUES ('e', 1, ?, '203.0.113.1', '', 'CVE-2021-44228')").run(to - DAY);
  const past = db.prepare('INSERT INTO history (at, target, text, who) VALUES (?, ?, ?, ?)');
  past.run(to - DAY, '', 'Wings has stopped answering', ''); past.run(to - DAY, '', 'Over: Wings has stopped answering', ''); past.run(to - DAY, '', 'Key removed', 'Ann'); past.run(to - 9 * DAY, '', 'Plex has stopped answering', '');
  assert.equal(weekText(db, settings, to).split('\n').slice(2).join('\n'), `Attackers caught: 30 (the week before: 10)
Blocked right now: 0

Where they came from
  Netherlands: 30

What they tried
  Tried SSH logins: 30
  Tried VNC: 30

Connections stopped
  Latte: 1,234
  Mocha is in test mode, so it blocks nobody

Unusual this week
  At least twice as many attackers as the week before
  Someone tried a known security hole: Log4Shell, CVE-2021-44228
  Not seen before: Tried VNC
  Warning: Wings has stopped answering`);
  pause(db, true);
  assert.match(weekText(db, settings, to), /Latte: 1,234[^]*Unusual this week\n  Blocking is paused, so nobody is blocked on any server\n/);
});

test('weekly summary: sent once every Monday, and again an hour later only to whom it failed', async () => {
  const at = (d: number, h: number, m = 0) => new Date(2026, 5, d, h, m).getTime(); // 15 June 2026 is a Monday
  assert.deepEqual([at(15, 7), at(15, 8), at(21, 23)].map((x) => lastMonday(x)), [at(8, 8), at(15, 8), at(15, 8)]);
  const { db, settings } = setup({ ALERT_EMAILS: 'ann@example.com, bob@example.com' }), sent: string[] = [];
  let down = '';
  const weekly = createWeekly(db, settings, { ready: () => true, send: async (to: string) => { if (to === down) throw new Error('away'); sent.push(to); } } as Mail);
  await weekly.tick(at(10, 12)); // the first start
  await weekly.tick(at(15, 7, 59));
  assert.deepEqual(sent, []);
  down = 'bob@example.com';
  await weekly.tick(at(15, 8)); await weekly.tick(at(15, 8, 1));
  down = '';
  await weekly.tick(at(15, 9)); await weekly.tick(at(15, 9, 1)); await weekly.tick(at(16, 9));
  assert.deepEqual(sent, ['ann@example.com', 'bob@example.com']);
  settings.save({ WEEKLY_SUMMARY: false });
  await weekly.tick(at(22, 8));
  settings.save({ WEEKLY_SUMMARY: true });
  await weekly.tick(at(23, 8));
  assert.equal(sent.length, 2);
  await weekly.tick(at(29, 8));
  assert.equal(sent.length, 4);
});
