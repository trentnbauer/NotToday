import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openDb } from './db.ts';
import { forecast, networkOf } from './forecast.ts';
import { openSettings, openVault } from './settings.ts';
import { createTraffic, ROWS } from './traffic.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, NOW = new Date(2026, 11, 15, 12).getTime(), TOKEN = 't'.repeat(20);
type Row = Record<string, any>;

function setup(env: Record<string, string> = {}) {
  const db = openDb(':memory:'), cf = { asked: [] as Row[], rows: [] as Row[], refuse: [] as string[], fail: '' }, clock = { now: NOW };
  const doFetch = (async (url: string | URL, init: RequestInit = {}) => {
    const u = new URL(String(url));
    if (u.pathname.endsWith('/zones')) return Response.json({ success: true, result: u.searchParams.get('name') === 'example.com' ? [{ id: 'z1', name: 'example.com' }] : [] });
    const { query, variables } = JSON.parse(String(init.body)), no = cf.refuse.find((f) => query.includes(f));
    if (cf.fail) return Response.json({ data: null, errors: [{ message: cf.fail }] });
    if (no) return Response.json({ data: null, errors: [{ message: `zone 'z1' does not have access to the field '${no.toLowerCase()}'`, extensions: { code: 'authz' } }] });
    cf.asked.push({ ...variables, query });
    return Response.json({ data: { viewer: { zones: [{ visits: cf.rows }] } }, errors: null });
  }) as typeof fetch;
  const traffic = createTraffic(db, openSettings(db, env, openVault(db, 'k'.repeat(32))), { doFetch, now: () => clock.now });
  return { db, cf, clock, traffic };
}
const visit = (clientIP: string, count: number, securityAction = 'unknown', clientCountryName = 'NL') => ({ count, dimensions: { clientIP, clientRequestHTTPHost: 'www.example.com', clientCountryName, securityAction } });

test('a blocker’s counts add up per address, and are gone after 7 days', async () => {
  const { traffic, clock, db } = setup();
  traffic.report(1, [['203.0.113.7', 3, 0], ['192.168.1.5', 9, 0], ['2001:db8::1', 0, 4]]);
  traffic.report(1, [['203.0.113.7', 2, 1]]); traffic.report(2, [['203.0.113.7', 1, 0]]);
  const all = traffic.view({ days: 1 });
  assert.deepEqual(all.rows.map((r) => [r.value, r.passed, r.stopped, [...r.sources].sort()]), [['203.0.113.7', 6, 1, ['server:1', 'server:2']], ['2001:db8::1', 0, 4, ['server:1']]]); // no home addresses
  assert.deepEqual(traffic.view({ days: 1, source: 'server:2' }).rows.map((r) => r.passed), [1]);
  assert.equal(traffic.view({ days: 1, find: '2001:' }).rows.length, 1);
  for (const bad of [null, {}, [['nonsense', 1, 1]], [['203.0.113.0/24', 1, 1]], [['203.0.113.7', -1, 0]], [['203.0.113.7', 1.5, 0]], [['203.0.113.7', 1]], Array(5001).fill(['203.0.113.7', 1, 1])]) assert.throws(() => traffic.report(1, bad));
  clock.now += 6 * DAY; await traffic.tick();
  assert.deepEqual([traffic.view({ days: 1 }).rows.length, traffic.view({ days: 7 }).rows.length], [0, 2]);
  clock.now += DAY; await traffic.tick();
  assert.equal(db.prepare('SELECT 1 FROM traffic').get(), undefined);
});

test('a flood can neither fill the disk nor break the sums', () => {
  const { traffic, db } = setup();
  for (let i = 0; i < 3; i++) traffic.report(1, [['203.0.113.7', 1e12, 1e12]]);
  for (let i = 0; i < 11; i++) traffic.report(1, Array.from({ length: 5000 }, (_, n) => [`20.${i}.${n >> 8}.${n & 255}`, 1, 0]));
  assert.equal((db.prepare('SELECT count(*) AS n FROM traffic').get() as { n: number }).n, ROWS);
  assert.deepEqual([traffic.view({}).rows[0].value, traffic.view({}).rows[0].passed], ['203.0.113.7', 1e9]);
});

test('reads Cloudflare from where it left off, an hour at a time, and does without what the plan refuses', async () => {
  const { traffic, cf, clock } = setup({ TRAFFIC_DOMAINS: 'example.com', CLOUDFLARE_API_TOKEN: TOKEN });
  cf.rows = [visit('203.0.113.7', 2), visit('203.0.113.7', 1, 'block'), visit('evil"', 5)];
  await traffic.tick();
  assert.equal(cf.asked.length, 24); // the day before, once
  assert.ok(cf.asked.every((a, i) => i === 0 || a.from === cf.asked[i - 1].to));
  const [row] = traffic.view({ days: 7 }).rows;
  assert.deepEqual([row.value, row.passed, row.stopped, row.country, row.sources], ['203.0.113.7', 48, 24, 'NL', ['site:www.example.com']]);
  await traffic.tick();
  assert.equal(cf.asked.length, 24); // not before 5 minutes are over
  cf.refuse = ['securityAction']; clock.now += 6 * 60_000;
  await traffic.tick();
  assert.deepEqual([cf.asked.length, cf.asked[24].from, traffic.view({}).sites[0].missing], [25, cf.asked[23].to, ['action']]);
  cf.refuse = []; cf.fail = 'broken'; clock.now += 6 * 60_000; await traffic.tick();
  assert.match(traffic.view({}).sites[0].problem, /broken/);
  cf.fail = ''; clock.now += 6 * 60_000; await traffic.tick();
  assert.deepEqual([cf.asked[25].from, traffic.view({}).sites[0].problem], [cf.asked[24].to, '']); // the gap is read too
});

test('counting is off by default, and says what is missing', async () => {
  const off = setup(); await off.traffic.tick();
  assert.deepEqual([off.cf.asked, off.traffic.view({}).sites], [[], []]);
  const bare = setup({ TRAFFIC_DOMAINS: 'example.com' }); await bare.traffic.tick();
  assert.match(bare.traffic.view({}).sites[0].problem, /API token/);
  const other = setup({ TRAFFIC_DOMAINS: 'other.example', CLOUDFLARE_API_TOKEN: TOKEN }); await other.traffic.tick();
  assert.match(other.traffic.view({}).sites[0].problem, /No domain for other.example/);
});

test('a forecast needs a week, then says how many to expect and who is likely to be back', () => {
  const { db } = setup(), add = (daysAgo: number, value: string, source = 'e0') => db.prepare("INSERT OR IGNORE INTO catches (at, source, value, country, reason) VALUES (?, ?, ?, 'NL', '')").run(Math.round(NOW - daysAgo * DAY), source, value);
  assert.deepEqual(forecast(db, NOW), { ready: false, days: 0 });
  add(5.5, '192.0.2.1');
  assert.deepEqual(forecast(db, NOW), { ready: false, days: 5 });
  // Four attackers a day for four weeks, each from a network of its own, all at the same hour. Two engines catch the same one.
  for (let d = 0; d < 28; d++) for (let i = 0; i < 4; i++) { add(d + 0.4, `20.${d}.${i}.9`); add(d + 0.4, `20.${d}.${i}.9`, 'e1'); }
  for (const d of [1.4, 9.4, 16.4]) add(d, `203.0.113.${Math.round(d)}`); // back every week
  add(27.9, '192.0.2.9');
  const f = forecast(db, NOW);
  assert.ok(f.ready);
  assert.deepEqual([f.next.expect, f.next.low, f.next.high, f.days], [4, 4, 5, 27]);
  assert.deepEqual(f.networks.map((n) => [n.net, n.attackers, n.weeks, n.blocked]), [['203.0.113.0/24', 3, 3, false], ['192.0.2.0/24', 2, 2, false]]);
  assert.deepEqual([f.named, f.back], [1, 1]);
  assert.ok(f.peak!.share > 0.9);
  db.prepare("INSERT INTO bans VALUES ('@hand', '203.0.113.0/24', ?, 0, '', '', 0, '')").run(Date.now() + DAY);
  assert.equal((forecast(db, NOW) as { networks: Row[] }).networks[0].blocked, true);
  assert.deepEqual([networkOf('2001:db8:1:2::3'), networkOf('203.0.0.0/16')], ['2001:db8:1::/48', '203.0.0.0/16']);
});
