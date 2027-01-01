import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { test, type TestContext } from 'node:test';
import { allowlists, readAllowlists } from './allowlists.ts';
import { attack, attacks, forgetAttacks, pollAttacks, readAttacks, deleteAttacks } from './attacks.ts';
import { block, listFor, type Server as Blocker } from './bans.ts';
import { openDb } from './db.ts';
import { enginesFromEnv } from './engines.ts';
import { useAllowlist } from './allowlists.ts';

const HOUR = 3_600_000;
/** A pretend engine with alerts and allowlists, and a database that reads it. */
async function setup(t: TestContext) {
  const on = { alerts: [] as Record<string, unknown>[], lists: [] as unknown, asked: [] as URL[], down: false, trusted: true, date: '' };
  const s: Server = createServer((req, res) => {
    const url = new URL(req.url!, 'http://x'), json = (code: number, body: unknown) => res.writeHead(code, { 'content-type': 'application/json', ...(on.date ? { date: on.date } : {}) }).end(JSON.stringify(body));
    if (on.down) return void json(500, {});
    if (url.pathname === '/v1/watchers/login') return void json(200, { token: 't' });
    on.asked.push(url);
    if (url.pathname === '/v1/allowlists') return void (on.lists === null ? json(404, {}) : json(200, on.lists));
    const id = /^\/v1\/alerts\/(\d+)$/.exec(url.pathname)?.[1];
    if (id) { const a = on.alerts.find((x) => x.id === Number(id)); if (a && req.method === 'DELETE') { if (!on.trusted) return void json(403, {}); on.alerts.splice(on.alerts.indexOf(a), 1); return void json(200, {}); } return void json(a ? 200 : 404, a ?? {}); }
    json(200, on.alerts.length ? on.alerts : null);
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const db = openDb(':memory:');
  const [e] = enginesFromEnv({ CONFIG_INSTANCES_0_LAPI_URL: `http://127.0.0.1:${(s.address() as { port: number }).port}`, CONFIG_INSTANCES_0_ID: 'pot', CONFIG_INSTANCES_0_LAPI_AUTH_USERNAME: 'nt', CONFIG_INSTANCES_0_LAPI_AUTH_PASSWORD: 'x'.repeat(12) });
  const add = (id: number, value: string, at: number, o: Record<string, unknown> = {}) => on.alerts.push({ id, created_at: new Date(at).toISOString(), scenario: 'crowdsecurity/ssh-bf', events_count: 6, source: { scope: 'Ip', value, cn: 'NL', as_name: 'Example Net' }, decisions: [{ id, origin: 'crowdsec', type: 'ban', value, duration: '-1h' }], ...o });
  return { db, e, on, add };
}

test('alerts are kept once each, with or without a ban, and without the community list', async (t) => {
  const { db, e, on, add } = await setup(t), now = Date.now();
  add(1, '203.0.113.7', now - 2 * HOUR);
  add(2, '203.0.113.8', now - HOUR, { decisions: null });
  add(3, '203.0.113.9', now - HOUR, { decisions: [{ id: 3, origin: 'CAPI', type: 'ban', value: '203.0.113.9', duration: '1h' }] });
  add(4, '203.0.113.10', now - HOUR, { decisions: [{ id: 4, origin: 'blocklist-import', type: 'ban', value: '203.0.113.10', duration: '1h' }] });
  on.alerts.push({ id: 'x' }, { id: 5, created_at: 'never' });
  await readAttacks(db, e);
  // The engine forgets that a decision existed: the alert still led to a ban. Its clock is a minute off now: still the same alert.
  on.alerts[0].decisions = [];
  on.date = new Date(now + 60_000).toUTCString();
  await readAttacks(db, e);
  const got = attacks(db, { starts: [now - 24 * HOUR] });
  assert.deepEqual(got.rows.map((r) => [r.value, r.banned, r.attempts, r.network]), [['203.0.113.8', 0, 6, 'Example Net'], ['203.0.113.7', 1, 6, 'Example Net']]);
  assert.equal(got.total, 2);
  const since = on.asked.filter((u) => u.pathname === '/v1/alerts').map((u) => parseInt(u.searchParams.get('since')!));
  assert.equal(since[0], 400 * 24 * 60);
  assert.ok(since[1] >= 15 && since[1] <= 16, 'later reads only ask for what is new');
  // Installed again: numbers start over, and the first alert is still there.
  on.alerts = []; on.date = '';
  add(1, '203.0.113.10', now);
  await readAttacks(db, e);
  assert.equal(attacks(db, { starts: [now - 24 * HOUR] }).total, 3);
});

test('a read that fails is retried from where the last one worked', async (t) => {
  const { db, e, on } = await setup(t);
  await pollAttacks(db, e);
  const last = e.lastRead;
  on.down = true;
  await pollAttacks(db, e);
  assert.match(e.behind!, /500/);
  assert.equal(e.lastRead, last);
  on.down = false;
  await pollAttacks(db, e);
  assert.equal(e.behind, '');
});

test('counts, top lists and the list follow the period, the engine and the search', async (t) => {
  const { db, e, add } = await setup(t), start = Math.floor(Date.now() / HOUR) * HOUR - 10 * HOUR;
  add(1, '203.0.113.7', start - 1);
  add(2, '203.0.113.7', start);
  add(3, '203.0.113.7', start + HOUR - 1);
  add(4, '203.0.113.8', start + HOUR, { scenario: 'crowdsecurity/http-probing', source: { value: '203.0.113.8', cn: 'BR' } });
  await readAttacks(db, e);
  const starts = [start, start + HOUR, start + 2 * HOUR], all = attacks(db, { starts });
  assert.deepEqual([all.total, all.addresses, all.counts], [3, 2, [2, 1, 0]]);
  assert.deepEqual(all.top.value.map((x) => [x.key, x.n]), [['203.0.113.7', 2], ['203.0.113.8', 1]]);
  for (const [q, n] of [['brazil', 1], ['PROBING', 1], ['example net', 2], ['203.0.113', 3], ['%', 0], ["'", 0]] as const) assert.equal(attacks(db, { starts, q }).total, n, q);
  assert.equal(attacks(db, { starts, source: 'other' }).total, 0);
  assert.equal(attacks(db, { starts, limit: 1 }).rows.length, 1);
  for (const bad of [undefined, [], ['1'], [2, 1], Array(401).fill(0).map((_, i) => i)]) assert.throws(() => attacks(db, { starts: bad }), /period/);
});

test('details come from the engine, or say why they can’t', async (t) => {
  const { db, e, on, add } = await setup(t), now = Date.now();
  add(1, '203.0.113.7', now, { message: 'm', start_at: '2026-01-01T00:00:00Z', events: Array.from({ length: 60 }, () => ({ timestamp: '2026-01-01T00:00:00Z', meta: [{ key: 'target_user', value: '<b>root</b>' }, { key: 'empty', value: '' }] })) });
  await readAttacks(db, e);
  const id = attacks(db, { starts: [0] }).rows[0].id, d = await attack(db, [e], id);
  assert.deepEqual([d.problem, d.events.length, d.more, d.events[0].meta], ['', 50, 10, [['target_user', '<b>root</b>']]]);
  on.alerts[0].scenario = 'someone/else';
  assert.match((await attack(db, [e], id)).problem, /thrown away/);
  on.alerts = [];
  assert.match((await attack(db, [e], id)).problem, /thrown away/);
  on.down = true;
  assert.match((await attack(db, [e], id)).problem, /500/);
  assert.match((await attack(db, [], id)).problem, /no longer connected/);
  await assert.rejects(attack(db, [e], 99), /no longer exists/);
});

test('an alert is deleted on its engine too, and never someone else’s', async (t) => {
  const { db, e, on, add } = await setup(t), now = Date.now(), ids = () => attacks(db, { starts: [0] }).rows.map((r) => r.id);
  for (const n of [1, 2, 3, 4]) add(n, n < 3 ? '203.0.113.7' : '203.0.113.8', now - n * 1000);
  await readAttacks(db, e);
  const group = attacks(db, { starts: [0], by: 'address' }).rows;
  assert.deepEqual(group.map((r) => [r.value, r.n]), [['203.0.113.7', 2], ['203.0.113.8', 2]]);
  on.trusted = false;
  await assert.rejects(deleteAttacks(db, [e], { address: '203.0.113.7' }), /trusted_ips/);
  assert.equal(ids().length, 4, 'refused by the engine: kept here too');
  on.trusted = true;
  assert.deepEqual(await deleteAttacks(db, [e], { address: '203.0.113.7' }), { deleted: 2, left: 0 });
  assert.deepEqual(on.alerts.map((a) => a.id), [3, 4]);
  on.alerts[0].scenario = 'someone/else'; on.alerts.pop(); // one number is used again, one is thrown away
  await deleteAttacks(db, [e], { address: '203.0.113.8' });
  assert.deepEqual([ids().length, on.alerts.length], [0, 1]);
  await assert.rejects(deleteAttacks(db, [e], { id: 1 }), /no longer exists/);
});

test('an engine’s allowlist counts everywhere only when it is ticked', async (t) => {
  const { db, e, on } = await setup(t), forever = '0001-01-01T00:00:00.000Z';
  on.lists = [{ name: 'home', description: 'Mine', items: [{ value: '203.0.113.7', description: 'me', expiration: forever }, { value: '198.51.100.0/24', expiration: new Date(Date.now() - 1000).toISOString() }, { value: '0.0.0.0/0', expiration: forever }, { value: 'nonsense' }] }];
  await readAllowlists(db, e);
  assert.deepEqual(allowlists(db).map((l) => [l.name, l.note, l.used, l.entries]), [['home', 'Mine', false, [{ value: '203.0.113.7', note: 'me', until: 0 }]]], 'expired, far too wide and unreadable entries are left out');
  db.exec("INSERT INTO servers (id, name) VALUES (1, 'web'); INSERT INTO links VALUES ('@hand', 1)");
  const list = () => listFor(db, db.prepare('SELECT * FROM servers').get() as Blocker).entries;
  block(db, '203.0.113.7', 1, '', null);
  assert.deepEqual(list(), ['203.0.113.7']);
  useAllowlist(db, { source: 'pot', name: 'home', on: true });
  assert.deepEqual(list(), []);
  assert.throws(() => block(db, '203.0.113.7', 1, '', null), /never-block/);
  await readAllowlists(db, e);
  assert.equal(allowlists(db)[0].used, true, 'reading again keeps the tick');
  on.down = true;
  await assert.rejects(readAllowlists(db, e));
  assert.deepEqual(list(), [], 'an engine that is down keeps its last allowlists');
  on.down = false;
  on.lists = null; // a CrowdSec from before allowlists
  await readAllowlists(db, e);
  assert.deepEqual([allowlists(db), list()], [[], ['203.0.113.7']]);
  assert.throws(() => useAllowlist(db, { source: 'pot', name: 'home', on: true }), /no longer exists/);
});

test('an engine that sends rubbish without end can’t fill the disk', () => {
  const db = openDb(':memory:'), now = Date.now();
  for (let i = 0; i < 5; i++) {
    db.prepare("INSERT INTO attacks (source, alert, at, value, raised) VALUES ('e0', ?, ?, 'x', '')").run(i, now + i);
    db.prepare("INSERT INTO catches (at, source, value, country, reason) VALUES (?, 'e0', 'x', '', '')").run(now + i);
    db.prepare("INSERT INTO places VALUES (?, 'NL')").run(`192.0.2.${i}`);
  }
  forgetAttacks(db, 5);
  const left = () => ['attacks', 'catches', 'places'].map((t) => (db.prepare(`SELECT count(*) AS n FROM ${t}`).get() as { n: number }).n);
  assert.deepEqual(left(), [5, 5, 5]);
  forgetAttacks(db, 2);
  assert.deepEqual([left(), db.prepare('SELECT alert FROM attacks ORDER BY id').all().map((x) => x.alert)], [[2, 2, 2], [3, 4]]); // the newest stay
});
