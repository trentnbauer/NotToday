import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { createHandler } from './app.ts';
import { openDb } from './db.ts';
import type { Engine } from './engines.ts';
import { keep } from './honeypot.ts';
import { PLAIN } from './reasons.ts';
import { openSettings, openVault } from './settings.ts';

const PASSWORD = 'x'.repeat(12), HOUR = 3_600_000;
const OPEN = ['GET /api/state', 'POST /api/address', 'POST /api/attacks', 'POST /api/honeypot', 'POST /api/overview', 'POST /api/stopped'];

/** A homelab in which everything private has the word "canary" or the address 203.0.113.99 in it. */
async function app(t: TestContext, env: Record<string, string> = {}) {
  const db = openDb(':memory:'), now = Date.now();
  const engines = [{ id: 'canary.example', name: 'canary.example:8080' }, { id: 'e9-canary', name: 'Honeypot' }].map((e): Engine => ({ ...e, url: 'http://canary.example', user: 'canary', password: '', error: 'canary', answered: now, metrics: '', behind: 'canary' }));
  const s = createServer(createHandler({ db, engines, settings: openSettings(db, { APP_PASSWORD: PASSWORD, TRUST_PROXY: 'true', BACKUP_DIR: join(tmpdir(), `nt-open-${process.pid}`), ...env }, openVault(db, 'y'.repeat(32))) }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const base = `http://127.0.0.1:${(s.address() as { port: number }).port}`;
  const call = async (path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const r = await fetch(base + path, { ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), headers: { 'content-type': 'application/json', ...headers } }), text = await r.text();
    return { status: r.status, text, json: /^[[{]/.test(text) ? JSON.parse(text) : null, cookie: r.headers.getSetCookie()[0]?.split(';')[0] ?? '' };
  };
  const { cookie } = await call('/api/login', { password: PASSWORD }, { 'x-forwarded-for': '198.51.100.99' });
  const owner = async (path: string, body?: unknown) => { const r = await call(path, body, { cookie }); assert.equal(r.status, 200, `${path} ${r.text}`); return r.json; };

  await owner('/api/servers/add', { name: 'canary server' });
  await owner('/api/never/add', { target: '203.0.113.99', note: 'canary' });
  await owner('/api/lists/save', { name: 'canary list', use: 'block', typed: '203.0.113.98' });
  await owner('/api/keys/add', { name: 'canary key', scope: 'read' });
  await owner('/api/people/add', { email: 'canary@example.com', name: 'canary' });
  await owner('/api/software/add', { name: 'canary software' });
  await owner('/api/block', { target: '192.0.2.50', hours: 24, reason: 'my neighbour canary' });
  db.prepare("INSERT INTO allowlists (source, name, note, entries) VALUES ('e9-canary', 'canary', '', ?)").run(JSON.stringify([{ value: '203.0.113.97', note: 'canary', until: 0 }]));
  db.prepare("INSERT INTO alerts VALUES ('engine:canary', 'canary has stopped answering', ?), ('tried:1', 'canary software', ?), ('country:NL', 'canary country', ?), ('attack', 'You are under attack: 30 new bans in the last hour', ?)").run(now, now, now, now);
  db.exec("UPDATE servers SET problem = 'canary', countries = 'CANARY', stopped = 7, mode = 'live', day = date('now', 'localtime')");
  const ban = db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, 3, ?)'), caught = db.prepare('INSERT INTO catches VALUES (?, ?, ?, ?, ?, ?)');
  const attack = db.prepare("INSERT INTO attacks (source, alert, at, value, country, network, reason, scenario, attempts, banned, raised) VALUES (?, ?, ?, ?, 'NL', 'Example Hosting', ?, ?, 3, 1, '')");
  for (const [i, [value, reason, scenario]] of ([['192.0.2.1', 'Scanned for open ports', 'crowdsecurity/iptables-scan'], ['192.0.2.2', 'Blocked by hand on the engine', 'the canary next door'], ['192.0.2.3', 'canary note', 'canary note'],
    ['203.0.113.99', 'Tried SSH logins', 'homelab/honeypot'], ['203.0.113.97', 'Tried SSH logins', 'homelab/honeypot'], ['198.51.100.99', 'Tried SSH logins', 'homelab/honeypot'], ['canary-user', 'Tried SSH logins', 'homelab/honeypot']] as const).entries()) {
    if (value !== 'canary-user') { ban.run('canary.example', value, now + HOUR, now - i, reason, scenario, 'NL'); caught.run(now - i, 'canary.example', value, 'NL', reason, scenario); }
    attack.run('canary.example', i + 1, now - i, value, reason, scenario);
  }
  db.exec("UPDATE attacks SET cve = 'CVE-2021-44228' WHERE value IN ('192.0.2.1', '203.0.113.99')");
  const line = (ip: string, o: object) => JSON.stringify({ src_ip: ip, dst_port: 22, timestamp: new Date(now - 60_000).toISOString(), ...o });
  const login = (ip: string, password: string) => line(ip, { eventid: 'cowrie.login.failed', username: 'root', password });
  keep(db, ['192.0.2.1', '198.51.100.7', '203.0.113.5'].map((ip) => login(ip, 'letmein')));
  // One home, from two addresses there and one on a phone: still not three networks.
  keep(db, [login('192.0.2.60', 'canary1'), login('192.0.2.61', 'canary1'), login('2001:db8:1::5', 'canary1'), login('2001:db8:1::6', 'canary1'), line('192.0.2.60', { eventid: 'cowrie.command.input', input: 'echo canary' })]);
  // Tried from three networks, but only by the people here.
  keep(db, ['203.0.113.99', '198.51.100.99', '10.0.0.4'].map((ip) => login(ip, 'canary2')));
  keep(db, [JSON.stringify({ src_host: '192.0.2.61', dst_port: 6379, utc_time: '2026-12-31 01:00:00', logdata: { CMD: 'AUTH', ARGS: 'canary' } })]);
  return { db, call, owner, login };
}
const ASK: Record<string, unknown> = { 'POST /api/address': { target: '192.0.2.1' }, 'POST /api/attacks': { starts: [Date.now() - 24 * HOUR], source: '', q: '', limit: 1000 }, 'POST /api/honeypot': { hours: 0 }, 'POST /api/overview': { hours: 24 }, 'POST /api/stopped': { starts: [Date.now() - 24 * HOUR] } };
const ask = (call: Awaited<ReturnType<typeof app>>['call'], route: string) => call(route.split(' ')[1], ASK[route]);

test('nothing can be seen without signing in until someone turns it on', async (t) => {
  const { call, owner } = await app(t);
  for (const r of OPEN) assert.equal((await ask(call, r)).status, 401, r);
  assert.equal((await call('/api/signin')).json.view, false);
  await owner('/api/settings', { PUBLIC_VIEW: true });
  for (const r of OPEN) assert.equal((await ask(call, r)).status, 200, r);
  assert.equal((await call('/api/signin')).json.view, true);
  await owner('/api/settings', { PUBLIC_VIEW: false });
  for (const r of OPEN) assert.equal((await ask(call, r)).status, 401, r);
});

test('every other route stays behind sign-in, also one added later', async (t) => {
  const { call } = await app(t, { PUBLIC_VIEW: 'true' });
  const routes = [...new Set([...readFileSync(new URL('app.ts', import.meta.url), 'utf8').matchAll(/'((?:GET|POST) \/api\/[\w/-]+)'/g)].map((m) => m[1]))];
  assert.ok(routes.length > 70, String(routes.length));
  const keyed = /\/api\/v1\//, signin = /\/api\/(signin|login|logout|person)\b/;
  for (const r of routes.filter((x) => !OPEN.includes(x) && !signin.test(x))) {
    const [method, path] = r.split(' '), out = await call(path, method === 'POST' ? {} : undefined);
    assert.equal(out.status, 401, `${r} ${out.text}`);
    assert.equal(out.json.error, keyed.test(r) ? 'That key is not valid.' : 'Sign in first.');
  }
  assert.equal((await call('/api/backups/file?name=x')).status, 401);
  assert.equal((await call('/api/not-made-yet')).status, 401);
});

test('visitors get nothing private', async (t) => {
  const { call, owner, db, login } = await app(t, { PUBLIC_VIEW: 'true' });
  for (const r of OPEN) {
    const { status, text } = await ask(call, r);
    assert.equal(status, 200, r);
    assert.doesNotMatch(text, /canary|203\.0\.113\.9\d|198\.51\.100\.99|10\.0\.0\.4/i, r);
  }
  const state = (await call('/api/state')).json;
  // Nobody is told that blocking is paused.
  await owner('/api/pause', { on: true });
  const calm = (x: string) => x.replace(/"now":\d+/, '');
  assert.equal(calm((await call('/api/state')).text), calm(JSON.stringify(state)));
  // A list of what is public. Something new in it should be a choice.
  assert.deepEqual(Object.keys(state).sort(), ['alerts', 'bans', 'engines', 'guest', 'honeypot', 'now', 'pace', 'stopped']);
  assert.deepEqual(state.engines, [{ id: 'e0', name: 'Engine 1' }, { id: 'e1', name: 'Honeypot' }]);
  assert.deepEqual([state.stopped, state.alerts.length, Object.keys(state.honeypot)], [7, 1, ['last']]);
  const ban = (v: string) => state.bans.find((b: { value: string }) => b.value === v);
  assert.deepEqual([state.bans.length, ban('192.0.2.50').reasons, ban('192.0.2.3').reasons, ban('192.0.2.2').scenarios, ban('192.0.2.1').scenarios], [4, ['Blocked by hand'], ['Caught by an engine'], [''], ['crowdsecurity/iptables-scan']]);
  // What attackers share is shown, what may be somebody's own is covered.
  const hp = (await call('/api/honeypot', { hours: 0 })).json;
  assert.deepEqual([hp.passwords, hp.usernames], [[{ value: 'letmein', n: 3 }], [{ value: 'root', n: 7 }]]);
  assert.deepEqual([hp.typed[0].command, hp.logins, hp.tried.some((x: { password: string }) => x.password === '•••')], ['•••', 7, true]);
  assert.deepEqual((await call('/api/overview', { hours: 24 })).json.holes.map((x: { id: string; n: number }) => [x.id, x.n]), [['CVE-2021-44228', 1]]);
  // Searching for what is left out finds nothing either, and neither does choosing it.
  const over = async (b: object) => (await call('/api/overview', { hours: 24, ...b })).json;
  assert.deepEqual((await over({})).scenarios.map((x: { value: string }) => x.value).sort(), ['Blocked by hand on the engine', 'Caught by an engine', 'crowdsecurity/iptables-scan']);
  assert.deepEqual([(await over({ scenario: 'canary note' })).addresses, (await over({ source: 'canary.example' })).addresses, (await over({ source: 'e0' })).addresses, (await over({ country: 'NL', scenario: 'crowdsecurity/iptables-scan' })).addresses], [0, 0, 3, 1]);
  for (const q of ['canary', '203.0.113.9']) assert.equal((await call('/api/attacks', { starts: [Date.now() - 24 * HOUR], source: '', q, limit: 25 })).json.total, 0);
  assert.equal((await call('/api/attacks', { starts: [Date.now() - 24 * HOUR], source: 'canary.example', q: '', limit: 25 })).json.total, 0);
  assert.equal((await call('/api/attacks', { starts: [Date.now() - 24 * HOUR], source: 'e0', q: '', limit: 25 })).json.total, 3);
  // An address that is left out looks the same as one nobody knows, and nobody can ask about the whole internet.
  const gone = await call('/api/address', { target: '203.0.113.99' });
  assert.deepEqual([gone.status, gone.text], await call('/api/address', { target: '8.8.8.8' }).then((r) => [404, r.text]));
  assert.equal((await call('/api/address', { target: '0.0.0.0/0' })).status, 404);
  assert.equal((await call('/api/overview', { hours: 25 })).status, 400); // each period is counted afresh
  // Someone here tries the honeypot again after visitors have looked.
  keep(db, [login('203.0.113.99', 'letmein')]);
  assert.doesNotMatch((await call('/api/honeypot', { hours: 720 })).text, /203\.0\.113\.99/);
  // Taking an address off show works at once.
  await owner('/api/never/add', { target: '192.0.2.1', note: '' });
  for (const r of OPEN.filter((x) => x !== 'POST /api/address')) assert.doesNotMatch((await ask(call, r)).text, /"192\.0\.2\.1"/, r);
  assert.equal((await call('/api/honeypot', { hours: 0 })).json.passwords.length, 0); // two networks are left
  // Who is signed in still sees all of it.
  assert.equal((await owner('/api/state')).guest, undefined);
  assert.ok((await owner('/api/honeypot', { hours: 0 })).passwords.some((x: { value: string }) => x.value === 'canary2'));
  assert.equal(db.prepare("SELECT count(*) AS n FROM main.sqlite_master WHERE name LIKE 'open_%'").get()!.n, 0); // nothing of it is saved
});

test('visitors can’t change anything', async (t) => {
  const { call, owner, db } = await app(t, { PUBLIC_VIEW: 'true' }), before = JSON.stringify(db.prepare('SELECT * FROM bans').all());
  for (const p of ['/api/block', '/api/unblock', '/api/unblock-me', '/api/settings']) assert.equal((await call(p, { target: '192.0.2.1', hours: 1, PUBLIC_VIEW: false })).status, 401, p);
  assert.equal(JSON.stringify(db.prepare('SELECT * FROM bans').all()), before);
  assert.ok((await owner('/api/state')).settings.length);
});

test('what someone asked the honeypot for is covered in the reason too', async (t) => {
  const { call, db } = await app(t, { PUBLIC_VIEW: 'true' }), now = Date.now();
  const ask = (ip: string, path: string) => JSON.stringify({ src_host: ip, dst_port: 80, utc_time: new Date(now).toISOString().slice(0, 19), logdata: { PATH: path } });
  keep(db, [ask('192.0.2.70', '/canary-photos'), ...['192.0.2.70', '198.51.100.7', '203.0.113.5'].map((ip) => ask(ip, '/admin.php'))]);
  for (const [ip, path] of [['192.0.2.70', '/canary-photos'], ['192.0.2.71', '/admin.php']]) {
    db.prepare("INSERT INTO bans VALUES ('e9-canary', ?, ?, ?, ?, 'homelab/honeypot', 1, 'NL')").run(ip, now + HOUR, now, `Asked for ${path}`);
    db.prepare("INSERT INTO catches (at, source, value, country, reason) VALUES (?, 'e9-canary', ?, 'NL', ?)").run(now, ip, `Asked for ${path}`);
  }
  for (const r of OPEN) assert.doesNotMatch((await call(r.split(' ')[1], ASK[r])).text, /canary/, r);
  const reasons = (await call('/api/state')).json.bans.filter((b: { value: string }) => /\.7\d$/.test(b.value)).map((b: { reasons: string[] }) => b.reasons[0]);
  assert.deepEqual(reasons.sort(), ['Asked for /admin.php', 'Opened the fake website']);
});

test('visitors who keep asking for slow answers can’t hold up everyone else', async (t) => {
  const { call, owner } = await app(t, { PUBLIC_VIEW: 'true' }), body = ASK['POST /api/attacks'];
  const real = Date.now;
  let clock = real();
  t.after(() => { Date.now = real; });
  // Each look at the clock takes a second here, so every answer seems slow.
  await call('/api/attacks', body);
  Date.now = () => (clock += 1000);
  const got: number[] = [];
  for (let i = 0; i < 12; i++) got.push((await call('/api/attacks', body)).status);
  Date.now = () => clock;
  assert.ok(got.includes(200) && got.includes(429), got.join());
  assert.equal((await owner('/api/attacks', body)).total > 0, true); // who is signed in is never refused
  clock += 10 * 60_000;
  assert.equal((await call('/api/attacks', body)).status, 200);
});

test('every plain reason is known to the public view', () => {
  const texts = [...readFileSync(new URL('reasons.ts', import.meta.url), 'utf8').matchAll(/return tx\('([^']+)'/g)].map((m) => m[1]);
  assert.ok(texts.length > 20);
  for (const x of texts) assert.match(x, PLAIN);
});
