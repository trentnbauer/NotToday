import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { dicts, LANGS } from '../lib/i18n.ts';
import { problems } from './alerts.ts';
import { contains, isPrivate, parseNet, tooBroad } from '../lib/net.ts';
import { acceptLangs, createHandler } from './app.ts';
import { BY_HAND } from './bans.ts';
import { openDb } from './db.ts';
import { capped, enginesFromEnv, goDuration, poll, readMetrics } from './engines.ts';
import { reason } from './reasons.ts';
import { openSettings, openVault } from './settings.ts';

const PASSWORD = 'x'.repeat(12);
const listen = async (s: Server) => { await new Promise<void>((r) => s.listen(0, '127.0.0.1', r)); return `http://127.0.0.1:${(s.address() as { port: number }).port}`; };

/** A pretend CrowdSec engine. */
async function pretend(t: TestContext) {
  const e = { alerts: [] as Record<string, unknown>[], down: false, deleted: [] as number[], next: 1, url: '' };
  const s = createServer((req, res) => {
    const json = (code: number, body: unknown) => res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (e.down) return void json(500, {});
    if (!/^nottoday\//.test(req.headers['user-agent'] ?? '')) return void json(401, {});
    if (req.url === '/v1/watchers/login') return void json(200, { token: 't' });
    if (req.headers.authorization !== 'Bearer t') return void json(401, {});
    const id = /^\/v1\/decisions\/(\d+)$/.exec(req.url ?? '')?.[1];
    if (req.method === 'DELETE' && id) {
      e.deleted.push(Number(id));
      e.alerts = e.alerts.filter((a) => (a.decisions as { id: number }[])[0].id !== Number(id));
      return void json(200, { nbDeleted: '1' });
    }
    json(200, e.alerts.length ? e.alerts : null);
  });
  e.url = await listen(s);
  t.after(() => s.close());
  const ban = (value: string, o: { at?: number; origin?: string; type?: string; duration?: string } = {}) => e.alerts.push({
    created_at: new Date(o.at ?? Date.now() - 60_000).toISOString().replace(/\.\d+Z/, 'Z'), scenario: 'crowdsecurity/ssh-bf', events_count: 6, source: { cn: 'NL' },
    decisions: [{ id: e.next++, origin: o.origin ?? 'crowdsec', type: o.type ?? 'ban', value, duration: o.duration ?? '3h59m58.5s', simulated: false }],
  });
  return Object.assign(e, { ban });
}

/** The app with one or more pretend engines, signed in. */
async function app(t: TestContext, engines: { url: string }[] = [], trustProxy = false, blockingOff = false) {
  const env: Record<string, string> = { APP_PASSWORD: PASSWORD, TRUST_PROXY: String(trustProxy), BLOCKING_DISABLE: String(blockingOff) };
  engines.forEach((e, i) => Object.assign(env, { [`CONFIG_INSTANCES_${i}_LAPI_URL`]: e.url, [`CONFIG_INSTANCES_${i}_ID`]: `e${i}`, [`CONFIG_INSTANCES_${i}_NAME`]: `Engine ${i}`, [`CONFIG_INSTANCES_${i}_LAPI_AUTH_USERNAME`]: 'nt', [`CONFIG_INSTANCES_${i}_LAPI_AUTH_PASSWORD`]: PASSWORD }));
  const db = openDb(':memory:'), list = enginesFromEnv(env);
  const s = createServer(createHandler({ db, engines: list, settings: openSettings(db, { BACKUP_DIR: join(tmpdir(), `nt-backups-${process.pid}`), ...env }, openVault(db, 'y'.repeat(32))) }));
  const base = await listen(s);
  t.after(() => s.close());
  const call = async (path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const r = await fetch(base + path, { ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), headers: { 'content-type': 'application/json', ...headers } });
    const text = await r.text();
    return { status: r.status, headers: r.headers, text, json: r.headers.get('content-type')?.includes('json') ? JSON.parse(text) : null };
  };
  const cookie = (await call('/api/login', { password: PASSWORD })).headers.get('set-cookie')!.split(';')[0];
  const ui = (path: string, body?: unknown, headers = {}) => call(path, body, { cookie, ...headers });
  const read = async () => { await Promise.all(list.map((e) => poll(db, e))); return (await ui('/api/state')).json; };
  /** Adds a server and gives back how its module calls NotToday. */
  const server = async (name: string, ...sources: string[]) => {
    const authorization = `Bearer ${(await ui('/api/servers/add', { name })).json.key}`;
    const { id } = (await ui('/api/state')).json.servers.find((x: { name: string }) => x.name === name);
    for (const source of sources) assert.equal((await ui('/api/link', { source, server: id, on: true })).status, 200);
    return { id, list: async () => { const r = await call('/api/v1/blocklist', undefined, { authorization }); return { mode: r.headers.get('x-mode'), entries: r.text.split('\n').filter(Boolean) }; }, report: (body: unknown) => call('/api/v1/status', body, { authorization }), authorization };
  };
  return { base, call, ui, read, server, list, db };
}

test('answers /healthz, the pages and 404, and needs a sign-in for everything else', async (t) => {
  const { call, ui } = await app(t);
  assert.equal((await call('/healthz')).text, 'ok');
  for (const path of ['/', '/web/src/main.ts', '/web/src/theme.js', '/web/src/styles.css', '/web/src/logo.svg', '/web/src/touch-icon.png', '/lib/i18n.ts']) assert.equal((await call(path)).status, 200, path);
  assert.doesNotMatch((await call('/web/src/main.ts')).text, /interface Window/); // the browser can't read types
  for (const path of ['/nope', '/server/app.ts', '/lib/../package.json']) assert.equal((await call(path)).status, 404, path);
  for (const path of ['/api/state', '/api/nope', '/api/v1/bans', '/api/v1/blocklist']) assert.equal((await call(path)).status, 401, path);
  assert.equal((await call('/api/block', { target: '203.0.113.7', hours: 1 })).status, 401);
  assert.equal((await ui('/api/state')).status, 200);
  assert.equal((await call('/api/state', undefined, { cookie: `nt_session=${Date.now() + 1e9}.${'0'.repeat(64)}` })).status, 401);
});

test('stops password guessing, per address', async (t) => {
  const { call } = await app(t, [], true);
  const from = (ip: string, password: unknown) => call('/api/login', { password }, { 'x-forwarded-for': `9.9.9.9, ${ip}` });
  for (let i = 0; i < 10; i++) assert.equal((await from('203.0.113.7', 'wrong')).status, 403);
  assert.equal((await from('203.0.113.7', PASSWORD)).status, 429);
  assert.equal((await from('203.0.113.8', PASSWORD)).status, 200);
});

test('many guesses at the same moment count one by one', async (t) => {
  const { call } = await app(t, [], true);
  const got = await Promise.all(Array.from({ length: 30 }, () => call('/api/login', { password: 'wrong' }, { 'x-forwarded-for': '203.0.113.9' })));
  assert.equal(got.filter((r) => r.status === 403).length, 10);
  assert.equal(got.filter((r) => r.status === 429).length, 20);
});

test('only plain JSON objects get in', async (t) => {
  const { ui } = await app(t);
  for (const body of [[], null, 'x', 5]) assert.equal((await ui('/api/block', body)).status, 400);
  assert.equal((await ui('/api/block', {}, { 'content-type': 'text/plain' })).status, 415);
  assert.equal((await ui('/api/block', { reason: 'x'.repeat(70_000) })).status, 413);
  for (const [path, body] of [['/api/servers/max', { id: 'x' }], ['/api/servers/mode', { id: 99 }], ['/api/link', { source: 'e9', server: 1 }], ['/api/keys/add', { name: 'x', scope: 'admin' }], ['/api/servers/add', { name: ' ' }], ['/api/never/add', { target: 'x', note: '' }]] as const) assert.ok([400, 404].includes((await ui(path, body)).status), path);
});

test('one row per attacker, and only what the engines caught themselves', async (t) => {
  const a = await pretend(t), b = await pretend(t);
  a.ban('203.0.113.7'); b.ban('203.0.113.7', { duration: '9h' });
  a.ban('198.51.100.1', { origin: 'CAPI' }); a.ban('198.51.100.2', { origin: 'lists:x' }); a.ban('198.51.100.5', { origin: 'cscli-import' }); a.ban('198.51.100.6', { origin: 'blocklist-import' }); a.ban('198.51.100.3', { type: 'captcha' }); a.ban('198.51.100.4', { duration: '-5s' }); a.ban('192.168.1.5'); a.ban('0.0.0.0/0');
  const { read } = await app(t, [a, b]);
  const { bans } = await read();
  assert.equal(bans.length, 1);
  assert.deepEqual([bans[0].sources.length, bans[0].attempts, bans[0].country, bans[0].reasons], [2, 12, 'NL', ['Guessed SSH passwords']]);
  assert.ok(bans[0].until - Date.now() > 8.9 * 3_600_000);
});

test('a server starts in test mode with nothing shared, and gets only what is shared with it', async (t) => {
  const a = await pretend(t), b = await pretend(t);
  a.ban('203.0.113.7'); b.ban('198.51.100.1');
  const { db, read, server, ui } = await app(t, [a, b]);
  await read();
  const s = await server('Latte');
  assert.deepEqual(await s.list(), { mode: 'test', entries: [] });
  await ui('/api/link', { source: 'e0', server: s.id, on: true });
  await ui('/api/servers/mode', { id: s.id, live: true });
  assert.deepEqual(await s.list(), { mode: 'live', entries: ['203.0.113.7'] });
  await s.report({ applied: 1, stopped: 4 }); await s.report({ applied: 1, stopped: 3 });
  assert.equal((await read()).servers[0].stopped, 7);
  assert.deepEqual(db.prepare('SELECT n FROM stopped').all().map((x) => x.n), [7]); // kept per day for the weekly summary
  assert.equal((db.prepare('SELECT sum(n) AS n FROM stops').get() as { n: number }).n, 7); // and per quarter of an hour for the Overview
  assert.equal((await s.report({ applied: -1, stopped: 0 })).status, 400);
  await ui('/api/servers/remove', { id: s.id });
  assert.equal((await s.report({ applied: 1, stopped: 0 })).status, 401);
});

test('a blocker says what it is, what is wrong, and whether it can count', async (t) => {
  const { read, server, ui, db } = await app(t), s = await server('Latte');
  assert.equal((await ui('/api/servers/add', { name: 'x', kind: 'toaster' })).status, 400);
  assert.equal((await ui('/api/servers/add', { name: 'Edge', kind: 'cloudflare' })).status, 200);
  await s.report({ applied: 0, problem: 'No permission' });
  const first = (await read()).servers;
  assert.deepEqual(first.map((x: Record<string, unknown>) => [x.name, x.kind, x.counts, x.problem]), [['Edge', 'cloudflare', true, ''], ['Latte', 'linux', false, 'No permission']]);
  const late = Date.now() + 6 * 60_000, alerts = () => problems(db, [], 0, late).filter(([k]) => k.startsWith('blocker:')).map(([, text]) => text);
  db.prepare('UPDATE servers SET seen = ? WHERE id = ?').run(late, s.id);
  assert.deepEqual(alerts(), ['Latte can’t block properly: No permission']);
  await s.report({ applied: 1, stopped: 2, problem: '' });
  assert.deepEqual(alerts(), []);
  assert.equal((await s.report({ applied: 1, problem: 'x'.repeat(301) })).status, 400);
  await s.report({ applied: 1, problem: 'bad\u001b[2J\nline' });
  assert.equal((await ui('/api/state')).json.servers.find((x: { id: number }) => x.id === s.id).problem, 'bad [2J line');
  // One blocker that counts wildly can't make the total too big to read, which would take every page down.
  db.prepare('UPDATE servers SET stopped = ?').run(Number.MAX_SAFE_INTEGER - 1);
  await s.report({ applied: 1, stopped: 1e12 });
  assert.equal((await ui('/api/state')).status, 200);
});

test('visitors are only counted for a server that was asked to', async (t) => {
  const { read, server, ui, call } = await app(t), s = await server('Latte'), body = { visitors: [['203.0.113.7', 2, 1]] };
  const counting = async () => (await call('/api/v1/blocklist', undefined, { authorization: s.authorization })).headers.get('x-traffic'), report = () => call('/api/v1/traffic', body, { authorization: s.authorization }), rows = async () => (await ui('/api/traffic', { days: 1 })).json.rows.length;
  assert.equal(await counting(), null);
  assert.deepEqual([(await report()).status, await rows()], [200, 0]);
  await ui('/api/servers/traffic', { id: s.id, on: true });
  assert.deepEqual([await counting(), (await report()).status, await rows(), (await read()).servers[0].traffic], ['on', 200, 1, true]);
  assert.equal((await call('/api/v1/traffic', body)).status, 401);
  assert.equal((await ui('/api/forecast')).json.ready, false);
  await ui('/api/servers/remove', { id: s.id });
  assert.equal(await rows(), 0);
  await ui('/api/servers/add', { name: 'Edge', kind: 'cloudflare' });
  assert.equal((await ui('/api/servers/traffic', { id: (await read()).servers[0].id, on: true })).status, 400);
});

test('only a blocker that can show a page may check for a person instead of blocking', async (t) => {
  const { server, ui, call } = await app(t), linux = await server('Latte');
  assert.equal((await ui('/api/servers/challenge', { id: linux.id, on: true })).status, 400);
  const { key } = (await ui('/api/servers/add', { name: 'Edge', kind: 'cloudflare' })).json, id = linux.id + 1;
  const action = async () => (await call('/api/v1/blocklist', undefined, { authorization: `Bearer ${key}` })).headers.get('x-action');
  assert.equal(await action(), null);
  await ui('/api/servers/challenge', { id, on: true });
  assert.equal(await action(), 'challenge');
  await ui('/api/servers/challenge', { id, on: false });
  assert.equal(await action(), null);
});

test('BLOCKING_DISABLE puts every server in test mode', async (t) => {
  const { server, ui, db } = await app(t, [], false, true);
  const s = await server('Latte');
  db.exec("UPDATE servers SET mode = 'live'");
  assert.equal((await s.list()).mode, 'test');
  assert.equal((await ui('/api/servers/mode', { id: s.id, live: true })).status, 409);
});

test('pausing puts every server in test mode, and resuming puts each back as it was', async (t) => {
  const { server, ui, call, read, db } = await app(t), live = await server('Latte'), test = await server('Mocha'), other = await server('Decaf');
  for (const s of [live, other]) await ui('/api/servers/mode', { id: s.id, live: true });
  const modes = async () => Promise.all([live, test, other].map(async (s) => (await s.list()).mode)), pause = (on: unknown) => ui('/api/pause', { on });
  await live.report({ applied: 1, stopped: 4 });
  assert.equal((await call('/api/pause', { on: true })).status, 401);
  assert.equal((await pause('yes')).status, 400);
  await pause(true); await pause(true); // a second tap changes nothing
  assert.deepEqual(await modes(), ['test', 'test', 'test']);
  const s = await read();
  assert.ok(Date.now() - s.paused < 60_000);
  assert.deepEqual(s.servers.map((x: Record<string, unknown>) => [x.name, x.mode, x.paused]), [['Decaf', 'test', true], ['Latte', 'test', true], ['Mocha', 'test', false]]);
  await live.report({ applied: 1, stopped: 3 }); // these got through
  assert.equal((await read()).servers[1].stopped, 4);
  assert.equal((await ui('/api/servers/mode', { id: test.id, live: true })).status, 409);
  await ui('/api/servers/mode', { id: other.id, live: false }); // stays in test mode afterwards
  await pause(false);
  assert.deepEqual([await modes(), (await read()).paused], [['live', 'test', 'test'], 0]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM history WHERE text IN ('Blocking paused on every server', 'Blocking resumed')").get()!.n, 2);
});

test('attack mode: every server blocks everyone but who may stay, and then each is back as it was', async (t) => {
  const a = await pretend(t); a.ban('203.0.113.7');
  const { server, ui, call, read, db } = await app(t, [a], true), live = await server('Latte', 'e0'), test = await server('Mocha', 'e0');
  await ui('/api/servers/mode', { id: live.id, live: true }); await ui('/api/never/add', { target: '198.51.100.0/24', note: '' }); await read();
  const before = [await live.list(), await test.list()], served = () => db.prepare('SELECT served FROM servers ORDER BY id').all(), was = served();
  const from = (ip: string) => ({ 'x-forwarded-for': ip }), turn = (on: unknown, ip = '192.0.2.44') => ui('/api/attack', { on }, from(ip));
  assert.equal((await call('/api/attack', { on: true })).status, 401);
  assert.equal((await turn('yes')).status, 400);
  await ui('/api/pause', { on: true }); await turn(true); await turn(true); // it ends a pause, and a second tap changes nothing
  const s = await read();
  assert.ok(s.attack && !s.paused && s.servers.every((x: Record<string, unknown>) => x.attack && x.mode === 'live' && !x.held));
  for (const x of [test, live]) { // Mocha asks from its own address
    const r = await call('/api/v1/blocklist', undefined, { authorization: x.authorization, ...(x === test ? from('192.0.2.99') : {}) }), mode = r.headers.get('x-mode'), entries = r.text.split('\n').filter(Boolean), nets = entries.map((e) => parseNet(e)!), blocked = (ip: string) => nets.some((n) => contains(n, parseNet(ip)!));
    assert.equal(mode, 'live');
    assert.deepEqual(['8.8.8.8', '203.0.113.7', '1.0.0.0', '223.255.255.255', '192.0.2.43', '2606:4700::1', '2a02::1', '2001:db8::1'].filter((ip) => !blocked(ip)), []);
    assert.deepEqual(['192.0.2.44', '192.0.2.99', '198.51.100.3', '192.168.1.1', '10.0.0.1', '100.64.0.1', 'fe80::1', '224.0.0.1'].filter(blocked), []);
    assert.ok(nets.every((n) => !tooBroad(n) && !isPrivate(n)) && nets.length < 1000); // or a blocker refuses it all
  }
  assert.deepEqual(served(), was);
  assert.equal((await ui('/api/pause', { on: true })).status, 409);
  assert.equal((await ui('/api/servers/mode', { id: live.id, live: false })).status, 409);
  await turn(false);
  assert.deepEqual([await live.list(), await test.list(), (await read()).attack], [...before, 0]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM history WHERE text LIKE 'Attack mode turned o%'").get()!.n, 2);
  await turn(true, '2001:db8:1:2::3'); // the whole home, whose devices change address
  const v6 = (await live.list()).entries.map((e) => parseNet(e)!);
  assert.deepEqual(['2001:db8:1:2:ffff::1', '2001:db8:1:3::1'].map((ip) => v6.some((n) => contains(n, parseNet(ip)!))), [false, true]);
  // An older UniFi blocker would also stop the answers people at home wait for.
  db.prepare("UPDATE servers SET kind = 'unifi' WHERE id = ?").run(live.id);
  assert.deepEqual(await live.list(), before[0]);
  assert.equal((await call('/api/v1/blocklist', undefined, { authorization: live.authorization, 'x-can': 'attack' })).text.startsWith('1.0.0.0/8\n'), true);
  db.prepare("UPDATE servers SET kind = 'routeros' WHERE id = ?").run(live.id);
  assert.equal((await call('/api/v1/blocklist', undefined, { authorization: live.authorization, 'x-can': 'attack' })).text, `${before[0].entries.join('\n')}\n`);
});

test('attack mode can’t be turned on when .env switches blocking off', async (t) => {
  const { ui } = await app(t, [], false, true);
  assert.equal((await ui('/api/attack', { on: true })).status, 409);
});

test('a block made by hand goes to the servers picked, and the next one starts with the same', async (t) => {
  const { server, ui, call, read } = await app(t), a = await server('Latte', BY_HAND), b = await server('Mocha'), c = await server('Decaf');
  const block = (target: string, servers?: unknown) => ui('/api/block', { target, hours: 1, servers }), lists = async () => Promise.all([a, b, c].map(async (s) => (await s.list()).entries.sort().join()));
  await block('203.0.113.1'); // no choice: where the lines say
  assert.deepEqual(await lists(), ['203.0.113.1', '', '']);
  for (const bad of [[], [999], 'all', [a.id, null]]) assert.equal((await block('203.0.113.2', bad)).status, 400);
  assert.equal((await block('203.0.113.2', [b.id, c.id])).status, 200);
  assert.deepEqual(await lists(), ['203.0.113.1', '203.0.113.2', '203.0.113.2']); // the earlier one stays where it is
  const s = await read();
  assert.deepEqual([s.aims['203.0.113.2'], s.links.map((l: { server: number }) => l.server).sort()], [[b.id, c.id], [b.id, c.id]]);
  const { key } = (await ui('/api/keys/add', { name: 'app', scope: 'write' })).json;
  await call('/api/v1/block', { target: '203.0.113.3', hours: 1 }, { authorization: `Bearer ${key}` });
  assert.deepEqual(await lists(), ['203.0.113.1', '203.0.113.2,203.0.113.3', '203.0.113.2,203.0.113.3']);
  await ui('/api/link', { source: BY_HAND, server: a.id, on: true }); await ui('/api/link', { source: BY_HAND, server: c.id, on: false }); // a line is for all of them
  assert.deepEqual(await lists(), ['203.0.113.1,203.0.113.2,203.0.113.3', '203.0.113.2,203.0.113.3', '']);
  await block('203.0.113.2', [c.id]); // blocked again: the new choice counts
  assert.deepEqual(await lists(), ['203.0.113.1,203.0.113.3', '203.0.113.3', '203.0.113.2']);
});

test('checking an address says whether it is blocked, and by what', async (t) => {
  const a = await pretend(t); a.ban('203.0.113.0/24');
  const { ui, read } = await app(t, [a]);
  await read(); await ui('/api/lists/save', { name: 'Mine', use: 'block', typed: '192.0.2.0/30' }); await ui('/api/never/add', { target: '198.51.100.1', note: '' });
  const check = async (target: string) => { const { json: c } = await ui('/api/check', { target }); return [c.home, c.never, c.bans.map((b: { value: string }) => b.value), c.lists]; };
  assert.deepEqual(await check('203.0.113.9'), [false, false, ['203.0.113.0/24'], []]);
  assert.deepEqual(await check('192.0.2.1'), [false, false, [], ['Mine']]);
  assert.deepEqual(await check('198.51.100.1'), [false, true, [], []]);
  assert.deepEqual(await check(' 10.0.0.1 '), [true, false, [], []]);
  for (const bad of ['', 'plex.example.com', '203.0.113.0/24']) assert.equal((await ui('/api/check', { target: bad })).status, 400);
});

test('the never-block list wins, even against a network that contains the address', async (t) => {
  const a = await pretend(t);
  a.ban('203.0.113.0/30'); a.ban('198.51.100.9');
  const { read, server, ui } = await app(t, [a]);
  await read();
  for (const target of ['203.0.113.1', '198.51.100.9']) await ui('/api/never/add', { target, note: '' });
  assert.deepEqual((await (await server('Latte', 'e0')).list()).entries.sort(), ['203.0.113.0', '203.0.113.2/31']);
});

test('unblocking lifts the ban everywhere, and a new attack bans again', async (t) => {
  const a = await pretend(t), b = await pretend(t);
  a.ban('203.0.113.7'); b.ban('203.0.113.7'); b.ban('203.0.113.0/24');
  const { read, ui } = await app(t, [a, b]);
  await read();
  b.down = true;
  assert.equal((await ui('/api/unblock', { target: '203.0.113.7' })).json.lifted.length, 2);
  assert.deepEqual((await read()).bans, []);
  assert.deepEqual(a.deleted, [1]);
  b.down = false; // it is told as soon as it is back, and its old bans don't return
  assert.deepEqual((await read()).bans, []);
  assert.deepEqual(b.deleted, [1, 2]);
  a.ban('203.0.113.7', { at: Date.now() + 3000 });
  assert.equal((await read()).bans.length, 1);
});

test('an engine that stops answering keeps its last known bans', async (t) => {
  const a = await pretend(t);
  a.ban('203.0.113.7');
  const { read } = await app(t, [a]);
  await read();
  a.down = true;
  const s = await read();
  assert.equal(s.bans.length, 1);
  assert.match(s.engines[0].error, /500/);
});

test('an engine that was broken into can’t break NotToday', async (t) => {
  const a = await pretend(t);
  a.ban('203.0.113.7');
  Object.assign(a.alerts[0], { source: { cn: '__proto__' }, scenario: 'x'.repeat(5000), events_count: 'many' });
  const { read } = await app(t, [a]), [b] = (await read()).bans;
  assert.deepEqual([b.value, b.country, b.attempts, b.scenarios[0].length, b.reasons[0].length], ['203.0.113.7', '', 0, 200, 200]);
  await assert.rejects(capped(new Response('x'.repeat(11)), 10).text(), /too much data/);
  assert.equal(await capped(new Response('x'.repeat(10)), 10).text(), 'x'.repeat(10));
  // Its metrics address can't send NotToday on to somewhere else.
  let visits = 0;
  const other = createServer((_, res) => { visits++; res.end('cs_filesource_hits_total 5\n'); }), there = await listen(other), send = createServer((_, res) => { res.writeHead(302, { location: there }).end(); });
  t.after(() => { other.close(); send.close(); });
  const e = { ...enginesFromEnv({ CONFIG_INSTANCES_0_LAPI_URL: a.url })[0], metrics: await listen(send) };
  await readMetrics(e);
  assert.deepEqual([visits, e.reading], [0, undefined]);
});

test('blocking by hand refuses mistakes, your own address included', async (t) => {
  const { ui, server } = await app(t, [], true);
  const block = (target: unknown, hours: unknown = 1) => ui('/api/block', { target, hours }, { 'x-forwarded-for': '203.0.113.50' });
  await ui('/api/never/add', { target: '198.51.100.9', note: '' });
  for (const bad of ['203.0.113.50', '203.0.113.0/24', '192.168.1.1', '0.0.0.0/0', '198.51.100.9', 'nonsense', null]) assert.equal((await block(bad)).status, 400, String(bad));
  for (const hours of [0, -1, 9000, '4', null]) assert.equal((await block('198.51.100.1', hours)).status, 400);
  assert.equal((await block('198.51.100.7/24')).json.value, '198.51.100.0/24');
  assert.ok((await (await server('Latte', BY_HAND)).list()).entries.length > 1); // the never-block address is cut out
  const mine = await ui('/api/unblock-me', {}, { 'x-forwarded-for': '198.51.100.20' });
  assert.deepEqual(mine.json.lifted, ['198.51.100.0/24']);
});

test('the safety stop holds new entries until someone accepts them, and lets removals through', async (t) => {
  const a = await pretend(t);
  for (let i = 0; i < 100; i++) a.ban(`203.0.113.${i}`);
  const { read, server, ui } = await app(t, [a]);
  await read();
  const s = await server('Latte', 'e0');
  assert.equal((await s.list()).entries.length, 100);
  for (let i = 0; i < 250; i++) a.ban(`198.51.100.${i}`);
  await read();
  assert.equal((await s.list()).entries.length, 100);
  await ui('/api/unblock', { target: '203.0.113.5' });
  assert.equal((await s.list()).entries.length, 99);
  assert.equal((await read()).servers[0].held, 250);
  await ui('/api/servers/accept', { id: s.id });
  assert.equal((await s.list()).entries.length, 349);
  await ui('/api/servers/max', { id: s.id, max: 10 });
  assert.deepEqual([(await s.list()).entries.length, (await read()).servers[0].over], [10, 339]);
});

test('the safety stop also holds a few huge networks, and lets ordinary bans through', async (t) => {
  const a = await pretend(t);
  a.ban('203.0.113.1');
  const { read, server, ui } = await app(t, [a]);
  await read();
  const s = await server('Latte', 'e0');
  assert.equal((await s.list()).entries.length, 1);
  for (let i = 20; i < 60; i++) a.ban(`${i}.0.0.0/8`);
  a.ban('203.0.113.2');
  await read();
  assert.deepEqual((await s.list()).entries.sort(), ['203.0.113.1', '203.0.113.2']);
  assert.equal((await read()).servers[0].held, 40);
  await ui('/api/servers/accept', { id: s.id });
  assert.equal((await s.list()).entries.length, 42);
  a.ban('60.0.0.0/8');
  await read();
  assert.equal((await s.list()).entries.length, 42); // accepting once isn't accepting whatever comes next
});

test('each key opens only its own calls', async (t) => {
  const { ui, call, server, db } = await app(t);
  const key = async (scope: string) => ({ authorization: `Bearer ${(await ui('/api/keys/add', { name: scope, scope })).json.key}` });
  const read = await key('read'), write = await key('write'), module = { authorization: (await server('Latte')).authorization };
  const ban = { target: '203.0.113.7', hours: 1, reason: 'test' };
  assert.deepEqual([(await call('/api/v1/block', ban, read)).status, (await call('/api/v1/block', ban, module)).status, (await call('/api/v1/block', ban, write)).status], [403, 403, 200]);
  assert.deepEqual([(await call('/api/v1/bans', undefined, read)).json.length, (await call('/api/v1/bans', undefined, module)).status, (await call('/api/v1/blocklist', undefined, write)).status], [1, 403, 403]);
  assert.deepEqual((await call('/api/v1/unblock', { target: '203.0.113.7' }, write)).json.lifted, ['203.0.113.7']);
  assert.deepEqual((await ui('/api/state')).json.history.slice(0, 2).map((x: { who: string }) => x.who), ['the key “write”', 'the key “write”']);
  assert.equal((await call('/api/state', undefined, write)).status, 401);
  assert.ok(!JSON.stringify([db.prepare('SELECT * FROM keys').all(), db.prepare('SELECT * FROM servers').all()]).includes('nt_')); // only hashes are kept
  assert.equal((await ui('/api/keys/add', { name: 'read', scope: 'read' })).status, 409);
  db.prepare('UPDATE sessions SET at = at - 16 * 60000').run(); // a browser left open can't make one
  assert.equal((await ui('/api/keys/add', { name: 'later', scope: 'write' })).status, 403);
});

test('answers errors in the language the browser asks for, else English', async (t) => {
  const d = dicts();
  LANGS.zz = 'Test'; d.zz = { 'Sign in first.': 'Bitte anmelden.' };
  t.after(() => { delete LANGS.zz; delete d.zz; });
  const { call } = await app(t);
  assert.equal((await call('/api/state', undefined, { 'accept-language': 'zz-ZZ,en;q=0.8' })).json.error, 'Bitte anmelden.');
  assert.equal((await call('/api/state', undefined, { 'accept-language': 'fr-FR, xx' })).json.error, 'Sign in first.');
  assert.deepEqual(acceptLangs('de-DE,de;q=0.9, en;q=0.8'), ['de-DE', 'de', 'en']);
  assert.deepEqual(acceptLangs(''), []);
});

test('reads durations, scenario names and engine settings', () => {
  assert.equal(goDuration('3h59m58.5s'), 14_398_500);
  assert.equal(goDuration('-5s'), -5000);
  assert.ok(goDuration('500ms') < 1000);
  const honeypot = (key: string, value: string) => reason({ scenario: 'trentnbauer/honeypot', events: [{ meta: [{ key, value }] }] }, 'crowdsec');
  assert.deepEqual([honeypot('dest_port', '22'), honeypot('http_path', '/.env'), honeypot('x', '')], ['Tried SSH logins', 'Asked for /.env', 'Touched the honeypot']);
  assert.equal(reason({ scenario: 'someone/new-thing' }, 'crowdsec'), 'someone/new-thing');
  const url = 'http://192.0.2.1:8080';
  assert.match(enginesFromEnv({ CONFIG_INSTANCES_3_LAPI_URL: url }, '/nonexistent')[0].error, /No login found/);
  assert.throws(() => enginesFromEnv({ CONFIG_INSTANCES_0_LAPI_URL: 'nonsense' }), /must be an address/);
  assert.throws(() => enginesFromEnv({ CONFIG_INSTANCES_0_LAPI_URL: url, CONFIG_INSTANCES_1_LAPI_URL: url, CONFIG_INSTANCES_1_ID: '0' }), /already used/);
});

test('keeps a list of software, and lets a security hole be marked as checked', async (t) => {
  const { ui, call, db } = await app(t);
  db.prepare("INSERT INTO cves VALUES ('CVE-2026-0001', 'A hole', 'Acme Blog', ?, 0)").run(new Date().toISOString().slice(0, 10));
  assert.equal((await call('/api/holes')).status, 401);
  assert.equal((await ui('/api/software/add', { name: ' Blog ' })).status, 200);
  assert.equal((await ui('/api/software/add', { name: 'blog' })).status, 409);
  assert.equal((await ui('/api/software/add', { name: '6.4' })).status, 400);
  const page = async () => (await ui('/api/holes')).json;
  assert.deepEqual([(await page()).software.map((s: { name: string }) => s.name), (await page()).holes[0].warn], [['Blog'], true]);
  assert.equal((await ui('/api/holes/check', { id: '1', on: true })).status, 400);
  assert.equal((await ui('/api/holes/check', { id: 'CVE-2026-0001', on: true })).status, 200);
  assert.equal((await page()).holes[0].warn, false);
  assert.equal((await ui('/api/software/remove', { name: 'Blog' })).status, 200);
  assert.deepEqual([(await page()).software, (await page()).holes[0].mine], [[], []]);
});
