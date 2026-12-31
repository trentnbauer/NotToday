import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { createHandler } from './app.ts';
import { openDb } from './db.ts';
import { enginesFromEnv, poll } from './engines.ts';
import { createProtect, isProbe } from './protect.ts';
import { openSettings, openVault } from './settings.ts';

const OWNER = 'o'.repeat(12), BAD = '203.0.113.66', GOOD = '203.0.113.77', HOME = '192.168.1.5';

async function app(t: TestContext, more: Record<string, string> = {}, doFetch?: typeof fetch, wall?: string) {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), env = { APP_PASSWORD: OWNER, TRUST_PROXY: 'true', PROTECTION: 'crowdsec', PROTECTION_DIR: dir, ...more };
  const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'k'.repeat(32))), protect = createProtect(db, settings, [], dir, undefined, wall), s = createServer(createHandler({ db, engines: [], settings, protect, doFetch, started: 0 }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.close(); rmSync(dir, { recursive: true }); });
  const base = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const visit = (from: string, path = '/', body?: unknown, cookie = '') => fetch(base + path, { headers: { 'x-forwarded-for': from, 'content-type': 'application/json', cookie }, ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}) });
  const signIn = async (from: string) => (await visit(from, '/api/login', { password: OWNER })).headers.getSetCookie()[0]?.split(';')[0] ?? '';
  const ban = (value: string, source = 'nottonight') => db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, 0, ?)').run(source, value, Date.now() + 1e6, Date.now(), 'x', '', '');
  return { ...protect, dir, db, settings, visit, signIn, ban, log: () => readFileSync(join(dir, 'auth.log'), 'utf8').trim().split('\n').filter(Boolean).map((l) => l.replace(/^\d{10} /, '')) };
}

test('wrong sign-ins and probes are logged, but never from home or the never-block list', async (t) => {
  const { visit, log, dir, db } = await app(t);
  assert.ok(existsSync(join(dir, 'config', 'start.sh')));
  db.prepare("INSERT INTO never VALUES (?, '')").run(GOOD);
  for (const from of [BAD, GOOD, HOME]) { await visit(from, '/api/login', { password: 'wrong' }); await visit(from, '/.env'); await visit(from, '/nothing-here'); }
  await visit(BAD, '/api/login', { password: OWNER });
  assert.deepEqual(log(), [`nottonight_auth ${BAD}`, `nottonight_probe ${BAD}`]);
  assert.deepEqual(['/.git/config', '/wp-login.php', '/index.PHP', '/', '/web/src/main.ts', '/api/state'].map(isProbe), [true, true, true, false, false, false]);
});

test('a banned address is kept out, unless it is signed in, at home or never blocked', async (t) => {
  const { visit, signIn, ban, db } = await app(t), cookie = await signIn(HOME);
  for (const a of [BAD, GOOD, HOME]) ban(a);
  db.prepare("INSERT INTO never VALUES (?, '')").run(GOOD);
  assert.equal((await visit(BAD)).status, 403);
  assert.equal((await visit(BAD, '/api/login', { password: OWNER })).status, 403);
  assert.equal((await visit(BAD, '/healthz')).status, 200);
  assert.equal((await visit(BAD, '/api/v1/bans')).status, 401); // other servers come with their own key
  assert.equal((await visit(BAD, '/', undefined, cookie)).status, 200);
  for (const a of [GOOD, HOME]) assert.equal((await visit(a)).status, 200);
});

test('someone who is banned can show they are a person, for that address and until a newer ban', async (t) => {
  let answer: () => Promise<Response> = async () => Response.json({ success: true });
  const keys = { TURNSTILE_SITE_KEY: 'site', TURNSTILE_SECRET_KEY: 's'.repeat(20) }, on = { ...keys, PROTECT_CHALLENGE: 'true' }, ask = (() => answer()) as typeof fetch;
  const { visit, ban, db } = await app(t, on, ask);
  const person = async (from = BAD) => { const r = await visit(from, '/api/person', { turnstile: 'x' }); return { status: r.status, cookie: r.headers.getSetCookie()[0]?.split(';')[0] ?? '' }; };
  ban(BAD); ban(GOOD);
  assert.equal((await visit(BAD)).status, 200); // the page that holds the check
  assert.deepEqual(await (await visit(BAD, '/api/signin')).json(), { person: 'site' });
  for (const path of ['/api/login', '/api/state', '/auth/start']) assert.equal((await visit(BAD, path, path === '/api/login' ? { password: OWNER } : undefined)).status, 401, path);
  answer = async () => Response.json({ success: false }); assert.deepEqual(await person(), { status: 403, cookie: '' });
  answer = async () => { throw new Error('down'); }; assert.deepEqual(await person(), { status: 503, cookie: '' }); // no answer is not a yes
  answer = async () => Response.json({ success: true });
  const { status, cookie } = await person();
  assert.equal(status, 200);
  assert.ok('providers' in await (await visit(BAD, '/api/signin', undefined, cookie)).json());
  assert.equal((await visit(BAD, '/api/state', undefined, cookie)).status, 401); // still has to sign in
  assert.equal((await visit(BAD, '/api/login', { password: OWNER }, cookie)).status, 200);
  assert.ok('person' in await (await visit(GOOD, '/api/signin', undefined, cookie)).json()); // not for another address
  const [at, mark] = cookie.split('=')[1].split('.');
  assert.ok('person' in await (await visit(BAD, '/api/signin', undefined, `nt_person=${Number(at) + 1}.${mark}`)).json());
  db.prepare('UPDATE bans SET since = ? WHERE value = ?').run(Date.now() + 1, BAD);
  await new Promise((r) => setTimeout(r, 2100));
  assert.ok('person' in await (await visit(BAD, '/api/signin', undefined, cookie)).json());
  // Without a working check, or without asking for it, a ban is a ban.
  for (const env of [keys, { PROTECT_CHALLENGE: 'true' }, { ...on, TURNSTILE_DISABLE: 'true' }]) {
    const plain = await app(t, env, ask); plain.ban(BAD);
    for (const path of ['/', '/api/signin']) assert.equal((await plain.visit(BAD, path)).status, 403);
    assert.equal((await plain.visit(BAD, '/api/person', { turnstile: 'x' })).status, 403);
  }
});

test('PROTECTION_DISABLE is the way back in', async (t) => {
  const { visit, ban } = await app(t, { PROTECTION_DISABLE: 'true', RATE_LIMIT: '1' });
  ban(BAD);
  for (let i = 0; i < 3; i++) assert.equal((await visit(BAD)).status, 200);
});

test('only what its own engine caught counts, unless everyone is asked for', async (t) => {
  const { visit, ban, settings } = await app(t);
  ban(BAD); ban('203.0.113.0/25', 'honeypot');
  assert.equal((await visit(BAD)).status, 403);
  assert.equal((await visit(GOOD)).status, 200);
  settings.save({ PROTECT_ALL: true });
  await new Promise((r) => setTimeout(r, 2100));
  assert.equal((await visit(GOOD)).status, 403);
});

test('too many requests are refused, and a flood is reported once', async (t) => {
  const { visit, log } = await app(t, { RATE_LIMIT: '3' });
  const got = [];
  for (let i = 0; i < 15; i++) got.push((await visit(BAD, '/api/signin')).status);
  assert.deepEqual(got.slice(0, 5), [200, 200, 200, 429, 429]);
  assert.deepEqual(log(), [`nottonight_flood ${BAD}`]);
  for (let i = 0; i < 5; i++) assert.equal((await visit(HOME, '/api/signin')).status, 200);
});

test('one home’s IPv6 addresses share one limit', async (t) => {
  const { visit } = await app(t, { RATE_LIMIT: '3' }), got = [];
  for (let i = 1; i <= 5; i++) got.push((await visit(`2001:db8:1:2::${i}`, '/api/signin')).status);
  assert.deepEqual(got, [200, 200, 200, 429, 429]);
  assert.equal((await visit('2001:db8:1:3::1', '/api/signin')).status, 200);
});

test('an engine whose login is made later is used once it is there', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), file = join(dir, 'machine'), pw = 'm'.repeat(20);
  let given = '';
  const s = createServer(async (req, res) => { if (req.url === '/v1/watchers/login') { let b = ''; for await (const c of req) b += c; given = JSON.parse(b).password; } res.writeHead(200, { 'content-type': 'application/json' }).end(req.url === '/v1/watchers/login' ? '{"token":"t"}' : 'null'); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.close(); rmSync(dir, { recursive: true }); });
  const [e] = enginesFromEnv({ PROTECTION: 'crowdsec', PROTECTION_DIR: dir }), db = openDb(':memory:');
  e.url = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  await poll(db, e);
  assert.equal(e.answered, null);
  writeFileSync(file, pw);
  await poll(db, e);
  assert.deepEqual([given, e.error], [pw, '']);
});

test('the web firewall stops known attacks, hears no secrets, and never keeps anyone out when it fails', async (t) => {
  const seen: Record<string, string | string[] | undefined>[] = []; let answer = 0;
  const wall = createServer((req, res) => { seen.push(req.headers); const status = answer || (String(req.headers['x-crowdsec-appsec-uri']).includes('evil') ? 403 : 200); res.writeHead(status).end('{}'); });
  await new Promise<void>((r) => wall.listen(0, '127.0.0.1', r));
  const { dir, visit, signIn, check, view, problem } = await app(t, {}, undefined, `http://127.0.0.1:${(wall.address() as AddressInfo).port}/`);
  t.after(() => wall.close());
  assert.equal((await visit(BAD, '/?evil')).status, 200); // not checked yet
  await check();
  assert.equal(view().wall, 'CrowdSec hasn’t started yet.');
  const key = 'b'.repeat(20);
  writeFileSync(join(dir, 'bouncer'), key);
  await check();
  assert.equal(view().wall, '');
  assert.equal((await visit(BAD, '/?evil', undefined, 'nt=private')).status, 403);
  assert.deepEqual([view().stopped, view().last?.kind, view().last?.address], [1, 'attack', BAD]);
  const h = seen.at(-1)!;
  assert.deepEqual([h['x-crowdsec-appsec-ip'], h['x-crowdsec-appsec-verb'], h['x-crowdsec-appsec-api-key'], h.cookie], [BAD, 'GET', key, undefined]);
  assert.equal((await visit(BAD)).status, 200);
  await visit(BAD, '/auth/callback?code=evil');
  assert.deepEqual(seen.map((x) => String(x['x-crowdsec-appsec-uri'])).filter((x) => /callback/.test(x)), ['/auth/callback']);
  const asked = seen.length, cookie = await signIn(HOME);
  assert.equal((await visit(HOME, '/?evil')).status, 200);
  assert.equal((await visit(BAD, '/?evil', undefined, cookie)).status, 200);
  assert.equal((await visit(BAD, '/api/v1/bans?evil')).status, 401);
  assert.equal(seen.length, asked);
  answer = 401;
  assert.equal((await visit(BAD, '/?evil')).status, 200);
  await check();
  assert.match(view().wall!, /401/);
  assert.equal(problem(), ''); // no alert for something that may pass
});
