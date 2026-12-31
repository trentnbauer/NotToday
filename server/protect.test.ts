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
import { isProbe } from './protect.ts';
import { openSettings, openVault } from './settings.ts';

const OWNER = 'o'.repeat(12), BAD = '203.0.113.66', GOOD = '203.0.113.77', HOME = '192.168.1.5';

async function app(t: TestContext, more: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), env = { APP_PASSWORD: OWNER, TRUST_PROXY: 'true', PROTECTION: 'fail2ban', PROTECTION_DIR: dir, ...more };
  const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'k'.repeat(32))), s = createServer(createHandler({ db, engines: [], settings, started: 0 }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.close(); rmSync(dir, { recursive: true }); });
  const base = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const visit = (from: string, path = '/', body?: unknown, cookie = '') => fetch(base + path, { headers: { 'x-forwarded-for': from, 'content-type': 'application/json', cookie }, ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}) });
  const signIn = async (from: string) => (await visit(from, '/api/login', { password: OWNER })).headers.getSetCookie()[0]?.split(';')[0] ?? '';
  const ban = (address: string, seconds = 3600) => writeFileSync(join(dir, 'bans', address), `${Date.now() / 1000 + seconds} nottonight-auth`);
  return { dir, db, settings, visit, signIn, ban, log: () => readFileSync(join(dir, 'auth.log'), 'utf8').trim().split('\n').filter(Boolean).map((l) => l.replace(/^\d{10} /, '')) };
}

test('wrong sign-ins and probes are logged, but never from home or the never-block list', async (t) => {
  const { visit, log, dir, db } = await app(t);
  assert.ok(existsSync(join(dir, 'config', 'jail.conf')));
  db.prepare("INSERT INTO never VALUES (?, '')").run(GOOD);
  for (const from of [BAD, GOOD, HOME]) { await visit(from, '/api/login', { password: 'wrong' }); await visit(from, '/.env'); await visit(from, '/nothing-here'); }
  await visit(BAD, '/api/login', { password: OWNER });
  assert.deepEqual(log(), [`nottonight_auth ${BAD}`, `nottonight_probe ${BAD}`]);
  assert.deepEqual(['/.git/config', '/wp-login.php', '/index.PHP', '/', '/web/src/main.ts', '/api/state'].map(isProbe), [true, true, true, false, false, false]);
});

test('a banned address is kept out, unless it is signed in, at home or never blocked', async (t) => {
  const { visit, signIn, ban, db, dir } = await app(t), cookie = await signIn(BAD);
  for (const a of [BAD, GOOD, HOME]) ban(a);
  db.prepare("INSERT INTO never VALUES (?, '')").run(GOOD);
  assert.equal((await visit(BAD)).status, 403);
  assert.equal((await visit(BAD, '/api/login', { password: OWNER })).status, 403);
  assert.equal((await visit(BAD, '/healthz')).status, 200);
  assert.equal((await visit(BAD, '/api/v1/bans')).status, 401); // other servers come with their own key
  assert.equal((await visit(BAD, '/', undefined, cookie)).status, 200);
  for (const a of [GOOD, HOME]) assert.equal((await visit(a)).status, 200);
  // Lifting it tells fail2ban too.
  const seen = await (await visit(BAD, '/api/protection', undefined, cookie)).json() as { bans: { address: string }[] };
  assert.ok(seen.bans.some((b) => b.address === BAD));
  assert.equal((await visit(BAD, '/api/protection/lift', { address: BAD }, cookie)).status, 200);
  assert.ok(existsSync(join(dir, 'unban', BAD)));
  assert.equal((await visit(BAD)).status, 200);
  assert.equal((await visit(BAD, '/api/protection/lift', { address: '../../x' }, cookie)).status, 404);
  ban(BAD, -5);
  assert.equal((await visit(BAD)).status, 200);
});

test('PROTECTION_DISABLE is the way back in', async (t) => {
  const { visit, ban } = await app(t, { PROTECTION_DISABLE: 'true', RATE_LIMIT: '1' });
  ban(BAD);
  for (let i = 0; i < 3; i++) assert.equal((await visit(BAD)).status, 200);
});

test('only what its own engine caught counts, unless everyone is asked for', async (t) => {
  const { visit, db, settings } = await app(t, { PROTECTION: 'crowdsec' });
  const add = (source: string, value: string) => db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, 0, ?)').run(source, value, Date.now() + 1e6, Date.now(), 'x', '', '');
  add('nottonight', BAD); add('honeypot', '203.0.113.0/25');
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
