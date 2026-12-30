import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { createHandler } from './app.ts';
import { openDb } from './db.ts';
import { openSettings, openVault } from './settings.ts';
import { createTunnel, runner } from './tunnel.ts';

const OWNER = 'o'.repeat(12), TOKEN = 't'.repeat(20), TEAM = 'team.cloudflareaccess.com';
type Row = Record<string, any>;

/** A pretend Cloudflare account that keeps what it is told, and Access's signing key. */
function cloudflare() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const c = { tunnels: [] as Row[], dns: [] as Row[], apps: [] as Row[], calls: [] as string[], refuse: '', n: 0 };
  const lists: [RegExp, () => Row[]][] = [[/^\/accounts\/\w+\/cfd_tunnel/, () => c.tunnels], [/^\/zones\/z1\/dns_records/, () => c.dns], [/^\/accounts\/\w+\/access\/apps/, () => c.apps]];
  const doFetch = (async (url: string | URL, init: RequestInit = {}) => {
    const u = new URL(String(url)), path = u.pathname.replace('/client/v4', ''), method = init.method ?? 'GET', body = init.body ? JSON.parse(String(init.body)) : undefined;
    if (u.host === TEAM) return Response.json({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'a' }] });
    assert.equal(u.host, 'api.cloudflare.com');
    c.calls.push(`${method} ${path}`);
    const yes = (result: unknown) => Response.json({ success: true, result });
    if (c.refuse && path.includes(c.refuse)) return Response.json({ success: false, errors: [{ message: 'no permission' }] }, { status: 403 });
    if (path === '/zones') return yes(u.searchParams.get('name') === 'example.com' ? [{ id: 'z1', name: 'example.com' }] : []);
    if (path.endsWith('/access/organizations')) return yes({ auth_domain: TEAM });
    if (path.endsWith('/token')) return yes('run-token');
    const [re, get] = lists.find(([r]) => r.test(path))!, id = path.replace(re, '').split('/')[1], list = get(), row = list.find((x) => x.id === id);
    if (path.endsWith('/configurations')) { if (method === 'PUT') row!.config = body.config; return yes({ config: row!.config }); }
    if (method === 'GET') return yes(list.filter((x) => !u.searchParams.get('name') || x.name === u.searchParams.get('name')));
    if (method === 'DELETE') { list.splice(list.indexOf(row!), 1); return yes({}); }
    if (method === 'PUT') return yes(Object.assign(row!, body));
    const made = { id: `id${++c.n}`, aud: `aud${c.n}`, ...body };
    list.push(made);
    return yes(made);
  }) as typeof fetch;
  const part = (x: unknown) => Buffer.from(JSON.stringify(x)).toString('base64url');
  const proof = (claims: Row) => { const b = `${part({ alg: 'RS256', kid: 'a' })}.${part({ iss: `https://${TEAM}`, exp: Date.now() / 1000 + 60, iat: Math.floor(Date.now() / 1000), ...claims })}`; return `${b}.${sign('RSA-SHA256', Buffer.from(b), privateKey).toString('base64url')}`; };
  return Object.assign(c, { doFetch, proof });
}
const ENV = { APP_PASSWORD: OWNER, TUNNEL_ENABLED: 'true', CLOUDFLARE_API_TOKEN: TOKEN, CLOUDFLARE_ACCOUNT_ID: 'a'.repeat(32), APP_HOSTNAME: 'nt.example.com' };
async function app(t: TestContext, env: Record<string, string | undefined> = ENV, cf = cloudflare()) {
  const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'k'.repeat(32))), ran: string[] = [];
  const run = { start: (x: string) => { ran.push(x); }, stop: () => { ran.push(''); }, state: { status: 'off' as const, since: 0, error: '', lines: [] } };
  const tunnel = createTunnel(db, settings, { doFetch: cf.doFetch, run }), s = createServer(createHandler({ db, engines: [], settings, doFetch: cf.doFetch, tunnel }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const call = async (path: string, headers: Record<string, string> = {}, body?: unknown) => {
    const r = await fetch(`http://127.0.0.1:${(s.address() as { port: number }).port}${path}`, { method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined, headers: { 'content-type': 'application/json', ...headers } });
    const text = await r.text();
    return { status: r.status, text, json: text.startsWith('{') ? JSON.parse(text) : null, cookie: r.headers.get('set-cookie') ?? '' };
  };
  const add = (email: string) => db.prepare('INSERT INTO users (email, created) VALUES (?, 0)').run(email);
  return { db, settings, tunnel, cf, ran, call, add };
}

test('sets up the login first, then the address, and again only when something changed', async (t) => {
  const { tunnel, cf, ran, add } = await app(t);
  await tunnel.sync();
  assert.match(tunnel.view().problem, /Nobody could get past/); // an empty list is never sent
  assert.deepEqual([cf.tunnels, cf.dns, cf.apps], [[], [], []]);
  add('ann@example.com');
  await tunnel.sync();
  assert.equal(tunnel.view().problem, '');
  assert.deepEqual(cf.apps.map((a) => [a.domain, a.policies[0].decision, a.policies[0].include]), [['nt.example.com', 'allow', [{ email: { email: 'ann@example.com' } }]], ['nt.example.com/api/v1', 'bypass', [{ everyone: {} }]]]);
  assert.deepEqual(cf.tunnels[0].config.ingress, [{ hostname: 'nt.example.com', service: 'http://127.0.0.1:3000' }, { service: 'http_status:404' }]);
  assert.deepEqual([cf.dns[0].content, cf.dns[0].proxied], [`${cf.tunnels[0].id}.cfargotunnel.com`, true]);
  assert.ok(cf.calls.findLastIndex((x) => /POST .*access\/apps/.test(x)) < cf.calls.findIndex((x) => /POST .*dns_records/.test(x)));
  assert.equal(ran.at(-1), 'run-token');
  const n = cf.calls.length;
  await tunnel.sync(false);
  assert.equal(cf.calls.length, n);
  add('bob@example.com');
  await tunnel.sync(false);
  assert.equal(cf.apps[0].policies[0].include.length, 2);
  assert.deepEqual([cf.apps.length, cf.tunnels.length, cf.dns.length], [2, 1, 1]);
});

test('leaves alone what it did not make', async (t) => {
  for (const [list, row, says] of [['dns', { id: 'x', name: 'nt.example.com', type: 'A', content: '203.0.113.9' }, /didn’t make/], ['apps', { id: 'x', name: 'Mine', domain: 'nt.example.com', aud: 'x' }, /didn’t make/], ['tunnels', { id: 'x', name: 'NotTonight', config: { ingress: [{ hostname: 'other.example.com' }] } }, /serves other addresses/]] as const) {
    const { tunnel, cf, add, ran } = await app(t), before = JSON.stringify(row);
    cf[list].push(row); add('ann@example.com');
    await tunnel.sync();
    assert.match(tunnel.view().problem, says, list);
    assert.equal(JSON.stringify(cf[list][0]), before);
    assert.equal(ran.at(-1), '');
  }
});

test('moves to a new address, and switching Access off takes its applications away', async (t) => {
  const cf = cloudflare(), { APP_HOSTNAME: _, TUNNEL_ENABLED: _on, ...env } = ENV, { settings, tunnel, add } = await app(t, env, cf);
  add('ann@example.com');
  settings.save({ TUNNEL_ENABLED: true, APP_HOSTNAME: 'nt.example.com' }); await tunnel.sync();
  cf.dns.push({ id: 'own', name: 'www.example.com', type: 'A', content: 'x' });
  settings.save({ APP_HOSTNAME: 'new.example.com' }); await tunnel.sync();
  assert.equal(tunnel.view().problem, '');
  assert.deepEqual(cf.dns.map((r) => r.name).sort(), ['new.example.com', 'www.example.com']);
  assert.deepEqual(cf.apps.map((a) => a.domain), ['new.example.com', 'new.example.com/api/v1']);
  settings.save({ TUNNEL_ACCESS: false }); await tunnel.sync();
  assert.deepEqual([cf.apps.length, tunnel.access()], [0, null]);
  cf.refuse = 'access/apps';
  settings.save({ TUNNEL_ACCESS: true }); await tunnel.sync();
  assert.match(tunnel.view().problem, /refused the API token/);
  assert.deepEqual(tunnel.access(), { team: '', aud: '' }); // so nobody gets through until it is there
  settings.save({ TUNNEL_ENABLED: false }); await tunnel.sync();
  assert.equal(tunnel.view().problem, '');
});

test('behind Access: only visits it vouches for, and they are signed in', async (t) => {
  const { tunnel, cf, call, add, settings, db } = await app(t);
  add('ann@example.com');
  await tunnel.sync();
  const far = { 'cf-connecting-ip': '203.0.113.7', 'x-forwarded-proto': 'https' }, aud = cf.apps[0].aud, with_ = (claims: Row) => ({ ...far, 'cf-access-jwt-assertion': cf.proof({ aud, email: 'ann@example.com', ...claims }) });
  for (const path of ['/', '/api/signin', '/api/state', '/web/src/main.ts', '/api/v1x']) assert.equal((await call(path, far)).status, 403, path);
  for (const bad of [{ aud: 'other' }, { exp: 1 }, { iss: 'https://evil.example' }]) assert.equal((await call('/', with_(bad))).status, 403);
  assert.equal((await call('/healthz', far)).status, 200);
  assert.equal((await call('/api/v1/bans', far)).status, 401); // the key is what counts there
  assert.equal((await call('/')).status, 200); // from home, not through the tunnel
  assert.equal((await call('/', with_({}))).status, 200);
  const inn = await call('/api/signin', with_({}));
  assert.equal(inn.json.signedIn, true);
  assert.match(inn.cookie, /; Secure/);
  const state = await call('/api/state', { ...with_({}), cookie: inn.cookie.split(';')[0] });
  assert.deepEqual([state.json.account.email, state.json.me], ['ann@example.com', '203.0.113.7']);
  // Access let them in long ago: not good enough for changes that let someone in.
  const old = (await call('/api/signin', with_({ iat: Math.floor(Date.now() / 1000) - 3600 }))).cookie.split(';')[0];
  assert.equal((await call('/api/people/add', { ...with_({}), cookie: old }, { email: 'eve@example.com' })).status, 403);
  assert.equal((await call('/api/signin', with_({ email: 'eve@example.com' }))).status, 403); // no account here
  assert.ok(!JSON.stringify([db.prepare('SELECT * FROM settings').all(), db.prepare('SELECT * FROM secrets').all(), tunnel.view()]).match(/run-token|t{20}/));
  assert.equal(settings.get('CLOUDFLARE_API_TOKEN'), TOKEN);
});

test('the header that names the visitor is only believed from the tunnel', async (t) => {
  const { call } = await app(t, { APP_PASSWORD: OWNER });
  const cookie = (await call('/api/login', {}, { password: OWNER })).cookie.split(';')[0];
  assert.equal((await call('/api/state', { cookie, 'cf-connecting-ip': '203.0.113.7' })).json.me, '127.0.0.1');
});

test('cloudflared is started again when it stops, and the token stays out of its log', async (t) => {
  const bin = join(mkdtempSync(join(tmpdir(), 'nt-')), 'cloudflared');
  writeFileSync(bin, '#!/bin/sh\necho "using $TUNNEL_TOKEN" >&2\necho "INF Registered tunnel connection connIndex=0" >&2\nsleep 0.3\nexit 3\n');
  chmodSync(bin, 0o755);
  const was = console.log; console.log = () => {};
  t.after(() => { console.log = was; r.stop(); });
  const r = runner(bin, 50), until = async (s: string) => { for (let i = 0; i < 200 && r.state.status !== s; i++) await new Promise((x) => setTimeout(x, 10)); assert.equal(r.state.status, s); };
  r.start(TOKEN);
  await until('connected'); await until('broken'); await until('connected');
  assert.ok(r.state.lines.includes('using …'));
  r.stop();
  assert.equal(r.state.status, 'off');
  const none = runner('/nope', 60_000); none.start('x'); await new Promise((x) => setTimeout(x, 100));
  assert.match(none.state.error, /not installed/); none.stop();
});
