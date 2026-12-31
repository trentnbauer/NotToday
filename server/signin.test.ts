import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, existsSync, writeFileSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { qr } from '../web/src/qr.ts';
import { createHandler } from './app.ts';
import { openDb } from './db.ts';
import { codeAt, codeStep, stepNow } from './factors.ts';
import { openSettings, openVault, secretKeys } from './settings.ts';

const OWNER = 'o'.repeat(12), PASS = 'p'.repeat(14), KEY = 'k'.repeat(32);
type Res = { status: number; json: any; cookie: string; cookies: string[]; location: string | null };

/** The app, and browsers that keep their cookies. */
async function app(t: TestContext, env: Record<string, string> = {}, doFetch: typeof fetch = () => Promise.reject(new Error('no internet in tests')), started = 0) {
  const db = openDb(':memory:'), full = { APP_PASSWORD: OWNER, ...env }, vault = openVault(db, KEY), settings = openSettings(db, full, vault);
  const s = createServer(createHandler({ db, engines: [], settings, doFetch, started }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const host = `127.0.0.1:${(s.address() as { port: number }).port}`, base = `http://${host}`;
  const browser = () => {
    let jar = '';
    return async (path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Res> => {
      const r = await fetch(base + path, { ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), redirect: 'manual', headers: { 'content-type': 'application/json', cookie: jar, ...headers } });
      const cookies = r.headers.getSetCookie();
      for (const c of cookies) { const [k] = c.split('='); jar = [...jar.split('; ').filter((x) => x && !x.startsWith(`${k}=`)), c.split(';')[0]].join('; '); }
      const text = await r.text();
      return { status: r.status, json: text.startsWith('{') ? JSON.parse(text) : null, cookie: jar, cookies, location: r.headers.get('location') };
    };
  };
  const owner = browser();
  if (env.APP_PASSWORD !== '') await owner('/api/login', { password: OWNER });
  /** Someone with an account and a password, signed in. */
  const person = async (email: string) => {
    const { invite } = (await owner('/api/people/add', { email })).json, b = browser();
    assert.equal((await b('/api/login/invite', { invite, password: PASS })).status, 200);
    return b;
  };
  return { db, settings, vault, base, host, browser, owner, person };
}
const ok = (r: Res) => { assert.equal(r.status, 200, JSON.stringify(r.json)); return r.json; };

test('an invitation makes an account with a password, once', async (t) => {
  const { owner, browser, db } = await app(t);
  const { invite } = ok(await owner('/api/people/add', { email: 'Ann@Example.com', name: 'Ann' })), b = browser();
  assert.equal((await b('/api/login/invite', { invite, password: 'short' })).status, 400);
  ok(await b('/api/login/invite', { invite, password: PASS }));
  assert.equal((await b('/api/state')).json.account.email, 'ann@example.com');
  assert.equal((await browser()('/api/login/invite', { invite, password: PASS })).status, 403);
  ok(await browser()('/api/login', { email: 'ANN@example.com', password: PASS }));
  for (const [email, password] of [['ann@example.com', OWNER], ['bob@example.com', PASS], ['', PASS], ['ann@example.com', '']]) assert.equal((await browser()('/api/login', { email, password })).status, 403);
  assert.doesNotMatch(JSON.stringify(db.prepare('SELECT * FROM users').all()), new RegExp(PASS));
  assert.equal((await owner('/api/people/add', { email: 'ann@example.com' })).status, 409);
  const who = (await owner('/api/state')).json;
  assert.ok(!JSON.stringify(who).includes('hash'));
  // Taking the account away ends its sessions, and nobody removes themselves.
  assert.equal((await b('/api/people/remove', { id: who.people[0].id })).status, 409);
  ok(await owner('/api/people/remove', { id: who.people[0].id }));
  assert.equal((await b('/api/state')).status, 401);
});

test('an authenticator app: set up, asked for, no code twice, recovery codes once', async (t) => {
  const { person, browser, db, vault } = await app(t), b = await person('ann@example.com');
  const { secret, uri } = ok(await b('/api/me/totp/start', {}));
  assert.match(uri, /^otpauth:\/\/totp\/NotToday:ann%40example\.com\?secret=/);
  assert.equal((await b('/api/me/totp/confirm', { code: '000000' === codeAt(secret, stepNow()) ? '111111' : '000000' })).status, 400);
  const used = codeAt(secret, stepNow()), { codes } = ok(await b('/api/me/totp/confirm', { code: used }));
  assert.equal(codes.length, 8);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM secrets').all()).includes(secret));
  assert.equal(vault.get('totp:1'), secret);
  const c = browser(), first = ok(await c('/api/login', { email: 'ann@example.com', password: PASS }));
  assert.deepEqual([first.code, first.passkey], [true, false]);
  assert.equal((await c('/api/state')).status, 401); // the password alone isn't enough
  assert.equal((await c('/api/login/code', { ticket: first.ticket, code: used })).status, 403); // used already
  ok(await c('/api/login/code', { ticket: first.ticket, code: codeAt(secret, stepNow() + 1) }));
  ok(await c('/api/state'));
  assert.equal((await c('/api/login/code', { ticket: first.ticket, code: codes[0] })).status, 403); // the ticket is used up
  const again = ok(await c('/api/login', { email: 'ann@example.com', password: PASS }));
  ok(await c('/api/login/code', { ticket: again.ticket, code: codes[0].toLowerCase() }));
  const third = ok(await c('/api/login', { email: 'ann@example.com', password: PASS }));
  assert.equal((await c('/api/login/code', { ticket: third.ticket, code: codes[0] })).status, 403);
  for (let i = 0; i < 9; i++) await c('/api/login/code', { ticket: third.ticket, code: 'nope' });
  assert.equal((await c('/api/login/code', { ticket: third.ticket, code: codes[1] })).status, 429);
});

test('authenticator codes match the published examples', () => {
  const secret = ['GEZDGNBV', 'GY3TQOJQ'].join('').repeat(2); // the RFC's own example key, "12345678901234567890"
  assert.equal(codeAt(secret, Math.floor(59 / 30)), '287082');
  assert.equal(codeAt(secret, Math.floor(1111111109 / 30)), '081804');
  assert.equal(codeStep(secret, '287 082', 0, 59_000 + 30_000), 1);
  assert.equal(codeStep(secret, '287082', 1, 59_000), null);
  assert.equal(codeStep(secret, '287082', 0, 59_000 + 90_000), null);
});

/** A passkey made in software. */
function device(host: string) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }), id = randomBytes(16), sha = (x: string | Buffer) => createHash('sha256').update(x).digest();
  let counter = 0;
  const data = (flags: number, more = Buffer.alloc(0), site = host.split(':')[0]) => { const n = Buffer.alloc(4); n.writeUInt32BE(++counter); return Buffer.concat([sha(site), Buffer.from([flags]), n, more]); };
  const client = (type: string, challenge: string, origin = `http://${host}`) => Buffer.from(JSON.stringify({ type, challenge, origin }));
  const b = (x: Buffer) => x.toString('base64url');
  return {
    make: (challenge: string) => ({ id: b(id), clientDataJSON: b(client('webauthn.create', challenge)), authenticatorData: b(data(0x45, Buffer.concat([Buffer.alloc(16), Buffer.from([0, id.length]), id]))), publicKey: b(publicKey.export({ type: 'spki', format: 'der' })), name: 'Test' }),
    use(challenge: string, o: { origin?: string; flags?: number; site?: string } = {}) { const c = client('webauthn.get', challenge, o.origin), d = data(o.flags ?? 5, undefined, o.site); return { id: b(id), clientDataJSON: b(c), authenticatorData: b(d), signature: b(sign('sha256', Buffer.concat([d, sha(c)]), privateKey)) }; },
  };
}

test('a passkey signs in by itself, and only an honest one', async (t) => {
  const { person, browser, host } = await app(t), b = await person('ann@example.com'), d = device(host);
  const { challenge } = ok(await b('/api/me/passkeys/start', {})), made = d.make(challenge);
  ok(await b('/api/me/passkeys/add', made));
  assert.equal((await b('/api/me/passkeys/add', made)).status, 400); // the question is used up
  const ask = async (body = {}) => ok(await browser()('/api/login/passkey/start', body)).challenge as string;
  for (const o of [{ origin: 'https://evil.example' }, { flags: 1 }, { site: 'evil.example' }]) assert.equal((await browser()('/api/login/passkey', d.use(await ask(), o))).status, 403);
  assert.equal((await browser()('/api/login/passkey', d.use('made-up'))).status, 403);
  assert.equal((await browser()('/api/login/passkey', { ...d.use(await ask()), signature: 'AAAA' })).status, 403);
  const c = browser(), good = d.use(await ask());
  ok(await c('/api/login/passkey', good));
  assert.equal((await c('/api/login/passkey', good)).status, 403);
  assert.equal(ok(await c('/api/state')).account.passkeys[0].name, 'Test');
  const first = ok(await browser()('/api/login', { email: 'ann@example.com', password: PASS }));
  assert.deepEqual([first.code, first.passkey], [false, true]);
  ok(await browser()('/api/login/passkey', d.use(await ask({ ticket: first.ticket }))));
});

test('requiring a second step: only by someone who has one, and then for everyone', async (t) => {
  const { person, owner, browser, settings } = await app(t), ann = await person('ann@example.com'), bob = await person('bob@example.com');
  for (const b of [owner, ann]) assert.equal((await b('/api/settings', { AUTH_2FA: 'required' })).status, 409);
  const { secret } = ok(await ann('/api/me/totp/start', {}));
  ok(await ann('/api/me/totp/confirm', { code: codeAt(secret, stepNow()) }));
  ok(await ann('/api/settings', { AUTH_2FA: 'required' }));
  assert.equal(settings.get('AUTH_2FA'), 'required');
  assert.equal((await owner('/api/state')).status, 401); // one shared password has no second step
  assert.equal((await browser()('/api/login', { password: OWNER })).status, 403);
  const state = ok(await bob('/api/state'));
  assert.deepEqual([state.account.mustEnrol, state.bans, state.people], [true, undefined, undefined]);
  assert.equal((await bob('/api/people/add', { email: 'eve@example.com' })).status, 403);
  const { secret: s2 } = ok(await bob('/api/me/totp/start', {}));
  ok(await bob('/api/me/totp/confirm', { code: codeAt(s2, stepNow()) }));
  assert.ok(ok(await bob('/api/state')).bans);
  assert.equal((await ann('/api/me/totp/off', {})).status, 409);
  ok(await ann('/api/people/reset', { id: 2 }));
  assert.equal((await bob('/api/state')).status, 401);
});

test('letting people in needs a recent sign-in', async (t) => {
  const { owner, db } = await app(t);
  db.prepare('UPDATE sessions SET at = at - 16 * 60000').run();
  for (const path of ['/api/people/add', '/api/settings', '/api/me/totp/start']) assert.ok([403, 409].includes((await owner(path, { email: 'eve@example.com' })).status), path);
  assert.equal(db.prepare('SELECT count(*) AS n FROM users').get()!.n, 0);
  ok(await owner('/api/state'));
  db.prepare('UPDATE sessions SET until = 0').run();
  assert.equal((await owner('/api/state')).status, 401);
});

/** A pretend OpenID Connect provider. */
function provider() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 }), p = { issuer: 'https://id.example', claims: {} as Record<string, unknown>, nonce: '', alg: 'RS256', asked: null as URLSearchParams | null };
  const part = (x: unknown) => Buffer.from(JSON.stringify(x)).toString('base64url');
  const doFetch = (async (url: string | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith('/.well-known/openid-configuration')) return Response.json({ issuer: p.issuer, authorization_endpoint: `${p.issuer}/auth`, token_endpoint: `${p.issuer}/token`, jwks_uri: `${p.issuer}/keys` });
    if (u === `${p.issuer}/keys`) return Response.json({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'a', use: 'sig' }] });
    if (u === `${p.issuer}/token`) {
      p.asked = init!.body as URLSearchParams;
      const body = `${part({ alg: p.alg, kid: 'a' })}.${part({ iss: p.issuer, aud: 'client', exp: Date.now() / 1000 + 60, nonce: p.nonce, email: 'ann@example.com', email_verified: true, name: 'Ann', ...p.claims })}`;
      return Response.json({ access_token: 'x', id_token: `${body}.${sign('RSA-SHA256', Buffer.from(body), privateKey).toString('base64url')}` });
    }
    throw new Error(`not expected: ${u}`);
  }) as typeof fetch;
  return Object.assign(p, { doFetch });
}

test('signing in with a provider', async (t) => {
  const p = provider();
  const { owner, browser, settings, base } = await app(t, { AUTH_1_TYPE: 'oidc', AUTH_1_ISSUER: p.issuer, AUTH_1_CLIENT_ID: 'client', AUTH_1_CLIENT_SECRET: PASS, AUTH_2_TYPE: 'microsoft', AUTH_2_ISSUER: 'https://login.microsoftonline.com/common/v2.0', AUTH_2_CLIENT_ID: 'x', AUTH_2_CLIENT_SECRET: PASS }, p.doFetch);
  assert.deepEqual(ok(await browser()('/api/signin')).providers, [{ n: 1, name: 'SSO' }, { n: 2, name: 'Microsoft' }]);
  const go = async (claims = {}, o: { nonce?: string; other?: boolean } = {}) => {
    const b = browser(), to = new URL((await b('/auth/start?p=1')).location!), q = to.searchParams;
    assert.equal(q.get('redirect_uri'), `${base}/auth/callback`);
    Object.assign(p, { claims, nonce: o.nonce ?? q.get('nonce') });
    const back = await (o.other ? browser() : b)(`/auth/callback?code=c&state=${q.get('state')}`);
    if (!o.other && !o.nonce) assert.equal(createHash('sha256').update(p.asked!.get('code_verifier')!).digest('base64url'), q.get('code_challenge'));
    return { b, to: back.location!, why: back.location === '/#error=' ? ok(await b('/api/signin')).failed : '' };
  };
  const no = await go();
  assert.match(no.why, /ann@example\.com has no account here/);
  assert.equal(ok(await no.b('/api/signin')).failed, ''); // said once
  ok(await owner('/api/people/add', { email: 'ann@example.com' }));
  const good = await go();
  assert.equal(good.to, '/');
  assert.equal(ok(await good.b('/api/state')).account.email, 'ann@example.com');
  for (const bad of [await go({ aud: 'other' }), await go({ exp: 1 }), await go({ iss: 'https://evil.example' }), await go({}, { nonce: 'other' }), await go({ email_verified: false }), await go({}, { other: true })]) { assert.match(bad.to, /^\/#error=/); assert.equal((await bad.b('/api/state')).status, 401); }
  p.alg = 'none'; assert.match((await go()).to, /^\/#error=/); p.alg = 'RS256';
  assert.match((await go({ email: 'bob@friends.example' })).why, /no account/);
  settings.save({ ACCESS_EMAILS: '@friends.example' });
  assert.equal((await go({ email: 'bob@friends.example' })).to, '/');
  assert.match((await go({ email: 'bob@notfriends.example' })).why, /no account/);
  const shared = browser();
  await shared('/auth/start?p=2');
  assert.match(ok(await shared('/api/signin')).failed, /common/);
  // A provider is only the first step for someone who has a second one.
  const { secret } = ok(await good.b('/api/me/totp/start', {}));
  ok(await good.b('/api/me/totp/confirm', { code: codeAt(secret, stepNow()) }));
  assert.match((await go()).to, /^\/#second=[\w-]+\.10$/);
});

test('Turnstile: asks Cloudflare, never locks anyone out by itself', async (t) => {
  let answer: () => Promise<Response> = async () => Response.json({ success: false });
  const env = { TURNSTILE_SITE_KEY: 'site', TURNSTILE_SECRET_KEY: PASS }, ask = (() => answer()) as typeof fetch;
  const on = await app(t, env, ask), login = (a: typeof on) => a.browser()('/api/login', { password: OWNER, turnstile: 'x' });
  assert.equal(ok(await on.browser()('/api/signin')).turnstile, 'site');
  assert.equal((await login(on)).status, 403);
  answer = async () => Response.json({ success: true }); ok(await login(on));
  answer = async () => { throw new Error('down'); }; ok(await login(on));
  answer = async () => Response.json({ success: false });
  ok(await login(await app(t, env, ask, Date.now()))); // just started
  ok(await login(await app(t, { ...env, TURNSTILE_DISABLE: 'true' }, ask)));
});

test('the ways back in: AUTH_DISABLE and the emergency code', async (t) => {
  const open = await app(t, { AUTH_DISABLE: 'true', APP_PASSWORD: '' });
  assert.equal(ok(await open.browser()('/api/state')).account.open, true);
  assert.equal((await open.browser()('/api/env/allow', { on: true })).status, 403); // whoever drops by doesn't get the secrets
  assert.equal((await open.browser()('/api/env/file', {})).status, 403);
  const lines: string[] = [], was = console.log;
  console.log = (x: string) => { lines.push(x); };
  let a;
  try { a = await app(t, { EMERGENCY_LOGIN: 'true', APP_PASSWORD: '' }); } finally { console.log = was; }
  const code = /: ([\w-]{43})$/.exec(lines.find((l) => l.startsWith('EMERGENCY'))!)![1], b = a.browser();
  ok(await b('/api/login', { password: code }));
  ok(await b('/api/people/add', { email: 'ann@example.com' }));
  assert.equal((await a.browser()('/api/login', { password: code })).status, 403);
});

test('a new APP_PASSWORD signs out whoever used the old one, and nobody else', async (t) => {
  const { db, vault, settings, person } = await app(t);
  await person('ann@example.com');
  const left = () => (db.prepare('SELECT user FROM sessions ORDER BY user').all() as { user: number }[]).map((x) => x.user);
  const restart = (password: string) => createHandler({ db, engines: [], settings: openSettings(db, { ...settings.env, APP_PASSWORD: password }, vault) });
  assert.deepEqual(left(), [0, 1]);
  restart(OWNER);
  assert.deepEqual(left(), [0, 1]);
  restart('n'.repeat(12));
  assert.deepEqual(left(), [1]);
});

test('settings: the environment wins, secrets are never shown, wrong values are refused', async (t) => {
  const { owner, db, settings } = await app(t, { SESSION_DAYS: '3' });
  assert.equal(settings.get('SESSION_DAYS'), '3');
  assert.equal((await owner('/api/settings', { SESSION_DAYS: '9' })).status, 409);
  for (const bad of [{ AUTH_1_TYPE: 'nope' }, { NOPE: '1' }, { ACCESS_EMAILS: 'not an email' }, { AUTH_1_ISSUER: 'http://id.example' }, { AUTH_1_NAME: 'a\nb' }, { AUTH_1_NAME: 'fine', AUTH_1_TYPE: 'nope' }]) assert.equal((await owner('/api/settings', bad)).status, 400, JSON.stringify(bad));
  assert.equal(settings.get('AUTH_1_NAME'), ''); // all or nothing
  ok(await owner('/api/settings', { TURNSTILE_SECRET_KEY: PASS, ACCESS_EMAILS: 'A@example.com, @b.example' }));
  assert.equal(settings.get('TURNSTILE_SECRET_KEY'), PASS);
  assert.deepEqual(settings.list('ACCESS_EMAILS'), ['a@example.com', '@b.example']);
  const all = JSON.stringify([ok(await owner('/api/state')), db.prepare('SELECT * FROM secrets').all(), db.prepare('SELECT * FROM settings').all(), db.prepare('SELECT * FROM history').all()]);
  assert.ok(!all.includes(PASS));
});

test('changing APP_SECRET_KEY: secrets move to the new key, or are reported', () => {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), db = openDb(':memory:');
  const first = secretKeys({}, dir);
  openVault(db, first.key).set('a', PASS);
  const next = secretKeys({ APP_SECRET_KEY: KEY }, dir), moved = openVault(db, next.key, next.old, next.done);
  assert.equal(moved.get('a'), PASS);
  assert.equal(existsSync(join(dir, 'secret.key')), false);
  const lost = openVault(db, 'z'.repeat(32));
  assert.deepEqual([lost.get('a'), [...lost.unreadable]], ['', ['a']]);
  assert.equal(openVault(db, 'z'.repeat(32), [KEY]).get('a'), PASS); // it was kept, so the old key still helps
  writeFileSync(join(dir, 'secret.key'), 'file');
  assert.equal(secretKeys({}, dir).key, 'file');
  assert.throws(() => secretKeys({ APP_SECRET_KEY: 'short' }, dir), /32 characters/);
});

test('no route breaks on nonsense', async (t) => {
  const { owner, browser, db } = await app(t);
  const routes = [...new Set([...readFileSync(new URL('app.ts', import.meta.url), 'utf8').matchAll(/'POST (\/api\/[\w/-]+)'/g)].map((m) => m[1]))];
  assert.ok(routes.length > 30);
  const junk: object[] = [{}, { id: null }, { id: {}, b: [] }, { id: -1, target: 7, name: {}, email: [], password: {}, code: 1, ticket: {}, server: '1', source: [], url: 5, typed: {}, hours: 'x', clientDataJSON: '!!', authenticatorData: 'AA', invite: {} }, { email: 'x'.repeat(5000), __proto__: 1, constructor: 1, SESSION_DAYS: {}, AUTH_1_TYPE: [] }];
  const was = console.error, errors: unknown[] = [];
  console.error = (e) => { errors.push(e); };
  try {
    for (const path of routes) for (const body of junk) for (const b of [owner, browser()]) { db.prepare("DELETE FROM sessions WHERE user <> 0").run(); const r = await b(path, body); assert.ok(r.status < 500, `${path} ${JSON.stringify(body).slice(0, 80)} ${r.status}`); if (path === '/api/logout') await owner('/api/login', { password: OWNER }, { 'x-test': '1' }); }
  } finally { console.error = was; }
  assert.deepEqual(errors, []);
});

test('the QR code is the one a reader was checked with', () => {
  const print = (s: string) => createHash('sha256').update(qr(s)!.map((r) => r.map(Number).join('')).join('\n')).digest('hex').slice(0, 16);
  assert.deepEqual([print('hello'), print('x'.repeat(130)), print('y'.repeat(260))], ['d9425dfc02fbbe47', '37acbc27edb36650', 'cf78a345bda09ab5']);
  assert.equal(qr('x'.repeat(272)), null);
});
