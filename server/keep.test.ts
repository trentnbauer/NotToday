// What keeps the settings and data safe: the env file, backups, email, and running under a path.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { type AddressInfo, createServer as tcp, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { createSecureContext, TLSSocket } from 'node:tls';
import { gunzipSync, gzipSync } from 'node:zlib';
import { tx } from '../lib/i18n.ts';
import { createHandler } from './app.ts';
import { createBackups } from './backups.ts';
import { createHoneypot } from './honeypot-live.ts';
import { openDb } from './db.ts';
import { envLine } from '../lib/envline.ts';
import { alertMail, createMail } from './mail.ts';
import { createReleases } from './releases.ts';
import { basePath, openSettings, openVault } from './settings.ts';

const OWNER = 'o'.repeat(12), KEY = 'k'.repeat(32), HIDDEN = 's'.repeat(20);

async function app(t: TestContext, env: Record<string, string> = {}, doFetch: typeof fetch = () => Promise.reject(new Error('no internet in tests'))) {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), db = openDb(':memory:'), vault = openVault(db, KEY), settings = openSettings(db, { APP_PASSWORD: OWNER, DATA_DIR: dir, ...env }, vault), backups = createBackups(db, settings, join(dir, 'backups')), honeypot = createHoneypot(db, settings, { ssh: 'false' });
  const s = createServer(createHandler({ db, engines: [], settings, doFetch, started: 0, backups, honeypot }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { honeypot.stop(); s.close(); rmSync(dir, { recursive: true }); });
  const root = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  let cookie = '';
  const call = async (path: string, body?: unknown) => {
    const r = await fetch(root + path, { ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), redirect: 'manual', headers: { 'content-type': 'application/json', cookie } });
    for (const c of r.headers.getSetCookie()) cookie = c.split(';')[0];
    const raw = Buffer.from(await r.arrayBuffer()), text = raw.toString();
    return { status: r.status, raw, text, json: /^[[{]/.test(text) ? JSON.parse(text) : null, headers: r.headers };
  };
  await call(`${basePath(env.BASE_URL)}/api/login`, { password: OWNER });
  return { db, vault, settings, backups, dir: join(dir, 'backups'), root, call };
}

test('the env file is off, goes out once, and holds what runs', async (t) => {
  const { call, db, settings } = await app(t, { AUTH_2FA: 'optional', CONFIG_INSTANCES_0_LAPI_URL: 'http://192.0.2.1:8080', APP_SECRET_KEY: KEY });
  settings.save({ SESSION_DAYS: '30', SMTP_PASSWORD: HIDDEN, SMTP_FROM_NAME: "It's $5", CLOUDFLARE_ACCOUNT_ID: 'a'.repeat(32) });
  db.prepare("INSERT INTO settings VALUES ('state:tunnel', '{}')").run();
  const seen = await call('/api/env');
  assert.ok(!seen.text.includes(HIDDEN) && !seen.text.includes(OWNER) && !seen.text.includes(KEY));
  const status = Object.fromEntries(seen.json.rows.map((r: { name: string; status: string }) => [r.name, r.status]));
  assert.deepEqual([status.SESSION_DAYS, status.AUTH_2FA, status.SMTP_PASSWORD, status.CLOUDFLARE_ACCOUNT_ID, status.CONFIG_INSTANCES_0_LAPI_URL], ['app', 'env', 'app', undefined, 'env']);
  assert.equal((await call('/api/env/file', {})).status, 403);
  // Allowing it takes a sign-in from the last five minutes.
  db.prepare('UPDATE sessions SET at = at - 360000').run();
  assert.equal((await call('/api/env/allow', { on: true })).status, 403);
  db.prepare('UPDATE sessions SET at = at + 360000').run();
  assert.equal((await call('/api/env/allow', { on: true })).status, 200);
  const { text } = (await call('/api/env/file', {})).json;
  for (const line of ['ALLOW_ENV_EXPORT=false', 'SESSION_DAYS=30', `SMTP_PASSWORD=${HIDDEN}`, 'CONFIG_INSTANCES_0_LAPI_URL=http://192.0.2.1:8080', `APP_PASSWORD=${OWNER}`, `SMTP_FROM_NAME="It's $$5"`]) assert.ok(text.split('\n').includes(line), line);
  assert.doesNotMatch(text, /^APP_SECRET_KEY|state:|CLOUDFLARE/m);
  assert.equal((await call('/api/env/file', {})).status, 403);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM history').all()).includes(HIDDEN));
});

test('ALLOW_ENV_EXPORT=false locks the env file, and a value that differs is reported', async (t) => {
  const { call, db } = await app(t, { ALLOW_ENV_EXPORT: 'false', SESSION_DAYS: '7' });
  db.prepare("INSERT INTO settings VALUES ('SESSION_DAYS', '30')").run();
  assert.equal((await call('/api/env/allow', { on: true })).status, 409);
  const { allowed, rows } = (await call('/api/env')).json;
  assert.equal(allowed, false);
  assert.equal(rows.find((r: { name: string }) => r.name === 'SESSION_DAYS').status, 'differs');
});

test('values are quoted so Docker Compose reads them back the same', () => {
  assert.equal(envLine('A', 'plain-1.2/x'), 'A=plain-1.2/x');
  assert.equal(envLine('A', 'a b#c$d'), "A='a b#c$d'");
  assert.equal(envLine('A', `it's "$x" \\`), String.raw`A="it's \"$$x\" \\"`);
});

test('a backup holds no secrets, and restoring it brings the rest back', async (t) => {
  const { call, db, vault, settings, dir } = await app(t);
  const add = async (email: string) => (await call('/api/people/add', { email })).json;
  await add('ann@example.com');
  db.prepare("UPDATE users SET hash = 'ann-hash'").run();
  settings.save({ SESSION_DAYS: '30', SMTP_PASSWORD: HIDDEN });
  await call('/api/never/add', { target: '203.0.113.7', note: 'office' });
  const { name } = (await call('/api/backups/make', {})).json, got = await call(`/api/backups/file?name=${name}`);
  assert.deepEqual(got.raw, readFileSync(join(dir, name)));
  const plain = gunzipSync(got.raw).toString('latin1');
  assert.ok(plain.includes('ann@example.com') && !plain.includes('ann-hash') && !plain.includes((db.prepare("SELECT value FROM secrets WHERE name = 'SMTP_PASSWORD'").get() as { value: string }).value) && !plain.includes((db.prepare('SELECT * FROM sessions').get() as { id: string }).id));
  assert.deepEqual(readdirSync(dir), [name]); // nothing left behind

  // Then things change.
  await call('/api/never/remove', { target: '203.0.113.7' });
  await add('bob@example.com');
  db.prepare("UPDATE users SET hash = 'new-hash', totp = 1 WHERE id = 1").run();
  settings.save({ SESSION_DAYS: '5' });
  db.prepare("INSERT INTO settings VALUES ('state:tunnel', 'now')").run();
  assert.equal((await call('/api/backups/restore', { name })).status, 200);
  assert.deepEqual((db.prepare('SELECT target FROM never').all() as { target: string }[]).map((x) => x.target), ['203.0.113.7']);
  assert.deepEqual({ ...db.prepare('SELECT email, hash, totp FROM users').get() }, { email: 'ann@example.com', hash: 'new-hash', totp: 0 });
  assert.deepEqual([settings.get('SESSION_DAYS'), vault.get('SMTP_PASSWORD'), (db.prepare("SELECT value FROM settings WHERE name = 'state:tunnel'").get() as { value: string }).value], ['30', HIDDEN, 'now']);
  assert.equal((await call('/api/state')).status, 401); // everyone signs in again
  assert.equal(readdirSync(dir).filter((f) => f.includes('before-restore')).length, 1);
});

test('restoring never brings back a way to sign in that was taken away since', async (t) => {
  const { call, db, vault, backups } = await app(t);
  for (const email of ['ann@example.com', 'bob@example.com', 'eve@example.com']) assert.equal((await call('/api/people/add', { email })).status, 200);
  const key = (id: string, user: number) => db.prepare("INSERT INTO passkeys VALUES (?, ?, '', 0, '', 0)").run(id, user);
  key('stolen', 1); key('eves', 3);
  const name = await backups.make('manual');
  // Ann swaps her passkey for a new one, Bob adds an authenticator app and changes his email, and Eve has to go.
  db.exec("DELETE FROM passkeys WHERE id = 'stolen'"); key('new', 1);
  db.exec("UPDATE users SET totp = 1, step = 9, codes = '[1]', hash = 'bobs', email = 'bob@example.org' WHERE id = 2"); vault.set('totp:2', HIDDEN);
  assert.equal((await call('/api/people/remove', { id: 3 })).status, 200);
  assert.equal((await call('/api/people/add', { email: 'new@example.com' })).status, 200); key('gone', 4);
  assert.equal((await call('/api/backups/restore', { name })).status, 200);
  assert.deepEqual((db.prepare('SELECT id FROM passkeys').all() as { id: string }[]).map((x) => x.id), ['new']);
  assert.deepEqual({ ...db.prepare('SELECT totp, step, codes, hash FROM users WHERE id = 2').get() }, { totp: 1, step: 9, codes: '[1]', hash: 'bobs' });
  assert.equal(vault.get('totp:2'), HIDDEN);

  // On a new server there is nobody yet, so passkeys come from the backup.
  db.exec('DELETE FROM users; DELETE FROM passkeys');
  assert.equal((await call('/api/login', { password: OWNER })).status, 200);
  assert.equal((await call('/api/backups/restore', { name })).status, 200);
  assert.deepEqual((db.prepare('SELECT id FROM passkeys ORDER BY id').all() as { id: string }[]).map((x) => x.id), ['eves', 'stolen']);
});

test('a restored honeypot is connected to at once', async (t) => {
  const { call, db, settings, backups } = await app(t), status = async () => (await call('/api/state')).json.honeypot.status;
  settings.save({ HONEYPOT_SSH: 'root@192.0.2.10' });
  const name = await backups.make('manual');
  db.exec("DELETE FROM settings WHERE name = 'HONEYPOT_SSH'"); // as on a new server
  assert.equal(await status(), 'off');
  assert.equal((await call('/api/backups/restore', { name })).status, 200);
  await call('/api/login', { password: OWNER });
  assert.notEqual(await status(), 'off');
});

test('a backup that is damaged or named oddly changes nothing', async (t) => {
  const { call, db, dir, backups } = await app(t);
  await backups.make('manual');
  await call('/api/never/add', { target: '203.0.113.7', note: '' });
  for (const [n, data] of [['01', 'not gzip'], ['02', gzipSync('not a database')], ['03', gzipSync(Buffer.alloc(0))]] as const) {
    const name = `nottoday-2026-01-${n}T000000-manual.db.gz`;
    writeFileSync(join(dir, name), data);
    assert.equal((await call('/api/backups/restore', { name })).status, 400, n);
  }
  // One that this user may not read, such as a file that was copied in as root. A folder can't be read by anyone.
  mkdirSync(join(dir, 'nottoday-2026-01-04T000000-manual.db.gz'));
  assert.match((await call('/api/backups/restore', { name: 'nottoday-2026-01-04T000000-manual.db.gz' })).json.error, /can’t read/);
  for (const name of ['../../etc/passwd', '', null, 'nottoday-2026-01-09T000000-manual.db.gz']) assert.equal((await call('/api/backups/restore', { name })).status, 404);
  assert.equal((await call(`/api/backups/file?name=${encodeURIComponent('../secret.key')}`)).status, 404);
  assert.equal(db.prepare('SELECT * FROM never').all().length, 1);
  assert.equal((await call('/api/state')).status, 200);
});

test('backups run on schedule, old ones go, and a failure is reported instead of thrown', async (t) => {
  const { backups, settings, dir } = await app(t);
  settings.save({ BACKUP_KEEP: '2' });
  await backups.tick();
  await backups.tick();
  assert.equal(backups.list().length, 1);
  for (const d of ['01', '02', '03']) writeFileSync(join(dir, `nottoday-2026-01-${d}T000000-daily.db.gz`), '');
  await backups.make('daily');
  assert.equal(backups.list().length, 2);
  assert.ok(!backups.list().some((b) => /2026-01-0[12]/.test(b.name)));
  settings.save({ BACKUP_EVERY: 'off' });
  const before = backups.list();
  await backups.tick(Date.now() + 9e8);
  assert.deepEqual(backups.list(), before);
  const blocked = createBackups((await app(t)).db, settings, join(dir, backups.list()[0].name, 'under-a-file'));
  settings.save({ BACKUP_EVERY: 'daily' });
  await blocked.tick();
  assert.notEqual(blocked.view().problem, '');
});

/** A mail server that keeps what it is sent. With `cert` it offers STARTTLS. */
async function mailServer(t: TestContext, cert?: { key: string; cert: string }) {
  const got: { line: string; safe: boolean }[] = [], open = new Set<Socket>();
  const s = tcp((raw) => {
    open.add(raw);
    let sock: Socket = raw, safe = false, data = false, rest = '';
    const say = (x: string) => sock.write(`${x}\r\n`);
    const read = (d: Buffer) => {
      rest += d;
      for (let i; (i = rest.indexOf('\r\n')) >= 0;) {
        const line = rest.slice(0, i); rest = rest.slice(i + 2);
        got.push({ line, safe });
        if (data) { if (line === '.') { data = false; say('250 queued'); } continue; }
        if (line.startsWith('EHLO')) say(cert && !safe ? '250-hello\r\n250 STARTTLS' : '250-hello\r\n250 AUTH PLAIN LOGIN');
        else if (line === 'STARTTLS') { say('220 go'); raw.off('data', read); sock = new TLSSocket(raw, { isServer: true, secureContext: createSecureContext(cert!) }); safe = true; sock.on('data', read).on('error', () => {}); }
        else if (line.startsWith('AUTH')) say('235 ok');
        else if (line === 'DATA') { data = true; say('354 go'); }
        else if (line.includes('nobody@')) say('550 no such person');
        else say('250 ok');
      }
    };
    raw.on('data', read).on('error', () => {});
    say('220 hello');
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { for (const x of open) x.destroy(); s.close(); });
  return { got, port: String((s.address() as AddressInfo).port) };
}
const mailSettings = (port: string, more = {}) => { const db = openDb(':memory:'), settings = openSettings(db, {}, openVault(db, KEY)); settings.save({ SMTP_HOST: '127.0.0.1', SMTP_PORT: port, SMTP_FROM: 'app@example.com', ...more }); return { db, settings }; };

test('email: the login only goes over encryption, and the text arrives whole', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), at = (f: string) => join(dir, f);
  t.after(() => rmSync(dir, { recursive: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', at('k'), '-out', at('c'), '-days', '1', '-subj', '/CN=127.0.0.1'], { stdio: 'ignore' });
  const login = { SMTP_USER: 'app', SMTP_PASSWORD: HIDDEN }, text = `Über „alles“\n.\n${'long '.repeat(100)}`;
  const safe = await mailServer(t, { key: readFileSync(at('k'), 'utf8'), cert: readFileSync(at('c'), 'utf8') }), a = mailSettings(safe.port, login);
  await createMail(a.settings, { verify: false }).send('ann@example.com', 'Grüße\r\nBcc: x@example.com', text);
  assert.ok(safe.got.find((x) => x.line.startsWith('AUTH PLAIN'))?.safe);
  // A certificate nobody vouches for is refused.
  await assert.rejects(createMail(a.settings).send('ann@example.com', 'x', 'x'));

  const bare = await mailServer(t), b = mailSettings(bare.port, login);
  await assert.rejects(createMail(b.settings).send('ann@example.com', 'x', 'x'), /unencrypted connection/);
  assert.ok(!bare.got.some((x) => x.line.startsWith('AUTH')));
  const c = createMail(mailSettings(bare.port).settings);
  await c.send('ann@example.com', 'Grüße\r\nBcc: x@example.com', text);
  const plainLines = bare.got.map((x) => x.line);
  assert.ok(!plainLines.some((line) => line.startsWith('Bcc')));
  const transfer = plainLines.indexOf('Content-Transfer-Encoding: base64');
  assert.notEqual(transfer, -1);
  assert.equal(plainLines.slice(transfer + 2, plainLines.lastIndexOf('.')).join(''), Buffer.from(text.replaceAll('\n', '\r\n'), 'utf8').toString('base64'));
  await assert.rejects(c.send('nobody@example.com', 'x', 'x'), /no such person/);
  await assert.rejects(createMail(mailSettings('1').settings).send('ann@example.com', 'x', 'x'));
});

test('an alert reaches everyone on the list, and a broken mail server is only logged', async (t) => {
  const m = await mailServer(t), { db, settings } = mailSettings(m.port, { ALERT_EMAILS: 'ann@example.com, nobody@example.com' });
  await alertMail(db, settings, createMail(settings), [tx('{engine} has stopped answering', { engine: 'Wings' })]);
  assert.ok(m.got.some((x) => x.line === 'Subject: Wings has stopped answering'));
  settings.save({ SMTP_PORT: '1' });
  await alertMail(db, settings, createMail(settings), ['x']);
});

test('under a path, everything but the health check needs it', async (t) => {
  const { root, call } = await app(t, { BASE_URL: 'https://example.com/tools/nt/' });
  assert.equal((await call('/tools/nt/api/state')).status, 200);
  assert.equal((await fetch(`${root}/healthz`)).status, 200);
  assert.equal((await call('/api/state')).status, 404);
  assert.equal((await call('/tools/ntx')).status, 404);
  assert.equal((await call('/tools/nt')).headers.get('location'), '/tools/nt/');
  assert.doesNotMatch((await call('/tools/nt/')).text, /(src|href)="\//);
  assert.deepEqual(['/', '', '/a', 'a/b/', '//evil.example', 'https://x.example'].map(basePath), ['', '', '/a', '/a/b', '/evil.example', '']);
});

test('what’s new is plain text, and the last answer stays when GitHub is away', async () => {
  let up = true;
  const read = createReleases((async () => { if (!up) throw new Error('away'); return Response.json([{ draft: false, prerelease: false, tag_name: 'v1.2.0', published_at: '2026-12-31T00:00:00Z', html_url: 'https://github.com/x', body: '## Changes\n* **Block** lists by @someone in https://github.com/x/pull/1\n' }]); }) as typeof fetch);
  assert.deepEqual((await read())[0], { version: '1.2.0', date: '2026-12-31', url: 'https://github.com/x', items: ['Block lists'] });
  up = false;
  assert.equal((await read()).length, 1);
});
