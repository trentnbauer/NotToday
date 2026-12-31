// Checks sign-in, and the check for someone who is banned, against the real Cloudflare Turnstile, with the test keys Cloudflare publishes for this
// (https://developers.cloudflare.com/turnstile/troubleshooting/testing/). Needs the internet and Google Chrome, so CI runs it, not `npm test`.
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createHandler } from '../server/app.ts';
import { openDb } from '../server/db.ts';
import { openSettings, openVault } from '../server/settings.ts';

const password = 'x'.repeat(12);
async function start(first: string) {
  const db = openDb(':memory:'), env = { APP_PASSWORD: password, TURNSTILE_SITE_KEY: `1x${'0'.repeat(20)}AA`, TURNSTILE_SECRET_KEY: `${first}x${'0'.repeat(31)}AA` };
  const s = createServer(createHandler({ db, engines: [], settings: openSettings(db, env, openVault(db, 'k'.repeat(32))), started: 0 }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const base = `http://localhost:${(s.address() as { port: number }).port}`;
  const login = async () => (await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password, turnstile: 'XXXX.DUMMY.TOKEN.XXXX' }) })).status;
  return { s, base, login };
}
/** The same app, for a visitor whose address is banned but who may show they are a person. */
async function banned(first: string) {
  const db = openDb(':memory:'), from = '203.0.113.66', env = { APP_PASSWORD: password, TRUST_PROXY: 'true', PROTECT_ALL: 'true', PROTECT_CHALLENGE: 'true', TURNSTILE_SITE_KEY: `1x${'0'.repeat(20)}AA`, TURNSTILE_SECRET_KEY: `${first}x${'0'.repeat(31)}AA` };
  db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, 0, ?)').run('@hand', from, Date.now() + 1e6, Date.now() - 1000, 'x', '', '');
  const handle = createHandler({ db, engines: [], settings: openSettings(db, env, openVault(db, 'k'.repeat(32))), started: 0 });
  let back = () => {};
  /** Settles when a browser asks for the sign-in page again, now with a pass. */
  const cameBack = new Promise<void>((r) => { back = r; });
  const s = createServer((req, res) => { req.headers['x-forwarded-for'] = from; if (req.url === '/api/signin' && /nt_person=/.test(req.headers.cookie ?? '')) back(); handle(req, res); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { s, cameBack, base: `http://localhost:${(s.address() as { port: number }).port}` };
}
const chrome = async (url: string) => (await promisify(execFile)(process.env.CHROME ?? 'google-chrome', ['--headless', '--no-sandbox', '--virtual-time-budget=15000', '--timeout=30000', '--dump-dom', url], { timeout: 60_000 })).stdout;
// When Cloudflare can't be reached people are let in, so check first that it answers.
assert.equal((await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret: 'x', response: 'x' }) })).headers.get('content-type')?.includes('json'), true);
const pass = await start('1'), fail = await start('2');
assert.equal(await pass.login(), 200); console.log('ok: Cloudflare says yes, and the sign-in goes on');
assert.equal(await fail.login(), 403); console.log('ok: Cloudflare says no, and the sign-in is refused');
assert.match(await chrome(`${pass.base}/`), /name="cf-turnstile-response"/, 'the check does not show on the sign-in page');
console.log('ok: the check shows on the sign-in page');
const yes = await banned('1'), no = await banned('2');
const person = (base: string) => fetch(`${base}/api/person`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ turnstile: 'XXXX.DUMMY.TOKEN.XXXX' }) });
const refused = await person(no.base);
assert.deepEqual([refused.status, refused.headers.getSetCookie()], [403, []]); console.log('ok: Cloudflare says no, and someone who is banned stays out');
const through = await person(yes.base), cookie = through.headers.getSetCookie()[0].split(';')[0];
assert.equal(through.status, 200);
assert.match(await (await fetch(`${yes.base}/api/signin`, { headers: { cookie } })).text(), /"providers"/); console.log('ok: Cloudflare says yes, and someone who is banned gets to the sign-in page');
// In a browser the test key passes by itself. Not with --dump-dom: its hurried clock runs out before Cloudflare's frame has answered.
const window = await banned('1'), browser = spawn(process.env.CHROME ?? 'google-chrome', ['--headless', '--no-sandbox', '--remote-debugging-port=0', `--user-data-dir=${mkdtempSync(join(tmpdir(), 'nt-chrome-'))}`, `${window.base}/`], { stdio: 'ignore' });
try {
  await Promise.race([window.cameBack, new Promise((_, no) => { setTimeout(() => no(new Error('passing the check does not lead to the sign-in page')), 60_000).unref(); })]);
} finally { browser.kill(); window.s.closeAllConnections(); window.s.close(); }
console.log('ok: in a browser, the check leads to the sign-in page');
yes.s.close(); no.s.close(); pass.s.close(); fail.s.close();
