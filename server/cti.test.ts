import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { createHandler } from './app.ts';
import { createCti, reportOf } from './cti.ts';
import { openDb } from './db.ts';
import { openSettings, openVault } from './settings.ts';

const DAY = 86_400_000, KEY = 'k'.repeat(8), PASSWORD = 'x'.repeat(12), IP = '203.0.113.7';
// The shape in CrowdSec's documentation (docs.crowdsec.net/u/cti_api/taxonomy/cti_object). Nothing here reaches the real one.
const ANSWER = { ip: IP, reputation: 'malicious', confidence: 'high', background_noise: 'medium', as_name: 'Example Hosting', reverse_dns: null, history: { first_seen: '2026-11-01T10:00:00+00:00', last_seen: '2026-12-01T10:00:00' }, behaviors: [{ name: 'ssh:bruteforce', label: 'SSH Bruteforce', description: '' }, { name: 'http:scan' }], classifications: { false_positives: [], classifications: [{ name: 'community-blocklist', label: 'CrowdSec Community Blocklist' }] }, cves: ['CVE-2021-44228'] };
function setup(env: Record<string, string> = { CTI_KEY: KEY }) {
  const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'y'.repeat(32))), sent: string[] = [], answers: (Response | Error)[] = [];
  const doFetch = (async (url: string, o: { headers: Record<string, string> }) => {
    sent.push(url); assert.equal(o.headers['x-api-key'], KEY);
    const a = answers.shift() ?? Response.json(ANSWER);
    if (a instanceof Error) throw a;
    return a;
  }) as unknown as typeof fetch;
  return { db, settings, sent, answers, doFetch, look: createCti(db, settings, doFetch) };
}

test('CrowdSec is asked only on request, and about one address once a day', async () => {
  const { look, sent } = setup(), now = Date.now();
  assert.deepEqual(await look(IP, false, now), { set: true, at: null, report: null });
  assert.equal(sent.length, 0);
  const { report } = await look(IP, true, now);
  assert.deepEqual(report, { reputation: 'malicious', confidence: 'high', noise: 'medium', network: 'Example Hosting', host: '', first: Date.UTC(2026, 10, 1, 10), last: Date.UTC(2026, 11, 1, 10), did: ['SSH Bruteforce', 'http:scan'], tags: ['CrowdSec Community Blocklist'], harmless: [], cves: ['CVE-2021-44228'] });
  assert.deepEqual(await look(IP, true, now + DAY - 1), { set: true, at: now, report });
  assert.deepEqual(sent, [`https://cti.api.crowdsec.net/v2/smoke/${IP}`]);
  assert.equal((await look(IP, true, now + DAY)).at, now + DAY);
  assert.equal(sent.length, 2);
  await look('2001:db8::1', true, now);
  assert.equal(sent[2], 'https://cti.api.crowdsec.net/v2/smoke/2001%3Adb8%3A%3A1');
});

test('nothing is asked without a key, or about a network or a home address', async () => {
  const none = setup({});
  await assert.rejects(none.look(IP, true), /Add a CrowdSec CTI key/);
  const { look, sent } = setup();
  for (const x of ['203.0.113.0/24', '192.168.1.2', '::1', 'x/../y', '', null]) await assert.rejects(look(x, true), /one public address/);
  assert.deepEqual([none.sent, sent], [[], []]);
});

test('an address CrowdSec never heard of is an answer, and a failure is not kept', async () => {
  const { look, answers, sent } = setup();
  for (const [a, says] of [[new Response('', { status: 403 }), /refused/], [new Response('', { status: 429 }), /limit/], [new Response('', { status: 500 }), /error \(500\)/], [new Response('<html>'), /didn’t answer/], [new TypeError('no network'), /didn’t answer/]] as const) { answers.push(a); await assert.rejects(look(IP, true), says); }
  assert.equal((await look(IP, false)).report, null);
  answers.push(new Response('{}', { status: 404 }));
  assert.equal((await look(IP, true)).report!.reputation, 'unknown');
  await look(IP, true);
  assert.equal(sent.length, 6);
});

test('an answer in another shape never breaks the pages', () => {
  for (const x of [null, 5, [], { behaviors: 'x', classifications: [], history: null, cves: [{}, 5] }, { reputation: '__proto__', confidence: {}, as_name: 5, behaviors: [null, { label: {} }] }]) {
    const r = reportOf(x);
    assert.deepEqual([r.reputation, r.confidence, r.network, r.did, r.cves, r.first], ['unknown', 'none', '', [], [], null]);
  }
  assert.equal(reportOf({ as_name: 'x'.repeat(9999), cves: Array.from({ length: 99 }, (_, i) => `CVE-${i}`) }).cves.length, 12);
});

test('visitors who aren’t signed in can’t ask or see answers, and the key never comes back', async (t) => {
  const { db, sent, doFetch } = setup(), env = { APP_PASSWORD: PASSWORD, PUBLIC_VIEW: 'true', CTI_KEY: KEY };
  const s = createServer(createHandler({ db, engines: [], settings: openSettings(db, env, openVault(db, 'y'.repeat(32))), doFetch }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  db.prepare('INSERT INTO bans VALUES (?, ?, ?, ?, ?, ?, 0, ?)').run('@hand', IP, Date.now() + 1e6, Date.now() - 1000, 'x', '', '');
  const call = (path: string, body?: unknown, cookie = '') => fetch(`http://127.0.0.1:${(s.address() as { port: number }).port}${path}`, { ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}), headers: { 'content-type': 'application/json', cookie } });
  assert.equal((await call('/api/cti', { target: IP, ask: true })).status, 401);
  assert.equal(sent.length, 0);
  const cookie = (await call('/api/login', { password: PASSWORD })).headers.get('set-cookie')!.split(';')[0];
  assert.match(await (await call('/api/cti', { target: IP, ask: true }, cookie)).text(), /malicious/);
  const open = await call('/api/address', { target: IP });
  assert.equal(open.status, 200);
  assert.doesNotMatch(await open.text(), /malicious|Example Hosting/);
  assert.ok(!(await (await call('/api/state', undefined, cookie)).text()).includes(KEY));
});
