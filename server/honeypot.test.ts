import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { openDb } from './db.ts';
import { honeypotPage, keep, overviewPage, picks, parseLine, trim } from './honeypot.ts';
import { codeOf, createImport } from './honeypot-import.ts';
import { createHoneypot, splitter } from './honeypot-live.ts';
import { openSettings, openVault } from './settings.ts';

const iso = (at: number) => new Date(at).toISOString();
const cowrie = (eventid: string, more: Record<string, unknown> = {}, at = Date.now() - 60_000) => JSON.stringify({ src_ip: '203.0.113.7', dst_port: 22, eventid: `cowrie.${eventid}`, timestamp: iso(at), ...more });
const canary = (dst_port: number, logdata: Record<string, unknown>, at = Date.now() - 50_000) => JSON.stringify({ src_host: '198.51.100.9', dst_port, logdata, utc_time: iso(at).replace('T', ' ').replace('Z', '000') });
const until = async (ok: () => boolean) => { for (let i = 0; i < 200 && !ok(); i++) await new Promise((r) => setTimeout(r, 25)); assert.ok(ok(), 'waited 5 seconds'); };

test('reads both honeypots’ lines, and skips what says nothing about a visitor', () => {
  const at = Date.parse('2026-12-01T10:00:00.123Z');
  const login = parseLine(cowrie('login.failed', { username: 'root', password: 'admin' }, at))!;
  assert.deepEqual([login.at, login.ip, login.port, login.visit, login.username, login.password], [at, '203.0.113.7', 22, 0, 'root', 'admin']);
  assert.equal(parseLine(canary(80, { PATH: '/.env' }, at))!.at, at);
  assert.deepEqual([parseLine(canary(80, { PATH: '/.env' }))!.detail, parseLine(canary(6379, { CMD: 'CONFIG', ARGS: 'GET dir' }))!.detail, parseLine(canary(1433, { UserName: 'sa' }))!.username], ['/.env', 'CONFIG GET dir', 'sa']);
  assert.equal(parseLine(canary(3306, { USERNAME: 'root', PASSWORD: 'ab'.repeat(20) }))!.password, ''); // only a scrambled copy
  for (const line of ['', 'nonsense', 'null', '[]', cowrie('session.closed'), JSON.stringify({ src_host: '', logdata: {} }), JSON.stringify({ src_ip: { a: 1 } })]) assert.equal(parseLine(line), null, line);
});

test('what attackers type stays text: cut short, and nothing in it can hide or reorder', () => {
  const typed = (input: unknown) => parseLine(cowrie('command.input', { input }))!.command;
  assert.equal(typed('<img src=x onerror=alert(1)>\nls'), '<img src=x onerror=alert(1)>\nls');
  assert.equal(typed('a\u202eb\x1b[2Jc\0'), 'a\ufffdb\ufffd[2Jc\ufffd');
  assert.equal(typed('a\u061cb'), 'a\ufffdb');
  assert.equal(typed('x'.repeat(9999)).length, 500);
  assert.equal(typed({ a: 1 }), '');
  const now = Date.now();
  for (const timestamp of ['2999-01-01T00:00:00Z', 'nonsense', 5]) assert.equal(parseLine(cowrie('session.connect', { timestamp }), now)!.at, now);
});

test('whole lines only, and one without an end is dropped', () => {
  const got: string[] = [], add = splitter((l) => got.push(...l));
  add('on'); add('e\ntw'); add('o\n'); add('x'.repeat(300_000)); add('y'.repeat(300_000)); add('z\nthree\n');
  assert.deepEqual(got, ['one', 'two', 'three']);
});

test('counts for the pages: every line once, per period, with the country the engine found', () => {
  const db = openDb(':memory:'), old = Date.now() - 3 * 86_400_000;
  const lines = [cowrie('session.connect'), cowrie('login.success', { username: 'root', password: 'admin' }), cowrie('command.input', { input: 'uname -a' }), canary(80, { PATH: '/.env' }), cowrie('session.connect', { src_ip: '203.0.113.8' }, old), cowrie('login.failed', { src_ip: '203.0.113.8', username: 'root', password: 'x' }, old)];
  assert.deepEqual([keep(db, lines), keep(db, lines)], [6, 0]);
  db.prepare('INSERT INTO places VALUES (?, ?)').run('203.0.113.7', 'NL');
  const day = honeypotPage(db, 24), all = honeypotPage(db, 0);
  assert.deepEqual([day.visits, day.addresses, day.logins, day.commands], [2, 2, 1, 1]);
  assert.deepEqual([all.visits, all.addresses, all.logins], [3, 3, 2]);
  assert.deepEqual(day.countries.map((c) => ({ ...c })).sort((a, b) => a.country.localeCompare(b.country)), [{ country: '', n: 1 }, { country: 'NL', n: 1 }]);
  assert.deepEqual([all.usernames[0].value, all.usernames[0].n, day.typed.length, day.tried.length], ['root', 2, 1, 2]);
  // An attacker that an engine caught and that the honeypot saw is one attacker.
  const add = db.prepare('INSERT INTO catches VALUES (?, ?, ?, ?, ?, ?)');
  add.run(Date.now() - 1000, 'e0', '203.0.113.7', 'NL', 'Tried SSH logins', 'x/ssh-bf'); add.run(Date.now() - 1000, 'e1', '203.0.113.7', '', 'Tried SSH logins', 'x/ssh-bf'); add.run(Date.now() - 1000, 'e1', '203.0.113.99', 'NL', 'Scanned for open ports', '');
  const o = overviewPage(db, 24);
  assert.deepEqual([o.addresses, o.commands, o.scenarios, o.kinds, o.logins.map((x) => ({ ...x }))], [3, 1, [{ value: 'Scanned for open ports', n: 1, did: ['Scanned for open ports'] }, { value: 'x/ssh-bf', n: 1, did: ['Tried SSH logins'] }], 2, [{ username: 'root', password: 'admin', n: 1 }]]);
  assert.equal(o.countries.find((c) => c.country === 'NL')!.n, 2);
  // Everything follows who is picked. The countries still show the others from that scenario or engine, and the scenarios those in that country.
  const pick = (p: object) => { const x = overviewPage(db, 24, '', picks({ ...p })); return [x.addresses, x.commands, x.logins.length, x.countries.length, x.scenarios.length]; };
  assert.deepEqual(pick({ scenario: 'x/ssh-bf' }), [1, 1, 1, 1, 2]);
  assert.deepEqual(pick({ country: 'NL', source: 'e1' }), [2, 1, 1, 1, 2]);
  assert.deepEqual(pick({ country: 'NL', scenario: 'Scanned for open ports', source: 'e0' }), [0, 0, 0, 0, 1]);
  assert.deepEqual(pick({ country: 'DE' }), [0, 0, 0, 2, 0]);
  // Holes they tried: the most tried first, by the name people know, and only in the period.
  const now = Date.now(), tried = db.prepare("INSERT INTO attacks (source, alert, at, value, raised, cve) VALUES ('e0', ?, ?, ?, '', ?)");
  db.exec("INSERT INTO cves VALUES ('CVE-2026-142748', 'Code Injection', '', '', 0)");
  for (const [i, [at, ip, cve]] of ([[now - 9000, '203.0.113.7', 'CVE-2020-0001'], [now - 5000, '203.0.113.7', 'CVE-2026-142748'], [now - 3000, '203.0.113.8', 'CVE-2026-142748'], [old, '203.0.113.9', 'CVE-2020-0001'], [now, '203.0.113.9', '']] as const).entries()) tried.run(i, at, ip, cve);
  assert.deepEqual(overviewPage(db, 24).holes, [{ id: 'CVE-2026-142748', name: 'NemesIIS: Code Injection', n: 2, addresses: 2, last: now - 3000 }, { id: 'CVE-2020-0001', name: 'CVE-2020-0001', n: 1, addresses: 1, last: now - 9000 }]);
  assert.deepEqual(overviewPage(db, 24, '', picks({ scenario: 'x/ssh-bf' })).holes.map((x) => x.n), [1, 1]);
  trim(db, 4);
  assert.equal(honeypotPage(db, 24).visits, 2); // the oldest went
  assert.equal((db.prepare('SELECT count(*) AS n FROM honeypot').get() as { n: number }).n, 4);
});

/** An SSH that does what `script` says, and a folder for the app. */
function pretend(t: TestContext, script: string, more: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'nt-test-')), ssh = join(dir, 'ssh'), db = openDb(':memory:');
  writeFileSync(ssh, `#!/bin/sh\necho "$@" >> ${dir}/args\n${script}\n`); chmodSync(ssh, 0o755);
  const settings = openSettings(db, { DATA_DIR: dir, HONEYPOT_SSH: 'root@192.0.2.10:2200', ...more }, openVault(db, 'y'.repeat(32)));
  settings.vault.set('honeypot:key', JSON.stringify({ key: 'private', pub: 'ssh-ed25519 public nottoday' }));
  const honeypot = createHoneypot(db, settings, { ssh, pause: 50 });
  t.after(() => { honeypot.stop(); rmSync(dir, { recursive: true, force: true }); });
  return { dir, db, honeypot, args: () => (existsSync(join(dir, 'args')) ? readFileSync(join(dir, 'args'), 'utf8').trim().split('\n') : []) };
}

test('follows the logs, says what is missing, and connects again', async (t) => {
  const { honeypot, args, db } = pretend(t, `echo 'Authenticated to 192.0.2.10 using "publickey".' >&2; echo "tail: cannot open '/logs/cowrie.json' for reading: No such file or directory" >&2; sleep 0.2; echo "tail: '/logs/cowrie.json' has appeared;  following new file" >&2; echo '${cowrie('session.connect')}'; sleep 0.3`, { HONEYPOT_LOGS: '/logs/' });
  assert.equal((await honeypot.line()).line, 'restrict,command="tail -q -n +1 -F /logs/cowrie.json /logs/opencanary.json" ssh-ed25519 public nottoday');
  honeypot.sync();
  await until(() => /no log at \/logs\/cowrie.json/.test(honeypot.view().error));
  await until(() => honeypot.view().status === 'connected' && !honeypot.view().error);
  await until(() => args().length >= 2);
  assert.match(args()[0], /BatchMode=yes.* -p 2200 root@192\.0\.2\.10 tail -q -n \+1 -F \/logs\/cowrie\.json/);
  assert.equal((db.prepare('SELECT count(*) AS n FROM honeypot').get() as { n: number }).n, 1);
  honeypot.stop();
});

test('follows a user-managed list of individual log files', async (t) => {
  const paths = ['/logs/cowrie events.json', '/logs/opencanary.json', '/logs/extra.json'];
  const { honeypot, args } = pretend(t, 'sleep 0.2', { HONEYPOT_FILES: JSON.stringify(paths) });
  assert.equal((await honeypot.line()).line, `restrict,command="tail -q -n +1 -F '/logs/cowrie events.json' /logs/opencanary.json /logs/extra.json" ssh-ed25519 public nottoday`);
  honeypot.sync();
  await until(() => args().length > 0);
  assert.match(args()[0], /tail -q -n \\+1 -F '\/logs\/cowrie events\\.json' \/logs\/opencanary\\.json \/logs\/extra\\.json/);
});

test('says in plain words why it can’t connect', async (t) => {
  for (const [says, error] of [['root@192.0.2.10: Permission denied (publickey).', /doesn’t know NotToday’s key/], ['Host key verification failed.', /different host key/], ['ssh: connect to host 192.0.2.10 port 22: Connection refused', /can’t be reached/]] as const) {
    const { honeypot } = pretend(t, `echo '${says}' >&2; exit 255`);
    honeypot.sync();
    await until(() => honeypot.view().status === 'broken');
    assert.match(honeypot.view().error, error);
    honeypot.stop();
  }
  // A honeypot that was broken into can write anything here. It is shown and logged as plain words, and it can't name files of its own.
  const evil = pretend(t, `echo 'Authenticated to it' >&2; echo "tail: cannot open '/made/up' for reading" >&2; printf 'gone \\033[2J\\n' >&2; exit 1`).honeypot;
  evil.sync();
  await until(() => evil.view().status === 'broken');
  assert.match(evil.view().error, /gone {2}\[2J$/);
  evil.stop();
  const { honeypot, args } = pretend(t, 'exit 0', { HONEYPOT_SSH: '-oProxyCommand=x@y' }); // never an option for ssh
  honeypot.sync();
  assert.deepEqual([honeypot.view().status, args().length], ['off', 0]);
});

test('copies the old history from Grafana, page by page, and knows its country names', async (t) => {
  const at = Date.now() - 5 * 86_400_000, entries = Array.from({ length: 4500 }, (_, i) => [String(BigInt(at + Math.floor(i / 3)) * 1_000_000n), cowrie('session.connect', { session: i }, at)] as [string, string]);
  let empty = 0;
  const login = `Basic ${Buffer.from('admin:word').toString('base64')}`;
  const s: Server = createServer((req, res) => {
    const u = new URL(req.url!, 'http://x'), json = (code: number, b: unknown) => res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(b));
    if (req.headers.authorization !== login) return void json(401, {});
    if (u.pathname === '/api/datasources') return void json(200, [{ type: 'loki', uid: 'abc' }]);
    if (u.pathname === '/api/datasources/proxy/uid/abc/loki/api/v1/labels') return void json(200, { status: 'success' });
    if (u.pathname === '/api/datasources/proxy/uid/abc/loki/api/v1/index/stats') return void json(200, { entries: entries.filter(([x]) => BigInt(x) >= BigInt(u.searchParams.get('start')!) && BigInt(x) < BigInt(u.searchParams.get('end')!)).length });
    if (u.pathname !== '/api/datasources/proxy/uid/abc/loki/api/v1/query_range') return void json(404, {});
    const [from, to, limit] = ['start', 'end', 'limit'].map((k) => BigInt(u.searchParams.get(k)!));
    const values = entries.filter(([x]) => BigInt(x) >= from && BigInt(x) < to).slice(0, Number(limit));
    if (!values.length) empty++;
    json(200, { data: { result: values.length ? [{ stream: { attacker: '203.0.113.7', country: 'The Netherlands' }, values }] : [] } });
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const url = `http://127.0.0.1:${(s.address() as { port: number }).port}`, db = openDb(':memory:'), history = createImport(db);
  await assert.rejects(history.start({ url, user: 'admin', password: 'no' }), /refused the login/);
  await assert.rejects(history.start({ url: 'file:///etc/passwd' }), /not a link/);
  assert.equal(history.view().busy, false);
  await history.start({ url: `${url}/`, user: 'admin', password: 'word' });
  await assert.rejects(history.start({ url }), /already being copied/);
  await until(() => !history.view().busy);
  assert.deepEqual([history.view().error, history.view().added, history.view().done], ['', 4500, 1]);
  assert.ok(empty <= 1, `read ${empty} empty months`);
  assert.equal(honeypotPage(db, 0).countries[0].country, 'NL');
  assert.deepEqual(['Hong Kong', 'Türkiye', 'United States', 'Russia', 'Czechia', 'DR Congo', 'Nowhere', 'constructor'].map(codeOf), ['HK', 'TR', 'US', 'RU', 'CZ', 'CD', '', '']);
});
