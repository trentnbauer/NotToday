import assert from 'node:assert/strict';
import { test } from 'node:test';
import { unblock } from './bans.ts';
import { openDb } from './db.ts';
import { keep } from './honeypot.ts';
import { createReports } from './reports.ts';
import { openSettings, openVault } from './settings.ts';

const WORD = 'x'.repeat(8); // made at run time: GitGuardian reads a typed one as a real secret
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR, T0 = Date.now() - 3 * DAY;
type Answer = { status: number; headers?: Record<string, string> };
function setup(env: Record<string, string> = {}) {
  const db = openDb(':memory:'), settings = openSettings(db, env, openVault(db, 'y'.repeat(32))), sent: Record<string, string>[] = [], keys: string[] = [];
  const answers: (Answer | Error)[] = []; // nothing here ever reaches the real AbuseIPDB
  const doFetch = (async (url: string, o: { headers: Record<string, string>; body: URLSearchParams }) => {
    assert.equal(url, 'https://api.abuseipdb.com/api/v2/report');
    sent.push(Object.fromEntries(o.body)); keys.push(o.headers.Key);
    const a = answers.shift() ?? { status: 200 };
    if (a instanceof Error) throw a;
    return new Response('{}', a);
  }) as unknown as typeof fetch;
  const cowrie = (ip: string, at: number, kind: string, more: object = {}) => keep(db, [JSON.stringify({ src_ip: ip, eventid: `cowrie.${kind}`, timestamp: new Date(at).toISOString(), ...more })]);
  const canary = (ip: string, at: number, dst_port: number, logdata: object) => keep(db, [JSON.stringify({ src_host: ip, dst_port, logdata, utc_time: new Date(at).toISOString().replace('T', ' ').replace('Z', '') })]);
  const login = (ip: string, at: number) => { cowrie(ip, at, 'session.connect', { dst_port: 2222 }); cowrie(ip, at + 1000, 'login.failed', { username: 'root', password: WORD }); };
  return { db, settings, sent, keys, answers, cowrie, canary, login, reports: createReports(db, settings, doFetch) };
}
const ON = { ABUSEIPDB_KEY: 'k'.repeat(8), ABUSEIPDB_REPORT: 'true' };

test('reports nothing until there is a key and it is switched on, and nothing from before that', async () => {
  const { settings, sent, keys, login, reports } = setup();
  login('203.0.113.1', T0 - 2 * HOUR);
  await reports.tick(T0);
  settings.save({ ABUSEIPDB_KEY: ON.ABUSEIPDB_KEY }); await reports.tick(T0);
  settings.save({ ABUSEIPDB_KEY: '', ABUSEIPDB_REPORT: true }); await reports.tick(T0);
  assert.deepEqual([sent, reports.view().on], [[], false]);
  settings.save({ ABUSEIPDB_KEY: ON.ABUSEIPDB_KEY }); await reports.tick(T0);
  login('203.0.113.2', T0 + MIN);
  await reports.tick(T0 + 2 * HOUR);
  assert.deepEqual([sent.map((x) => x.ip), keys], [['203.0.113.2'], [ON.ABUSEIPDB_KEY]]);
  settings.save({ ABUSEIPDB_REPORT: false });
  login('203.0.113.3', T0 + 2 * HOUR);
  await reports.tick(T0 + 4 * HOUR);
  assert.equal(sent.length, 1);
});

test('a report has counts and times, and nothing anybody typed', async () => {
  const { sent, cowrie, login, reports } = setup(ON), at = Math.ceil(T0 / HOUR) * HOUR;
  await reports.tick(T0 - MIN);
  login('203.0.113.1', at); cowrie('203.0.113.1', at + 5 * MIN, 'command.input', { input: 'curl http://home.example.com/secret' });
  await reports.tick(at + 30 * MIN);
  assert.equal(sent.length, 0); // an hour to unblock whoever was only testing
  await reports.tick(at + 2 * HOUR); await reports.tick(at + 3 * HOUR);
  const h = new Date(at).toISOString().slice(0, 13).replace('T', ' ');
  assert.deepEqual(sent, [{ ip: '203.0.113.1', categories: '15,18,22', timestamp: new Date(at + 5 * MIN).toISOString(), comment: `Honeypot (SSH): login attempts 1, commands 1. First ${h}:00, last ${h}:05 UTC.` }]);
  login('203.0.113.1', at + 5 * HOUR); await reports.tick(at + 7 * HOUR);
  assert.equal(sent.length, 1); // once a day
  login('203.0.113.1', at + 25 * HOUR); await reports.tick(at + 27 * HOUR);
  assert.equal(sent.length, 2);
});

test('who only looked, and who should never be reported, is left out', async () => {
  const { db, sent, canary, cowrie, login, reports } = setup(ON), at = T0 + MIN;
  await reports.tick(T0);
  canary('198.51.100.1', at, 80, { PATH: '/' }); canary('198.51.100.2', at, 161, { COMMUNITY_STRING: 'public' }); cowrie('198.51.100.3', at, 'session.connect', { dst_port: 22 });
  for (const ip of ['192.168.1.5', '100.64.0.9', '198.51.100.4', '198.51.100.5', '198.51.100.6', '::1']) login(ip, at);
  db.exec("INSERT INTO never VALUES ('198.51.100.4/31', ''); INSERT INTO sessions (hash, ip) VALUES ('x', '198.51.100.6')");
  login('198.51.100.20', at); unblock(db, '198.51.100.20/30');
  canary('198.51.100.30', at, 6379, { CMD: 'CONFIG', ARGS: 'GET dir' }); canary('198.51.100.31', at, 80, { USERNAME: 'admin', PASSWORD: WORD });
  await reports.tick(T0 + 2 * HOUR);
  assert.deepEqual(sent.map((x) => [x.ip, x.categories]).sort(), [['198.51.100.30', '15'], ['198.51.100.31', '18,21']]);
});

test('stops at the daily limit, a refused key or a failure, and goes on later', async () => {
  const { settings, sent, answers, login, reports, db } = setup({ ABUSEIPDB_REPORT: 'true' });
  settings.save({ ABUSEIPDB_KEY: 'wrong' });
  await reports.tick(T0);
  for (let i = 1; i <= 4; i++) login(`203.0.113.${i}`, T0 + i * MIN);
  let now = T0 + 2 * HOUR;
  answers.push({ status: 401 }); await reports.tick(now); await reports.tick(now + MIN);
  assert.deepEqual([sent.length, reports.view().problem], [1, 'AbuseIPDB refused the key.']);
  settings.save({ ABUSEIPDB_KEY: 'right' });
  answers.push({ status: 200 }, { status: 429 }, { status: 429, headers: { 'retry-after': '7200' } }); await reports.tick(now += 2 * MIN); // a new key is tried at once
  assert.match(reports.view().problem, /limit/);
  await reports.tick(now + HOUR);
  assert.equal(sent.length, 4);
  answers.push(new TypeError('no network')); await reports.tick(now += 3 * HOUR); await reports.tick(now + MIN);
  assert.equal(sent.length, 5);
  await reports.tick(now += 11 * MIN); await reports.tick(now + MIN);
  assert.deepEqual([sent.slice(5).map((x) => x.ip), reports.view().problem], [['203.0.113.3', '203.0.113.4'], '']);
  assert.equal(db.prepare("SELECT count(*) AS n FROM history WHERE text = 'Reported to AbuseIPDB'").get()!.n, 3);
});
