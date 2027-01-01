import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { checkAlerts, openAlerts, pace } from './alerts.ts';
import { type Server } from './bans.ts';
import { listFor } from './bans.ts';
import { openDb } from './db.ts';
import { type Engine, readMetrics } from './engines.ts';
import { allLists, parseList, refreshLists, saveList, sourceOf } from './lists.ts';

test('reads the formats public lists use, and points out what it can’t read', () => {
  const p = parseList(['# comment', '203.0.113.7', '198.51.100.0/24 ; SBL1', '203.0.113.7,2026-01-01', '{"cidr":"192.0.2.0/24","sblid":"SBL2","rir":"x"}', '{"type":"metadata","size":1}', '2001:db8::/32 # x', '', '10.0.0.1', 'hello', '0.0.0.0/0'].join('\r\n'));
  assert.deepEqual(p.entries, ['203.0.113.7', '198.51.100.0/24', '192.0.2.0/24', '2001:db8::/32']);
  assert.deepEqual([p.badCount, p.bad], [2, [{ line: 10, text: 'hello' }, { line: 11, text: '0.0.0.0/0' }]]);
});

test('a link that breaks or goes empty keeps its last good copy', async (t) => {
  let answer: [number, string] = [200, '203.0.113.7\n203.0.113.8'];
  const s = createServer((_, res) => { res.writeHead(answer[0]).end(answer[1]); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const db = openDb(':memory:'), url = `http://127.0.0.1:${(s.address() as { port: number }).port}/`;
  const id = await saveList(db, { name: 'Mine', use: 'block', url });
  const list = () => allLists(db)[0], count = () => (JSON.parse(list().entries) as string[]).length;
  for (const broken of [[500, 'x'], [200, '<html>Not a list</html>'], [200, '']] as [number, string][]) {
    answer = broken;
    await refreshLists(db, id);
    assert.equal(count(), 2);
    assert.ok(list().error);
  }
  answer = [200, '203.0.113.9'];
  await refreshLists(db);
  assert.equal(count(), 2); // not due yet
  await refreshLists(db, id);
  assert.deepEqual([count(), list().error], [1, '']);
  for (const bad of [{ url: 'file:///etc/passwd' }, { url: 'nonsense' }, { typed: 'nothing here' }, { typed: '' }]) await assert.rejects(saveList(db, { name: 'x', use: 'block', ...bad }));
  await assert.rejects(saveList(db, { name: 'Mine', use: 'block', typed: '203.0.113.1' }), /already used/);
});

test('lists are used where they are shared, never-block lists win, and own bans go first', async () => {
  const db = openDb(':memory:');
  db.exec("INSERT INTO servers (name, hash, max) VALUES ('Latte', 'x', 3)");
  db.prepare("INSERT INTO bans VALUES ('e0', '203.0.113.200', ?, 0, '', '', 1, '')").run(Date.now() + 1e6);
  const id = await saveList(db, { name: 'Long', use: 'block', typed: '198.51.100.1\n198.51.100.2\n198.51.100.3\n198.51.100.4' });
  await saveList(db, { name: 'Friends', use: 'never', typed: '198.51.100.2' });
  const list = () => listFor(db, db.prepare('SELECT * FROM servers').get() as Server);
  assert.deepEqual(list().entries, []);
  db.exec(`INSERT INTO links VALUES ('${sourceOf(id)}', 1), ('e0', 1)`);
  assert.deepEqual([list().entries, list().over], [['203.0.113.200', '198.51.100.1', '198.51.100.3'], 1]);
});

test('a list that is changed while its old link is being read keeps the new one', async (t) => {
  const db = openDb(':memory:');
  let asked = () => {}, answer = () => {}, slow = false;
  const s = createServer((req, res) => { if (req.url === '/new') res.end('198.51.100.2'); else if (!slow) res.end('198.51.100.1'); else { answer = () => { res.end('198.51.100.1'); }; asked(); } });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const url = `http://127.0.0.1:${(s.address() as { port: number }).port}`, id = await saveList(db, { name: 'A', use: 'block', url: `${url}/old` });
  slow = true;
  const waits = new Promise<void>((r) => { asked = r; }), reading = refreshLists(db, id);
  await waits;
  await saveList(db, { id, name: 'A', use: 'never', url: `${url}/new` });
  answer();
  await reading;
  assert.equal(allLists(db)[0].entries, '["198.51.100.2"]');
});

test('raises each alert once, and takes it back when it is over', async (t) => {
  const db = openDb(':memory:'), HOUR = 3_600_000, now = Date.now(), add = db.prepare('INSERT INTO catches (at, source, value, country, reason) VALUES (?, ?, ?, ?, ?)');
  let lines = 5;
  const s = createServer((_, res) => { res.end(`# HELP x\ncs_filesource_hits_total{source="/a.log"} ${lines}\ncs_parser_hits_total{x="y"} 999\n`); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => s.close());
  const e = { id: 'e0', name: 'Honeypot', error: '', answered: now, metrics: `http://127.0.0.1:${(s.address() as { port: number }).port}` } as Engine;
  const check = (at: number) => checkAlerts(db, [e], now - HOUR, at).map((a) => a.key);
  assert.deepEqual(check(now), []);
  for (let i = 0; i < 25; i++) add.run(now - i * 1000, 'e0', `203.0.113.${i}`, '', '');
  assert.deepEqual(pace(db, now), { hour: 25, normal: 0, attack: true });
  assert.deepEqual([check(now), check(now)], [['attack'], []]);
  for (let i = 0; i < 24 * 20; i++) add.run(now - 2 * HOUR - i * HOUR / 20, 'e0', '198.51.100.1', '', ''); // twenty an hour is normal here
  assert.equal(pace(db, now).attack, false);
  assert.deepEqual(check(now), []);
  assert.deepEqual(openAlerts(db), []);
  e.error = 'x'; e.answered = now - 10 * 60_000;
  assert.deepEqual(check(now), ['engine:e0']);
  e.error = ''; e.answered = now;
  await readMetrics(e, now - 25 * HOUR); await readMetrics(e, now);
  assert.deepEqual(check(now), ['logs:e0']);
  lines = 6;
  await readMetrics(e, now);
  check(now);
  assert.deepEqual(openAlerts(db), []);
});
