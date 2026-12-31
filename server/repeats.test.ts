import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { activeBans, forgetRepeats, lasts, listFor, type Server, unblock } from './bans.ts';
import { openDb } from './db.ts';
import { enginesFromEnv, poll } from './engines.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, IP = '203.0.113.7';

/** A pretend engine, and time that can be moved on. */
async function pretend(t: TestContext) {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-01T10:00:00Z') });
  const db = openDb(':memory:'), bans: { value: string; at: number; until: number; origin: string }[] = [];
  const s = createServer((req, res) => {
    const alerts = bans.filter((b) => b.until > Date.now()).map((b, i) => ({ created_at: new Date(b.at).toISOString(), scenario: 'x/honeypot', events_count: 1, source: { cn: 'NL' }, decisions: [{ id: i + 1, origin: b.origin, type: 'ban', value: b.value, duration: `${(b.until - Date.now()) / 1000}s` }] }));
    res.writeHead(200, { 'content-type': 'application/json', date: new Date(Date.now()).toUTCString() }).end(JSON.stringify(/login/.test(req.url!) ? { token: 't' } : alerts));
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.close(); s.closeAllConnections(); });
  const url = `http://127.0.0.1:${(s.address() as AddressInfo).port}`, engine = (id: number) => ({ [`CONFIG_INSTANCES_${id}_LAPI_URL`]: url, [`CONFIG_INSTANCES_${id}_ID`]: `e${id}`, [`CONFIG_INSTANCES_${id}_LAPI_AUTH_PASSWORD`]: 'x' });
  const [e, other] = enginesFromEnv({ ...engine(0), ...engine(1) });
  const read = async (longest = 30, from = e) => { await poll(db, from, longest); assert.equal(from.error, ''); };
  const left = () => { const b = activeBans(db).find((x) => x.value === IP); return b ? [b.times, Math.round((b.until - Date.now()) / HOUR)] : null; };
  const wait = (ms: number) => t.mock.timers.tick(ms);
  return { db, bans, read, left, wait, other, ban: (value = IP, origin = 'crowdsec') => { bans.push({ value, at: Date.now(), until: Date.now() + 4 * HOUR, origin }); } };
}

test('each return after a block lasts longer, up to the longest', () => {
  assert.deepEqual([1, 2, 3, 4, 5].map((n) => lasts(n, 90) / DAY), [0, 1, 7, 30, 90]);
  assert.deepEqual([2, 3, 4, 5].map((n) => lasts(n, 5) / DAY), [1, 5, 5, 5]);
  assert.equal(lasts(9, 0), 0);
});

test('who comes back stays blocked after the engine’s own ban ended, and counts once per return', async (t) => {
  const { db, read, left, wait, ban, other } = await pretend(t);
  ban(); await read(); await read();
  assert.deepEqual(left(), [1, 4]);
  wait(HOUR); ban(); await read(); await read(30, other); // again while blocked, and seen by a second engine: still the first time
  assert.deepEqual(left(), [1, 4]);
  wait(5 * HOUR); await read(); await read(30, other);
  assert.equal(left(), null);
  ban(); await read(); await read(30, other); await read();
  assert.deepEqual(left(), [2, 24]);
  wait(5 * HOUR); await read(); await read();
  assert.deepEqual(left(), [2, 19]);
  db.exec("INSERT INTO servers (name) VALUES ('a'); INSERT INTO links VALUES ('e0', 1)");
  const list = () => listFor(db, db.prepare('SELECT * FROM servers').get() as Server).entries;
  assert.deepEqual(list(), [IP]);
  db.prepare("INSERT INTO never VALUES (?, '')").run(IP);
  assert.deepEqual(list(), []);
  await read(); await read(30, other);
  assert.equal(left(), null); // an address that is let through isn't held here either
  db.exec('DELETE FROM never');
  wait(20 * HOUR); ban(); await read();
  assert.deepEqual(left(), [3, 7 * 24]);
  wait(5 * HOUR); await read(0);
  assert.equal(left(), null); // 0 switches it off, also for who is blocked now
});

test('unblocking works after the engine’s ban ended, and starts the count again', async (t) => {
  const { db, read, left, wait, ban } = await pretend(t);
  ban(); await read(); wait(5 * HOUR); await read(); ban(); await read(); wait(5 * HOUR); await read();
  assert.deepEqual(left(), [2, 19]);
  assert.deepEqual(unblock(db, IP), [IP]);
  await read();
  assert.equal(left(), null);
  wait(HOUR); ban(); await read();
  assert.deepEqual(left(), [1, 4]);
});

test('a ban lifted on the engine is lifted here, and bans by hand and networks keep their own time', async (t) => {
  const { db, bans, read, left, wait, ban } = await pretend(t);
  ban(); await read(); wait(5 * HOUR); await read(); ban(); await read();
  assert.deepEqual(left(), [2, 24]);
  bans.length = 0; await read();
  assert.equal(left(), null);
  for (let i = 0; i < 3; i++) { ban('203.0.113.0/28'); ban('203.0.113.9', 'cscli'); await read(); wait(5 * HOUR); await read(); }
  assert.deepEqual([activeBans(db), db.prepare("SELECT * FROM repeats WHERE value <> ?").all(IP)], [[], []]);
});

test('someone who stayed away for 90 days starts over', async (t) => {
  const { db, read, left, wait, ban } = await pretend(t);
  ban(); await read(); wait(80 * DAY); forgetRepeats(db); ban(); await read();
  assert.deepEqual(left(), [2, 24]);
  wait(92 * DAY); forgetRepeats(db); await read(); ban(); await read();
  assert.deepEqual(left(), [1, 4]);
});

test('coming back in the very second a block ends counts, though the engine’s clock only shows whole seconds', async (t) => {
  const { read, left, wait, ban } = await pretend(t);
  ban(); await read(); wait(4 * HOUR - 1000); ban(); await read(); await read();
  assert.deepEqual(left(), [2, 24]);
});
