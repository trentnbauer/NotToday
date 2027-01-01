import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openDb } from './db.ts';
import { addStops, forgetStops, stops } from './stops.ts';

test('connections stopped are added up per column, and the old daily numbers are kept', () => {
  const db = openDb(':memory:'), now = new Date(2026, 5, 15, 10, 20).getTime(), HOUR = 3_600_000;
  db.exec("INSERT INTO servers (id, name) VALUES (1, 'a'), (2, 'b')");
  addStops(db, 1, 5, now); addStops(db, 1, 2, now + 60_000); addStops(db, 2, 3, now - HOUR); addStops(db, 2, 9, now - 500 * 24 * HOUR);
  const hour = new Date(2026, 5, 15, 10).getTime();
  assert.deepEqual(stops(db, [hour - 2 * HOUR, hour - HOUR, hour]).counts, [0, 3, 7]);
  forgetStops(db, now);
  assert.deepEqual(stops(db, [0]), { counts: [10], since: new Date(2026, 5, 15, 9, 15).getTime() });
  for (const bad of [[], [2, 1], ['x'], 'x', undefined]) assert.throws(() => stops(db, bad), /Choose a period/);
});
