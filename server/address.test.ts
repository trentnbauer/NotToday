import assert from 'node:assert/strict';
import { test } from 'node:test';
import { known } from './address.ts';
import { openDb } from './db.ts';
import { keep } from './honeypot.ts';

test('a blocked entry shows what that address did, or everyone in the network', () => {
  const db = openDb(':memory:'), at = Date.now() - 60_000;
  const line = (ip: string, n: number, o: object) => JSON.stringify({ src_ip: ip, dst_port: 22, timestamp: new Date(at + n).toISOString(), ...o });
  keep(db, [
    line('203.0.113.7', 0, { eventid: 'cowrie.session.connect' }), line('203.0.113.7', 1, { eventid: 'cowrie.login.failed', username: 'root', password: 'a' }), line('203.0.113.7', 2, { eventid: 'cowrie.login.failed', username: 'root', password: 'b' }),
    line('203.0.113.7', 3, { eventid: 'cowrie.command.input', input: 'uname -a' }), line('203.0.113.7', 4, { eventid: 'cowrie.command.input', input: 'uname -a' }),
    line('203.0.113.70', 5, { eventid: 'cowrie.login.failed', username: 'admin', password: 'c' }), line('198.51.100.7', 6, { eventid: 'cowrie.login.failed', username: 'other', password: 'd' }),
  ]);
  db.exec("INSERT INTO attacks (source, alert, at, value, country, network, reason, scenario, attempts, banned, raised) VALUES ('e', 1, 5, '203.0.113.7', 'NL', 'Example', 'r', 's', 3, 1, '')");
  db.exec("INSERT INTO catches (at, source, value, country, reason) VALUES (5, 'e', '203.0.113.7', 'NL', 'r'), (5, 'f', '203.0.113.7', 'NL', 'r'), (9, 'e', '203.0.113.7', 'NL', 'r')");
  db.exec("INSERT INTO history (at, target, text, who) VALUES (5, '203.0.113.7', 'x', 'Alex'), (6, '203.0.113.70', 'y', '')");

  const one = known(db, ' 203.0.113.7 ');
  assert.equal(one.visits, 1);
  assert.deepEqual(one.usernames.map((x) => ({ ...x })), [{ value: 'root', n: 2 }]);
  assert.deepEqual(one.commands.map((x) => ({ ...x })), [{ value: 'uname -a', n: 2, at: at + 4 }]);
  assert.deepEqual([one.network, one.alertCount, one.blocked, one.history.length], ['Example', 1, 2, 1]);

  const all = known(db, '203.0.113.0/24');
  assert.deepEqual(all.usernames.map((x) => x.value), ['root', 'admin']);
  assert.equal(all.alerts.length, 1);
  assert.equal(known(db, '192.0.2.1').last, null);
  assert.throws(() => known(db, 'x'));
  assert.throws(() => known(db, undefined));
});
