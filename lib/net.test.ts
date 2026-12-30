import assert from 'node:assert/strict';
import { test } from 'node:test';
import { allowIndex, contains, formatNet, isPrivate, parseNet, subtract } from './net.ts';

const n = (s: string) => parseNet(s)!;
const cut = (net: string, ...allowed: string[]) => subtract(n(net), allowed.map(n)).map(formatNet);

test('reads and writes addresses and networks the same way every time', () => {
  for (const [given, want] of [['203.0.113.7', '203.0.113.7'], ['203.0.113.7/24', '203.0.113.0/24'], ['2001:DB8:0:0::5', '2001:db8::5'], ['2001:db8::1/32', '2001:db8::/32'], ['::ffff:203.0.113.7', '203.0.113.7'], ['::ffff:203.0.113.7/120', '203.0.113.0/24'], ['0.0.0.0/0', '0.0.0.0/0'], ['::/0', '::/0'], ['::1', '::1']]) assert.equal(formatNet(n(given)), want, given);
  for (const bad of ['', 'x', '1.2.3', '1.2.3.4/33', '1.2.3.4/', '1.2.3.4/-1', '1.2.3.4 5.6.7.8', '::/129', 'fe80::1%eth0', '1.2.3.4\n; flush', '::ffff:1.2.3.4/64']) assert.equal(parseNet(bad), null, bad);
});

test('knows what holds what, and never mixes IPv4 with IPv6', () => {
  assert.ok(contains(n('203.0.113.0/24'), n('203.0.113.7')));
  assert.ok(!contains(n('203.0.113.7'), n('203.0.113.0/24')));
  assert.ok(!contains(n('::/0'), n('203.0.113.7')));
  for (const home of ['192.168.1.1', '10.0.0.0/8', '127.0.0.1', '::1', 'fd00::1', '100.64.0.1']) assert.ok(isPrivate(n(home)), home);
  assert.ok(!isPrivate(n('203.0.113.7')));
});

test('cuts an allowed address out of a banned network', () => {
  assert.deepEqual(cut('203.0.113.0/30', '203.0.113.1'), ['203.0.113.0', '203.0.113.2/31']);
  assert.deepEqual(cut('203.0.113.7', '203.0.113.0/24'), []);
  assert.deepEqual(cut('203.0.113.7', '198.51.100.1', '2001:db8::/32'), ['203.0.113.7']);
  assert.equal(cut('2001:db8::/32', '2001:db8::1').length, 96);
});

test('the index finds the same allowed networks as trying them all', () => {
  const rnd = (() => { let x = 7; return (m: number) => (x = (x * 48271) % 2147483647) % m; })();
  const some = (k: number) => Array.from({ length: k }, () => n(`45.${rnd(3)}.${rnd(6)}.${rnd(256)}/${16 + rnd(17)}`));
  const allowed = some(60), find = allowIndex(allowed);
  for (const net of some(400)) assert.deepEqual(subtract(net, find(net)).map(formatNet), subtract(net, allowed).map(formatNet));
});
