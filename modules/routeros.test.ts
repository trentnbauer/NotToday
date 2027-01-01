// The RouterOS blocker is tested against a pretend REST API.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRouteros, type Call } from './routeros.ts';

test('RouterOS: test mode writes nothing; live mode manages only marked IPv4 and IPv6 entries', async () => {
  const rows: Record<string, { '.id': string; list: string; address: string; comment?: string }[]> = {
    '/ip/firewall/address-list': [{ '.id': '*1', list: 'nottoday', address: '192.0.2.1', comment: 'mine' }],
    '/ipv6/firewall/address-list': [],
  };
  let id = 1;
  const calls: string[] = [];
  const call = (async (method: string, path: string, body?: Record<string, string>) => {
    calls.push(`${method} ${path}`);
    const base = path.replace(/\/\*[^/]+$/, '');
    if (method === 'GET') return structuredClone(rows[path] ?? []) as never;
    if (method === 'PUT') { rows[path].push({ '.id': `*${++id}`, list: body!.list!, address: body!.address!, comment: body!.comment }); return undefined as never; }
    if (method === 'DELETE') { rows[base] = rows[base].filter((x) => `/${x['.id']}` !== path.slice(base.length)); return undefined as never; }
    throw new Error(`unexpected ${method} ${path}`);
  }) as Call;
  const blocker = createRouteros(call);
  const want = ['203.0.113.7', '2001:db8::1'];
  assert.equal((await blocker.sync(want, false)).applied, 0);
  assert.equal(calls.some((x) => x === 'PUT /ip/firewall/address-list'), false);
  assert.equal((await blocker.sync(want, true)).applied, 2);
  assert.deepEqual(rows['/ip/firewall/address-list'].map((x) => [x.address, x.comment]), [['192.0.2.1', 'mine'], ['203.0.113.7', 'NotToday']]);
  assert.deepEqual(rows['/ipv6/firewall/address-list'].map((x) => [x.address, x.comment]), [['2001:db8::1', 'NotToday']]);
  await blocker.sync(['203.0.113.7'], true);
  assert.deepEqual(rows['/ipv6/firewall/address-list'], []);
  await blocker.lift(false);
  assert.deepEqual(rows['/ip/firewall/address-list'].map((x) => x.comment), ['mine']);
});

test('RouterOS: refuses an unsafe address-list name', () => {
  assert.throws(() => createRouteros((async () => []) as Call, 'bad/name'), /ROUTEROS_LIST/);
});
