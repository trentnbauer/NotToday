import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPfsense, type Call } from './pfsense.ts';

test('pfSense: replaces only a dedicated Network alias, applies changes, and lifts it', async () => {
  let alias = { id: 4, name: 'NOTTODAY', type: 'network', descr: 'NotToday blocks', address: ['192.0.2.1'], detail: ['old'] };
  const calls: string[] = [];
  const call = (async (method: string, path: string, body?: Record<string, unknown>) => {
    calls.push(`${method} ${path}`);
    if (method === 'GET') return { data: [structuredClone(alias)] } as never;
    if (method === 'PATCH') { alias = { ...alias, ...body } as typeof alias; return { data: alias } as never; }
    if (method === 'POST' && path === '/firewall/apply') return { data: { status: 'ok' } } as never;
    throw new Error(`unexpected ${method} ${path}`);
  }) as Call;
  const blocker = createPfsense(call);
  assert.equal((await blocker.sync(['203.0.113.7', '2001:db8::1'], false)).applied, 0);
  assert.deepEqual(alias.address, []);
  assert.ok(calls.includes('POST /firewall/apply'));
  assert.equal((await blocker.sync(['203.0.113.7', '2001:db8::1'], true)).applied, 2);
  assert.deepEqual(alias.address, ['2001:db8::1', '203.0.113.7']);
  assert.deepEqual(alias.detail, ['NotToday', 'NotToday']);
  const before = calls.length;
  await blocker.sync(['203.0.113.7', '2001:db8::1'], true);
  assert.equal(calls.length, before + 1); // GET only; unchanged aliases are not written or applied
  await blocker.lift(false);
  assert.deepEqual(alias.address, []);
});

test('pfSense: requires a dedicated Network alias', async () => {
  const call = (async () => ({ data: [{ id: 1, name: 'OTHER', type: 'network' }] })) as Call;
  await assert.rejects(createPfsense(call).sync([], true), /No unique pfSense alias/);
  assert.throws(() => createPfsense(call, 'bad/name'), /PFSENSE_ALIAS/);
});
