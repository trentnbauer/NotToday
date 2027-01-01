import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createOpnsense, type Call } from './opnsense.ts';

test('OPNsense: synchronises a dedicated External alias, test mode removes entries, and lift empties it', async () => {
  const entries = new Set(['192.0.2.1', '2001:db8::1']), calls: string[] = [];
  const call = (async (method: string, path: string, body?: Record<string, string>) => {
    calls.push(`${method} ${path} ${body?.address ?? ''}`);
    if (method === 'GET') return { rows: [...entries].map((value) => ({ value })) } as never;
    if (method === 'POST' && path === 'add/NOTTODAY') { entries.add(body!.address); return { status: 'done' } as never; }
    if (method === 'POST' && path === 'delete/NOTTODAY') { entries.delete(body!.address); return { status: 'done' } as never; }
    throw new Error(`unexpected ${method} ${path}`);
  }) as Call;
  const blocker = createOpnsense(call);
  assert.equal((await blocker.sync(['203.0.113.7'], false)).applied, 0);
  assert.deepEqual([...entries], []);
  assert.equal((await blocker.sync(['203.0.113.7', '2001:db8::2'], true)).applied, 2);
  assert.deepEqual([...entries].sort(), ['2001:db8::2', '203.0.113.7']);
  await blocker.sync(['203.0.113.7'], true);
  assert.deepEqual([...entries], ['203.0.113.7']);
  await blocker.lift(false);
  assert.deepEqual([...entries], []);
});

test('OPNsense: rejects invalid alias names', () => {
  assert.throws(() => createOpnsense((async () => []) as Call, 'bad/name'), /OPNSENSE_ALIAS/);
});
