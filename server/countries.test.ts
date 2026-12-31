import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { createHandler } from './app.ts';
import { createCountries, readCountry } from './countries.ts';
import { openDb } from './db.ts';
import { openSettings, openVault } from './settings.ts';

const file = (code: string, ...nets: string[]) => JSON.stringify({ countryCode: code, prefixes: { ipv4: nets.filter((x) => !x.includes(':')), ipv6: nets.filter((x) => x.includes(':')) } });

/** The app with a pretend GitHub, signed in from `me`. */
async function app(t: TestContext, files: Record<string, string>, me = '192.0.2.1') {
  const db = openDb(':memory:'), password = 'x'.repeat(12), asked: string[] = [];
  const doFetch = (async (url: string) => { const code = /country\/(\w+)\/aggregated\.json$/.exec(url)![1].toUpperCase(); asked.push(code); return new Response(files[code] ?? '', { status: files[code] ? 200 : 404 }); }) as typeof fetch;
  const countries = createCountries(db, doFetch);
  const s = createServer(createHandler({ db, engines: [], settings: openSettings(db, { APP_PASSWORD: password, TRUST_PROXY: 'true' }, openVault(db, 'y'.repeat(32))), countries }));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.close(); s.closeAllConnections(); });
  const call = async (path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const r = await fetch(`http://127.0.0.1:${(s.address() as AddressInfo).port}${path}`, { ...(body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) }), headers: { 'content-type': 'application/json', 'x-forwarded-for': me, ...headers } }), text = await r.text();
    return { status: r.status, headers: r.headers, text, json: r.headers.get('content-type')?.includes('json') ? JSON.parse(text) : null };
  };
  const cookie = (await call('/api/login', { password })).headers.get('set-cookie')!.split(';')[0], ui = (path: string, body?: unknown) => call(path, body, { cookie });
  const add = async (kind: string) => {
    const authorization = `Bearer ${(await ui('/api/servers/add', { name: kind, kind })).json.key}`, id = (db.prepare('SELECT max(id) AS id FROM servers').get() as { id: number }).id;
    const ask = async (path: string, body?: unknown) => call(path, body, { authorization });
    return { id, ask, name: async () => (await ask('/api/v1/blocklist')).headers.get('x-countries'), nets: async () => (await ask('/api/v1/countries')).text.split('\n').filter(Boolean) };
  };
  return { db, countries, files, asked, ui, add };
}

test('a country’s file is used whole or not at all', () => {
  assert.deepEqual(readCountry('AD', file('AD', '198.51.100.0/24', '10.0.0.0/8', '2001:db8::/32')).entries, ['198.51.100.0/24', '2001:db8::/32']);
  for (const text of ['<html>', '{}', file('CN', '198.51.100.0/24'), file('AD'), file('AD', '198.51.100.0/24', '0.0.0.0/0'), file('AD', '::/3'), file('AD', 'x')]) assert.throws(() => readCountry('AD', text), /can’t be read/, text);
});

test('a server gets its countries apart from its list, without who is never blocked', async (t) => {
  const { ui, add } = await app(t, { AD: file('AD', '198.51.100.0/24', '2001:db8::/32'), CN: file('CN', '203.0.113.0/24') }), a = await add('linux'), b = await add('cloudflare');
  assert.equal(await a.name(), null);
  await ui('/api/never/add', { target: '198.51.100.128/25', note: '' });
  assert.deepEqual((await ui('/api/servers/countries/look', { countries: ['AD', 'CN'] })).json, { networks: 3, v4: 512 / 2 ** 32, own: '' });
  assert.equal((await ui('/api/servers/countries', { id: a.id, countries: ['CN', 'AD'] })).status, 200);
  const first = await a.name();
  assert.ok(first);
  assert.deepEqual([await a.nets(), (await a.ask('/api/v1/blocklist')).text, (await a.ask('/api/v1/blocklist')).headers.get('x-mode'), await b.name()], [['198.51.100.0/25', '2001:db8::/32', '203.0.113.0/24'], '', 'test', null]);
  assert.equal(await a.name(), first); // nothing changed, so nothing to fetch
  await ui('/api/never/add', { target: '203.0.113.0/24', note: '' });
  assert.notEqual(await a.name(), first);
  assert.deepEqual(await a.nets(), ['198.51.100.0/25', '2001:db8::/32']);
  await a.ask('/api/v1/status', { applied: 0, stopped: 0, countries: 2 });
  const s = (await ui('/api/state')).json.servers.find((x: { id: number }) => x.id === a.id);
  assert.deepEqual([s.countries, s.networks, s.lands, s.held, s.over], [['AD', 'CN'], 3, 2, 0, 0]);
  await ui('/api/servers/countries', { id: a.id, countries: [] });
  assert.deepEqual([await a.name(), await a.nets()], [null, []]);
});

test('Cloudflare gets codes and who to let through, and Proxmox and UniFi can’t', async (t) => {
  const { ui, add } = await app(t, { AD: file('AD', '198.51.100.0/24') }), cf = await add('cloudflare'), pve = await add('proxmox'), unifi = await add('unifi');
  await ui('/api/never/add', { target: '203.0.113.9', note: '' });
  await ui('/api/servers/countries', { id: cf.id, countries: ['AD'] });
  assert.deepEqual(await cf.nets(), ['AD', '203.0.113.9']);
  for (const { id } of [pve, unifi]) assert.equal((await ui('/api/servers/countries', { id, countries: ['AD'] })).status, 400);
  for (const countries of ['AD', [5], ['ad'], ['../x']]) assert.equal((await ui('/api/servers/countries', { id: cf.id, countries })).status, 400);
  assert.match((await ui('/api/servers/countries', { id: cf.id, countries: ['FR'] })).json.error, /France/);
});

test('nobody blocks themselves with their own country', async (t) => {
  const { ui, add } = await app(t, { AD: file('AD', '198.51.100.0/24') }, '198.51.100.7'), a = await add('linux');
  assert.equal((await ui('/api/servers/countries/look', { countries: ['AD'] })).json.own, '198.51.100.7');
  await ui('/api/servers/countries', { id: a.id, countries: ['AD'] });
  assert.ok((await ui('/api/state')).json.never.some((n: { target: string }) => n.target === '198.51.100.7'));
  assert.ok(!(await a.nets()).includes('198.51.100.0/24') && !(await a.nets()).includes('198.51.100.7'));
});

test('reads the countries again every day, and a sudden growth or a broken file keeps the last copy', async (t) => {
  const { db, countries, files, ui, add, asked } = await app(t, { AD: file('AD', '198.51.100.0/24') }), a = await add('linux'), later = (h: number) => Date.now() + h * 3_600_000;
  await ui('/api/servers/countries', { id: a.id, countries: ['AD'] });
  const n = asked.length;
  await countries.tick(later(1)); assert.equal(asked.length, n);
  files.AD = file('AD', '198.51.100.0/24', '203.0.113.0/24'); await countries.tick(later(25));
  assert.equal((await a.nets()).length, 2);
  files.AD = file('AD', '64.0.0.0/8'); await countries.tick(later(50));
  assert.deepEqual([(await a.nets()).length, countries.problems()[0][0]], [2, 'country:AD']);
  assert.match(countries.problems()[0][1], /Andorra suddenly has far more networks/);
  await ui('/api/servers/countries', { id: a.id, countries: ['AD'] }); // someone looked and accepts it
  assert.deepEqual([await a.nets(), countries.problems()], [['64.0.0.0/8'], []]);
  files.AD = ''; await countries.tick(later(80));
  assert.deepEqual([await a.nets(), countries.problems().length], [['64.0.0.0/8'], 1]);
  await ui('/api/servers/countries', { id: a.id, countries: [] }); await countries.tick();
  assert.equal(db.prepare('SELECT * FROM countries').all().length, 0);
});
