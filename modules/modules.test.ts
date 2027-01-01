// The blockers against a pretend NotToday, Cloudflare, Proxmox and UniFi that keep what they are told.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { createCloudflare } from './cloudflare.ts';
import { type Blocker, createRunner, KEEP, readList } from './module.ts';
import { type Call, createProxmox, proxmox } from './proxmox.ts';
import { type Call as UniFiCall, createUnifi, unifi } from './unifi.ts';

type Row = Record<string, any>;
const HOUR = 3_600_000;

test('a list is only taken when it can be trusted', () => {
  assert.deepEqual(readList('live', '203.0.113.7\n2001:db8::/32\n'), { live: true, entries: ['203.0.113.7', '2001:db8::/32'] });
  assert.deepEqual(readList('test', ''), { live: false, entries: [] });
  for (const [mode, text] of [[null, ''], ['on', ''], ['live', '<html>'], ['live', '192.168.1.1'], ['live', '0.0.0.0/0'], ['live', '203.0.0.0/7']] as const) assert.equal(readList(mode, text), null, text);
});

test('a check for a person is only asked for when NotToday says so', async () => {
  let action: string | null = null;
  const got: unknown[] = [], blocker: Blocker = { sync: async (...x) => { got.push(x[2]); return { applied: 0 }; }, lift: async () => {} };
  const r = createRunner(blocker, { url: 'http://nt', key: 'k', say: () => {}, doFetch: (async () => new Response('', { headers: { 'x-mode': 'live', ...(action ? { 'x-action': action } : {}) } })) as typeof fetch });
  for (action of [null, 'challenge', 'other']) await r.tick();
  assert.deepEqual(got, [false, true, false]);
});

test('keeps the last list for 4 hours, lifts it when removed, and reports problems and counts once', async () => {
  let now = 1e12, answer = () => new Response('203.0.113.7\n', { headers: { 'x-mode': 'live' } }), fail = '', heard = true;
  const calls: string[] = [], sent: Row[] = [], said: string[] = [];
  const blocker: Blocker = { sync: async (e, live) => { calls.push(`sync ${e.length} ${live}`); if (fail) throw new Error(fail); return { applied: e.length, stopped: 2 }; }, lift: async (gone) => { calls.push(`lift ${gone}`); } };
  const doFetch = (async (url: string, init: RequestInit = {}) => {
    if (!heard) throw new TypeError('down');
    if (init.method === 'POST') { sent.push(JSON.parse(String(init.body))); return Response.json({}); }
    return answer();
  }) as typeof fetch;
  const r = createRunner(blocker, { url: 'http://nt/', key: 'k', doFetch, now: () => now, say: (x) => said.push(x) });
  await r.tick(); await r.tick();
  assert.deepEqual(sent, [{ applied: 1, stopped: 2, problem: '' }, { applied: 1, stopped: 2, problem: '' }]); // not 4: the first two were delivered
  fail = 'broken';
  await r.tick(); await r.tick();
  assert.deepEqual([sent.at(-1), calls.length, said.filter((x) => x === 'broken').length], [{ applied: 1, stopped: 0, problem: 'broken' }, 3, 1]); // waits a minute before the next try
  fail = ''; now += 61_000; await r.tick();
  assert.equal(sent.at(-1)!.problem, '');
  const good = answer;
  answer = () => new Response('<html>', { status: 200 }); await r.tick();
  heard = false; now += KEEP - 1000; await r.tick();
  assert.ok(!calls.some((x) => x.startsWith('lift')));
  now += 2000; await r.tick(); await r.tick();
  assert.deepEqual(calls.filter((x) => x.startsWith('lift')), ['lift false']);
  heard = true; answer = good; await r.tick();
  answer = () => new Response('', { status: 401 }); await r.tick();
  assert.equal(calls.at(-1), 'lift true');
});

/** A pretend Cloudflare account with two domains. Changes to a list finish only when asked about a second time, as the real ones take a while. */
function pretendCloudflare() {
  const c = { lists: [] as Row[], sets: {} as Record<string, Row>, items: [] as Row[], calls: [] as string[], visits: [] as Row[], noAnalytics: false, n: 0, busy: 0 };
  const doFetch = (async (url: string | URL, init: RequestInit = {}) => {
    const u = new URL(String(url)), path = u.pathname.replace('/client/v4', ''), method = init.method ?? 'GET', body = init.body ? JSON.parse(String(init.body)) : undefined;
    c.calls.push(`${method} ${path}`);
    const yes = (result: unknown, more = {}) => Response.json({ success: true, result, ...more }), no = (status: number, message: string) => Response.json({ success: false, errors: [{ message }] }, { status });
    if (path === '/graphql') return c.noAnalytics ? Response.json({ data: null, errors: [{ message: 'not allowed', extensions: { code: 'authz' } }] }) : Response.json({ data: { viewer: { zones: [{ visits: c.visits }] } }, errors: null });
    if (path === '/zones') { const all = ['one.example', 'two.example'].map((name, i) => ({ id: `z${i + 1}`, name })), name = u.searchParams.get('name'); return yes(name ? all.filter((z) => z.name === name) : all); }
    const set = /^\/zones\/(\w+)\/rulesets(\/phases\/\w+\/entrypoint)?(?:\/\w+\/rules(?:\/(\w+))?)?$/.exec(path);
    if (set) {
      const [, zone, entry, rule] = set, s = c.sets[zone];
      if (entry) return s ? yes(s) : no(404, 'could not find entrypoint ruleset');
      if (path.endsWith('/rulesets')) return yes(c.sets[zone] = { id: `s${zone}`, rules: body.rules.map((r: Row) => ({ id: `r${++c.n}`, ...r })) });
      if (method === 'POST') { const { position, ...r } = body; s.rules.splice(position?.before === '' ? 0 : s.rules.length, 0, { id: `r${++c.n}`, ...r }); }
      if (method === 'PATCH') Object.assign(s.rules.find((r: Row) => r.id === rule)!, body);
      if (method === 'DELETE') s.rules = s.rules.filter((r: Row) => r.id !== rule);
      return yes(s);
    }
    if (path.endsWith('/rules/lists')) { if (method === 'GET') return yes(c.lists); c.lists.push({ id: 'l1', ...body }); return yes(c.lists.at(-1)); }
    if (path.includes('/bulk_operations/')) return yes({ status: c.busy-- > 0 ? 'running' : 'completed' });
    if (path.endsWith('/items')) {
      if (method === 'GET') { const at = Number(u.searchParams.get('cursor') ?? 0), next = at + 2; return yes(c.items.slice(at, next), { result_info: { cursors: next < c.items.length ? { after: String(next) } : {} } }); }
      if (c.busy > 0) return no(429, 'pending');
      if (method === 'POST') c.items.push(...body.map((x: Row) => ({ id: `i${++c.n}`, ip: x.ip }))); else c.items = c.items.filter((x) => !body.items.some((y: Row) => y.id === x.id));
      c.busy = 1;
      return yes({ operation_id: 'o1' });
    }
    if (method === 'DELETE') { c.lists = []; c.items = []; return yes({}); }
    return no(400, `unexpected ${method} ${path}`);
  }) as typeof fetch;
  return Object.assign(c, { doFetch });
}

test('Cloudflare: one list and one rule per domain, off in test mode, and nobody else’s touched', async () => {
  const cf = pretendCloudflare(); let now = 1e12;
  cf.sets.z1 = { id: 'sz1', rules: [{ id: 'own', description: 'Mine', action: 'skip', expression: 'true', enabled: true }] };
  const b = createCloudflare({ token: 't', account: 'a', domains: ['www.one.example', 'one.example', 'two.example'], doFetch: cf.doFetch, now: () => now, wait: 0 });
  const five = ['203.0.113.1', '203.0.113.2', '203.0.113.3', '198.51.100.0/24', '2001:db8::1'];
  assert.equal((await b.sync(five, false)).applied, 5);
  assert.deepEqual(cf.items.map((x) => x.ip), five);
  const ours = () => ['z1', 'z2'].map((z) => cf.sets[z].rules.filter((r: Row) => r.description === 'Blocked by NotToday').map((r: Row) => [r.action, r.expression, r.enabled]));
  assert.deepEqual(ours(), Array(2).fill([['block', '(ip.src in $nottoday)', false]]));
  assert.equal(cf.sets.z1.rules[0].description, 'Blocked by NotToday'); // first, so a rule that skips others can't come before it
  await b.sync(five, true);
  assert.deepEqual(ours().map((r) => r[0][2]), [true, true]);
  const n = cf.calls.length;
  await b.sync(five, true);
  assert.equal(cf.calls.length, n); // nothing changed, nothing asked
  assert.equal((await b.sync(five.slice(1), true)).applied, 4); // too soon after the last change
  assert.equal(cf.items.length, 5);
  now += 31_000; await b.sync(five.slice(1), true);
  assert.deepEqual(cf.items.map((x) => x.ip), five.slice(1));
  await b.sync(five.slice(1), true, true);
  assert.deepEqual(ours(), Array(2).fill([['managed_challenge', '(ip.src in $nottoday)', true]]));
  await b.sync(five.slice(1), true);
  assert.deepEqual(ours(), Array(2).fill([['block', '(ip.src in $nottoday)', true]]));
  await b.lift(false);
  assert.deepEqual([ours(), cf.sets.z1.rules.length, cf.lists.length], [[[], []], 1, 1]);
  await b.lift(true);
  assert.equal(cf.lists.length, 0);
});

test('countries are fetched only when their list has another name, and the last ones stay when that fails', async () => {
  let version: string | null = null, body = 'CN\nRU\n203.0.113.7\n', status = 200, asked = 0;
  const got: unknown[] = [], sent: Row[] = [], blocker: Blocker = { sync: async (...x) => { got.push(x[3]); return { applied: 0, countries: x[3]?.codes.length ?? 0 }; }, lift: async () => {} };
  const r = createRunner(blocker, { url: 'http://nt', key: 'k', say: () => {}, doFetch: (async (url: string, init: RequestInit = {}) => {
    if (init.method === 'POST') { sent.push(JSON.parse(String(init.body))); return Response.json({}); }
    if (url.endsWith('/countries')) { asked++; return new Response(body, { status }); }
    return new Response('', { headers: { 'x-mode': 'live', ...(version ? { 'x-countries': version } : {}) } });
  }) as typeof fetch });
  await r.tick(); version = 'a'; await r.tick(); await r.tick();
  const first = { codes: ['CN', 'RU'], keep: ['203.0.113.7'] };
  assert.deepEqual([got, asked, sent.at(-1)!.countries], [[undefined, first, first], 1, 2]);
  version = 'b'; status = 500; await r.tick(); status = 200; body = '<html>'; await r.tick();
  assert.deepEqual(got.at(-1), first);
  body = 'CN\n'; await r.tick(); assert.deepEqual(got.at(-1), { codes: ['CN'], keep: [] });
  version = null; await r.tick(); assert.equal(got.at(-1), undefined);
});

test('Cloudflare: countries are in the same rule, never-block addresses win, and too many of those block no country', async () => {
  const cf = pretendCloudflare(); let now = 1e12;
  const b = createCloudflare({ token: 't', account: 'a', domains: ['one.example'], doFetch: cf.doFetch, now: () => now, wait: 0 }), rule = () => [cf.sets.z1.rules[0].expression, cf.sets.z1.rules[0].enabled];
  const lands = { codes: ['CN', 'RU'], keep: ['203.0.113.7', '2001:db8::/32'] }, whole = '(ip.src in $nottoday) or (ip.src.country in {"CN" "RU"} and not ip.src in {203.0.113.7 2001:db8::/32})';
  assert.equal((await b.sync([], false, false, lands)).countries, 2);
  assert.deepEqual(rule(), [whole, false]); // test mode
  await b.sync([], true, false, lands); assert.deepEqual(rule(), [whole, true]);
  const visit = (clientIP: string, clientCountryName: string, count: number) => ({ count, dimensions: { clientIP, clientCountryName } });
  cf.visits = [visit('198.51.100.9', 'CN', 7), visit('203.0.113.7', 'CN', 30), visit('192.0.2.1', 'NL', 90)];
  now += 10 * 60_000; await b.sync([], true, false, lands);
  now += 10 * 60_000; assert.equal((await b.sync([], true, false, lands)).stopped, 7);
  const long = await b.sync([], true, false, { codes: ['CN'], keep: Array.from({ length: 400 }, (_, i) => `198.51.${100 + (i >> 8)}.${i % 256}`) });
  assert.deepEqual([rule(), long.countries, /No country is blocked/.test(long.problem!)], [['(ip.src in $nottoday)', true], 0, true]);
  assert.deepEqual([(await b.sync([], true)).problem, rule()[0]], ['', '(ip.src in $nottoday)']);
});

test('Cloudflare: a domain taken out of the settings loses its rule, and a list of someone else’s stops it', async () => {
  const cf = pretendCloudflare(), make = (domains: string[]) => createCloudflare({ token: 't', account: 'a', domains, doFetch: cf.doFetch, wait: 0 });
  await make(['one.example', 'two.example']).sync([], true);
  await make(['one.example']).sync([], true);
  assert.deepEqual([cf.sets.z1.rules.length, cf.sets.z2.rules.length], [1, 0]);
  await make(['one.example']).lift(false); // a new start can lift what an earlier one left
  assert.equal(cf.sets.z1.rules.length, 0);
  cf.lists = [{ id: 'x', name: 'nottoday', description: 'Mine' }];
  await assert.rejects(make(['one.example']).sync([], true), /didn’t make/);
  await assert.rejects(make(['other.example']).sync([], true), /No domain for other.example/);
});

test('Cloudflare: counts visits from addresses that were on the list already', async () => {
  const cf = pretendCloudflare(); let now = 1e12;
  const b = createCloudflare({ token: 't', account: 'a', domains: ['one.example'], doFetch: cf.doFetch, now: () => now, wait: 0 });
  cf.visits = [{ count: 7, dimensions: { clientIP: '198.51.100.9' } }, { count: 3, dimensions: { clientIP: '203.0.113.1' } }, { count: 90, dimensions: { clientIP: '192.0.2.1' } }];
  assert.equal((await b.sync(['198.51.100.0/24'], true)).stopped, 0);
  now += 10 * 60_000; assert.equal((await b.sync(['198.51.100.0/24'], true)).stopped, 0); // nothing was on it before
  now += 10 * 60_000; assert.equal((await b.sync(['198.51.100.0/24', '203.0.113.1'], true)).stopped, 7);
  const visit = (action: string, count: number) => ({ count, dimensions: { clientIP: '203.0.113.1', securityAction: action } });
  cf.visits = [visit('managedChallenge', 5), visit('managed_challenge', 2), visit('managedChallengeNonInteractiveSolved', 40), visit('managedChallengeBypassed', 80), visit('block', 1)];
  now += 10 * 60_000; assert.equal((await b.sync(['203.0.113.1'], true, true)).stopped, 8); // who passed the check wasn't stopped
  cf.noAnalytics = true; now += 10 * 60_000;
  assert.equal((await b.sync(['198.51.100.0/24'], true)).stopped, undefined);
});

/** A pretend Proxmox: the calls the blocker makes, answered as pve-firewall's own code does. */
function pretendProxmox(sets: Record<string, Row[]> = {}) {
  const p = { sets, enable: 1, calls: [] as string[] };
  const call = (async (method: string, path: string, params: Row = {}) => {
    p.calls.push(`${method} ${path}`);
    if (path === '/cluster/firewall/options') return { enable: p.enable };
    if (path === '/cluster/firewall/aliases') return [{ name: 'Office', cidr: '192.0.2.64/26' }, { name: 'home', cidr: '2001:db8::7' }];
    if (path === '/cluster/status') return [{ type: 'cluster', name: 'c' }, { type: 'node', ip: '198.51.100.10' }];
    const [, name, cidr] = /^\/cluster\/firewall\/ipset(?:\/([^/]+)(?:\/(.+))?)?$/.exec(path)!;
    if (!name) { if (method === 'GET') return Object.keys(p.sets).map((x) => ({ name: x })); if (p.sets[params.name]) throw new Error('already exists'); p.sets[params.name] = []; return null; }
    const set = p.sets[name];
    if (!set) throw new Error('no such IPSet');
    if (method === 'GET') return structuredClone(set);
    if (method === 'POST') { if (set.some((x) => x.cidr === params.cidr)) throw new Error('already exists'); set.unshift(params); return null; }
    if (cidr) p.sets[name] = set.filter((x) => x.cidr !== cidr); else if (set.length && !params.force) throw new Error('not empty'); else delete p.sets[name];
    return null;
  }) as Call;
  return Object.assign(p, { call });
}

test('Proxmox: fills the blacklist only when live, and leaves other entries alone', async () => {
  const p = pretendProxmox({ blacklist: [{ cidr: '192.0.2.1', comment: 'mine' }] }), b = createProxmox(p.call), all = ['203.0.113.1', '192.0.2.1', '2001:db8::1'];
  assert.deepEqual([(await b.sync(all, false)).applied, p.sets.blacklist.length], [0, 1]);
  assert.deepEqual(await b.sync(all, true), { applied: 3, problem: '' });
  assert.deepEqual(p.sets.blacklist.map((x) => [x.cidr, x.comment]), [['2001:db8::1', 'NotToday'], ['203.0.113.1', 'NotToday'], ['192.0.2.1', 'mine']]);
  await b.sync(['203.0.113.1'], true);
  assert.equal(p.sets.blacklist.length, 2);
  await createProxmox(p.call).lift(false); // also what an earlier run left
  assert.deepEqual(p.sets.blacklist.map((x) => x.cidr), ['192.0.2.1']);
  const alone = pretendProxmox(), c = createProxmox(alone.call);
  await c.sync(all, true); await c.lift(false);
  assert.deepEqual(alone.sets, { blacklist: [] });
});

test('Proxmox: never blocks the hosts or where they are managed from, and never switches the firewall on', async () => {
  const p = pretendProxmox({ management: [{ cidr: '203.0.113.128/25' }, { cidr: 'dc/office' }, { cidr: 'home' }, { cidr: 'gone' }] }), b = createProxmox(p.call);
  await b.sync(['198.51.100.10', '203.0.113.0/24', '203.0.113.200', '192.0.2.70', '2001:db8::7'], true);
  assert.deepEqual(p.sets.blacklist.map((x) => x.cidr), ['203.0.113.0/25']);
  p.enable = 0;
  const off = createProxmox(p.call);
  assert.match((await off.sync(['192.0.2.7'], true)).problem!, /switched off/);
  assert.ok(!p.calls.includes('PUT /cluster/firewall/options'));
  p.enable = 1;
  assert.equal((await off.sync(['192.0.2.7'], true)).problem, '');
});

test('Proxmox: a long list takes several rounds, and a stop ends one early', async () => {
  let now = 1e12;
  const p = pretendProxmox(), slow = (async (m: string, path: string, q?: Record<string, string>) => { now += 1000; return p.call(m, path, q); }) as Call, b = createProxmox(slow, { now: () => now });
  const list = Array.from({ length: 50 }, (_, i) => `203.0.113.${i}`), first = (await b.sync(list, true)).applied;
  assert.ok(first > 5 && first < 25, String(first));
  now += HOUR / 100; await b.sync(list, true); await b.sync(list, true); await b.sync(list, true);
  assert.equal((await b.sync(list, true)).applied, 50);
  b.stopping!();
  assert.equal((await b.sync([], true)).applied, 0);
  assert.equal(p.sets.blacklist.length, 50);
  await b.lift(false);
  assert.equal(p.sets.blacklist.length, 0);
});

/** An https server with a certificate it made itself. `on` gets each request as one line: method, path, body and the header that holds the secret. */
async function ownCertificate(t: TestContext, on: (line: string, res: ServerResponse) => void, header: string) {
  const dir = mkdtempSync(join(tmpdir(), 'nt-')), key = join(dir, 'k'), cert = join(dir, 'c');
  t.after(() => rmSync(dir, { recursive: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=pve'], { stdio: 'ignore' });
  const print = execFileSync('openssl', ['x509', '-in', cert, '-noout', '-fingerprint', '-sha256'], { encoding: 'utf8' }).split('=')[1].trim();
  const s = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => { let body = ''; req.setEncoding('utf8').on('data', (d) => { body += d; }).on('end', () => on(`${req.method} ${req.url} ${body} ${req.headers[header]}`, res)); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.closeAllConnections(); s.close(); });
  return { url: `https://127.0.0.1:${(s.address() as AddressInfo).port}`, print };
}

test('Proxmox: its own certificate is accepted only by its fingerprint, before the token is sent', async (t) => {
  const seen: string[] = [];
  let status = 200;
  const { url, print } = await ownCertificate(t, (line, res) => { seen.push(line); res.writeHead(status, 'Because').end(JSON.stringify({ data: 5 })); }, 'authorization'), good = proxmox(url, 'id=x', print);
  await assert.rejects(proxmox(url, 'id=x')('GET', '/a'), /PROXMOX_FINGERPRINT/);
  await assert.rejects(proxmox(url, 'id=x', print.replace(/^../, print.startsWith('00') ? '11' : '00'))('GET', '/a'), /another fingerprint/);
  assert.deepEqual(seen, []);
  assert.equal(await good('GET', '/a'), 5);
  await good('POST', '/b', { cidr: '2001:db8::/32' }); await good('DELETE', '/b/203.0.113.0/24', { force: 1 });
  assert.deepEqual(seen, ['GET /api2/json/a  PVEAPIToken=id=x', 'POST /api2/json/b cidr=2001%3Adb8%3A%3A%2F32 PVEAPIToken=id=x', 'DELETE /api2/json/b/203.0.113.0/24?force=1  PVEAPIToken=id=x']);
  status = 403; await assert.rejects(good('GET', '/a'), /refused the API token/);
  status = 500; await assert.rejects(good('GET', '/a'), /Proxmox said: Because/);
});

/** A pretend UniFi console, as strict as the official API's description: no empty list, no list deleted while a policy uses it, no more than 200 on a page. */
function pretendUnifi({ zones = ['External', 'Internal', 'Gateway'], sites = ['Default'] } = {}) {
  const u = { zones: zones.map((name) => ({ id: `z-${name}`, name })), sites: sites.map((name, i) => ({ id: `s${i}`, name, internalReference: i ? name : 'default' })), lists: [] as Row[], policies: [] as Row[], calls: [] as string[], n: 0 };
  const call = (async (method: string, path: string, body?: Row) => {
    const at = new URL(path, 'http://u'), [, , , kind, id] = /^\/sites(\/(s0)\/(firewall\/zones|firewall\/policies|traffic-matching-lists)(?:\/([\w-]+))?)?$/.exec(at.pathname)!.map((x, i) => (i ? x : ''));
    if (method !== 'GET') u.calls.push(`${method} ${kind}`);
    const table: Row[] = !kind ? u.sites : kind.endsWith('zones') ? u.zones : kind.endsWith('policies') ? u.policies : u.lists;
    if (method === 'GET') { const from = Number(at.searchParams.get('offset')), limit = Number(at.searchParams.get('limit')); assert.ok(limit <= 200); return structuredClone({ data: table.slice(from, from + Math.min(limit, 2)), totalCount: table.length }); }
    if (method === 'DELETE') {
      if (table === u.lists && u.policies.some((p) => p.source.trafficFilter?.ipAddressFilter.trafficMatchingListId === id)) throw new Error('in use');
      const i = table.findIndex((x) => x.id === id); assert.ok(i >= 0); table.splice(i, 1); return undefined;
    }
    if (table === u.lists) assert.ok(body!.items.length > 0 && !('id' in body!));
    if (method === 'PUT') return Object.assign(table.find((x) => x.id === id)!, body);
    table.push({ id: `n${++u.n}`, ...body }); return table.at(-1);
  }) as UniFiCall;
  return Object.assign(u, { call });
}

test('UniFi: blocks from the internet to every zone only when live, and leaves other lists and policies alone', async () => {
  const u = pretendUnifi(); let now = 1e12;
  u.lists.push({ id: 'own', name: 'NotToday friends', items: [{ value: '192.0.2.1' }] });
  u.policies.push({ id: 'mine', enabled: true, name: 'NotToday', source: { zoneId: 'z-External' }, destination: { zoneId: 'z-Internal' } });
  const b = createUnifi(u.call, { now: () => now }), all = ['203.0.113.1', '198.51.100.0/24', '2001:db8::1'];
  assert.deepEqual([await b.sync(all, false), u.calls], [{ applied: 0 }, []]);
  assert.equal((await b.sync(all, true)).applied, 3); // going live doesn't wait
  assert.deepEqual(u.lists.slice(1).map((l) => [l.name, l.type, l.items]), [
    ['NotToday IPv4 1', 'IPV4_ADDRESSES', [{ type: 'IP_ADDRESS', value: '203.0.113.1' }, { type: 'SUBNET', value: '198.51.100.0/24' }]],
    ['NotToday IPv6 1', 'IPV6_ADDRESSES', [{ type: 'IP_ADDRESS', value: '2001:db8::1' }]]]);
  assert.deepEqual(u.policies.slice(1).map((p) => [p.name, p.action.type, p.enabled, p.source.zoneId, p.destination.zoneId, p.ipProtocolScope.ipVersion, p.connectionStateFilter.join()]), [4, 6].flatMap((v) => ['Internal', 'Gateway'].map((z) => [`NotToday IPv${v} 1 to ${z}`, 'BLOCK', true, 'z-External', `z-${z}`, `IPV${v}`, 'NEW,INVALID'])));
  const n = u.calls.length;
  await b.sync(all, true); now += 61_000; await b.sync(all, true);
  assert.equal(u.calls.length, n); // nothing changed, nothing written
  await b.sync(['203.0.113.1'], true); assert.equal(u.calls.length, n); // gathered for a minute
  now += 61_000; assert.equal((await b.sync(['203.0.113.1'], true)).applied, 1);
  assert.deepEqual([u.lists.length, u.policies.length], [2, 3]); // the IPv6 list is gone, with its policies
  assert.equal((await b.sync(['203.0.113.1'], false)).applied, 0); // so is a pause: at once
  assert.deepEqual([u.lists.map((l) => l.id), u.policies.map((p) => p.id)], [['own'], ['mine']]);
  await b.sync(all, true); await createUnifi(u.call).lift(false); // also what an earlier run left
  assert.deepEqual([u.lists.map((l) => l.id), u.policies.map((p) => p.id)], [['own'], ['mine']]);
});

test('UniFi: more than one list holds, one ban changes one list, and a new zone or a switched-off or older policy is put right', async () => {
  const u = pretendUnifi(); let now = 1e12;
  const b = createUnifi(u.call, { now: () => now, size: 2 }), ip = (i: number) => `203.0.113.${i}`, held = () => u.lists.map((l) => l.items.map((x: Row) => Number(x.value.split('.')[3])));
  assert.equal((await b.sync([1, 2, 3, 4, 5].map(ip), true)).applied, 5);
  assert.deepEqual(held(), [[1, 2], [3, 4], [5]]);
  u.calls.length = 0; now += 61_000;
  assert.equal((await b.sync([2, 3, 4, 5, 6].map(ip), true)).applied, 5);
  assert.deepEqual([held(), u.calls], [[[2, 6], [3, 4], [5]], ['PUT traffic-matching-lists']]);
  u.zones.push({ id: 'z-Dmz', name: 'Dmz' }); u.policies[0].enabled = false; delete u.policies[1].connectionStateFilter; now += HOUR;
  await b.sync([2, 3, 4, 5, 6].map(ip), true);
  assert.deepEqual([u.policies.length, u.policies.every((p) => p.enabled && p.connectionStateFilter.length === 2)], [9, true]);
});

test('UniFi: says when the zone-based firewall is off or the site isn’t clear, and a slow console takes several rounds', async () => {
  await assert.rejects(createUnifi(pretendUnifi({ zones: [] }).call).sync(['203.0.113.1'], true), /no zone-based firewall/);
  const two = pretendUnifi({ sites: ['Home', 'Shop'] });
  await assert.rejects(createUnifi(two.call).sync([], true), /Home, Shop/);
  await createUnifi(two.call, { site: 'Home' }).sync([], true);
  let now = 1e12;
  const u = pretendUnifi(), slow = (async (m: string, p: string, x?: unknown) => { now += 5000; return u.call(m, p, x); }) as UniFiCall, b = createUnifi(slow, { now: () => now, size: 1 }), list = Array.from({ length: 6 }, (_, i) => `203.0.113.${i}`);
  const first = (await b.sync(list, true)).applied;
  assert.ok(first < 6, String(first));
  for (let i = 0; i < 6; i++) await b.sync(list, true);
  assert.equal((await b.sync(list, true)).applied, 6);
});

test('UniFi: the key is only sent to the certificate with the fingerprint, and what goes wrong is said plainly', async (t) => {
  const seen: string[] = [], answer = { status: 200, text: '{"data":[]}' };
  const { url, print } = await ownCertificate(t, (line, res) => { seen.push(line); res.writeHead(answer.status).end(answer.text); }, 'x-api-key');
  await assert.rejects(unifi(url, 'k')('GET', '/a'), /UNIFI_FINGERPRINT/);
  await assert.rejects(unifi(url, 'k', print.replace(/^../, print.startsWith('00') ? '11' : '00'))('GET', '/a'), /another fingerprint/);
  assert.deepEqual(seen, []);
  const good = unifi(url, 'k', print);
  assert.deepEqual(await good('GET', '/sites'), { data: [] });
  answer.text = ''; assert.equal(await good('DELETE', '/x'), undefined);
  await good('POST', '/y', { a: '’' });
  assert.deepEqual(seen, ['GET /proxy/network/integration/v1/sites  k', 'DELETE /proxy/network/integration/v1/x  k', 'POST /proxy/network/integration/v1/y {"a":"’"} k']);
  answer.text = '<html>'; await assert.rejects(good('GET', '/a'), /not a UniFi console/);
  answer.status = 401; await assert.rejects(good('GET', '/a'), /refused the API key/);
  answer.status = 400; answer.text = '{"message":"Because"}'; await assert.rejects(good('GET', '/a'), /UniFi said: Because/);
});
