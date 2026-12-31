// The Cloudflare blocker, for websites behind Cloudflare: their visitors never show a server's firewall their own address.
// It keeps one list of addresses on the account, and one rule on each domain that blocks who is on it, or asks them to show they are a person. It only touches those.
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { allowIndex, formatNet, type Net, parseNet } from '../lib/net.ts';
import { type Api, type CloudflareError, cloudflare, pages, zoneFor } from '../server/cloudflare.ts';
import { held, visitors } from '../server/visitors.ts';
import { type Blocker, type Countries, need, run } from './module.ts';

const LIST = 'nottonight', MARK = 'Made by NotTonight', RULE = 'Blocked by NotTonight', EXPRESSION = `(ip.src in $${LIST})`;
const PHASE = 'http_request_firewall_custom', HOUR = 3_600_000, MIN = 60_000;
/** At least this long between two changes to the list: Cloudflare counts every one of them. */
const GAP = 30_000;
/** Cloudflare's numbers are complete a few minutes after the visit. */
const LAG = 3 * MIN, COUNT = 5 * MIN;

type Rule = { id: string; description?: string; expression: string; action: string; enabled?: boolean };
type Ruleset = { id: string; rules?: Rule[] };
type Item = { id: string; ip?: string };
type Zone = { id: string; name: string };
/** Cloudflare takes no longer rule than this. */
const LONGEST = 4096;
/** Who the rule is for: the list, and everyone from these countries, except who is never blocked. */
const expressionFor = (c?: Countries) => (c?.codes.length ? `${EXPRESSION} or (ip.src.country in {${c.codes.map((x) => `"${x}"`).join(' ')}}${c.keep.length ? ` and not ip.src in {${c.keep.join(' ')}}` : ''})` : EXPRESSION);
const norm = (ip = '') => { const n = parseNet(ip); return n ? formatNet(n) : ip; };

export function createCloudflare({ token, account, domains, doFetch = fetch, now = Date.now, wait = 1000 }: { token: string; account: string; domains: string[]; doFetch?: typeof fetch; now?: () => number; wait?: number }): Blocker {
  const api: Api = cloudflare(token, doFetch), lists = `/accounts/${account}/rules/lists`;
  let ready = 0, list = '', zones: Zone[] = [], items = new Map<string, string>(), changed = 0, stop = false;
  let counting = true, from = now(), before: Net[] = [], places: Countries | undefined, live = false, ask = false, expression = EXPRESSION;

  const custom = async (z: Zone): Promise<Ruleset | null> => {
    try { return await api<Ruleset>('GET', `/zones/${z.id}/rulesets/phases/${PHASE}/entrypoint`); } catch (e) { if ((e as CloudflareError).http === 404) return null; throw e; }
  };
  const ours = (set: Ruleset | null) => set?.rules?.filter((r) => r.description === RULE) ?? [];

  /** Finds or makes the list. One with this name that someone else made is left alone. */
  async function findList(make: boolean): Promise<string> {
    const there = (await api<{ id: string; name: string; description?: string }[]>('GET', lists)).find((l) => l.name === LIST);
    if (there && there.description !== MARK) throw new Error(tx('There is already a list called {name} at Cloudflare that NotTonight didn’t make. Remove it there first.', { name: LIST }));
    if (there || !make) return there?.id ?? '';
    return (await api<{ id: string }>('POST', lists, { name: LIST, kind: 'ip', description: MARK })).id;
  }
  async function readItems(): Promise<void> {
    const got = new Map<string, string>();
    let cursor = '';
    do {
      const page: { result: Item[]; result_info?: { cursors?: { after?: string } } } = await api.page('GET', `${lists}/${list}/items?per_page=500${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`);
      for (const i of page.result ?? []) got.set(norm(i.ip), i.id);
      cursor = page.result_info?.cursors?.after ?? '';
    } while (cursor);
    items = got;
  }
  /** A change to the list. Cloudflare does it in the background, one at a time. */
  async function change(method: string, body: unknown): Promise<boolean> {
    const { operation_id: id } = await api<{ operation_id: string }>(method, `${lists}/${list}/items`, body);
    for (let i = 0; i < 20 && !stop; i++) {
      const op = await api<{ status: string; error?: string }>('GET', `${lists}/bulk_operations/${id}`);
      if (op.status === 'completed') return true;
      if (op.status === 'failed') throw new Error(tx('Cloudflare said: {details}', { details: op.error ?? 'failed' }));
      await new Promise((r) => setTimeout(r, wait));
    }
    return false;
  }
  /** The rule on every domain, first in line, switched on only when live. */
  async function rules(on: boolean): Promise<void> {
    for (const z of zones) {
      const set = await custom(z), [rule, ...extra] = ours(set), want = { action: ask ? 'managed_challenge' : 'block', expression, description: RULE, enabled: on };
      if (!set) await api('POST', `/zones/${z.id}/rulesets`, { name: 'default', kind: 'zone', phase: PHASE, rules: [want] });
      else if (!rule) await api('POST', `/zones/${z.id}/rulesets/${set.id}/rules`, { ...want, position: { before: '' } });
      else if ((rule.enabled ?? true) !== on || rule.expression !== expression || rule.action !== want.action) await api('PATCH', `/zones/${z.id}/rulesets/${set.id}/rules/${rule.id}`, want);
      if (set) for (const r of extra) await api('DELETE', `/zones/${z.id}/rulesets/${set.id}/rules/${r.id}`);
    }
  }
  /** Takes the rule off these domains. */
  async function off(from: Zone[]): Promise<void> {
    for (const z of from) { const set = await custom(z); for (const r of ours(set)) await api('DELETE', `/zones/${z.id}/rulesets/${set!.id}/rules/${r.id}`); }
  }
  /** Every hour from the start, so what someone changed by hand at Cloudflare is put right. */
  async function setUp(): Promise<void> {
    const found = new Map<string, Zone>();
    for (const d of domains) { const z = await zoneFor(api, d); found.set(z.id, z); }
    // A domain that was taken out of the settings: its rule goes. The token may see domains whose rules it can't.
    if (!ready) for (const z of await pages<Zone>(api, '/zones')) if (!found.has(z.id)) await off([z]).catch(() => {});
    zones = [...found.values()];
    list = await findList(true);
    await readItems();
    await rules(live);
    ready = now();
  }
  /** Visits from addresses that were on the list, since the last time. */
  async function count(entries: string[], countries?: Countries): Promise<number | undefined> {
    if (!counting) return undefined;
    const to = now() - LAG, checking = live && ask; // some of the visitors get through, so what Cloudflare did with each visit matters
    if (to - from < COUNT) return 0;
    let n = 0;
    try {
      const on = allowIndex(before), codes = new Set(places?.codes), kept = allowIndex((places?.keep ?? []).map((x) => parseNet(x)!));
      for (const z of zones) {
        const { rows, missing } = await visitors(token, z.id, Math.max(from, to - HOUR), to, [...(checking ? ['action' as const] : []), ...(codes.size ? ['country' as const] : [])], doFetch);
        if (missing.length) return undefined; // this plan doesn't say who passed, or where they were
        for (const v of rows) { const net = parseNet(v.ip); if (net && (on(net).length || (codes.has(v.country) && !kept(net).length)) && (!checking || held(v.action))) n += v.n; }
      }
    } catch (e) {
      if ((e as CloudflareError).http !== 403) return 0; // tried again next time, from the same moment
      counting = false;
      console.log('Visits can’t be counted: the API token has no Analytics (Read) permission for these domains. Blocking works without it.');
      return undefined;
    }
    from = to; before = entries.map((x) => parseNet(x)!); places = countries;
    return n;
  }

  return {
    stopping: () => { stop = true; },
    async sync(entries, on, challenge = false, countries) {
      // More never-block addresses than fit in a rule: blocking a country without them could lock their owner out, so then no country is blocked.
      const long = expressionFor(countries).length > LONGEST, lands = long ? undefined : countries, want = expressionFor(lands);
      if (!ready || now() - ready > HOUR || on !== live || challenge !== ask || want !== expression) { live = on; ask = challenge; expression = want; await setUp().catch((e) => { ready = 0; throw e; }); }
      const all = new Set(entries), extra = [...items].filter(([ip]) => !all.has(ip)), missing = entries.filter((x) => !items.has(x));
      if ((extra.length || missing.length) && now() - changed >= GAP) {
        changed = now();
        let ok = true;
        try {
          for (let i = 0; ok && i < extra.length; i += 1000) ok = await change('DELETE', { items: extra.slice(i, i + 1000).map(([, id]) => ({ id })) });
          for (let i = 0; ok && i < missing.length; i += 1000) ok = await change('POST', missing.slice(i, i + 1000).map((ip) => ({ ip })));
        } finally { await readItems(); }
      }
      return { applied: entries.filter((x) => items.has(x)).length, stopped: await count(entries, lands), countries: lands?.codes.length ?? 0, problem: long ? tx('No country is blocked: Cloudflare’s rule has no room for every address on the never-block list. Make that list shorter.') : '' };
    },
    async lift(gone) {
      await off(zones.length ? zones : await Promise.all(domains.map((d) => zoneFor(api, d))));
      ready = 0;
      if (!gone) return;
      const id = await findList(false).catch(() => '');
      if (id) await api('DELETE', `${lists}/${id}`);
    },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const domains = need('CLOUDFLARE_DOMAINS', /^[a-z0-9.,;\s-]+$/i).toLowerCase().split(/[\s,;]+/).filter(Boolean);
  run('Cloudflare', createCloudflare({ token: need('CLOUDFLARE_API_TOKEN'), account: need('CLOUDFLARE_ACCOUNT_ID', /^[0-9a-f]{32}$/i), domains }));
}
