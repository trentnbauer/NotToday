// The UniFi blocker: one list for everything behind a UniFi gateway, through the official API of UniFi Network and its zone-based firewall.
// It keeps the addresses in lists ("NotToday IPv4 1") and makes one policy for each list and zone that drops what comes from the internet.
// It only touches what it made, and never switches the zone-based firewall on.
import { request } from 'node:http';
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { type Blocker, need, run, secure, UNTRUSTED } from './module.ts';

const MARK = 'Made by NotToday', HOUR = 3_600_000;
/** Each change makes the gateway load its firewall again, so new bans are gathered for this long. */
const WAIT = 60_000;
/** A long first list is spread over several rounds, so NotToday keeps hearing from this blocker. */
const ROUND = 20_000;
/** The most a UniFi list takes. */
const SIZE = 10_000;
export type Call = <T = unknown>(method: string, path: string, body?: unknown) => Promise<T>;

/** Calls to the API of UniFi Network on a console. With a fingerprint, only the certificate that has it is accepted, and the key is not sent before that is checked. */
export function unifi(url: string, key: string, fingerprint = ''): Call {
  const to = secure(url, fingerprint, tx('UniFi’s certificate has another fingerprint than UNIFI_FINGERPRINT.'));
  return <T>(method: string, path: string, body?: unknown) => new Promise<T>((resolve, reject) => {
    const sent = body === undefined ? '' : JSON.stringify(body);
    const req = request({ ...to, method, path: `/proxy/network/integration/v1${path}`, timeout: 15_000, headers: { 'x-api-key': key, accept: 'application/json', ...(sent ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(sent) } : {}) } }, (r) => {
      let text = '';
      r.setEncoding('utf8').on('data', (d) => { text += d; }).on('error', reject).on('end', () => {
        const ok = r.statusCode! >= 200 && r.statusCode! < 300;
        let got: any;
        try { got = text ? JSON.parse(text) : undefined; } catch { if (ok) return reject(new Error(tx('What answered at UNIFI_URL is not a UniFi console.'))); }
        if (ok) return resolve(got as T);
        if (r.statusCode === 401 || r.statusCode === 403) return reject(new Error(tx('UniFi refused the API key. Make one under Integrations, as an admin who may change the firewall.')));
        reject(new Error(tx('UniFi said: {details}', { details: String(got?.message ?? r.statusCode).slice(0, 200) })));
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => reject(/fingerprint/.test(e.message) ? e : new Error(UNTRUSTED.test(e.code ?? '') ? tx('UniFi’s certificate isn’t trusted. Put its SHA-256 fingerprint in UNIFI_FINGERPRINT.') : tx('UniFi can’t be reached ({details}).', { details: e.code ?? e.message }))));
    req.end(sent || undefined);
  });
}

type Site = { id: string; name: string; internalReference: string };
type Zone = { id: string; name: string };
type RawList = { id: string; name: string; items?: { value?: string }[] };
type Policy = { id: string; enabled: boolean; description?: string; connectionStateFilter?: string[]; source: { zoneId: string; trafficFilter?: { ipAddressFilter?: { trafficMatchingListId?: string } } }; destination: { zoneId: string } };
/** Only who starts a connection is stopped. Without this, the answers to what people at home ask for are dropped too: UniFi looks at these policies before its own. */
const STATES = ['NEW', 'INVALID'];
/** A list this blocker made. `at`: its policies, by the zone they guard. */
type List = { id: string; v: 4 | 6; no: number; has: Set<string>; at: Map<string, string> };

export function createUnifi(call: Call, { site = '', now = Date.now, size = SIZE }: { site?: string; now?: () => number; size?: number } = {}): Blocker {
  let base = '', read = 0, wrote = 0, was = false, done = false, stop = false, from = '', zones: Zone[] = [], lists: List[] = [];
  async function all<T>(path: string): Promise<T[]> {
    const out: T[] = [];
    for (;;) {
      const page = await call<{ data: T[]; totalCount: number }>('GET', `${path}?offset=${out.length}&limit=200`);
      out.push(...page.data);
      if (!page.data.length || out.length >= page.totalCount) return out;
    }
  }
  /** What this blocker made earlier, and the zones there are now. Policies of its own that don't fit any more are removed. */
  async function look(): Promise<void> {
    const sites = await all<Site>('/sites'), one = site ? sites.find((s) => [s.id, s.name, s.internalReference].includes(site)) : sites.length === 1 ? sites[0] : undefined;
    if (!one) throw new Error(tx('Put one of these in UNIFI_SITE: {sites}.', { sites: sites.map((s) => s.name).join(', ') }));
    base = `/sites/${one.id}`;
    const every = await all<Zone>(`${base}/firewall/zones`);
    from = every.find((z) => z.name === 'External')?.id ?? '';
    zones = every.filter((z) => z.id !== from);
    lists = (await all<RawList>(`${base}/traffic-matching-lists`)).flatMap((l) => {
      const m = /^NotToday IPv([46]) (\d+)$/.exec(l.name);
      return m ? [{ id: l.id, v: Number(m[1]) as 4 | 6, no: Number(m[2]), at: new Map(), has: new Set((l.items ?? []).map((x) => parseNet(x.value ?? '')).filter((n) => !!n).map(formatNet)) }] : [];
    });
    for (const p of await all<Policy>(`${base}/firewall/policies`)) {
      if (p.description !== MARK) continue;
      const l = lists.find((x) => x.id === p.source.trafficFilter?.ipAddressFilter?.trafficMatchingListId), to = p.destination.zoneId;
      if (l && p.enabled && STATES.every((x) => p.connectionStateFilter?.includes(x)) && p.connectionStateFilter?.length === STATES.length && p.source.zoneId === from && zones.some((z) => z.id === to) && !l.at.has(to)) l.at.set(to, p.id);
      else await call('DELETE', `${base}/firewall/policies/${p.id}`);
    }
  }
  /** The policies first: a list that is in use can't go. */
  async function drop(l: List): Promise<void> {
    for (const [zone, id] of l.at) { await call('DELETE', `${base}/firewall/policies/${id}`); l.at.delete(zone); }
    await call('DELETE', `${base}/traffic-matching-lists/${l.id}`);
    lists = lists.filter((x) => x !== l);
  }
  /** Makes one list hold exactly these, and guards every zone with it. A UniFi list is never empty. */
  async function put(l: List, next: Set<string>): Promise<void> {
    if (!next.size) return l.id ? drop(l) : undefined;
    const name = `NotToday IPv${l.v} ${l.no}`;
    if (next.size !== l.has.size || [...next].some((x) => !l.has.has(x))) {
      const body = { type: `IPV${l.v}_ADDRESSES`, name, items: [...next].map((value) => ({ type: value.includes('/') ? 'SUBNET' : 'IP_ADDRESS', value })) };
      if (l.id) await call('PUT', `${base}/traffic-matching-lists/${l.id}`, body);
      else { l.id = (await call<{ id: string }>('POST', `${base}/traffic-matching-lists`, body)).id; lists.push(l); }
      l.has = next;
    }
    for (const z of zones) if (!l.at.has(z.id)) l.at.set(z.id, (await call<{ id: string }>('POST', `${base}/firewall/policies`, {
      enabled: true, name: `${name} to ${z.name}`, description: MARK, action: { type: 'BLOCK' }, ipProtocolScope: { ipVersion: `IPV${l.v}` }, connectionStateFilter: STATES, loggingEnabled: false,
      source: { zoneId: from, trafficFilter: { type: 'IP_ADDRESS', ipAddressFilter: { type: 'TRAFFIC_MATCHING_LIST', matchOpposite: false, trafficMatchingListId: l.id } } }, destination: { zoneId: z.id },
    })).id);
  }

  return {
    stopping: () => { stop = true; },
    async sync(entries, live) {
      const until = now() + ROUND;
      if (!read || now() - read > HOUR) { read = 0; await look(); read = now(); done = false; }
      if (!from || !zones.length) { read = 0; throw new Error(tx('This UniFi console has no zone-based firewall yet, so nobody is blocked. Switch it on in UniFi Network, under Security.')); }
      if (!done || live !== was || now() - wrote >= WAIT) {
        done = false; was = live;
        const want = live ? entries.map((x) => formatNet(parseNet(x)!)) : [];
        try {
          for (const v of [4, 6] as const) {
            const left = new Set(want.filter((x) => x.includes(':') === (v === 6))), plan: [List, Set<string>][] = [];
            // Everything stays in the list it is in, so one ban more or less changes one list.
            for (const l of lists.filter((x) => x.v === v)) { const keep = new Set([...l.has].filter((x) => left.delete(x))); plan.push([l, keep]); }
            const rest = [...left];
            for (const [, keep] of plan) if (keep.size < size) for (const x of rest.splice(0, size - keep.size)) keep.add(x);
            for (let no = 1; rest.length; no++) if (!plan.some(([l]) => l.no === no)) plan.push([{ id: '', v, no, has: new Set(), at: new Map() }, new Set(rest.splice(0, size))]);
            for (const [l, next] of plan) { if (stop || now() > until) return result(); await put(l, next); }
          }
          done = true; wrote = now();
        } catch (e) { read = 0; throw e; } // someone changed it meanwhile: look again
      }
      return result();
    },
    async lift() {
      read = 0; done = false;
      await look();
      for (const l of [...lists]) await drop(l);
    },
  };
  function result() { return { applied: lists.filter((l) => l.at.size === zones.length).reduce((n, l) => n + l.has.size, 0) }; }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  run('UniFi', createUnifi(unifi(need('UNIFI_URL', /^https:\/\/[^/]+\/?$/), need('UNIFI_API_KEY'), (process.env.UNIFI_FINGERPRINT ?? '').trim()), { site: (process.env.UNIFI_SITE ?? '').trim() }));
}
