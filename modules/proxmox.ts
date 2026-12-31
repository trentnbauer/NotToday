// The Proxmox blocker: one list for every host, virtual machine and container of a Proxmox VE cluster.
// It fills the datacenter's "blacklist" IP set, which Proxmox's own firewall drops everywhere, and only touches the entries it made.
// It never switches Proxmox's firewall on, and never blocks an address the hosts are managed from: a mistake there locks people out.
import { Agent, request } from 'node:http';
import { connect } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { formatNet, type Net, parseNet, subtract } from '../lib/net.ts';
import { type Blocker, need, run } from './module.ts';

const SET = 'blacklist', MARK = 'NotTonight', HOUR = 3_600_000;
/** Proxmox takes one address at a time. A long list is spread over several rounds, so NotTonight keeps hearing from this blocker. */
const ROUND = 20_000;
export type Call = <T = unknown>(method: string, path: string, params?: Record<string, string | number>) => Promise<T>;

/** Calls to Proxmox's API. With a fingerprint, only the certificate that has it is accepted, and the token is not sent before that is checked. */
export function proxmox(url: string, token: string, fingerprint = ''): Call {
  const { hostname, port } = new URL(url), host = hostname.replace(/^\[|\]$/g, ''), pin = fingerprint.replaceAll(':', '').toUpperCase();
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  agent.createConnection = ((_: unknown, done: (e: Error | null, s?: unknown) => void) => {
    const s = connect({ host, port: Number(port || 443), servername: /[a-z]/i.test(host) && !host.includes(':') ? host : undefined, rejectUnauthorized: !pin }, () => {
      const got = s.getPeerCertificate().fingerprint256?.replaceAll(':', '');
      if (!pin || got === pin) return done(null, s);
      s.destroy();
      done(new Error(tx('Proxmox’s certificate has another fingerprint than PROXMOX_FINGERPRINT.')));
    });
    s.once('error', (e) => done(e));
  }) as never;
  return <T>(method: string, path: string, params?: Record<string, string | number>) => new Promise<T>((resolve, reject) => {
    const body = params ? new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])).toString() : '', inUrl = method === 'GET' || method === 'DELETE';
    const req = request({ agent, host, port: port || 443, method, path: `/api2/json${path}${body && inUrl ? `?${body}` : ''}`, timeout: 15_000, headers: { authorization: `PVEAPIToken=${token}`, ...(inUrl ? {} : { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(body) }) } }, (r) => {
      let text = '';
      r.setEncoding('utf8').on('data', (d) => { text += d; }).on('error', reject).on('end', () => {
        if (r.statusCode === 401 || r.statusCode === 403) return reject(new Error(tx('Proxmox refused the API token ({details}). It needs Sys.Audit and Sys.Modify on /.', { details: r.statusMessage ?? '' })));
        if (r.statusCode !== 200) return reject(new Error(tx('Proxmox said: {details}', { details: r.statusMessage || String(r.statusCode) })));
        try { resolve((JSON.parse(text) as { data: T }).data); } catch { reject(new Error(tx('What answered at PROXMOX_URL is not Proxmox.'))); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => reject(/fingerprint/.test(e.message) ? e : new Error(/CERT|SIGNED|SIGNATURE|ALTNAME/.test(e.code ?? '') ? tx('Proxmox’s certificate isn’t trusted. Put its SHA-256 fingerprint in PROXMOX_FINGERPRINT.') : tx('Proxmox can’t be reached ({details}).', { details: e.code ?? e.message }))));
    req.end(inUrl ? undefined : body);
  });
}

type Entry = { cidr: string; comment?: string };
const nets = (list: string[]) => list.map((x) => parseNet(x)).filter((x): x is Net => !!x);

export function createProxmox(call: Call, { now = Date.now }: { now?: () => number } = {}): Blocker {
  const path = `/cluster/firewall/ipset/${SET}`;
  let read = 0, on = false, stop = false, mine = new Map<string, string>(), others = new Set<string>(), keep: Net[] = [];
  /** What is there now. Entries are written back exactly as Proxmox spells them. */
  async function look(make: boolean): Promise<boolean> {
    const sets = await call<{ name: string }[]>('GET', '/cluster/firewall/ipset');
    // The hosts themselves, and where they are managed from: Proxmox checks this set before its management rules.
    const nodes = (await call<{ type: string; ip?: string }[]>('GET', '/cluster/status')).map((x) => x.ip ?? '');
    const from = sets.some((s) => s.name === 'management') ? (await call<Entry[]>('GET', '/cluster/firewall/ipset/management')).map((x) => x.cidr) : [];
    // An entry can also be the name of an alias, in any case and with "dc/" in front.
    const named = from.some((x) => !parseNet(x)) ? new Map((await call<{ name: string; cidr: string }[]>('GET', '/cluster/firewall/aliases')).map((a) => [a.name.toLowerCase(), a.cidr])) : null;
    keep = nets([...nodes, ...from.map((x) => named?.get(x.toLowerCase().replace(/^dc\//, '')) ?? x)]);
    mine = new Map(); others = new Set();
    if (!sets.some((s) => s.name === SET)) { if (make) await call('POST', '/cluster/firewall/ipset', { name: SET, comment: MARK }); return make; }
    for (const e of await call<Entry[]>('GET', path)) { const n = parseNet(e.cidr); if (n && e.comment === MARK) mine.set(formatNet(n), e.cidr); else others.add(n ? formatNet(n) : e.cidr); }
    return true;
  }
  const remove = async (key: string) => { await call('DELETE', `${path}/${mine.get(key)}`); mine.delete(key); };

  return {
    stopping: () => { stop = true; },
    async sync(entries, live) {
      const until = now() + ROUND;
      if (!read || now() - read > HOUR) {
        on = !!(await call<{ enable?: number }>('GET', '/cluster/firewall/options')).enable;
        await look(true);
        read = now();
      }
      // Off at Proxmox: looked at again every round, so the warning goes as soon as someone switches it on.
      else if (!on) on = !!(await call<{ enable?: number }>('GET', '/cluster/firewall/options')).enable;
      const want = new Set(live ? nets(entries).flatMap((n) => subtract(n, keep)).map(formatNet) : []);
      try {
        for (const key of [...mine.keys()]) if (!want.has(key)) { if (stop || now() > until) break; await remove(key); }
        // Someone's own entry blocks the address already, and Proxmox takes each address once.
        for (const key of want) if (!mine.has(key) && !others.has(key)) { if (stop || now() > until) break; await call('POST', path, { cidr: key, comment: MARK }); mine.set(key, key); }
      } catch (e) { read = 0; throw e; } // someone changed it meanwhile: look again
      return { applied: [...want].filter((x) => mine.has(x) || others.has(x)).length, problem: on ? '' : tx('Proxmox’s firewall is switched off, so nobody is blocked. Switch it on under Datacenter, Firewall, Options, after reading the wiki: it can lock you out.') };
    },
    async lift() {
      read = 0;
      if (!await look(false) || !mine.size) return;
      if (others.size) { for (const key of [...mine.keys()]) await remove(key); return; }
      // Nobody else's entries: all of them at once, and the empty set back, because a rule may name it.
      await call('DELETE', path, { force: 1 });
      await call('POST', '/cluster/firewall/ipset', { name: SET, comment: MARK });
    },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const token = `${need('PROXMOX_TOKEN_ID', /^[^\s@!]+@[^\s@!]+![\w.-]+$/)}=${need('PROXMOX_TOKEN_SECRET')}`;
  run('Proxmox', createProxmox(proxmox(need('PROXMOX_URL', /^https:\/\/[^/]+\/?$/), token, (process.env.PROXMOX_FINGERPRINT ?? '').trim())));
}
