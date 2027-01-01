// MikroTik RouterOS blocker. The address lists are managed by NotToday; the drop rules are created by the administrator.
import { request } from 'node:http';
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { type Blocker, need, run, secure, UNTRUSTED } from './module.ts';

const MARK = 'NotToday';
export type Call = <T = unknown>(method: string, path: string, body?: Record<string, string>) => Promise<T>;

/** RouterOS REST API. Use HTTPS; an optional fingerprint pins self-signed router certificates. */
export function routeros(url: string, user: string, password: string, fingerprint = ''): Call {
  const to = secure(url, fingerprint, tx('RouterOS certificate has another fingerprint than ROUTEROS_FINGERPRINT.'));
  const auth = 'Basic ' + Buffer.from(`${user}:${password}`).toString('base64');
  return <T>(method: string, path: string, body?: Record<string, string>) => new Promise<T>((resolve, reject) => {
    const sent = body === undefined ? '' : JSON.stringify(body);
    const req = request({ ...to, method, path: `/rest${path}`, timeout: 15_000, headers: { authorization: auth, accept: 'application/json', ...(sent ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(sent) } : {}) } }, (r) => {
      let text = '';
      r.setEncoding('utf8').on('data', (d) => { text += d; }).on('error', reject).on('end', () => {
        if (r.statusCode === 401 || r.statusCode === 403) return reject(new Error(tx('RouterOS refused the API user. Give it REST API read and write permissions.')));
        if (r.statusCode! < 200 || r.statusCode! >= 300) {
          let detail = text; try { detail = JSON.parse(text).detail ?? JSON.parse(text).message ?? text; } catch {}
          return reject(new Error(tx('RouterOS said: {details}', { details: String(detail || r.statusCode).slice(0, 200) })));
        }
        try { resolve((text ? JSON.parse(text) : undefined) as T); } catch { reject(new Error(tx('What answered at ROUTEROS_URL is not RouterOS REST.'))); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => reject(/fingerprint/.test(e.message) ? e : new Error(UNTRUSTED.test(e.code ?? '') ? tx('RouterOS certificate is not trusted. Put its SHA-256 fingerprint in ROUTEROS_FINGERPRINT.') : tx('RouterOS cannot be reached ({details}).', { details: e.code ?? e.message }))));
    req.end(sent || undefined);
  });
}

type Item = { '.id': string; address: string; list: string; comment?: string };
export function createRouteros(call: Call, list = 'nottoday'): Blocker {
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(list)) throw new Error('ROUTEROS_LIST must be 1–32 letters, numbers, underscores or hyphens.');
  const paths = ['/ip/firewall/address-list', '/ipv6/firewall/address-list'];
  async function entries(path: string): Promise<Item[]> { return (await call<Item[]>('GET', path)).filter((x) => x.list === list); }
  async function remove(path: string, item: Item): Promise<void> { await call('DELETE', `${path}/${encodeURIComponent(item['.id'])}`); }
  return {
    async sync(wanted, live) {
      const [v4, v6] = await Promise.all(paths.map(entries)), all = [v4, v6], byPath = new Map(paths.map((p, i) => [p, all[i]]));
      const want = new Set(live ? wanted.map((x) => { const n = parseNet(x); return n ? formatNet(n) : ''; }).filter(Boolean) : []);
      let applied = 0;
      for (const path of paths) {
        const current = byPath.get(path)!;
        for (const item of current) if (item.comment === MARK && !want.has(item.address)) await remove(path, item);
        const owned = new Set(current.filter((x) => x.comment === MARK).map((x) => x.address));
        const occupied = new Set(current.map((x) => x.address));
        for (const address of want) {
          const n = parseNet(address);
          if (!n || (n.v === 4) !== path.startsWith('/ip/')) continue;
          if (!occupied.has(address)) { await call('PUT', path, { list, address, comment: MARK }); owned.add(address); occupied.add(address); }
          if (owned.has(address) || occupied.has(address)) applied++;
        }
      }
      return { applied };
    },
    async lift() {
      for (const path of paths) for (const item of await entries(path)) if (item.comment === MARK) await remove(path, item);
    },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  run('MikroTik RouterOS', createRouteros(routeros(
    need('ROUTEROS_URL', /^https:\/\/[^/]+\/?$/), need('ROUTEROS_USER'), need('ROUTEROS_PASSWORD'),
    (process.env.ROUTEROS_FINGERPRINT ?? '').trim(),
  ), process.env.ROUTEROS_LIST || 'nottoday'));
}
