// pfSense blocker. Uses the pfSense-pkg-RESTAPI v2 package and a dedicated Network alias.
import { request } from 'node:http';
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { type Blocker, need, run, secure, UNTRUSTED } from './module.ts';

export type Call = <T = unknown>(method: string, path: string, body?: Record<string, unknown>) => Promise<T>;

/** pfSense REST API v2, authenticated with a revocable X-API-Key. */
export function pfsense(url: string, key: string, fingerprint = ''): Call {
  const to = secure(url, fingerprint, tx('pfSense certificate has another fingerprint than PFSENSE_FINGERPRINT.'));
  return <T>(method: string, path: string, body?: Record<string, unknown>) => new Promise<T>((resolve, reject) => {
    const sent = body === undefined ? '' : JSON.stringify(body);
    const req = request({ ...to, method, path: `/api/v2${path}`, timeout: 15_000, headers: { 'x-api-key': key, accept: 'application/json', ...(sent ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(sent) } : {}) } }, (r) => {
      let text = '';
      r.setEncoding('utf8').on('data', (d) => { text += d; }).on('error', reject).on('end', () => {
        if (r.statusCode === 401 || r.statusCode === 403) return reject(new Error(tx('pfSense refused the API key. Check its privileges for firewall aliases and apply.')));
        if (r.statusCode! < 200 || r.statusCode! >= 300) return reject(new Error(tx('pfSense said: {details}', { details: (text || r.statusMessage || String(r.statusCode)).slice(0, 200) })));
        try { resolve((text ? JSON.parse(text) : undefined) as T); } catch { reject(new Error(tx('What answered at PFSENSE_URL is not the pfSense REST API.'))); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => reject(/fingerprint/.test(e.message) ? e : new Error(UNTRUSTED.test(e.code ?? '') ? tx('pfSense certificate is not trusted. Put its SHA-256 fingerprint in PFSENSE_FINGERPRINT.') : tx('pfSense cannot be reached ({details}).', { details: e.code ?? e.message }))));
    req.end(sent || undefined);
  });
}

type Alias = { id: number; name: string; type: string; descr?: string; address?: string[]; detail?: string[] };
function aliases(data: unknown): Alias[] {
  const root = data as { data?: unknown; items?: unknown } | null;
  const list = Array.isArray(data) ? data : Array.isArray(root?.data) ? root.data : Array.isArray(root?.items) ? root.items : [];
  return list as Alias[];
}
function responseData(data: unknown): unknown { return (data as { data?: unknown } | null)?.data ?? data; }

export function createPfsense(call: Call, name = 'NOTTODAY'): Blocker {
  if (!/^[a-zA-Z0-9_]{1,31}$/.test(name)) throw new Error('PFSENSE_ALIAS must be 1–31 letters, numbers or underscores.');
  async function alias(): Promise<Alias> {
    const found = aliases(await call('GET', '/firewall/aliases')).filter((x) => x.name === name);
    if (found.length !== 1) throw new Error(tx('No unique pfSense alias named {name}. Create a dedicated Network alias first.', { name }));
    if (found[0].type !== 'network') throw new Error(tx('The pfSense alias {name} must have type Network.', { name }));
    return found[0];
  }
  async function write(current: Alias, addresses: string[]): Promise<void> {
    const old = (current.address ?? []).map((x) => { const n = parseNet(x); return n ? formatNet(n) : x; });
    if (old.length === addresses.length && old.every((x, i) => x === addresses[i])) return;
    const result = await call('PATCH', '/firewall/alias', {
      id: current.id, name: current.name, type: current.type, descr: current.descr ?? name,
      address: addresses, detail: addresses.map(() => 'NotToday'),
    });
    const data = responseData(result) as { status?: string; message?: string } | undefined;
    if (data && data.status === 'failed') throw new Error(data.message ?? tx('pfSense could not update the alias.'));
    await call('POST', '/firewall/apply', {});
  }
  return {
    async sync(entries, live) {
      const current = await alias(), want = live ? [...new Set(entries.map((x) => { const n = parseNet(x); return n ? formatNet(n) : ''; }).filter(Boolean))].sort() : [];
      await write(current, want);
      return { applied: want.length };
    },
    async lift() { await write(await alias(), []); },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  run('pfSense', createPfsense(pfsense(
    need('PFSENSE_URL', /^https:\/\/[^/]+\/?$/), need('PFSENSE_API_KEY'),
    (process.env.PFSENSE_FINGERPRINT ?? '').trim(),
  ), process.env.PFSENSE_ALIAS || 'NOTTODAY'));
}
