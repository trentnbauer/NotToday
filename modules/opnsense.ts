// OPNsense blocker. Uses a dedicated External alias; its entries are maintained through the firewall alias utility API.
import { request } from 'node:http';
import { pathToFileURL } from 'node:url';
import { tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { type Blocker, need, run, secure, UNTRUSTED } from './module.ts';

export type Call = <T = unknown>(method: string, path: string, body?: Record<string, string>) => Promise<T>;

/** OPNsense API key/secret authentication. */
export function opnsense(url: string, key: string, secret: string, fingerprint = ''): Call {
  const to = secure(url, fingerprint, tx('OPNsense certificate has another fingerprint than OPNSENSE_FINGERPRINT.'));
  const auth = 'Basic ' + Buffer.from(`${key}:${secret}`).toString('base64');
  return <T>(method: string, path: string, body?: Record<string, string>) => new Promise<T>((resolve, reject) => {
    const sent = body === undefined ? '' : JSON.stringify(body);
    const req = request({ ...to, method, path: `/api/firewall/alias_util/${path}`, timeout: 15_000, headers: { authorization: auth, accept: 'application/json', ...(sent ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(sent) } : {}) } }, (r) => {
      let text = '';
      r.setEncoding('utf8').on('data', (d) => { text += d; }).on('error', reject).on('end', () => {
        if (r.statusCode === 401 || r.statusCode === 403) return reject(new Error(tx('OPNsense refused the API key. Give it access to Firewall: Alias utilities.')));
        if (r.statusCode! < 200 || r.statusCode! >= 300) return reject(new Error(tx('OPNsense said: {details}', { details: (text || r.statusMessage || String(r.statusCode)).slice(0, 200) })));
        try { resolve((text ? JSON.parse(text) : undefined) as T); } catch { reject(new Error(tx('What answered at OPNSENSE_URL is not OPNsense.'))); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => reject(/fingerprint/.test(e.message) ? e : new Error(UNTRUSTED.test(e.code ?? '') ? tx('OPNsense certificate is not trusted. Put its SHA-256 fingerprint in OPNSENSE_FINGERPRINT.') : tx('OPNsense cannot be reached ({details}).', { details: e.code ?? e.message }))));
    req.end(sent || undefined);
  });
}

type Listed = string | { value?: string; address?: string; ip?: string };
function values(data: unknown): string[] {
  const rows = Array.isArray(data) ? data : (data as { rows?: Listed[]; items?: Listed[] } | null)?.rows ?? (data as { items?: Listed[] } | null)?.items ?? [];
  return rows.map((x) => typeof x === 'string' ? x : x.value ?? x.address ?? x.ip ?? '').filter(Boolean);
}
function done(result: unknown): void {
  if ((result as { status?: string } | null)?.status !== 'done') throw new Error(tx('OPNsense did not update the alias. Check the alias name and API permissions.'));
}

export function createOpnsense(call: Call, alias = 'NOTTODAY'): Blocker {
  if (!/^[a-zA-Z0-9_]{1,32}$/.test(alias)) throw new Error('OPNSENSE_ALIAS must be 1–32 letters, numbers or underscores.');
  const path = encodeURIComponent(alias);
  async function list(): Promise<string[]> { return values(await call('GET', `list/${path}`)).map((x) => { const n = parseNet(x); return n ? formatNet(n) : x; }); }
  const add = async (address: string) => done(await call('POST', `add/${path}`, { address }));
  const remove = async (address: string) => done(await call('POST', `delete/${path}`, { address }));
  return {
    async sync(entries, live) {
      const current = new Set(await list()), want = new Set(live ? entries.map((x) => { const n = parseNet(x); return n ? formatNet(n) : ''; }).filter(Boolean) : []);
      for (const address of current) if (!want.has(address)) await remove(address);
      for (const address of want) if (!current.has(address)) await add(address);
      return { applied: want.size };
    },
    async lift() { for (const address of await list()) await remove(address); },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  run('OPNsense', createOpnsense(opnsense(
    need('OPNSENSE_URL', /^https:\/\/[^/]+\/?$/), need('OPNSENSE_API_KEY'), need('OPNSENSE_API_SECRET'),
    (process.env.OPNSENSE_FINGERPRINT ?? '').trim(),
  ), process.env.OPNSENSE_ALIAS || 'NOTTODAY'));
}
