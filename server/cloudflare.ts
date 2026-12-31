// The Cloudflare API: one caller, and setting up the tunnel with Cloudflare Access in front of it.
// Only what NotTonight made itself is changed or removed. Anything else in the way stops the setup with a message.
import { tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';

/** A refusal, with Cloudflare's own HTTP status. 0: no answer. */
export class CloudflareError extends UserError {
  http: number;
  constructor(message: string, http: number) { super(message, 502); this.http = http; }
}
type Page<T> = { result: T; result_info?: { cursors?: { after?: string } } };
export type Api = (<T = unknown>(method: string, path: string, body?: unknown) => Promise<T>) & {
  /** The whole answer, for lists that come with a cursor to their next page. */
  page: <T = unknown>(method: string, path: string, body?: unknown) => Promise<Page<T>>;
};
export function cloudflare(token: string, doFetch: typeof fetch = fetch): Api {
  const page = async <T>(method: string, path: string, body?: unknown): Promise<Page<T>> => {
    let r: Response, j: { success?: boolean; errors?: { message: string }[] } & Page<T>;
    try {
      r = await doFetch(`https://api.cloudflare.com/client/v4${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
      j = await r.json() as typeof j;
    } catch { throw new CloudflareError(tx('Cloudflare can’t be reached. Check this server’s internet connection.'), 0); }
    if (!r.ok || !j?.success) {
      const details = j?.errors?.map((e) => e.message).join('; ') || `HTTP ${r.status}`;
      throw new CloudflareError(r.status === 401 || r.status === 403 ? tx('Cloudflare refused the API token ({details}). Check the account ID and the token’s permissions.', { details }) : tx('Cloudflare said: {details}', { details }), r.status);
    }
    return j;
  };
  return Object.assign(async <T>(method: string, path: string, body?: unknown): Promise<T> => (await page<T>(method, path, body)).result, { page });
}

const MARK = 'Made by NotTonight', NAME = 'NotTonight';
/** Paths that Access lets through without a login. NotTonight checks these itself, with a key. The app's own gate uses the same list. */
export const PUBLIC_PATHS = ['/api/v1'];

export async function zoneFor(api: Api, host: string): Promise<{ id: string; name: string }> {
  const labels = host.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const [z] = await api<{ id: string; name: string }[]>('GET', `/zones?name=${encodeURIComponent(labels.slice(i).join('.'))}`);
    if (z) return z;
  }
  throw new UserError(tx('No domain for {host} is on this Cloudflare account, or the token can’t see it.', { host }), 409);
}
/** Every page of a list. */
export async function pages<T>(api: Api, path: string): Promise<T[]> {
  const out: T[] = [];
  for (let page = 1; page <= 50; page++) {
    const got = await api<T[]>('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=50&page=${page}`);
    out.push(...got);
    if (got.length < 50) break;
  }
  return out;
}

/** What NotTonight made at Cloudflare, so later changes touch the right things. */
export type Made = { tunnel?: string; host?: string; aud?: string; team?: string; apps?: string[] };
type AccessApp = { id: string; name: string; domain?: string; aud: string };

/** Makes or updates the tunnel, the login in front of it, its route and its DNS record, in that order: the address only works once the login is there. */
export async function setUp(api: Api, want: { account: string; name: string; host: string; service: string; access: boolean; allow: string[]; base?: string }, made: Made, note: (made: Made) => void): Promise<string> {
  const a = `/accounts/${encodeURIComponent(want.account)}`, { host } = want;
  if (want.access && !want.allow.length) throw new UserError(tx('Nobody could get past Cloudflare Access yet. Add an account under People first.'), 409); // an empty list is never sent
  const zone = await zoneFor(api, host), dns = `/zones/${zone.id}/dns_records`;

  type Tunnel = { id: string; name: string };
  let t = (await api<Tunnel[]>('GET', `${a}/cfd_tunnel?is_deleted=false&name=${encodeURIComponent(want.name)}`)).find((x) => x.name === want.name);
  if (t && t.id !== made.tunnel) {
    // Same name, but not known here: after a reinstall it is ours, else it is someone's own.
    const { config } = await api<{ config?: { ingress?: { hostname?: string }[] } }>('GET', `${a}/cfd_tunnel/${t.id}/configurations`);
    if (config?.ingress?.some((x) => x.hostname && x.hostname !== host)) throw new UserError(tx('There is already a tunnel called {name} that serves other addresses. Choose another name.', { name: want.name }), 409);
  }
  t ??= await api<Tunnel>('POST', `${a}/cfd_tunnel`, { name: want.name, config_src: 'cloudflare' });
  note(made = { ...made, tunnel: t.id });

  type Rec = { id: string; type: string; comment?: string | null; content: string };
  const target = `${t.id}.cfargotunnel.com`, there = await api<Rec[]>('GET', `${dns}?name=${encodeURIComponent(host)}`), rec = there.find((r) => r.type === 'CNAME' && (r.comment === MARK || r.content === target));
  if (there.length && !rec) throw new UserError(tx('{host} already has a DNS record that NotTonight didn’t make. Remove it at Cloudflare, or choose another address.', { host }), 409);

  // The login. Its applications are found by the ids noted before, or by name and address together.
  const apps = await pages<AccessApp>(api, `${a}/access/apps`).catch((e) => { if (want.access) throw e; return [] as AccessApp[]; }), ids: string[] = [];
  const app = async (name: string, domain: string, policy: object): Promise<AccessApp> => {
    const same = apps.find((x) => x.domain === domain), ours = apps.find((x) => made.apps?.includes(x.id) && x.name === name) ?? (same?.name === name ? same : undefined);
    if (same && same.id !== ours?.id) throw new UserError(tx('Cloudflare Access already has an application for {domain} that NotTonight didn’t make. Remove it there first.', { domain }), 409);
    const saved = await api<AccessApp>(ours ? 'PUT' : 'POST', `${a}/access/apps${ours ? `/${ours.id}` : ''}`, { name, domain, type: 'self_hosted', session_duration: '24h', app_launcher_visible: false, policies: [{ name, precedence: 1, ...policy }] });
    ids.push(saved.id);
    note(made = { ...made, apps: [...new Set([...(made.apps ?? []), saved.id])] });
    return saved;
  };
  if (want.access) {
    const include = want.allow.map((x) => (x.startsWith('@') ? { email_domain: { domain: x.slice(1) } } : { email: { email: x } }));
    const main = await app(NAME, host, { decision: 'allow', include });
    for (const path of PUBLIC_PATHS) await app(`${NAME} ${path}`, `${host}${want.base ?? ''}${path}`, { decision: 'bypass', include: [{ everyone: {} }] });
    const team = (await api<{ auth_domain?: string }>('GET', `${a}/access/organizations`)).auth_domain ?? '';
    if (!main.aud || !team) throw new UserError(tx('Cloudflare Access (Zero Trust) is not set up on this account yet. Open it once in the Cloudflare dashboard and choose a team name.'), 409);
    note(made = { ...made, aud: main.aud, team });
  }

  await api('PUT', `${a}/cfd_tunnel/${t.id}/configurations`, { config: { ingress: [{ hostname: host, service: want.service }, { service: 'http_status:404' }] } });
  const body = { type: 'CNAME', name: host, content: target, proxied: true, ttl: 1, comment: MARK };
  await api(rec ? 'PUT' : 'POST', `${dns}${rec ? `/${rec.id}` : ''}`, body);

  // Then what is left over from before: the old address's record, and applications no longer wanted.
  if (made.host && made.host !== host) {
    const old = await zoneFor(api, made.host).catch(() => null);
    if (old) for (const r of await api<Rec[]>('GET', `/zones/${old.id}/dns_records?name=${encodeURIComponent(made.host)}`)) if (r.comment === MARK) await api('DELETE', `/zones/${old.id}/dns_records/${r.id}`);
  }
  for (const id of made.apps ?? []) if (!ids.includes(id) && apps.some((x) => x.id === id)) await api('DELETE', `${a}/access/apps/${id}`);
  note({ tunnel: t.id, host, apps: ids, ...(want.access ? { aud: made.aud, team: made.team } : {}) });
  return api<string>('GET', `${a}/cfd_tunnel/${t.id}/token`);
}
