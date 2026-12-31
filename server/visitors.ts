// Who visited the websites behind Cloudflare, from its GraphQL analytics. The numbers are estimates: Cloudflare counts a sample.
import { tx } from '../lib/i18n.ts';
import { CloudflareError } from './cloudflare.ts';

export type Visit = { ip: string; n: number; host: string; country: string; action: string };
/** What can be asked besides the address. A plan that doesn't have one refuses the whole question, so it is asked again without it. */
const FIELDS = { host: 'clientRequestHTTPHost', country: 'clientCountryName', action: 'securityAction' } as const;
export type Extra = keyof typeof FIELDS;
export const MOST = 10_000;
/** Whether Cloudflare kept this visit out: blocked, or asked to show it is a person and not passed. It has written these names in two ways. */
export const held = (action: string) => /^(block|((js|managed)_?)?challenge)$/i.test(action);
const text = (v: unknown) => (typeof v === 'string' ? v.slice(0, 253) : '');

export async function visitors(token: string, zone: string, from: number, to: number, extra: Extra[], doFetch: typeof fetch = fetch): Promise<{ rows: Visit[]; missing: Extra[] }> {
  const asked = [...extra], missing: Extra[] = [];
  for (;;) {
    const query = `query ($zone: string, $from: Time, $to: Time) { viewer { zones(filter: { zoneTag: $zone }) { visits: httpRequestsAdaptiveGroups(limit: ${MOST}, orderBy: [count_DESC], filter: { datetime_geq: $from, datetime_lt: $to, requestSource: "eyeball" }) { count dimensions { ${['clientIP', ...asked.map((x) => FIELDS[x])].join(' ')} } } } } }`;
    let j: { data?: { viewer?: { zones?: { visits?: { count: number; dimensions: Record<string, unknown> }[] }[] } } | null; errors?: { message?: string; extensions?: { code?: string } }[] | null }, status: number;
    try {
      const r = await doFetch('https://api.cloudflare.com/client/v4/graphql', { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ query, variables: { zone, from: new Date(from).toISOString(), to: new Date(to).toISOString() } }), signal: AbortSignal.timeout(30_000) });
      status = r.status;
      j = await r.json() as typeof j;
    } catch { throw new CloudflareError(tx('Cloudflare can’t be reached. Check this server’s internet connection.'), 0); }
    const [error] = j.errors ?? [];
    if (!error && status < 400) return { missing, rows: (j.data?.viewer?.zones?.[0]?.visits ?? []).map(({ count, dimensions: d }) => ({ ip: text(d.clientIP), n: Number(count) || 0, host: text(d[FIELDS.host]).toLowerCase(), country: text(d[FIELDS.country]), action: text(d[FIELDS.action]) })) };
    const details = error?.message ?? `HTTP ${status}`, field = /access to the field '?(\w+)/i.exec(details)?.[1].toLowerCase(), no = asked.find((x) => FIELDS[x].toLowerCase() === field);
    if (no) { asked.splice(asked.indexOf(no), 1); missing.push(no); continue; }
    if (status === 401 || status === 403 || error?.extensions?.code === 'authz') throw new CloudflareError(tx('Cloudflare doesn’t let this API token read visitors ({details}). It needs the permission Analytics (Read) for the domain.', { details }), 403);
    throw new CloudflareError(tx('Cloudflare said: {details}', { details }), status);
  }
}
