// Copies the honeypot's old history out of Loki, straight or through the Grafana in front of it, before those are switched off.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { formatNet, parseNet } from '../lib/net.ts';
import { UserError } from './bans.ts';
import { keep, recount } from './honeypot.ts';

// The history has countries by name, as MaxMind writes them. These differ from the names JavaScript knows.
const NAMES: Record<string, string> = {
  'Hong Kong': 'HK', 'The Netherlands': 'NL', Palestine: 'PS', 'Bosnia and Herzegovina': 'BA', 'Saint Pierre and Miquelon': 'PM', Macao: 'MO', 'Trinidad and Tobago': 'TT', 'St Kitts and Nevis': 'KN', 'Antigua and Barbuda': 'AG', 'Saint Barthélemy': 'BL', 'Saint Martin': 'MF', 'St Vincent and Grenadines': 'VC', Myanmar: 'MM', 'Saint Lucia': 'LC', 'Wallis and Futuna': 'WF', 'DR Congo': 'CD', 'Ivory Coast': 'CI', 'Cabo Verde': 'CV', 'Congo Republic': 'CG', 'Federated States of Micronesia': 'FM', 'São Tomé and Príncipe': 'ST', 'Turks and Caicos Islands': 'TC', 'Bonaire, Sint Eustatius, and Saba': 'BQ', 'Heard and McDonald Islands': 'HM', 'Saint Helena': 'SH', 'Svalbard and Jan Mayen': 'SJ',
};
/** A country's two-letter code, from its English name. Empty when nobody knows it. */
export function codeOf(name: string): string {
  if (!NAMES.Germany) {
    const names = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
    for (let a = 65; a <= 90; a++) for (let b = 65; b <= 90; b++) { const c = String.fromCharCode(a, b), n = names.of(c); if (n && !['UK', 'SU', 'DD', 'YU', 'FX', 'TP', 'ZR', 'BU'].includes(c)) NAMES[n] ??= c; }
  }
  return Object.hasOwn(NAMES, name) ? NAMES[name] : '';
}

const DAY = 86_400_000, LIMIT = 2000, YEARS = 3, QUERY = '{job=~"cowrie|opencanary"}';
type Stream = { stream: Record<string, string>; values: [string, string][] };

export function createImport(db: DatabaseSync) {
  const state = { busy: false, added: 0, done: 0, error: '', finished: 0 };

  async function open(address: unknown, user: unknown, password: unknown): Promise<(path: string) => Promise<unknown>> {
    if (typeof address !== 'string' || !/^https?:\/\//.test(address) || !URL.canParse(address) || new URL(address).username) throw new UserError(tx('That is not a link. It should start with http:// or https://.'));
    let base = `${address.split(/[?#]/)[0].replace(/\/+$/, '')}/`;
    const headers: Record<string, string> = user ? { authorization: `Basic ${Buffer.from(`${String(user)}:${String(password ?? '')}`).toString('base64')}` } : {};
    const get = async (path: string): Promise<Response> => {
      let r: Response;
      try { r = await fetch(base + path, { headers, redirect: 'manual', signal: AbortSignal.timeout(60_000) }); } catch (e) { throw new UserError(tx('Can’t be reached ({code})', { code: ((e as Error).cause as { code?: string } | undefined)?.code ?? (e as Error).message })); }
      if (r.status >= 300 && r.status < 400) throw new UserError(tx('That address sends visitors to a sign-in page. Use the address on your own network, such as http://192.0.2.20:3030.'));
      if (r.status === 401 || r.status === 403) throw new UserError(tx('Grafana refused the login.'));
      return r;
    };
    const json = async (path: string): Promise<unknown> => {
      const r = await get(path);
      if (!r.ok) throw new UserError(tx('Loki answered with an error ({status}).', { status: `${r.status} ${(await r.text()).slice(0, 200)}` }));
      return r.json().catch(() => { throw new UserError(tx('There is no Loki or Grafana at that address.')); });
    };
    const grafana = await get('api/datasources'), sources = grafana.ok ? await grafana.json().catch(() => null) as { type: string; uid: string }[] | null : null;
    if (Array.isArray(sources)) {
      const loki = sources.find((s) => s.type === 'loki');
      if (!loki) throw new UserError(tx('That Grafana has no Loki.'));
      base += `api/datasources/proxy/uid/${encodeURIComponent(loki.uid)}/`;
    }
    const labels = await get('loki/api/v1/labels').then((r) => (r.ok ? r.json() : null)).catch((e) => { if (e instanceof UserError) throw e; return null; }) as { status?: string } | null;
    if (labels?.status !== 'success') throw new UserError(tx('There is no Loki or Grafana at that address.'));
    return json;
  }

  /** Reads everything from one moment to another, oldest first. */
  async function window(json: (path: string) => Promise<unknown>, from: bigint, to: bigint): Promise<void> {
    while (from < to) {
      const q = new URLSearchParams({ query: QUERY, start: String(from), end: String(to), limit: String(LIMIT), direction: 'forward' });
      const streams = ((await json(`loki/api/v1/query_range?${q}`)) as { data?: { result?: Stream[] } }).data?.result ?? [];
      const place = db.prepare('INSERT OR IGNORE INTO places VALUES (?, ?)');
      for (const { stream: s } of streams) { const net = parseNet(s.attacker ?? ''), code = codeOf(s.country ?? ''); if (net && code) place.run(formatNet(net), code); }
      const rows = streams.flatMap((s) => s.values);
      state.added += keep(db, rows.map((v) => v[1]));
      if (rows.length < LIMIT) return;
      const last = rows.reduce((m, v) => (BigInt(v[0]) > m ? BigInt(v[0]) : m), from);
      from = last > from ? last : last + 1n; // the last moment again, because the page may have stopped halfway through it
    }
  }

  async function run(json: (path: string) => Promise<unknown>): Promise<void> {
    const now = Date.now(), first = now - YEARS * 366 * DAY, step = 30 * DAY; // Loki answers for 30 days at most
    for (let from = first; from < now; from += step) {
      // Loki takes seconds over an empty month, but knows at once that it is empty. The last month is always read: the newest lines aren't counted yet.
      const count = from + step >= now ? null : await json(`loki/api/v1/index/stats?${new URLSearchParams({ query: QUERY, start: `${from}000000`, end: `${from + step}000000` })}`).catch(() => null) as { entries?: number } | null;
      if (count?.entries !== 0) await window(json, BigInt(from) * 1_000_000n, BigInt(Math.min(from + step, now)) * 1_000_000n);
      state.done = Math.min(1, (from + step - first) / (now - first));
    }
  }

  return {
    view: () => ({ ...state }),
    /** Checks the address and login, then copies in the background. Doing it twice adds nothing twice. */
    async start(b: Record<string, unknown>): Promise<void> {
      if (state.busy) throw new UserError(tx('The history is already being copied.'), 409);
      Object.assign(state, { busy: true, added: 0, done: 0, error: '', finished: 0 });
      let json: (path: string) => Promise<unknown>;
      try { json = await open(b.url, b.user, b.password); } catch (e) { state.busy = false; throw e; }
      void run(json).then(() => { state.finished = Date.now(); }, (e: Error) => { state.error = e.message; if (!(e instanceof UserError)) console.error(e); }).finally(() => { state.busy = false; recount(db); });
    },
  };
}
