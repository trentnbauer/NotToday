// The online demo: answers the pages' own calls in the browser, from data that scripts/demo.ts took from the real server.
// A few changes work, on a copy that is gone after a reload. Everything else is refused.
import { tl } from '../../lib/i18n.ts';
import type { View } from '../src/traffic.ts';
import { country, type State } from '../src/ui.ts';
import type { Checked } from '../../server/bans.ts';
import type { Attack, Detail } from '../../server/attacks.ts';
import type { Cti } from '../../server/cti.ts';

export type Demo = { made: number; answers: Record<string, unknown>; attacks: Attack[]; stops: { at: number; n: number }[] };
type Reply = { status: number; body: unknown };
type Body = Record<string, unknown>;

/** What a page asks with a question in it: the answer is kept under the path and the question. */
export const asked = (path: string, body: unknown) => `${path} ${JSON.stringify(body)}`;

/** Moves every time along, so "2 hours ago" stays two hours ago however old the demo is. */
export function shift<T>(data: T, by: number): T {
  const move = (v: unknown): unknown => (typeof v === 'number' ? (v > 1.6e12 && v < 2.2e12 ? v + by : v) : Array.isArray(v) ? v.map(move) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, move(x)])) : v);
  return move(data) as T;
}

/** What the engine's log lines say about one alert. */
const LINES: Record<string, [string, string][]> = {
  'Tried SSH logins': [['service', 'ssh'], ['target_user', 'root'], ['command', 'uname -a; cat /proc/cpuinfo']], 'Tried Telnet logins': [['service', 'telnet'], ['target_user', 'admin']], 'Asked for /.env': [['service', 'http'], ['http_path', '/.env'], ['http_status', '404']],
  'Tried a known security hole (NemesIIS, CVE-2026-142748)': [['service', 'appsec'], ['rule_name', 'crowdsecurity/vpatch-CVE-2026-142748']],
  'Looked for weak spots on a website': [['service', 'http'], ['http_path', '/wp-login.php'], ['http_status', '404']], 'Tried Remote Desktop': [['service', 'rdp'], ['target_user', 'Administrator']], 'Failed Plex logins': [['service', 'plex']], 'Opened Redis': [['service', 'redis'], ['command', 'INFO']],
};

export function createDemo({ made, answers, attacks, stops }: Demo, start = Date.now()) {
  const all = shift(answers, start - made), halted = shift(stops, start - made), state = all['/api/state'] as State & { now: number };
  let alerts = shift(attacks, start - made);
  const before = new Map<number, State['servers'][number]>(); // the servers as they were before attack mode
  const known = new Map<string, number>(); // addresses CrowdSec was asked about
  const note = (target: string, text: string) => state.history.unshift({ at: Date.now(), target, text, who: state.account.who } as State['history'][number]);
  const lift = (target: string) => { const had = state.bans.some((b) => b.value === target); state.bans = state.bans.filter((b) => b.value !== target); if (had) note(target, 'Unblocked'); return { lifted: had ? [target] : [] }; };
  const server = (id: unknown) => state.servers.find((s) => s.id === id)!;
  const edits: Record<string, (b: Body) => unknown> = {
    '/api/me/lang': () => ({}),
    '/api/traffic': (b) => { // one sample for every period
      const t = all['/api/traffic'] as View, find = String(b.find ?? '').trim().toLowerCase();
      return { ...t, rows: t.rows.filter((r) => (!b.source || r.sources.includes(String(b.source))) && r.value.includes(find)) };
    },
    '/api/servers/traffic': (b) => { server(b.id).traffic = b.on === true; },
    '/api/stopped': (b) => { // the same answer as stops() in server/stops.ts
      const starts = b.starts as number[];
      return { counts: starts.map((s, i) => halted.reduce((n, x) => n + (x.at >= s && x.at < (starts[i + 1] ?? Infinity) ? x.n : 0), 0)), since: halted[0].at };
    },
    '/api/overview': (b) => all[asked('/api/overview', { ...b, source: '' })], // a scenario of one engine
    '/api/attacks': (b) => { // the same answer as attacks() in server/attacks.ts
      const starts = b.starts as number[], q = String(b.q).trim().toLowerCase();
      const found = alerts.filter((a) => a.at >= starts[0] && (!b.source || a.source === b.source) && [a.value, a.network, a.reason, a.scenario, country(a.country)].join('\n').toLowerCase().includes(q));
      const top = (k: 'reason' | 'country' | 'value' | 'source') => { const n = new Map<string, number>(); for (const a of found) n.set(a[k], (n.get(a[k]) ?? 0) + 1); return [...n].map(([key, n]) => ({ key, n })).sort((x, y) => y.n - x.n).slice(0, 6); };
      const counts = starts.map((s, i) => found.filter((a) => a.at >= s && a.at < (starts[i + 1] ?? Infinity)).length);
      const groups = new Map<string, Attack[]>(); for (const a of found) groups.set(a.value, [...(groups.get(a.value) ?? []), a]);
      const rows = b.by === 'address' ? [...groups.values()].map((g) => ({ ...g[0], n: g.length, reasons: JSON.stringify([...new Set(g.map((x) => x.reason))]) })) : found;
      return { total: found.length, addresses: new Set(found.map((a) => a.value)).size, counts, rows: rows.slice(0, Number(b.limit)), top: { reason: top('reason'), country: top('country'), value: top('value'), source: top('source') } };
    },
    '/api/attacks/delete': (b) => {
      const n = alerts.length, gone = alerts.find((a) => a.id === b.id || a.value === b.address)!.value;
      alerts = alerts.filter((a) => a.id !== b.id && a.value !== b.address);
      note(gone, n - alerts.length === 1 ? '1 alert deleted' : `${n - alerts.length} alerts deleted`);
      return { deleted: n - alerts.length, left: 0 };
    },
    '/api/attacks/one': (b): Detail => {
      const a = alerts.find((x) => x.id === b.id)!, shown = Math.min(3, a.attempts), at = (i: number) => a.at - (shown - i) * 4000;
      return { problem: '', message: `Ip ${a.value} performed '${a.scenario}' (${a.attempts} events)`, began: at(0), ended: a.at, more: a.attempts - shown, events: Array.from({ length: shown }, (_, i) => ({ at: at(i), meta: [['source_ip', a.value], ...(LINES[a.reason] ?? [])] })) };
    },
    '/api/cti': (b): Cti => {
      const target = String(b.target);
      if (b.ask === true) { known.set(target, Date.now()); state.ratings[target] = 'malicious'; }
      return { set: true, at: known.get(target) ?? null, report: known.has(target) ? { reputation: 'malicious', confidence: 'high', noise: 'high', network: 'Example Hosting', host: 'scanner.example.net', first: start - 40 * 86_400_000, last: start - 3_600_000, did: ['SSH Bruteforce', 'HTTP Scan'], tags: ['CrowdSec Community Blocklist'], harmless: [], cves: ['CVE-2021-44228'] } : null };
    },
    '/api/block': (b) => {
      const value = String(b.target ?? '').trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(value)) throw new Error(tl('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
      state.bans = [{ value, until: Date.now() + Number(b.hours) * 3_600_000, since: Date.now(), reasons: [String(b.reason || 'Blocked by hand')], scenarios: [''], sources: ['@hand'], attempts: 0, times: 1, country: '' }, ...state.bans.filter((x) => x.value !== value)];
      if (Array.isArray(b.servers)) { state.aims[value] = b.servers as number[]; state.links = [...state.links.filter((l) => l.source !== '@hand'), ...state.aims[value].map((server) => ({ source: '@hand', server }))]; }
      note(value, 'Blocked by hand');
      return { value };
    },
    '/api/unblock': (b) => lift(String(b.target)),
    '/api/unblock-me': () => ({ lifted: [] }),
    '/api/link': (b) => { state.links = state.links.filter((l) => l.source !== b.source || l.server !== b.server); if (b.on === true) state.links.push({ source: String(b.source), server: Number(b.server) }); },
    '/api/pause': (b) => {
      const on = b.on === true;
      for (const s of state.servers) if (on ? s.mode === 'live' : s.paused) { s.mode = on ? 'test' : 'live'; s.paused = on; }
      state.paused = on ? Date.now() : 0;
      note('', on ? 'Blocking paused on every server' : 'Blocking resumed');
    },
    '/api/attack': (b) => {
      const on = b.on === true;
      if (on && state.paused) { edits['/api/pause']({ on: false }); }
      for (const s of state.servers) if (on) { before.set(s.id, { ...s }); s.attack = true; s.mode = 'live'; s.size = s.applied = 380; s.held = s.over = 0; } else { Object.assign(s, before.get(s.id)); }
      state.attack = on ? Date.now() : 0;
      note('', on ? 'Attack mode turned on' : 'Attack mode turned off');
    },
    '/api/check': (b): Checked => {
      const value = String(b.target ?? '').trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) throw new Error(tl('That isn’t an IP address. Write it like 203.0.113.67.'));
      return { value, home: /^(10|127|192\.168)\./.test(value), never: state.never.some((n) => n.target === value), bans: state.bans.filter((x) => x.value === value), lists: [] };
    },
    '/api/servers/mode': (b) => { const s = server(b.id); s.paused = false; s.mode = b.live === true ? 'live' : 'test'; note(s.name, s.mode === 'live' ? 'Started blocking' : 'Back to test mode'); },
    '/api/servers/challenge': (b) => { const s = server(b.id); s.challenge = b.on === true; note(s.name, s.challenge ? 'Now checks for a person instead of blocking' : 'Blocks again, without a check for a person'); },
    '/api/servers/countries/look': (b) => ({ networks: (b.countries as string[]).length * 3000, v4: Math.min(.9, (b.countries as string[]).length * .012), own: '' }),
    '/api/servers/countries': (b) => { const s = server(b.id); s.countries = b.countries as string[]; s.networks = s.lands = s.countries.length * 3000; note(s.name, s.countries.length ? `Countries it blocks: ${s.countries.map(country).join(', ')}` : 'No longer blocks any country'); },
    '/api/servers/max': (b) => { server(b.id).max = Number(b.max); },
    '/api/servers/accept': (b) => { const s = server(b.id); s.size += s.held; s.held = 0; note(s.name, 'Waiting entries accepted'); },
    '/api/never/add': (b) => { state.never = [...state.never.filter((n) => n.target !== b.target), { target: String(b.target), note: String(b.note) }]; note(String(b.target), 'Added to the never-block list'); },
    '/api/allowlists/use': (b) => { state.allowlists.find((l) => l.source === b.source && l.name === b.name)!.used = b.on === true; },
    '/api/never/remove': (b) => { state.never = state.never.filter((n) => n.target !== b.target); note(String(b.target), 'Taken off the never-block list'); },
  };
  return (url: string, body?: Body): Reply => {
    const path = url.split('?')[0];
    if (body === undefined && url in all) { state.now = Date.now(); return { status: 200, body: all[url] }; }
    if (body !== undefined && asked(path, body) in all) return { status: 200, body: all[asked(path, body)] };
    if (path === '/api/address') return { status: 200, body: { blocked: 1, network: '', visits: 0, first: null, last: null, usernames: [], passwords: [], commands: [], asked: [], alerts: [], alertCount: 0, history: [] } }; // blocked by the visitor just now
    if (body !== undefined && Object.hasOwn(edits, path)) try { return { status: 200, body: edits[path](body) ?? {} }; } catch (e) { return { status: 400, body: { error: (e as Error).message } }; }
    return { status: 403, body: { error: tl('This is a demo, so that part is switched off.') } };
  };
}

if (typeof window !== 'undefined') {
  const real = window.fetch.bind(window), ready = real('demo.json').then(async (r) => createDemo(await r.json() as Demo));
  window.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, location.href), at = url.pathname.indexOf('/api/');
    if (url.origin !== location.origin) return real(input, init);
    if (at < 0) return new Response('', { status: 403 });
    const { status, body } = (await ready)(url.pathname.slice(at) + url.search, init?.body ? JSON.parse(String(init.body)) as Body : undefined);
    return Response.json(structuredClone(body), { status });
  };
  const version = document.documentElement.dataset.version, bar = document.createElement('p'), link = document.createElement('a');
  bar.className = 'demo';
  link.href = 'https://github.com/trentnbauer/NotToday';
  link.textContent = version ? tl('Version {version} on GitHub', { version }) : 'GitHub';
  bar.append(tl('This is a demo. Everything in it is made up, and what you change is gone after a reload.'), ' ', link);
  document.body.before(bar); // the pages replace everything inside the body
}
