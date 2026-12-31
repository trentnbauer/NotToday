// The online demo: answers the pages' own calls in the browser, from data that scripts/demo.ts took from the real server.
// A few changes work, on a copy that is gone after a reload. Everything else is refused.
import { tl } from '../../lib/i18n.ts';
import type { View } from '../src/traffic.ts';
import type { State } from '../src/ui.ts';

export type Demo = { made: number; answers: Record<string, unknown> };
type Reply = { status: number; body: unknown };
type Body = Record<string, unknown>;

/** Moves every time along, so "2 hours ago" stays two hours ago however old the demo is. */
export function shift<T>(data: T, by: number): T {
  const move = (v: unknown): unknown => (typeof v === 'number' ? (v > 1.6e12 && v < 2.2e12 ? v + by : v) : Array.isArray(v) ? v.map(move) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, move(x)])) : v);
  return move(data) as T;
}

export function createDemo({ made, answers }: Demo, start = Date.now()) {
  const all = shift(answers, start - made), state = all['/api/state'] as State & { now: number };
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
    '/api/block': (b) => {
      const value = String(b.target ?? '').trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(value)) throw new Error(tl('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
      state.bans = [{ value, until: Date.now() + Number(b.hours) * 3_600_000, since: Date.now(), reasons: [String(b.reason || 'Blocked by hand')], scenarios: [''], sources: ['@hand'], attempts: 0, country: '' }, ...state.bans.filter((x) => x.value !== value)];
      note(value, 'Blocked by hand');
      return { value };
    },
    '/api/unblock': (b) => lift(String(b.target)),
    '/api/unblock-me': () => ({ lifted: [] }),
    '/api/link': (b) => { state.links = state.links.filter((l) => l.source !== b.source || l.server !== b.server); if (b.on === true) state.links.push({ source: String(b.source), server: Number(b.server) }); },
    '/api/servers/mode': (b) => { const s = server(b.id); s.mode = b.live === true ? 'live' : 'test'; note(s.name, s.mode === 'live' ? 'Started blocking' : 'Back to test mode'); },
    '/api/servers/max': (b) => { server(b.id).max = Number(b.max); },
    '/api/servers/accept': (b) => { const s = server(b.id); s.size += s.held; s.held = 0; note(s.name, 'Waiting entries accepted'); },
    '/api/never/add': (b) => { state.never = [...state.never.filter((n) => n.target !== b.target), { target: String(b.target), note: String(b.note) }]; note(String(b.target), 'Added to the never-block list'); },
    '/api/never/remove': (b) => { state.never = state.never.filter((n) => n.target !== b.target); note(String(b.target), 'Taken off the never-block list'); },
  };
  return (url: string, body?: Body): Reply => {
    const path = url.split('?')[0];
    if (body === undefined && url in all) { state.now = Date.now(); return { status: 200, body: all[url] }; }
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
  link.href = 'https://github.com/trentnbauer/NotTonight';
  link.textContent = version ? tl('Version {version} on GitHub', { version }) : 'GitHub';
  bar.append(tl('This is a demo. Everything in it is made up, and what you change is gone after a reload.'), ' ', link);
  document.body.before(bar); // the pages replace everything inside the body
}
