// What every page is built from: elements, dialogs, messages, and talking to the server.
import { lang, locale, tl } from '../../lib/i18n.ts';

export type Row = { value: string; until: number; since: number; reasons: string[]; scenarios: string[]; sources: string[]; attempts: number; country: string; times: number };
export type Engine = { id: string; name: string; error: string; answered: number | null; reading?: { lines: number; at: number }; behind?: string };
export type Allowlist = { source: string; name: string; note: string; entries: { value: string; note: string; until: number }[]; used: boolean };
export type Server = { id: number; name: string; mode: 'test' | 'live'; max: number; seen: number | null; applied: number | null; stopped: number; size: number; held: number; over: number; kind: 'linux' | 'cloudflare' | 'proxmox' | 'unifi' | 'routeros' | 'opnsense' | 'pfsense'; counts: boolean; problem: string; traffic: boolean; challenge: boolean; paused: boolean; attack: boolean; countries: string[]; networks: number; lands: number | null };
export type List = { id: number; name: string; use: 'block' | 'never'; url: string; typed: string; bad: number; read: number | null; error: string; source: string; count: number };
export type Preview = { count: number; sample: string[]; bad: { line: number; text: string }[]; badCount: number };
export type Setting = { name: string; group: string; label: string; kind: 'text' | 'secret' | 'switch' | 'number' | 'choice' | 'list'; choices?: string[]; min?: number; max?: number; locked: boolean; set: boolean; value: string; unreadable: boolean };
export type Account = { who: string; how: string; mustEnrol: boolean; open: boolean; id: number; email: string; name: string; password: boolean; totp: boolean; codes: number; passkeys: { id: string; name: string; at: number }[]; sessions: { id: string; at: number; how: string; ip: string; agent: string; here: boolean }[] };
export type State = {
  allowlists: Allowlist[]; lists: List[]; presets: { name: string; url: string }[]; ratings: Record<string, string>; cti: boolean; aims: Record<string, number[]>; alerts: { key: string; text: string; since: number }[]; pace: { hour: number; normal: number };
  version: string; now: number; blockingOff: boolean; paused: number; attack: number; me: string | null; meHome: boolean; engines: Engine[]; bans: Row[]; servers: Server[]; links: { source: string; server: number }[]; engineLinks: { source: string; destination: string }[];
  never: { target: string; note: string }[]; keys: { id: number; name: string; scope: string }[]; history: { at: number; target: string; text: string; who: string }[];
  tunnel: { enabled: boolean; managed: boolean; status: 'off' | 'starting' | 'connected' | 'broken'; since: number; error: string; lines: string[]; problem: string; busy: boolean; host: string; access: boolean; allow: string[] };
  reports: { on: boolean; problem: string; today: number; last: number | null };
  honeypot: { set: boolean; status: 'off' | 'starting' | 'connected' | 'broken'; since: number; error: string; last: number | null; history: { busy: boolean; added: number; done: number; error: string; finished: number } };
  guest?: boolean; stopped?: number; // someone who isn't signed in, and what they get instead of the servers
  account: Account; people: { id: number; email: string; name: string; seen: number | null; password: boolean; second: boolean; invited: boolean }[]; settings: Setting[];
};
declare global { interface Window { theme: { get(): string; set(c: string): void } } }

/** What people who aren't signed in don't get, so the pages find it empty. */
const HIDDEN: Partial<State> = {
  ratings: {}, cti: false, aims: {},
  allowlists: [], lists: [], presets: [], servers: [], links: [], engineLinks: [], never: [], keys: [], history: [], people: [], settings: [], version: '', blockingOff: false, paused: 0, attack: 0, me: null, meHome: false,
  account: { who: '', how: '', mustEnrol: false, open: false, id: 0, email: '', name: '', password: false, totp: false, codes: 0, passkeys: [], sessions: [] },
};

export const HAND = '@hand', MIN = 60_000;
/** The engine chosen in the top bar. Empty is all of them. */
export const chosen = { engine: '' };
export let st: State;
/** What the frame (main.ts) hooks in: drawing the lines after a redraw, and showing the sign-in page. */
let after = () => {}, needSignIn = (_message?: string) => {};
export const hook = (a: typeof after, b: typeof needSignIn): void => { after = a; needSignIn = b; };
/** Forgets the page that was shown, before another one is built. */
export const clearLives = (): void => { lives = []; };

// ---- Building pages. Text always goes in as text, never as HTML: much of it was typed by attackers. ----

export type Kid = Node | string | null | false | undefined;
export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: (Kid | Kid[])[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v as EventListener);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  el.append(...kids.flat().filter((x): x is Node | string => x != null && x !== false));
  return el;
}
export const logo = () => h('img', { src: 'web/src/logo.svg', alt: '' }); // the name is always beside it
export const button = (text: string, onclick: () => unknown, cls = '', key?: string) => h('button', { type: 'button', class: cls, onclick, 'data-k': key }, text);

// Parts of the page that follow the data. The one with the text box someone is typing in is left alone until they are done.
let lives: { el: HTMLElement; draw: () => Kid[] }[] = [];
export function live(draw: () => Kid[], props: Record<string, unknown> = {}): HTMLElement {
  const el = h('div', props, draw());
  lives.push({ el, draw });
  return el;
}
/** Runs something that replaces parts of the page, and puts the keyboard back on the same button or link. False when that one is gone. */
export function keepFocus(run: () => void): boolean {
  const active = document.activeElement, key = keyOf(active);
  run();
  return active === document.activeElement || focusOn(key);
}
/** A button by its data-k, a link by where it goes and what it says. */
const keyOf = (x: Element | null): string => ((x instanceof HTMLElement || x instanceof SVGElement) && x.dataset.k) || (x instanceof HTMLAnchorElement ? `${x.getAttribute('href')} ${x.textContent}` : '');
function focusOn(key: string): boolean {
  const x = key ? [...document.querySelectorAll<HTMLElement>('[data-k], a[href]')].find((e) => keyOf(e) === key && e.getClientRects().length) : undefined;
  x?.focus({ preventScroll: true });
  return !!x;
}
export function redraw(force = false): void {
  const active = document.activeElement;
  keepFocus(() => {
    for (const { el, draw } of lives) {
      if (!force && active?.matches('input:not([type=checkbox])') && el.contains(active)) continue;
      el.replaceChildren(...draw().filter((x): x is Node | string => x != null && x !== false));
    }
  });
  after();
}

// ---- Talking to the server ----

export async function api<T = Record<string, never>>(path: string, body?: unknown): Promise<T> {
  let r: Response;
  try {
    r = await fetch(`.${path}`, body === undefined ? { headers: { 'x-lang': lang() } } : { method: 'POST', headers: { 'content-type': 'application/json', 'x-lang': lang() }, body: JSON.stringify(body) }); // relative, so it works under a BASE_URL
  } catch { throw new Error(tl('NotToday can’t be reached. Check that it is running.')); }
  const out = await r.json().catch(() => ({}));
  if (r.status === 401) needSignIn(out.error);
  if (!r.ok) throw new Error(out.error ?? tl('Something went wrong. The container’s log says what.'));
  return out as T;
}
/** Where this app is, without a slash at the end. */
export const here = () => (location.origin + location.pathname).replace(/\/$/, '');
export async function load(): Promise<void> {
  const got = await api<State>('/api/state'), next = got.guest ? { ...HIDDEN, ...got } : got;
  if (st && st.guest === next.guest && next.version !== st.version) { location.reload(); return; } // the server was updated: get the pages that go with it
  st = next;
}
/** Runs a change, then shows the new state. Errors become a message, unless a dialog shows them itself. */
export async function change<T>(path: string, body: unknown): Promise<T> {
  const out = await api<T>(path, body);
  await load();
  redraw(true);
  return out;
}
export const act = (path: string, body: unknown, done?: string) => change(path, body).then(() => { if (done) toast(done); }, (e: Error) => { toast(e.message); redraw(true); });

export function saveFile(name: string, data: Blob): void {
  const a = h('a', { href: URL.createObjectURL(data), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
}

let toastEl: HTMLElement | undefined, toastTimer = 0;
export function toast(text: string): void {
  toastEl?.remove();
  toastEl = h('div', { class: 'toast', role: 'status', popover: 'manual' }, text);
  document.body.append(toastEl);
  toastEl.showPopover(); // the top layer, so an open dialog doesn't cover it
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toastEl?.remove(), 6000);
}

/** The one dialog. `ok` runs on the main button: it closes the dialog (not with `stay`), or shows the error in it. */
export function dialog(title: string, body: Kid[], action?: { text: string; cls: string; ok: () => Promise<unknown>; cancel?: string; stay?: boolean }): void {
  const err = h('p', { class: 'err', role: 'alert' }), from = keyOf(document.activeElement);
  const id = `dialog-title-${document.querySelectorAll('dialog').length}`, close = (): void => d.close();
  const d: HTMLDialogElement = h('dialog', { 'aria-labelledby': id, onclose: () => {
    d.remove();
    // The page may have been built again under it. Back to the same button, or to the heading when its row is gone.
    if (document.activeElement === document.body && !focusOn(from)) document.querySelector<HTMLElement>('main h1')?.focus({ preventScroll: true });
  }, onmousedown: (e: MouseEvent) => { if (e.target === d && outside(d, e)) close(); } },
    h('form', {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        if (!action) return close();
        const b = d.querySelector<HTMLButtonElement>('[type=submit]')!;
        b.disabled = true;
        err.textContent = '';
        try { await action.ok(); if (action.stay) b.disabled = false; else close(); } catch (x) { err.textContent = (x as Error).message; b.disabled = false; }
      },
    }, h('h2', { id }, title), body, err,
    h('div', { class: 'acts' }, action && button(action.cancel ?? tl('Cancel'), close), h('button', { type: 'submit', class: action?.cls ?? 'primary' }, action?.cls === 'danger' && h('span', { role: 'img', 'aria-label': tl('Warning') }, '⚠ '), action?.text ?? tl('Close')))));
  document.body.append(d);
  d.showModal();
}
/** The tab the address asks for, or the first one when there is no such tab. */
export const tabOf = (tabs: object, hash: string): string => { const id = hash.split('/')[1] ?? ''; return Object.hasOwn(tabs, id) ? id : Object.keys(tabs)[0]; };
/** When the latest ban was made. One by one, because an engine can have more than fit in one call of Math.max. */
export const latest = (rows: { since: number }[]): number => rows.reduce((t, r) => Math.max(t, r.since), 0);
export const outside = (d: HTMLElement, e: MouseEvent) => { const r = d.getBoundingClientRect(); return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom; };
export const field = (label: string, input: HTMLElement) => h('label', { class: 'field' }, h('span', {}, label), input);
export const select = (props: Record<string, unknown>, options: [string, string][], value: string) => { const s = h('select', props, options.map(([v, t]) => h('option', { value: v }, t))); s.value = value; return s; };

// ---- Words ----

export const span = (ms: number): string => {
  const m = Math.max(1, Math.round(ms / MIN));
  if (m < 60) return tl('{m} min', { m });
  if (m < 48 * 60) return tl('{h} h {m} min', { h: Math.floor(m / 60), m: m % 60 });
  return tl('{d} days', { d: Math.round(m / 1440) });
};
export const num = (n: number) => n.toLocaleString(locale());
export const country = (code: string) => { try { return code ? new Intl.DisplayNames([locale()], { type: 'region' }).of(code) ?? code : ''; } catch { return code; } };
export const sourceName = (id: string) => (id === HAND ? tl('Blocked by hand') : st.engines.find((e) => e.id === id)?.name ?? st.lists.find((l) => l.source === id)?.name ?? id);
export const silent = (s: Server) => !s.seen || st.now - s.seen > 2 * MIN;
export const status = (s: Server) => !s.seen ? h('span', { class: 'muted' }, tl('Never connected')) : silent(s) ? h('span', { class: 'bad' }, tl('No contact for {time}', { time: span(st.now - s.seen) }))
  : s.problem ? h('span', { class: 'bad' }, tl('Needs attention')) : s.attack ? h('span', { class: 'bad' }, tl('Attack mode, blocking everyone')) : s.paused ? h('span', { class: 'bad' }, tl('Paused, not blocking')) : s.mode === 'live' ? h('span', { class: 'ok' }, s.challenge ? tl('Checking for a person') : tl('Blocking')) : h('span', { class: 'muted' }, tl('Test mode, not blocking'));

/** A country in the middle of a sentence: English says "the Netherlands". */
const THE = ['AE', 'BS', 'CD', 'CF', 'CG', 'DO', 'GB', 'GM', 'MV', 'NL', 'PH', 'US'];
export const inText = (code: string) => (lang() === 'en' && THE.includes(code) ? `the ${country(code)}` : country(code));
export const listed = (names: string[]) => new Intl.ListFormat(locale(), { type: 'conjunction' }).format(names);

/** What does the blocking, by kind. */
export const KINDS: Record<Server['kind'], () => string> = { linux: () => tl('A Linux server, with its own firewall'), cloudflare: () => tl('Cloudflare, for websites behind it'), proxmox: () => tl('Proxmox VE, for every machine on it'), unifi: () => tl('UniFi, for your whole network'), routeros: () => tl('MikroTik RouterOS, for your whole network'), opnsense: () => tl('OPNsense, for your whole network'), pfsense: () => tl('pfSense, for your whole network') };

/** What a page says while no CrowdSec engine is set up. */
export const noEngines = (): Kid[] => [tl('No engines yet. They are set in the .env file.'), ' ', h('a', { href: 'https://github.com/trentnbauer/NotToday/wiki/Installation', target: '_blank', rel: 'noreferrer' }, tl('How to add one'))];

let rowId = 0;
/** Ties a row's buttons to its first cell, so a screen reader says which row a "Remove" belongs to. */
function describe(row: HTMLElement): void {
  const buttons = row.querySelectorAll('.act button:not([aria-label])'), first = row.querySelector('td');
  if (!buttons.length || !first) return;
  first.id = `row${++rowId}`;
  for (const b of buttons) b.setAttribute('aria-describedby', first.id);
}
export const table = (heads: string[], rows: HTMLElement[], empty: Kid | Kid[]) => (rows.forEach(describe), !rows.length) ? h('div', { class: 'card empty' }, empty)
  : h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map((x) => h('th', { scope: 'col' }, x)))), h('tbody', {}, rows)));
export const head = (title: Kid, sub: HTMLElement | string, action?: HTMLElement) => h('div', { class: 'head' }, h('div', {}, h('h1', { tabindex: -1 }, title), typeof sub === 'string' ? !!sub && h('p', { class: 'muted' }, sub) : sub), action);
/** A part of a page: a small label that says what it is about, and a heading that says what was found. */
export const part = (label: string, found: string, ...kids: (Kid | Kid[])[]) => h('section', { class: 'part' }, h('p', { class: 'eyebrow' }, label), h('h2', {}, found), ...kids);
/** A button that opens a small menu under it. It closes on Escape, on a choice, and when the keyboard or a click goes somewhere else. */
export function menu(props: Record<string, unknown>, label: Kid[], items: () => Kid[], cls = ''): HTMLElement {
  const pop = h('div', { class: 'pop', hidden: true }), b = h('button', { type: 'button', 'aria-expanded': 'false', ...props, onclick: () => set(!!pop.hidden) }, label);
  const set = (on: boolean) => { if (on) pop.replaceChildren(...items().filter((x): x is Node => x instanceof Node)); pop.hidden = !on; b.setAttribute('aria-expanded', String(on)); };
  const box = h('div', { class: `menu ${cls}`, onkeydown: (e: KeyboardEvent) => { if (e.key === 'Escape' && !pop.hidden) { set(false); b.focus(); } } }, b, pop);
  pop.addEventListener('click', () => set(false));
  // Safari doesn't focus a clicked button, so leaving is watched on the page and not on the button.
  const away = (e: Event) => { if (!box.isConnected) { for (const t of ['focusin', 'pointerdown']) document.removeEventListener(t, away); } else if (!box.contains(e.target as Node)) set(false); };
  for (const t of ['focusin', 'pointerdown']) document.addEventListener(t, away);
  return box;
}
