import { lang, locale, tl, tlog } from '../../lib/i18n.ts';

type Row = { value: string; until: number; since: number; reasons: string[]; scenarios: string[]; sources: string[]; attempts: number; country: string };
type Engine = { id: string; name: string; error: string; answered: number | null; reading?: { lines: number; at: number } };
type Server = { id: number; name: string; mode: 'test' | 'live'; max: number; seen: number | null; applied: number | null; stopped: number; size: number; held: number; over: number };
type List = { id: number; name: string; use: 'block' | 'never'; url: string; typed: string; bad: number; read: number | null; error: string; source: string; count: number };
type Preview = { count: number; sample: string[]; bad: { line: number; text: string }[]; badCount: number };
type State = {
  lists: List[]; presets: { name: string; url: string }[]; alerts: { key: string; text: string; since: number }[]; pace: { hour: number; normal: number };
  version: string; now: number; blockingOff: boolean; me: string | null; meHome: boolean; engines: Engine[]; bans: Row[]; servers: Server[]; links: { source: string; server: number }[];
  never: { target: string; note: string }[]; keys: { id: number; name: string; scope: string }[]; history: { at: number; target: string; text: string }[];
};
declare global { interface Window { theme: { get(): string; set(c: string): void } } }

const HAND = '@hand', MIN = 60_000;
let st: State;

// ---- Building pages. Text always goes in as text, never as HTML: much of it was typed by attackers. ----

type Kid = Node | string | null | false | undefined;
function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: (Kid | Kid[])[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v as EventListener);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  el.append(...kids.flat().filter((x): x is Node | string => x != null && x !== false));
  return el;
}
const button = (text: string, onclick: () => unknown, cls = '', key?: string) => h('button', { type: 'button', class: cls, onclick, 'data-k': key }, text);

// Parts of the page that follow the data. The one with the text box someone is typing in is left alone until they are done.
let lives: { el: HTMLElement; draw: () => Kid[] }[] = [];
function live(draw: () => Kid[], props: Record<string, unknown> = {}): HTMLElement {
  const el = h('div', props, draw());
  lives.push({ el, draw });
  return el;
}
function redraw(force = false): void {
  const active = document.activeElement as HTMLElement | null, key = active?.dataset.k;
  for (const { el, draw } of lives) {
    if (!force && active?.matches('input:not([type=checkbox])') && el.contains(active)) continue;
    el.replaceChildren(...draw().filter((x): x is Node | string => x != null && x !== false));
  }
  if (key && document.activeElement !== active) [...document.querySelectorAll<HTMLElement>('[data-k]')].find((x) => x.dataset.k === key && x.offsetParent)?.focus();
  drawLines();
}

// ---- Talking to the server ----

async function api<T = Record<string, never>>(path: string, body?: unknown): Promise<T> {
  let r: Response;
  try {
    r = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  } catch { throw new Error(tl('NotTonight can’t be reached. Check that it is running.')); }
  const out = await r.json().catch(() => ({}));
  if (r.status === 401) signIn(out.error);
  if (!r.ok) throw new Error(out.error ?? tl('Something went wrong. The container’s log says what.'));
  return out as T;
}
async function load(): Promise<void> { st = await api<State>('/api/state'); }
/** Runs a change, then shows the new state. Errors become a message, unless a dialog shows them itself. */
async function change<T>(path: string, body: unknown): Promise<T> {
  const out = await api<T>(path, body);
  await load();
  redraw(true);
  return out;
}
const act = (path: string, body: unknown, done?: string) => change(path, body).then(() => { if (done) toast(done); }, (e: Error) => { toast(e.message); redraw(true); });

let toastEl: HTMLElement | undefined, toastTimer = 0;
function toast(text: string): void {
  toastEl?.remove();
  toastEl = h('div', { class: 'toast', role: 'status', popover: 'manual' }, text);
  document.body.append(toastEl);
  toastEl.showPopover(); // the top layer, so an open dialog doesn't cover it
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toastEl?.remove(), 6000);
}

/** The one dialog. `ok` runs on the main button: it closes the dialog, or shows the error in it. */
function dialog(title: string, body: Kid[], action?: { text: string; cls: string; ok: () => Promise<unknown> }): void {
  const err = h('p', { class: 'err', role: 'alert' });
  const id = 'dialog-title', close = (): void => d.close();
  const d: HTMLDialogElement = h('dialog', { 'aria-labelledby': id, onclose: () => d.remove(), onmousedown: (e: MouseEvent) => { if (e.target === d && outside(d, e)) close(); } },
    h('form', {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        if (!action) return close();
        const b = d.querySelector<HTMLButtonElement>('[type=submit]')!;
        b.disabled = true;
        try { await action.ok(); close(); } catch (x) { err.textContent = (x as Error).message; b.disabled = false; }
      },
    }, h('h2', { id }, title), body, err,
    h('div', { class: 'acts' }, action && button(tl('Cancel'), close), h('button', { type: 'submit', class: action?.cls ?? 'primary' }, action?.cls === 'danger' && h('span', { role: 'img', 'aria-label': tl('Warning') }, '⚠ '), action?.text ?? tl('Done')))));
  document.body.append(d);
  d.showModal();
}
const outside = (d: HTMLElement, e: MouseEvent) => { const r = d.getBoundingClientRect(); return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom; };
const field = (label: string, input: HTMLElement) => h('label', { class: 'field' }, h('span', {}, label), input);
const select = (props: Record<string, unknown>, options: [string, string][], value: string) => { const s = h('select', props, options.map(([v, t]) => h('option', { value: v }, t))); s.value = value; return s; };

// ---- Words ----

const span = (ms: number): string => {
  const m = Math.max(1, Math.round(ms / MIN));
  if (m < 60) return tl('{m} min', { m });
  if (m < 48 * 60) return tl('{h} h {m} min', { h: Math.floor(m / 60), m: m % 60 });
  return tl('{d} days', { d: Math.round(m / 1440) });
};
const num = (n: number) => n.toLocaleString(locale());
const country = (code: string) => { try { return code ? new Intl.DisplayNames([locale()], { type: 'region' }).of(code) ?? code : ''; } catch { return code; } };
const sourceName = (id: string) => (id === HAND ? tl('Blocked by hand') : st.engines.find((e) => e.id === id)?.name ?? st.lists.find((l) => l.source === id)?.name ?? id);
const silent = (s: Server) => !s.seen || st.now - s.seen > 2 * MIN;
const status = (s: Server) => !s.seen ? h('span', { class: 'muted' }, tl('Never connected')) : silent(s) ? h('span', { class: 'bad' }, tl('No contact for {time}', { time: span(st.now - s.seen) }))
  : s.mode === 'live' ? h('span', { class: 'ok' }, tl('Blocking')) : h('span', { class: 'muted' }, tl('Test mode, not blocking'));

const table = (heads: string[], rows: HTMLElement[], empty: string) => !rows.length ? h('div', { class: 'card empty' }, empty)
  : h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map((x) => h('th', { scope: 'col' }, x)))), h('tbody', {}, rows)));
const head = (title: string, sub: HTMLElement | string, action?: HTMLElement) => h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), typeof sub === 'string' ? h('p', { class: 'muted' }, sub) : sub), action);

/** The safety stop: a list that grew too fast waits here until someone looks at it. */
const waiting = () => [st.blockingOff && h('div', { class: 'card notice' }, h('strong', {}, tl('Blocking is switched off by BLOCKING_DISABLE in .env. Every server is in test mode.'))), ...st.servers.filter((s) => s.held).map((s) => h('div', { class: 'card notice', role: 'status' },
  h('div', {}, h('strong', {}, tl('{n} new entries for {server} are waiting', { n: num(s.held), server: s.name })), h('p', { class: 'muted small' }, tl('Its list grew to more than three times its last size, so NotTonight stopped to ask. Removals still go through.'))),
  button(tl('Accept them'), () => act('/api/servers/accept', { id: s.id }, tl('Accepted. {server} gets them on its next check.', { server: s.name })), '', `accept${s.id}`)))];

function lifted(values: string[], none: string): void {
  if (!values.length) return toast(none);
  const down = st.engines.filter((e) => e.error);
  toast(down.length ? tl('Unblocked {list}. {engines} can’t be reached and will be told once it answers.', { list: values.join(', '), engines: down.map((e) => e.name).join(', ') }) : tl('Unblocked {list}.', { list: values.join(', ') }));
}
const unblock = (target: string) => change<{ lifted: string[] }>('/api/unblock', { target }).then((r) => lifted(r.lifted, tl('{address} wasn’t blocked.', { address: target })), (e: Error) => toast(e.message));

// ---- Pages ----

function blocked(): Kid[] {
  let query = '', from = '';
  const found = () => st.bans.filter((b) => (!from || b.sources.includes(from)) && (!query || [b.value, country(b.country), ...b.sources.map(sourceName), ...b.reasons.map((r) => tlog(r)), ...b.scenarios].join('\n').toLowerCase().includes(query)));
  const me = async () => {
    if (st.meHome || !st.me) return toast(tl('NotTonight sees you at a home address ({address}), which is never blocked. Find your public address in the list and unblock that.', { address: st.me ?? '?' }));
    try { lifted((await change<{ lifted: string[] }>('/api/unblock-me', {})).lifted, tl('Your address, {address}, isn’t blocked.', { address: st.me })); } catch (e) { toast((e as Error).message); }
  };
  const list = live(() => {
    const rows = found();
    // shortcut: the first 200 rows only, search finds the rest; add pages if people need to browse further.
    return [table([tl('Address'), tl('What they did'), tl('Caught by'), tl('Ends in'), ''], rows.slice(0, 200).map((b) => h('tr', {},
      h('td', {}, h('div', { class: 'mono' }, b.value), h('div', { class: 'muted small' }, country(b.country))),
      h('td', { title: b.scenarios.filter(Boolean).join(', ') || null }, h('div', {}, b.reasons.map((r) => tlog(r)).join(', ')), !!b.attempts && h('div', { class: 'muted small' }, b.attempts === 1 ? tl('1 attempt') : tl('{n} attempts', { n: num(b.attempts) }))),
      h('td', { 'data-l': tl('Caught by') }, b.sources.map(sourceName).join(', ')),
      h('td', { 'data-l': tl('Ends in') }, span(b.until - st.now)),
      h('td', { class: 'act' }, h('div', {}, h('button', { type: 'button', class: 'sm', 'data-k': `u${b.value}`, 'aria-label': tl('Unblock {address}', { address: b.value }), onclick: () => unblock(b.value) }, tl('Unblock')))))),
    st.bans.length ? tl('Nothing matches.') : st.engines.length ? tl('Nobody is blocked right now.') : tl('No engines yet. Add them to .env, as the Installation page of the wiki shows.')),
    rows.length > 200 && h('p', { class: 'muted small' }, tl('Showing 200 of {n}. Search to find the rest.', { n: num(rows.length) }))];
  });
  const search = h('input', { type: 'search', placeholder: tl('Search address, country or engine'), 'aria-label': tl('Search address, country or engine'), oninput: () => { query = search.value.trim().toLowerCase(); redraw(); } });
  const pick = select({ 'aria-label': tl('Caught by'), onchange: () => { from = pick.value; redraw(); } }, [['', tl('All engines')], ...st.engines.map((e): [string, string] => [e.id, e.name]), [HAND, tl('Blocked by hand')]], '');
  const sub = live(() => {
    const on = st.servers.filter((s) => s.mode === 'live' && !silent(s)).length, v = { n: num(st.bans.length), on, all: st.servers.length };
    return [st.bans.length === 1 ? tl('1 address blocked on {on} of {all} servers', v) : tl('{n} addresses blocked on {on} of {all} servers', v)];
  }, { class: 'muted' });
  return [head(tl('Blocked'), sub, button(tl('Unblock me'), me, 'primary')),
    live(() => [...waiting(), ...st.alerts.filter((a) => !a.key.startsWith('engine:')).map((a) => h('div', { class: `card notice${a.key === 'attack' ? ' bad' : ''}`, role: 'status' }, h('div', {}, h('strong', {}, tlog(a.text)), h('p', { class: 'muted small' }, a.key === 'attack' ? tl('A normal hour has about {n}. They are being blocked as usual.', { n: num(Math.round(st.pace.normal)) }) : tl('For {time}', { time: span(st.now - a.since) }))))), ...st.engines.filter((e) => e.error).map((e) => h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('{engine} isn’t answering', { engine: e.name })), h('p', { class: 'muted small' }, tlog(e.error))))),
      !!st.servers.length && h('div', { class: 'card strip' }, st.servers.map((s) => h('div', {}, s.name, h('div', { class: 'small' }, status(s), !silent(s) && h('span', { class: 'muted' }, ' · ', s.mode === 'live' ? tl('{n} stopped today', { n: num(s.stopped) }) : tl('{n} would be stopped today', { n: num(s.stopped) }))))))]),
    h('div', { class: 'bar' }, search, pick, button(tl('Block an address'), blockDialog)), list];
}

function blockDialog(): void {
  const target = h('input', { required: true, autofocus: true, autocomplete: 'off', placeholder: '203.0.113.7' }), why = h('input', { maxlength: 200, autocomplete: 'off' });
  const hours = select({}, [['4', tl('4 hours')], ['24', tl('1 day')], ['168', tl('7 days')], ['720', tl('30 days')], ['8760', tl('1 year')]], '24');
  dialog(tl('Block an address'), [field(tl('Address or network'), target), field(tl('For how long'), hours), field(tl('Reason (optional)'), why)], {
    text: tl('Block'), cls: 'primary', ok: async () => {
      const { value } = await change<{ value: string }>('/api/block', { target: target.value, hours: Number(hours.value), reason: why.value });
      const n = st.links.filter((l) => l.source === HAND).length;
      toast(n ? tl('Blocked {address}. Servers that get bans made by hand: {n}.', { address: value, n }) : tl('Saved, but no server gets bans made by hand yet. Choose them on the Sharing page.'));
    },
  });
}

/** Adds or changes a list. It is always shown what is in it first, so nobody shares a list they haven't seen. */
function listDialog(use: List['use'], old?: List): void {
  const name = h('input', { required: true, maxlength: 60, autocomplete: 'off', value: old?.name });
  const url = h('input', { type: 'url', autocomplete: 'off', placeholder: 'https://example.com/list.txt', value: old?.url }), typed = h('textarea', { rows: 6, spellcheck: 'false', placeholder: '203.0.113.7\n198.51.100.0/24' }, old?.typed);
  const kind = select({ onchange: () => set() }, [...(use === 'block' ? st.presets.map((p, i): [string, string] => [String(i), p.name]) : []), ['link', tl('A link to a text file')], ['typed', tl('Typed in')]], old?.typed ? 'typed' : old || use === 'never' ? 'link' : '0');
  const link = field(tl('Link'), url), text = field(tl('One address or network per line'), typed);
  const set = () => { const p = st.presets[Number(kind.value)]; link.hidden = kind.value === 'typed'; text.hidden = !link.hidden; if (p) { url.value = p.url; name.value = p.name; } else if (!old && st.presets.some((x) => x.url === url.value)) { url.value = ''; name.value = ''; } };
  set();
  const body = () => ({ id: old?.id, name: name.value, use, url: link.hidden ? '' : url.value, typed: link.hidden ? typed.value : '' });
  dialog(old ? tl('Change {name}', { name: old.name }) : tl('Add a list'), [!old && field(tl('Which list'), kind), field(tl('Name'), name), link, text], {
    text: tl('See what is in it'), cls: 'primary', ok: async () => {
      const b = body(), p = await api<Preview>('/api/lists/preview', b);
      dialog(tl('{name} has {n} addresses and networks', { name: b.name, n: num(p.count) }), [
        h('p', { class: 'muted' }, tl('It starts with:')), h('pre', {}, p.sample.join('\n')),
        !!p.badCount && h('div', {}, h('p', {}, tl('Lines that can’t be read and are left out: {n}', { n: num(p.badCount) })), h('pre', {}, p.bad.map((x) => tl('Line {n}: {text}', { n: x.line, text: x.text })).join('\n'))),
        h('p', { class: 'muted' }, use === 'never' ? tl('These addresses will never be blocked on any server.') : tl('It blocks nobody until you share it with a server.')),
      ], { text: tl('Save'), cls: 'primary', ok: async () => { const { id } = await change<{ id: number }>('/api/lists/save', b); if (use === 'block') { picked = `list:${id}`; redraw(true); } } });
    },
  });
}
const listInfo = (l: List) => h('div', { class: 'listinfo' }, h('p', { class: 'muted small' }, l.url || tl('Typed in'), h('br'), l.read && l.url ? tl('Read {time} ago, {n} entries. It is read again every day.', { time: span(st.now - l.read), n: num(l.count) }) : tl('{n} entries', { n: num(l.count) }), !!l.bad && [h('br'), tl('Lines that can’t be read and are left out: {n}', { n: num(l.bad) })]),
  !!l.error && h('p', { class: 'bad small' }, tlog(l.error), ' ', tl('The last good copy is used.')),
  h('div', { class: 'row' }, button(tl('Change'), () => listDialog(l.use, l), 'sm', `lc${l.id}`), !!l.url && button(tl('Read it now'), () => act('/api/lists/refresh', { id: l.id }, tl('Done')), 'sm', `lr${l.id}`),
    button(tl('Remove'), () => dialog(tl('Remove {name}?', { name: l.name }), [h('p', {}, tl('Servers stop using it on their next check. This can’t be undone, but you can add the list again.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/lists/remove', { id: l.id }) }), 'sm', `lx${l.id}`)));

function historyPage(): Kid[] {
  return [head(tl('History'), tl('The latest 200 things that happened')), live(() => [table([tl('When'), tl('Address or name'), tl('What happened')], st.history.map((x) => h('tr', {},
    h('td', { class: 'muted' }, new Date(x.at).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' })), h('td', { class: 'mono' }, x.target), h('td', {}, tlog(x.text)))), tl('Nothing has happened yet.'))])];
}

let picked = '', lineBox: SVGSVGElement | null = null;
function sharing(): Kid[] {
  const sources = () => [...st.engines.map((e) => e.id), HAND, ...st.lists.filter((l) => l.use === 'block').map((l) => l.source)];
  const to = (id: string) => st.servers.filter((s) => st.links.some((l) => l.source === id && l.server === s.id));
  const ticks = (cls: string) => h('div', { class: `card ticks ${cls}` }, h('strong', {}, tl('{source} shares its bans with', { source: sourceName(picked) })),
    st.servers.length ? h('div', {}, st.servers.map((s) => { const box = h('input', { type: 'checkbox', 'data-k': `${cls}${s.id}`, checked: to(picked).includes(s), onchange: () => act('/api/link', { source: picked, server: s.id, on: box.checked }) }); return h('label', {}, box, s.name); })) : h('p', { class: 'muted' }, tl('No servers yet. Add one on the Servers page.')), st.lists.filter((l) => l.source === picked).map(listInfo));
  const size = (id: string) => {
    const list = st.lists.find((l) => l.source === id);
    if (list) return list.url ? tl('list, {n} entries', { n: num(list.count) }) : tl('typed in, {n} entries', { n: num(list.count) });
    const n = st.bans.filter((b) => b.sources.includes(id)).length; return id === HAND ? tl('made here, {n} blocked', { n: num(n) }) : tl('engine, {n} blocked', { n: num(n) }); };
  return [head(tl('Sharing'), tl('Lines only go one way, from what finds attackers to what blocks them'), button(tl('Add a list'), () => listDialog('block'))), live(() => {
    if (!sources().includes(picked)) picked = sources()[0];
    lineBox = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    lineBox.setAttribute('aria-hidden', 'true');
    return [h('div', { class: 'share' },
      h('div', { class: 'from' }, h('h2', {}, tl('Where bans come from')), h('div', { class: 'col' }, sources().flatMap((id) => [
        h('button', { type: 'button', class: 'node', 'data-from': id, 'data-k': `s${id}`, 'aria-pressed': String(id === picked), onclick: () => { picked = id; redraw(true); } }, sourceName(id), h('div', { class: 'muted small' }, size(id), h('span', { class: 'phone' }, to(id).length ? tl('shares with {list}', { list: to(id).map((s) => s.name).join(', ') }) : tl('shares with nothing')))),
        id === picked && ticks('phone')]))),
      h('div', { class: 'lines' }, lineBox),
      h('div', { class: 'to' }, h('h2', {}, tl('Where they are blocked')), h('div', { class: 'col' }, st.servers.map((s) => { const none = !st.links.some((l) => l.server === s.id); return h('div', { class: `card node${none ? ' none' : ''}`, 'data-to': s.id }, s.name, h('div', { class: 'small' }, none ? tl('receives nothing') : status(s))); })))),
    ticks('desktop')];
  })];
}
/** Draws the lines between the two columns, the picked source's on top. */
function drawLines(): void {
  if (!lineBox?.isConnected) return;
  const box = lineBox.getBoundingClientRect(), svg = 'http://www.w3.org/2000/svg';
  const mid = (sel: string, v: string) => { const r = [...document.querySelectorAll<HTMLElement>(`[data-${sel}]`)].find((x) => x.dataset[sel] === v)?.getBoundingClientRect(); return r ? r.top + r.height / 2 - box.top : null; };
  lineBox.replaceChildren(...[...st.links].sort((a, b) => Number(a.source === picked) - Number(b.source === picked)).flatMap(({ source, server }) => {
    const y1 = mid('from', source), y2 = mid('to', String(server)), x = box.width - 12;
    if (y1 === null || y2 === null || x < 0) return [];
    const path = document.createElementNS(svg, 'path'), tip = document.createElementNS(svg, 'polygon');
    path.setAttribute('d', `M0 ${y1} C${x / 2} ${y1} ${x / 2} ${y2} ${x} ${y2}`);
    tip.setAttribute('points', `${x},${y2 - 5} ${x + 11},${y2} ${x},${y2 + 5}`);
    if (source === picked) for (const e of [path, tip]) e.setAttribute('class', 'on');
    return [path, tip];
  }));
}

function serversPage(): Kid[] {
  const add = () => {
    const n = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' });
    dialog(tl('Add a server'), [h('p', { class: 'muted' }, tl('It starts in test mode with nothing shared to it, so it blocks nobody yet.')), field(tl('Name'), n)], {
      text: tl('Add'), cls: 'primary', ok: async () => {
        const { key } = await change<{ key: string }>('/api/servers/add', { name: n.value });
        showKey(tl('Connect {server}', { server: n.value.trim() }), tl('Put these lines in the .env file next to the blocker’s compose file on that server. The key is shown only once.'), `NOTTONIGHT_URL=${location.origin}\nNOTTONIGHT_KEY=${key}`);
      },
    });
  };
  const live2 = (s: Server) => dialog(tl('Start blocking on {server}?', { server: s.name }), [h('p', {}, tl('From its next check, everyone on its list ({n}) is dropped by its firewall. Make sure your own public address is on the never-block list.', { n: num(s.size) }))], { text: tl('Start blocking'), cls: 'primary', ok: () => change('/api/servers/mode', { id: s.id, live: true }) });
  const remove = (s: Server) => dialog(tl('Remove {server}?', { server: s.name }), [h('p', {}, tl('Its key stops working and its blocker lifts every block. This can’t be undone, but you can add the server again with a new key.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/servers/remove', { id: s.id }) });
  return [head(tl('Servers'), tl('What finds attackers, and what blocks them'), button(tl('Add a server'), add, 'primary')), live(() => [...waiting(),
    h('h2', {}, tl('Blocking')), table([tl('Server'), tl('Status'), tl('On its list'), tl('Most it can take'), ''], st.servers.map((s) => {
      const max = h('input', { class: 'max', type: 'number', min: 0, max: 100000, value: s.max, 'data-k': `max${s.id}`, 'aria-label': tl('Most entries {server} can take', { server: s.name }), onchange: () => act('/api/servers/max', { id: s.id, max: Number(max.value) }, tl('Saved')) });
      return h('tr', {}, h('td', {}, s.name), h('td', {}, status(s)), h('td', { 'data-l': tl('On its list') }, num(s.size), !!s.over && h('div', { class: 'bad small' }, tl('{n} didn’t fit', { n: num(s.over) }))), h('td', { 'data-l': tl('Most it can take') }, max),
        h('td', { class: 'act' }, h('div', {}, s.mode === 'live' ? button(tl('Back to test mode'), () => act('/api/servers/mode', { id: s.id, live: false }), 'sm', `m${s.id}`) : button(tl('Start blocking'), () => live2(s), 'sm', `m${s.id}`), button(tl('Remove'), () => remove(s), 'sm', `r${s.id}`))));
    }), tl('No servers yet. Add the first one to start in test mode.')),
    h('h2', {}, tl('Engines')), table([tl('Engine'), tl('Status'), tl('Latest ban'), tl('Bans')], st.engines.map((e) => {
      const own = st.bans.filter((b) => b.sources.includes(e.id)), last = Math.max(...own.map((b) => b.since));
      return h('tr', {}, h('td', {}, e.name), h('td', {}, e.error ? h('span', { class: 'bad' }, tlog(e.error)) : h('span', { class: 'ok' }, tl('Connected')), !!e.error && !!e.answered && h('div', { class: 'muted small' }, tl('Last answered {time} ago', { time: span(st.now - e.answered) })), !!e.reading && h('div', { class: 'muted small' }, tl('Last read a log line {time} ago', { time: span(st.now - e.reading.at) }))),
        h('td', { 'data-l': tl('Latest ban') }, own.length ? tl('{time} ago', { time: span(st.now - last) }) : '–'), h('td', { 'data-l': tl('Bans') }, num(own.length)));
    }), tl('No engines yet. Add them to .env, as the Installation page of the wiki shows.'))])];
}
function showKey(title: string, text: string, value: string): void {
  dialog(title, [h('p', { class: 'muted' }, text), h('pre', { tabindex: 0 }, value)]);
}

function never(): Kid[] {
  const add = () => {
    const target = h('input', { required: true, autofocus: true, autocomplete: 'off', value: st.me && !st.meHome ? st.me : null }), note = h('input', { maxlength: 200, autocomplete: 'off' });
    dialog(tl('Never block an address'), [field(tl('Address or network'), target), field(tl('Note (optional)'), note)], { text: tl('Add'), cls: 'primary', ok: () => change('/api/never/add', { target: target.value, note: note.value }) });
  };
  return [head(tl('Never block'), tl('These always win, even against a blocked network that contains them'), button(tl('Add an address'), add, 'primary')),
    h('p', { class: 'muted' }, tl('Home and private addresses are never blocked, so they don’t need to be here. Your own public address does.')), h('br'),
    live(() => [table([tl('Address'), tl('Note'), ''], st.never.map((n) => h('tr', {}, h('td', { class: 'mono' }, n.target), h('td', {}, n.note), h('td', { class: 'act' }, h('div', {}, button(tl('Remove'), () => act('/api/never/remove', { target: n.target }), 'sm', `n${n.target}`))))), tl('The list is empty.')),
      h('h2', {}, tl('Lists that are never blocked')), h('p', { class: 'muted' }, tl('For example the addresses of a service you use.')), h('br'), ...st.lists.filter((l) => l.use === 'never').map((l) => h('div', { class: 'card ticks' }, h('strong', {}, l.name), listInfo(l))), button(tl('Add a list'), () => listDialog('never'), '', 'addlist')])];
}

const themePicker = () => { const s = select({ class: 'sm', 'aria-label': tl('Theme'), onchange: () => { window.theme.set(s.value); for (const o of document.querySelectorAll<HTMLSelectElement>('[data-theme-pick]')) o.value = s.value; }, 'data-theme-pick': true }, [['system', tl('System theme')], ['light', tl('Light')], ['dark', tl('Dark')]], window.theme.get()); return s; };
function settings(): Kid[] {
  const add = () => {
    const n = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' }), scope = select({}, [['read', tl('See bans')], ['write', tl('See bans, block and unblock')]], 'read');
    dialog(tl('Add a key'), [field(tl('Name'), n), field(tl('What it can do'), scope)], { text: tl('Add'), cls: 'primary', ok: async () => { const { key } = await change<{ key: string }>('/api/keys/add', { name: n.value, scope: scope.value }); showKey(tl('Key for {name}', { name: n.value.trim() }), tl('Copy it now, it is shown only once.'), key); } });
  };
  const remove = (k: State['keys'][number]) => dialog(tl('Remove the key {name}?', { name: k.name }), [h('p', {}, tl('Whatever uses it stops working. This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/keys/remove', { id: k.id }) });
  return [head(tl('Settings'), tl('Version {version}', { version: st.version })),
    h('label', {}, tl('Theme'), ' ', themePicker()),
    h('h2', {}, tl('Keys for other apps')), h('div', { class: 'bar' }, button(tl('Add a key'), add)),
    live(() => [table([tl('Name'), tl('What it can do'), ''], st.keys.map((k) => h('tr', {}, h('td', {}, k.name), h('td', {}, k.scope === 'write' ? tl('See bans, block and unblock') : tl('See bans')), h('td', { class: 'act' }, h('div', {}, button(tl('Remove'), () => remove(k), 'sm', `k${k.id}`))))), tl('No keys yet.'))]),
    h('h2', {}, tl('Session')), button(tl('Sign out'), async () => { await api('/api/logout', {}).catch(() => {}); signIn(); })];
}

// ---- Frame ----

const PAGES: Record<string, { name: () => string; page: () => Kid[] }> = {
  blocked: { name: () => tl('Blocked'), page: blocked }, history: { name: () => tl('History'), page: historyPage }, sharing: { name: () => tl('Sharing'), page: sharing },
  servers: { name: () => tl('Servers'), page: serversPage }, never: { name: () => tl('Never block'), page: never }, settings: { name: () => tl('Settings'), page: settings },
};
let signedIn = false;
function show(): void {
  if (!signedIn) return;
  const id = location.hash.slice(1) in PAGES ? location.hash.slice(1) : 'blocked';
  lives = []; lineBox = null;
  for (const d of document.querySelectorAll('dialog')) d.close();
  document.title = `${PAGES[id].name()} · NotTonight`;
  document.body.replaceChildren(h('div', { class: 'app' },
    h('div', { class: 'side' }, h('div', { class: 'brand' }, 'NotTonight'), h('nav', { 'aria-label': tl('Pages') }, Object.entries(PAGES).map(([k, p]) => h('a', { href: `#${k}`, 'aria-current': k === id && 'page' }, p.name()))), h('label', {}, themePicker())),
    h('main', {}, PAGES[id].page())));
  scrollTo(0, 0);
  drawLines();
}
function signIn(message = ''): void {
  signedIn = false; lives = [];
  for (const d of document.querySelectorAll('dialog')) d.close();
  const err = h('p', { class: 'err', role: 'alert' }), pw = h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true, autofocus: true });
  // A first visit isn't an error, but "not set up" has to be seen before trying.
  if (message.includes('APP_PASSWORD')) err.textContent = message;
  document.title = 'NotTonight';
  document.body.replaceChildren(h('main', { class: 'signin card' }, h('h1', {}, 'NotTonight'), h('form', {
    onsubmit: async (e: Event) => {
      e.preventDefault();
      try { await api('/api/login', { password: pw.value }); await start(); } catch (x) { err.textContent = (x as Error).message; pw.select(); }
    },
  }, h('input', { type: 'text', name: 'username', autocomplete: 'username', value: 'admin', hidden: true }), field(tl('Password'), pw), err, h('button', { class: 'primary' }, tl('Sign in')))));
  pw.focus();
}
async function start(): Promise<void> { await load(); signedIn = true; show(); }

document.documentElement.lang = lang();
addEventListener('hashchange', show);
addEventListener('resize', drawLines);
let lost = false;
setInterval(async () => {
  if (!signedIn || document.hidden) return;
  try { await load(); if (signedIn) redraw(); lost = false; } catch (e) { if (!lost && signedIn) toast((e as Error).message); lost = true; }
}, 10_000);
start().catch((e: Error) => { if (!document.body.hasChildNodes()) { signIn(); toast(e.message); } });
