import { lang, locale, tl, tlog } from '../../lib/i18n.ts';
import { honeypotPage, type Look, overviewPage } from './honeypot.ts';
import { openEntry } from './address.ts';
import { countriesButton, countriesInfo } from './countries.ts';
import type { Checked } from '../../server/bans.ts';
import { attacksPage } from './attacks.ts';
import { ctiPart } from './cti.ts';
import { holesPage } from './holes.ts';
import { ownPage, settingsPage, showKey, signOut } from './settings.ts';
import { signIn } from './signin.ts';
import { trafficPage } from './traffic.ts';
import { act, api, button, change, chosen, clearLives, country, dialog, field, h, HAND, head, here, hook, keepFocus, type Kid, KINDS, latest, type List, live, load, menu, noEngines, num, part, type Preview, redraw, type Row, select, type Server, silent, sourceName, span, st, status, table, toast } from './ui.ts';

/** One tap puts every server in test mode, and one puts each back as it was. The same data-k, so the keyboard goes along to the other one. */
const pauseButton = (on: boolean, cls: string) => button(on ? tl('Pause blocking') : tl('Resume blocking'), () => act('/api/pause', { on }, on ? tl('Blocking is paused. Servers follow on their next check, usually within half a minute.') : tl('Blocking is on again. Servers follow on their next check, usually within half a minute.')), cls, 'pause');
const turnOff = () => act('/api/attack', { on: false }, tl('Attack mode is off. Each server goes back to how it was on its next check.'));
const attackButton = () => !st.blockingOff && h('button', { type: 'button', class: 'attack', 'aria-pressed': String(!!st.attack), 'data-k': 'attack', onclick: () => (st.attack ? turnOff() : dialog(tl('Turn on attack mode?'), [h('p', {}, tl('Every server then blocks everyone, also servers in test mode. Your websites stop working for visitors until you turn it off. These still get in:')),
  h('ul', { class: 'lines-list' }, [[tl('Home and private addresses'), tl('Everything on your own network')], ...(st.me && !st.meHome ? [[st.me, tl('The address you are using now')]] : []), [tl('Your never-block list'), tl('Every address and network on it')], [tl('Your other servers'), tl('So they hear when it is over')]].map(([t, s]) => h('li', {}, t, h('div', { class: 'muted small' }, s))))],
  { text: tl('Turn on attack mode'), cls: 'danger', ok: () => change('/api/attack', { on: true }) })) }, tl('Under Attack?'));

/** Is this address blocked? It opens from the menu, and CrowdSec is asked as well. */
function checkDialog(): void {
  const ip = h('input', { required: true, autofocus: true, autocomplete: 'off', spellcheck: 'false', placeholder: '203.0.113.67' }), out = h('div', { role: 'status' });
  const again = (run: () => unknown) => async () => { for (const d of document.querySelectorAll('dialog')) d.close(); await run(); };
  dialog(tl('Check IP'), [field(tl('IP address'), ip), out], { text: tl('Check'), cls: 'primary', cancel: tl('Close'), stay: true, ok: async () => {
    out.replaceChildren();
    const c = await api<Checked>('/api/check', { target: ip.value }), b = c.bans[0], list = c.lists[0];
    out.replaceChildren(...[h('h3', {}, c.never || !(b || list) ? tl('{address} isn’t blocked', { address: c.value }) : tl('{address} is blocked', { address: c.value })),
      h('p', { class: 'muted' }, c.home ? tl('It’s an address on your own network, which is never blocked.') : c.never ? tl('It is on the never-block list, which always wins.')
        : b ? [tl('Blocked {time} ago: {reasons}', { time: span(st.now - b.since), reasons: b.reasons.map((r) => tlog(r)).join(', ') }), b.country && country(b.country), b.value !== c.value && tl('As part of {network}', { network: b.value })].filter(Boolean).join('. ') : list ? tl('It is on the list {name}.', { name: list }) : tl('No engine has caught it, and it is on none of your lists.')),
      !c.home && !c.never && h('div', { class: 'bar' }, b ? button(tl('Unblock'), again(() => unblock(c.value))) : button(tl('Block'), again(() => blockDialog(c.value))), !!b && button(tl('Details'), again(() => entry(b)))),
      !c.home && ctiPart(c.value, true)].filter((x) => !!x) as Node[]);
  } });
}

/** On top of every page, for as long as nobody is blocked anywhere, or everybody is. */
const strap = (cls: string, text: Kid[], action?: Kid) => h('div', { class: `strap ${cls}`, role: 'status' }, h('div', {}, h('p', {}, text), action));
const off = (): Kid[] => [st.blockingOff ? strap('bad', [h('strong', {}, tl('Blocking is switched off by BLOCKING_DISABLE in .env. Every server is in test mode.'))])
  : st.attack ? strap('bad', [h('strong', {}, tl('Attack mode is on.')), ' ', tl('For {time}. Every server blocks everyone, except your own network, the address that turned it on and your never-block list.', { time: span(st.now - st.attack) })], button(tl('Turn off attack mode'), turnOff, '', 'attack-off'))
  : !!st.paused && strap('', [h('strong', {}, tl('Blocking is paused on every server.')), ' ', tl('For {time}. Nobody is blocked until you resume. Then each server goes back to how it was.', { time: span(st.now - st.paused) })], pauseButton(false, 'primary'))];

/** The safety stop: a list that grew too fast waits here until someone looks at it. */
const waiting = () => [...st.servers.filter((s) => s.held).map((s) => h('div', { class: 'card notice', role: 'status' },
  h('div', {}, h('strong', {}, tl('{n} new entries for {server} are waiting', { n: num(s.held), server: s.name })), h('p', { class: 'muted small' }, tl('Its list grew very fast, or would block a large part of the internet, so NotToday stopped to ask. Removals still go through.'))),
  button(tl('Accept them'), () => act('/api/servers/accept', { id: s.id }, tl('Accepted. {server} gets them on its next check.', { server: s.name })), '', `accept${s.id}`)))];

/** Everything that needs attention now. */
const notices = (): Kid[] => [...waiting(), ...st.alerts.filter((a, i) => !a.key.startsWith('engine:') && st.alerts.findIndex((x) => x.text === a.text) === i).map((a) => h('div', { class: `card notice${a.key === 'attack' ? ' bad' : ''}`, role: 'status' }, h('div', {}, h('strong', {}, tlog(a.text)), h('p', { class: 'muted small' }, a.key === 'attack' ? tl('A normal hour has about {n}. They are being blocked as usual.', { n: num(Math.round(st.pace.normal)) }) : tl('For {time}', { time: span(st.now - a.since) }))), /^(hole|tried):/.test(a.key) && h('a', { href: '#holes' }, tl('Vulnerabilities')))), ...st.engines.filter((e) => e.error).map((e) => h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('{engine} isn’t answering', { engine: e.name })), h('p', { class: 'muted small' }, tlog(e.error)))))];
/** The same things as links, for the Overview. */
const looks = (): Look[] => {
  const servers = { href: '#servers', go: tl('Open Servers') };
  return [
    ...(st.guest || st.engines.length ? [] : [{ key: 'no-engines', text: tl('No engines yet. They are set in the .env file.'), ...servers }]),
    ...(st.guest || st.servers.length || !st.engines.length ? [] : [{ key: 'no-servers', text: tl('No servers yet, so nobody is blocked anywhere.'), ...servers }]),
    ...st.alerts.filter((a, i) => !a.key.startsWith('engine:') && st.alerts.findIndex((x) => x.text === a.text) === i).map((a) => ({ key: `${a.key}@${a.since}`, text: tlog(a.text), ...(a.key === 'attack' ? { href: '#alerts', go: tl('Open Alerts') } : /^(hole|tried):/.test(a.key) ? { href: '#holes', go: tl('Check it') } : servers) })),
    ...st.servers.filter((s) => s.held).map((s) => ({ key: `held${s.id}/${s.held}`, text: tl('{n} new entries for {server} are waiting', { n: num(s.held), server: s.name }), ...servers })),
    ...st.engines.filter((e) => e.error).map((e) => ({ key: `engine${e.id}@${e.answered}`, text: tl('{engine} isn’t answering', { engine: e.name }), ...servers }))];
};
const blocking = () => st.servers.filter((s) => s.mode === 'live' && !silent(s)).length;
const serverTitle = () => st.servers.length === 1 ? (blocking() ? tl('Your server is stopping attackers') : tl('Your server isn’t stopping attackers yet')) : tl('{on} of your {all} servers are stopping attackers', { on: blocking(), all: st.servers.length });
const serverPart = (): Kid => !!st.servers.length && part(tl('Servers'), serverTitle(), h('ul', { class: 'lines-list' }, st.servers.map((s) => h('li', { class: 'split' }, h('div', {}, s.name, h('div', { class: 'small' }, status(s))),
  !silent(s) && s.counts && h('span', { class: 'muted small' }, s.mode === 'live' || s.paused ? tl('{n} stopped today', { n: num(s.stopped) }) : tl('{n} would be stopped today', { n: num(s.stopped) }))))));

function lifted(values: string[], none: string): void {
  if (!values.length) return toast(none);
  const down = st.engines.filter((e) => e.error);
  toast(down.length ? tl('Unblocked {list}. {engines} can’t be reached and will be told once it answers.', { list: values.join(', '), engines: down.map((e) => e.name).join(', ') }) : tl('Unblocked {list}.', { list: values.join(', ') }));
}
const unblock = (target: string) => change<{ lifted: string[] }>('/api/unblock', { target }).then((r) => lifted(r.lifted, tl('{address} wasn’t blocked.', { address: target })), (e: Error) => toast(e.message));

const entry = (b: Row): void => { void openEntry(b, blockDialog, unblock); };

// ---- Pages ----

function blocked(): Kid[] {
  let query = '';
  const ours = (b: Row) => !chosen.engine || b.sources.includes(chosen.engine);
  const found = () => st.bans.filter((b) => ours(b) && (!query || [b.value, country(b.country), ...b.sources.map(sourceName), ...b.reasons.map((r) => tlog(r)), ...b.scenarios].join('\n').toLowerCase().includes(query)));
  const me = async () => {
    if (st.meHome || !st.me) return toast(tl('NotToday sees you at a home address ({address}), which is never blocked. Find your public address in the list and unblock that.', { address: st.me ?? '?' }));
    try { lifted((await change<{ lifted: string[] }>('/api/unblock-me', {})).lifted, tl('Your address, {address}, isn’t blocked.', { address: st.me })); } catch (e) { toast((e as Error).message); }
  };
  const list = live(() => {
    const rows = found();
    // shortcut: the first 200 rows only, search finds the rest; add pages if people need to browse further.
    return [table([tl('Address'), tl('What they did'), tl('Caught by'), tl('Ends in'), ...(st.guest ? [] : [''])], rows.slice(0, 200).map((b) => h('tr', { class: 'pick', onclick: (e: MouseEvent) => { if (!(e.target as Element).closest('button') && !getSelection()?.toString()) entry(b); } },
      h('td', {}, h('button', { type: 'button', class: 'plain mono', 'data-k': `o${b.value}`, 'aria-label': tl('Details of {address}', { address: b.value }), onclick: () => entry(b) }, b.value), h('div', { class: 'muted small' }, country(b.country))),
      h('td', { title: b.scenarios.filter(Boolean).join(', ') || null }, h('div', {}, b.reasons.map((r) => tlog(r)).join(', ')), !!b.attempts && h('div', { class: 'muted small' }, b.attempts === 1 ? tl('1 attempt') : tl('{n} attempts', { n: num(b.attempts) }))),
      h('td', { 'data-l': tl('Caught by') }, b.sources.map(sourceName).join(', ')),
      h('td', { 'data-l': tl('Ends in') }, span(b.until - st.now), b.times > 1 && h('div', { class: 'muted small' }, b.times === 2 ? tl('Came back once') : tl('Came back {n} times', { n: num(b.times - 1) }))),
      !st.guest && h('td', { class: 'act' }, h('div', {}, h('button', { type: 'button', class: 'sm', 'data-k': `u${b.value}`, 'aria-label': tl('Unblock {address}', { address: b.value }), onclick: () => unblock(b.value) }, tl('Unblock')))))),
    st.bans.length ? tl('Nothing matches.') : st.engines.length || st.guest ? tl('Nobody is blocked right now.') : noEngines()),
    rows.length > 200 && h('p', { class: 'muted small' }, tl('Showing 200 of {n}. Search to find the rest.', { n: num(rows.length) }))];
  });
  const search = h('input', { type: 'search', placeholder: tl('Search address, country or engine'), 'aria-label': tl('Search address, country or engine'), oninput: () => { query = search.value.trim().toLowerCase(); redraw(); } });
  return [head(live(() => { const n = st.bans.filter(ours).length; return [n === 1 ? tl('1 address is blocked') : n ? tl('{n} addresses are blocked', { n: num(n) }) : tl('Nobody is blocked right now')]; }),
    live(() => [!st.guest && !!st.servers.length && tl('On {on} of {all} servers.', { on: blocking(), all: st.servers.length })], { class: 'muted' })),
    live(notices),
    h('div', { class: 'bar' }, search, ...(st.guest ? [] : [button(tl('Unblock me'), me, 'primary'), button(tl('Block an address'), () => blockDialog())])), list];
}

function blockDialog(address = '', time = '24'): void {
  const target = h('input', { required: true, autofocus: true, autocomplete: 'off', placeholder: '203.0.113.7', value: address }), why = h('input', { maxlength: 200, autocomplete: 'off' });
  const hours = select({}, [['4', tl('4 hours')], ['24', tl('1 day')], ['168', tl('7 days')], ['720', tl('30 days')], ['8760', tl('1 year')]], time);
  dialog(tl('Block an address'), [field(tl('Address or network'), target), field(tl('For how long'), hours), field(tl('Reason (optional)'), why)], {
    text: tl('Block'), cls: 'primary', ok: async () => {
      const { value } = await change<{ value: string }>('/api/block', { target: target.value, hours: Number(hours.value), reason: why.value });
      const n = st.links.filter((l) => l.source === HAND).length;
      toast(n ? tl('Blocked {address}. Servers that get bans made by hand: {n}.', { address: value, n }) : tl('Saved, but no server gets bans made by hand yet. Choose them on the Servers page.'));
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
  return [head(tl('What happened lately'), tl('The latest 200 things')), live(() => [table([tl('When'), tl('Address or name'), tl('What happened')], st.history.map((x) => h('tr', {},
    h('td', { class: 'muted' }, new Date(x.at).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' })), h('td', { class: 'mono' }, x.target), h('td', {}, tlog(x.text), !!x.who && x.who !== x.target && h('div', { class: 'muted small' }, tl('by {name}', { name: x.who }))))), tl('Nothing has happened yet.'))])];
}

let picked = '', lineBox: SVGSVGElement | null = null;
/** The top of the Servers page: which decisions go where. */
function sharing(): Kid {
  const sources = () => [...st.engines.map((e) => e.id), HAND, ...st.lists.filter((l) => l.use === 'block').map((l) => l.source)];
  const to = (id: string) => st.servers.filter((s) => st.links.some((l) => l.source === id && l.server === s.id));
  /** A server on the right: clicking it turns on or off that it blocks what the chosen source finds. */
  const target = (s: Server) => {
    const on = to(picked).includes(s), v = { server: s.name, source: sourceName(picked) };
    return h('button', { type: 'button', class: `node${st.links.some((l) => l.server === s.id) ? '' : ' none'}`, 'data-to': s.id, 'data-k': `to${s.id}`, 'aria-pressed': String(on), onclick: () => act('/api/link', { source: picked, server: s.id, on: !on }, on ? tl('{server} no longer gets decisions from {source}', v) : tl('{server} now gets decisions from {source}', v)) },
      s.name, h('div', { class: 'small' }, st.links.some((l) => l.server === s.id) ? status(s) : tl('receives nothing')));
  };
  const size = (id: string) => {
    const list = st.lists.find((l) => l.source === id);
    if (list) return list.url ? tl('list, {n} entries', { n: num(list.count) }) : tl('typed in, {n} entries', { n: num(list.count) });
    const n = st.bans.filter((b) => b.sources.includes(id)).length; return id === HAND ? tl('made here, {n} blocked', { n: num(n) }) : tl('engine, {n} blocked', { n: num(n) }); };
  return live(() => {
    if (!sources().includes(picked)) picked = sources()[0];
    lineBox = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    lineBox.setAttribute('aria-hidden', 'true');
    return [part(tl('Syncing'), tl('Sync decisions to your other servers'), h('p', { class: 'muted' }, tl('Choose who finds the attackers, then click each server that should block them.')), h('div', { class: 'share' },
      h('div', { class: 'from' }, h('h3', {}, tl('Where attackers are found')), h('div', { class: 'col' }, sources().map((id) =>
        h('button', { type: 'button', class: 'node', 'data-from': id, 'data-k': `s${id}`, 'aria-pressed': String(id === picked), onclick: () => { picked = id; redraw(true); } }, sourceName(id), h('div', { class: 'muted small' }, size(id), h('span', { class: 'phone' }, to(id).length ? tl('shares with {list}', { list: to(id).map((s) => s.name).join(', ') }) : tl('shares with nothing'))))))),
      h('div', { class: 'lines' }, lineBox),
      h('div', { class: 'to' }, h('h3', {}, tl('Where they are blocked')), st.servers.length ? h('div', { class: 'col' }, st.servers.map(target)) : h('p', { class: 'muted' }, tl('No servers yet.')))),
    st.lists.filter((l) => l.source === picked).map((l) => h('div', { class: 'card ticks' }, h('strong', {}, l.name), listInfo(l))), h('div', { class: 'row' }, button(tl('Add a list'), () => listDialog('block'), '', 'addblock')))];
  });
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

/** The lines each blocker needs besides NotToday's own two. */
const EXTRA: Record<string, string> = { cloudflare: '\nCLOUDFLARE_API_TOKEN=\nCLOUDFLARE_ACCOUNT_ID=\nCLOUDFLARE_DOMAINS=', proxmox: '\nPROXMOX_URL=\nPROXMOX_TOKEN_ID=\nPROXMOX_TOKEN_SECRET=\nPROXMOX_FINGERPRINT=', unifi: '\nUNIFI_URL=\nUNIFI_API_KEY=\nUNIFI_SITE=\nUNIFI_FINGERPRINT=' };
function serversPage(): Kid[] {
  const add = () => {
    const n = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' }), kind = select({}, Object.entries(KINDS).map(([k, t]): [string, string] => [k, t()]), 'linux');
    dialog(tl('Add a server'), [h('p', { class: 'muted' }, tl('It starts in test mode with nothing shared to it, so it blocks nobody yet.')), field(tl('Name'), n), field(tl('What does the blocking'), kind)], {
      text: tl('Add'), cls: 'primary', ok: async () => {
        const { key } = await change<{ key: string }>('/api/servers/add', { name: n.value, kind: kind.value });
        showKey(tl('Connect {server}', { server: n.value.trim() }), [kind.value === 'linux' ? tl('Put these lines in the .env file next to the blocker’s compose file on that server. The key is shown only once.') : tl('Put these lines in the .env file next to {file}, and fill in the empty ones. The Blocking page of the wiki shows where they come from. The key is shown only once.', { file: `${kind.value}.yaml` }), ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname) ? tl('Replace {host} with the address of the machine NotToday runs on, or that server can’t find it.', { host: location.hostname }) : ''].filter(Boolean).join(' '), `NOTTODAY_URL=${here()}\nNOTTODAY_KEY=${key}${EXTRA[kind.value] ?? ''}`);
      },
    });
  };
  const live2 = (s: Server) => dialog(tl('Start blocking on {server}?', { server: s.name }), [h('p', {}, s.challenge ? tl('From its next check, everyone on its list ({n}) has to show there that they are a person. Make sure your own public address is on the never-block list.', { n: num(s.size) }) : tl('From its next check, everyone on its list ({n}) is blocked there. Make sure your own public address is on the never-block list.', { n: num(s.size) })), !!s.countries.length && h('p', {}, tl('So is everyone from the countries you chose for it: {list}.', { list: s.countries.map(country).join(', ') }))], { text: tl('Start blocking'), cls: 'primary', ok: () => change('/api/servers/mode', { id: s.id, live: true }) });
  const remove = (s: Server) => dialog(tl('Remove {server}?', { server: s.name }), [h('p', {}, tl('Its key stops working and its blocker lifts every block. This can’t be undone, but you can add the server again with a new key.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/servers/remove', { id: s.id }) });
  const asks = (s: Server) => { const box = h('input', { type: 'checkbox', 'data-k': `c${s.id}`, checked: s.challenge, onchange: () => act('/api/servers/challenge', { id: s.id, on: box.checked }, tl('Saved')) }); return h('label', { class: 'tick small' }, box, tl('Check for a person instead of blocking')); };
  return [head(live(() => [st.servers.length ? serverTitle() : tl('No servers yet')]), st.attack ? tl('Turn off attack mode to put each server back as it was.') : tl('In test mode a server only counts what it would have stopped.'), button(tl('Add a server'), add, 'primary')), live(waiting), sharing(), live(() => [
    h('h2', {}, tl('Blocking')), table([tl('Server'), tl('Status'), tl('On its list'), tl('Most it can take'), ''], st.servers.map((s) => {
      const max = h('input', { class: 'max', type: 'number', min: 0, max: 100000, value: s.max, 'data-k': `max${s.id}`, 'aria-label': tl('Most entries {server} can take', { server: s.name }), onchange: () => act('/api/servers/max', { id: s.id, max: Number(max.value) }, tl('Saved')) });
      return h('tr', {}, h('td', {}, s.name, s.kind !== 'linux' && h('div', { class: 'muted small' }, { cloudflare: 'Cloudflare', proxmox: 'Proxmox VE', unifi: 'UniFi', routeros: 'MikroTik RouterOS', opnsense: 'OPNsense', pfsense: 'pfSense' }[s.kind])), h('td', {}, status(s), countriesInfo(s), s.kind === 'cloudflare' && asks(s), !!st.attack && !s.attack && h('div', { class: 'small' }, s.kind === 'routeros' ? tl('Attack mode leaves RouterOS out: it would also cut your network off from the internet.') : tl('Update its blocker to use attack mode.')), !!s.problem && !silent(s) && h('div', { class: 'small' }, tlog(s.problem))), h('td', { 'data-l': tl('On its list') }, num(s.size), !!s.over && h('div', { class: 'bad small' }, tl('{n} didn’t fit', { n: num(s.over) }))), h('td', { 'data-l': tl('Most it can take') }, max),
        h('td', { class: 'act' }, h('div', {}, !!st.attack ? null : s.mode === 'live' || s.paused ? button(tl('Back to test mode'), () => act('/api/servers/mode', { id: s.id, live: false }), 'sm', `m${s.id}`) : !st.paused && button(tl('Start blocking'), () => live2(s), 'sm', `m${s.id}`), countriesButton(s), button(tl('Remove'), () => remove(s), 'sm', `r${s.id}`))));
    }), tl('No servers yet. Add the first one to start in test mode.')),
    st.servers.length > 0 && h('p', { class: 'muted small after' }, tl('Cloudflare can let visitors show they are a person instead of blocking them. The others can only block: a firewall stops a visitor before there is a page to show. Proxmox and UniFi can’t block whole countries.')),
    h('h2', {}, tl('Engines')), table([tl('Engine'), tl('Status'), tl('Latest ban'), tl('Bans')], st.engines.map((e) => {
      const own = st.bans.filter((b) => b.sources.includes(e.id));
      return h('tr', {}, h('td', {}, e.name), h('td', {}, e.error ? h('span', { class: 'bad' }, tlog(e.error)) : h('span', { class: 'ok' }, tl('Connected')), !!e.error && !!e.answered && h('div', { class: 'muted small' }, tl('Last answered {time} ago', { time: span(st.now - e.answered) })), !!e.reading && h('div', { class: 'muted small' }, tl('Last read a log line {time} ago', { time: span(st.now - e.reading.at) }))),
        h('td', { 'data-l': tl('Latest ban') }, own.length ? tl('{time} ago', { time: span(st.now - latest(own)) }) : '–'), h('td', { 'data-l': tl('Bans') }, num(own.length)));
    }), noEngines())])];
}

function never(): Kid[] {
  const add = () => {
    const target = h('input', { required: true, autofocus: true, autocomplete: 'off', value: st.me && !st.meHome ? st.me : null }), note = h('input', { maxlength: 200, autocomplete: 'off' });
    dialog(tl('Never block an address'), [field(tl('Address or network'), target), field(tl('Note (optional)'), note)], { text: tl('Add'), cls: 'primary', ok: () => change('/api/never/add', { target: target.value, note: note.value }) });
  };
  return [h('p', { class: 'muted' }, tl('These always win, even against a blocked network that contains them. Home and private addresses are never blocked, so they don’t need to be here. Your own public address does.')), h('div', { class: 'bar' }, button(tl('Add an address'), add, 'primary')),
    live(() => [table([tl('Address'), tl('Note'), ''], st.never.map((n) => h('tr', {}, h('td', { class: 'mono' }, n.target), h('td', {}, n.note), h('td', { class: 'act' }, h('div', {}, button(tl('Remove'), () => dialog(tl('Remove {name}?', { name: n.target }), [h('p', {}, tl('It can be blocked again from now on. You can add it back later.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/never/remove', { target: n.target }) }), 'sm', `n${n.target}`))))), tl('The list is empty.')),
      h('h2', {}, tl('Lists that are never blocked')), h('p', { class: 'muted' }, tl('For example the addresses of a service you use.')), h('br'), ...st.lists.filter((l) => l.use === 'never').map((l) => h('div', { class: 'card ticks' }, h('strong', {}, l.name), listInfo(l))), button(tl('Add a list'), () => listDialog('never'), '', 'addlist'), ...engineLists()])];
}

/** The engines' own allowlists. They can only be changed on the engine, but they can count everywhere. */
const engineLists = (): Kid[] => [h('h2', {}, tl('Allowlists on your engines')),
  h('p', { class: 'muted' }, tl('An engine never bans the addresses on its own allowlists. Tick one to let them through on every server too. Only do that for an engine you trust, because whoever controls it can add addresses. To change an allowlist, use “cscli allowlists” on its engine.')), h('br'),
  ...st.allowlists.map((l) => {
    const box = h('input', { type: 'checkbox', 'data-k': `al${l.source}/${l.name}`, checked: l.used, onchange: () => act('/api/allowlists/use', { source: l.source, name: l.name, on: box.checked }) });
    return h('div', { class: 'card ticks' }, h('strong', {}, l.name), h('p', { class: 'muted small' }, l.note ? tl('On {engine}. {note}', { engine: sourceName(l.source), note: l.note }) : tl('On {engine}', { engine: sourceName(l.source) })),
      l.entries.length ? h('ul', { class: 'entries' }, l.entries.slice(0, 50).map((x) => h('li', {}, h('span', { class: 'mono' }, x.value), h('span', { class: 'muted small' }, ' ', [x.note, x.until ? tl('ends in {time}', { time: span(x.until - st.now) }) : ''].filter(Boolean).join(', ')))), l.entries.length > 50 && h('li', { class: 'muted small' }, tl('Showing 50 of {n}.', { n: num(l.entries.length) }))) : h('p', { class: 'muted' }, tl('The list is empty.')),
      h('div', {}, h('label', {}, box, tl('Never block these on any server'))));
  }), !st.allowlists.length && h('div', { class: 'card empty' }, tl('Your engines have no allowlists.'))];

// ---- Frame ----

/** With `open`, people who aren't signed in see it too, when that is switched on. What they get to see is decided in server/open.ts. Without `tab` it is in the menu under the user's name. With `engine` it follows the engine chosen in the top bar. */
const PAGES: Record<string, { name: () => string; page: () => Kid[]; open?: boolean; tab?: boolean; engine?: boolean }> = {
  overview: { name: () => tl('Overview'), page: () => overviewPage(looks, serverPart, entry), open: true, tab: true, engine: true }, blocked: { name: () => tl('Decisions'), page: blocked, open: true, tab: true, engine: true }, alerts: { name: () => tl('Alerts'), page: () => attacksPage(blockDialog, unblock, choose), open: true, tab: true, engine: true }, servers: { name: () => tl('Servers'), page: serversPage, tab: true },
  holes: { name: () => tl('Vulnerabilities'), page: holesPage, tab: true }, traffic: { name: () => tl('Traffic'), page: () => trafficPage(blockDialog), tab: true }, honeypot: { name: () => tl('Honeypot'), page: honeypotPage, open: true, tab: true }, settings: { name: () => tl('Settings'), page: () => settingsPage(never) }, history: { name: () => tl('History'), page: historyPage },
};
/** Pages that moved, for links people saved. */
const MOVED: Record<string, string> = { sharing: 'servers', never: 'settings/never' };
const choose = (engine: string): void => { chosen.engine = engine; show(); document.querySelector<HTMLElement>('[data-k=engine]')?.focus({ preventScroll: true }); };
/** The top bar's choice of engine, for the pages that follow it. */
function engineMenu(): Kid {
  if (!st.engines.some((e) => e.id === chosen.engine)) chosen.engine = '';
  const text = chosen.engine ? sourceName(chosen.engine) : tl('All engines');
  return st.engines.length > 1 && menu({ class: 'engine', 'aria-label': tl('Engine: {name}', { name: text }), 'data-k': 'engine' }, [h('span', { class: 'name' }, text), h('span', { class: 'chevron' })],
    () => [{ id: '', name: tl('All engines'), error: '' }, ...st.engines].map((e) => h('button', { type: 'button', 'aria-pressed': String(e.id === chosen.engine), onclick: () => choose(e.id) }, h('span', {}, e.name, !!e.error && h('span', { class: 'bad small' }, tl('Not answering'))))));
}
let signedIn = false, shown = ''; // the page and tab on the screen
function show(): void {
  if (!signedIn) return;
  const moved = MOVED[location.hash.slice(1)];
  if (moved) history.replaceState(null, '', `#${moved}`);
  const pages = Object.entries(PAGES).filter(([, p]) => p.open || !st.guest);
  const hash = location.hash.slice(1).split('/')[0], id = pages.some(([k]) => k === hash) ? hash : 'overview';
  const at = `${id}/${location.hash.split('/')[1] ?? ''}`, before = shown, y = at === before ? scrollY : 0;
  clearLives(); lineBox = null;
  for (const d of document.querySelectorAll('dialog')) d.close();
  if (st.account.mustEnrol) { document.title = 'NotToday'; document.body.replaceChildren(h('main', { class: 'enrol' }, ownPage())); return; }
  document.title = `${PAGES[id].name()} · NotToday`;
  const links = (tab?: boolean) => pages.filter(([, p]) => p.tab === tab).map(([k, p]) => h('a', { href: `#${k}`, 'aria-current': k === id && 'page' }, p.name()));
  const who = (st.account.id && (st.account.name || st.account.who)) || tl('Your account'), chevron = h('span', { class: 'chevron' });
  keepFocus(() => document.body.replaceChildren(
    h('header', { class: 'top-bar' }, menu({ 'aria-label': tl('Menu, now on {page}', { page: PAGES[id].name() }) }, [], () => links(true), 'burger'), h('nav', { class: 'tabs', 'aria-label': tl('Pages') }, links(true)), PAGES[id].engine && engineMenu(), !st.guest && live(() => [attackButton()], { class: 'attacks' }),
      st.guest ? button(tl('Sign in'), () => leave(), 'primary') : menu({ class: 'me', 'aria-label': who, 'data-k': 'me' }, [h('i', { 'aria-hidden': 'true' }, [...who][0].toLocaleUpperCase(locale())), h('span', { class: 'name' }, who), chevron], () => [button(tl('Check IP'), checkDialog), st.attack ? null : st.paused ? pauseButton(false, '') : st.servers.some((s) => s.mode === 'live') && pauseButton(true, ''), ...links(), !st.account.open && button(tl('Sign out'), signOut)])),
    live(off), h('main', {}, PAGES[id].page())));
  shown = at;
  // A new page starts at its heading and a new tab at the tab, for the keyboard and screen readers. A page that is only built again stays where it was.
  if (before && before !== at) document.querySelector<HTMLElement>(before.split('/')[0] === id ? '.sub [aria-current=page]' : 'h1')?.focus({ preventScroll: true });
  scrollTo(0, y);
  drawLines();
}
async function start(): Promise<void> { await load(); signedIn = true; show(); if (st.account.id) api('/api/me/lang', {}).catch(() => {}); }
const leave = (message?: string): void => { signedIn = false; shown = ''; clearLives(); void signIn(start, message); };
hook(drawLines, leave);

document.documentElement.lang = lang();
addEventListener('hashchange', () => { if (/^#(second|error|invite)=/.test(location.hash)) leave(); else show(); });
addEventListener('resize', drawLines);
let lost = false;
setInterval(async () => {
  if (!signedIn || document.hidden) return;
  const guest = st.guest; // their sign-in can end while the page is open
  try { await load(); if (signedIn) { if (guest === st.guest) redraw(); else show(); } lost = false; } catch (e) { if (!lost && signedIn) toast((e as Error).message); lost = true; }
}, 10_000);
// Coming back from a provider or an invitation: the sign-in page has something to finish.
if (/^#(second|error|invite)=/.test(location.hash)) leave();
else start().catch((e: Error) => { if (!document.body.hasChildNodes()) { leave(); toast(e.message); } });
