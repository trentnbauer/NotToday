// The Overview, the Honeypot page and the honeypot's settings. What attackers typed goes in as text, never as HTML.
import { tl, tlog } from '../../lib/i18n.ts';
import type { Tried } from '../../server/honeypot.ts';
import { type Place, worldMap } from './map.ts';
import { group, settingsCard } from './settings.ts';
import { act, api, button, change, country, dialog, field, h, head, inText, type Kid, listed, live, num, part, redraw, type Row, select, span, st, toast } from './ui.ts';

type Top = { value: string; n: number };
type Try = { at: number; ip: string; port: number; username: string; password: string; command: string; detail: string };
type Honeypot = { visits: number; addresses: number; logins: number; commands: number; countries: Place[]; usernames: Top[]; passwords: Top[]; typed: Try[]; tried: Try[] };
type Overview = { countries: Place[]; addresses: number; commands: number; typed: Top[]; passwords: Top[]; reasons: Top[]; holes: Tried[] };

let hours = 24, countriesOpen = false;
/** What a page counts, read again when it is drawn and more than a few seconds old. */
function feed<T>(path: string) {
  let data: T | undefined, error = '', read = 0, asked = 0;
  return {
    get: (): T | undefined => { if (Date.now() - read > 8000) void load(); return data; },
    error: () => error,
    again: () => { void load(); },
  };
  async function load(): Promise<void> {
    const mine = ++asked;
    read = Date.now();
    try { const got = await api<T>(path, { hours }); if (mine !== asked) return; data = got; error = ''; } catch (e) { if (mine !== asked) return; error = (e as Error).message; }
    redraw();
  }
}
const period = (again: () => void) => { const s = select({ 'aria-label': tl('Period'), onchange: () => { hours = Number(s.value); again(); } }, [['24', tl('Last 24 hours')], ['168', tl('Last 7 days')], ['720', tl('Last 30 days')], ['8760', tl('Last 12 months')], ['0', tl('Everything')]], String(hours)); return s; };
const ago = (at: number) => { const s = Math.max(0, Math.round((st.now - at) / 1000)); return s < 60 ? tl('just now') : tl('{time} ago', { time: span(s * 1000) }); };
const SERVICES: Record<number, () => string> = { 21: () => 'FTP', 22: () => 'SSH', 23: () => 'Telnet', 80: () => tl('Web'), 1433: () => 'Microsoft SQL', 3306: () => 'MySQL', 3389: () => tl('Remote Desktop'), 5900: () => 'VNC', 6379: () => 'Redis' };

const none = (text: string) => h('p', { class: 'muted' }, text);
const numbers = (...xs: [number, string][]) => h('div', { class: 'strip numbers' }, xs.map(([n, text]) => h('div', {}, h('strong', {}, num(n)), h('div', { class: 'muted small' }, text))));
/** A list with a bar for each number. */
export function bars(rows: Top[], empty: string, mono = true, long = false): Kid {
  if (!rows.length) return none(empty);
  const most = Math.max(...rows.map((r) => r.n));
  return h('ol', { class: long ? 'bars long' : 'bars' }, rows.map((r) => { const bar = h('span', { class: 'fill' }); bar.style.width = `${(r.n / most) * 100}%`; return h('li', {}, h('bdi', { class: mono ? 'mono' : '' }, r.value), h('span', { class: 'track', 'aria-hidden': 'true' }, bar), h('span', { class: 'n' }, num(r.n))); }));
}
const countryList = (places: Place[]): Kid => !!places.length && h('details', { open: countriesOpen, ontoggle: (e: Event) => { countriesOpen = (e.target as HTMLDetailsElement).open; } }, h('summary', { 'data-k': 'countries' }, tl('List of countries ({n})', { n: places.filter((p) => p.country).length })), bars(places.map((p) => ({ value: p.country ? country(p.country) : tl('An unknown place'), n: p.n })), '', false));
/** A list that starts short. */
const shown = new Set<string>();
function few<T>(id: string, rows: T[], row: (x: T) => Kid[], empty: string): Kid[] {
  if (!rows.length) return empty ? [none(empty)] : [];
  return [h('ul', { class: 'lines-list' }, (shown.has(id) ? rows : rows.slice(0, 6)).map((x) => h('li', {}, row(x)))), rows.length > 6 && button(shown.has(id) ? tl('Show fewer') : tl('Show more'), () => { if (!shown.delete(id)) shown.add(id); redraw(true); }, 'sm', `more${id}`)];
}
/** Why visitors see dots. */
export const covered = () => tl('To keep private things private, what was typed shows as ••• until it has come from three different networks.');
const connect = () => h('p', { class: 'muted' }, tl('This comes from a honeypot, a fake server that only attackers visit.'), ' ', st.guest ? tl('None is connected yet.') : h('a', { href: '#settings/honeypot' }, tl('Connect yours')));
const loading = (error: string) => h('div', { class: 'card empty' }, error || tl('Counting…'));

// ---- Overview ----

/** Something that needs a look. `key` is new when it happens again, so dismissing it once doesn't hide the next time. */
export type Look = { key: string; text: string; href: string; go: string };
let allLooks = false;
const dismissed = (): string[] => { try { const x = JSON.parse(localStorage.getItem('nottoday-dismissed') ?? '[]'); return Array.isArray(x) ? x : []; } catch { return []; } };
const dismiss = (keys: string[]) => { try { localStorage.setItem('nottoday-dismissed', JSON.stringify(keys.slice(-200))); } catch { /* private mode */ } redraw(true); };
/** What needs attention, three at first. Dismissing one only hides it in this browser. */
function worth(all: Look[]): Kid {
  const gone = dismissed(), open = all.filter((x) => !gone.includes(x.key));
  return !!open.length && h('section', { class: 'worth' }, h('h2', {}, open.length === 1 ? tl('1 thing worth a look') : tl('{n} things worth a look', { n: open.length })),
    h('ul', {}, open.slice(0, allLooks ? undefined : 3).map((x) => h('li', {}, x.text, h('div', { class: 'row' }, h('a', { class: 'act-link primary', href: x.href }, x.go), h('button', { type: 'button', 'data-k': `d${x.key}`, 'aria-label': tl('Dismiss: {text}', { text: x.text }), onclick: () => dismiss([...gone, x.key]) }, tl('Dismiss')))))),
    !allLooks && open.length > 3 && button(tl('Show {n} more', { n: open.length - 3 }), () => { allLooks = true; redraw(true); }, '', 'looks'));
}
/** Brings back what was dismissed. */
function undo(all: Look[]): Kid {
  const gone = dismissed(), hidden = all.filter((x) => gone.includes(x.key)).length;
  return !!hidden && button(tl('Show {n} dismissed', { n: hidden }), () => dismiss(gone.filter((k) => !all.some((x) => x.key === k))), '', 'undismiss');
}

const overview = feed<Overview>('/api/overview');
export function overviewPage(looks: () => Look[], servers: () => Kid, open: (b: Row) => void): Kid[] {
  overview.again();
  const dates = period(overview.again); // outside of what is drawn again, so it stays open while someone chooses
  const number = () => num(st.stopped ?? st.servers.reduce((n, s) => n + (s.mode === 'live' || s.paused ? s.stopped : 0), 0));
  // The square brackets say which word gets the colour.
  const headline = live(() => tl('{n} connections [stopped] today', { n: number() }).split(/[[\]]/).map((x, i) => (i === 1 ? h('em', {}, x) : x)));
  return [h('div', { class: 'stage' }, head(headline, ''),
    h('div', { class: 'world' }, live(() => [worldMap(overview.get()?.countries ?? [], (v) => tl('{country}: {n} attackers', v), true)])),
    h('div', { class: 'under' }, live(() => {
      const o = overview.get(), known = o?.countries.filter((p) => p.country) ?? [], names = listed(known.slice(0, 3).map((p) => inText(p.country)));
      return [h('p', { class: 'eyebrow' }, tl('Where attackers come from')), h('h2', {}, !o ? overview.error() || tl('Counting…') : !known.length ? tl('Nobody came by') : known.length > 3 ? tl('Most come from {countries}', { countries: names }) : tl('They come from {countries}', { countries: names })),
        countryList(o?.countries ?? [])];
    }, { class: 'part-of' }), h('div', { class: 'sum' }, live(() => {
      const o = overview.get(), blocked = st.bans.length === 1 ? tl('1 address is blocked right now.') : tl('{n} addresses are blocked right now.', { n: num(st.bans.length) });
      return [h('p', {}, blocked, ' ', !!o && (st.honeypot.set || st.honeypot.last ? tl('In this period, {n} different attackers tried something, and typed {m} commands into the honeypot.', { n: num(o.addresses), m: num(o.commands) }) : tl('In this period, {n} different attackers tried something.', { n: num(o.addresses) }))), undo(looks())];
    }), dates)),
    live(() => [worth(looks())], { class: 'worth-box' })),
  live(() => {
    const o = overview.get(), hp = st.honeypot.set || !!st.honeypot.last, now = st.bans[0];
    if (!o) return [loading(overview.error())];
    return [h('div', { class: 'cols' },
      part(tl('Why they were blocked, most often'), o.reasons[0] ? tlog(o.reasons[0].value) : tl('Nobody was blocked in this period'), !!o.reasons.length && bars(o.reasons.map((r) => ({ ...r, value: tlog(r.value) })), '', false)),
      part(tl('Passwords they try'), !hp ? tl('No honeypot is connected') : o.passwords[0] ? tl('They mostly try {password}', { password: o.passwords[0].value }) : tl('Nobody tried to sign in'), hp ? !!o.passwords.length && bars(o.passwords, '') : connect()),
      part(tl('Vulnerabilities they try'), !o.holes.length ? tl('Nobody tried a known vulnerability') : o.holes.length === 1 ? tl('1 known vulnerability was tried') : tl('{n} known vulnerabilities were tried', { n: o.holes.length }),
        h('ul', { class: 'lines-list' }, o.holes.map((x) => h('li', {}, st.guest ? x.name : h('a', { href: `#holes/${x.id}`, 'data-k': `h${x.id}` }, x.name),
          h('div', { class: 'muted small' }, [x.name === x.id ? '' : x.id, x.n === 1 ? tl('1 alert') : x.addresses === 1 ? tl('{n} alerts from 1 address', { n: num(x.n) }) : tl('{n} alerts from {m} addresses', { n: num(x.n), m: num(x.addresses) }), ago(x.last)].filter(Boolean).join(', ')))))),
      part(tl('Latest blocks'), now ? tl('The latest was blocked {time}', { time: ago(now.since) }) : tl('Nobody is blocked right now'),
        h('ul', { class: 'lines-list' }, st.bans.slice(0, 5).map((b) => h('li', {}, h('div', {}, h('button', { type: 'button', class: 'plain mono', 'data-k': `o${b.value}`, 'aria-label': tl('Details of {address}', { address: b.value }), onclick: () => open(b) }, b.value), ' ', b.reasons.map((r) => tlog(r)).join(', ')), h('div', { class: 'muted small' }, [country(b.country), ago(b.since)].filter(Boolean).join(', '))))), h('a', { class: 'more-link', href: '#blocked' }, tl('All decisions'))),
      servers())];
  })];
}

// ---- Honeypot ----

const honeypot = feed<Honeypot>('/api/honeypot');
const connection = (): string => {
  const { status, last } = st.honeypot, time = last && ago(last);
  if (st.guest) return time ? tl('Last visit {time}', { time }) : tl('No visits yet');
  if (status === 'connected') return time ? tl('Connected, last visit {time}', { time }) : tl('Connected, no visits yet');
  if (status === 'starting') return tl('Connecting');
  if (status === 'broken') return time ? tl('Not connected, last visit {time}', { time }) : tl('Not connected');
  return time ? tl('Only the old history, last visit {time}', { time }) : tl('Not set up yet');
};
const trouble = () => !!st.honeypot.error && h('div', { class: 'card notice', role: 'status' }, h('div', {}, h('strong', {}, st.honeypot.status === 'connected' ? tl('A log is missing') : tl('The honeypot isn’t connected')), h('p', { class: 'muted small' }, tlog(st.honeypot.error))), h('a', { href: '#settings/honeypot' }, tl('Settings')));
export function honeypotPage(): Kid[] {
  honeypot.again();
  const by = (x: Try) => h('div', { class: 'muted small' }, `${x.ip}, ${ago(x.at)}`);
  return [head(live(() => { const p = honeypot.get(); return [!p ? tl('Honeypot') : p.commands === 1 ? tl('They typed 1 command') : p.commands ? tl('They typed {n} commands', { n: num(p.commands) }) : tl('They typed no commands')]; }), live(() => [tl('A honeypot is a fake server that only attackers visit.'), ' ', connection()], { class: 'muted' }), period(honeypot.again)), live(() => {
    if (!st.honeypot.set && !st.honeypot.last) return [h('div', { class: 'card empty' }, connect())];
    const p = honeypot.get();
    if (!p) return [trouble(), loading(honeypot.error())];
    return [trouble(),
      numbers([p.visits, tl('visits')], [p.addresses, tl('different addresses')], [p.logins, tl('logins tried')], [p.commands, tl('commands typed')]), !!st.guest && h('p', { class: 'muted small after' }, covered()),
      h('div', { class: 'cols' },
        part(tl('Commands typed'), p.typed.length ? tl('What they type once inside') : tl('Nobody typed a command'), !!p.typed.length && h('p', { class: 'muted small' }, tl('Attackers typed these. Never run one or open a link in it.')), ...few('typed', p.typed, (x) => [h('bdi', { class: 'mono cmd' }, x.command), by(x)], '')),
        part(tl('Where attacks come from'), p.countries[0]?.country ? tl('Mostly from {country}', { country: inText(p.countries[0].country) }) : tl('Nobody came by'), worldMap(p.countries, (v) => tl('{country}: {n} visits', v)), countryList(p.countries)),
        part(tl('Usernames they try'), p.usernames[0] ? tl('They mostly try {username}', { username: p.usernames[0].value }) : tl('Nobody tried to sign in'), !!p.usernames.length && bars(p.usernames, '')),
        part(tl('Passwords they try'), p.passwords[0] ? tl('They mostly try {password}', { password: p.passwords[0].value }) : tl('Nobody tried to sign in'), !!p.passwords.length && bars(p.passwords, '')),
        part(tl('Latest attempts'), p.tried[0] ? tl('The latest was {time}', { time: ago(p.tried[0].at) }) : tl('Nothing tried in this period.'), ...few('tried', p.tried, (x) => [h('div', {}, SERVICES[x.port]?.() ?? tl('Port {n}', { n: x.port }), ': ', h('bdi', { class: 'mono' }, x.username || x.password ? [x.username, x.password].filter(Boolean).join(' / ') : x.detail)), by(x)], '')))];
  })];
}

// ---- Settings ----

function importDialog(): void {
  const url = h('input', { type: 'url', required: true, autofocus: true, autocomplete: 'off', placeholder: 'http://192.0.2.20:3030' }), user = h('input', { autocomplete: 'off', value: 'admin' }), password = h('input', { type: 'password', autocomplete: 'off' });
  dialog(tl('Copy the old history'), [h('p', { class: 'muted' }, tl('From the Grafana that shows the honeypot now, or straight from its Loki. Use its address on your own network. The login is used once and not saved.')), field(tl('Address'), url), field(tl('Username'), user), field(tl('Password'), password)], {
    text: tl('Copy'), cls: 'primary', ok: () => change('/api/honeypot/import', { url: url.value, user: user.value, password: password.value }),
  });
}
export function honeypotSettings(): Kid[] {
  const line = h('pre', { tabindex: 0 }, '…');
  api<{ line: string }>('/api/honeypot/line').then((r) => { line.textContent = r.line; }, (e: Error) => { line.textContent = e.message; });
  const copy = () => navigator.clipboard?.writeText(line.textContent ?? '').then(() => toast(tl('Copied')), () => toast(tl('Select the line and copy it.'))) ?? toast(tl('Select the line and copy it.'));
  return [h('p', { class: 'muted' }, tl('NotToday reads the logs of a honeypot made with Cowrie and OpenCanary. It connects to the honeypot over SSH. The honeypot never connects back.')), h('br'),
    live(() => [h('div', { class: 'card ticks form' }, h('strong', { class: st.honeypot.status === 'connected' ? 'ok' : st.honeypot.status === 'broken' ? 'bad' : '' }, connection()), !!st.honeypot.error && h('p', { class: 'bad small' }, tlog(st.honeypot.error)),
      st.honeypot.set && h('div', { class: 'row' }, button(tl('Try again'), () => act('/api/honeypot/sync', {}), 'sm', 'hsync'),
        /host key/.test(st.honeypot.error) && button(tl('Trust it again'), () => dialog(tl('Trust the honeypot again?'), [h('p', {}, tl('Only when you installed the honeypot again yourself. NotToday forgets its old host key and accepts the one it finds.'))], { text: tl('Trust it again'), cls: 'primary', ok: () => change('/api/honeypot/trust', {}) }), 'sm', 'htrust')))]), h('br'),
    settingsCard(tl('1. Where it is'), tl('The login needs to be able to read the logs, which is root when they are in a Docker volume.'), group('honeypot')),
    h('div', { class: 'card form' }, h('strong', {}, tl('2. Let NotToday in')), h('p', { class: 'muted small' }, tl('Add this line to the end of ~/.ssh/authorized_keys for that login, on the honeypot. It lets NotToday read the two logs and nothing else. If you change the folder above, save it first and use the new line.')), line, h('div', { class: 'row' }, button(tl('Copy'), copy))),
    h('h2', {}, tl('Report attackers')), live(() => { const r = st.reports; return [h('div', { class: 'card ticks form' }, h('strong', { class: r.problem ? 'bad' : r.on ? 'ok' : '' }, r.problem ? tl('Not working') : r.on ? tl('Reporting') : tl('Off')), !!r.problem && h('p', { class: 'bad small' }, tlog(r.problem)),
      r.on && h('p', { class: 'muted small' }, r.last ? tl('Addresses reported in the last 24 hours: {n}. The latest was {time}.', { n: num(r.today), time: ago(r.last) }) : tl('Nobody reported in the last 24 hours.')))]; }), h('br'),
    settingsCard('AbuseIPDB', [tl('A public database that helps others block bad addresses. NotToday reports who tried to sign in or typed a command on the honeypot, an hour after they began and once a day at most. Everyone can see a report: it holds the address, the service, how many tries and when. Put your own public address on the never-block list first, so a test of yours is never reported.'), ' ', h('a', { href: 'https://www.abuseipdb.com/account/api', target: '_blank', rel: 'noreferrer' }, tl('Make a key'))], group('report')),
    h('h2', {}, tl('Old history')), live(() => { const x = st.honeypot.history; return [h('div', { class: 'card form' }, h('p', {}, x.busy ? tl('Copying, {percent}% of the time is done. New events so far: {n}', { percent: Math.round(x.done * 100), n: num(x.added) }) : x.finished ? tl('Done. New events: {n}', { n: num(x.added) }) : tl('Copy what Grafana and Loki have, before you switch them off. Doing it again adds nothing twice.')),
      !!x.error && h('p', { class: 'bad small' }, tlog(x.error)), !x.busy && h('div', { class: 'row' }, button(tl('Copy the old history'), importDialog, '', 'himport')))]; })];
}
