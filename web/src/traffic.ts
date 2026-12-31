// The Traffic page: who visits, what is counted, and what to expect next.
import { locale, tl, tlog } from '../../lib/i18n.ts';
import { group, settingsCard } from './settings.ts';
import { act, api, button, country, h, head, type Kid, live, num, redraw, select, span, st, table, toast } from './ui.ts';

export type View = {
  totals: { source: string; visitors: number; passed: number; stopped: number }[]; more: boolean;
  rows: { value: string; country: string; passed: number; stopped: number; sources: string[]; blocked: boolean }[];
  sites: { domain: string; problem: string; read: number | null; missing: string[]; full: boolean }[];
};
type Forecast = { ready: false; days: number } | {
  ready: true; days: number; weeks: number; next: { expect: number; low: number; high: number }; before: { week: number; last: number } | null; peak: { from: number; to: number; share: number } | null;
  named: number; back: number; networks: { net: string; country: string; attackers: number; weeks: number; last: number; blocked: boolean }[];
};
type Block = (target: string, hours?: string) => void;

const place = (source: string) => { const [kind, id] = [source.slice(0, source.indexOf(':')), source.slice(source.indexOf(':') + 1)]; return kind === 'server' ? st.servers.find((s) => String(s.id) === id)?.name ?? tl('A removed server') : id; };
const say = (e: Error) => toast(e.message);

function visitors(block: Block): Kid[] {
  let data: View | null = null, days = 1, source = '', find = '', timer = 0, latest = 0;
  const get = async () => {
    const turn = ++latest, got = await api<View>('/api/traffic', { days, source, find });
    if (turn === latest) { data = got; redraw(); }
  };
  const when = select({ 'aria-label': tl('Days'), onchange: () => { days = Number(when.value); get().catch(say); } }, [['1', tl('Today')], ['7', tl('Last 7 days')]], '1');
  const search = h('input', { type: 'search', placeholder: tl('Search address'), 'aria-label': tl('Search address'), oninput: () => { find = search.value; clearTimeout(timer); timer = window.setTimeout(() => get().catch(say), 300); } });
  const linux = () => st.servers.filter((s) => s.kind === 'linux');
  get().catch(say);
  return [h('div', { class: 'bar' }, search, when), live(() => {
    if (!data) return [h('div', { class: 'card empty' }, tl('Loading…'))];
    const on = linux().some((s) => s.traffic) || data.sites.length > 0, most = data.sites.filter((s) => s.full).map((s) => s.domain);
    return [
      data.totals.length > 0 && h('div', { class: 'card strip' }, data.totals.slice(0, 8).map((t) => h('button', { type: 'button', class: 'pick', 'data-k': t.source, 'aria-pressed': String(t.source === source), onclick: () => { source = source === t.source ? '' : t.source; get().catch(say); } }, place(t.source),
        h('span', { class: 'small muted' }, tl('{n} let through', { n: num(t.passed) })), h('span', { class: 'small muted' }, tl('{n} stopped', { n: num(t.stopped) }))))),
      table([tl('Visitor'), tl('Where'), tl('Let through'), tl('Stopped'), ''], data.rows.map((r) => h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, r.value), h('div', { class: 'muted small' }, country(r.country))),
        h('td', { 'data-l': tl('Where') }, r.sources.map(place).join(', ')), h('td', { 'data-l': tl('Let through') }, num(r.passed)), h('td', { 'data-l': tl('Stopped') }, num(r.stopped)),
        h('td', { class: 'act' }, h('div', {}, r.blocked ? h('span', { class: 'muted' }, tl('Blocked')) : h('button', { type: 'button', class: 'sm', 'data-k': `b${r.value}`, 'aria-label': tl('Block {address}', { address: r.value }), onclick: () => block(r.value) }, tl('Block')))))),
      find || source ? tl('Nothing matches.') : on ? tl('Nothing counted yet. The first numbers come within a few minutes.') : tl('Nothing is counted yet. Choose below what to count.')),
      data.more && h('p', { class: 'muted small' }, tl('Showing the 200 busiest. Search to find the rest.')),
      most.length > 0 && h('p', { class: 'muted small' }, tl('{list} had more visitors than Cloudflare lists at once, so the quietest are missing.', { list: most.join(', ') })),
      data.sites.some((s) => s.missing.includes('action')) && h('p', { class: 'muted small' }, tl('Your Cloudflare plan doesn’t say which visits it stopped, so all of them count as let through.')),
      ...data.sites.filter((s) => s.problem).map((s) => h('p', { class: 'bad small' }, `${s.domain}: `, tlog(s.problem)))];
  }),
  h('h2', {}, tl('What is counted')), h('p', { class: 'muted' }, tl('Off until you switch it on. Addresses and how often they came are kept for 7 days, and are left out of backups.')), h('br'),
  live(() => [h('div', { class: 'card ticks' }, h('strong', {}, tl('New connections on a Linux server')), linux().length ? h('div', {}, linux().map((s) => { const box = h('input', { type: 'checkbox', 'data-k': `t${s.id}`, checked: s.traffic, onchange: () => act('/api/servers/traffic', { id: s.id, on: box.checked }) }); return h('label', {}, box, s.name); })) : h('p', { class: 'muted' }, tl('No Linux servers yet.'), ' ', h('a', { href: '#servers' }, tl('Add a server'))))]), h('br'),
  settingsCard(tl('Visitors of websites behind Cloudflare'), [tl('Read from Cloudflare every 5 minutes. The numbers are its estimates. The API token in Settings needs the permissions Zone (Read) and Analytics (Read).'), ' ', h('a', { href: '#settings/tunnel' }, tl('Go to the token'))], group('traffic'))];
}

function expected(block: Block): Kid[] {
  let f: Forecast | null = null;
  api<Forecast>('/api/forecast').then((x) => { f = x; redraw(); }, say);
  const hour = (x: number) => new Date(2000, 0, 1, x).toLocaleTimeString(locale(), { hour: 'numeric', minute: '2-digit' });
  return [live(() => {
    if (!f) return [h('div', { class: 'card empty' }, tl('Loading…'))];
    if (!f.ready) return [h('div', { class: 'card empty' }, tl('A forecast needs a week of bans. There are {n} days so far.', { n: f.days }))];
    const { next, before, peak } = f, more = before && Math.round((before.week / (before.last || 1) - 1) * 100), weeks = f.weeks;
    return [h('div', { class: 'card strip' },
      h('div', {}, tl('Next 24 hours'), h('div', {}, h('strong', {}, tl('About {n} attackers', { n: num(next.expect) }))), h('div', { class: 'small muted' }, tl('On most days between {low} and {high}', { low: num(next.low), high: num(next.high) }))),
      !!before && h('div', {}, tl('The past week'), h('div', {}, h('strong', {}, !before.last || Math.abs(more!) < 10 ? tl('About the same') : more! > 0 ? tl('{n}% more', { n: num(more!) }) : tl('{n}% fewer', { n: num(-more!) }))), h('div', { class: 'small muted' }, tl('Compared with the week before'))),
      !!peak && h('div', {}, tl('Busiest time'), h('div', {}, h('strong', {}, tl('{from} to {to}', { from: hour(peak.from), to: hour(peak.to) }))), h('div', { class: 'small muted' }, tl('{n}% of all attacks', { n: Math.round(peak.share * 100) })))),
    h('h2', {}, tl('Networks likely to attack again')),
    h('p', { class: 'muted' }, f.named >= 5 ? tl('Of the {n} networks this list would have named a week ago, {back} came back since.', { n: f.named, back: f.back }) : tl('Networks that came back in more than one week, or sent three or more attackers.'), ' ', tl('Blocking a network also blocks everyone else in it.')), h('br'),
    table([tl('Network'), tl('Attackers'), tl('Active in'), tl('Last seen'), ''], f.networks.map((n) => h('tr', {},
      h('td', {}, h('div', { class: 'mono' }, n.net), h('div', { class: 'muted small' }, country(n.country))), h('td', { 'data-l': tl('Attackers') }, num(n.attackers)), h('td', { 'data-l': tl('Active in') }, tl('{n} of {weeks} weeks', { n: n.weeks, weeks })), h('td', { 'data-l': tl('Last seen') }, tl('{time} ago', { time: span(st.now - n.last) })),
      h('td', { class: 'act' }, h('div', {}, n.blocked ? h('span', { class: 'muted' }, tl('Blocked')) : button(tl('Block network'), () => block(n.net, '168'), 'sm', `f${n.net}`))))), tl('No network stands out.')),
    h('p', { class: 'muted small' }, tl('Counted from the bans of the last {n} days.', { n: f.days }))];
  })];
}

const TABS: Record<string, { name: () => string; page: (block: Block) => Kid[] }> = { visitors: { name: () => tl('Visitors'), page: visitors }, forecast: { name: () => tl('Forecast'), page: expected } };
export function trafficPage(block: Block): Kid[] {
  const hash = location.hash.split('/')[1] ?? '', id = hash in TABS ? hash : 'visitors';
  return [head(tl('Traffic'), id === 'forecast' ? tl('What to expect, from what was caught before') : tl('Who visits, and who was stopped')),
    h('div', { class: 'tabs', role: 'navigation', 'aria-label': tl('Traffic') }, Object.entries(TABS).map(([k, t]) => h('a', { href: `#traffic/${k}`, 'aria-current': k === id && 'page' }, t.name()))), ...TABS[id].page(block)];
}
