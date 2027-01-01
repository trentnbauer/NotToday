// The Decisions page: who is blocked, by what and where, one line each.
import { tl, tlog } from '../../lib/i18n.ts';
import { tries, when } from './attacks.ts';
import { type Cell, exportButton, iso, missing, oneLine, rating, ratingNote, searches } from './rows.ts';
import { api, button, change, chosen, country, dialog, field, h, HAND, head, type Kid, live, noEngines, num, redraw, type Row, select, sourceName, span, st, toast } from './ui.ts';

/** Someone who isn't blocked any more. */
type Ended = { value: string; at: number; country: string; reason: string; scenario: string; source: string };
/** The servers a block goes to. One made by hand can have a choice of its own. */
export const sentTo = (b: Pick<Row, 'value' | 'sources'>): string[] => st.servers.filter((s) => b.sources.some((x) => (x === HAND && st.aims[b.value] ? st.aims[b.value].includes(s.id) : st.links.some((l) => l.source === x && l.server === s.id)))).map((s) => s.name);
/** The rule's name without who wrote it, or what it means when there is none. */
export const rule = (scenario: string, reason: string): Cell => { const short = scenario.replace(/^.*\//, ''); return { k: 'rule', kid: short || tlog(reason), title: short ? `${scenario}: ${tlog(reason)}` : tlog(reason), cls: short ? 'mono' : '' }; };
export const ago = (t: number) => (st.now - t < 60_000 ? tl('just now') : tl('{time} ago', { time: span(st.now - t) }));

export function decisionsPage(title: () => Kid[], under: () => Kid[], notices: () => Kid[], open: (address: string) => void, unblock: (address: string) => unknown, unblockMe: () => unknown): Kid[] {
  let which = 'now', over: Ended[] = [];
  const search = h('input', { type: 'search', placeholder: tl('Search address, country or engine'), 'aria-label': tl('Search address, country or engine'), oninput: () => redraw() });
  const has = (...text: string[]) => text.join('\n').toLowerCase().includes(search.value.trim().toLowerCase());
  const found = () => st.bans.filter((b) => (!chosen.engine || b.sources.includes(chosen.engine)) && (which !== 'hand' || b.sources.includes(HAND)) && has(b.value, country(b.country), ...b.sources.map(sourceName), ...b.reasons.map((r) => tlog(r)), ...b.scenarios));
  const gone = () => (which === 'all' ? over.filter((b) => (!chosen.engine || b.source === chosen.engine) && !st.bans.some((x) => x.value === b.value) && has(b.value, country(b.country), sourceName(b.source), tlog(b.reason), b.scenario)) : []);
  const pick = select({ 'aria-label': tl('Which ones'), onchange: async () => { which = pick.value; if (which === 'all') try { over = await api<Ended[]>('/api/ended'); } catch (e) { toast((e as Error).message); } redraw(true); } }, [['now', tl('Active now')], ['hand', tl('By hand')], ['all', tl('With the ended ones')]], which);
  const address = (value: string): Cell => ({ k: 'ip', kid: h('button', { type: 'button', class: 'plain mono', 'data-k': `o${value}`, 'aria-label': tl('Details of {address}', { address: value }), onclick: () => open(value) }, value), title: value });
  const act = (value: string, text: string, label: string, go: () => unknown): Cell => ({ k: 'act', cls: 'act', kid: h('div', {}, h('button', { type: 'button', class: 'sm', 'data-k': `u${value}`, 'aria-label': label, onclick: go }, text)) });
  const list = live(() => {
    const now = found(), ended = gone(), asks = st.cti, by = (ids: string[]): Cell => ({ k: 'by', label: tl('Detected by'), kid: ids.map((x) => (x === HAND ? tl('By hand') : sourceName(x))).join(', '), title: ids.map(sourceName).join(', ') });
    const rows = [...now.slice(0, 200).map((b): Cell[] => {
      const to = sentTo(b), end = span(b.until - st.now);
      return [{ k: 'time', kid: ago(b.since), title: when(b.since) }, { ...rule(b.scenarios.find(Boolean) ?? '', b.reasons[0]), title: [b.scenarios.filter(Boolean).join(', '), b.reasons.map((r) => tlog(r)).join(', '), b.attempts ? tries(b.attempts) : ''].filter(Boolean).join(', ') }, address(b.value), { k: 'land', kid: country(b.country) || '–' }, by(b.sources),
        ...(st.guest ? [] : [{ k: 'to', label: tl('Pushed to'), kid: !to.length ? tl('No server') : to.length > 1 ? `${to[0]} +${to.length - 1}` : to[0], title: to.join(', ') }]),
        { k: 'end', label: tl('Ends in'), kid: end, title: b.times > 1 ? `${when(b.until)}. ${b.times === 2 ? tl('Came back once') : tl('Came back {n} times', { n: num(b.times - 1) })}` : when(b.until) },
        ...(asks ? [rating(b.value, () => {})] : []), ...(st.guest ? [] : [act(b.value, tl('Unblock'), tl('Unblock {address}', { address: b.value }), () => unblock(b.value))])];
    }), ...ended.slice(0, 200).map((b): Cell[] => [{ k: 'time', kid: ago(b.at), title: when(b.at) }, rule(b.scenario, b.reason), address(b.value), { k: 'land', kid: country(b.country) || '–' }, by([b.source]), { k: 'to', kid: '–' }, { k: 'end', kid: tl('Ended'), title: tl('No longer blocked') },
      ...(asks ? [rating(b.value, () => {})] : []), act(b.value, tl('Block'), tl('Block {address}', { address: b.value }), () => blockDialog(b.value))])];
    const all = now.length + ended.length;
    return [!!rows.length && h('p', { class: 'eyebrow' }, all === 1 ? tl('1 decision') : tl('{n} decisions', { n: num(all) })), !!rows.length && ratingNote(),
      oneLine([['time', tl('Time')], ['rule', tl('Scenario')], ['ip', tl('Address')], ['land', tl('Country')], ['by', tl('Detected by')], ...(st.guest ? [] : [['to', tl('Pushed to')] as [string, string]]), ['end', tl('Ends in')], ...(asks ? [['cti', 'CrowdSec'] as [string, string]] : []), ...(st.guest ? [] : [['act', ''] as [string, string]])], rows,
        st.bans.length ? tl('Nothing matches.') : st.engines.length || st.guest ? tl('Nobody is blocked right now.') : noEngines()),
      // shortcut: the first 200 rows only, search finds the rest; add pages if people need to browse further.
      rows.length < all && h('p', { class: 'muted small' }, tl('Showing {n} of {all}. Search to find the rest.', { n: num(rows.length), all: num(all) }))];
  }, { class: 'feed' });
  const keep = searches(search);
  const out = () => Promise.resolve([...found().map((b) => ({ address: b.value, country: b.country, since: iso(b.since), until: iso(b.until), reason: b.reasons.map((r) => tlog(r)), scenario: b.scenarios.filter(Boolean), detected_by: b.sources.map(sourceName), pushed_to: sentTo(b), attempts: b.attempts, active: true })),
    ...gone().map((b) => ({ address: b.value, country: b.country, since: iso(b.at), until: '', reason: [tlog(b.reason)], scenario: [b.scenario].filter(Boolean), detected_by: [sourceName(b.source)], pushed_to: [], attempts: '', active: false }))]);
  return [head(live(title), live(under, { class: 'muted' })), live(() => [...missing(), ...notices()]),
    h('div', { class: 'bar' }, search, !st.guest && pick, !st.guest && keep.pick, h('span', { class: 'gap' }), ...(st.guest ? [] : [button(tl('Unblock me'), unblockMe, 'primary'), button(tl('Block an address'), () => blockDialog()), exportButton('decisions', out), keep.keep])), list];
}

/** Blocks an address by hand, on the servers picked. The choice stays for the next one. */
export function blockDialog(address = '', time = '24'): void {
  const target = h('input', { required: true, autofocus: true, autocomplete: 'off', placeholder: '203.0.113.7', value: address }), why = h('input', { maxlength: 200, autocomplete: 'off' });
  const hours = select({}, [['4', tl('4 hours')], ['24', tl('1 day')], ['168', tl('7 days')], ['720', tl('30 days')], ['8760', tl('1 year')]], time);
  const last = st.links.filter((l) => l.source === HAND).map((l) => l.server), boxes = st.servers.map((s) => ({ s, box: h('input', { type: 'checkbox', checked: !last.length || last.includes(s.id) }) }));
  dialog(tl('Block an address'), [field(tl('Address or network'), target), field(tl('For how long'), hours), field(tl('Reason (optional)'), why),
    !!boxes.length && h('fieldset', {}, h('legend', {}, tl('Where to block it')), boxes.map(({ s, box }) => h('label', { class: 'tick' }, box, h('span', {}, s.name, s.mode === 'test' && !s.paused && h('span', { class: 'muted small' }, ` ${tl('in test mode')}`)))), h('p', { class: 'muted small' }, tl('The next block starts with the same choice.')))], {
    text: tl('Block'), cls: 'primary', ok: async () => {
      const to = boxes.filter((x) => x.box.checked).map((x) => x.s);
      if (boxes.length && !to.length) throw new Error(tl('Choose at least one server.'));
      const { value } = await change<{ value: string }>('/api/block', { target: target.value, hours: Number(hours.value), reason: why.value, ...(boxes.length ? { servers: to.map((s) => s.id) } : {}) });
      toast(to.length ? tl('Blocked {address} on {servers}.', { address: value, servers: to.map((s) => s.name).join(', ') }) : tl('Saved, but there is no server yet to block it on.'));
    },
  });
}
