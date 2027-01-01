// What the engines caught, for one period, engine and search at a time: as a list (Alerts) and as charts (Statistics).
import { locale, tl, tlog } from '../../lib/i18n.ts';
import { ctiPart } from './cti.ts';
import { type Cell, exportButton, iso, missing, oneLine, rating, ratingNote, searches } from './rows.ts';
import { ago, rule } from './decisions.ts';
import { api, button, change, chosen, country, dialog, h, head, type Kid, keepFocus, live, MIN, noEngines, num, select, sourceName, st, toast } from './ui.ts';

type Attack = { id: number; source: string; at: number; value: string; country: string; network: string; reason: string; scenario: string; attempts: number; banned: number; service?: string; n?: number; reasons?: string };
type Count = { key: string; n: number };
type Seen = { total: number; addresses: number; rows: Attack[]; counts: number[]; top: Record<'reason' | 'country' | 'value' | 'source', Count[]> };
type Detail = { problem: string; message: string; began: number | null; ended: number | null; events: { at: number | null; meta: [string, string][] }[]; more: number };

const day = (back: number) => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth(), d.getDate() - back).getTime(); };
/** When each of the last months began. */
export const months = (n: number) => { const d = new Date(); return Array.from({ length: n }, (_, i) => new Date(d.getFullYear(), d.getMonth() - n + 1 + i, 1).getTime()); };
export const PERIODS: Record<string, { name: () => string; starts: () => number[]; label: Intl.DateTimeFormatOptions }> = {
  day: { name: () => tl('Last 24 hours'), starts: () => { const hour = new Date().setMinutes(0, 0, 0); return Array.from({ length: 24 }, (_, i) => hour - (23 - i) * 60 * MIN); }, label: { hour: 'numeric', minute: '2-digit' } },
  week: { name: () => tl('Last 7 days'), starts: () => Array.from({ length: 7 }, (_, i) => day(6 - i)), label: { weekday: 'short', day: 'numeric' } },
  month: { name: () => tl('Last 30 days'), starts: () => Array.from({ length: 30 }, (_, i) => day(29 - i)), label: { day: 'numeric', month: 'short' } },
  quarter: { name: () => tl('Last 90 days'), starts: () => Array.from({ length: 90 }, (_, i) => day(89 - i)), label: { day: 'numeric', month: 'short' } },
  year: { name: () => tl('Last 12 months'), starts: () => months(12), label: { month: 'short', year: '2-digit' } },
};
export const when = (t: number, o: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'short' }) => new Date(t).toLocaleString(locale(), o);
export const tries = (n: number) => (n === 1 ? tl('1 attempt') : tl('{n} attempts', { n: num(n) }));

/** A round number at or above n that halves to a whole one. */
export const nice = (n: number): number => { const p = 10 ** Math.floor(Math.log10(Math.max(n, 1))); return Math.max(2, [1, 2, 4, 6, 10].map((x) => x * p).find((x) => x >= n)!); };

let open = false; // whether the numbers under the chart are shown, kept while the page refreshes
/** A chart of columns over time. Pointing at a column, or the arrow keys, shows its number; the table under it has them all. */
export const columns = (title: string, data: { label: string; n: number }[], unit: (n: number) => string): HTMLElement => h('div', { class: 'card wide' }, h('h2', {}, title), chart(title, data, unit));
export function chart(title: string, data: { label: string; n: number }[], unit: (n: number) => string): HTMLElement[] {
  const top = nice(Math.max(0, ...data.map((d) => d.n))), every = Math.ceil(data.length / (innerWidth <= 800 ? 4 : 8));
  const tip = h('div', { class: 'tip', hidden: true });
  let at = -1;
  const cols = data.map((d, i) => {
    const bar = h('i');
    bar.style.height = d.n ? `max(2px, ${(d.n / top) * 100}%)` : '0';
    return h('div', { class: data.length > 40 ? 'col many' : 'col', onpointerenter: () => show(i) }, bar, i % every === 0 && i <= data.length - every / 2 && h('span', { class: 'x' }, d.label));
  });
  const show = (i: number): void => {
    cols[at]?.classList.remove('on');
    at = i;
    tip.hidden = i < 0;
    if (i < 0) return;
    cols[i].classList.add('on');
    tip.replaceChildren(h('strong', {}, unit(data[i].n)), ` ${data[i].label}`);
    // Beside the column, on the side with the most room, so it never leaves the screen.
    const right = i >= data.length / 2;
    tip.style.left = right ? 'auto' : `${(i / data.length) * 100}%`;
    tip.style.right = right ? `${(1 - (i + 1) / data.length) * 100}%` : 'auto';
  };
  const plot = h('div', {
    class: 'plot', tabindex: 0, role: 'group', 'aria-label': tl('{title}. Use the arrow keys to read each column.', { title }), onpointerleave: () => show(-1), onblur: () => show(-1), onfocus: () => { if (at < 0 && plot.matches(':focus-visible')) show(data.length - 1); },
    onkeydown: (e: KeyboardEvent) => { const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (by) { e.preventDefault(); show(Math.min(data.length - 1, Math.max(0, at + by))); } },
  }, [0, top / 2, top].map((n) => { const line = h('div', { class: 'line' }, h('span', {}, num(n))); line.style.bottom = `${(n / top) * 100}%`; return line; }), h('div', { class: 'cols' }, cols), h('div', { role: 'status' }, tip));
  return [plot,
    h('details', { class: 'more', open, ontoggle: (e: Event) => { open = (e.target as HTMLDetailsElement).open; } }, h('summary', {}, tl('Show the numbers')), h('div', { class: 'scroll' }, h('table', {}, h('tbody', {}, data.map((d) => h('tr', {}, h('th', { scope: 'row' }, d.label), h('td', {}, num(d.n))))))))];
}

/** The most common values, each with its number and a bar. Choosing one filters by it. */
export function topList(title: string, items: { text: string; n: number; pick: () => void }[]): HTMLElement {
  const most = Math.max(...items.map((x) => x.n));
  return h('div', { class: 'card' }, h('h2', {}, title), h('div', { class: 'top' }, items.map((x) => {
    const bar = h('i');
    bar.style.width = `${Math.max(1, (x.n / most) * 100)}%`;
    return h('button', { type: 'button', 'data-k': `t${title}/${x.text}`, onclick: x.pick }, h('span', {}, x.text), h('span', {}, num(x.n)), bar);
  })));
}

/** Asks first. "there" is what CrowdSec does: a block goes with the alert it came from. */
export function deleteAlerts(which: { id: number } | { address: string }, n: number, done: () => void): void {
  dialog(n === 1 ? tl('Delete this alert?') : tl('Delete {n} alerts?', { n: num(n) }), [h('p', {}, tl('They go here and on the engine. A block that came from them ends too, because CrowdSec keeps the two together. This can’t be undone.'))], { text: tl('Delete'), cls: 'danger', ok: async () => {
    const { deleted, left } = await change<{ deleted: number; left: number }>('/api/attacks/delete', which);
    for (const d of document.querySelectorAll('dialog')) d.close();
    toast(left ? tl('{n} alerts deleted, {left} left. Delete again for the rest.', { n: num(deleted), left: num(left) }) : deleted === 1 ? tl('1 alert deleted') : tl('{n} alerts deleted', { n: num(deleted) }));
    done();
  } });
}
export async function attackDetails(a: Attack, block: (address: string) => void, unblock: (address: string) => unknown, done = () => {}): Promise<void> {
  const banned = st.bans.some((b) => b.value === a.value);
  const box = h('div', { class: 'events' }, st.guest ? h('p', { class: 'muted' }, tl('Sign in to see the log lines.')) : h('p', { class: 'muted' }, tl('Asking the engine…')));
  const row = (k: string, v: string): Kid[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
  const facts = h('dl', { class: 'meta' });
  const fill = (d?: Detail) => facts.replaceChildren(...[...row(tl('What they did'), `${tlog(a.reason)}${a.attempts ? ` (${tries(a.attempts)})` : ''}`), ...row(tl('Caught by'), sourceName(a.source)), ...row(tl('Rule'), a.scenario), ...row(tl('Country'), country(a.country)), ...row(tl('Network'), a.network),
    ...row(tl('Raised'), when(a.at)), ...(d ? [...row(tl('First attempt'), d.began ? when(d.began, { dateStyle: 'medium', timeStyle: 'medium' }) : ''), ...row(tl('Last attempt'), d.ended ? when(d.ended, { dateStyle: 'medium', timeStyle: 'medium' }) : ''), ...row(tl('In the engine’s words'), d.message)] : [])] as Node[]);
  fill();
  dialog(a.value, [facts, !st.guest && ctiPart(a.value), box, !st.guest && h('div', { class: 'row' }, button(tl('Delete this alert'), () => deleteAlerts({ id: a.id }, 1, done), 'sm'))], st.guest ? undefined : { text: banned ? tl('Unblock') : tl('Block'), cls: 'primary', ok: async () => { if (banned) await unblock(a.value); else block(a.value); }, cancel: tl('Close') });
  if (st.guest) return;
  try {
    const d = await api<Detail>('/api/attacks/one', { id: a.id });
    fill(d);
    box.replaceChildren(...(d.problem ? [h('p', { class: 'muted' }, tlog(d.problem))] : [
      ...d.events.map((x) => h('div', {}, x.at !== null && h('div', { class: 'muted small' }, when(x.at, { dateStyle: 'medium', timeStyle: 'medium' })), h('dl', { class: 'meta' }, x.meta.flatMap(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, v)])))),
      ...(d.more ? [h('p', { class: 'muted small' }, tl('{n} more are not shown.', { n: num(d.more) }))] : []), ...(d.events.length ? [] : [h('p', { class: 'muted' }, tl('The engine kept no log lines for this alert.'))])]));
  } catch (e) { box.replaceChildren(h('p', { class: 'bad' }, (e as Error).message)); }
}

/** What both pages share: a search, a period, and asking again when something changes. */
let period = 'day', wanted = '';
function asking(limit: () => number, more: () => object, show: (d: Seen, starts: number[]) => Kid[]): { search: HTMLInputElement; dates: HTMLElement; body: HTMLElement; draw: () => Promise<void>; ask: (n: number) => Promise<Seen> } {
  let typing = 0, asked = 0, drawn = false;
  const hint = tl('Search address, country, network or attack'), body = h('div', { class: 'feed' }, h('div', { class: 'card empty' }, tl('Counting…')));
  const search = h('input', { type: 'search', placeholder: hint, 'aria-label': hint, value: wanted, oninput: () => { wanted = search.value; clearTimeout(typing); typing = window.setTimeout(draw, 300); } });
  const dates = select({ 'aria-label': tl('Period'), onchange: () => { period = dates.value; void draw(); } }, Object.entries(PERIODS).map(([k, p]): [string, string] => [k, p.name()]), period);
  const ask = (n: number, starts = PERIODS[period].starts()) => api<Seen>('/api/attacks', { starts, source: chosen.engine, q: search.value, limit: n, ...more() });
  async function draw(): Promise<void> {
    const me = ++asked, starts = PERIODS[period].starts();
    body.classList.add('busy');
    try {
      const d = await ask(limit(), starts);
      if (me !== asked) return; // a newer question is on its way
      const used = document.activeElement !== search && body.contains(document.activeElement), kept = keepFocus(() => body.replaceChildren(...show(d, starts).filter((x): x is Node => x instanceof Node)));
      if (used && !kept) search.focus(); // what was used is gone
      drawn = true;
    } catch (e) { if (me === asked) { if (drawn) toast((e as Error).message); else body.replaceChildren(h('div', { class: 'card empty bad', role: 'alert' }, (e as Error).message)); } } finally { if (me === asked) body.classList.remove('busy'); }
  }
  void draw();
  // Kept up to date, but never while someone is using what would be replaced.
  const timer = setInterval(() => { if (!body.isConnected) clearInterval(timer); else if (!document.hidden && !body.contains(document.activeElement) && !body.matches(':hover') && !document.querySelector('dialog')) void draw(); }, MIN);
  return { search, dates, body, draw, ask };
}
const some = (n: number) => (n === 1 ? tl('1 alert') : tl('{n} alerts', { n: num(n) }));
const from = (n: number) => (n === 1 ? tl('From 1 address') : tl('From {n} addresses', { n: num(n) }));
const behind = () => live(() => [...missing(), ...st.engines.filter((e) => e.behind && !e.error).map((e) => h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('New alerts from {engine} can’t be read', { engine: e.name })), h('p', { class: 'muted small' }, tlog(e.behind!)))))]);
const nothing = (q: string) => (q || chosen.engine ? tl('Nothing matches.') : st.engines.length || st.guest ? tl('No alerts in this period.') : noEngines());

let byAddress = false;
export function attacksPage(block: (address: string) => void, unblock: (address: string) => unknown, open: (address: string, done: () => void) => void): Kid[] {
  let limit = 25;
  const title = h('span', {}, tl('Alerts')), sub = h('p', { class: 'muted', role: 'status' });
  const { search, dates, body, draw, ask } = asking(() => limit, () => (byAddress ? { by: 'address' } : {}), (d) => {
    title.textContent = some(d.total); sub.textContent = from(d.addresses);
    const all = byAddress ? d.addresses : d.total, group = byAddress;
    return [!!d.rows.length && h('p', { class: 'eyebrow' }, tl('Newest first')), !!d.rows.length && ratingNote(),
      oneLine([['time', group ? tl('Last time') : tl('Time')], ['did', tl('What they did')], ['ip', tl('Address')], ['land', tl('Country')], ['net', tl('Network')], ...(group ? [['n', tl('Alerts')] as [string, string]] : st.guest ? [] : [['aim', tl('Target')] as [string, string]]), ...(st.cti ? [['cti', 'CrowdSec'] as [string, string]] : []), ['is', tl('Decision')]], d.rows.map((a): Cell[] => {
        const banned = st.bans.some((b) => b.value === a.value), did = group ? (JSON.parse(a.reasons!) as string[]).map((r) => tlog(r)).join(', ') : tlog(a.reason), one = !group || a.n === 1;
        const text = [a.scenario, a.attempts ? tries(a.attempts) : '', tl('caught by {engine}', { engine: sourceName(a.source) })].filter(Boolean).join(', ');
        return [{ k: 'time', kid: ago(a.at), title: when(a.at) },
          { k: 'did', title: one ? text : '', kid: [h('button', { type: 'button', class: 'plain', 'data-k': `a${a.id}`, onclick: () => (one || st.guest ? attackDetails(a, block, unblock, draw) : open(a.value, draw)) }, did), one && !!a.scenario && h('div', { class: 'muted small mono' }, rule(a.scenario, a.reason).kid)] },
          { k: 'ip', title: a.value, kid: st.guest && !banned ? h('span', { class: 'mono' }, a.value) : h('button', { type: 'button', class: 'plain mono', 'data-k': `i${a.id}`, 'aria-label': tl('Details of {address}', { address: a.value }), onclick: () => open(a.value, draw) }, a.value) },
          { k: 'land', kid: country(a.country) || '–' }, { k: 'net', kid: a.network || '–', title: a.network },
          ...(group ? [{ k: 'n', label: tl('Alerts'), kid: num(a.n!) }] : st.guest ? [] : [{ k: 'aim', label: tl('Target'), kid: a.service || '–', title: a.service }]),
          ...(st.cti ? [rating(a.value, draw)] : []), { k: 'is', label: tl('Decision'), kid: banned ? tl('Active') : '–', cls: banned ? 'ok' : '' }];
      }), nothing(search.value)),
      d.rows.length < all && (limit < 1000 ? h('div', { class: 'row' }, button(tl('Show more'), () => { limit = Math.min(1000, limit * 2); void draw(); }, '', 'more')) : h('p', { class: 'muted small' }, tl('Showing {n} of {all}. Search to find the rest.', { n: num(d.rows.length), all: num(all) })))];
  });
  const how = select({ 'aria-label': tl('Show'), onchange: () => { byAddress = how.value === 'address'; limit = 25; void draw(); } }, [['each', tl('Each alert')], ['address', tl('By address')]], byAddress ? 'address' : 'each');
  const keep = searches(search);
  const out = async () => (await ask(50_000)).rows.map((a) => ({ time: iso(a.at), address: a.value, country: a.country, network: a.network, ...(byAddress ? { alerts: a.n, what: (JSON.parse(a.reasons!) as string[]).map((r) => tlog(r)) } : { what: tlog(a.reason), scenario: a.scenario, target: a.service, attempts: a.attempts, caught_by: sourceName(a.source), banned: !!a.banned }) }));
  return [head(title, sub), behind(), h('div', { class: 'bar' }, search, dates, how, !st.guest && keep.pick, h('span', { class: 'gap' }), !st.guest && exportButton('alerts', out), !st.guest && keep.keep), body];
}

/** The same alerts as charts. Choosing something shows its alerts. */
export function numbersPage(choose: (engine: string) => void): Kid[] {
  const title = h('span', {}, tl('Statistics')), sub = h('p', { class: 'muted', role: 'status' });
  const find = (text: string) => { wanted = text; location.hash = '#alerts'; };
  const { search, dates, body } = asking(() => 1, () => ({}), (d, starts) => {
    title.textContent = some(d.total); sub.textContent = from(d.addresses);
    const top = (title: string, items: Count[], text: (k: string) => string, pick: (k: string) => void) => !!items.length && topList(title, items.map(({ key, n }) => ({ text: text(key), n, pick: () => pick(key) })));
    return d.total ? [h('div', { class: 'charts' },
      columns(tl('Alerts over time'), starts.map((s, i) => ({ label: when(s, PERIODS[period].label), n: d.counts[i] })), some),
      top(tl('What they did'), d.top.reason, (k) => tlog(k), find), top(tl('Countries'), d.top.country, country, (k) => find(country(k))), top(tl('Addresses'), d.top.value, (k) => k, find),
      st.engines.length > 1 && !chosen.engine && top(tl('Engines'), d.top.source, sourceName, choose))] : [h('div', { class: 'card empty' }, nothing(search.value))];
  });
  return [head(title, sub), behind(), h('div', { class: 'bar' }, search, dates), body];
}
