// The Alerts page: what the engines caught, as charts and as a list, for one period, engine and search at a time.
import { locale, tl, tlog } from '../../lib/i18n.ts';
import { ctiPart } from './cti.ts';
import { api, button, chosen, country, dialog, h, head, type Kid, keepFocus, live, MIN, noEngines, num, select, sourceName, st, table, toast } from './ui.ts';

type Attack = { id: number; source: string; at: number; value: string; country: string; network: string; reason: string; scenario: string; attempts: number; banned: number };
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

export async function attackDetails(a: Attack, block: (address: string) => void, unblock: (address: string) => unknown): Promise<void> {
  const banned = st.bans.some((b) => b.value === a.value);
  const box = h('div', { class: 'events' }, st.guest ? h('p', { class: 'muted' }, tl('Sign in to see the log lines.')) : h('p', { class: 'muted' }, tl('Asking the engine…')));
  const row = (k: string, v: string): Kid[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
  const facts = h('dl', { class: 'meta' });
  const fill = (d?: Detail) => facts.replaceChildren(...[...row(tl('What they did'), `${tlog(a.reason)}${a.attempts ? ` (${tries(a.attempts)})` : ''}`), ...row(tl('Caught by'), sourceName(a.source)), ...row(tl('Rule'), a.scenario), ...row(tl('Country'), country(a.country)), ...row(tl('Network'), a.network),
    ...row(tl('Raised'), when(a.at)), ...(d ? [...row(tl('First attempt'), d.began ? when(d.began, { dateStyle: 'medium', timeStyle: 'medium' }) : ''), ...row(tl('Last attempt'), d.ended ? when(d.ended, { dateStyle: 'medium', timeStyle: 'medium' }) : ''), ...row(tl('In the engine’s words'), d.message)] : [])] as Node[]);
  fill();
  dialog(a.value, [facts, !st.guest && ctiPart(a.value), box], st.guest ? undefined : { text: banned ? tl('Unblock') : tl('Block'), cls: 'primary', ok: async () => { if (banned) await unblock(a.value); else block(a.value); }, cancel: tl('Close') });
  if (st.guest) return;
  try {
    const d = await api<Detail>('/api/attacks/one', { id: a.id });
    fill(d);
    box.replaceChildren(...(d.problem ? [h('p', { class: 'muted' }, tlog(d.problem))] : [
      ...d.events.map((x) => h('div', {}, x.at !== null && h('div', { class: 'muted small' }, when(x.at, { dateStyle: 'medium', timeStyle: 'medium' })), h('dl', { class: 'meta' }, x.meta.flatMap(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, v)])))),
      ...(d.more ? [h('p', { class: 'muted small' }, tl('{n} more are not shown.', { n: num(d.more) }))] : []), ...(d.events.length ? [] : [h('p', { class: 'muted' }, tl('The engine kept no log lines for this alert.'))])]));
  } catch (e) { box.replaceChildren(h('p', { class: 'bad' }, (e as Error).message)); }
}

let period = 'week';
export function attacksPage(block: (address: string) => void, unblock: (address: string) => unknown, choose: (engine: string) => void): Kid[] {
  let limit = 25, typing = 0, asked = 0;
  const title = h('span', {}, tl('Alerts')), sub = h('p', { class: 'muted', role: 'status' }), body = h('div', {}, h('div', { class: 'card empty' }, tl('Counting…')));
  let drawn = false;
  const search = h('input', { type: 'search', placeholder: tl('Search address, country, network or attack'), 'aria-label': tl('Search address, country, network or attack'), oninput: () => { clearTimeout(typing); typing = window.setTimeout(again, 300); } });
  const dates = select({ 'aria-label': tl('Period'), onchange: () => { period = dates.value; again(); } }, Object.entries(PERIODS).map(([k, p]): [string, string] => [k, p.name()]), period);
  const find = (text: string) => { search.value = text; again(); };
  function again(): void { limit = 25; void draw(); }
  async function draw(): Promise<void> {
    const me = ++asked, p = PERIODS[period], starts = p.starts();
    body.classList.add('busy');
    try {
      const d = await api<Seen>('/api/attacks', { starts, source: chosen.engine, q: search.value, limit });
      if (me !== asked) return; // a newer question is on its way
      title.textContent = d.total === 1 ? tl('1 alert') : tl('{n} alerts', { n: num(d.total) });
      sub.textContent = d.addresses === 1 ? tl('From 1 address') : tl('From {n} addresses', { n: num(d.addresses) });
      const top = (title: string, items: Count[], text: (k: string) => string, pick: (k: string) => void) => !!items.length && topList(title, items.map(({ key, n }) => ({ text: text(key), n, pick: () => pick(key) })));
      const kept = keepFocus(() => body.replaceChildren(...[
        !!d.total && h('div', { class: 'charts' },
          columns(tl('Alerts over time'), starts.map((s, i) => ({ label: when(s, p.label), n: d.counts[i] })), (n) => (n === 1 ? tl('1 alert') : tl('{n} alerts', { n: num(n) }))),
          top(tl('What they did'), d.top.reason, (k) => tlog(k), find), top(tl('Countries'), d.top.country, country, (k) => find(country(k))), top(tl('Addresses'), d.top.value, (k) => k, find),
          st.engines.length > 1 && !chosen.engine && top(tl('Engines'), d.top.source, sourceName, choose)),
        table([tl('When'), tl('Address'), tl('What they did'), tl('Caught by'), ''], d.rows.map((a) => h('tr', {},
          h('td', { class: 'muted' }, when(a.at)),
          h('td', {}, h('div', { class: 'mono' }, a.value), h('div', { class: 'muted small' }, [country(a.country), a.network].filter(Boolean).join(', '))),
          h('td', { title: a.scenario || null }, h('div', {}, tlog(a.reason)), h('div', { class: 'muted small' }, [a.attempts ? tries(a.attempts) : '', a.banned ? '' : tl('not banned')].filter(Boolean).join(', '))),
          h('td', { 'data-l': tl('Caught by') }, sourceName(a.source)),
          h('td', { class: 'act' }, h('div', {}, h('button', { type: 'button', class: 'sm', 'data-k': `a${a.id}`, 'aria-label': tl('Details of {address}', { address: a.value }), onclick: () => attackDetails(a, block, unblock) }, tl('Details')))))),
        search.value || chosen.engine ? tl('Nothing matches.') : st.engines.length || st.guest ? tl('No alerts in this period.') : noEngines()),
        d.rows.length < d.total && (limit < 1000 ? h('div', { class: 'row' }, button(tl('Show more'), () => { limit = Math.min(1000, limit * 2); void draw(); }, '', 'more')) : h('p', { class: 'muted small' }, tl('Showing {n} of {all}. Search to find the rest.', { n: num(d.rows.length), all: num(d.total) }))),
      ].filter((x) => x !== false)));
      if (!kept) search.focus(); // what was used is gone
      drawn = true;
    } catch (e) { if (me === asked) { if (drawn) toast((e as Error).message); else body.replaceChildren(h('div', { class: 'card empty bad', role: 'alert' }, (e as Error).message)); } } finally { if (me === asked) body.classList.remove('busy'); }
  }
  void draw();
  // Kept up to date, but never while someone is using what would be replaced.
  const timer = setInterval(() => { if (!body.isConnected) clearInterval(timer); else if (!document.hidden && !body.contains(document.activeElement) && !body.matches(':hover') && !document.querySelector('dialog')) void draw(); }, MIN);
  return [head(title, sub),
    live(() => st.engines.filter((e) => e.behind && !e.error).map((e) => h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('New alerts from {engine} can’t be read', { engine: e.name })), h('p', { class: 'muted small' }, tlog(e.behind!)))))),
    h('div', { class: 'bar' }, search, dates), body];
}
