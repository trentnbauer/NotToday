// What the long lists share: one row a line, CrowdSec's rating, saved searches, and a file to download.
import { tl } from '../../lib/i18n.ts';
import { api, button, dialog, field, h, type Kid, load, num, redraw, saveFile, select, st, toast } from './ui.ts';

export type Cell = { k: string; kid: Kid | Kid[]; title?: string; label?: string; cls?: string };
/** A table with one line a row. `k` names a column: styles.css gives it a width, and says what a phone leaves out. */
export function oneLine(heads: [string, string][], rows: Cell[][], empty: Kid | Kid[]): HTMLElement {
  if (!rows.length) return h('div', { class: 'card empty' }, empty);
  return h('div', { class: 'card' }, h('table', { class: 'one' }, h('thead', {}, h('tr', {}, heads.map(([k, t]) => h('th', { scope: 'col', class: `c-${k}` }, t)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c) => h('td', { class: `c-${c.k} ${c.cls ?? ''}${c.kid === '–' ? ' none' : ''}`, title: c.title || null, 'data-l': c.label }, c.kid)))))));
}

// ---- CrowdSec's rating ----

const RATED: Record<string, () => string> = { malicious: () => tl('Malicious'), suspicious: () => tl('Suspicious'), known: () => tl('Known'), safe: () => tl('Safe'), benign: () => tl('Harmless'), unknown: () => tl('Not reported') };
/** The kept answer, or a button that asks. Only with a key, so without one the lists leave the column out. */
export function rating(ip: string, again: () => void): Cell {
  const r = st.ratings[ip], k = 'cti', label = 'CrowdSec';
  if (r) return { k, label, kid: RATED[r]?.() ?? r, cls: r === 'malicious' ? 'bad' : '' };
  if (ip.includes('/')) return { k, kid: '–' };
  const ask = h('button', { type: 'button', class: 'sm', 'data-k': `ask${ip}`, 'aria-label': tl('Ask CrowdSec about {address}', { address: ip }), onclick: async () => {
    ask.disabled = true;
    try { await api('/api/cti', { target: ip, ask: true }); await load(); redraw(true); again(); } catch (e) { toast((e as Error).message); ask.disabled = false; }
  } }, tl('Ask'));
  return { k, kid: ask };
}
export const ratingNote = (): Kid => st.cti && h('p', { class: 'muted small' }, tl('CrowdSec’s rating shows once you ask for it. A free key has 120 questions a month.'));

// ---- Saved searches, kept in this browser ----

const KEY = 'nottoday-searches';
const saved = (): string[] => { try { const x = JSON.parse(localStorage.getItem(KEY) ?? '[]'); return Array.isArray(x) ? x.filter((s) => typeof s === 'string') : []; } catch { return []; } };
/** A list of saved searches to pick from, and a button that saves or forgets the one in the search box. */
export function searches(search: HTMLInputElement): { pick: HTMLElement; keep: HTMLElement } {
  const pick = h('span', { class: 'slot' }), keep = h('span', { class: 'slot' });
  const draw = () => {
    const all = saved(), now = search.value.trim(), is = all.includes(now);
    const list = select({ 'aria-label': tl('Saved searches'), onchange: () => { search.value = list.value; search.dispatchEvent(new Event('input')); } }, [['', tl('Saved searches')], ...all.map((s): [string, string] => [s, s])], is ? now : '');
    pick.replaceChildren(...(all.length ? [list] : []));
    keep.replaceChildren(...(now ? [button(is ? tl('Forget this search') : tl('Save this search'), () => {
      try { localStorage.setItem(KEY, JSON.stringify(is ? all.filter((s) => s !== now) : [...all, now].slice(-30))); toast(is ? tl('Forgotten.') : tl('Saved in this browser. Find it under Saved searches.')); } catch { toast(tl('This browser doesn’t let NotToday keep it.')); }
      draw(); search.focus();
    })] : []));
  };
  search.addEventListener('input', draw);
  draw();
  return { pick, keep };
}

// ---- Download ----

/** One value for a spreadsheet. Attackers choose some of this text, and a spreadsheet runs what starts like a formula. */
const csv = (v: unknown) => { const s = Array.isArray(v) ? v.join('; ') : String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"`; };
export const exportButton = (name: string, get: () => Promise<Record<string, unknown>[]>) => button(tl('Export'), async () => {
  let rows: Record<string, unknown>[];
  try { rows = await get(); } catch (e) { return toast((e as Error).message); }
  const as = select({ autofocus: true }, [['csv', tl('CSV, for a spreadsheet')], ['json', tl('JSON, for other programs')]], 'csv');
  dialog(tl('Export'), [h('p', {}, rows.length === 1 ? tl('1 row that matches your search and the engine you picked.') : tl('{n} rows that match your search and the engine you picked.', { n: num(rows.length) })), field(tl('File'), as)], { text: tl('Download'), cls: 'primary', ok: async () => {
    const heads = Object.keys(rows[0] ?? {});
    saveFile(`nottoday-${name}.${as.value}`, as.value === 'csv' ? new Blob(['\ufeff', [heads, ...rows.map((r) => heads.map((k) => r[k]))].map((r) => r.map(csv).join(',')).join('\r\n')], { type: 'text/csv' }) : new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' }));
  } });
}, '', 'export');
/** A time a spreadsheet and a program both read. */
export const iso = (t: number) => new Date(t).toISOString();

/** An engine that can't be reached: what it finds now isn't in the list. */
export const missing = (): Kid[] => { const down = st.engines.filter((e) => e.error).map((e) => e.name); return [!!down.length && h('div', { class: 'card notice', role: 'status' }, h('div', {}, h('strong', {}, tl('New decisions from {engines} are missing', { engines: down.join(', ') })), h('p', { class: 'muted small' }, tl('NotToday can’t connect.'), ' ', h('a', { href: '#servers' }, tl('Open Servers')))))]; };
