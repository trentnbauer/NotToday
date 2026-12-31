// The Security holes page: the known holes attackers use, which of them CrowdSec has a rule for, and which were tried here.
import { tl, tlog } from '../../lib/i18n.ts';
import type { Hole } from '../../server/cves.ts';
import { when } from './attacks.ts';
import { api, button, h, head, keepFocus, type Kid, num, select, table } from './ui.ts';

const rule = (x: Hole): Kid => (x.log || x.waf ? h('div', {}, [x.log ? tl('In logs') : '', x.waf ? tl('With the web firewall (AppSec)') : ''].filter(Boolean).join(', ')) : h('span', { class: 'muted' }, tl('No rule yet')));
const FILTERS: Record<string, { name: () => string; fits: (x: Hole) => unknown }> = {
  all: { name: () => tl('All of them'), fits: () => true }, tried: { name: () => tl('Tried here'), fits: (x) => x.n }, rule: { name: () => tl('With a rule'), fits: (x) => x.log || x.waf }, none: { name: () => tl('Without a rule'), fits: (x) => !x.log && !x.waf },
};

export function holesPage(): Kid[] {
  let all: Hole[] | undefined, limit = 50, read: number | null = null, error = '';
  const sub = h('p', { class: 'muted' }, tl('Known ways in that attackers use')), body = h('div', {}, h('div', { class: 'card empty' }, tl('Looking it up…')));
  const again = () => { limit = 50; draw(); };
  const search = h('input', { type: 'search', placeholder: tl('Search name, product or CVE number'), 'aria-label': tl('Search name, product or CVE number'), oninput: again });
  const pick = select({ 'aria-label': tl('Which ones'), onchange: again }, Object.entries(FILTERS).map(([k, f]): [string, string] => [k, f.name()]), 'all');
  function draw(): void {
    if (!all) return;
    const q = search.value.trim().toLowerCase(), found = all.filter((x) => FILTERS[pick.value].fits(x) && `${x.id}\n${x.name}\n${x.product}`.toLowerCase().includes(q));
    body.replaceChildren(...[
      !!error && h('div', { class: 'card notice', role: 'status' }, h('div', {}, h('strong', {}, tl('The lists can’t be read right now')), h('p', { class: 'muted small' }, tlog(error)))),
      table([tl('Security hole'), tl('How CrowdSec spots it'), tl('Tried here')], found.slice(0, limit).map((x) => h('tr', {},
        h('td', {}, h('div', {}, x.name || x.id), h('div', { class: 'muted small' }, h('a', { href: `https://nvd.nist.gov/vuln/detail/${x.id}`, target: '_blank', rel: 'noreferrer' }, x.id), x.added ? `, ${tl('on CISA’s list since {date}', { date: when(Date.parse(`${x.added}T12:00`), { dateStyle: 'medium' }) })}` : '', x.ransom ? `, ${tl('used for ransomware')}` : '')),
        h('td', { 'data-l': tl('How CrowdSec spots it') }, rule(x)),
        h('td', { 'data-l': tl('Tried here') }, x.n ? [h('div', {}, x.n === 1 ? tl('1 alert') : tl('{n} alerts', { n: num(x.n) })), h('div', { class: 'muted small' }, when(x.last!))] : h('span', { class: 'muted' }, tl('Never'))))),
      all.length ? tl('Nothing matches.') : tl('The lists haven’t been read yet. That happens within a minute of the start, and then every day.')),
      found.length > limit && h('div', { class: 'row' }, button(tl('Show more'), () => { limit *= 2; keepFocus(draw); }, '', 'more')),
      !!read && h('p', { class: 'muted small' }, tl('Read {time}. It is read again every day.', { time: when(read) })),
    ].filter((x) => x !== false));
  }
  api<{ read: number | null; error: string; holes: Hole[] }>('/api/holes').then((d) => {
    ({ holes: all, read, error } = d);
    sub.textContent = tl('{n} known, {rules} with a CrowdSec rule, {tried} tried here', { n: num(all.length), rules: num(all.filter((x) => x.log || x.waf).length), tried: num(all.filter((x) => x.n).length) });
    draw();
  }, (e: Error) => { body.replaceChildren(h('p', { class: 'bad' }, e.message)); });
  return [head(tl('Security holes'), sub), h('p', { class: 'muted' }, tl('The rules run in your engines, which need to have them installed. What an engine catches is on the Alerts page too.'), ' ', h('a', { href: 'https://github.com/trentnbauer/NotTonight/wiki/Security-holes', target: '_blank', rel: 'noreferrer' }, tl('How to switch them on'))), h('br'), h('div', { class: 'bar' }, search, pick), body];
}
