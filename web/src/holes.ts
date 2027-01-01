// The Vulnerabilities page: the known holes attackers use, which of them are in software people here run, which CrowdSec has a rule for, and which were tried here.
import { tl, tlog } from '../../lib/i18n.ts';
import type { Hole, Software } from '../../server/cves.ts';
import { when } from './attacks.ts';
import { act, api, button, change, dialog, field, h, head, keepFocus, type Kid, num, select, table } from './ui.ts';

const rule = (x: Hole) => (x.log && x.waf ? tl('CrowdSec spots it in logs, and with the web firewall (AppSec).') : x.log ? tl('CrowdSec spots it in logs.') : x.waf ? tl('CrowdSec spots it with the web firewall (AppSec).') : tl('CrowdSec has no rule for it yet.'));
const FILTERS: Record<string, { name: () => string; fits: (x: Hole) => unknown }> = {
  all: { name: () => tl('All of them'), fits: () => true }, check: { name: () => tl('To check'), fits: (x) => x.warn }, mine: { name: () => tl('In software you run'), fits: (x) => x.mine.length }, tried: { name: () => tl('Tried here'), fits: (x) => x.n }, rule: { name: () => tl('With a rule'), fits: (x) => x.log || x.waf }, none: { name: () => tl('Without a rule'), fits: (x) => !x.log && !x.waf },
};

export function holesPage(): Kid[] {
  let all: Hole[] | undefined, software: Software[] = [], limit = 20, read: number | null = null, error = '';
  const title = h('span', {}, tl('Vulnerabilities')), sub = h('p', { class: 'muted' }, tl('Known ways in that attackers use')), own = h('section', { class: 'part' }), body = h('section', { class: 'part' }, h('p', { class: 'muted' }, tl('Looking it up…')));
  const again = () => { limit = 20; draw(); };
  const search = h('input', { type: 'search', placeholder: tl('Search name, product or CVE number'), 'aria-label': tl('Search name, product or CVE number'), value: /^#holes\/(CVE-[\d-]+)$/.exec(location.hash)?.[1], oninput: again });
  const pick = select({ 'aria-label': tl('Which ones'), onchange: again }, Object.entries(FILTERS).map(([k, f]): [string, string] => [k, f.name()]), 'all');
  const save = (path: string, b: unknown, done?: string) => act(path, b, done).then(reload);
  const add = () => {
    const products = [...new Set(all?.map((x) => x.product).filter(Boolean))].sort(), name = h('input', { required: true, autofocus: true, autocomplete: 'off', maxlength: 60, list: 'products' });
    dialog(tl('Add software you run'), [field(tl('Name of the product'), name), h('datalist', { id: 'products' }, products.map((value) => h('option', { value }))), h('p', { class: 'muted small' }, tl('A short name without a version finds the most, such as “WordPress” or “Synology DSM”.'))],
      { text: tl('Add'), cls: 'primary', ok: async () => { await change('/api/software/add', { name: name.value }); await reload(); } });
  };
  const row = (top: Kid, lines: Kid[], action: Kid) => h('li', { class: 'split' }, h('div', {}, top, ...lines), action);
  const fillOwn = () => own.replaceChildren(h('h2', { class: 'eyebrow' }, tl('Software you run')),
    h('p', { class: 'muted small' }, tl('NotToday warns you when attackers start using a vulnerability in one of these. It only compares names and doesn’t know your version, so a match means “look it up”, not that you can be broken into. The list stays in NotToday and its backups: warnings by email or on your phone don’t name the software.')),
    software.length ? h('ul', { class: 'lines-list' }, software.map((s) => row(h('strong', {}, s.name), [h('div', { class: 'muted small' }, !s.n ? tl('No known vulnerability has this name. If that surprises you, try a shorter name.') : s.n === 1 ? tl('1 known vulnerability') : tl('{n} known vulnerabilities', { n: num(s.n) }))], button(tl('Remove'), () => save('/api/software/remove', { name: s.name }), 'sm', `sw${s.name}`)))) : h('p', { class: 'muted' }, tl('Nothing on it yet.')));
  const line = (x: Hole) => row(h('a', { href: `https://nvd.nist.gov/vuln/detail/${x.id}`, target: '_blank', rel: 'noreferrer' }, x.name || x.id), [
    h('div', { class: 'muted small' }, [x.name && x.id, x.added && tl('on CISA’s list since {date}', { date: when(Date.parse(`${x.added}T12:00`), { dateStyle: 'medium' }) }), x.ransom && tl('used for ransomware')].filter(Boolean).join(', ')),
    h('div', { class: 'muted small' }, rule(x), ' ', !x.n ? tl('Never tried here.') : x.n === 1 ? tl('Tried here once, {time}.', { time: when(x.last!) }) : tl('Tried here {n} times, last {time}.', { n: num(x.n), time: when(x.last!) })),
    !!x.mine.length && h('div', { class: `small ${x.warn ? 'bad' : 'muted'}` }, tl('On your list: {names}. Only the name was compared, not your version.', { names: x.mine.join(', ') }), !!x.checked && ` ${tl('Checked {time}', { time: when(x.checked) })}`),
  ], !!x.mine.length && (x.checked ? button(tl('Undo'), () => save('/api/holes/check', { id: x.id, on: false }), 'sm', `c${x.id}`) : button(tl('I’ve checked this'), () => save('/api/holes/check', { id: x.id, on: true }), 'sm', `c${x.id}`)));
  function draw(): void {
    if (!all) return;
    fillOwn();
    const q = search.value.trim().toLowerCase(), found = all.filter((x) => FILTERS[pick.value].fits(x) && `${x.id}\n${x.name}\n${x.product}`.toLowerCase().includes(q)).sort((a, b) => Number(b.warn) - Number(a.warn));
    body.replaceChildren(...[
      !!error && h('div', { class: 'card notice', role: 'status' }, h('div', {}, h('strong', {}, tl('The lists can’t be read right now')), h('p', { class: 'muted small' }, tlog(error)))),
      h('h2', { class: 'eyebrow' }, tl('Vulnerabilities')),
      found.length ? h('ul', { class: 'lines-list' }, found.slice(0, limit).map(line))
        : h('p', { class: 'muted' }, all.length ? (pick.value === 'check' && !q ? tl('Nothing to check.') : tl('Nothing matches.')) : tl('The lists haven’t been read yet. That happens within a minute of the start, and then every day.')),
      found.length > limit && h('div', { class: 'row' }, button(tl('Show more'), () => { limit *= 2; keepFocus(draw); }, '', 'more')),
      !!read && h('p', { class: 'muted small' }, tl('Read {time}. It is read again every day.', { time: when(read) })),
    ].filter((x) => x !== false));
  }
  const reload = () => api<{ read: number | null; error: string; holes: Hole[]; software: Software[] }>('/api/holes').then((d) => {
    ({ holes: all, software, read, error } = d);
    const check = all.filter((x) => x.warn).length;
    title.textContent = !check ? tl('Nothing to check right now') : check === 1 ? tl('1 vulnerability to check in software you run') : tl('{n} vulnerabilities to check in software you run', { n: num(check) });
    sub.textContent = tl('{n} known, {rules} with a CrowdSec rule, {tried} tried here', { n: num(all.length), rules: num(all.filter((x) => x.log || x.waf).length), tried: num(all.filter((x) => x.n).length) });
    keepFocus(draw);
  }, (e: Error) => { body.replaceChildren(h('p', { class: 'bad' }, e.message)); });
  void reload();
  return [head(title, sub, button(tl('Add software'), add, 'primary')), h('p', { class: 'muted' }, tl('The rules run in your engines, which need to have them installed. What an engine catches is on the Alerts page too.'), ' ', h('a', { href: 'https://github.com/trentnbauer/NotToday/wiki/Security-holes', target: '_blank', rel: 'noreferrer' }, tl('How to switch them on'))), h('div', { class: 'bar' }, search, pick), h('div', { class: 'cols' }, body, own)];
}
