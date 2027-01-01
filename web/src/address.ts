// What NotToday knows about one blocked entry, opened from the Decisions page and the Overview. What attackers typed goes in as text, never as HTML.
import { tl, tlog } from '../../lib/i18n.ts';
import type { Known } from '../../server/address.ts';
import { attackDetails, tries, when } from './attacks.ts';
import { ctiPart } from './cti.ts';
import { bars, covered } from './honeypot.ts';
import { api, button, country, dialog, h, type Kid, num, type Row, sourceName, span, st } from './ui.ts';

const fact = (k: string, v: string): Kid[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
const part = (title: string, ...kids: Kid[]) => h('section', {}, h('h3', {}, title), ...kids);
const lines = (rows: Known['commands']) => h('ul', { class: 'lines-list' }, rows.map((x) => h('li', {}, h('bdi', { class: 'mono cmd' }, x.value), h('div', { class: 'muted small' }, x.n > 1 ? tl('{when}, {n} times', { when: when(x.at), n: num(x.n) }) : when(x.at)))));

export async function openEntry(b: Row, block: (address: string) => void, unblock: (address: string) => unknown): Promise<void> {
  const facts = h('dl', { class: 'meta' }), more = h('div', {}, h('p', { class: 'muted' }, tl('Looking it up…')));
  const fill = (k?: Known) => facts.replaceChildren(...[
    ...fact(tl('What they did'), `${b.reasons.map((r) => tlog(r)).join(', ')}${b.attempts ? ` (${tries(b.attempts)})` : ''}`), ...fact(tl('Caught by'), b.sources.map(sourceName).join(', ')), ...fact(tl('Rule'), b.scenarios.filter(Boolean).join(', ')),
    ...fact(tl('Country'), country(b.country)), ...fact(tl('Network'), k?.network ?? ''), ...fact(tl('Blocked since'), when(b.since)), ...fact(tl('Ends in'), span(b.until - st.now)), ...(b.times > 1 ? fact(tl('Came back after a block'), num(b.times - 1)) : []), ...(k && k.blocked > 1 ? fact(tl('Times blocked'), num(k.blocked)) : []),
    ...(k?.last ? [...fact(tl('Honeypot visits'), num(k.visits)), ...fact(tl('First seen there'), when(k.first!)), ...fact(tl('Last seen there'), when(k.last))] : [])] as Node[]);
  fill();
  dialog(b.value, [h('div', { class: 'entry' }, facts, !st.guest && ctiPart(b.value), more)], st.guest ? undefined : { text: tl('Unblock'), cls: 'primary', ok: async () => { await unblock(b.value); }, cancel: tl('Close') });
  try {
    const k = await api<Known>('/api/address', { target: b.value });
    fill(k);
    more.replaceChildren(...[
      st.guest && !!k.last && h('p', { class: 'muted small' }, covered()),
      !!k.commands.length && part(tl('Commands typed'), h('p', { class: 'muted small' }, tl('Attackers typed these. Never run one or open a link in it.')), lines(k.commands)),
      !!k.usernames.length && part(tl('Usernames tried'), bars(k.usernames, '')), !!k.passwords.length && part(tl('Passwords tried'), bars(k.passwords, '')),
      !!k.asked.length && part(tl('What they asked for'), lines(k.asked)),
      !k.last && h('p', { class: 'muted' }, st.guest || st.honeypot.set || st.honeypot.last ? tl('Never seen on the honeypot, so there are no usernames or commands from there.') : tl('Usernames and commands come from a honeypot, and none is connected.')),
      !!k.alerts.length && part(tl('Alerts from your engines'), h('ul', { class: 'lines-list' }, k.alerts.map((a) => h('li', { class: 'split' }, h('div', {}, tlog(a.reason), h('div', { class: 'muted small' }, [a.value === b.value ? '' : a.value, sourceName(a.source), when(a.at), a.attempts ? tries(a.attempts) : ''].filter(Boolean).join(', '))), !st.guest && button(tl('Log lines'), () => { void attackDetails(a, block, unblock); }, 'sm')))),
        k.alertCount > k.alerts.length && h('p', { class: 'muted small' }, tl('{n} more are not shown.', { n: num(k.alertCount - k.alerts.length) }))),
      !!k.history.length && part(tl('History'), h('ul', { class: 'lines-list' }, k.history.map((x) => h('li', {}, tlog(x.text), h('div', { class: 'muted small' }, [when(x.at), x.who].filter(Boolean).join(', ')))))),
    ].filter((x) => !!x) as Node[]);
  } catch (e) { more.replaceChildren(h('p', { class: 'bad' }, (e as Error).message)); }
}
