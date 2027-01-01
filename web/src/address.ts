// What NotToday knows about one address, opened from the lists, the Overview and Check IP. What attackers typed goes in as text, never as HTML.
import { tl, tlog } from '../../lib/i18n.ts';
import type { Known } from '../../server/address.ts';
import { attackDetails, deleteAlerts, tries, when } from './attacks.ts';
import { sentTo } from './decisions.ts';
import { ctiPart } from './cti.ts';
import { bars, covered } from './honeypot.ts';
import { api, button, country, dialog, h, type Kid, num, sourceName, span, st } from './ui.ts';

const fact = (k: string, v: string): Kid[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
const part = (title: string, ...kids: Kid[]) => h('section', {}, h('h3', {}, title), ...kids);
const lines = (rows: Known['commands']) => h('ul', { class: 'lines-list' }, rows.map((x) => h('li', {}, h('bdi', { class: 'mono cmd' }, x.value), h('div', { class: 'muted small' }, x.n > 1 ? tl('{when}, {n} times', { when: when(x.at), n: num(x.n) }) : when(x.at)))));

export async function openEntry(value: string, block: (address: string) => void, unblock: (address: string) => unknown, done = () => {}): Promise<void> {
  const b = st.bans.find((x) => x.value === value), facts = h('dl', { class: 'meta' }), more = h('div', {}, h('p', { class: 'muted' }, tl('Looking it up…')));
  const fill = (k?: Known) => facts.replaceChildren(...[
    ...(!b ? fact(tl('Now'), tl('Not blocked')) : [...fact(tl('What they did'), `${b.reasons.map((r) => tlog(r)).join(', ')}${b.attempts ? ` (${tries(b.attempts)})` : ''}`), ...fact(tl('Caught by'), b.sources.map(sourceName).join(', ')), ...fact(tl('Rule'), b.scenarios.filter(Boolean).join(', ')),
    ...fact(tl('Blocked since'), when(b.since)), ...fact(tl('Ends in'), span(b.until - st.now)), ...(b.times > 1 ? fact(tl('Came back after a block'), num(b.times - 1)) : []), ...(st.guest ? [] : fact(tl('Pushed to'), sentTo(b).join(', ') || tl('No server')))]),
    ...fact(tl('Country'), country(b?.country || k?.alerts.find((a) => a.country)?.country || '')), ...fact(tl('Network'), k?.network ?? ''), ...(k && k.blocked > 1 ? fact(tl('Times blocked'), num(k.blocked)) : []),
    ...(k?.last ? [...fact(tl('Honeypot visits'), num(k.visits)), ...fact(tl('First seen there'), when(k.first!)), ...fact(tl('Last seen there'), when(k.last))] : [])] as Node[]);
  fill();
  dialog(value, [h('div', { class: 'entry' }, facts, !st.guest && ctiPart(value), more)], st.guest ? undefined : { text: b ? tl('Unblock') : tl('Block'), cls: 'primary', ok: async () => { if (b) await unblock(value); else block(value); }, cancel: tl('Close') });
  try {
    const k = await api<Known>('/api/address', { target: value });
    fill(k);
    more.replaceChildren(...[
      st.guest && !!k.last && h('p', { class: 'muted small' }, covered()),
      !!k.commands.length && part(tl('Commands typed'), h('p', { class: 'muted small' }, tl('Attackers typed these. Never run one or open a link in it.')), lines(k.commands)),
      !!k.usernames.length && part(tl('Usernames tried'), bars(k.usernames, '')), !!k.passwords.length && part(tl('Passwords tried'), bars(k.passwords, '')),
      !!k.asked.length && part(tl('What they asked for'), lines(k.asked)),
      !k.last && h('p', { class: 'muted' }, st.guest || st.honeypot.set || st.honeypot.last ? tl('Never seen on the honeypot, so there are no usernames or commands from there.') : tl('Usernames and commands come from a honeypot, and none is connected.')),
      !!k.alerts.length && part(tl('Alerts from your engines'), h('ul', { class: 'lines-list' }, k.alerts.map((a) => h('li', { class: 'split' }, h('div', {}, tlog(a.reason), h('div', { class: 'muted small' }, [a.value === value ? '' : a.value, sourceName(a.source), when(a.at), a.attempts ? tries(a.attempts) : ''].filter(Boolean).join(', '))), !st.guest && button(tl('Log lines'), () => { void attackDetails(a, block, unblock); }, 'sm')))),
        !st.guest && !value.includes('/') && button(tl('Delete these alerts'), () => deleteAlerts({ address: value }, k.alertCount, done), 'sm'),
        k.alertCount > k.alerts.length && h('p', { class: 'muted small' }, tl('{n} more are not shown.', { n: num(k.alertCount - k.alerts.length) }))),
      !!k.history.length && part(tl('History'), h('ul', { class: 'lines-list' }, k.history.map((x) => h('li', {}, tlog(x.text), h('div', { class: 'muted small' }, [when(x.at), x.who].filter(Boolean).join(', ')))))),
    ].filter((x) => !!x) as Node[]);
  } catch (e) { more.replaceChildren(h('p', { class: 'bad' }, (e as Error).message)); }
}
