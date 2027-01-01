// What CrowdSec knows about an address, in the details of a blocked address and of an alert. CrowdSec's words go in as text, never as HTML.
import { tl } from '../../lib/i18n.ts';
import type { Cti, Report } from '../../server/cti.ts';
import { when } from './attacks.ts';
import { api, button, h, type Kid, span } from './ui.ts';

const SAYS: Record<string, () => string> = { malicious: () => tl('Malicious'), suspicious: () => tl('Suspicious: many people reported it'), known: () => tl('Reported, but too little to judge'), safe: () => tl('Safe: a service people trust'), benign: () => tl('Harmless, such as a public internet scanner'), unknown: () => tl('Unknown: nobody reported it in the last three months') };
const SURE: Record<string, () => string> = { high: () => tl('Very sure'), medium: () => tl('Fairly sure'), low: () => tl('Not very sure') };
const NOISE: Record<string, () => string> = { high: () => tl('Yes, it attacks everyone'), medium: () => tl('Many people see it'), low: () => tl('A few people see it') };

function facts(r: Report): HTMLElement {
  const row = (k: string, v = ''): Kid[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
  return h('dl', { class: 'meta' }, h('dt', {}, tl('Reputation')), h('dd', { class: r.reputation === 'malicious' ? 'bad' : ['safe', 'benign'].includes(r.reputation) ? 'ok' : '' }, SAYS[r.reputation]()),
    row(tl('How sure it is'), SURE[r.confidence]?.()), row(tl('Attacks everywhere'), NOISE[r.noise]?.()), row(tl('Reported for'), r.did.join(', ')), row(tl('Known as'), r.tags.join(', ')), row(tl('May be harmless'), r.harmless.join(', ')), row(tl('Security holes tried'), r.cves.join(', ')),
    row(tl('Network'), r.network), row(tl('Host name'), r.host), row(tl('First reported'), r.first ? when(r.first) : ''), row(tl('Last reported'), r.last ? when(r.last) : ''));
}

/** Shows the kept answer, and a button that asks CrowdSec, or with `now` asks by itself. Nothing for a network: CrowdSec knows single addresses. */
export function ctiPart(target: string, now = false): Kid {
  if (target.includes('/')) return null;
  const box = h('div', { role: 'status' }), err = h('p', { class: 'bad small', role: 'alert' });
  const show = (c: Cti) => {
    const old = !c.at || Date.now() - c.at > 86_400_000, go = button(c.at ? tl('Ask again') : tl('Ask CrowdSec'), async () => {
      go.disabled = true; err.textContent = '';
      try { show(await api<Cti>('/api/cti', { target, ask: true })); } catch (e) { err.textContent = (e as Error).message; go.disabled = false; }
    }, 'sm');
    box.replaceChildren(...[
      c.report && facts(c.report), c.at && h('p', { class: 'muted small' }, tl('Asked {time} ago', { time: span(Date.now() - c.at) })),
      c.set ? old && go : !c.at && h('p', { class: 'muted small' }, tl('CrowdSec can tell what others reported about this address.'), ' ', h('a', { href: '#settings/general' }, tl('Add a free key in Settings'))),
    ].filter((x) => !!x) as Node[]);
  };
  const part = h('section', { class: 'cti', hidden: true }, h('h3', {}, tl('What CrowdSec knows')), box, err);
  api<Cti>('/api/cti', { target }).then((c) => { show(c); part.hidden = false; if (now && c.set) box.querySelector('button')?.click(); }, () => { /* a home address: nothing to ask */ });
  return part;
}
