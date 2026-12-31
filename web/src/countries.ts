// Choosing which countries a server blocks, on the Servers page.
import { locale, tl } from '../../lib/i18n.ts';
import { api, button, change, country, dialog, field, h, type Kid, num, type Server, silent, st, toast } from './ui.ts';
import { MIDDLE } from './world.ts';

type Look = { networks: number; v4: number; own: string };
/** Whether this browser's clock is set to a place in that country: the only hint there is when someone comes from their home network. */
const clockIsIn = (code: string): boolean => {
  try { return !!(new Intl.Locale(`und-${code}`) as Intl.Locale & { getTimeZones?: () => string[] }).getTimeZones?.()?.includes(Intl.DateTimeFormat().resolvedOptions().timeZone); } catch { return false; }
};
const named = (codes: string[]): string => codes.map(country).sort((a, b) => a.localeCompare(b, locale())).join(', ');

export function countriesDialog(s: Server): void {
  const boxes = Object.keys(MIDDLE).sort((a, b) => country(a).localeCompare(country(b), locale())).map((code) => { const box = h('input', { type: 'checkbox', value: code, checked: s.countries.includes(code), onchange: () => count() }); return { box, label: h('label', {}, box, country(code)), text: `${country(code)}\n${code}`.toLowerCase() }; });
  const picked = () => boxes.filter((b) => b.box.checked).map((b) => b.box.value);
  const chosen = h('p', { class: 'muted small', role: 'status' }), count = () => { chosen.textContent = picked().length ? tl('Chosen: {list}', { list: named(picked()) }) : tl('None chosen.'); };
  const search = h('input', { type: 'search', autocomplete: 'off', oninput: () => { const q = search.value.trim().toLowerCase(); for (const b of boxes) b.label.hidden = !b.text.includes(q); } });
  count();
  dialog(tl('Countries {server} blocks', { server: s.name }), [h('p', { class: 'muted' }, tl('Nobody from these countries gets in, except addresses on the never-block list.')), field(tl('Search a country'), search), h('div', { class: 'countries', role: 'group', 'aria-label': tl('Countries') }, boxes.map((b) => b.label)), chosen], {
    text: tl('Go on'), cls: 'primary', ok: async () => {
      const countries = picked(), save = () => change('/api/servers/countries', { id: s.id, countries }).then(() => toast(countries.length ? tl('Saved. {server} gets it on its next check.', { server: s.name }) : tl('Saved. {server} blocks no country any more.', { server: s.name })));
      if (!countries.length) return save();
      const look = await api<Look>('/api/servers/countries/look', { countries }), here = countries.filter(clockIsIn);
      const own: Kid = look.own ? h('p', { class: 'bad' }, tl('You are in one of these countries right now. Your address, {address}, goes on the never-block list, so you still get in from here. From any other address there, such as your phone’s, you won’t.', { address: look.own }))
        : here.length ? h('p', { class: 'bad' }, tl('You seem to be in {country}, going by this browser’s clock. Put your own public address on the never-block list first, or you may not reach {server} yourself.', { country: country(here[0]), server: s.name }))
          : !st.me || st.meHome ? h('p', {}, tl('You are on your home network, so NotToday can’t see which country you are in. If it is one of these, put your own public address on the never-block list first.'))
          : null;
      dialog(tl('Block these countries on {server}?', { server: s.name }), [h('p', {}, named(countries)), own,
        h('p', { class: 'muted' }, tl('That is {percent} of all IPv4 addresses, in {n} networks. Services you use from there, such as monitoring or certificate checks, can’t reach {server} either.', { percent: look.v4.toLocaleString(locale(), { style: 'percent', maximumSignificantDigits: 2 }), n: num(look.networks), server: s.name })),
        h('p', { class: 'muted' }, s.mode === 'live' ? tl('It starts within a minute.') : s.paused ? tl('Blocking is paused. It starts when you resume.') : tl('{server} is in test mode, so it only counts them for now.', { server: s.name }))],
      { text: tl('Block these countries'), cls: 'primary', ok: save });
    },
  });
}

/** What a server's row says about its countries. */
export const countriesInfo = (s: Server): Kid => !!s.countries.length && h('div', { class: 'small' }, tl('Countries: {list}', { list: named(s.countries) }),
  !silent(s) && (s.lands === null ? h('div', { class: 'bad' }, tl('Its blocker is too old to block countries. Update it.')) : !s.lands && !s.problem && h('div', { class: 'muted' }, tl('Its blocker hasn’t put them in place yet.'))));
export const countriesButton = (s: Server): Kid => !['proxmox', 'unifi'].includes(s.kind) && button(tl('Countries'), () => countriesDialog(s), 'sm', `co${s.id}`);
