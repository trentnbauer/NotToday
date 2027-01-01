// The Settings page: general, your account, people, and signing in.
import { lang, LANGS, locale, setLang, tl, tlog } from '../../lib/i18n.ts';
import { honeypotSettings } from './honeypot.ts';
import { canPasskey, newPasskey } from './passkey.ts';
import { qr } from './qr.ts';
import { act, api, button, change, dialog, field, h, head, here, type Kid, live, load, num, redraw, select, type Setting, span, st, type State, table, tabOf, toast } from './ui.ts';

const themePicker = () => { const s = select({ onchange: () => window.theme.set(s.value) }, [['system', tl('System theme')], ['light', tl('Light')], ['dark', tl('Dark')]], window.theme.get()); return s; };
export function showKey(title: string, text: string, value: string): void {
  dialog(title, [h('p', { class: 'muted' }, text), h('pre', { tabindex: 0 }, value)]);
}
/** A part of a page that is asked for when the page opens, because it isn't in the state everything else uses. */
function later<T>(path: string, show: (data: T, again: () => void) => Kid[]): HTMLElement {
  const box = h('div', {}, h('p', { class: 'muted' }, tl('Loading…')));
  const again = () => { api<T>(path).then((d) => box.replaceChildren(h('div', {}, show(d, again))), (e: Error) => box.replaceChildren(h('p', { class: 'bad' }, e.message))); };
  again();
  return box;
}
export function saveFile(name: string, data: Blob): void {
  const a = h('a', { href: URL.createObjectURL(data), download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
}
const say = (e: Error) => toast(e.message);
const when = (at: number) => new Date(at).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' });
export const signOut = async () => { const { next } = await api<{ next?: string }>('/api/logout', {}).catch(() => ({ next: undefined })); if (next) location.href = next; else location.reload(); };

// ---- Look and general ----

type Release = { version: string; date: string; url: string; items: string[] };
const news = () => api<Release[]>('/api/releases').then((list) => dialog(tl('What’s new'), list.length ? list.map((r) => h('section', { class: 'release' }, h('h3', {}, r.version, ' ', h('span', { class: 'muted small' }, new Date(r.date).toLocaleDateString(locale(), { dateStyle: 'medium' })), r.version === st.version && h('span', { class: 'ok small' }, ' ', tl('Running now'))), h('ul', {}, r.items.map((x) => h('li', {}, x)))))
  : [h('p', {}, tl('Nothing to show. Either there is no release yet, or GitHub can’t be reached.'))]), say);
const languagePicker = () => { const s = select({ onchange: () => { setLang(s.value); location.reload(); } }, Object.entries(LANGS), lang()); return s; };
/** Kept in this browser. */
const look = (): Kid[] => [h('div', { class: 'card form' }, field(tl('Theme'), themePicker()), field(tl('Language'), languagePicker()))];
function general(): Kid[] {
  const add = () => {
    const n = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' }), scope = select({}, [['read', tl('See bans')], ['write', tl('See bans, block and unblock')]], 'read');
    dialog(tl('Add a key'), [field(tl('Name'), n), field(tl('What it can do'), scope)], { text: tl('Add'), cls: 'primary', ok: async () => { const { key } = await change<{ key: string }>('/api/keys/add', { name: n.value, scope: scope.value }); showKey(tl('Key for {name}', { name: n.value.trim() }), tl('Copy it now, it is shown only once.'), key); } });
  };
  const remove = (k: State['keys'][number]) => dialog(tl('Remove the key {name}?', { name: k.name }), [h('p', {}, tl('Whatever uses it stops working. This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/keys/remove', { id: k.id }) });
  return [h('div', { class: 'row' }, button(tl('What’s new'), news)), h('br'), settingsCard(tl('Longer blocks'), tl('The first time, an engine decides how long someone is blocked. If they come back after that, it is at least 1 day, then 7 days, then 30 days, then the longest block below. Unblocking someone starts their count again.'), group('repeat')),
    h('h2', {}, tl('What CrowdSec knows about an address')), settingsCard('CrowdSec CTI', [tl('With a key, the details of an address get a button that asks CrowdSec what others reported about it. A free key has 120 questions a month, so NotToday only asks when you press it, and keeps the answer. CrowdSec sees which address you ask about. Make the key in CrowdSec’s Console, under Settings, CTI API Keys.'), ' ', h('a', { href: 'https://app.crowdsec.net/', target: '_blank', rel: 'noreferrer' }, tl('Open the Console'))], group('cti')),
    h('h2', {}, tl('Keys for other apps')), h('div', { class: 'bar' }, button(tl('Add a key'), add)),
    live(() => [table([tl('Name'), tl('What it can do'), ''], st.keys.map((k) => h('tr', {}, h('td', {}, k.name), h('td', {}, k.scope === 'write' ? tl('See bans, block and unblock') : tl('See bans')), h('td', { class: 'act' }, h('div', {}, button(tl('Remove'), () => remove(k), 'sm', `k${k.id}`))))), tl('No keys yet.'))])];
}

// ---- Your account ----

function qrCode(text: string): Kid {
  const m = qr(text);
  if (!m) return null;
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), path = document.createElementNS('http://www.w3.org/2000/svg', 'path'), n = m.length + 8;
  svg.setAttribute('viewBox', `0 0 ${n} ${n}`); svg.setAttribute('class', 'qr'); svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', tl('QR code for your authenticator app'));
  path.setAttribute('d', m.flatMap((r, y) => r.map((on, x) => (on ? `M${x + 4} ${y + 4}h1v1h-1z` : ''))).join(''));
  svg.append(path);
  return svg;
}
async function addTotp(): Promise<void> {
  const { secret, uri } = await api<{ secret: string; uri: string }>('/api/me/totp/start', {});
  const code = h('input', { required: true, autofocus: true, autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 7 });
  dialog(tl('Add an authenticator app'), [h('p', { class: 'muted' }, tl('Scan this with your authenticator app, or type the key in. Then enter the code it shows.')), qrCode(uri), h('pre', { tabindex: 0 }, secret.match(/.{4}/g)!.join(' ')), field(tl('Code'), code)], {
    text: tl('Turn on'), cls: 'primary', ok: async () => {
      const { codes } = await api<{ codes: string[] }>('/api/me/totp/confirm', { code: code.value });
      await load(); // no redraw yet: the page may change, and the codes are only shown now
      dialog(tl('Your recovery codes'), [h('p', {}, tl('Each one works once, in place of a code from the app. Keep them somewhere safe: they are shown only now.')), h('pre', { tabindex: 0 }, codes.join('\n'))]);
      redraw(true);
    },
  });
}
const addPasskey = () => {
  const name = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off', placeholder: tl('For example: my phone') });
  dialog(tl('Add a passkey'), [h('p', { class: 'muted' }, tl('It signs you in with a fingerprint, face or PIN, and counts as both steps.')), field(tl('Name'), name)], { text: tl('Continue'), cls: 'primary', ok: async () => { await change('/api/me/passkeys/add', { ...await newPasskey(), name: name.value }); toast(tl('Passkey added.')); if (!document.querySelector('.app')) location.reload(); } });
};
const factors = (): Kid[] => {
  const a = st.account;
  return [h('h2', {}, tl('Second step')), h('p', { class: 'muted' }, tl('Something only you have, asked for after your password.')),
    h('div', { class: 'card rows' },
      h('div', {}, h('div', {}, tl('Authenticator app'), h('div', { class: 'muted small' }, a.totp ? tl('On. Recovery codes left: {n}', { n: a.codes }) : tl('Off'))), a.totp ? button(tl('Turn off'), () => dialog(tl('Turn off the authenticator app?'), [h('p', {}, tl('Your recovery codes stop working too.'))], { text: tl('Turn off'), cls: 'danger', ok: () => change('/api/me/totp/off', {}) }), 'sm', 'totp') : button(tl('Add'), () => addTotp().catch(say), 'sm', 'totp')),
      a.passkeys.map((p) => h('div', {}, h('div', {}, tl('Passkey: {name}', { name: p.name }), h('div', { class: 'muted small' }, tl('Added {date}', { date: when(p.at) }))), button(tl('Remove'), () => dialog(tl('Remove the passkey {name}?', { name: p.name }), [h('p', {}, tl('You can’t sign in with it any more. Delete it on your device as well.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/me/passkeys/remove', { id: p.id }) }), 'sm', p.id))),
      h('div', {}, h('div', {}, tl('Add a passkey'), !canPasskey() && h('div', { class: 'muted small' }, tl('Only when NotToday is opened over https.'))), h('button', { type: 'button', class: 'sm', disabled: !canPasskey(), 'data-k': 'addpasskey', onclick: addPasskey }, tl('Add'))))];
};
function account(): Kid[] {
  const password = () => {
    const pw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12, maxlength: 256, autofocus: true });
    dialog(tl('Choose a new password'), [h('input', { type: 'text', autocomplete: 'username', value: st.account.email, hidden: true }), field(tl('New password, 12 characters or more'), pw), h('p', { class: 'muted small' }, tl('Your other browsers are signed out.'))], { text: tl('Save'), cls: 'primary', ok: () => change('/api/me/password', { password: pw.value }).then(() => toast(tl('Saved'))) });
  };
  return [live(() => {
    const a = st.account;
    return [a.open ? h('div', { class: 'card notice bad' }, h('strong', {}, tl('AUTH_DISABLE is true in .env, so anyone who can reach NotToday can use it.'))) : null,
      !a.id && !a.open && h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('You are signed in without an account of your own')), h('p', { class: 'muted small' }, tl('Add yourself under People. Then you can use a second step, and leave APP_PASSWORD empty.')))),
      !!a.id && h('div', { class: 'card rows' },
        h('div', {}, h('div', {}, a.name || a.email, !!a.name && h('div', { class: 'muted small' }, a.email)), button(tl('Change'), () => editPerson({ id: a.id, email: a.email, name: a.name }), 'sm', 'me')),
        h('div', {}, h('div', {}, tl('Password'), h('div', { class: 'muted small' }, a.password ? tl('Set') : tl('None. You sign in with a provider or passkey.'))), button(a.password ? tl('Change password') : tl('Set a password'), password, 'sm', 'pw'))),
      ...(a.id ? factors() : []),
      h('h2', {}, tl('Where you are signed in')), table([tl('Since'), tl('How'), tl('Where'), ''], a.sessions.map((s) => h('tr', {}, h('td', {}, when(s.at)), h('td', { 'data-l': tl('How') }, tlog(s.how)), h('td', { title: s.agent }, h('span', { class: 'mono' }, s.ip), h('div', { class: 'muted small' }, browser(s.agent))),
        h('td', { class: 'act' }, h('div', {}, s.here ? h('span', { class: 'muted small' }, tl('This browser')) : button(tl('Sign out'), () => act('/api/me/sessions/end', { id: s.id }), 'sm', s.id))))), tl('Nowhere: signing in is switched off.')),
      !a.open && h('div', { class: 'row' }, button(tl('Sign out'), signOut, '', 'out'))];
  })];
}
/** "Firefox on Windows", from what the browser sends. */
const browser = (a: string) => { const b = /(Edg|OPR|Firefox|Chrome|Safari)\//.exec(a)?.[1], os = /Windows|Android|iPhone|iPad|Mac OS X|Linux/.exec(a)?.[0]; return [({ Edg: 'Edge', OPR: 'Opera' } as Record<string, string>)[b ?? ''] ?? b, os].filter(Boolean).join(', ') || a.slice(0, 40); };
/** The whole page for someone who has to add a second step before anything else. */
export const ownPage = (): Kid[] => [h('h1', {}, tl('Add a second step')), h('p', { class: 'muted' }, tl('NotToday asks everyone for one. Add it to go on.')), live(() => (st.account.mustEnrol ? factors() : [h('div', { class: 'row' }, button(tl('Go on'), () => location.reload(), 'primary'))])), h('div', { class: 'row' }, button(tl('Sign out'), signOut))];

// ---- People ----

type Person = State['people'][number];
type Invite = { email: string; invite: string; emailed?: boolean; problem?: string };
const link = (r: Invite) => showKey(tl('Sign-in link for {email}', { email: r.email }), [r.emailed ? tl('It was emailed to them.') : r.problem ? tl('It could not be emailed: {details}', { details: r.problem }) : '', tl('Send them this link. It lets them choose a password, works once and for 7 days, and is shown only now. They don’t need it if they sign in with a provider that knows this email.')].filter(Boolean).join(' '), `${here()}/#invite=${r.invite}`);
/** Adds someone, or changes a name or email: of someone under People, or your own. */
function editPerson(p?: Pick<Person, 'id' | 'email' | 'name'>): void {
  const email = h('input', { type: 'email', required: true, autofocus: true, autocomplete: 'off', value: p?.email }), name = h('input', { maxlength: 60, autocomplete: 'off', value: p?.name });
  dialog(p ? tl('Change {name}', { name: p.name || p.email }) : tl('Add someone'), [!p && h('p', { class: 'muted' }, tl('Everyone here can see and change everything, so only add people you trust with that.')), field(tl('Email'), email), field(tl('Name (optional)'), name)], { text: p ? tl('Save') : tl('Add'), cls: 'primary', ok: async () => { const r = await change<Invite>(p ? '/api/people/change' : '/api/people/add', { id: p?.id, email: email.value, name: name.value }); if (!p) link(r); else if (p.id === st.account.id) again(); } }); // the name is in the top bar too
}
function people(): Kid[] {
  const sure = (title: string, text: string, ok: string, path: string, p: Person) => dialog(title, [h('p', {}, text)], { text: ok, cls: 'danger', ok: () => change(path, { id: p.id }) });
  return [h('div', { class: 'bar' }, button(tl('Add someone'), () => editPerson(), 'primary')), live(() => [table([tl('Who'), tl('Signs in with'), tl('Last seen'), ''], st.people.map((p) => h('tr', {},
    h('td', {}, p.name || p.email, !!p.name && h('div', { class: 'muted small' }, p.email)),
    h('td', { 'data-l': tl('Signs in with') }, p.invited ? tl('Invited') : p.password ? tl('Password') : tl('Provider or passkey'), p.second ? h('div', { class: 'ok small' }, tl('Second step on')) : null),
    h('td', { 'data-l': tl('Last seen') }, p.seen ? tl('{time} ago', { time: span(st.now - p.seen) }) : tl('Never')),
    h('td', { class: 'act' }, h('div', {}, button(tl('Change'), () => editPerson(p), 'sm', `pc${p.id}`), button(tl('New link'), () => change<Invite>('/api/people/invite', { id: p.id }).then(link, (e: Error) => toast(e.message)), 'sm', `pi${p.id}`),
      p.second && button(tl('Reset second step'), () => sure(tl('Reset the second step of {name}?', { name: p.name || p.email }), tl('Their authenticator app and passkeys stop working and they are signed out. Make sure it is really them who asked.'), tl('Reset'), '/api/people/reset', p), 'sm', `ps${p.id}`),
      p.id !== st.account.id && button(tl('Remove'), () => sure(tl('Remove {name}?', { name: p.name || p.email }), tl('They are signed out and can’t come back unless you add them again.'), tl('Remove'), '/api/people/remove', p), 'sm', `px${p.id}`))))), tl('Nobody yet. Add yourself first.'))])];
}

// ---- Settings that also exist as environment variables ----

const CHOICES: Record<string, string> = { optional: tl('Optional, each person decides'), required: tl('Required for everyone'), daily: tl('Every day'), weekly: tl('Every week'), off: tl('Never'), google: 'Google', microsoft: 'Microsoft Entra', github: 'GitHub', oidc: tl('Another OpenID Connect server'), '': tl('None') };
const HINTS: Record<string, () => string> = {
  PROTECT_CHALLENGE: () => tl('With Cloudflare Turnstile, for 12 hours or until the next ban. They still have to sign in after that. If Turnstile can’t be used, they stay kept out.'),
  PUBLIC_VIEW: () => tl('Anyone who can reach NotToday then sees who attacks, who is blocked, the honeypot and the charts, but can’t change anything. They don’t see settings, accounts, servers, log lines, your visitors, the software you run or addresses you never block. With Cloudflare Access in front, people still have to sign in there first.'),
  ALERT_EMAILS: () => tl('For example when an engine or server stops answering, or an attack starts.'),
  WEEKLY_SUMMARY: () => tl('Who attacked, what was blocked and anything unusual, on Mondays at 8:00.'),
  ACCESS_EMAILS: () => tl('Email addresses, or a whole domain such as @example.com. They get an account the first time they sign in with a provider.'),
};
type Input = { x: Setting; el: HTMLElement; get: () => string | boolean | undefined };
export function input(x: Setting): Input {
  const common = { disabled: x.locked, 'data-name': x.name };
  if (x.kind === 'choice') { const s = select(common, x.choices!.map((c) => [c, CHOICES[c] ?? c]), x.value); return { x, el: s, get: () => s.value }; }
  if (x.kind === 'switch') { const c = h('input', { ...common, type: 'checkbox', checked: x.value === 'true' }); return { x, el: c, get: () => c.checked }; }
  if (x.kind === 'secret') { const p = h('input', { ...common, type: 'password', autocomplete: 'new-password', placeholder: x.set ? tl('Saved. Type here to replace it') : '' }); return { x, el: p, get: () => p.value || undefined }; } // left empty: stays as it is
  const t = h('input', { ...common, type: x.kind === 'number' ? 'number' : 'text', min: x.min, max: x.max, autocomplete: 'off', value: x.value.replaceAll(',', ', ') });
  if (x.kind !== 'list') t.value = x.value;
  return { x, el: t, get: () => t.value };
}
export const setting = (i: Input) => h('div', { class: 'setting' }, i.x.kind === 'switch' ? h('label', { class: 'tick' }, i.el, tlog(i.x.label)) : field(tlog(i.x.label), i.el),
  !!HINTS[i.x.name] && h('p', { class: 'muted small' }, HINTS[i.x.name]()), i.x.locked && h('p', { class: 'muted small' }, tl('Set by {name} in .env, which wins. Change it there and restart.', { name: i.x.name })), i.x.unreadable && h('p', { class: 'bad small' }, tl('The saved value can’t be read with this APP_SECRET_KEY. Enter it again.')));
export const send = (inputs: Input[]) => change('/api/settings', Object.fromEntries(inputs.filter((i) => !i.x.locked && i.get() !== undefined).map((i) => [i.x.name, i.get()])));
export const group = (g: string) => st.settings.filter((x) => x.group === g);
/** A card with the settings of one group and one Save button. */
export function settingsCard(title: string, text: Kid | Kid[], xs: Setting[], ...more: Kid[]): HTMLElement {
  const inputs = xs.map(input), err = h('p', { class: 'err', role: 'alert' }), secrets = xs.filter((x) => x.kind === 'secret' && x.set && !x.locked);
  return h('form', { class: 'card form', onsubmit: async (e: Event) => { e.preventDefault(); err.textContent = ''; try { await send(inputs); toast(tl('Saved')); again(); } catch (x) { err.textContent = (x as Error).message; } } },
    h('strong', {}, title), text && h('p', { class: 'muted small' }, text), inputs.map(setting), err, h('div', { class: 'row' }, xs.some((x) => !x.locked) && h('button', { type: 'submit', class: 'primary', 'data-k': `save${title}` }, tl('Save')), more,
      secrets.length > 0 && button(tl('Remove what is saved'), () => dialog(tl('Remove the saved key or password?'), [h('p', {}, tl('What needs it stops working. This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/settings', Object.fromEntries(secrets.map((x) => [x.name, '']))).then(again) }))));
}
const again = () => dispatchEvent(new HashChangeEvent('hashchange')); // builds the page again, with the new values in its fields

function signingIn(): Kid[] {
  const all = [1, 2, 3, 4].map((n) => ({ n, xs: group(`provider${n}`) })), of = (p: (typeof all)[number], k: string) => p.xs.find((x) => x.name === `AUTH_${p.n}_${k}`)!;
  const edit = (p: (typeof all)[number]) => {
    const inputs = p.xs.map(input), rows = inputs.map(setting), type = inputs[0].el as HTMLSelectElement, issuer = rows[2], isNew = !type.value;
    if (isNew) type.value = 'google';
    type.querySelector('option[value=""]')?.remove();
    const set = () => { issuer.hidden = !['oidc', 'microsoft'].includes(type.value); }; set(); type.addEventListener('change', set);
    dialog(isNew ? tl('Add a provider') : tl('Change the provider'), [h('p', { class: 'muted small' }, tl('Register NotToday with the provider first, with this redirect address:')), h('pre', { tabindex: 0 }, `${here()}/auth/callback`), ...rows], { text: tl('Save'), cls: 'primary', ok: () => send(inputs).then(again) });
  };
  const used = all.filter((p) => of(p, 'TYPE').value), free = all.find((p) => !of(p, 'TYPE').value && !of(p, 'TYPE').locked);
  return [settingsCard(tl('Rules'), null, group('signin')),
    h('h2', {}, tl('Providers')), h('p', { class: 'muted' }, tl('Sign in with an account people already have. Whoever has an account here with the same email is let in.')), h('br'),
    used.length ? h('div', { class: 'card rows' }, used.map((p) => h('div', {}, h('div', {}, of(p, 'NAME').value || CHOICES[of(p, 'TYPE').value], h('div', { class: 'muted small' }, of(p, 'CLIENT_ID').value && of(p, 'CLIENT_SECRET').set ? CHOICES[of(p, 'TYPE').value] : tl('Not finished: it needs a client ID and secret'))),
      h('div', { class: 'row' }, button(tl('Change'), () => edit(p), 'sm'), !p.xs.some((x) => x.locked) && button(tl('Remove'), () => dialog(tl('Remove {name}?', { name: of(p, 'NAME').value || CHOICES[of(p, 'TYPE').value] }), [h('p', {}, tl('Nobody can sign in with it any more. Accounts stay.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/settings', Object.fromEntries(p.xs.map((x) => [x.name, '']))).then(again) }), 'sm'))))) : null,
    h('div', { class: 'row' }, free && button(tl('Add a provider'), () => edit(free))),
    h('h2', {}, tl('Check that a person is there')), settingsCard('Cloudflare Turnstile', tl('Keeps password-guessing programs off the sign-in page. It starts five minutes after NotToday does, so wrong keys can’t lock you out: restart to get in.'), group('turnstile'))];
}

// ---- Cloudflare tunnel ----

const TUNNEL: Record<State['tunnel']['status'], () => string> = { off: () => tl('Off'), starting: () => tl('Connecting'), connected: () => tl('Connected'), broken: () => tl('Not working') };
function tunnel(): Kid[] {
  const outside = (href: string, text: string) => h('a', { href, target: '_blank', rel: 'noreferrer' }, text);
  return [h('p', { class: 'muted' }, tl('Reach NotToday from anywhere without opening a port.')), h('br'),
    live(() => { const t = st.tunnel; return [h('div', { class: 'card ticks form' }, h('strong', { class: t.status === 'connected' ? 'ok' : t.status === 'broken' ? 'bad' : '' }, t.busy ? tl('Setting it up at Cloudflare') : TUNNEL[t.status]()),
      !!t.error && h('p', { class: 'bad small' }, tlog(t.error)), !!t.problem && h('p', { class: 'bad small' }, tlog(t.problem)),
      !!t.host && t.status === 'connected' && h('p', {}, outside(`https://${t.host}/`, t.host)),
      t.enabled && h('p', { class: 'muted small' }, !t.access ? tl('No Cloudflare Access in front: anyone can reach the sign-in page.') : t.managed ? tl('Cloudflare Access lets in: {list}', { list: t.allow.join(', ') || tl('nobody yet') }) : tl('NotToday checks that Cloudflare Access let each visitor in.')),
      h('div', { class: 'row' }, t.enabled && button(tl('Try again'), () => act('/api/tunnel/sync', {}), 'sm', 'tsync'), t.lines.length > 0 && button(tl('Log'), () => dialog(tl('Tunnel log'), [h('pre', { class: 'log', tabindex: 0 }, t.lines.join('\n'))]), 'sm', 'tlog')))]; }), h('br'),
    settingsCard(tl('Set up by NotToday'), [tl('NotToday makes the tunnel, the address and the login in front of it, and keeps them in step with People. Make a token with the permissions Cloudflare Tunnel, DNS and Access: Apps and Policies (Edit), and Access: Organizations (Read).'), ' ', outside('https://dash.cloudflare.com/profile/api-tokens', tl('Make a token'))], group('tunnel')),
    h('h2', {}, tl('Or a tunnel you made yourself')), settingsCard(tl('Tunnel from the Cloudflare dashboard'), tl('With a tunnel token here, NotToday only runs the tunnel. Send its address to http://127.0.0.1:3000 at Cloudflare. If Cloudflare Access is in front, fill in its team domain and audience tag, so NotToday checks it too.'), group('tunnel-own'))];
}

// ---- Protection of NotToday itself ----

type Protection = { on: boolean; disabled: boolean; problem: string; wall: string | null; stopped: number; last: { at: number; kind: string; address: string } | null; caught: number; passed: { at: number; address: string } | null; ask: 'ready' | 'off' | 'keys' | 'soon' };
const KINDS: Record<string, () => string> = { auth: () => tl('a wrong sign-in'), probe: () => tl('looking for weak spots'), flood: () => tl('too many requests'), attack: () => tl('a known attack') };
const ASK: Record<Protection['ask'], (p: Protection) => string> = {
  ready: (p) => (p.passed ? tl('Last showed they are a person: {address}, {time} ago', { address: p.passed.address, time: span(Date.now() - p.passed.at) }) : tl('Who is kept out can show they are a person. Nobody has since the last start.')),
  soon: () => tl('Who is kept out can show they are a person from a few minutes after the start.'),
  keys: () => tl('Who is kept out can’t show they are a person yet: fill in the Turnstile keys under Signing in.'),
  off: () => tl('Who is kept out can’t show they are a person: Turnstile is switched off by TURNSTILE_DISABLE in .env.'),
};
function protection(): Kid[] {
  const asking = () => st.settings.some((x) => x.name === 'PROTECT_CHALLENGE' && x.value === 'true');
  const state = (p: Protection) => (p.disabled ? tl('Switched off by PROTECTION_DISABLE in .env') : !p.on ? tl('No bans yet, only the limit below') : p.problem ? tl('Not working') : tl('CrowdSec is watching'));
  return [h('p', { class: 'muted' }, tl('Keeps out whoever guesses at the sign-in of NotToday itself. Home addresses, the never-block list and people who are signed in are always let through.')), h('br'),
    later<Protection>('/api/protection', (p) => [
      h('div', { class: 'card ticks form' }, h('strong', { class: !p.on || p.disabled ? '' : p.problem ? 'bad' : 'ok' }, state(p)), !p.on
        ? [!!p.problem && h('p', { class: 'bad small' }, tlog(p.problem)), h('p', { class: 'muted small' }, tl('Download the newest compose.yaml to ban addresses that keep trying: it comes with a CrowdSec engine. The Protection page of the wiki shows how.'))]
        : [!!p.problem && h('p', { class: 'bad small' }, tlog(p.problem)),
          h('p', { class: 'muted small' }, p.last ? tl('Last bad visit: {kind} from {address}, {time} ago', { kind: KINDS[p.last.kind](), address: p.last.address, time: span(Date.now() - p.last.at) }) : tl('No bad visits since the last start.')),
          h('p', { class: 'muted small' }, tl('Kept out now: {n}', { n: num(p.caught) })),
          !p.disabled && (p.wall ? h('p', { class: 'bad small' }, tl('The web firewall isn’t working: {details}', { details: tlog(p.wall) })) : h('p', { class: 'muted small' }, p.wall === null ? tl('The web firewall is starting.') : tl('The web firewall checks each request. Attacks stopped since the last start: {n}', { n: num(p.stopped) })))],
        asking() && h('p', { class: p.ask === 'keys' || p.ask === 'off' ? 'bad small' : 'muted small' }, ASK[p.ask](p)))]), h('br'),
    settingsCard(tl('Limits'), null, group('protect'))];
}

// ---- Alerts on a phone ----

function phone(): Kid[] {
  const outside = (href: string, text: string) => h('a', { href, target: '_blank', rel: 'noreferrer' }, text);
  const card = (way: string, title: string, text: Kid[]) => { const xs = group(way); return settingsCard(title, text, xs, xs.filter((x) => x.name !== 'NTFY_TOKEN').every((x) => x.set) && button(tl('Send a test'), () => api('/api/phone/test', { way }).then(() => toast(tl('Sent. Check that it arrived.')), say))); };
  return [h('p', { class: 'muted' }, tl('Get a message on your phone when something is wrong, such as an attack or an engine that has gone quiet. Fill in one of these, or more.'), ' ', tl('Everyone who can sign in here shares these.')), h('br'),
    card('ntfy', 'ntfy', [tl('The simplest: a free app, without an account. Subscribe to a topic in the app and enter its address here. Anyone who knows the topic can read it, so give it a name nobody can guess.'), ' ', outside('https://ntfy.sh/', tl('Get the app'))]), h('br'),
    card('discord', 'Discord', [tl('In your Discord server, open the channel’s settings, choose Integrations, then Webhooks, and copy the address of a new webhook.')]), h('br'),
    card('telegram', 'Telegram', [tl('Make a bot with @BotFather and send your new bot a message. The Phone alerts page of the wiki shows how to find the chat ID.')])];
}

// ---- Email ----

/** Who gets an email, and the server that sends it, are in one group in settings.ts but not on one page. */
const WHO = ['ALERT_EMAILS', 'WEEKLY_SUMMARY'];
const sendTo = (title: string, path: string) => {
  const to = h('input', { type: 'email', required: true, autofocus: true, value: st.account.email });
  dialog(title, [h('p', { class: 'muted' }, tl('It uses the saved settings, so save first.')), field(tl('Email'), to)], { text: tl('Send'), cls: 'primary', ok: () => api(path, { to: to.value }).then(() => toast(tl('Sent. Check that it arrived.'))) });
};
const SHARED = () => h('p', { class: 'muted' }, tl('Everyone who can sign in here shares these.'));
const email = (): Kid[] => [SHARED(), h('br'), settingsCard(tl('Warnings by email'), [tl('This needs a mail server.'), ' ', h('a', { href: '#settings/mail' }, tl('Set up the mail server'))], group('mail').filter((x) => WHO.includes(x.name)), button(tl('Send a summary now'), () => sendTo(tl('Send a summary now'), '/api/mail/weekly')))];
const mail = (): Kid[] => [settingsCard(tl('Mail server'), tl('For sign-in links and warnings. A password is only sent over an encrypted connection.'), group('mail').filter((x) => !WHO.includes(x.name)), button(tl('Send a test'), () => sendTo(tl('Send a test'), '/api/mail/test')))];

// ---- Backups ----

type Backup = { name: string; size: number; at: number; kind: string };
const KIND: Record<string, () => string> = { daily: () => tl('On schedule'), manual: () => tl('By hand'), 'before-restore': () => tl('Before a restore') };
const size = (n: number) => (n < 1e6 ? tl('{n} kB', { n: num(Math.ceil(n / 1000)) }) : tl('{n} MB', { n: num(Math.round(n / 1e5) / 10) }));
function backups(): Kid[] {
  const get = async (b: Backup) => {
    const r = await fetch(`./api/backups/file?name=${encodeURIComponent(b.name)}`);
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error ?? tl('Something went wrong. The container’s log says what.'));
    saveFile(b.name, await r.blob());
  };
  return [h('p', { class: 'muted' }, tl('A backup holds everything except keys, passwords and who is signed in, so nobody can get in with one. It does hold email and network addresses: keep it private.')), h('br'),
    later<{ problem: string; backups: Backup[] }>('/api/backups', (d, again) => [
      !!d.problem && h('div', { class: 'card notice bad' }, h('strong', {}, tl('The last backup failed: {details}', { details: tlog(d.problem) }))),
      h('div', { class: 'bar' }, button(tl('Back up now'), () => api('/api/backups/make', {}).then(() => { toast(tl('Backup made.')); again(); }, say), 'primary')),
      table([tl('When'), tl('Why'), tl('Size'), ''], d.backups.map((b) => h('tr', {}, h('td', {}, when(b.at)), h('td', { 'data-l': tl('Why') }, KIND[b.kind]()), h('td', { 'data-l': tl('Size') }, size(b.size)), h('td', { class: 'act' }, h('div', {},
        button(tl('Download'), () => get(b).catch(say), 'sm'),
        button(tl('Restore'), () => dialog(tl('Go back to {date}?', { date: when(b.at) }), [h('p', {}, tl('Everything changed since then is replaced. Saved keys and the passwords of people who are still here stay. Everyone is signed out. A backup of how it is now is made first.'))], { text: tl('Restore'), cls: 'danger', ok: () => api('/api/backups/restore', { name: b.name }).then(() => location.reload()) }), 'sm'),
        button(tl('Remove'), () => dialog(tl('Remove this backup?'), [h('p', {}, tl('This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => api('/api/backups/remove', { name: b.name }).then(again) }), 'sm'))))), tl('No backups yet.'))]),
    h('h2', {}, tl('Schedule')), settingsCard(tl('When and how many'), null, group('backup'))];
}

// ---- Env file ----

type EnvRow = { name: string; value: string; secret: boolean; status: 'same' | 'differs' | 'app' | 'env' };
const STATUS: Record<EnvRow['status'], () => string> = { same: () => tl('Same in .env and the app'), differs: () => tl('Different in the app, .env wins'), app: () => tl('Saved in the app only'), env: () => tl('In .env only') };
function envFile(): Kid[] {
  return [h('p', { class: 'muted' }, tl('Everything NotToday runs with now, as a .env file. Use it to move to another server, or to keep the settings with your compose file.')), h('br'),
    later<{ allowed: boolean; on: boolean; rows: EnvRow[] }>('/api/env', (d, again) => [
      h('div', { class: 'card ticks form' }, h('strong', {}, tl('Download with every secret in it')), h('p', { class: 'muted small' }, !d.allowed ? tl('Locked by ALLOW_ENV_EXPORT in .env.') : tl('Off until you allow it, and off again after one download. You need to have signed in within the last 5 minutes. APP_SECRET_KEY is not in the file.')),
        d.allowed && h('div', { class: 'row' }, d.on ? [button(tl('Download nottoday.env'), () => api<{ text: string }>('/api/env/file', {}).then((r) => { saveFile('nottoday.env', new Blob([r.text], { type: 'text/plain' })); again(); }, say), 'primary'), button(tl('Switch off'), () => api('/api/env/allow', { on: false }).then(again, say))]
          : button(tl('Allow one download'), () => api('/api/env/allow', { on: true }).then(again, say)))), h('br'),
      table([tl('Variable'), tl('Value'), tl('Where it is set')], d.rows.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.name), h('td', { class: r.secret ? 'muted' : 'mono', 'data-l': tl('Value') }, r.secret ? tl('Set, not shown') : r.value || tl('Empty')), h('td', { class: r.status === 'differs' ? 'bad' : '', 'data-l': tl('Where it is set') }, STATUS[r.status]()))), tl('Nothing is set yet.'))])];
}

// ---- The page and its tabs ----

type Tab = { name: () => string; title: () => string; page: () => Kid[] };
const TABS: Record<string, Tab> = {
  account: { name: () => tl('Your account'), title: () => (st.account.email ? tl('Signed in as {email}', { email: st.account.email }) : tl('Your account')), page: account },
  general: { name: () => tl('General'), title: () => tl('How NotToday works'), page: general }, tunnel: { name: () => tl('Cloudflare tunnel'), title: () => tl('Reach NotToday from anywhere'), page: tunnel },
  look: { name: () => tl('Look and language'), title: () => tl('How NotToday looks for you'), page: look },
  people: { name: () => tl('People'), title: () => (st.people.length === 1 ? tl('1 person can sign in') : tl('{n} people can sign in', { n: num(st.people.length) })), page: people }, signin: { name: () => tl('Signing in'), title: () => tl('How people sign in'), page: signingIn },
  protection: { name: () => tl('Protection'), title: () => tl('What protects NotToday itself'), page: protection }, never: { name: () => tl('Never block'), title: () => tl('Who is never blocked'), page: () => [] }, honeypot: { name: () => tl('Honeypot'), title: () => tl('Your honeypot, and who visits it'), page: honeypotSettings },
  phone: { name: () => tl('Phone alerts'), title: () => tl('Get a message when something is wrong'), page: phone }, email: { name: () => tl('Email'), title: () => tl('Who gets an email when something is wrong'), page: email }, mail: { name: () => tl('Mail server'), title: () => tl('For sign-in links and warnings'), page: mail },
  backups: { name: () => tl('Backups'), title: () => tl('What to go back to when something breaks'), page: backups }, env: { name: () => tl('Env file'), title: () => tl('Everything NotToday runs with, as a .env file'), page: envFile },
};
/** Your own settings first, then those of the server. */
const GROUPS: { name: () => string; tabs: string[]; own?: boolean }[] = [
  { name: () => tl('Account'), tabs: ['account'], own: true }, { name: () => tl('Look and language'), tabs: ['look'], own: true }, { name: () => tl('Notifications'), tabs: ['phone', 'email'], own: true },
  { name: () => tl('General'), tabs: ['general', 'tunnel', 'mail'] }, { name: () => tl('People'), tabs: ['people', 'signin'] }, { name: () => tl('Blocking'), tabs: ['protection', 'never', 'honeypot'] }, { name: () => tl('Data'), tabs: ['backups', 'env'] }];
/** `never` is the Never block part: it shares its lists with the Servers page. */
export function settingsPage(never: () => Kid[]): Kid[] {
  const id = tabOf(TABS, location.hash), in_ = GROUPS.find((g) => g.tabs.includes(id))!;
  return [head(TABS[id].title(), tl('Version {version}', { version: st.version })), h('div', { class: 'withside' },
    h('div', { class: 'sides' }, ([[tl('User settings'), true], [tl('Server settings'), false]] as const).map(([name, own]) => h('nav', { class: 'tabs side', 'aria-label': name }, h('strong', {}, name), GROUPS.filter((g) => !!g.own === own).map((g) => h('a', { href: `#settings/${g.tabs[0]}`, 'aria-current': g === in_ && 'true' }, g.name()))))),
    h('div', { class: 'pane' }, in_.tabs.length > 1 && h('nav', { class: 'tabs parts sub', 'aria-label': in_.name() }, in_.tabs.map((k) => h('a', { href: `#settings/${k}`, 'aria-current': k === id && 'page' }, TABS[k].name()))), id === 'never' ? never() : TABS[id].page()))];
}
