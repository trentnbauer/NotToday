// The Settings page: general, your account, people, and signing in.
import { locale, tl, tlog } from '../../lib/i18n.ts';
import { canPasskey, newPasskey } from './passkey.ts';
import { qr } from './qr.ts';
import { act, api, button, change, dialog, field, h, head, type Kid, live, load, redraw, select, type Setting, span, st, type State, table, toast } from './ui.ts';

export const themePicker = () => { const s = select({ class: 'sm', 'aria-label': tl('Theme'), onchange: () => { window.theme.set(s.value); for (const o of document.querySelectorAll<HTMLSelectElement>('[data-theme-pick]')) o.value = s.value; }, 'data-theme-pick': true }, [['system', tl('System theme')], ['light', tl('Light')], ['dark', tl('Dark')]], window.theme.get()); return s; };
export function showKey(title: string, text: string, value: string): void {
  dialog(title, [h('p', { class: 'muted' }, text), h('pre', { tabindex: 0 }, value)]);
}
const when = (at: number) => new Date(at).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' });
const signOut = async () => { const { next } = await api<{ next?: string }>('/api/logout', {}).catch(() => ({ next: undefined })); if (next) location.href = next; else location.reload(); };

// ---- General ----

function general(): Kid[] {
  const add = () => {
    const n = h('input', { required: true, maxlength: 60, autofocus: true, autocomplete: 'off' }), scope = select({}, [['read', tl('See bans')], ['write', tl('See bans, block and unblock')]], 'read');
    dialog(tl('Add a key'), [field(tl('Name'), n), field(tl('What it can do'), scope)], { text: tl('Add'), cls: 'primary', ok: async () => { const { key } = await change<{ key: string }>('/api/keys/add', { name: n.value, scope: scope.value }); showKey(tl('Key for {name}', { name: n.value.trim() }), tl('Copy it now, it is shown only once.'), key); } });
  };
  const remove = (k: State['keys'][number]) => dialog(tl('Remove the key {name}?', { name: k.name }), [h('p', {}, tl('Whatever uses it stops working. This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/keys/remove', { id: k.id }) });
  return [h('label', {}, tl('Theme'), ' ', themePicker()),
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
  const a = st.account, say = (e: Error) => toast(e.message);
  return [h('h2', {}, tl('Second step')), h('p', { class: 'muted' }, tl('Something only you have, asked for after your password.')),
    h('div', { class: 'card rows' },
      h('div', {}, h('div', {}, tl('Authenticator app'), h('div', { class: 'muted small' }, a.totp ? tl('On. Recovery codes left: {n}', { n: a.codes }) : tl('Off'))), a.totp ? button(tl('Turn off'), () => dialog(tl('Turn off the authenticator app?'), [h('p', {}, tl('Your recovery codes stop working too.'))], { text: tl('Turn off'), cls: 'danger', ok: () => change('/api/me/totp/off', {}) }), 'sm', 'totp') : button(tl('Add'), () => addTotp().catch(say), 'sm', 'totp')),
      a.passkeys.map((p) => h('div', {}, h('div', {}, tl('Passkey: {name}', { name: p.name }), h('div', { class: 'muted small' }, tl('Added {date}', { date: when(p.at) }))), button(tl('Remove'), () => dialog(tl('Remove the passkey {name}?', { name: p.name }), [h('p', {}, tl('You can’t sign in with it any more. Delete it on your device as well.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/me/passkeys/remove', { id: p.id }) }), 'sm', p.id))),
      h('div', {}, h('div', {}, tl('Add a passkey'), !canPasskey() && h('div', { class: 'muted small' }, tl('Only when NotTonight is opened over https.'))), h('button', { type: 'button', class: 'sm', disabled: !canPasskey(), onclick: addPasskey }, tl('Add'))))];
};
function account(): Kid[] {
  const password = () => {
    const pw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12, maxlength: 256, autofocus: true });
    dialog(tl('Choose a new password'), [h('input', { type: 'text', autocomplete: 'username', value: st.account.email, hidden: true }), field(tl('New password, 12 characters or more'), pw), h('p', { class: 'muted small' }, tl('Your other browsers are signed out.'))], { text: tl('Save'), cls: 'primary', ok: () => change('/api/me/password', { password: pw.value }).then(() => toast(tl('Saved'))) });
  };
  return [live(() => {
    const a = st.account;
    return [a.open ? h('div', { class: 'card notice bad' }, h('strong', {}, tl('AUTH_DISABLE is true in .env, so anyone who can reach NotTonight can use it.'))) : null,
      !a.id && !a.open && h('div', { class: 'card notice' }, h('div', {}, h('strong', {}, tl('You are signed in without an account of your own')), h('p', { class: 'muted small' }, tl('Add yourself under People. Then you can use a second step, and leave APP_PASSWORD empty.')))),
      !!a.id && h('p', {}, tl('Signed in as {email}', { email: a.email })),
      !!a.id && h('div', { class: 'row' }, button(a.password ? tl('Change password') : tl('Set a password'), password, '', 'pw')),
      ...(a.id ? factors() : []),
      h('h2', {}, tl('Where you are signed in')), table([tl('Since'), tl('How'), tl('Where'), ''], a.sessions.map((s) => h('tr', {}, h('td', {}, when(s.at)), h('td', { 'data-l': tl('How') }, tlog(s.how)), h('td', { title: s.agent }, h('span', { class: 'mono' }, s.ip), h('div', { class: 'muted small' }, browser(s.agent))),
        h('td', { class: 'act' }, h('div', {}, s.here ? h('span', { class: 'muted small' }, tl('This browser')) : button(tl('Sign out'), () => act('/api/me/sessions/end', { id: s.id }), 'sm', s.id))))), tl('Nowhere: signing in is switched off.')),
      !a.open && h('div', { class: 'row' }, button(tl('Sign out'), signOut, '', 'out'))];
  })];
}
/** "Firefox on Windows", from what the browser sends. */
const browser = (a: string) => { const b = /(Edg|OPR|Firefox|Chrome|Safari)\//.exec(a)?.[1], os = /Windows|Android|iPhone|iPad|Mac OS X|Linux/.exec(a)?.[0]; return [({ Edg: 'Edge', OPR: 'Opera' } as Record<string, string>)[b ?? ''] ?? b, os].filter(Boolean).join(', ') || a.slice(0, 40); };
/** The whole page for someone who has to add a second step before anything else. */
export const ownPage = (): Kid[] => [h('h1', {}, tl('Add a second step')), h('p', { class: 'muted' }, tl('NotTonight asks everyone for one. Add it to go on.')), live(() => (st.account.mustEnrol ? factors() : [h('div', { class: 'row' }, button(tl('Go on'), () => location.reload(), 'primary'))])), h('div', { class: 'row' }, button(tl('Sign out'), signOut))];

// ---- People ----

type Person = State['people'][number];
const link = (r: { email: string; invite: string }) => showKey(tl('Sign-in link for {email}', { email: r.email }), tl('Send them this link. It lets them choose a password, works once and for 7 days, and is shown only now. They don’t need it if they sign in with a provider that knows this email.'), `${location.origin}/#invite=${r.invite}`);
function people(): Kid[] {
  const edit = (p?: Person) => {
    const email = h('input', { type: 'email', required: true, autofocus: true, autocomplete: 'off', value: p?.email }), name = h('input', { maxlength: 60, autocomplete: 'off', value: p?.name });
    dialog(p ? tl('Change {name}', { name: p.name || p.email }) : tl('Add someone'), [!p && h('p', { class: 'muted' }, tl('Everyone here can see and change everything, so only add people you trust with that.')), field(tl('Email'), email), field(tl('Name (optional)'), name)], { text: p ? tl('Save') : tl('Add'), cls: 'primary', ok: async () => { const r = await change<{ email: string; invite: string }>(p ? '/api/people/change' : '/api/people/add', { id: p?.id, email: email.value, name: name.value }); if (!p) link(r); } });
  };
  const sure = (title: string, text: string, ok: string, path: string, p: Person) => dialog(title, [h('p', {}, text)], { text: ok, cls: 'danger', ok: () => change(path, { id: p.id }) });
  return [h('div', { class: 'bar' }, button(tl('Add someone'), () => edit(), 'primary')), live(() => [table([tl('Who'), tl('Signs in with'), tl('Last seen'), ''], st.people.map((p) => h('tr', {},
    h('td', {}, p.name || p.email, !!p.name && h('div', { class: 'muted small' }, p.email)),
    h('td', { 'data-l': tl('Signs in with') }, p.invited ? tl('Invited') : p.password ? tl('Password') : tl('Provider or passkey'), p.second ? h('div', { class: 'ok small' }, tl('Second step on')) : null),
    h('td', { 'data-l': tl('Last seen') }, p.seen ? tl('{time} ago', { time: span(st.now - p.seen) }) : tl('Never')),
    h('td', { class: 'act' }, h('div', {}, button(tl('Change'), () => edit(p), 'sm', `pc${p.id}`), button(tl('New link'), () => change<{ email: string; invite: string }>('/api/people/invite', { id: p.id }).then(link, (e: Error) => toast(e.message)), 'sm', `pi${p.id}`),
      p.second && button(tl('Reset second step'), () => sure(tl('Reset the second step of {name}?', { name: p.name || p.email }), tl('Their authenticator app and passkeys stop working and they are signed out. Make sure it is really them who asked.'), tl('Reset'), '/api/people/reset', p), 'sm', `ps${p.id}`),
      p.id !== st.account.id && button(tl('Remove'), () => sure(tl('Remove {name}?', { name: p.name || p.email }), tl('They are signed out and can’t come back unless you add them again.'), tl('Remove'), '/api/people/remove', p), 'sm', `px${p.id}`))))), tl('Nobody yet. Add yourself first.'))])];
}

// ---- Settings that also exist as environment variables ----

const CHOICES: Record<string, string> = { optional: tl('Optional, each person decides'), required: tl('Required for everyone'), google: 'Google', microsoft: 'Microsoft Entra', github: 'GitHub', oidc: tl('Another OpenID Connect server'), '': tl('None') };
const HINTS: Record<string, () => string> = {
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
    h('strong', {}, title), text && h('p', { class: 'muted small' }, text), inputs.map(setting), err, h('div', { class: 'row' }, xs.some((x) => !x.locked) && h('button', { type: 'submit', class: 'primary' }, tl('Save')), more,
      secrets.length > 0 && button(tl('Remove the saved key'), () => dialog(tl('Remove the saved key?'), [h('p', {}, tl('What needs it stops working. This can’t be undone.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/settings', Object.fromEntries(secrets.map((x) => [x.name, '']))).then(again) }))));
}
const again = () => dispatchEvent(new HashChangeEvent('hashchange')); // builds the page again, with the new values in its fields

function signingIn(): Kid[] {
  const all = [1, 2, 3, 4].map((n) => ({ n, xs: group(`provider${n}`) })), of = (p: (typeof all)[number], k: string) => p.xs.find((x) => x.name === `AUTH_${p.n}_${k}`)!;
  const edit = (p: (typeof all)[number]) => {
    const inputs = p.xs.map(input), rows = inputs.map(setting), type = inputs[0].el as HTMLSelectElement, issuer = rows[2], isNew = !type.value;
    if (isNew) type.value = 'google';
    type.querySelector('option[value=""]')?.remove();
    const set = () => { issuer.hidden = !['oidc', 'microsoft'].includes(type.value); }; set(); type.addEventListener('change', set);
    dialog(isNew ? tl('Add a provider') : tl('Change the provider'), [h('p', { class: 'muted small' }, tl('Register NotTonight with the provider first, with this redirect address:')), h('pre', { tabindex: 0 }, `${location.origin}/auth/callback`), ...rows], { text: tl('Save'), cls: 'primary', ok: () => send(inputs).then(again) });
  };
  const used = all.filter((p) => of(p, 'TYPE').value), free = all.find((p) => !of(p, 'TYPE').value && !of(p, 'TYPE').locked);
  return [settingsCard(tl('Rules'), null, group('signin')),
    h('h2', {}, tl('Providers')), h('p', { class: 'muted' }, tl('Sign in with an account people already have. Whoever has an account here with the same email is let in.')), h('br'),
    used.length ? h('div', { class: 'card rows' }, used.map((p) => h('div', {}, h('div', {}, of(p, 'NAME').value || CHOICES[of(p, 'TYPE').value], h('div', { class: 'muted small' }, of(p, 'CLIENT_ID').value && of(p, 'CLIENT_SECRET').set ? CHOICES[of(p, 'TYPE').value] : tl('Not finished: it needs a client ID and secret'))),
      h('div', { class: 'row' }, button(tl('Change'), () => edit(p), 'sm'), !p.xs.some((x) => x.locked) && button(tl('Remove'), () => dialog(tl('Remove {name}?', { name: of(p, 'NAME').value || CHOICES[of(p, 'TYPE').value] }), [h('p', {}, tl('Nobody can sign in with it any more. Accounts stay.'))], { text: tl('Remove'), cls: 'danger', ok: () => change('/api/settings', Object.fromEntries(p.xs.map((x) => [x.name, '']))).then(again) }), 'sm'))))) : null,
    h('div', { class: 'row' }, free && button(tl('Add a provider'), () => edit(free))),
    h('h2', {}, tl('Check that a person is there')), settingsCard('Cloudflare Turnstile', tl('Keeps password-guessing programs off the sign-in page. It starts five minutes after NotTonight does, so wrong keys can’t lock you out: restart to get in.'), group('turnstile'))];
}

// ---- Cloudflare tunnel ----

const TUNNEL: Record<State['tunnel']['status'], () => string> = { off: () => tl('Off'), starting: () => tl('Connecting'), connected: () => tl('Connected'), broken: () => tl('Not working') };
function tunnel(): Kid[] {
  const outside = (href: string, text: string) => h('a', { href, target: '_blank', rel: 'noreferrer' }, text);
  return [h('p', { class: 'muted' }, tl('Reach NotTonight from anywhere without opening a port.')), h('br'),
    live(() => { const t = st.tunnel; return [h('div', { class: 'card ticks' }, h('strong', { class: t.status === 'connected' ? 'ok' : t.status === 'broken' ? 'bad' : '' }, t.busy ? tl('Setting it up at Cloudflare') : TUNNEL[t.status]()),
      !!t.error && h('p', { class: 'bad small' }, tlog(t.error)), !!t.problem && h('p', { class: 'bad small' }, tlog(t.problem)),
      !!t.host && t.status === 'connected' && h('p', {}, outside(`https://${t.host}/`, t.host)),
      t.enabled && h('p', { class: 'muted small' }, !t.access ? tl('No Cloudflare Access in front: anyone can reach the sign-in page.') : t.managed ? tl('Cloudflare Access lets in: {list}', { list: t.allow.join(', ') || tl('nobody yet') }) : tl('NotTonight checks that Cloudflare Access let each visitor in.')),
      h('div', { class: 'row' }, t.enabled && button(tl('Try again'), () => act('/api/tunnel/sync', {}), 'sm', 'tsync'), t.lines.length > 0 && button(tl('Log'), () => dialog(tl('Tunnel log'), [h('pre', { class: 'log', tabindex: 0 }, t.lines.join('\n'))]), 'sm', 'tlog')))]; }), h('br'),
    settingsCard(tl('Set up by NotTonight'), [tl('NotTonight makes the tunnel, the address and the login in front of it, and keeps them in step with People. Make a token with the permissions Cloudflare Tunnel, DNS and Access: Apps and Policies (Edit), and Access: Organizations (Read).'), ' ', outside('https://dash.cloudflare.com/profile/api-tokens', tl('Make a token'))], group('tunnel')),
    h('h2', {}, tl('Or a tunnel you made yourself')), settingsCard(tl('Tunnel from the Cloudflare dashboard'), tl('With a tunnel token here, NotTonight only runs the tunnel. Send its address to http://127.0.0.1:3000 at Cloudflare. If Cloudflare Access is in front, fill in its team domain and audience tag, so NotTonight checks it too.'), group('tunnel-own'))];
}

// ---- The page and its tabs ----

const TABS: Record<string, { name: () => string; page: () => Kid[] }> = { general: { name: () => tl('General'), page: general }, account: { name: () => tl('Your account'), page: account }, people: { name: () => tl('People'), page: people }, signin: { name: () => tl('Signing in'), page: signingIn }, tunnel: { name: () => tl('Cloudflare tunnel'), page: tunnel } };
export function settingsPage(): Kid[] {
  const hash = location.hash.split('/')[1] ?? '', id = hash in TABS ? hash : 'general';
  return [head(tl('Settings'), tl('Version {version}', { version: st.version })), h('div', { class: 'tabs', role: 'navigation', 'aria-label': tl('Settings') }, Object.entries(TABS).map(([k, t]) => h('a', { href: `#settings/${k}`, 'aria-current': k === id && 'page' }, t.name()))), ...TABS[id].page()];
}
