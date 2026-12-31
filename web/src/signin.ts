// The sign-in page: first step, second step, and choosing a password from an invitation link.
import { tl } from '../../lib/i18n.ts';
import { canPasskey, usePasskey } from './passkey.ts';
import { api, button, field, h, logo, type Kid } from './ui.ts';

type Offer = { signedIn?: boolean; person?: string; configured: boolean; email: boolean; passkeys: boolean; view: boolean; providers: { n: number; name: string }[]; turnstile: string };
type Next = { ticket?: string; passkey?: boolean; code?: boolean };
declare global { interface Window { turnstile?: { render(el: HTMLElement, o: Record<string, unknown>): string; getResponse(id: string): string | undefined; reset(id: string): void } } }

/** Cloudflare's check in a box of its own. `done` runs each time someone passes it. */
function turnstile(sitekey: string, done?: () => void) {
  const box = h('div', { class: 'human' });
  let widget: string | undefined;
  const show = () => { if (box.isConnected && !widget) widget = window.turnstile?.render(box, { sitekey, theme: document.documentElement.dataset.theme ?? 'auto', size: 'flexible', callback: done }); };
  return {
    box, answer: () => widget && window.turnstile?.getResponse(widget), reset: () => { if (widget) window.turnstile?.reset(widget); },
    /** Once the box is on the page. */
    start: (failed?: () => void) => { if (window.turnstile) show(); else document.head.append(h('script', { src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit', onload: show, onerror: failed })); },
  };
}

/** Shows the page, and runs `done` once someone is signed in. */
export async function signIn(done: () => Promise<void>, message = ''): Promise<void> {
  const [, kind, value] = /^#(second|error|invite)=(.*)$/.exec(location.hash) ?? [];
  if (kind) history.replaceState(null, '', location.pathname); // one-time codes don't stay in the address bar
  for (const d of document.querySelectorAll('dialog')) d.close();
  document.title = 'NotToday';
  const err = h('p', { class: 'err', role: 'alert' });
  const page = (...kids: Kid[]) => { document.body.replaceChildren(h('main', { class: 'signin card' }, h('h1', { class: 'brand' }, logo(), 'NotToday'), ...kids)); document.querySelector<HTMLElement>('.signin [autofocus]')?.focus(); };
  /** A form that says what went wrong under its fields. */
  const form = (kids: Kid[], text: string, send: () => Promise<Next>) => h('form', { onsubmit: async (e: Event) => {
    e.preventDefault();
    const b = (e.target as HTMLFormElement).querySelector<HTMLButtonElement>('[type=submit]')!;
    b.disabled = true; err.textContent = '';
    try { await go(await send()); } catch (x) { err.textContent = (x as Error).message; } finally { b.disabled = false; }
  } }, kids, err, h('button', { type: 'submit', class: 'primary' }, text));
  const go = async (n: Next): Promise<void> => { if (n.ticket) second(n); else await done(); };
  const withPasskey = (text: string, ticket?: string) => button(text, () => usePasskey(ticket).then(done, (e: Error) => { err.textContent = e.message; }));

  function second(n: Next): void {
    const code = h('input', { name: 'code', autocomplete: 'one-time-code', required: true, autofocus: true, maxlength: 20 });
    err.textContent = '';
    page(h('p', { class: 'muted' }, tl('One more step to show it’s you.')),
      n.code ? form([field(tl('Code from your authenticator app, or a recovery code'), code)], tl('Continue'), () => api<Next>('/api/login/code', { ticket: n.ticket, code: code.value })) : err,
      !!n.passkey && withPasskey(tl('Use a passkey'), n.ticket), button(tl('Start again'), () => signIn(done)));
  }

  if (kind === 'second') { const [ticket, can] = value.split('.'); return second({ ticket, code: can?.[0] === '1', passkey: can?.[1] === '1' }); }
  if (kind === 'invite') {
    const pw = h('input', { type: 'password', name: 'password', autocomplete: 'new-password', required: true, minlength: 12, maxlength: 256, autofocus: true });
    return page(h('p', { class: 'muted' }, tl('Choose a password for your account.')), form([field(tl('New password, 12 characters or more'), pw)], tl('Save and sign in'), () => api<Next>('/api/login/invite', { invite: value, password: pw.value })), button(tl('Sign in another way'), () => signIn(done)));
  }

  let o: Offer;
  try { o = await api<Offer>('/api/signin'); } catch (e) { return page(h('p', { class: 'err', role: 'alert' }, (e as Error).message)); }
  if (o.signedIn) return done(); // Cloudflare Access vouched for them
  if (o.person) { // their address is banned, but they may show they are a person
    const check = turnstile(o.person, async () => { err.textContent = ''; try { await api('/api/person', { turnstile: check.answer() }); await signIn(done); } catch (e) { err.textContent = (e as Error).message; check.reset(); } });
    page(h('p', {}, tl('Your address is blocked, because of what was tried from it. Show that you are a person to go on.')), check.box, err);
    return check.start(() => { err.textContent = tl('Cloudflare’s check can’t be loaded. Allow challenges.cloudflare.com in your browser, or try again later.'); });
  }
  if (kind === 'error') err.textContent = decodeURIComponent(value);
  else if (!o.configured) err.textContent = message;
  const email = h('input', { type: 'text', inputmode: 'email', name: 'username', autocomplete: 'username webauthn', autofocus: true, placeholder: tl('Empty for the password from .env') });
  const pw = h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true, autofocus: !o.email });
  const check = o.turnstile ? turnstile(o.turnstile) : null;
  page(form([o.email && field(tl('Email'), email), field(tl('Password'), pw), check?.box], tl('Sign in'), async () => {
    try { return await api<Next>('/api/login', { email: o.email ? email.value : '', password: pw.value, turnstile: check?.answer() }); } catch (e) { check?.reset(); pw.select(); throw e; }
  }), (o.passkeys && canPasskey() || o.providers.length > 0) && h('div', { class: 'or muted small' }, tl('or')),
    o.passkeys && canPasskey() && withPasskey(tl('Sign in with a passkey')),
    ...o.providers.map((p) => button(tl('Continue with {name}', { name: p.name }), () => { location.href = `./auth/start?p=${p.n}`; })),
    o.view && button(tl('Look around without signing in'), done));
  check?.start();
}
