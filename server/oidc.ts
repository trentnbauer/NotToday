// Signing in with Google, Microsoft, GitHub or any OpenID Connect server: the code flow with PKCE, state and nonce.
import { createHash, randomBytes } from 'node:crypto';
import { tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';
import { tokenChecker } from './jwt.ts';
import { PROVIDERS, type Settings } from './settings.ts';

type Provider = { n: number; type: string; name: string; issuer: string; id: string; secret: string };
const NAMES: Record<string, string> = { google: 'Google', microsoft: 'Microsoft', github: 'GitHub', oidc: 'SSO' };
const rand = () => randomBytes(32).toString('base64url');
const TEN = 10 * 60_000;

export function providers(settings: Settings): Provider[] {
  return PROVIDERS.flatMap((n) => {
    const get = (k: string) => settings.get(`AUTH_${n}_${k}`), type = get('TYPE'), issuer = type === 'google' ? 'https://accounts.google.com' : get('ISSUER');
    if (!type || !get('CLIENT_ID') || !get('CLIENT_SECRET') || (type !== 'github' && !issuer)) return [];
    return [{ n, type, name: get('NAME') || NAMES[type], issuer, id: get('CLIENT_ID'), secret: get('CLIENT_SECRET') }];
  });
}

export function createOidc(settings: Settings, doFetch: typeof fetch = fetch) {
  const check = tokenChecker(doFetch);
  const pending = new Map<string, { p: Provider; verifier: string; nonce: string; redirect: string; at: number }>();
  async function ask<T>(url: string, what: string, init: RequestInit = {}): Promise<T> {
    let r: Response, body: Record<string, unknown>;
    try { r = await doFetch(url, { ...init, signal: AbortSignal.timeout(10_000) }); body = await r.json() as Record<string, unknown>; } catch { throw new UserError(tx('The sign-in provider can’t be reached ({step}).', { step: what }), 502); }
    if (!r.ok || body.error) throw new UserError(tx('The sign-in provider refused ({step}): {details}', { step: what, details: String(body.error_description ?? body.error ?? r.status).slice(0, 200) }), 502);
    return body as T;
  }
  type Found = { issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string };
  const discover = async (p: Provider): Promise<Found> => {
    // Anyone can make a Microsoft account that claims any email address, so only one organisation's own directory is trusted to say who someone is.
    if (p.type === 'microsoft' && /\/(common|organizations|consumers)(\/|$)/.test(p.issuer)) throw new UserError(tx('Microsoft needs your own directory (tenant) in the issuer address, not “common”.'));
    const base = p.issuer.replace(/\/+$/, ''), d = await ask<Found>(`${base}/.well-known/openid-configuration`, 'discovery');
    if (d.issuer?.replace(/\/+$/, '') !== base) throw new UserError(tx('That issuer says its address is {address}. Use that one.', { address: String(d.issuer).slice(0, 200) }));
    return d;
  };
  return {
    list: () => providers(settings).map(({ n, name }) => ({ n, name })),
    /** Where to send the browser, and the state its cookie has to bring back. */
    async start(n: number, origin: string): Promise<{ url: string; state: string }> {
      const p = providers(settings).find((x) => x.n === n);
      if (!p) throw new UserError(tx('That way of signing in is not set up.'), 404);
      const auth = p.type === 'github' ? 'https://github.com/login/oauth/authorize' : (await discover(p)).authorization_endpoint;
      const state = rand(), verifier = rand(), nonce = rand(), redirect = `${origin}/auth/callback`, now = Date.now();
      for (const [k, v] of pending) if (now - v.at > TEN) pending.delete(k);
      if (pending.size > 1000) pending.delete(pending.keys().next().value!);
      pending.set(state, { p, verifier, nonce, redirect, at: now });
      const u = new URL(auth);
      for (const [k, v] of Object.entries({ response_type: 'code', client_id: p.id, redirect_uri: redirect, state, scope: p.type === 'github' ? 'user:email' : 'openid email profile', code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', ...(p.type === 'github' ? {} : { nonce }) })) u.searchParams.set(k, v);
      return { url: u.href, state };
    },
    /** Who came back: an email address the provider vouches for. */
    async finish(query: URLSearchParams, cookie: string): Promise<{ email: string; name: string; how: string }> {
      const state = query.get('state') ?? '', go = pending.get(state);
      pending.delete(state);
      if (!go || state !== cookie || Date.now() - go.at > TEN) throw new UserError(tx('That sign-in took too long, or started in another browser. Try again.'), 403);
      if (query.get('error')) throw new UserError(tx('The sign-in provider refused ({step}): {details}', { step: 'sign-in', details: String(query.get('error_description') ?? query.get('error')).slice(0, 200) }), 403);
      const { p } = go, d = p.type === 'github' ? null : await discover(p);
      const got = await ask<{ access_token?: string; id_token?: string }>(d?.token_endpoint ?? 'https://github.com/login/oauth/access_token', 'token', {
        method: 'POST', headers: { accept: 'application/json' }, body: new URLSearchParams({ grant_type: 'authorization_code', code: query.get('code') ?? '', redirect_uri: go.redirect, client_id: p.id, client_secret: p.secret, code_verifier: go.verifier }),
      });
      if (!d) {
        const headers = { authorization: `Bearer ${got.access_token}`, accept: 'application/json', 'user-agent': 'nottonight' };
        const [me, mails] = await Promise.all([ask<{ login: string; name?: string }>('https://api.github.com/user', 'profile', { headers }), ask<{ email: string; primary: boolean; verified: boolean }[]>('https://api.github.com/user/emails', 'emails', { headers })]);
        const mail = mails.find((m) => m.primary && m.verified);
        if (!mail) throw new UserError(tx('That account has no verified email address.'), 403);
        return { email: mail.email.toLowerCase(), name: me.name || me.login, how: p.name };
      }
      let c: Record<string, unknown>;
      try { c = await check(got.id_token ?? '', { keys: d.jwks_uri, issuer: d.issuer, audience: p.id }); if (c.nonce !== go.nonce) throw new Error('wrong nonce'); } catch (e) {
        console.log(`Sign-in with ${p.name} failed: ${(e as Error).message}`);
        throw new UserError(tx('The sign-in provider’s answer didn’t check out. Try again.'), 403);
      }
      if (typeof c.email !== 'string' || c.email_verified === false || c.email_verified === 'false') throw new UserError(tx('That account has no verified email address.'), 403);
      return { email: c.email.toLowerCase(), name: String(c.name || c.preferred_username || c.email.split('@')[0]).slice(0, 60), how: p.name };
    },
  };
}
