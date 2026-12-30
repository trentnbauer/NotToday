// Cloudflare Turnstile on the sign-in page: a check that a person is there, before a password is even looked at.
import { tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';
import { envBool, type Settings } from './settings.ts';

export function createTurnstile(settings: Settings, doFetch: typeof fetch = fetch, started = Date.now()) {
  const { env } = settings, wait = Number(env.TURNSTILE_DELAY_SECONDS || 300) * 1000;
  /** The site key when the check is on. It stays off for the first five minutes after a start, as a way in when the keys are wrong. */
  const siteKey = () => (envBool(env.TURNSTILE_DISABLE) || Date.now() - started < wait || !settings.get('TURNSTILE_SECRET_KEY') ? '' : settings.get('TURNSTILE_SITE_KEY'));
  return {
    siteKey,
    async check(answer: unknown, ip: string): Promise<void> {
      if (!siteKey()) return;
      let out: { success?: boolean; 'error-codes'?: string[] };
      try {
        const r = await doFetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret: settings.get('TURNSTILE_SECRET_KEY'), response: String(answer ?? '').slice(0, 2048), remoteip: ip }), signal: AbortSignal.timeout(5000) });
        out = await r.json() as typeof out;
      } catch { console.log('Turnstile can’t be reached, so this sign-in goes on without it.'); return; } // not being able to ask never locks anyone out
      if (out.success) return;
      const wrong = out['error-codes'] ?? [];
      if (wrong.some((x) => /secret/.test(x))) console.log(`Turnstile refuses the secret key (${wrong.join(', ')}). Restart to get in without the check, or set TURNSTILE_DISABLE=true.`);
      throw new UserError(tx('The check that you are a person didn’t pass. Try again.'), 403);
    },
  };
}
