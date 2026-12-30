// Signed tokens from sign-in providers and Cloudflare Access: checked against the keys the issuer publishes.
import { createPublicKey, type KeyObject, verify } from 'node:crypto';

const json = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;
const HASH: Record<string, string> = { RS256: 'sha256', RS384: 'sha384', RS512: 'sha512', ES256: 'sha256', ES384: 'sha384' };

/** Checks tokens and remembers each issuer's keys. Gives the token's claims, or throws. */
export function tokenChecker(doFetch: typeof fetch = fetch, now = Date.now) {
  const sets = new Map<string, { keys: Map<string, KeyObject>; at: number }>();
  async function keyFor(url: string, kid: string): Promise<KeyObject | undefined> {
    let s = sets.get(url);
    // Issuers change their keys: read them again after an hour, or sooner (once a minute at most) for one not seen yet.
    if (!s || now() - s.at > 3_600_000 || (!s.keys.has(kid) && now() - s.at > 60_000)) {
      const r = await doFetch(url, { signal: AbortSignal.timeout(10_000) }), keys = new Map<string, KeyObject>();
      for (const k of ((await r.json()) as { keys?: Record<string, unknown>[] }).keys ?? []) try { if (k.use !== 'enc') keys.set(String(k.kid ?? ''), createPublicKey({ key: k, format: 'jwk' })); } catch { /* a kind of key Node can't read */ }
      sets.set(url, s = { keys, at: now() });
    }
    return s.keys.get(kid);
  }
  return async (token: string, want: { keys: string; issuer: string; audience: string }): Promise<Record<string, unknown>> => {
    const [h, p, sig] = token.length < 16_384 ? token.split('.') : [];
    if (!h || !p || !sig) throw new Error('not a token');
    const head = json(h), claims = json(p), alg = String(head.alg), key = Object.hasOwn(HASH, alg) && await keyFor(want.keys, String(head.kid ?? ''));
    if (!key || key.asymmetricKeyType !== (alg.startsWith('RS') ? 'rsa' : 'ec')) throw new Error('unknown key');
    if (!verify(HASH[alg], Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url'))) throw new Error('bad signature');
    const t = now() / 1000, aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (claims.iss !== want.issuer || !aud.includes(want.audience) || !(Number(claims.exp) > t - 30) || Number(claims.nbf ?? 0) > t + 60) throw new Error('not meant for this app, or too old');
    return claims;
  };
}
export type TokenChecker = ReturnType<typeof tokenChecker>;
