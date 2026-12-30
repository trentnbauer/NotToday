import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import type { IncomingMessage } from 'node:http';
import { join } from 'node:path';
import { isPrivate, type Net, parseNet } from '../lib/net.ts';

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
export const newKey = () => `nt_${randomBytes(24).toString('base64url')}`;
const same = (a: Buffer, b: Buffer) => a.length === b.length && timingSafeEqual(a, b);

/** APP_SECRET_KEY, else a random key made on first start and kept in the data folder. */
export function secretKey(env: NodeJS.ProcessEnv, dataDir: string): string {
  if (env.APP_SECRET_KEY) {
    if (env.APP_SECRET_KEY.length < 32) throw new Error('APP_SECRET_KEY needs at least 32 characters. Generate one with: openssl rand -hex 32');
    return env.APP_SECRET_KEY;
  }
  const file = join(dataDir, 'secret.key');
  if (!existsSync(file)) {
    writeFileSync(file, randomBytes(32).toString('hex'), { mode: 0o600 });
    console.log('APP_SECRET_KEY is empty, so a random key was made in the data folder. Setting it in .env is safer.');
  }
  return readFileSync(file, 'utf8');
}

/** The visitor's address. Behind a proxy it is the last public address in X-Forwarded-For: the ones before it can be made up. */
export function visitor(req: IncomingMessage, trustProxy: boolean): Net | null {
  const chain = [...(trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',') : []), req.socket.remoteAddress ?? ''].map((x) => parseNet(x)).filter((x) => x !== null);
  return chain.findLast((x) => !isPrivate(x)) ?? (trustProxy ? chain.at(-2) : undefined) ?? chain.at(-1) ?? null;
}

const WEEK = 7 * 24 * 3_600_000;
/** One password from the environment. Sessions are signed with it, so changing it signs everyone out. */
export function auth(password: string, secret: string) {
  const configured = password.length >= 12;
  const slow = (p: string) => scryptSync(p, secret, 32); // slow on purpose, against guessing
  const known = slow(password);
  const sign = (exp: string) => createHmac('sha256', known).update(`session:${exp}`).digest();
  const fails = new Map<string, { n: number; until: number }>();
  return {
    configured,
    /** A session token, or what went wrong. */
    login(given: unknown, from: string): { token: string } | 'wrong' | 'wait' {
      const now = Date.now(), f = fails.get(from);
      if (f && f.until > now && f.n >= 10) return 'wait';
      if (configured && typeof given === 'string' && same(slow(given), known)) {
        fails.delete(from);
        const exp = String(now + WEEK);
        return { token: `${exp}.${sign(exp).toString('hex')}` };
      }
      if (fails.size > 10_000) fails.clear();
      fails.set(from, { n: f && f.until > now ? f.n + 1 : 1, until: now + 15 * 60_000 });
      return 'wrong';
    },
    valid(req: IncomingMessage): boolean {
      const [exp, sig] = (/(?:^|; )nt_session=([^;]*)/.exec(req.headers.cookie ?? '')?.[1] ?? '').split('.');
      return configured && !!sig && Number(exp) > Date.now() && same(Buffer.from(sig, 'hex'), sign(exp));
    },
    cookie: (token: string, secure: boolean) => `nt_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${token ? WEEK / 1000 : 0}${secure ? '; Secure' : ''}`,
  };
}
