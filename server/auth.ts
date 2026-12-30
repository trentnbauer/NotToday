import { createHash, randomBytes } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { isPrivate, type Net, parseNet } from '../lib/net.ts';

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
export const newKey = () => `nt_${randomBytes(24).toString('base64url')}`;

/** The visitor's address. Behind a proxy it is the last public address in X-Forwarded-For: the ones before it can be made up. */
export function visitor(req: IncomingMessage, trustProxy: boolean): Net | null {
  const chain = [...(trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',') : []), req.socket.remoteAddress ?? ''].map((x) => parseNet(x)).filter((x) => x !== null);
  return chain.findLast((x) => !isPrivate(x)) ?? (trustProxy ? chain.at(-2) : undefined) ?? chain.at(-1) ?? null;
}
