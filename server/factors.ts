// Second steps: authenticator codes (RFC 6238) and passkeys (WebAuthn).
import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** A new secret, in the letters an authenticator app takes. */
export const newSecret = () => [...randomBytes(32)].map((b) => B32[b & 31]).join('');
function decode(secret: string): Buffer {
  const bits = [...secret].map((c) => B32.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((x) => parseInt(x, 2)));
}
export function codeAt(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', decode(secret)).update(msg).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
export const stepNow = (now = Date.now()) => Math.floor(now / 30_000);
/** The step a code belongs to, one either side of now because clocks drift. A code used before (`last`) doesn't count again. */
export function codeStep(secret: string, code: string, last = 0, now = Date.now()): number | null {
  const given = Buffer.from(code.replace(/\s/g, ''));
  return [0, -1, 1].map((d) => stepNow(now) + d).find((s) => s > last && given.length === 6 && timingSafeEqual(Buffer.from(codeAt(secret, s)), given)) ?? null;
}

type Client = { type: string; challenge: string; origin: string };
export type Site = { host: string; id: string }; // host with its port, and without
const b64 = (v: unknown) => Buffer.from(typeof v === 'string' ? v : '', 'base64url');
/** What both kinds of answer have in common: the right question, asked by this site, with the person checked (fingerprint, face or PIN). */
function common(a: Record<string, unknown>, type: string, site: Site, asked: (challenge: string) => boolean): { data: Buffer; client: Buffer } {
  const client = b64(a.clientDataJSON), data = b64(a.authenticatorData), c = JSON.parse(client.toString('utf8')) as Client;
  if (c.type !== type || new URL(c.origin).host !== site.host || !asked(c.challenge)) throw new Error('wrong site or question');
  if (data.length < 37 || !data.subarray(0, 32).equals(createHash('sha256').update(site.id).digest()) || (data[32] & 5) !== 5) throw new Error('not checked by the device');
  return { data, client };
}
/** A new passkey's public key, taken as the browser hands it over: no maker's certificate is asked for, so there is nothing more to check. */
export function newPasskey(a: Record<string, unknown>, site: Site, asked: (challenge: string) => boolean): { id: string; key: string } {
  const { data } = common(a, 'webauthn.create', site, asked), id = b64(a.id);
  if (!(data[32] & 64) || !id.length || !data.subarray(55, 55 + data.readUInt16BE(53)).equals(id)) throw new Error('no key in it');
  const key = createPublicKey({ key: b64(a.publicKey), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'rsa' && key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('unknown kind of key');
  return { id: id.toString('base64url'), key: b64(a.publicKey).toString('base64') };
}
/** Whether the answer is signed by this passkey. Gives its new counter. */
export function checkPasskey(a: Record<string, unknown>, pk: { key: string; counter: number }, site: Site, asked: (challenge: string) => boolean): number {
  const { data, client } = common(a, 'webauthn.get', site, asked), counter = data.readUInt32BE(33);
  if (!verify('sha256', Buffer.concat([data, createHash('sha256').update(client).digest()]), createPublicKey({ key: Buffer.from(pk.key, 'base64'), format: 'der', type: 'spki' }), b64(a.signature))) throw new Error('bad signature');
  if ((counter || pk.counter) && counter <= pk.counter) throw new Error('used before'); // a copied key would fall behind
  return counter;
}
