// Protects NotTonight itself: a limit on requests, a log of bad visits for CrowdSec to read, and keeping out who it bans.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, copyFileSync, mkdirSync, readdirSync, renameSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { contains, formatNet, isPrivate, type Net, parseNet } from '../lib/net.ts';
import { visitorKey } from './accounts.ts';
import { activeBans, neverNets } from './bans.ts';
import { type Engine, OWN } from './engines.ts';
import { envBool, type Settings } from './settings.ts';

export type Kind = 'auth' | 'probe' | 'flood';
const PROBE = /^\/(\.(env|git|aws|ssh|svn|ht)|wp-|wordpress|xmlrpc|phpmyadmin|pma|cgi-bin|vendor\/|actuator|boaform|server-status)|\.(php|asp|aspx|jsp|cgi|bak|sql)$/i;
export const isProbe = (path: string) => PROBE.test(path);
const MIN = 60_000, PASS = 12 * 60 * MIN;

export function createProtect(db: DatabaseSync, settings: Settings, engines: Engine[], dir = settings.env.PROTECTION_DIR || '/protection', from = new URL('../docker/protect/', import.meta.url).pathname) {
  const { env } = settings, asked = (env.PROTECTION ?? '').trim().toLowerCase(), on = asked === 'crowdsec', disabled = envBool(env.PROTECTION_DISABLE);
  const log = join(dir, 'auth.log');
  let broken = asked && !on && asked !== 'off' ? tx('PROTECTION in .env can only be crowdsec.') : '', last: { at: number; kind: Kind; address: string } | null = null;
  if (on) try {
    mkdirSync(join(dir, 'config'), { recursive: true });
    for (const f of readdirSync(from)) if (f !== 'test.sh') copyFileSync(join(from, f), join(dir, 'config', f));
    appendFileSync(log, '', { mode: 0o644 }); // it has to exist before anything can read it
  } catch (e) { broken = tx('The shared folder {dir} can’t be used: {details}', { dir, details: (e as Error).message }); console.log(broken); }

  /** Home addresses and the never-block list are never counted or kept out. */
  const exempt = (me: Net | null) => !me || isPrivate(me) || neverNets(db).some((n) => contains(n, me));
  function event(me: Net | null, kind: Kind): void {
    if (!on || exempt(me)) return;
    last = { at: Date.now(), kind, address: formatNet(me!) };
    try {
      if (statSync(log, { throwIfNoEntry: false })!?.size >= 4 * 1024 * 1024) renameSync(log, `${log}.1`);
      appendFileSync(log, `${Math.floor(Date.now() / 1000)} nottonight_${kind} ${last.address}\n`, { mode: 0o644 });
      broken = '';
    } catch (e) { broken = tx('The shared folder {dir} can’t be used: {details}', { dir, details: (e as Error).message }); }
  }
  let read = 0, blocked: { net: Net; since: number }[] = [];
  /** When the newest ban on this visitor began, or null. */
  function banned(me: Net): number | null {
    const all = settings.on('PROTECT_ALL');
    if (!on && !all) return null;
    if (Date.now() - read > 2000) { read = Date.now(); blocked = activeBans(db).filter((b) => all || b.sources.includes(OWN)).map((b) => ({ net: parseNet(b.value)!, since: b.since })); }
    return blocked.reduce<number | null>((at, b) => (contains(b.net, me) ? Math.max(at ?? 0, b.since) : at), null);
  }

  // Someone who is banned but showed they are a person carries proof of it, for this address and only until a newer ban. A restart asks again.
  const secret = randomBytes(32), sign = (at: string, me: Net) => createHmac('sha256', secret).update(`${at} ${visitorKey(me)}`).digest('base64url');
  let passed: { at: number; address: string } | null = null;
  function pass(me: Net): string {
    const at = Date.now();
    passed = { at, address: formatNet(me) };
    return `${at}.${sign(String(at), me)}`;
  }
  function hasPass(me: Net, since: number, cookies = ''): boolean {
    const [, at, mark] = /(?:^|; )nt_person=(\d{13})\.([\w-]{43})(?:;|$)/.exec(cookies) ?? [];
    return !!at && Number(at) > since && Date.now() - Number(at) < PASS && timingSafeEqual(Buffer.from(mark), Buffer.from(sign(at, me)));
  }

  const hits = new Map<string, { n: number; at: number }>();
  /** Counts a request. Over the limit it is refused, and three times over is reported as a flood, once a minute. */
  function limited(me: Net | null): boolean {
    const max = settings.num('RATE_LIMIT');
    if (disabled || !max || !me || isPrivate(me)) return false;
    const key = visitorKey(me);
    let h = hits.get(key);
    if (!h || Date.now() - h.at >= MIN) { hits.delete(key); if (hits.size >= 10_000) hits.delete(hits.keys().next().value!); hits.set(key, h = { n: 0, at: Date.now() }); }
    h.n++;
    if (h.n === max * 3 + 1) event(me, 'flood');
    return h.n > max && !exempt(me);
  }

  return {
    event, limited, pass,
    /** Lax, not Strict: it has to come along when a sign-in provider sends someone back. */
    passCookie: (value: string, path: string, secure: boolean) => `nt_person=${value}; Path=${path}/; HttpOnly; SameSite=Lax; Max-Age=${PASS / 1000}${secure ? '; Secure' : ''}`,
    /** Whether to keep this visitor out. Someone who is signed in is let through, so nobody locks themselves out while working. */
    keepOut(me: Net | null, cookies: string | undefined, signedIn: () => boolean): boolean {
      const since = !disabled && me && !isPrivate(me) ? banned(me) : null;
      return since !== null && !exempt(me) && !(settings.on('PROTECT_CHALLENGE') && hasPass(me!, since, cookies)) && !signedIn();
    },
    /** What is wrong with the shared folder, or nothing. The engine has a warning of its own. */
    problem: () => broken,
    view() {
      const e = engines.find((x) => x.id === OWN);
      return { on, disabled, passed, problem: broken || (on && e ? e.error : ''), last, caught: activeBans(db).filter((b) => b.sources.includes(OWN)).length };
    },
  };
}
export type Protect = ReturnType<typeof createProtect>;
