// Protects NotTonight itself: a limit on requests, a log of bad visits for CrowdSec to read, its web firewall, and keeping out who it bans.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, copyFileSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync } from 'node:fs';
import type { IncomingHttpHeaders } from 'node:http';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { contains, formatNet, isPrivate, type Net, parseNet } from '../lib/net.ts';
import { visitorKey } from './accounts.ts';
import { activeBans, neverNets } from './bans.ts';
import { type Engine, explain, OWN } from './engines.ts';
import { envBool, type Settings } from './settings.ts';

export type Kind = 'auth' | 'probe' | 'flood' | 'attack';
const PROBE = /^\/(\.(env|git|aws|ssh|svn|ht)|wp-|wordpress|xmlrpc|phpmyadmin|pma|cgi-bin|vendor\/|actuator|boaform|server-status)|\.(php|asp|aspx|jsp|cgi|bak|sql)$/i;
export const isProbe = (path: string) => PROBE.test(path);
const MIN = 60_000, PASS = 12 * 60 * MIN;
/** Never shown to the web firewall, because it keeps what it stops: who is signed in, and what a connection needs. The first ones are secrets, the others can't be sent on. */
const UNSENT = /^(cookie|authorization|proxy-authorization|cf-access-jwt-assertion|host|connection|keep-alive|proxy-connection|transfer-encoding|te|trailer|upgrade|expect|content-length|x-crowdsec-.*)$/;

export function createProtect(db: DatabaseSync, settings: Settings, engines: Engine[], dir = settings.env.PROTECTION_DIR || '/protection', from = new URL('../docker/protect/', import.meta.url).pathname, firewall = 'http://crowdsec:7422/') {
  const { env } = settings, asked = (env.PROTECTION ?? '').trim().toLowerCase(), on = asked === 'crowdsec', disabled = envBool(env.PROTECTION_DISABLE);
  const log = join(dir, 'auth.log');
  let broken = asked && !on && asked !== 'off' ? tx('PROTECTION in .env can only be crowdsec.') : '', last: { at: number; kind: Kind; address: string } | null = null;
  let wall: string | null = null, wallDown = 0, stopped = 0; // what is wrong with the web firewall, null before the first check
  if (on) try {
    mkdirSync(join(dir, 'config'), { recursive: true });
    for (const f of readdirSync(from)) if (f !== 'test.sh') copyFileSync(join(from, f), join(dir, 'config', f));
    appendFileSync(log, '', { mode: 0o644 }); // it has to exist before anything can read it
  } catch (e) { broken = tx('The shared folder {dir} can’t be used: {details}', { dir, details: (e as Error).message }); console.log(broken); }

  /** Home addresses and the never-block list are never counted or kept out. */
  const exempt = (me: Net | null) => !me || isPrivate(me) || neverNets(db).some((n) => contains(n, me));
  function event(me: Net | null, kind: Exclude<Kind, 'attack'>): void {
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

  /** Asks CrowdSec's web firewall about one request: whether to stop it. The address in `ip` is the visitor's. */
  async function asks(ip: string, method: string, uri: string, headers: IncomingHttpHeaders): Promise<boolean> {
    const key = readFileSync(join(dir, 'bouncer'), 'utf8').trim(), agent = headers['user-agent'] ?? '';
    const sent = Object.entries(headers).filter(([k, v]) => v !== undefined && !UNSENT.test(k)).map(([k, v]) => [k, String(v)] as [string, string]);
    const r = await fetch(firewall, { redirect: 'error', signal: AbortSignal.timeout(2000), headers: [...sent, ['x-crowdsec-appsec-api-key', key], ['x-crowdsec-appsec-ip', ip], ['x-crowdsec-appsec-verb', method], ['x-crowdsec-appsec-uri', uri], ['x-crowdsec-appsec-host', headers.host ?? ''], ['x-crowdsec-appsec-user-agent', agent], ['x-crowdsec-appsec-http-version', '11']] });
    await r.body?.cancel();
    if (r.status !== 200 && r.status !== 403) throw new Error(tx('The engine answered with an error ({status}).', { status: r.status }));
    return r.status === 403;
  }

  return {
    event, limited, pass,
    /** Whether the web firewall stops this request. Only its address and headers are sent: a body here holds a password. Whatever goes wrong, the visitor gets through. */
    async attack(me: Net | null, req: { method?: string; headers: IncomingHttpHeaders }, uri: string, signedIn: () => boolean): Promise<boolean> {
      if (!on || disabled || wall !== '' || exempt(me) || signedIn()) return false;
      try {
        if (!await asks(formatNet(me!), req.method ?? 'GET', uri, req.headers)) return false;
      } catch { return false; } // the check every minute says what is wrong
      stopped++;
      last = { at: Date.now(), kind: 'attack', address: formatNet(me!) };
      return true;
    },
    /** Asks the web firewall about a harmless request, every minute. It is only used while that works. */
    async check(): Promise<void> {
      if (!on || disabled) return;
      const before = wall;
      try { await asks('127.0.0.1', 'GET', '/', {}); wall = ''; } catch (e) { wall = (e as NodeJS.ErrnoException).code === 'ENOENT' ? tx('CrowdSec hasn’t started yet.') : explain(e, 2); }
      if (!wall) wallDown = 0; else wallDown ||= Date.now();
      if (wall !== before) console.log(wall ? `The web firewall isn't used: ${wall}` : 'The web firewall checks each request');
    },
    /** Lax, not Strict: it has to come along when a sign-in provider sends someone back. */
    passCookie: (value: string, path: string, secure: boolean) => `nt_person=${value}; Path=${path}/; HttpOnly; SameSite=Lax; Max-Age=${PASS / 1000}${secure ? '; Secure' : ''}`,
    /** Whether to keep this visitor out. Someone who is signed in is let through, so nobody locks themselves out while working. */
    keepOut(me: Net | null, cookies: string | undefined, signedIn: () => boolean): boolean {
      const since = !disabled && me && !isPrivate(me) ? banned(me) : null;
      return since !== null && !exempt(me) && !(settings.on('PROTECT_CHALLENGE') && hasPass(me!, since, cookies)) && !signedIn();
    },
    /** What is wrong with the shared folder or the web firewall, or nothing. The engine has a warning of its own. */
    problem: () => broken || (wall && Date.now() - wallDown > 10 * MIN && !engines.find((x) => x.id === OWN)?.error ? tx('NotTonight’s web firewall isn’t working: {details}', { details: wall }) : ''),
    view() {
      const e = engines.find((x) => x.id === OWN);
      return { on, disabled, passed, problem: broken || (on && e ? e.error : ''), wall, stopped, last, caught: activeBans(db).filter((b) => b.sources.includes(OWN)).length };
    },
  };
}
export type Protect = ReturnType<typeof createProtect>;
