// Protects NotTonight itself: a limit on requests, a log of bad visits for CrowdSec or fail2ban to read, and keeping out who they ban.
import { appendFileSync, copyFileSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { contains, formatNet, isPrivate, type Net, parseNet } from '../lib/net.ts';
import { activeBans, neverNets, UserError } from './bans.ts';
import type { Engine } from './engines.ts';
import { envBool, type Settings } from './settings.ts';

/** The engine that compose.crowdsec.yaml adds. */
export const OWN = 'nottonight';
export type Kind = 'auth' | 'probe' | 'flood';
const PROBE = /^\/(\.(env|git|aws|ssh|svn|ht)|wp-|wordpress|xmlrpc|phpmyadmin|pma|cgi-bin|vendor\/|actuator|boaform|server-status)|\.(php|asp|aspx|jsp|cgi|bak|sql)$/i;
export const isProbe = (path: string) => PROBE.test(path);
const MIN = 60_000;

export function createProtect(db: DatabaseSync, settings: Settings, engines: Engine[], dir = settings.env.PROTECTION_DIR || '/protection', from = new URL('../docker/protect/', import.meta.url).pathname) {
  const { env } = settings, asked = (env.PROTECTION ?? '').trim().toLowerCase(), known = asked === 'crowdsec' || asked === 'fail2ban', disabled = envBool(env.PROTECTION_DISABLE);
  const mode = known ? asked : 'off', log = join(dir, 'auth.log'), bans = join(dir, 'bans');
  let broken = asked && !known && asked !== 'off' ? tx('PROTECTION in .env should be crowdsec or fail2ban.') : '', last: { at: number; kind: Kind; address: string } | null = null;
  if (mode !== 'off') try {
    for (const d of ['config', 'bans', 'unban']) mkdirSync(join(dir, d), { recursive: true });
    for (const f of readdirSync(join(from, mode))) copyFileSync(join(from, mode, f), join(dir, 'config', f));
    appendFileSync(log, '', { mode: 0o644 }); // it has to exist before anything can read it
  } catch (e) { broken = tx('The shared folder {dir} can’t be used: {details}', { dir, details: (e as Error).message }); console.log(broken); }

  /** Home addresses and the never-block list are never counted or kept out. */
  const exempt = (me: Net | null) => !me || isPrivate(me) || neverNets(db).some((n) => contains(n, me));
  function event(me: Net | null, kind: Kind): void {
    if (mode === 'off' || exempt(me)) return;
    last = { at: Date.now(), kind, address: formatNet(me!) };
    try {
      if (statSync(log, { throwIfNoEntry: false })!?.size >= 4 * 1024 * 1024) renameSync(log, `${log}.1`);
      appendFileSync(log, `${Math.floor(Date.now() / 1000)} nottonight_${kind} ${last.address}\n`, { mode: 0o644 });
      if (known) broken = '';
    } catch (e) { broken = tx('The shared folder {dir} can’t be used: {details}', { dir, details: (e as Error).message }); }
  }
  /** When fail2ban's ban on this address ends, or 0. */
  const until = (name: string): number => { try { const at = Number(readFileSync(join(bans, name), 'utf8').split(' ')[0]) * 1000; return at > Date.now() ? at : 0; } catch { return 0; } };

  let read = 0, blocked: Net[] = [];
  function banned(me: Net): boolean {
    if (mode === 'fail2ban' && until(formatNet(me))) return true;
    const all = settings.on('PROTECT_ALL');
    if (mode !== 'crowdsec' && !all) return false;
    if (Date.now() - read > 2000) { read = Date.now(); blocked = activeBans(db).filter((b) => all || b.sources.includes(OWN)).map((b) => parseNet(b.value)!); }
    return blocked.some((n) => contains(n, me));
  }

  const hits = new Map<string, { n: number; at: number }>();
  /** Counts a request. Over the limit it is refused, and three times over is reported as a flood, once a minute. */
  function limited(me: Net | null): boolean {
    const max = settings.num('RATE_LIMIT');
    if (disabled || !max || !me || isPrivate(me)) return false;
    const key = formatNet(me);
    let h = hits.get(key);
    if (!h || Date.now() - h.at >= MIN) { hits.delete(key); if (hits.size >= 10_000) hits.delete(hits.keys().next().value!); hits.set(key, h = { n: 0, at: Date.now() }); }
    h.n++;
    if (h.n === max * 3 + 1) event(me, 'flood');
    return h.n > max && !exempt(me);
  }

  const alive = () => { try { return Date.now() - statSync(join(dir, 'alive')).mtimeMs < MIN; } catch { return false; } };
  return {
    event, limited,
    /** Whether to keep this visitor out. Someone who is signed in is let through, so nobody locks themselves out while working. */
    keepOut: (me: Net | null, signedIn: () => boolean): boolean => !disabled && !!me && !isPrivate(me) && banned(me) && !exempt(me) && !signedIn(),
    /** What is wrong with it, or nothing. */
    problem: (): string => broken || (mode === 'fail2ban' && !disabled && !alive() ? tx('fail2ban isn’t running, so nobody who guesses passwords is kept out.') : ''),
    view() {
      const e = engines.find((x) => x.id === OWN);
      const held = mode !== 'fail2ban' ? [] : (() => { try { return readdirSync(bans).filter((f) => parseNet(f)).map((address) => ({ address, until: until(address) })).filter((b) => b.until); } catch { return []; } })();
      return { mode, disabled, problem: broken || (mode === 'fail2ban' && !alive() ? tx('fail2ban isn’t running, so nobody who guesses passwords is kept out.') : mode === 'crowdsec' ? e ? e.error : tx('Its engine is missing. Start NotTonight with compose.crowdsec.yaml.') : ''),
        last, bans: held, caught: mode === 'crowdsec' ? activeBans(db).filter((b) => b.sources.includes(OWN)).length : held.length, reading: e?.reading ?? null };
    },
    /** Lifts a ban made by fail2ban, which is told as well. */
    lift(target: unknown): void {
      const net = parseNet(String(target ?? ''));
      if (!net || mode !== 'fail2ban') throw new UserError(tx('That ban no longer exists.'), 404);
      const name = formatNet(net);
      writeFileSync(join(dir, 'unban', name), '');
      rmSync(join(bans, name), { force: true });
    },
  };
}
export type Protect = ReturnType<typeof createProtect>;
