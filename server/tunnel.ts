// The Cloudflare tunnel: keeps Cloudflare in step with the settings and the accounts, runs cloudflared, and checks who Cloudflare Access let in.
import { type ChildProcess, spawn } from 'node:child_process';
import type { IncomingMessage } from 'node:http';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { type Net, parseNet } from '../lib/net.ts';
import { log } from './bans.ts';
import { cloudflare, type Made, PUBLIC_PATHS, setUp } from './cloudflare.ts';
import { tokenChecker } from './jwt.ts';
import { basePath, envBool, type Settings } from './settings.ts';

/** Runs cloudflared, and starts it again when it stops: after 5 seconds, then longer each time, up to 5 minutes. */
export function runner(bin = process.env.CLOUDFLARED || 'cloudflared', first = 5000) {
  let child: ChildProcess | null = null, token = '', timer: NodeJS.Timeout | undefined, wait = first;
  const st = { status: 'off' as 'off' | 'starting' | 'connected' | 'broken', since: 0, error: '', lines: [] as string[] };
  const add = (line: string) => { st.lines.push(line.replaceAll(token || '\0', '…')); if (st.lines.length > 100) st.lines.shift(); };
  const set = (status: typeof st.status, error = '') => { if (status !== st.status) console.log(`Cloudflare tunnel: ${error || status}`); Object.assign(st, { status, error, since: Date.now() }); };
  function start(t: string): void {
    if (t === token && (child || timer)) return;
    stop();
    token = t;
    if (t) run();
  }
  function run(): void {
    timer = undefined;
    set('starting');
    const me = child = spawn(bin, ['tunnel', '--no-autoupdate', 'run'], { env: { PATH: process.env.PATH, HOME: '/tmp', TUNNEL_TOKEN: token }, stdio: ['ignore', 'ignore', 'pipe'] });
    let rest = '';
    const links = new Set<string>(); // cloudflared keeps four connections
    me.stderr!.setEncoding('utf8').on('data', (d: string) => {
      const lines = (rest + d).split('\n');
      rest = lines.pop()!.slice(-4000);
      for (const l of lines) {
        add(l);
        if (child !== me) continue;
        const nr = /connIndex=(\d+)/.exec(l)?.[1] ?? '';
        if (/Registered tunnel connection/.test(l)) { links.add(nr); wait = first; if (st.status !== 'connected') set('connected'); }
        if (/Unregistered tunnel connection|Connection terminated/.test(l)) { links.delete(nr); if (!links.size && st.status === 'connected') set('starting'); }
      }
    });
    let over = false;
    const ended = (why: string) => {
      if (child !== me || over) return;
      over = true; child = null;
      set('broken', why);
      timer = setTimeout(run, wait);
      wait = Math.min(wait * 2, 300_000);
    };
    me.on('error', (e: NodeJS.ErrnoException) => ended(e.code === 'ENOENT' ? tx('cloudflared is not installed here. The Docker image has it.') : e.message));
    me.on('exit', (code) => ended(tx('cloudflared stopped (code {code}) and is started again shortly.', { code: String(code) })));
  }
  function stop(): void {
    clearTimeout(timer); timer = undefined; wait = first; token = '';
    const c = child; child = null;
    if (c) c.kill('SIGTERM');
    if (st.status !== 'off') set('off');
  }
  return { start, stop, state: st };
}

export function createTunnel(db: DatabaseSync, settings: Settings, { doFetch = fetch, run = runner(), service = `http://127.0.0.1:${settings.env.PORT || 3000}` }: { doFetch?: typeof fetch; run?: ReturnType<typeof runner>; service?: string } = {}) {
  const { vault, get, on } = settings, check = tokenChecker(doFetch);
  const read = (): Made => JSON.parse((db.prepare("SELECT value FROM settings WHERE name = 'state:tunnel'").get() as { value: string } | undefined)?.value ?? '{}') as Made;
  const write = (m: Made): void => { db.prepare("INSERT OR REPLACE INTO settings VALUES ('state:tunnel', ?)").run(JSON.stringify(m)); };
  const enabled = () => on('TUNNEL_ENABLED') && !envBool(settings.env.TUNNEL_DISABLE);
  const emails = () => (db.prepare('SELECT email FROM users').all() as { email: string }[]).map((x) => x.email);
  const managed = () => !get('TUNNEL_TOKEN'); // else the tunnel was made by hand at Cloudflare, and only runs here
  const allow = () => [...new Set([...emails(), ...settings.list('ACCESS_EMAILS')])].sort();
  /** Whether Cloudflare Access has to vouch for everyone who comes through the tunnel, and how to check that it did. */
  const access = (): { team: string; aud: string } | null => {
    if (managed()) return on('TUNNEL_ACCESS') ? { team: read().team ?? '', aud: read().aud ?? '' } : null;
    return get('ACCESS_TEAM_DOMAIN') || get('ACCESS_AUD') ? { team: get('ACCESS_TEAM_DOMAIN'), aud: get('ACCESS_AUD') } : null;
  };
  /** A visit that came through the tunnel: from this machine, where only cloudflared adds this header. The published port is never seen as this machine. */
  const through = (req: IncomingMessage): Net | null => {
    const ip = req.headers['cf-connecting-ip'];
    return enabled() && typeof ip === 'string' && /^(::ffff:)?127\.|^::1$/.test(req.socket.remoteAddress ?? '') ? parseNet(ip) : null;
  };

  let problem = '', done = '', retry = 0, queue: Promise<void> = Promise.resolve(), busy = 0;
  const wanted = () => ({ account: get('CLOUDFLARE_ACCOUNT_ID'), name: get('TUNNEL_NAME'), host: get('APP_HOSTNAME').toLowerCase(), service, base: basePath(settings.env.BASE_URL), access: on('TUNNEL_ACCESS'), allow: on('TUNNEL_ACCESS') ? allow() : [] });
  async function once(force: boolean): Promise<void> {
    if (!enabled()) { run.stop(); problem = ''; done = ''; return; }
    if (!managed()) { problem = ''; run.start(get('TUNNEL_TOKEN')); return; }
    const want = wanted(), token = get('CLOUDFLARE_API_TOKEN'), print = JSON.stringify([want, token]);
    if (!want.account || !want.host || !token) { problem = tx('Fill in the API token, the account ID and the address first.'); run.stop(); return; }
    if (print === done || (!force && Date.now() < retry)) return;
    try {
      const key = await setUp(cloudflare(token, doFetch), want, read(), write);
      vault.set('tunnel:run', key);
      done = print; problem = ''; retry = 0;
      log(db, want.host, tx('Cloudflare tunnel set up'));
    } catch (e) {
      problem = (e as Error).message; retry = Date.now() + 5 * 60_000;
      console.log(`Cloudflare tunnel: ${problem}`);
    }
    // A tunnel that worked before keeps running while something new can't be set up: Access still guards it as it was.
    const key = vault.get('tunnel:run');
    if (key && read().host) run.start(key); else run.stop();
  }
  /** Brings Cloudflare in step with the settings and accounts. One at a time, and never throws. */
  const sync = (force = true): Promise<void> => { busy++; return queue = queue.then(() => once(force)).catch((e) => { problem = String((e as Error).message); console.error(e); }).finally(() => { busy--; }); };

  return {
    enabled, through, access, sync, stop: run.stop,
    /** The person Cloudflare Access let in, checked by its signature. Null when nobody checks out. */
    async who(req: IncomingMessage): Promise<{ email: string; at: number } | null> {
      const a = access(), token = req.headers['cf-access-jwt-assertion'];
      if (!a?.team || !a.aud || typeof token !== 'string') return null;
      try {
        const c = await check(token, { keys: `https://${a.team}/cdn-cgi/access/certs`, issuer: `https://${a.team}`, audience: a.aud });
        return typeof c.email === 'string' && c.email ? { email: c.email.toLowerCase(), at: Number(c.iat) * 1000 || 0 } : null;
      } catch (e) { console.log(`Cloudflare Access: a visit was refused (${(e as Error).message})`); return null; }
    },
    isPublic: (path: string) => path === '/healthz' || PUBLIC_PATHS.some((p) => path.startsWith(`${p}/`)),
    view: () => ({ ...run.state, enabled: enabled(), managed: managed(), problem, busy: busy > 0, host: managed() ? read().host ?? '' : get('APP_HOSTNAME'), access: !!access(), allow: allow() }),
  };
}
export type Tunnel = ReturnType<typeof createTunnel>;
