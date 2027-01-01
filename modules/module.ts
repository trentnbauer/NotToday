// What every blocker that isn't the Linux one shares: asking NotToday for the list, reporting back, and lifting everything when it should.
// A blocker only says how its own firewall takes a list. See the wiki's Writing a blocker page.
import { writeFileSync } from 'node:fs';
import { Agent } from 'node:http';
import { connect } from 'node:tls';
import { tx } from '../lib/i18n.ts';
import { isPrivate, parseNet, tooBroad } from '../lib/net.ts';

export type Result = {
  /** How many entries are in place now. */
  applied: number;
  /** Visits stopped since the last call (in test mode: that would have been). Leave it out when the firewall can't tell. */
  stopped?: number;
  /** Something the person has to know or fix, in English, written with tx(). */
  problem?: string;
  /** How many of the countries are in place now. */
  countries?: number;
};
/** Whole countries to block, by their two-letter codes, and the addresses that are let through anyway. For a service that knows itself where an address is. */
export type Countries = { codes: string[]; keep: string[] };
export type Blocker = {
  /** Makes the firewall match the list. Called every 10 seconds, so it does nothing when nothing changed. In test mode (live = false) nobody may be blocked.
   * `challenge`: visitors get a check that they are a person instead of a block. Only a service that shows web pages can do that; the others are never asked to. */
  sync(entries: string[], live: boolean, challenge?: boolean, countries?: Countries): Promise<Result>;
  /** Lifts every block, also those of an earlier run. `gone`: the server was removed in NotToday, so nothing should stay behind. */
  lift(gone: boolean): Promise<void>;
  /** Told to stop: a long sync ends early. */
  stopping?: () => void;
};

/** How long the last list stays when NotToday can't be reached. */
export const KEEP = 4 * 3_600_000;
const RETRY = 60_000;

/** The list NotToday sent, or null when it is something else, such as a sign-in page. */
export function readList(mode: string | null, text: string): { live: boolean; entries: string[] } | null {
  const entries = text.split('\n').filter(Boolean);
  if (mode !== 'live' && mode !== 'test') return null;
  // NotToday never sends a private or huge network. A list that has one isn't to be trusted at all.
  return entries.every((x) => { const n = parseNet(x); return n && !isPrivate(n) && !tooBroad(n); }) ? { live: mode === 'live', entries } : null;
}

/** The answer to /api/v1/countries for a blocker that isn't the Linux one, or null when it is something else. */
export function readCountries(text: string): Countries | null {
  const lines = text.split('\n').filter(Boolean), isCode = (x: string) => /^[A-Z]{2}$/.test(x);
  return lines.every((x) => isCode(x) || parseNet(x)) ? { codes: lines.filter(isCode), keep: lines.filter((x) => !isCode(x)) } : null;
}

export function createRunner(blocker: Blocker, { url, key, doFetch = fetch, now = Date.now, say = (text: string) => console.log(text) }: { url: string; key: string; doFetch?: typeof fetch; now?: () => number; say?: (text: string) => void }) {
  let heard = now(), lifted = false, applied = 0, stopped: number | undefined, shown = '', retry = 0, trouble = '', mode = '', version = '', countries: Countries | undefined, inPlace: number | undefined;
  /** Says something once, not every ten seconds. */
  const once = (text: string): void => { if (text !== shown && text) say(text); shown = text; };
  const ask = (path: string, body?: unknown) => doFetch(`${url.replace(/\/+$/, '')}${path}`, {
    redirect: 'manual', signal: AbortSignal.timeout(15_000), headers: { authorization: `Bearer ${key}`, 'x-can': 'attack', ...(body ? { 'content-type': 'application/json' } : {}) },
    ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
  });
  async function lift(gone: boolean, why: string): Promise<void> {
    if (lifted) return;
    try { await blocker.lift(gone); lifted = true; applied = 0; mode = ''; once(why); } catch (e) { once(`The blocks could not be lifted, trying again: ${(e as Error).message}`); }
  }
  /** One round. Never throws. */
  async function tick(): Promise<void> {
    let r: Response, text: string;
    try { r = await ask('/api/v1/blocklist'); text = await r.text(); } catch (e) {
      if (now() - heard > KEEP) return lift(false, 'No contact with NotToday for 4 hours. All blocks are lifted.');
      return once(`Can’t reach NotToday (${((e as Error).cause as { code?: string } | undefined)?.code ?? (e as Error).message}). Keeping the last list for up to 4 hours.`);
    }
    if (r.status === 401) return lift(true, 'NotToday doesn’t know this key: the server was removed there, or NOTTODAY_KEY is wrong. All blocks are lifted.');
    const list = r.status === 200 ? readList(r.headers.get('x-mode'), text) : null;
    if (!list) {
      if (now() - heard > KEEP) return lift(false, 'No list from NotToday for 4 hours. All blocks are lifted.');
      return once(`What answered at ${url} is not a NotToday list (HTTP ${r.status}), so nothing was changed.`);
    }
    const challenge = r.headers.get('x-action') === 'challenge'; // anything else is a block
    heard = now();
    const newest = r.headers.get('x-countries') ?? '';
    if (!newest) { version = ''; countries = undefined; } else if (newest !== version) {
      // When this fails the last ones stay, and it is asked again with the next round.
      try { const c = await ask('/api/v1/countries'), got = c.status === 200 ? readCountries(await c.text()) : null; if (got) { countries = got; version = newest; } } catch { /* the status call says it can't be reached */ }
    }
    if (now() >= retry) {
      lifted = false; // from here on there may be something to lift
      try {
        const got = await blocker.sync(list.entries, list.live, challenge, countries);
        applied = got.applied; inPlace = got.countries; trouble = got.problem ?? '';
        stopped = got.stopped === undefined ? undefined : (stopped ?? 0) + got.stopped;
        const is = !list.live ? 'test' : challenge ? 'challenge' : 'live';
        if (is !== mode && !trouble) { mode = is; say(is === 'live' ? `Blocking ${applied} addresses and networks.` : is === 'challenge' ? `Asking visitors from ${applied} addresses and networks to show they are a person.` : `Test mode: ${list.entries.length} on the list, nobody is blocked.`); }
      } catch (e) { trouble = (e as Error).message; retry = now() + RETRY; }
      once(trouble);
    }
    const sent = stopped;
    try {
      const s = await ask('/api/v1/status', { applied, ...(sent === undefined ? {} : { stopped: sent }), ...(inPlace === undefined ? {} : { countries: inPlace }), problem: trouble.slice(0, 300) });
      if (s.ok && sent !== undefined && stopped !== undefined) stopped -= sent;
    } catch { /* the next round says it can't be reached */ }
  }
  return { tick, lift: (gone = false) => lift(gone, 'Stopped. All blocks are lifted.'), done: () => lifted };
}

/** Where a request to a firewall's own https address goes. With a fingerprint, only the certificate that has it is accepted, and nothing is sent before that is checked. `wrong` is what to say about another one. */
export function secure(url: string, fingerprint: string, wrong: string): { agent: Agent; host: string; port: number } {
  const { hostname, port: p } = new URL(url), host = hostname.replace(/^\[|\]$/g, ''), port = Number(p || 443), pin = fingerprint.replaceAll(':', '').toUpperCase();
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  agent.createConnection = ((_: unknown, done: (e: Error | null, s?: unknown) => void) => {
    const s = connect({ host, port, servername: /[a-z]/i.test(host) && !host.includes(':') ? host : undefined, rejectUnauthorized: !pin }, () => {
      const got = s.getPeerCertificate().fingerprint256?.replaceAll(':', '');
      if (!pin || got === pin) return done(null, s);
      s.destroy();
      done(new Error(wrong));
    });
    s.once('error', (e) => done(e));
  }) as never;
  return { agent, host, port };
}
/** The error codes of a certificate nobody vouches for. */
export const UNTRUSTED = /CERT|SIGNED|SIGNATURE|ALTNAME/;

/** A setting that has to be there. */
export function need(name: string, ok = /./): string {
  const v = (process.env[name] ?? '').trim();
  if (!ok.test(v)) { console.error(`Set ${name} in .env.${v ? ' What is there now is not a value it can have.' : ''}`); process.exit(1); }
  return v;
}

/** Runs a blocker until the container is stopped. */
export function run(name: string, blocker: Blocker): void {
  const url = need('NOTTODAY_URL', /^https?:\/\/[^/]/), key = need('NOTTODAY_KEY');
  const say = (text: string) => console.log(`${new Date().toLocaleString('sv')} ${text}`);
  const runner = createRunner(blocker, { url, key, say });
  let stop = false, wake = () => {};
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { stop = true; blocker.stopping?.(); wake(); });
  say(`${name}: started. Asking ${url} for its list every 10 seconds.`);
  void (async () => {
    while (!stop) {
      writeFileSync('/tmp/alive', ''); // for the health check
      await runner.tick();
      if (!stop) await new Promise<void>((r) => { const t = setTimeout(r, 10_000); wake = () => { clearTimeout(t); r(); }; });
    }
    await runner.lift();
    process.exit(runner.done() ? 0 : 1);
  })();
}
