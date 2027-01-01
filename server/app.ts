import { AsyncLocalStorage } from 'node:async_hooks';
import { readdirSync, readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { stripTypeScriptTypes } from 'node:module';
import type { DatabaseSync } from 'node:sqlite';
import { inLang, lang, langContext, langOf, locale, localeFor, resolveLang, tl, tlog, tx } from '../lib/i18n.ts';
import { formatNet, isPrivate, type Net, parseNet } from '../lib/net.ts';
import { type Accounts, createAccounts, type Session } from './accounts.ts';
import { newKey, sha256, visitor } from './auth.ts';
import { activeBans, actor, aimAll, aims, attackMode, block, BY_HAND, CAN_ASK, check, ended, everyone, inAttack, KINDS, listFor, log, pause, pausedSince, type Server, setAttackMode, unblock, UserError } from './bans.ts';
import { allowlists, useAllowlist } from './allowlists.ts';
import { attack, attacks, deleteAttacks } from './attacks.ts';
import { type Countries, createCountries } from './countries.ts';
import { createCti, ratings } from './cti.ts';
import { createCves, type Cves, holeName, softwareName } from './cves.ts';
import { openAlerts, pace } from './alerts.ts';
import { type Engine, poll } from './engines.ts';
import { createOidc } from './oidc.ts';
import { type Backups, createBackups } from './backups.ts';
import { createEnvFile } from './envfile.ts';
import { createMail } from './mail.ts';
import { createPhone, type Phone } from './phone.ts';
import { createWeekly } from './weekly.ts';
import { createReleases } from './releases.ts';
import { createReports, type Reports } from './reports.ts';
import { createProtect, isProbe, type Protect } from './protect.ts';
import { basePath, envBool, type Settings } from './settings.ts';
import { forecast } from './forecast.ts';
import { createTraffic, type Traffic } from './traffic.ts';
import { known } from './address.ts';
import { addStops, stops } from './stops.ts';
import { honeypotPage, overviewPage, picks } from './honeypot.ts';
import { createHoneypot, type Honeypot } from './honeypot-live.ts';
import { createOpen } from './open.ts';
import { createTunnel, type Tunnel } from './tunnel.ts';
import { createTurnstile } from './turnstile.ts';
import { allLists, preview, PRESETS, refreshLists, saveList, sourceOf } from './lists.ts';

export const version = process.env.APP_VERSION || 'dev';

// Each request keeps its own language across awaits, so tl() answers in the reader's language (wiki: Translating).
const als = new AsyncLocalStorage<readonly [string, string]>();
langContext({ get: () => als.getStore(), run: (pair, fn) => als.run(pair, fn) });

/** The browser's languages, best first, from an Accept-Language header such as "de-DE,de;q=0.9,en;q=0.8". */
export const acceptLangs = (h = ''): string[] => h.split(',').map((x) => x.split(';')[0].trim()).filter(Boolean);

// The web app has no build step: the browser gets the TypeScript files with their types taken out.
const root = new URL('../', import.meta.url);
const file = (path: string, type: string) => {
  const text = readFileSync(new URL(path, root), 'utf8');
  return { type: `${type}; charset=utf-8`, body: path.endsWith('.ts') ? stripTypeScriptTypes(text) : text };
};
const FILES: Record<string, { type: string; body: string | Buffer }> = {
  '/': file('web/index.html', 'text/html'),
  '/web/src/styles.css': file('web/src/styles.css', 'text/css'),
  '/web/src/theme.js': file('web/src/theme.js', 'text/javascript'),
  '/web/src/logo.svg': file('web/src/logo.svg', 'image/svg+xml'),
  ...Object.fromEntries(['sans', 'sans-ext', 'mono'].map((f) => [`/web/src/${f}.woff2`, { type: 'font/woff2', body: readFileSync(new URL(`web/src/${f}.woff2`, root)) }])),
  '/web/src/touch-icon.png': { type: 'image/png', body: readFileSync(new URL('web/src/touch-icon.png', root)) },
  ...Object.fromEntries(readdirSync(new URL('web/src/', root)).filter((f) => /^\w+\.ts$/.test(f)).map((f) => [`/web/src/${f}`, file(`web/src/${f}`, 'text/javascript')])),
  '/lib/i18n.ts': file('lib/i18n.ts', 'text/javascript'),
};

async function readBody(req: IncomingMessage, max = 65_536): Promise<Record<string, unknown>> {
  // Another site can't send this type without the browser asking us first, and we never say yes.
  if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) throw new UserError(tx('Send JSON.'), 415);
  let text = '';
  for await (const chunk of req.setEncoding('utf8')) if ((text += chunk).length > max) throw new UserError(tx('That is too much data.'), 413);
  let body: unknown;
  try { body = JSON.parse(text); } catch { throw new UserError(tx('Send JSON.')); }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) throw new UserError(tx('Send a JSON object.'));
  return body as Record<string, unknown>;
}

const name = (v: unknown): string => {
  const s = typeof v === 'string' ? v.trim() : '';
  if (!s || s.length > 60) throw new UserError(tx('Give it a name of up to 60 characters.'));
  return s;
};
const count = (v: unknown, max: number): number => {
  if (!Number.isInteger(v) || (v as number) < 0 || (v as number) > max) throw new UserError(tx('Use a whole number from 0 to {max}.', { max }));
  return v as number;
};
const emailOf = (v: unknown): string => {
  const s = String(v ?? '');
  if (!/^[^\s@<>,;]+@[^\s@<>,;]+$/.test(s)) throw new UserError(tx('That is not an email address.'));
  return s;
};
const today = () => new Date().toLocaleDateString('sv'); // the server's own day (TZ), as 2026-12-31

export function createHandler({ db, engines, settings, doFetch = fetch, started, tunnel = createTunnel(db, settings, { doFetch }), backups = createBackups(db, settings, settings.env.BACKUP_DIR || 'backups'), protect = createProtect(db, settings, engines), honeypot = createHoneypot(db, settings), traffic = createTraffic(db, settings, { doFetch }), cves = createCves(db, doFetch), countries = createCountries(db, doFetch), phone = createPhone(db, settings, doFetch), reports = createReports(db, settings, doFetch) }: { db: DatabaseSync; engines: Engine[]; settings: Settings; doFetch?: typeof fetch; started?: number; tunnel?: Tunnel; backups?: Backups; protect?: Protect; honeypot?: Honeypot; traffic?: Traffic; cves?: Cves; countries?: Countries; phone?: Phone; reports?: Reports }) {
  const { env } = settings, trustProxy = envBool(env.TRUST_PROXY), blockingOff = envBool(env.BLOCKING_DISABLE);
  const base = basePath(env.BASE_URL), mail = createMail(settings), weekly = createWeekly(db, settings, mail), envFile = createEnvFile(settings), releases = createReleases(doFetch), cti = createCti(db, settings, doFetch);
  const accounts = createAccounts(db, settings), oidc = createOidc(settings, doFetch), turnstile = createTurnstile(settings, doFetch, started);
  const open = createOpen(db, engines), openTo = (route: string) => settings.on('PUBLIC_VIEW') && accounts.configured() && open.has(route);
  const servers = () => db.prepare('SELECT * FROM servers ORDER BY name').all() as Server[];
  const attacked = (s: Server) => !blockingOff && inAttack(db, s);
  const mode = (s: Server) => (blockingOff || pausedSince(db) ? 'test' : attacked(s) ? 'live' : s.mode); // BLOCKING_DISABLE, the way back in, then the pause button and attack mode
  /** Blocks again when blocking is resumed. */
  const isPaused = (s: Server) => !blockingOff && s.mode === 'live' && !!pausedSince(db);
  const server = (id: unknown): Server => {
    const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(count(id, Number.MAX_SAFE_INTEGER)) as Server | undefined;
    if (!s) throw new UserError(tx('That server no longer exists.'), 404);
    return s;
  };
  const tellEngines = () => Promise.all(engines.map((e) => poll(db, e, settings.num('REPEAT_MAX_DAYS'), engines)));
  /** Adds a row whose name must be new. */
  const insert = (sql: string, ...values: (string | number)[]) => {
    try { return Number(db.prepare(sql).run(...values).lastInsertRowid); } catch (e) {
      if (/UNIQUE/.test((e as Error).message)) throw new UserError(tx('That name is already used.'), 409);
      throw e;
    }
  };

  const state = (me: Net | null, s: Session) => (s.mustEnrol ? { version, now: Date.now(), account: accounts.account(s) } : {
    account: accounts.account(s), people: accounts.people(), settings: settings.view(), tunnel: tunnel.view(), honeypot: honeypot.view(), reports: reports.view(),
    version, now: Date.now(), blockingOff, paused: pausedSince(db), attack: attackMode(db)?.at ?? 0,
    me: me && formatNet(me), meHome: !!me && isPrivate(me),
    engines: engines.map(({ id, name, error, answered, reading, behind }) => ({ id, name, error, answered, reading, behind })),
    bans: activeBans(db), aims: aims(db), cti: !!settings.get('CTI_KEY'), ratings: ratings(db),
    servers: servers().map((s) => {
      const { entries, held, over } = attacked(s) ? { ...everyone(db, s), held: 0 } : listFor(db, s);
      return { id: s.id, name: s.name, mode: mode(s), paused: isPaused(s), attack: attacked(s), max: s.max, seen: s.seen, applied: s.applied, stopped: s.day === today() ? s.stopped : 0, size: entries.length, held, over, kind: s.kind, counts: !!s.counts, problem: s.problem, traffic: !!s.traffic, challenge: !!s.challenge, ...countries.view(s) };
    }),
    lists: allLists(db).map(({ entries, ...l }) => ({ ...l, source: sourceOf(l.id), count: (JSON.parse(entries) as string[]).length })),
    presets: PRESETS, allowlists: allowlists(db),
    alerts: openAlerts(db), pace: pace(db),
    links: db.prepare('SELECT source, server FROM links').all(),
    engineLinks: db.prepare('SELECT source, destination FROM engine_links').all(),
    never: db.prepare('SELECT target, note FROM never ORDER BY target').all(),
    keys: db.prepare('SELECT id, name, scope FROM keys ORDER BY name').all(),
    history: db.prepare('SELECT at, target, text, who FROM history ORDER BY id DESC LIMIT 200').all(),
  });

  /** Emails someone their sign-in link when email works. It is shown either way, so a lost email doesn't matter. */
  const invited = async (out: { email: string; invite: string }, site: Site) => {
    if (!mail.ready()) return out;
    const u = accounts.byEmail(out.email)!, link = `${site.url}/#invite=${out.invite}`;
    const [l, l2] = u.lang ? langOf(u) : [lang(), locale()];
    try {
      await inLang(l, l2, () => mail.send(u.email, tl('Your NotToday account'), tl('Someone gave you access to NotToday. Open this link to choose a password. It works once, for 7 days:\n\n{link}\n\nIf you didn’t expect this, you can ignore it.', { link })));
      return { ...out, emailed: true };
    } catch (e) { return { ...out, problem: tlog((e as Error).message) }; }
  };

  /** With sign-in switched off nobody knows who is asking, so the secrets stay here. */
  const mayExport = (s: Session) => { if (accounts.openDoor) throw new UserError(tx('Signing in is switched off by AUTH_DISABLE in .env, so the file can’t be downloaded.'), 403); accounts.fresh(s, 5); };
  type Site = { host: string; id: string; url: string };
  type Handler = (body: Record<string, unknown>, me: Net | null, s: Session, site: Site) => unknown;
  // The pages' own calls, all behind sign-in.
  const pages = Object.entries<Handler>({
    'GET /api/state': (_, me, s) => state(me, s),
    'POST /api/block': (b, me) => ({ value: block(db, b.target, b.hours, b.reason, me, b.servers) }),
    'GET /api/ended': () => ended(db),
    'POST /api/unblock': (b) => { const lifted = unblock(db, b.target); void tellEngines(); return { lifted }; },
    'POST /api/unblock-me': (_, me) => { const lifted = me ? unblock(db, formatNet(me)) : []; void tellEngines(); return { lifted }; },
    'POST /api/servers/add': (b) => {
      const key = newKey(), n = name(b.name);
      const kind = b.kind ?? 'linux';
      if (typeof kind !== 'string' || !KINDS.includes(kind)) throw new UserError(tx('Choose what does the blocking.'));
      insert('INSERT INTO servers (name, hash, kind) VALUES (?, ?, ?)', n, sha256(key), kind);
      log(db, n, tx('Server added'));
      return { key };
    },
    'POST /api/pause': (b) => {
      if (typeof b.on !== 'boolean') throw new UserError(tx('Say whether to pause or to resume.'));
      pause(db, b.on);
    },
    'POST /api/attack': (b, me) => {
      if (typeof b.on !== 'boolean') throw new UserError(tx('Say whether to turn attack mode on or off.'));
      if (b.on && blockingOff) throw new UserError(tx('Blocking is switched off by BLOCKING_DISABLE in .env.'), 409);
      setAttackMode(db, b.on, me);
    },
    'POST /api/check': (b) => check(db, b.target),
    'POST /api/servers/mode': (b) => {
      const s = server(b.id), to = b.live === true ? 'live' : 'test';
      if (blockingOff) throw new UserError(tx('Blocking is switched off by BLOCKING_DISABLE in .env.'), 409);
      if (attackMode(db)) throw new UserError(tx('Turn off attack mode first.'), 409);
      if (to === 'live' && pausedSince(db)) throw new UserError(tx('Blocking is paused. Resume it first.'), 409);
      db.prepare('UPDATE servers SET mode = ? WHERE id = ?').run(to, s.id);
      log(db, s.name, to === 'live' ? tx('Started blocking') : tx('Back to test mode'));
    },
    'POST /api/servers/max': (b) => { db.prepare('UPDATE servers SET max = ? WHERE id = ?').run(count(b.max, 100_000), server(b.id).id); },
    'POST /api/servers/accept': (b) => {
      const s = server(b.id);
      db.prepare('UPDATE servers SET served = ? WHERE id = ?').run(JSON.stringify(listFor(db, s).wanted), s.id);
      log(db, s.name, tx('Waiting entries accepted'));
    },
    'POST /api/servers/remove': (b) => { const s = server(b.id); db.prepare('DELETE FROM servers WHERE id = ?').run(s.id); traffic.forget(s.id); log(db, s.name, tx('Server removed')); },
    'POST /api/servers/traffic': (b) => {
      const s = server(b.id);
      if (s.kind !== 'linux') throw new UserError(tx('Only a Linux server counts its own visitors.'));
      db.prepare('UPDATE servers SET traffic = ? WHERE id = ?').run(Number(b.on === true), s.id);
      log(db, s.name, b.on === true ? tx('Started counting visitors') : tx('Stopped counting visitors'));
    },
    'POST /api/servers/challenge': (b) => {
      const s = server(b.id);
      if (!CAN_ASK.includes(s.kind)) throw new UserError(tx('A firewall can’t show a web page, so this server can only block.'));
      db.prepare('UPDATE servers SET challenge = ? WHERE id = ?').run(Number(b.on === true), s.id);
      log(db, s.name, b.on === true ? tx('Now checks for a person instead of blocking') : tx('Blocks again, without a check for a person'));
    },
    'POST /api/servers/countries/look': (b, me) => countries.look(b.countries, me),
    'POST /api/servers/countries': (b, me) => countries.save(server(b.id), b.countries, me),
    'POST /api/traffic': (b) => traffic.view(b),
    'GET /api/traffic': () => traffic.view({}), // the demo's copy of the page
    'GET /api/forecast': () => forecast(db),
    'POST /api/engine-link': (b) => {
      const source = String(b.source ?? ''), destination = String(b.destination ?? '');
      if (!engines.some((e) => e.id === source) || !engines.some((e) => e.id === destination) || source === destination) throw new UserError(tx('Choose two different CrowdSec engines.'));
      if (b.on === true) db.prepare('INSERT OR IGNORE INTO engine_links VALUES (?, ?)').run(source, destination);
      else db.prepare('DELETE FROM engine_links WHERE source = ? AND destination = ?').run(source, destination);
      const from = engines.find((e) => e.id === source)!.name, to = engines.find((e) => e.id === destination)!.name;
      log(db, to, b.on === true ? tx('Now gets decisions from {source}', { source: from }) : tx('No longer gets decisions from {source}', { source: from }));
    },
    'POST /api/link': (b) => {
      const s = server(b.server), source = String(b.source);
      const from = source === BY_HAND ? tx('Blocked by hand') : engines.find((e) => e.id === source)?.name ?? allLists(db).find((l) => l.use === 'block' && sourceOf(l.id) === source)?.name;
      if (!from) throw new UserError(tx('That engine or list no longer exists.'), 404);
      if (b.on === true) db.prepare('INSERT OR IGNORE INTO links VALUES (?, ?)').run(source, s.id);
      else db.prepare('DELETE FROM links WHERE source = ? AND server = ?').run(source, s.id);
      if (source === BY_HAND) aimAll(db, s.id, b.on === true);
      log(db, s.name, b.on === true ? tx('Now gets bans from {source}', { source: from }) : tx('No longer gets bans from {source}', { source: from }));
    },
    'POST /api/lists/preview': async (b) => { const p = await preview(b.url, b.typed); return { count: p.entries.length, sample: p.entries.slice(0, 5), bad: p.bad, badCount: p.badCount }; },
    'POST /api/lists/save': async (b) => ({ id: await saveList(db, b) }),
    'POST /api/lists/refresh': (b) => refreshLists(db, count(b.id, Number.MAX_SAFE_INTEGER)),
    'POST /api/lists/remove': (b) => {
      const l = allLists(db).find((x) => x.id === b.id);
      if (!l) throw new UserError(tx('That list no longer exists.'), 404);
      db.prepare('DELETE FROM lists WHERE id = ?').run(l.id);
      db.prepare('DELETE FROM links WHERE source = ?').run(sourceOf(l.id));
      log(db, l.name, tx('List removed'));
    },
    'POST /api/attacks': (b) => attacks(db, b),
    'POST /api/attacks/delete': async (b) => { const r = await deleteAttacks(db, engines, b); void tellEngines(); return r; },
    'POST /api/attacks/one': (b) => attack(db, engines, b.id),
    'GET /api/holes': () => cves.view(),
    'POST /api/holes/check': (b) => { const on = b.on === true, id = cves.check(b.id, on); cves.settle(); log(db, holeName(id), on ? tx('Marked as checked') : tx('No longer marked as checked')); },
    'POST /api/software/add': (b) => { const n = softwareName(b.name); insert('INSERT INTO software VALUES (?, ?)', n, Date.now()); log(db, n, tx('Added to the software list')); },
    'POST /api/software/remove': (b) => { db.prepare('DELETE FROM software WHERE name = ?').run(String(b.name)); cves.settle(); log(db, String(b.name), tx('Taken off the software list')); },
    'POST /api/allowlists/use': (b) => useAllowlist(db, b),
    'POST /api/never/add': (b) => {
      const net = parseNet(String(b.target ?? ''));
      if (!net) throw new UserError(tx('That is not an address or a network. Write it like 203.0.113.7 or 203.0.113.0/24.'));
      if (typeof b.note !== 'string' || b.note.length > 200) throw new UserError(tx('Keep the note under 200 characters.'));
      db.prepare('INSERT OR REPLACE INTO never VALUES (?, ?)').run(formatNet(net), b.note.trim());
      log(db, formatNet(net), tx('Added to the never-block list'));
    },
    'POST /api/never/remove': (b) => { db.prepare('DELETE FROM never WHERE target = ?').run(String(b.target)); log(db, String(b.target), tx('Taken off the never-block list')); },
    'POST /api/keys/add': (b, _, s) => {
      accounts.fresh(s); // a key outlives the browser it was made in
      const key = newKey(), n = name(b.name);
      if (b.scope !== 'read' && b.scope !== 'write') throw new UserError(tx('Choose what the key can do.'));
      insert('INSERT INTO keys (name, hash, scope) VALUES (?, ?, ?)', n, sha256(key), b.scope);
      log(db, n, tx('Key added'));
      return { key };
    },
    'POST /api/people/add': (b, _, s, site) => { const out = accounts.add(s, b); void tunnel.sync(); return invited(out, site); },
    'POST /api/people/change': (b, _, s) => { accounts.rename(accounts.person(s, b.id), b); void tunnel.sync(); },
    'POST /api/people/invite': (b, _, s, site) => invited(accounts.invite(accounts.person(s, b.id)), site),
    'POST /api/people/reset': (b, _, s) => accounts.reset(accounts.person(s, b.id)),
    'POST /api/people/remove': (b, _, s) => { accounts.remove(s, accounts.person(s, b.id)); void tunnel.sync(); },
    'POST /api/me/password': (b, _, s) => accounts.password(s, b),
    'POST /api/me/totp/start': (_b, _, s) => accounts.totpStart(s),
    'POST /api/me/totp/confirm': (b, _, s) => accounts.totpConfirm(s, b),
    'POST /api/me/totp/off': (_b, _, s) => accounts.totpOff(s),
    'POST /api/me/passkeys/start': (_b, _, s, site) => accounts.passkeyNew(s, site),
    'POST /api/me/passkeys/add': (b, _, s, site) => accounts.passkeyAdd(s, b, site),
    'POST /api/me/passkeys/remove': (b, _, s) => accounts.passkeyRemove(s, b),
    'POST /api/me/sessions/end': (b, _, s) => accounts.endSession(s, b),
    'POST /api/settings': (b, _, s) => {
      accounts.fresh(s);
      if (b.AUTH_2FA === 'required' && settings.get('AUTH_2FA') !== 'required') accounts.mayRequire(s);
      for (const name of settings.save(b)) log(db, name, tx('Setting changed'));
      void tunnel.sync(); void traffic.tick(); honeypot.sync();
    },
    'POST /api/me/lang': (_b, _, s) => accounts.speaks(s, lang(), locale()),
    'POST /api/mail/test': async (b, _, s) => {
      const to = emailOf(b.to);
      accounts.fresh(s);
      await mail.send(to, tl('NotToday can send email'), tl('This is the test you asked for. Everything works.'));
    },
    'POST /api/mail/weekly': async (b, _, s) => { const to = emailOf(b.to); accounts.fresh(s); await weekly.send(to); },
    'POST /api/phone/test': async (b, _, s) => { accounts.fresh(s); await phone.test(b.way); },
    'GET /api/releases': () => releases(),
    'GET /api/backups': () => backups.view(),
    'POST /api/backups/make': async () => ({ name: await backups.make('manual') }),
    'POST /api/backups/remove': (b, _, s) => { accounts.fresh(s); backups.remove(b.name); },
    'POST /api/backups/restore': async (b, _, s) => { accounts.fresh(s); await backups.restore(b.name, s.who); for (const e of engines) e.lastRead = undefined; void tunnel.sync(); honeypot.sync(); },
    'GET /api/protection': () => ({ ...protect.view(), ask: turnstile.state() }),
    'GET /api/env': () => envFile.view(),
    'POST /api/env/allow': (b, _, s) => { mayExport(s); envFile.allow(b.on === true); log(db, '', b.on === true ? tx('Downloading the env file allowed') : tx('Downloading the env file switched off')); },
    'POST /api/env/file': (_b, _, s) => { mayExport(s); const text = envFile.file(version); log(db, '', tx('Env file downloaded, secrets included')); return { text }; },
    'POST /api/address': (b) => known(db, b.target),
    'POST /api/cti': (b) => cti(b.target, b.ask === true),
    'POST /api/overview': (b) => overviewPage(db, count(b.hours, 100_000), '', picks(b)),
    'POST /api/stopped': (b) => stops(db, b.starts),
    'POST /api/honeypot': (b) => honeypotPage(db, count(b.hours, 100_000)),
    'GET /api/honeypot/line': () => honeypot.line(),
    'POST /api/honeypot/sync': () => honeypot.sync(true),
    'POST /api/honeypot/trust': () => { honeypot.trust(); log(db, '', tx('The honeypot’s new host key is trusted')); },
    'POST /api/honeypot/import': (b) => honeypot.history.start(b),
    'POST /api/tunnel/sync': () => { void tunnel.sync(); },
    'POST /api/keys/remove': (b) => { db.prepare('DELETE FROM keys WHERE id = ?').run(count(b.id, Number.MAX_SAFE_INTEGER)); log(db, '', tx('Key removed')); },
  });

  // For modules and other apps, each with its own key (wiki: API).
  async function v1(req: IncomingMessage, res: ServerResponse, route: string, me: Net | null): Promise<unknown> {
    const hash = sha256(/^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1] ?? '');
    const module = db.prepare('SELECT * FROM servers WHERE hash = ?').get(hash) as Server | undefined;
    const key = db.prepare('SELECT name, scope FROM keys WHERE hash = ?').get(hash) as { name: string; scope: string } | undefined, scope = module ? 'module' : key?.scope;
    if (!scope) throw new UserError(tx('That key is not valid.'), 401);
    const by = <T>(change: () => T): T => actor.run(tx('the key “{name}”', { name: key!.name }), change); // for the history
    const allow = (...scopes: string[]) => { if (!scopes.includes(scope)) throw new UserError(tx('That key can’t be used for this.'), 403); };
    switch (route) {
      case 'GET /api/v1/blocklist': {
        allow('module');
        // Where it asks from, so attack mode on the others lets it in, and whether this blocker is new enough for attack mode.
        const addr = me && !isPrivate(me) ? formatNet(me) : '', able = Number(req.headers['x-can'] === 'attack');
        if (addr !== module!.addr || able !== module!.able) db.prepare('UPDATE servers SET addr = ?, able = ? WHERE id = ?').run(addr, able, module!.id);
        if (attacked({ ...module!, able })) { // the list it had stays noted, so the safety stop picks up where it was
          db.prepare('UPDATE servers SET seen = ? WHERE id = ?').run(Date.now(), module!.id);
          res.writeHead(200, { 'content-type': 'text/plain', 'x-mode': 'live', ...(module!.traffic ? { 'x-traffic': 'on' } : {}) }).end(everyone(db, module!).entries.map((x) => `${x}\n`).join(''));
          return;
        }
        const { entries } = listFor(db, module!), lands = countries.list(module!);
        db.prepare('UPDATE servers SET served = ?, seen = ? WHERE id = ?').run(JSON.stringify(entries), Date.now(), module!.id);
        res.writeHead(200, { 'content-type': 'text/plain', 'x-mode': mode(module!), ...(module!.traffic ? { 'x-traffic': 'on' } : {}), ...(module!.challenge ? { 'x-action': 'challenge' } : {}), ...(lands ? { 'x-countries': lands.version } : {}) }).end(entries.map((x) => `${x}\n`).join(''));
        return;
      }
      case 'GET /api/v1/countries': allow('module'); res.writeHead(200, { 'content-type': 'text/plain' }).end(countries.list(module!)?.body ?? ''); return;
      case 'POST /api/v1/status': {
        allow('module');
        // No "stopped": this blocker can't count what it stops. A "problem" is shown on the pages, and becomes an alert when it lasts.
        const b = await readBody(req), applied = count(b.applied, 1e9), counts = b.stopped !== undefined, stopped = counts ? count(b.stopped, 1e12) : 0, lands = b.countries === undefined ? null : count(b.countries, 1e9), day = today(), now = Date.now();
        if (b.problem !== undefined && (typeof b.problem !== 'string' || b.problem.length > 300)) throw new UserError(tx('Keep the problem under 300 characters.'));
        const problem = String(b.problem ?? '').replace(/[\0-\x1f\x7f-\x9f]/g, ' ').trim(); // it is also written to the log
        db.prepare("UPDATE servers SET seen = ?, applied = ?, stopped = min(CASE WHEN day = ? THEN stopped ELSE 0 END + ?, 9007199254740991), day = ?, counts = ?, lands = ?, problem = ?, trouble = CASE WHEN ? = '' THEN NULL ELSE coalesce(trouble, ?) END WHERE id = ?").run(now, applied, day, isPaused(module!) ? 0 : stopped, day, Number(counts), lands, problem, problem, now, module!.id);
        if (stopped && mode(module!) === 'live') db.prepare('INSERT INTO stopped VALUES (?, ?, ?) ON CONFLICT (day, server) DO UPDATE SET n = min(n + excluded.n, 9007199254740991)').run(day, module!.id, stopped); // for the weekly summary
        if (stopped && mode(module!) === 'live') addStops(db, module!.id, stopped, now);
        return {};
      }
      case 'POST /api/v1/traffic': {
        allow('module');
        const { visitors } = await readBody(req, 1_000_000);
        if (module!.traffic) traffic.report(module!.id, visitors); // switched off meanwhile: not kept
        return {};
      }
      case 'GET /api/v1/bans': allow('read', 'write'); return activeBans(db);
      case 'POST /api/v1/block': { allow('write'); const b = await readBody(req); return { value: by(() => block(db, b.target, b.hours, b.reason, me)) }; }
      case 'POST /api/v1/unblock': { allow('write'); const { target } = await readBody(req), lifted = by(() => unblock(db, target)); void tellEngines(); return { lifted }; }
    }
    throw new UserError(tx('Not found'), 404);
  }

  // What someone who still has to add a second step may use.
  const ENROL = /^(GET \/api\/state|POST \/api\/me\/(totp\/(start|confirm)|passkeys\/(start|add)))$/;

  async function answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.url === '/healthz') { res.writeHead(200, { 'content-type': 'text/plain' }).end('ok'); return; } // also with a BASE_URL
    const full = req.url ?? '/';
    if (base && !full.startsWith(`${base}/`)) { if (full.split('?')[0] === base) res.writeHead(308, { location: `${base}/` }).end(); else res.writeHead(404, { 'content-type': 'text/plain' }).end(tl('Not found')); return; }
    const url = full.slice(base.length), path = url.split('?')[0], route = `${req.method === 'HEAD' ? 'GET' : req.method} ${path}`;
    const cf = turnstile.siteKey() ? ' https://challenges.cloudflare.com' : '';
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('cache-control', 'no-cache');
    res.setHeader('content-security-policy', `default-src 'none'; script-src 'self'${cf}; frame-src${cf || " 'none'"}; style-src 'self'; connect-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`);
    const f = Object.hasOwn(FILES, path) && route.startsWith('GET ') ? FILES[path] : undefined;
    const send = (status: number, body: unknown) => { if (!res.headersSent) res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body ?? {})); };
    let me: Net | null = null;
    try {
      const far = tunnel.through(req), secure = (trustProxy || !!far) && String(req.headers['x-forwarded-proto']).split(',')[0] === 'https';
      me = far ?? visitor(req, trustProxy);
      if (protect.limited(me)) { res.setHeader('retry-after', '60'); send(429, { error: tl('Too many requests. Wait a minute.') }); return; }
      // Other servers and apps come with a key of their own, which can't be guessed.
      const guarded = !path.startsWith('/api/v1/'), signedIn = () => !!accounts.session(req);
      const out = guarded && protect.keepOut(me, req.headers.cookie, signedIn), mayAsk = out && settings.on('PROTECT_CHALLENGE') && !!turnstile.siteKey();
      // The query of /auth/callback holds a sign-in code, so the web firewall doesn't get it.
      if ((out && !mayAsk) || (guarded && await protect.attack(me, req, path === '/auth/callback' ? path : url, signedIn))) { res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' }).end(tl('Your address is blocked, because of what was tried from it. It ends by itself after a while.')); return; }
      // Behind Cloudflare Access, NotToday checks for itself that Access let this visit in. No valid proof: nothing to see.
      const access = far && tunnel.access() ? await tunnel.who(req) : null;
      if (far && tunnel.access() && !access && !tunnel.isPublic(path)) { res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' }).end(tl('Cloudflare Access didn’t vouch for this visit.')); return; }
      if (f) { res.writeHead(200, { 'content-type': f.type }).end(f.body); return; }
      if (path.startsWith('/api/v1/')) { send(200, await v1(req, res, route, me)); return; }
      // Kept out, but they may show they are a person first. Until then the sign-in page has only that check on it, and nothing else answers.
      if (mayAsk) {
        if (route === 'GET /api/signin') { send(200, { person: turnstile.siteKey() }); return; }
        if (route !== 'POST /api/person') { send(401, { error: tl('Show that you are a person first.') }); return; }
        await turnstile.check((await readBody(req)).turnstile, formatNet(me!), true);
        res.setHeader('set-cookie', protect.passCookie(protect.pass(me!), base, secure));
        console.log(`${formatNet(me!)} is banned, but showed they are a person.`);
        send(200, {});
        return;
      }
      const host = String((trustProxy && req.headers['x-forwarded-host']) || req.headers.host || 'localhost').split(',')[0].trim(), site = { host, id: host.replace(/:\d+$/, ''), url: `${secure ? 'https' : 'http'}://${host}${base}` };
      const ask = { me, agent: req.headers['user-agent'] ?? '', site }, ip = me ? formatNet(me) : '';
      // Why a provider's sign-in failed. In a cookie rather than the address, so nobody can make a link that puts their own words on the sign-in page.
      const failed = (text: string) => `nt_failed=${Buffer.from(text).toString('base64url')}; Path=${base}/api/signin; HttpOnly; SameSite=Lax; Max-Age=${text ? 60 : 0}${secure ? '; Secure' : ''}`;
      const enter = (got: ReturnType<Accounts['enter']>) => { if ('token' in got) res.setHeader('set-cookie', accounts.cookie(got.token, secure)); return 'token' in got ? {} : got; };
      switch (route) {
        case 'GET /api/signin':
          // Access asked them to sign in already, so they aren't asked again. How long ago that was decides what still needs a fresh sign-in.
          if (access) { enter(accounts.vouched({ email: access.email, name: '', how: 'Cloudflare Access' }, ask, true, access.at)); send(200, { signedIn: true }); return; }
          const why = /(?:^|; )nt_failed=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1];
          if (why) res.setHeader('set-cookie', failed(''));
          send(200, { ...accounts.offer(), failed: why ? Buffer.from(why, 'base64url').toString() : '', view: openTo('GET /api/state'), providers: oidc.list(), turnstile: turnstile.siteKey() }); return;
        case 'POST /api/login': {
          const b = await readBody(req);
          if (!accounts.configured()) throw new UserError(tx('Sign-in is not set up. Put APP_PASSWORD, with 12 characters or more, in .env and restart.'), 503);
          await turnstile.check(b.turnstile, ip);
          send(200, enter(await accounts.login(b, ask)));
          return;
        }
        case 'POST /api/login/code': send(200, enter(accounts.code(await readBody(req), ask))); return;
        case 'POST /api/login/passkey/start': send(200, accounts.passkeyAsk(await readBody(req), ask)); return;
        case 'POST /api/login/passkey': send(200, enter(accounts.passkey(await readBody(req), ask))); return;
        case 'POST /api/login/invite': send(200, enter(await accounts.invited(await readBody(req), ask))); return;
        case 'POST /api/logout': { const s = accounts.session(req); if (s) accounts.end(s); res.setHeader('set-cookie', accounts.cookie('', secure)); send(200, access ? { next: '/cdn-cgi/access/logout' } : {}); return; }
        case 'GET /auth/start': case 'GET /auth/callback': {
          const query = new URL(url, 'http://x').searchParams, back = (to: string) => { res.writeHead(303, { location: base + to }).end(); };
          // The state cookie has to come back from the provider's site, so it can't be Strict.
          const cookie = (v: string) => `nt_state=${v}; Path=${base}/auth/; HttpOnly; SameSite=Lax; Max-Age=${v ? 600 : 0}${secure ? '; Secure' : ''}`;
          try {
            if (route === 'GET /auth/start') { const go = await oidc.start(Number(query.get('p')), site.url); res.setHeader('set-cookie', cookie(go.state)); res.writeHead(303, { location: go.url }).end(); return; }
            const got = accounts.vouched(await oidc.finish(query, /(?:^|; )nt_state=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''), ask);
            res.setHeader('set-cookie', [cookie(''), ...('token' in got ? [accounts.cookie(got.token, secure)] : [])]);
            back('token' in got ? '/' : `/#second=${got.ticket}.${Number(got.code)}${Number(got.passkey)}`);
          } catch (e) { if (!(e instanceof UserError)) console.error(e); res.setHeader('set-cookie', failed(e instanceof UserError ? tlog(e.message) : tl('Something went wrong. The container’s log says what.'))); back('/#error='); }
          return;
        }
      }
      if (!path.startsWith('/api/')) { if (isProbe(path)) protect.event(me, 'probe'); res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end(tl('Not found')); return; }
      const s = accounts.session(req);
      // Whoever Access let in has an account, or may have one: the sign-in page signs them in by itself.
      if (!s && !access && openTo(route)) { send(200, open.answer(route, req.method === 'POST' ? await readBody(req) : {})); return; }
      if (!s) throw new UserError(accounts.configured() ? tx('Sign in first.') : tx('Sign-in is not set up. Put APP_PASSWORD, with 12 characters or more, in .env and restart.'), 401);
      if (route === 'GET /api/backups/file' && !s.mustEnrol) {
        accounts.fresh(s);
        const name = new URL(url, 'http://x').searchParams.get('name'), { size, stream } = backups.open(name);
        stream.on('error', () => res.destroy()).pipe(res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': size, 'content-disposition': `attachment; filename="${name}"` }));
        return;
      }
      const page = pages.find(([r]) => r === route)?.[1]; // only ever one of the functions above
      if (!page) throw new UserError(tx('Not found'), 404);
      if (s.mustEnrol && !ENROL.test(route)) throw new UserError(tx('Add a second step to your account first.'), 403);
      const body = req.method === 'POST' ? await readBody(req, path.startsWith('/api/lists/') ? 5_000_000 : undefined) : {};
      send(200, await actor.run(s.who, () => page(body, me, s, site)));
    } catch (e) {
      if (e instanceof UserError) { if (path.startsWith('/api/login') && (e.status === 403 || e.status === 429)) protect.event(me, 'auth'); send(e.status, { error: tlog(e.message) }); return; }
      console.error(e);
      send(500, { error: tl('Something went wrong. The container’s log says what.') });
    }
  }

  return (req: IncomingMessage, res: ServerResponse): void => {
    // The web app sends the language someone picked, else it is their browser's.
    const langs = acceptLangs(req.headers['accept-language']), l = resolveLang(String(req.headers['x-lang'] ?? ''), langs);
    inLang(l, localeFor(l, langs), () => { answer(req, res).catch((e) => { console.error(e); res.destroy(); }); });
  };
}
