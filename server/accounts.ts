// Who may use the pages: accounts, sessions, and every way of signing in. All accounts can do the same things.
import { randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { tx } from '../lib/i18n.ts';
import { formatNet, type Net, parseNet } from '../lib/net.ts';
import { sha256 } from './auth.ts';
import { log, UserError } from './bans.ts';
import { checkPasskey, codeStep, newPasskey, newSecret, type Site } from './factors.ts';
import { basePath, envBool, type Settings } from './settings.ts';

export type User = { id: number; email: string; name: string; lang: string; locale: string; hash: string; totp: number; step: number; codes: string; created: number; seen: number | null; invite: string; until: number };
/** Who is asking. User 0 is whoever signed in with APP_PASSWORD, an emergency code, or not at all (AUTH_DISABLE). */
export type Session = { id: string; user: User | null; who: string; at: number; how: string; strong: boolean; mustEnrol: boolean };
type Row = { hash: string; user: number; at: number; until: number; how: string; strong: number; ip: string; agent: string };
type Passkey = { id: string; user: number; key: string; counter: number; name: string; at: number };
type Ask = { me: Net | null; agent: string; site: Site };

/** What the history and the session list call these ways in. */
const BY_PASSWORD = tx('password'), BY_OWNER = tx('the password from .env');
const MIN = 60_000, DAY = 24 * 60 * MIN;
const rand = () => randomBytes(32).toString('base64url');
const slow = promisify(scrypt) as (p: string, salt: Buffer, len: number) => Promise<Buffer>;
export async function hashPassword(p: string): Promise<string> { const salt = randomBytes(16); return `${salt.toString('hex')}:${(await slow(p, salt, 32)).toString('hex')}`; }
async function samePassword(p: string, hash: string): Promise<boolean> {
  const [salt, want] = (hash || `${'0'.repeat(32)}:${'0'.repeat(64)}`).split(':').map((x) => Buffer.from(x, 'hex')); // no account takes as long as a wrong password
  return timingSafeEqual(await slow(p, salt, 32), want) && !!hash;
}
const EMAIL = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;
const emailOf = (v: unknown): string => { const e = typeof v === 'string' ? v.trim().toLowerCase() : ''; if (e.length > 200 || !EMAIL.test(e)) throw new UserError(tx('That is not an email address.')); return e; };
const passwordOf = (v: unknown): string => { if (typeof v !== 'string' || v.length < 12 || v.length > 256) throw new UserError(tx('Use a password of 12 to 256 characters.')); return v; };

/** Things that are asked once and answered within a few minutes. shortcut: kept in memory, so a restart means starting that sign-in again. */
function tickets<T>(ms: number) {
  const all = new Map<string, { v: T; until: number }>();
  return {
    give(v: T): string { const now = Date.now(); for (const [k, x] of all) if (x.until < now) all.delete(k); if (all.size > 5000) all.delete(all.keys().next().value!); const k = rand(); all.set(k, { v, until: now + ms }); return k; },
    peek: (k: unknown): T | undefined => { const x = all.get(String(k)); return x && x.until > Date.now() ? x.v : undefined; },
    take(k: unknown): T | undefined { const v = this.peek(k); all.delete(String(k)); return v; },
  };
}
/** At most `max` misses per name in 15 minutes. */
function limiter(max: number) {
  const seen = new Map<string, { n: number; until: number }>(), of = (k: string) => { const f = seen.get(k); return f && f.until > Date.now() ? f : undefined; };
  return {
    check(k: string): void { if ((of(k)?.n ?? 0) >= max) throw new UserError(tx('Too many tries. Wait 15 minutes.'), 429); },
    miss(k: string): void { if (seen.size > 10_000) seen.clear(); const f = of(k); if (f) f.n++; else seen.set(k, { n: 1, until: Date.now() + 15 * MIN }); },
    clear: (k: string) => { seen.delete(k); },
  };
}
/** One home has a whole /64 of IPv6 addresses, so that counts as one visitor. */
export const visitorKey = (me: Net | null) => (!me ? '' : formatNet(me.v === 6 ? parseNet(`${formatNet(me)}/64`)! : me));

export function createAccounts(db: DatabaseSync, settings: Settings) {
  const { env, vault } = settings, password = env.APP_PASSWORD ?? '', openDoor = envBool(env.AUTH_DISABLE);
  const emergency = envBool(env.EMERGENCY_LOGIN) && !openDoor ? { code: rand(), until: Date.now() + 15 * MIN } : null;
  const ownerHash = hashPassword(password), emergencyHash = emergency && hashPassword(emergency.code);
  if (openDoor) console.log('AUTH_DISABLE is true: anyone who can reach NotTonight can use it, without signing in.');
  if (emergency) console.log(`EMERGENCY LOGIN: enter this in the password box, with the email left empty. It works once, within 15 minutes: ${emergency.code}`);
  // A new APP_PASSWORD ends the sessions that the old one opened: it was probably changed because someone else knew it.
  const [salt = '', was = ''] = vault.get('owner:password').split(':'), now = (s: string) => scryptSync(password, Buffer.from(s, 'hex'), 32).toString('hex');
  if (!password) vault.set('owner:password', '');
  else if (!was || now(salt) !== was) {
    const fresh = randomBytes(16).toString('hex');
    db.prepare('DELETE FROM sessions WHERE user = 0').run();
    vault.set('owner:password', `${fresh}:${now(fresh)}`);
  }
  const byAddress = limiter(10), byUser = limiter(10);
  const second = tickets<{ user: number; how: string }>(5 * MIN), asked = tickets<{ user: number | null }>(5 * MIN), enrolling = new Map<number, string>();

  const user = (id: number) => db.prepare('SELECT * FROM users WHERE id = ?').get(id) as User | undefined;
  const byEmail = (email: string) => db.prepare('SELECT * FROM users WHERE email = ?').get(email) as User | undefined;
  const passkeys = (id: number) => db.prepare('SELECT * FROM passkeys WHERE user = ? ORDER BY at').all(id) as Passkey[];
  const hasFactor = (u: User) => !!u.totp || passkeys(u.id).length > 0;
  const anyFactor = () => !!db.prepare('SELECT 1 FROM users WHERE totp = 1 UNION SELECT 1 FROM passkeys').get();
  const required = () => settings.get('AUTH_2FA') === 'required';
  const ownerWorks = () => password.length >= 12 && !(required() && anyFactor()); // one shared password can't have a second step
  const configured = () => openDoor || !!emergency || ownerWorks() || !!db.prepare('SELECT 1 FROM users').get();
  const whoIs = (u: User | null) => u?.name || u?.email || 'APP_PASSWORD';

  function start(u: User | null, how: string, strong: boolean, ask: Ask, at = Date.now()): string {
    const token = rand(), now = Date.now();
    db.prepare('DELETE FROM sessions WHERE until < ?').run(now);
    db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(sha256(token), u?.id ?? 0, at, now + (how === 'emergency' ? DAY / 24 : settings.num('SESSION_DAYS') * DAY), how, Number(strong), ask.me ? formatNet(ask.me) : '', ask.agent.slice(0, 300));
    if (u) db.prepare('UPDATE users SET seen = ? WHERE id = ?').run(now, u.id);
    log(db, whoIs(u), tx('Signed in with {how}', { how }), whoIs(u));
    return token;
  }
  /** After the first step: a session, or a ticket for the second step. */
  const enter = (u: User, how: string, ask: Ask, strong = false, at?: number): { token: string } | { ticket: string; passkey: boolean; code: boolean } => (!strong && hasFactor(u)
    ? { ticket: second.give({ user: u.id, how }), passkey: passkeys(u.id).length > 0, code: !!u.totp } : { token: start(u, how, strong, ask, at) });
  const failed = (ask: Ask, what: string, counted = false): void => {
    if (!counted) byAddress.miss(visitorKey(ask.me));
    const from = ask.me ? formatNet(ask.me) : 'an unknown address';
    console.log(`Failed sign-in from ${from}`); // CrowdSec can read this line (wiki: Sign-in)
    log(db, from, tx('Failed sign-in ({how})', { how: what }), '');
  };

  function session(req: IncomingMessage): Session | null {
    if (openDoor) return { id: '', user: null, who: 'AUTH_DISABLE', at: Date.now(), how: 'AUTH_DISABLE', strong: true, mustEnrol: false };
    const token = /(?:^|; )nt_session=([\w-]{43})(?:;|$)/.exec(req.headers.cookie ?? '')?.[1];
    const r = token && db.prepare('SELECT * FROM sessions WHERE hash = ? AND until > ?').get(sha256(token), Date.now()) as Row | undefined;
    if (!r) return null;
    const u = r.user ? user(r.user) : null, strong = !!r.strong || r.how === 'emergency';
    if (r.user && !u) return null;
    if (!u && r.how !== 'emergency' && !ownerWorks()) return null;
    if (u && !strong && required() && hasFactor(u)) return null; // has a second step but didn't use it: sign in again
    return { id: r.hash, user: u ?? null, who: whoIs(u ?? null), at: r.at, how: r.how, strong, mustEnrol: !!u && !strong && required() };
  }
  /** For changes that would let someone in or lock someone out: a browser left open isn't enough. */
  const fresh = (s: Session, minutes = 15): void => { if (Date.now() - s.at > minutes * MIN) throw new UserError(tx('To be safe, sign out and in again first, then do this within {minutes} minutes.', { minutes }), 403); };
  const self = (s: Session): User => { if (!s.user) throw new UserError(tx('Make an account for yourself first, under People.'), 409); return s.user; };
  const factorDone = (s: Session): void => { db.prepare('UPDATE sessions SET strong = 1 WHERE hash = ?').run(s.id); };
  const endOthers = (id: number, keep: string): void => { db.prepare('DELETE FROM sessions WHERE user = ? AND hash <> ?').run(id, keep); };

  function invite(u: User): string {
    const code = rand();
    db.prepare('UPDATE users SET invite = ?, until = ? WHERE id = ?').run(sha256(code), Date.now() + 7 * DAY, u.id);
    return code;
  }

  return {
    configured, session, openDoor, fresh, byEmail, start, enter,
    /** What the sign-in page offers. */
    offer: () => ({ configured: configured(), email: !!db.prepare("SELECT 1 FROM users WHERE hash <> ''").get(), passkeys: !!db.prepare('SELECT 1 FROM passkeys').get() }),
    async login(b: Record<string, unknown>, ask: Ask) {
      const key = visitorKey(ask.me), email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '', given = typeof b.password === 'string' ? b.password.slice(0, 256) : '';
      byAddress.check(key);
      byAddress.miss(key); // counted before the slow part, so many tries at once don't all get in under the limit
      if (!email) {
        if (emergency && emergency.until > Date.now() && await samePassword(given, await emergencyHash!) && emergency.until) { emergency.until = 0; byAddress.clear(key); return { token: start(null, 'emergency', true, ask) }; }
        if (ownerWorks() && await samePassword(given, await ownerHash)) { byAddress.clear(key); return { token: start(null, BY_OWNER, false, ask) }; }
      } else {
        const u = byEmail(email);
        if (await samePassword(given, u?.hash ?? '')) { byAddress.clear(key); return enter(u!, BY_PASSWORD, ask); }
      }
      failed(ask, BY_PASSWORD, true);
      throw new UserError(tx('That password is not right.'), 403);
    },
    code(b: Record<string, unknown>, ask: Ask): { token: string } {
      const t = second.peek(b.ticket), u = t && user(t.user), key = visitorKey(ask.me);
      if (!t || !u) throw new UserError(tx('That took too long. Sign in again.'), 403);
      byAddress.check(key); byUser.check(String(u.id));
      const given = typeof b.code === 'string' ? b.code.trim() : '', step = u.totp ? codeStep(vault.get(`totp:${u.id}`), given, u.step) : null;
      const codes = JSON.parse(u.codes) as string[], spare = codes.indexOf(sha256(given.toUpperCase().replace(/[^A-Z0-9]/g, '')));
      if (step === null && spare < 0) { byUser.miss(String(u.id)); failed(ask, 'code'); throw new UserError(tx('That code is not right.'), 403); }
      if (step !== null) db.prepare('UPDATE users SET step = ? WHERE id = ?').run(step, u.id);
      else db.prepare('UPDATE users SET codes = ? WHERE id = ?').run(JSON.stringify(codes.toSpliced(spare, 1)), u.id);
      byUser.clear(String(u.id));
      second.take(b.ticket);
      return { token: start(u, step === null ? `${t.how} + recovery code` : `${t.how} + code`, true, ask) };
    },
    /** The question for a passkey: any of them, or one of the person's own for the second step. */
    passkeyAsk(b: Record<string, unknown>, ask: Ask) {
      const t = b.ticket === undefined ? null : second.peek(b.ticket);
      if (t === undefined) throw new UserError(tx('That took too long. Sign in again.'), 403);
      return { challenge: asked.give({ user: t?.user ?? null }), rpId: ask.site.id, userVerification: 'required', allowCredentials: t ? passkeys(t.user).map((p) => ({ type: 'public-key', id: p.id })) : [] };
    },
    passkey(b: Record<string, unknown>, ask: Ask): { token: string } {
      byAddress.check(visitorKey(ask.me));
      const pk = db.prepare('SELECT * FROM passkeys WHERE id = ?').get(String(b.id)) as Passkey | undefined, u = pk && user(pk.user);
      try {
        if (!pk || !u) throw new Error('unknown passkey');
        const counter = checkPasskey(b, pk, ask.site, (c) => { const q = asked.take(c); return !!q && (q.user === null || q.user === u.id); });
        db.prepare('UPDATE passkeys SET counter = ? WHERE id = ?').run(counter, pk.id);
      } catch { failed(ask, 'passkey'); throw new UserError(tx('That passkey didn’t check out. Try again, or sign in another way.'), 403); }
      return { token: start(u!, 'passkey', true, ask) };
    },
    /** Someone a provider vouches for: an account with that address, or a new one if they may join by themselves. */
    vouched(who: { email: string; name: string; how: string }, ask: Ask, strong = false, at?: number) {
      let u = byEmail(who.email);
      if (!u) {
        if (!settings.list('ACCESS_EMAILS').some((x) => x === who.email || (x.startsWith('@') && who.email.endsWith(x)))) {
          failed(ask, who.how);
          throw new UserError(tx('{email} has no account here. Ask someone who has one to add you.', { email: who.email }), 403);
        }
        db.prepare('INSERT INTO users (email, name, created) VALUES (?, ?, ?)').run(who.email, who.name.slice(0, 60), Date.now());
        log(db, who.email, tx('Joined by signing in'), who.email);
        u = byEmail(who.email)!;
      }
      return enter(u, who.how, ask, strong, at);
    },
    async invited(b: Record<string, unknown>, ask: Ask) {
      byAddress.check(visitorKey(ask.me));
      const u = db.prepare('SELECT * FROM users WHERE invite = ? AND until > ?').get(sha256(String(b.invite)), Date.now()) as User | undefined;
      if (!u) { failed(ask, 'invitation'); throw new UserError(tx('That link was used already, or is older than 7 days. Ask for a new one.'), 403); }
      const hash = await hashPassword(passwordOf(b.password));
      if (!db.prepare("UPDATE users SET hash = ?, invite = '' WHERE id = ? AND invite = ?").run(hash, u.id, u.invite).changes) throw new UserError(tx('That link was used already, or is older than 7 days. Ask for a new one.'), 403);
      endOthers(u.id, '');
      return enter(u, BY_PASSWORD, ask);
    },
    end: (s: Session) => { db.prepare('DELETE FROM sessions WHERE hash = ?').run(s.id); },
    cookie: (token: string, secure: boolean) => `nt_session=${token}; Path=${basePath(env.BASE_URL)}/; HttpOnly; SameSite=Strict; Max-Age=${token ? settings.num('SESSION_DAYS') * 86_400 : 0}${secure ? '; Secure' : ''}`,

    /** The signed-in person, for the Settings page. */
    account(s: Session) {
      const u = s.user;
      return {
        who: s.who, how: s.how, mustEnrol: s.mustEnrol, open: openDoor, id: u?.id ?? 0, email: u?.email ?? '', name: u?.name ?? '', password: !!u?.hash, totp: !!u?.totp, codes: u ? (JSON.parse(u.codes) as string[]).length : 0,
        passkeys: u ? passkeys(u.id).map(({ id, name, at }) => ({ id, name, at })) : [],
        sessions: openDoor ? [] : (db.prepare('SELECT * FROM sessions WHERE user = ? AND until > ? ORDER BY at DESC LIMIT 50').all(u?.id ?? 0, Date.now()) as Row[]).map((r) => ({ id: r.hash.slice(0, 16), at: r.at, how: r.how, ip: r.ip, agent: r.agent, here: r.hash === s.id })),
      };
    },
    people: () => (db.prepare('SELECT * FROM users ORDER BY email').all() as User[]).map((u) => ({ id: u.id, email: u.email, name: u.name, seen: u.seen, password: !!u.hash, second: hasFactor(u), invited: !!u.invite && u.until > Date.now() })),

    // ---- Changes, each by someone signed in ----
    add(s: Session, b: Record<string, unknown>) {
      fresh(s);
      const email = emailOf(b.email);
      if (byEmail(email)) throw new UserError(tx('{email} already has an account.', { email }), 409);
      db.prepare('INSERT INTO users (email, name, created) VALUES (?, ?, ?)').run(email, typeof b.name === 'string' ? b.name.trim().slice(0, 60) : '', Date.now());
      log(db, email, tx('Account added'));
      return { email, invite: invite(byEmail(email)!) };
    },
    person(s: Session, id: unknown): User { fresh(s); const u = user(Number(id)); if (!u) throw new UserError(tx('That account no longer exists.'), 404); return u; },
    rename(u: User, b: Record<string, unknown>): void {
      const email = emailOf(b.email), other = byEmail(email);
      if (other && other.id !== u.id) throw new UserError(tx('{email} already has an account.', { email }), 409);
      db.prepare('UPDATE users SET email = ?, name = ? WHERE id = ?').run(email, typeof b.name === 'string' ? b.name.trim().slice(0, 60) : u.name, u.id);
      if (email !== u.email) log(db, email, tx('Email changed from {old}', { old: u.email }));
    },
    invite(u: User) { log(db, u.email, tx('New sign-in link made')); return { email: u.email, invite: invite(u) }; },
    /** For someone who lost their phone: takes their second steps away and signs them out everywhere. */
    reset(u: User): void {
      vault.set(`totp:${u.id}`, '');
      db.prepare("UPDATE users SET totp = 0, step = 0, codes = '[]' WHERE id = ?").run(u.id);
      db.prepare('DELETE FROM passkeys WHERE user = ?').run(u.id);
      endOthers(u.id, '');
      log(db, u.email, tx('Second steps reset'));
    },
    remove(s: Session, u: User): void {
      if (u.id === s.user?.id) throw new UserError(tx('You can’t remove your own account. Someone else has to.'), 409);
      this.reset(u);
      db.prepare('DELETE FROM users WHERE id = ?').run(u.id);
      log(db, u.email, tx('Account removed'));
    },
    async password(s: Session, b: Record<string, unknown>): Promise<void> {
      const u = self(s);
      fresh(s);
      db.prepare("UPDATE users SET hash = ?, invite = '' WHERE id = ?").run(await hashPassword(passwordOf(b.password)), u.id);
      endOthers(u.id, s.id);
      log(db, u.email, tx('Password changed'));
    },
    totpStart(s: Session): { secret: string; uri: string } {
      const u = self(s), secret = newSecret();
      fresh(s);
      enrolling.set(u.id, secret);
      return { secret, uri: `otpauth://totp/NotTonight:${encodeURIComponent(u.email)}?secret=${secret}&issuer=NotTonight` };
    },
    totpConfirm(s: Session, b: Record<string, unknown>): { codes: string[] } {
      const u = self(s), secret = enrolling.get(u.id), step = secret && codeStep(secret, String(b.code));
      fresh(s);
      if (!secret || !step) throw new UserError(tx('That code is not right. Check that your phone’s clock is right, and use the newest code.'));
      const codes = Array.from({ length: 8 }, () => newSecret().slice(0, 12));
      enrolling.delete(u.id);
      vault.set(`totp:${u.id}`, secret);
      db.prepare('UPDATE users SET totp = 1, step = ?, codes = ? WHERE id = ?').run(step, JSON.stringify(codes.map(sha256)), u.id);
      factorDone(s); endOthers(u.id, s.id);
      log(db, u.email, tx('Authenticator app added'));
      return { codes: codes.map((c) => c.match(/.{4}/g)!.join('-')) };
    },
    totpOff(s: Session): void {
      const u = self(s);
      fresh(s);
      if (required() && !passkeys(u.id).length) throw new UserError(tx('A second step is required, and this is your last one. Add a passkey first.'), 409);
      vault.set(`totp:${u.id}`, '');
      db.prepare("UPDATE users SET totp = 0, codes = '[]' WHERE id = ?").run(u.id);
      log(db, u.email, tx('Authenticator app removed'));
    },
    passkeyNew(s: Session, site: Site) {
      const u = self(s);
      fresh(s);
      return { challenge: asked.give({ user: u.id }), rp: { name: 'NotTonight', id: site.id }, user: { id: Buffer.from(`nottonight:${u.id}:${u.created}`).toString('base64url'), name: u.email, displayName: u.name || u.email },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' }, excludeCredentials: passkeys(u.id).map((p) => ({ type: 'public-key', id: p.id })) };
    },
    passkeyAdd(s: Session, b: Record<string, unknown>, site: Site): void {
      const u = self(s);
      fresh(s);
      let pk: { id: string; key: string };
      try { pk = newPasskey(b, site, (c) => asked.take(c)?.user === u.id); } catch { throw new UserError(tx('That passkey didn’t check out. Try again, or sign in another way.')); }
      const name = typeof b.name === 'string' && b.name.trim() ? b.name.trim().slice(0, 60) : site.id;
      if (!db.prepare('INSERT OR IGNORE INTO passkeys VALUES (?, ?, ?, 0, ?, ?)').run(pk.id, u.id, pk.key, name, Date.now()).changes) throw new UserError(tx('That passkey is already added.'), 409);
      factorDone(s); endOthers(u.id, s.id);
      log(db, u.email, tx('Passkey added'));
    },
    passkeyRemove(s: Session, b: Record<string, unknown>): void {
      const u = self(s);
      fresh(s);
      if (required() && !u.totp && passkeys(u.id).length < 2) throw new UserError(tx('A second step is required, and this is your last one. Add another first.'), 409);
      if (db.prepare('DELETE FROM passkeys WHERE id = ? AND user = ?').run(String(b.id), u.id).changes) log(db, u.email, tx('Passkey removed'));
    },
    /** The language for emails to this person. */
    speaks: (s: Session, lang: string, locale: string): void => { if (s.user && (s.user.lang !== lang || s.user.locale !== locale)) db.prepare('UPDATE users SET lang = ?, locale = ? WHERE id = ?').run(lang, locale, s.user.id); },
    endSession(s: Session, b: Record<string, unknown>): void { db.prepare('DELETE FROM sessions WHERE user = ? AND substr(hash, 1, 16) = ?').run(s.user?.id ?? 0, String(b.id)); },
    /** Requiring a second step may not lock out the person who turns it on. */
    mayRequire(s: Session): void { if (!s.strong || !s.user || !hasFactor(s.user)) throw new UserError(tx('First add an authenticator app or passkey to your own account, then sign in with it.'), 409); },
  };
}
export type Accounts = ReturnType<typeof createAccounts>;
