// Every server setting is named after its environment variable. The environment wins, then what was saved in the app, then the default.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { UserError } from './bans.ts';

export type Kind = 'text' | 'secret' | 'switch' | 'number' | 'choice' | 'list';
export type Setting = { name: string; group: string; label: string; kind: Kind; def: string; choices?: string[]; min?: number; max?: number; ok?: RegExp };

/** How many sign-in providers there can be. shortcut: a fixed number, raise it when someone needs a fifth. */
export const PROVIDERS = [1, 2, 3, 4];
const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
const s = (group: string, name: string, label: string, kind: Kind = 'text', more: Partial<Setting> = {}): Setting => ({ group, name, label, kind, def: '', ...more });
export const SETTINGS: Setting[] = [
  s('signin', 'SESSION_DAYS', tx('Days a sign-in lasts'), 'number', { def: '14', min: 1, max: 365 }),
  s('signin', 'AUTH_2FA', tx('Second step when signing in'), 'choice', { def: 'optional', choices: ['optional', 'required'] }),
  s('signin', 'ACCESS_EMAILS', tx('Who may join without being added first'), 'list', { ok: /^[^\s@]*@[^\s@]+\.[^\s@]+$/ }),
  s('signin', 'PUBLIC_VIEW', tx('Let people look around without signing in'), 'switch', { def: 'false' }),
  ...PROVIDERS.flatMap((n) => [
    s(`provider${n}`, `AUTH_${n}_TYPE`, tx('Provider'), 'choice', { choices: ['', 'google', 'microsoft', 'github', 'oidc'] }),
    s(`provider${n}`, `AUTH_${n}_NAME`, tx('Name on the button')),
    s(`provider${n}`, `AUTH_${n}_ISSUER`, tx('Issuer address'), 'text', { ok: /^https:\/\/\S+$|^http:\/\/(localhost|127\.0\.0\.1)[:/]\S*$/ }),
    s(`provider${n}`, `AUTH_${n}_CLIENT_ID`, tx('Client ID')),
    s(`provider${n}`, `AUTH_${n}_CLIENT_SECRET`, tx('Client secret'), 'secret'),
  ]),
  s('tunnel', 'TUNNEL_ENABLED', tx('Run the tunnel'), 'switch', { def: 'false' }),
  s('tunnel', 'CLOUDFLARE_API_TOKEN', tx('API token'), 'secret'),
  s('tunnel', 'CLOUDFLARE_ACCOUNT_ID', tx('Account ID'), 'text', { ok: /^[0-9a-f]{32}$/i }),
  s('tunnel', 'APP_HOSTNAME', tx('Address, such as nottoday.example.com'), 'text', { ok: HOST }),
  s('tunnel', 'TUNNEL_NAME', tx('Name of the tunnel at Cloudflare'), 'text', { def: 'NotToday' }),
  s('tunnel', 'TUNNEL_ACCESS', tx('Cloudflare Access in front: only people with an account get through'), 'switch', { def: 'true' }),
  s('tunnel-own', 'TUNNEL_TOKEN', tx('Tunnel token'), 'secret'),
  s('tunnel-own', 'ACCESS_TEAM_DOMAIN', tx('Access team domain, such as team.cloudflareaccess.com'), 'text', { ok: /^[a-z0-9-]+\.cloudflareaccess\.com$/i }),
  s('tunnel-own', 'ACCESS_AUD', tx('Access audience tag (AUD)'), 'text', { ok: /^[0-9a-f]{32,128}$/i }),
  s('mail', 'SMTP_HOST', tx('Mail server'), 'text', { ok: /^[\w.:-]+$/ }),
  s('mail', 'SMTP_PORT', tx('Port'), 'number', { def: '587', min: 1, max: 65535 }),
  s('mail', 'SMTP_SECURE', tx('Encrypted from the start (usually port 465)'), 'switch', { def: 'false' }),
  s('mail', 'SMTP_USER', tx('Username')),
  s('mail', 'SMTP_PASSWORD', tx('Password'), 'secret'),
  s('mail', 'SMTP_FROM', tx('From address'), 'text', { ok: /^[^\s@<>,;]+@[^\s@<>,;]+$/ }),
  s('mail', 'SMTP_FROM_NAME', tx('From name'), 'text', { def: 'NotToday' }),
  s('mail', 'ALERT_EMAILS', tx('Who gets an email when something is wrong'), 'list', { ok: /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/ }),
  s('mail', 'WEEKLY_SUMMARY', tx('Also send them a summary every Monday'), 'switch', { def: 'true' }),
  s('ntfy', 'NTFY_URL', tx('Topic address, such as https://ntfy.sh/your-topic'), 'secret', { ok: /^https?:\/\/[^\s/@?#]+\/[\w-]{1,64}$/ }), // whoever knows a topic can read it
  s('ntfy', 'NTFY_TOKEN', tx('Access token (only if the topic needs one)'), 'secret', { ok: /^[\w-]+$/ }),
  s('discord', 'DISCORD_WEBHOOK', tx('Webhook address'), 'secret', { ok: /^https:\/\/(\w+\.)?discord(app)?\.com\/api\/(v\d+\/)?webhooks\/\d+\/[\w-]+$/ }),
  s('telegram', 'TELEGRAM_BOT_TOKEN', tx('Bot token'), 'secret', { ok: /^\d+:[\w-]+$/ }),
  s('telegram', 'TELEGRAM_CHAT_ID', tx('Chat ID'), 'text', { ok: /^(-?\d+|@\w+)$/ }),
  s('backup', 'BACKUP_EVERY', tx('Make a backup'), 'choice', { def: 'daily', choices: ['daily', 'weekly', 'off'] }),
  s('backup', 'BACKUP_KEEP', tx('How many of each kind to keep'), 'number', { def: '14', min: 1, max: 1000 }),
  s('honeypot', 'HONEYPOT_SSH', tx('Honeypot, such as root@192.0.2.10'), 'text', { ok: /^[a-z_][\w.-]*@(\w[\w.-]*|\[[0-9a-f:]+\])(:\d{1,5})?$/i }),
  s('honeypot', 'HONEYPOT_LOGS', tx('Folder of its logs, on the honeypot'), 'text', { def: '/var/lib/docker/volumes/honeypot_logs/_data', ok: /^\/[\w./-]+$/ }),
  s('honeypot', 'HONEYPOT_FILES', tx('Files to monitor, on the honeypot'), 'text'),
  s('report', 'ABUSEIPDB_KEY', tx('AbuseIPDB key'), 'secret'),
  s('report', 'ABUSEIPDB_REPORT', tx('Report attackers, in public'), 'switch', { def: 'false' }),
  s('cti', 'CTI_KEY', tx('CrowdSec CTI key'), 'secret', { ok: /^[\x21-\x7e]+$/ }),
  s('repeat', 'REPEAT_MAX_DAYS', tx('Longest block, in days (0: never longer than the engine says)'), 'number', { def: '30', min: 0, max: 365 }),
  s('protect', 'RATE_LIMIT', tx('Requests one address may make in a minute (0: no limit)'), 'number', { def: '300', min: 0, max: 100_000 }),
  s('protect', 'PROTECT_ALL', tx('Also keep everyone out that NotToday blocks elsewhere'), 'switch', { def: 'false' }),
  s('protect', 'PROTECT_CHALLENGE', tx('Let someone who is kept out show they are a person instead'), 'switch', { def: 'false' }),
  s('traffic', 'TRAFFIC_DOMAINS', tx('Domains to count, with commas between them'), 'list', { ok: HOST }),
  s('turnstile', 'TURNSTILE_SITE_KEY', tx('Site key')),
  s('turnstile', 'TURNSTILE_SECRET_KEY', tx('Secret key'), 'secret'),
];
/** Only read from the environment: the ways back in, and what is needed before the app can run. They go in the exported file too. */
export const ENV_ONLY = ['APP_PASSWORD', 'BASE_URL', 'TRUST_PROXY', 'BLOCKING_DISABLE', 'AUTH_DISABLE', 'TURNSTILE_DISABLE', 'TURNSTILE_DELAY_SECONDS', 'TUNNEL_DISABLE', 'PROTECTION_DISABLE', 'APP_IMAGE', 'APP_BIND_ADDRESS', 'APP_PORT', 'NO_NEW_PRIVILEGES', 'TZ'];

/** BASE_URL as a path without a slash at the end: "/nottoday", or nothing. */
export const basePath = (v = '') => { const p = (URL.canParse(v) ? new URL(v).pathname : v).trim().replace(/^\/*|\/+$/g, ''); return /^[\w.~-]+(\/[\w.~-]+)*$/.test(p) ? `/${p}` : ''; };
export const envBool = (v: string | undefined) => /^(true|1|yes|on)$/i.test((v ?? '').trim());

// ---- The key that encrypts what is secret ----

/** APP_SECRET_KEY, else a random key made on first start and kept in the data folder. `old` are keys that secrets may still be encrypted with. */
export function secretKeys(env: NodeJS.ProcessEnv, dataDir: string): { key: string; old: string[]; done: () => void } {
  const file = join(dataDir, 'secret.key'), saved = existsSync(file) ? readFileSync(file, 'utf8').trim() : '';
  if (env.APP_SECRET_KEY) {
    if (env.APP_SECRET_KEY.length < 32) throw new Error('APP_SECRET_KEY needs at least 32 characters. Generate one with: openssl rand -hex 32');
    return { key: env.APP_SECRET_KEY, old: [env.APP_SECRET_KEY_PREVIOUS ?? '', saved].filter(Boolean), done: () => rmSync(file, { force: true }) };
  }
  if (saved) return { key: saved, old: [env.APP_SECRET_KEY_PREVIOUS ?? ''].filter(Boolean), done: () => {} };
  const key = randomBytes(32).toString('hex');
  writeFileSync(file, key, { mode: 0o600 });
  console.log('APP_SECRET_KEY is empty, so a random key was made in the data folder. Setting it in .env is safer.');
  return { key, old: [], done: () => {} };
}

const derive = (key: string) => Buffer.from(hkdfSync('sha256', key, 'nottoday', 'secrets', 32));
function seal(key: Buffer, name: string, text: string): string {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv).setAAD(Buffer.from(name)); // tied to its name, so one secret can't be swapped for another
  const body = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64');
}
function open(key: Buffer, name: string, sealed: string): string | null {
  try {
    const b = Buffer.from(sealed, 'base64'), d = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12)).setAAD(Buffer.from(name)).setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
  } catch { return null; }
}

/** Secrets by name, encrypted in the database. A row that can't be read is kept and reported, never blanked. */
export function openVault(db: DatabaseSync, key: string, old: string[] = [], done = () => {}) {
  const now = derive(key), before = old.map(derive), rows = db.prepare('SELECT name, value FROM secrets').all() as { name: string; value: string }[];
  const unreadable = new Set<string>();
  const vault = {
    unreadable,
    get(name: string): string { const r = db.prepare('SELECT value FROM secrets WHERE name = ?').get(name) as { value: string } | undefined; return (r && open(now, name, r.value)) ?? ''; },
    set(name: string, text: string): void {
      if (text) db.prepare('INSERT OR REPLACE INTO secrets VALUES (?, ?)').run(name, seal(now, name, text));
      else db.prepare('DELETE FROM secrets WHERE name = ?').run(name);
      unreadable.delete(name);
    },
  };
  let moved = 0;
  for (const r of rows) {
    if (open(now, r.name, r.value) !== null) continue;
    const text = before.map((k) => open(k, r.name, r.value)).find((x) => x !== null);
    if (text === undefined) { unreadable.add(r.name); continue; }
    vault.set(r.name, text);
    moved++;
  }
  if (moved) console.log(`${moved} saved secrets were encrypted again with the new APP_SECRET_KEY.`);
  if (unreadable.size) console.log(`These saved secrets can’t be read with this APP_SECRET_KEY: ${[...unreadable].join(', ')}. Enter them again in Settings, or put the old key in APP_SECRET_KEY_PREVIOUS and restart.`);
  else done();
  return vault;
}
export type Vault = ReturnType<typeof openVault>;

// ---- The settings themselves ----

const words = (v: string) => v.split(/[\s,;]+/).filter(Boolean).map((x) => x.toLowerCase());
/** The value as it is stored, or an error saying what is wrong with it. */
const nameIsHoneypotFiles = (name: string) => name === 'HONEYPOT_FILES';
function check(x: Setting, raw: unknown): string {
  let v = typeof raw === 'boolean' || typeof raw === 'number' ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
  const label = x.label;
  if (v.length > 4000 || /[\r\n\0]/.test(v) && x.kind !== 'list') throw new UserError(tx('{label}: that is not a value it can have.', { label }));
  if (x.kind === 'list') v = [...new Set(words(v))].join(',');
  if (nameIsHoneypotFiles(x.name) && v) {
    let paths: unknown;
    try { paths = JSON.parse(v); } catch { throw new UserError(tx('{label}: enter a JSON list of file paths.', { label })); }
    if (!Array.isArray(paths) || paths.length < 1 || paths.length > 20 || paths.some((p) => typeof p !== 'string' || !/^\/[A-Za-z0-9_./ -]{1,240}$/.test(p) || p.split('/').includes('..'))) {
      throw new UserError(tx('{label}: use 1 to 20 absolute file paths without shell characters or parent-folder segments.', { label }));
    }
    v = JSON.stringify([...new Set(paths)]);
  }
  if (!v) return '';
  if (x.kind === 'switch') return envBool(v) ? 'true' : 'false';
  if (x.kind === 'number' && !(/^\d{1,9}$/.test(v) && Number(v) >= x.min! && Number(v) <= x.max!)) throw new UserError(tx('{label}: use a whole number from {min} to {max}.', { label, min: x.min!, max: x.max! }));
  if (x.kind === 'choice' && !x.choices!.includes(v)) throw new UserError(tx('{label}: that is not a value it can have.', { label }));
  if (x.ok && !(x.kind === 'list' ? v.split(',') : [v]).every((y) => x.ok!.test(y))) throw new UserError(tx('{label}: that is not a value it can have.', { label }));
  return v;
}

export function openSettings(db: DatabaseSync, env: Record<string, string | undefined>, vault: Vault) {
  const byName = new Map(SETTINGS.map((x) => [x.name, x]));
  const fixed = new Map<string, string>(); // from the environment, checked once
  for (const x of SETTINGS) if (env[x.name]?.trim()) try { fixed.set(x.name, check(x, env[x.name])); } catch (e) { console.log(`${x.name} in .env was ignored: ${(e as Error).message}`); }
  const saved = (x: Setting) => (x.kind === 'secret' ? vault.get(x.name) : (db.prepare('SELECT value FROM settings WHERE name = ?').get(x.name) as { value: string } | undefined)?.value ?? '');
  const get = (name: string): string => { const x = byName.get(name)!; return fixed.get(name) ?? (saved(x) || x.def); };
  return {
    env, vault, get,
    num: (name: string) => Number(get(name)),
    on: (name: string) => get(name) === 'true',
    list: (name: string) => words(get(name)),
    locked: (name: string) => fixed.has(name),
    /** What the app has saved, whatever .env says. */
    saved: (name: string) => saved(byName.get(name)!),
    /** Saves several at once: all of them, or none. A secret that is left out stays as it is. Locked ones are refused. */
    save(values: Record<string, unknown>): string[] {
      const next = Object.entries(values).map(([name, raw]) => {
        const x = byName.get(name);
        if (!x) throw new UserError(tx('There is no setting called {name}.', { name: name.slice(0, 60) }));
        if (fixed.has(name)) throw new UserError(tx('{name} is set in .env, which wins. Change it there and restart.', { name }), 409);
        return [x, check(x, raw)] as const;
      });
      const changed = next.filter(([x, v]) => v !== saved(x));
      for (const [x, v] of changed) {
        if (x.kind === 'secret') vault.set(x.name, v);
        else if (v && v !== x.def) db.prepare('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(x.name, v);
        else db.prepare('DELETE FROM settings WHERE name = ?').run(x.name);
      }
      return changed.map(([x]) => x.name);
    },
    /** For the Settings page. A secret only says whether it is set. */
    view: () => SETTINGS.map((x) => ({ name: x.name, group: x.group, label: x.label, kind: x.kind, choices: x.choices, min: x.min, max: x.max, locked: fixed.has(x.name), set: !!get(x.name), value: x.kind === 'secret' ? '' : get(x.name), unreadable: vault.unreadable.has(x.name) })),
  };
}
export type Settings = ReturnType<typeof openSettings>;
