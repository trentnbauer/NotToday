// The running settings as an env file: what is set where, and the file itself, secrets included, once.
import { tx } from '../lib/i18n.ts';
import { envLine } from '../lib/envline.ts';
import { UserError } from './bans.ts';
import { ENV_ONLY, envBool, SETTINGS, type Settings } from './settings.ts';

const ENGINE = /^CONFIG_INSTANCES_\d+_\w+$/, SECRET = /PASSWORD$|SECRET|TOKEN|_KEY$/;
/** Belongs to setting the tunnel up at Cloudflare from this server, so a file for elsewhere only has it when .env does already (TEMPLATE.md, section 3). */
const SETUP = ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID', 'TUNNEL_NAME'];
/** One KEY=value line that Docker Compose reads back as the same value. */
export function envLine(name: string, value: string): string {
  if (/^[\w@%+=:,./-]*$/.test(value)) return `${name}=${value}`;
  if (!value.includes("'")) return `${name}='${value}'`;
  return `${name}="${value.replace(/["\\]/g, '\\$&').replaceAll('$', '$$$$')}"`;
}

export function createEnvFile(settings: Settings) {
  const { env, vault } = settings, allowed = env.ALLOW_ENV_EXPORT === undefined || !env.ALLOW_ENV_EXPORT.trim() || envBool(env.ALLOW_ENV_EXPORT);
  let on = false; // switched on in the app, and off again by the download or a restart
  const known = new Set([...SETTINGS.map((x) => x.name), ...ENV_ONLY, 'ALLOW_ENV_EXPORT', 'APP_SECRET_KEY', 'APP_SECRET_KEY_PREVIOUS', 'EMERGENCY_LOGIN', 'BACKUP_DIR']);
  const unknown = Object.keys(env).filter((k) => /^(AUTH|TUNNEL|TURNSTILE|ACCESS|SMTP|BACKUP|ALERT|HONEYPOT|TRAFFIC|PROTECT|ABUSEIPDB|CTI|REPEAT)_/.test(k) && !known.has(k));
  if (unknown.length) console.log(`Not a setting, so ignored: ${unknown.join(', ')}`);

  function rows() {
    const plain = [...ENV_ONLY, ...Object.keys(env).filter((k) => ENGINE.test(k)).sort((a, b) => a.localeCompare(b, 'en', { numeric: true }))]
      .filter((k) => env[k]?.trim()).map((name) => ({ name, value: env[name]!.trim(), group: ENGINE.test(name) ? 'Engines' : 'Set in .env only', secret: SECRET.test(name), status: 'env' as const }));
    const own = SETTINGS.map((x) => {
      const inEnv = settings.locked(x.name), value = settings.get(x.name), saved = settings.saved(x.name);
      return { name: x.name, value, group: 'Settings', secret: x.kind === 'secret', status: !inEnv ? 'app' as const : !saved ? 'env' as const : saved === value ? 'same' as const : 'differs' as const };
    }).filter((r) => r.status !== 'app' ? true : !!settings.saved(r.name) && !SETUP.includes(r.name));
    return [...plain, ...own];
  }
  return {
    view: () => ({ allowed, on: allowed && on, rows: rows().map(({ value, group, ...r }) => ({ ...r, value: r.secret ? '' : value })) }),
    allow(want: boolean): void {
      if (!allowed) throw new UserError(tx('ALLOW_ENV_EXPORT is false in .env, so the file can’t be downloaded. Change it there and restart.'), 409);
      on = want;
    },
    /** The file. Switches the download off again, so the secrets go out once. */
    file(version: string): string {
      if (!allowed || !on) throw new UserError(tx('Allow the download first.'), 403);
      if (vault.unreadable.size) throw new UserError(tx('Some saved secrets can’t be read with this APP_SECRET_KEY: {list}. Enter them again first.', { list: [...vault.unreadable].join(', ') }), 409);
      const all = rows(), lines = [`# NotToday ${version}, ${new Date().toISOString().slice(0, 10)}. Save it as .env next to compose.yaml. What is in it wins over what is saved in the app.`,
        '# It holds every secret: keep it private, and never commit it. APP_SECRET_KEY is left out: keep the one you have.', '', '# Off, so the secrets can’t be downloaded a second time.', 'ALLOW_ENV_EXPORT=false'];
      for (const group of ['Set in .env only', 'Engines', 'Settings']) { const g = all.filter((r) => r.group === group); if (g.length) lines.push('', `# ${group}`, ...g.map((r) => envLine(r.name, r.value))); }
      on = false;
      return `${lines.join('\n')}\n`;
    },
  };
}
