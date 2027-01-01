// Reads the honeypot's logs over SSH, as they are written. NotToday connects to the honeypot, never the other way round,
// and its key can do one thing there: read the two log files.
import { type ChildProcess, execFile, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { tx } from '../lib/i18n.ts';
import { keep, trim } from './honeypot.ts';
import { createImport } from './honeypot-import.ts';
import type { Settings } from './settings.ts';

const LONGEST = 262_144;
/** Hands over whole lines. One that never seems to end is dropped, so it can't fill the memory. */
export function splitter(lines: (l: string[]) => void): (chunk: string) => void {
  let rest = '', skip = false;
  return (chunk) => {
    const parts = (rest + chunk).split('\n');
    rest = parts.pop()!;
    if (skip && parts.length) { parts.shift(); skip = false; }
    if (skip || rest.length > LONGEST) { rest = ''; skip = true; }
    if (parts.length) lines(parts);
  };
}

export function createHoneypot(db: DatabaseSync, settings: Settings, { ssh = 'ssh', pause = 10_000 }: { ssh?: string; pause?: number } = {}) {
  const hosts = join(settings.env.DATA_DIR || '.', 'honeypot_hosts'), history = createImport(db);
  const state = { status: 'off' as 'off' | 'starting' | 'connected' | 'broken', since: Date.now(), error: '' };
  const target = () => settings.get('HONEYPOT_SSH');
  const files = (): string[] => {
    const configured = settings.get('HONEYPOT_FILES');
    if (configured) {
      try {
        const paths: unknown = JSON.parse(configured);
        if (Array.isArray(paths) && paths.length && paths.every((p) => typeof p === 'string' && p.startsWith('/'))) return paths;
      } catch { /* An invalid saved value is ignored; the legacy folder remains usable. */ }
    }
    return ['cowrie.json', 'opencanary.json'].map((f) => `${settings.get('HONEYPOT_LOGS').replace(/\\/+$/, '')}/${f}`);
  };
  const shellArg = (path: string) => /^[A-Za-z0-9_./-]+$/.test(path) ? path : `'${path.replace(/'/g, `'\\''`)}'`;
  const command = () => `tail -q -n +1 -F ${files().map(shellArg).join(' ')}`;
  let child: ChildProcess | undefined, timer: NodeJS.Timeout | undefined, running = '', round = 0, making: Promise<{ key: string; pub: string }> | undefined;
  const set = (status: typeof state.status, error = '') => {
    if (error && error !== state.error) console.log(`Honeypot: ${error}`);
    if (status === 'connected' && state.status !== status) console.log('Honeypot: connected, reading its logs');
    if (status !== state.status) state.since = Date.now();
    Object.assign(state, { status, error });
  };

  /** NotToday's own key, made the first time it is needed. The private half is kept encrypted. */
  const key = () => making ??= (async () => {
    const saved = settings.vault.get('honeypot:key');
    if (saved) return JSON.parse(saved) as { key: string; pub: string };
    const dir = mkdtempSync(join(tmpdir(), 'nt-key-')), file = join(dir, 'key');
    try {
      await promisify(execFile)('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'nottoday', '-f', file]);
      const pair = { key: readFileSync(file, 'utf8'), pub: readFileSync(`${file}.pub`, 'utf8').trim() };
      settings.vault.set('honeypot:key', JSON.stringify(pair));
      return pair;
    } finally { rmSync(dir, { recursive: true, force: true }); }
  })().finally(() => { making = undefined; });

  function stop(): void { round++; clearTimeout(timer); child?.kill(); child = undefined; running = ''; }

  async function connect(me: number, wait = pause): Promise<void> {
    const pair = await key();
    if (me !== round) return;
    const dir = mkdtempSync(join(tmpdir(), 'nt-ssh-')), file = join(dir, 'key'), to = /^(.+?)(?::(\d+))?$/.exec(target())!;
    writeFileSync(file, pair.key, { mode: 0o600 });
    const options = { IdentitiesOnly: 'yes', BatchMode: 'yes', StrictHostKeyChecking: 'accept-new', UserKnownHostsFile: `"${hosts}"`, ConnectTimeout: '10', ServerAliveInterval: '15', ServerAliveCountMax: '3', ClearAllForwardings: 'yes', LogLevel: 'VERBOSE' };
    const c = child = spawn(ssh, ['-F', 'none', '-T', '-i', file, ...Object.entries(options).flatMap(([k, v]) => ['-o', `${k}=${v}`]), '-p', to[2] ?? '22', to[1].replace(/[[\]]/g, ''), command()], { env: { PATH: process.env.PATH, HOME: '/tmp' }, stdio: ['ignore', 'pipe', 'pipe'] });
    const missing = new Set<string>();
    let last = '', why = '', worked = false;
    c.stdout.setEncoding('utf8').on('data', splitter((lines) => { try { keep(db, lines); } catch (e) { console.error(e); } }));
    c.stderr.setEncoding('utf8').on('data', splitter((lines) => {
      if (me !== round) return;
      for (const l of lines.map((x) => x.replace(/[\0-\x1f\x7f-\x9f]/g, ' ').trim()).filter(Boolean)) {
        const gone = /cannot open '?([^':]+)'?/.exec(l)?.[1] ?? /can't open '?([^':]+)'?/.exec(l)?.[1], back = /'?(\/[^':]+)'? has (?:appeared|become accessible|been replaced)/.exec(l)?.[1];
        if (/^Authenticated to /.test(l)) { worked = true; rmSync(dir, { recursive: true, force: true }); }
        else if (gone) { if (files().includes(gone)) missing.add(gone); }
        else if (back) missing.delete(back);
        else if (/Permission denied/.test(l)) why = tx('The honeypot doesn’t know NotToday’s key. Add the line shown in Settings, Honeypot, on the honeypot.');
        else if (/Host key verification failed|IDENTIFICATION HAS CHANGED/.test(l)) why = tx('The honeypot has a different host key than before. If you installed it again, choose “Trust it again” in Settings, Honeypot. If not, find out why first.');
        else if (/refused|timed out|No route|unreachable|resolve|not known/i.test(l)) why = tx('The honeypot can’t be reached: {details}', { details: l.slice(0, 200) });
        else last = l;
        if (worked) set('connected', missing.size ? tx('The honeypot has no log at {list}. Check the folder, on the honeypot too.', { list: [...missing].join(', ') }) : '');
      }
    }));
    const ended = (text: string) => {
      rmSync(dir, { recursive: true, force: true });
      if (me !== round || child !== c) return;
      child = undefined;
      set('broken', text);
      const next = worked ? pause : Math.min(wait * 2, 300_000);
      timer = setTimeout(() => { void connect(me, next).catch(failed); }, next);
    };
    c.on('error', (e) => ended(tx('SSH can’t start: {details}', { details: e.message }))).on('close', () => ended(why || tx('The connection to the honeypot closed: {details}', { details: last.slice(0, 200) || '–' })));
  }
  const failed = (e: Error) => { console.error(e); set('broken', e.message); };

  /** Starts, stops or starts again, so that what runs is what the settings say. Never throws. */
  function sync(again = false): void {
    const want = target() && `${target()} ${command()}`;
    if (want === running && !again) return;
    stop();
    running = want;
    if (!want) return set('off');
    set('starting');
    connect(round).catch(failed);
  }

  return {
    sync, stop, history,
    tick: () => trim(db),
    /** The line for the honeypot's authorized_keys file: this key may read the two logs and nothing else. */
    line: async () => ({ line: `restrict,command="${command()}" ${(await key()).pub}` }),
    trust(): void { rmSync(hosts, { force: true }); sync(true); },
    view: () => ({ ...state, set: !!target(), last: (db.prepare('SELECT max(at) AS at FROM honeypot').get() as { at: number | null }).at, history: history.view() }),
  };
}
export type Honeypot = ReturnType<typeof createHoneypot>;
