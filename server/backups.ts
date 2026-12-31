// Backups: a copy of the database without secrets, passwords and sessions. Restoring copies the rows back, so nothing has to restart.
import { chmodSync, createReadStream, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';
import { gunzipSync, gzipSync } from 'node:zlib';
import { tx } from '../lib/i18n.ts';
import { log, UserError } from './bans.ts';
import { transaction } from './db.ts';
import type { Settings } from './settings.ts';

const NAME = /^nottonight-\d{4}-\d{2}-\d{2}T\d{6}-(daily|manual|before-restore)\.db\.gz$/;
const EVERY: Record<string, number> = { daily: 86_400_000, weekly: 7 * 86_400_000 };
/** Never in a backup, and never touched by a restore. */
const KEPT = ['secrets', 'sessions', 'traffic'];
const MOST = 500 * 1024 * 1024;

export function createBackups(db: DatabaseSync, settings: Settings, dir: string) {
  let problem = '', busy = false, retry = 0;
  const list = () => (existsSync(dir) ? readdirSync(dir) : []).filter((n) => NAME.test(n)).sort().reverse().map((name) => { const s = statSync(join(dir, name)); return { name, size: s.size, at: s.mtimeMs, kind: NAME.exec(name)![1] }; });
  const path = (name: unknown): string => { if (typeof name !== 'string' || !NAME.test(name) || !existsSync(join(dir, name))) throw new UserError(tx('That backup no longer exists.'), 404); return join(dir, name); };

  async function make(kind: 'daily' | 'manual' | 'before-restore'): Promise<string> {
    if (busy) throw new UserError(tx('A backup or restore is already running.'), 409);
    busy = true;
    const name = `nottonight-${new Date().toISOString().replace(/\.\d+Z/, '').replaceAll(':', '')}-${kind}.db.gz`, part = join(dir, `.part-${process.pid}`);
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      rmSync(part, { force: true });
      await backup(db, part);
      const copy = new DatabaseSync(part);
      try { copy.exec("PRAGMA journal_mode = DELETE; PRAGMA secure_delete = ON; DELETE FROM secrets; DELETE FROM sessions; DELETE FROM traffic; UPDATE users SET hash = '', codes = '[]', invite = ''; VACUUM;"); } finally { copy.close(); }
      // shortcut: the whole file in memory, fine up to a few hundred MB; stream it if the honeypot history outgrows that.
      writeFileSync(`${part}.gz`, gzipSync(readFileSync(part)), { mode: 0o600 });
      renameSync(`${part}.gz`, join(dir, name));
      problem = '';
      const keep = settings.num('BACKUP_KEEP');
      for (const old of list().filter((b) => b.kind === kind).slice(keep)) rmSync(join(dir, old.name), { force: true });
      return name;
    } catch (e) { problem = (e as Error).message; throw e; } finally { busy = false; for (const x of [part, `${part}.gz`, `${part}-journal`, `${part}-wal`, `${part}-shm`]) rmSync(x, { force: true }); }
  }

  return {
    list, make,
    view: () => ({ problem, backups: list() }),
    open: (name: unknown) => { const p = path(name); return { size: statSync(p).size, stream: createReadStream(p) }; },
    remove(name: unknown): void { rmSync(path(name)); log(db, String(name), tx('Backup removed')); },
    /** Runs from a timer: makes one when the last is old enough. A failure is kept for the alerts, never thrown. */
    async tick(now = Date.now()): Promise<void> {
      const every = EVERY[settings.get('BACKUP_EVERY')];
      if (!every || busy || now < retry) return;
      const last = list().find((b) => b.kind === 'daily');
      if (last && now - last.at < every - 60_000) return;
      retry = now + 3_600_000; // after a failure: an hour later, not every minute
      await make('daily').then((name) => console.log(`Backup made: ${name}`), (e) => console.log(`The backup failed: ${(e as Error).message}`));
    },
    /** Puts a backup back. Secrets stay as they are here, and everyone signs in again. */
    async restore(name: unknown, who: string): Promise<void> {
      const from = path(name), tmp = join(dir, `.restore-${process.pid}`);
      let file: Buffer, raw: Buffer;
      try { file = readFileSync(from); } catch { throw new UserError(tx('NotTonight can’t read that backup file. The Backups page of the wiki shows how to copy one in.')); }
      try { raw = gunzipSync(file, { maxOutputLength: MOST }); } catch { throw new UserError(tx('That backup is damaged.')); }
      await make('before-restore');
      busy = true;
      try {
        writeFileSync(tmp, raw, { mode: 0o600 });
        chmodSync(tmp, 0o600);
        const old = new DatabaseSync(tmp, { readOnly: true });
        try { if ((old.prepare('PRAGMA integrity_check').get() as { integrity_check: string }).integrity_check !== 'ok') throw new Error('damaged'); old.prepare('SELECT 1 FROM servers, links, history LIMIT 1').get(); } catch { throw new UserError(tx('That backup is damaged.')); } finally { old.close(); }
        db.prepare('ATTACH ? AS old').run(tmp);
        try {
          const tables = (schema: string) => new Set((db.prepare(`SELECT name FROM ${schema}.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).all() as { name: string }[]).map((x) => x.name));
          const columns = (schema: string, t: string) => (db.prepare(`SELECT name FROM pragma_table_info(?, ?)`).all(t, schema) as { name: string }[]).map((x) => x.name);
          const there = tables('old');
          db.exec('PRAGMA foreign_keys = OFF');
          transaction(db, () => {
            const mine = db.prepare('SELECT id, email, created, hash, codes, totp, step FROM users').all() as { id: number; email: string; created: number; hash: string; codes: string; totp: number; step: number }[];
            // Who can sign in stays as it is now: a passkey that was removed because it was stolen, or whose owner was removed, must not come back. Only a new server takes them from the backup.
            const kept = mine.length ? [...KEPT, 'passkeys'] : KEPT;
            for (const t of tables('main')) {
              if (kept.includes(t) || !there.has(t)) continue;
              const has = columns('old', t), both = columns('main', t).filter((c) => has.includes(c)).map((c) => `"${c}"`).join(', '), rows = t === 'settings' ? " WHERE name NOT LIKE 'state:%'" : ''; // what was made at Cloudflare is as it is now
              db.exec(`DELETE FROM main."${t}"${rows}; INSERT INTO main."${t}" (${both}) SELECT ${both} FROM old."${t}"${rows};`);
            }
            // People who are still the same keep their password and second steps. An authenticator app without its secret would lock its owner out.
            for (const u of mine) if (!db.prepare('UPDATE users SET hash = ?, codes = ?, totp = ?, step = ? WHERE id = ? AND (email = ? OR created = ?)').run(u.hash, u.codes, u.totp, u.step, u.id, u.email, u.created).changes) db.prepare('DELETE FROM passkeys WHERE user = ?').run(u.id);
            db.exec("UPDATE users SET totp = 0 WHERE totp = 1 AND 'totp:' || id NOT IN (SELECT name FROM secrets); DELETE FROM secrets WHERE name LIKE 'totp:%' AND substr(name, 6) NOT IN (SELECT id FROM users); DELETE FROM sessions;");
          });
        } finally { db.exec('PRAGMA foreign_keys = ON; DETACH old'); }
        log(db, String(name), tx('Backup restored'), who);
      } finally { busy = false; for (const x of [tmp, `${tmp}-journal`, `${tmp}-wal`, `${tmp}-shm`]) rmSync(x, { force: true }); }
    },
  };
}
export type Backups = ReturnType<typeof createBackups>;
