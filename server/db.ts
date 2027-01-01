import { DatabaseSync } from 'node:sqlite';

/** Opens the database, making its tables on first start. */
export function openDb(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  const fresh = !db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'stops'").get();
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS bans (source TEXT, value TEXT, until INTEGER, since INTEGER, reason TEXT, scenario TEXT, attempts INTEGER, country TEXT, PRIMARY KEY (source, value));
    CREATE TABLE IF NOT EXISTS repeats (value TEXT, source TEXT, times INTEGER, until INTEGER, own INTEGER, PRIMARY KEY (value, source));
    CREATE TABLE IF NOT EXISTS replicated (source TEXT, destination TEXT, value TEXT, decision INTEGER, until INTEGER, PRIMARY KEY (source, destination, value));
    CREATE TABLE IF NOT EXISTS engine_links (source TEXT, destination TEXT, PRIMARY KEY (source, destination));
    CREATE TABLE IF NOT EXISTS reports (ip TEXT PRIMARY KEY, at INTEGER);
    CREATE TABLE IF NOT EXISTS cti (ip TEXT PRIMARY KEY, at INTEGER, report TEXT);
    CREATE TABLE IF NOT EXISTS servers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, hash TEXT UNIQUE, mode TEXT DEFAULT 'test', max INTEGER DEFAULT 5000,
      served TEXT DEFAULT '[]', seen INTEGER, applied INTEGER, stopped INTEGER DEFAULT 0, day TEXT);
    CREATE TABLE IF NOT EXISTS stopped (day TEXT, server INTEGER REFERENCES servers(id) ON DELETE CASCADE, n INTEGER, PRIMARY KEY (day, server));
    CREATE TABLE IF NOT EXISTS stops (at INTEGER, server INTEGER REFERENCES servers(id) ON DELETE CASCADE, n INTEGER, PRIMARY KEY (at, server));
    CREATE TABLE IF NOT EXISTS links (source TEXT, server INTEGER REFERENCES servers(id) ON DELETE CASCADE, PRIMARY KEY (source, server));
    CREATE TABLE IF NOT EXISTS aims (value TEXT PRIMARY KEY, servers TEXT);
    CREATE TABLE IF NOT EXISTS never (target TEXT PRIMARY KEY, note TEXT);
    CREATE TABLE IF NOT EXISTS unblocks (target TEXT PRIMARY KEY, at INTEGER);
    CREATE TABLE IF NOT EXISTS keys (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, hash TEXT UNIQUE, scope TEXT);
    CREATE TABLE IF NOT EXISTS lists (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, use TEXT, url TEXT, typed TEXT, entries TEXT DEFAULT '[]', bad INTEGER DEFAULT 0, read INTEGER, next INTEGER DEFAULT 0, error TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS catches (at INTEGER, source TEXT, value TEXT, country TEXT, reason TEXT, PRIMARY KEY (at, source, value));
    CREATE TABLE IF NOT EXISTS traffic (day TEXT, source TEXT, value TEXT, country TEXT DEFAULT '', passed INTEGER, stopped INTEGER, PRIMARY KEY (day, source, value));
    CREATE TABLE IF NOT EXISTS places (ip TEXT PRIMARY KEY, country TEXT);
    CREATE TABLE IF NOT EXISTS honeypot (key INTEGER PRIMARY KEY, at INTEGER, ip TEXT, port INTEGER, visit INTEGER, username TEXT, password TEXT, command TEXT, detail TEXT);
    CREATE INDEX IF NOT EXISTS honeypot_at ON honeypot (at);
    CREATE INDEX IF NOT EXISTS honeypot_ip ON honeypot (ip);
    CREATE INDEX IF NOT EXISTS catches_value ON catches (value);
    CREATE TABLE IF NOT EXISTS attacks (id INTEGER PRIMARY KEY, source TEXT, alert INTEGER, at INTEGER, value TEXT, country TEXT, network TEXT, reason TEXT, scenario TEXT, attempts INTEGER, banned INTEGER, raised TEXT, UNIQUE (source, alert, raised));
    CREATE INDEX IF NOT EXISTS attacks_at ON attacks (at);
    CREATE INDEX IF NOT EXISTS attacks_value ON attacks (value);
    CREATE TABLE IF NOT EXISTS cves (id TEXT PRIMARY KEY, name TEXT, product TEXT, added TEXT, ransom INTEGER);
    CREATE TABLE IF NOT EXISTS cve_rules (cve TEXT, rule TEXT, waf INTEGER, about TEXT, PRIMARY KEY (cve, rule));
    CREATE TABLE IF NOT EXISTS software (name TEXT PRIMARY KEY COLLATE NOCASE, since INTEGER);
    CREATE TABLE IF NOT EXISTS checked (cve TEXT PRIMARY KEY, at INTEGER);
    CREATE TABLE IF NOT EXISTS allowlists (source TEXT, name TEXT, note TEXT, entries TEXT, used INTEGER DEFAULT 0, PRIMARY KEY (source, name));
    CREATE TABLE IF NOT EXISTS countries (code TEXT PRIMARY KEY, entries TEXT, n INTEGER, v4 REAL, v6 REAL, read INTEGER, next INTEGER, error TEXT);
    CREATE TABLE IF NOT EXISTS alerts (key TEXT PRIMARY KEY, text TEXT, since INTEGER);
    CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, target TEXT, text TEXT, who TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, name TEXT DEFAULT '', hash TEXT DEFAULT '', totp INTEGER DEFAULT 0, step INTEGER DEFAULT 0, codes TEXT DEFAULT '[]', created INTEGER, seen INTEGER, invite TEXT DEFAULT '', until INTEGER DEFAULT 0, lang TEXT DEFAULT '', locale TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, user INTEGER, key TEXT, counter INTEGER, name TEXT, at INTEGER);
    CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user INTEGER, at INTEGER, until INTEGER, how TEXT, strong INTEGER, ip TEXT, agent TEXT);
  `);
  // Columns that came later.
  for (const [t, c] of [['history', 'who'], ['users', 'lang'], ['users', 'locale'], ['attacks', 'cve'], ['attacks', 'service']]) if (!db.prepare('SELECT 1 FROM pragma_table_info(?) WHERE name = ?').get(t, c)) db.exec(`ALTER TABLE ${t} ADD COLUMN ${c} TEXT DEFAULT ''`);
  // Connections stopped used to be counted per day. Today and yesterday are left out: nobody knows at which hour they were.
  if (fresh) db.exec("INSERT INTO stops SELECT unixepoch(day || ' 12:00', 'utc') * 1000, server, n FROM stopped WHERE day < date('now', 'localtime', '-1 day')");
  // Which scenario caught someone. For what was caught before this was kept, the alerts know.
  if (!db.prepare("SELECT 1 FROM pragma_table_info('catches') WHERE name = 'scenario'").get()) db.exec(`ALTER TABLE catches ADD COLUMN scenario TEXT DEFAULT '';
    UPDATE catches SET scenario = coalesce((SELECT scenario FROM attacks a WHERE a.value = catches.value AND a.source = catches.source AND a.reason = catches.reason LIMIT 1), '')`);
  // What a blocker is, whether it can count, what is wrong with it, and whether it counts visitors, and whether it checks for a person instead of blocking.
  // Then the countries it blocks, and how much of that it says is in place (NULL: it never said, so it is too old to do it).
  for (const [name, type] of [['kind', "TEXT DEFAULT 'linux'"], ['counts', 'INTEGER DEFAULT 1'], ['problem', "TEXT DEFAULT ''"], ['trouble', 'INTEGER'], ['traffic', 'INTEGER DEFAULT 0'], ['challenge', 'INTEGER DEFAULT 0'], ['countries', "TEXT DEFAULT ''"], ['lands', 'INTEGER'], ['addr', "TEXT DEFAULT ''"], ['able', 'INTEGER DEFAULT 0']]) if (!db.prepare("SELECT 1 FROM pragma_table_info('servers') WHERE name = ?").get(name)) db.exec(`ALTER TABLE servers ADD COLUMN ${name} ${type}`);
  // Where addresses are, from the bans read before this table existed.
  db.exec("INSERT OR IGNORE INTO places SELECT value, max(country) FROM catches WHERE country <> '' GROUP BY value");
  return db;
}

/** Runs fn as one change: all of it is saved, or none. */
export function transaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try { const out = fn(); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; }
}
