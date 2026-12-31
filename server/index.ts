import { createServer } from 'node:http';
import { join } from 'node:path';
import { tx } from '../lib/i18n.ts';
import { createHandler, version } from './app.ts';
import { BY_HAND, forgetRepeats } from './bans.ts';
import { checkAlerts } from './alerts.ts';
import { readAllowlists } from './allowlists.ts';
import { forgetAttacks, pollAttacks } from './attacks.ts';
import { createCountries } from './countries.ts';
import { createCves } from './cves.ts';
import { openDb } from './db.ts';
import { enginesFromEnv, poll, readMetrics } from './engines.ts';
import { refreshLists } from './lists.ts';
import { createBackups } from './backups.ts';
import { alertMail, createMail } from './mail.ts';
import { createHoneypot } from './honeypot-live.ts';
import { createPhone } from './phone.ts';
import { createProtect } from './protect.ts';
import { createReports } from './reports.ts';
import { createTraffic } from './traffic.ts';
import { createTunnel } from './tunnel.ts';
import { createWeekly } from './weekly.ts';
import { openSettings, openVault, secretKeys } from './settings.ts';

const { env } = process;
const port = Number(env.PORT || 3000), host = env.HOST || '0.0.0.0', dataDir = env.DATA_DIR || '.';
const db = openDb(join(dataDir, 'nottonight.db'));
const { key, old, done } = secretKeys(env, dataDir), settings = openSettings(db, env, openVault(db, key, old, done));
const engines = enginesFromEnv(env);
// An engine taken out of .env takes its bans with it. Its sharing is kept, in case it comes back.
db.prepare('DELETE FROM bans WHERE source NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify([BY_HAND, ...engines.map((e) => e.id)]));
db.prepare('DELETE FROM allowlists WHERE source NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify(engines.map((e) => e.id)));
if (!engines.length) console.log('No engines yet. Add CONFIG_INSTANCES_0_LAPI_URL and its login to .env (wiki: Installation).');
for (const e of engines) if (!e.password) console.log(`${e.name}: ${e.error}`);
if (env.APP_PASSWORD && env.APP_PASSWORD.length < 12) console.log('APP_PASSWORD is not used: it needs 12 characters or more.');

const tunnel = createTunnel(db, settings), honeypot = createHoneypot(db, settings), traffic = createTraffic(db, settings), mail = createMail(settings), backups = createBackups(db, settings, env.BACKUP_DIR || join(dataDir, 'backups'));
const countries = createCountries(db), cves = createCves(db), reports = createReports(db, settings), protect = createProtect(db, settings, engines), phone = createPhone(db, settings), weekly = createWeekly(db, settings, mail);
const server = createServer(createHandler({ db, engines, settings, tunnel, backups, protect, honeypot, traffic, cves, countries, phone, reports }))
  .listen(port, host, () => { console.log(`Listening on ${host}:${port} (version ${version})`); void tunnel.sync(); honeypot.sync(); });

const started = Date.now();
const minute = async (): Promise<void> => {
  await Promise.all([refreshLists(db), tunnel.sync(false), backups.tick(), traffic.tick(), protect.check(), ...engines.map((e) => readMetrics(e))]);
  const problem = backups.view().problem, open = Date.now() - started > 120_000 ? protect.problem() : '', fresh = checkAlerts(db, engines, started, Date.now(), [...(problem ? [['backup', tx('The last backup failed: {details}', { details: problem })] as [string, string]] : []), ...(open ? [['protect', open] as [string, string]] : []), ...phone.problems(), ...cves.warnings(), ...countries.problems()]);
  for (const a of fresh) console.log(a.text);
  await Promise.all([fresh.length ? alertMail(db, settings, mail, fresh.map((a) => a.text)) : null, phone.tell(fresh), weekly.tick()]);
  honeypot.tick();
  void cves.tick(); void countries.tick();
  forgetAttacks(db);
  forgetRepeats(db);
  void reports.tick();
  db.prepare("DELETE FROM stopped WHERE day < date('now', '-30 days')").run();
  db.prepare('DELETE FROM catches WHERE at < ?').run(Date.now() - 400 * 86_400_000);
};
const everyMinute = (): void => { minute().catch((err) => console.error(err)).finally(() => setTimeout(everyMinute, 60_000)); };
setTimeout(everyMinute, 5000);

const EVERY = 10_000;
const loop = (e: (typeof engines)[number]): void => { poll(db, e, settings.num('REPEAT_MAX_DAYS')).catch((err) => console.error(err)).finally(() => setTimeout(loop, EVERY, e)); };
engines.forEach(loop);
// Alerts and allowlists change less and can be long, so they are read once a minute.
const slowLoop = (e: (typeof engines)[number]): void => {
  pollAttacks(db, e).then(() => { if (e.password && !e.error) return readAllowlists(db, e); }).catch((err) => console.error(`${e.name}: its allowlists can't be read. ${(err as Error).message}`)).finally(() => setTimeout(slowLoop, 60_000, e));
};
engines.forEach(slowLoop);

// docker stop sends SIGTERM: finish open requests, then exit.
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { tunnel.stop(); honeypot.stop(); server.close(() => process.exit(0)); server.closeIdleConnections(); });
