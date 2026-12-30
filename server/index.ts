import { createServer } from 'node:http';
import { join } from 'node:path';
import { createHandler, version } from './app.ts';
import { secretKey } from './auth.ts';
import { BY_HAND } from './bans.ts';
import { openDb } from './db.ts';
import { enginesFromEnv, poll } from './engines.ts';

const { env } = process;
const port = Number(env.PORT || 3000), host = env.HOST || '0.0.0.0', dataDir = env.DATA_DIR || '.';
const db = openDb(join(dataDir, 'nottonight.db'));
const engines = enginesFromEnv(env);
// An engine taken out of .env takes its bans with it. Its sharing is kept, in case it comes back.
db.prepare('DELETE FROM bans WHERE source NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify([BY_HAND, ...engines.map((e) => e.id)]));
if (!engines.length) console.log('No engines yet. Add CONFIG_INSTANCES_0_LAPI_URL and its login to .env (wiki: Installation).');
for (const e of engines) if (!e.password) console.log(`${e.name}: ${e.error}`);
if ((env.APP_PASSWORD ?? '').length < 12) console.log('Nobody can sign in yet: put APP_PASSWORD, with 12 characters or more, in .env and restart.');

const server = createServer(createHandler({ db, engines, password: env.APP_PASSWORD ?? '', secret: secretKey(env, dataDir), trustProxy: env.TRUST_PROXY === 'true', blockingOff: env.BLOCKING_DISABLE === 'true' }))
  .listen(port, host, () => console.log(`Listening on ${host}:${port} (version ${version})`));

const EVERY = 10_000;
const loop = (e: (typeof engines)[number]): void => { poll(db, e).catch((err) => console.error(err)).finally(() => setTimeout(loop, EVERY, e)); };
engines.forEach(loop);

// docker stop sends SIGTERM: finish open requests, then exit.
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { server.close(() => process.exit(0)); server.closeIdleConnections(); });
