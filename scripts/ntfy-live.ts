// Sends an alert to a real ntfy server and reads it back. Run by CI: node scripts/ntfy-live.ts http://127.0.0.1:8099
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { openDb } from '../server/db.ts';
import { createPhone } from '../server/phone.ts';
import { openSettings, openVault } from '../server/settings.ts';

const url = `${process.argv[2]}/nottonight-${randomBytes(8).toString('hex')}`, db = openDb(':memory:'), settings = openSettings(db, {}, openVault(db, 'x'.repeat(32)));
settings.save({ NTFY_URL: url, TUNNEL_ENABLED: true, APP_HOSTNAME: 'nottonight.example.com' });
const phone = createPhone(db, settings), text = 'Wings can’t block properly: “ü”';
await phone.tell([{ key: 'x', text, since: Date.now() }]);
assert.deepEqual(phone.problems(), []);
const got = await (await fetch(`${url}/json?poll=1`)).json() as Record<string, unknown>;
assert.deepEqual([got.title, got.message, got.click], ['NotTonight', text, 'https://nottonight.example.com/']);
console.log('ntfy delivered the alert.');
