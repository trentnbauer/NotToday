// Checks the address, the header and what a wrong key gets against the real CrowdSec CTI. Run by CI. It needs no account, so a real answer isn't checked here.
import assert from 'node:assert/strict';
import { createCti } from '../server/cti.ts';
import { openDb } from '../server/db.ts';
import { openSettings, openVault } from '../server/settings.ts';

const db = openDb(':memory:'), look = createCti(db, openSettings(db, { CTI_KEY: 'x'.repeat(40) }, openVault(db, 'k'.repeat(32))));
await assert.rejects(look('1.1.1.1', true), /refused the CTI key/);
console.log('ok: CrowdSec answers, and refuses a wrong key');
