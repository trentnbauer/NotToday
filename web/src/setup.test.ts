import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { ASKS, envText } from './setup.ts';

const ok = (name: string, value: string) => new RegExp(`^(?:${Object.values(ASKS).flat().find((a) => a.name === name)!.ok})$`, 'v').test(value); // as a browser reads a pattern

test('the app asks for exactly what each blocker’s compose file leaves to .env', () => {
  for (const [kind, asks] of Object.entries(ASKS)) {
    const wants = [...readFileSync(new URL(`../../blockers/${kind}.yaml`, import.meta.url), 'utf8').matchAll(/\$\{(\w+):-[^}]*\}/g)].map((m) => m[1]).filter((name) => !['APP_IMAGE', 'TZ', 'NO_NEW_PRIVILEGES'].includes(name));
    assert.deepEqual(['NOTTODAY_URL', 'NOTTODAY_KEY', ...asks.map((a) => a.name)].sort(), wants.sort(), kind);
  }
});

test('a setting is checked the way its blocker does', () => {
  assert.ok(ok('PROXMOX_URL', 'https://192.0.2.20:8006/') && !ok('PROXMOX_URL', 'http://192.0.2.20:8006') && !ok('UNIFI_URL', 'https://192.0.2.1/network'));
  assert.ok(ok('PROXMOX_TOKEN_ID', 'nottoday@pve!blocker') && !ok('PROXMOX_TOKEN_ID', 'nottoday@pve'));
  assert.ok(ok('CLOUDFLARE_ACCOUNT_ID', 'a1'.repeat(16)) && !ok('CLOUDFLARE_ACCOUNT_ID', 'a1'));
  assert.ok(ok('CLOUDFLARE_DOMAINS', 'example.com, example-2.org') && !ok('CLOUDFLARE_DOMAINS', 'https://example.com'));
  assert.ok(ok('UNIFI_FINGERPRINT', Array(32).fill('AB').join(':')) && !ok('UNIFI_FINGERPRINT', 'sha256'));
});

test('.env leaves out what is empty, and keeps special characters', () => {
  assert.equal(envText([['A', ' x '], ['B', ' '], ['C', 'a.com, b.com'], ['D', 'p$1']]), "A=x\nC='a.com, b.com'\nD='p$1'\n");
});
