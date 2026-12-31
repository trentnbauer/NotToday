import assert from 'node:assert/strict';
import { test } from 'node:test';
import { latest, tabOf } from './ui.ts';

test('an address that names no tab opens the first one', () => {
  const tabs = { general: 1, account: 2 };
  assert.equal(tabOf(tabs, '#settings/account'), 'account');
  for (const hash of ['', '#settings', '#settings/nothing', '#settings/constructor', '#settings/__proto__']) assert.equal(tabOf(tabs, hash), 'general', hash);
});

test('the latest ban is found among very many', () => {
  assert.equal(latest(Array.from({ length: 300_000 }, (_, i) => ({ since: i }))), 299_999);
});
