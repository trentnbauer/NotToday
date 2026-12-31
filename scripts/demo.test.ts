import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createDemo, type Demo } from '../web/demo/demo.ts';
import type { State } from '../web/src/ui.ts';
import { build } from './demo.ts';

test('the demo builds, holds nothing private, and its few changes work', async (t) => {
  const out = mkdtempSync(join(tmpdir(), 'nt-'));
  t.after(() => rmSync(out, { recursive: true, force: true }));
  await build(out);
  for (const f of readdirSync(out, { recursive: true, encoding: 'utf8' }).filter((x) => x.endsWith('.js'))) assert.doesNotMatch(readFileSync(join(out, f), 'utf8'), /(from|import)\s*\(?'[^']+\.ts'/, f);
  const text = readFileSync(join(out, 'demo.json'), 'utf8'), data = JSON.parse(text) as Demo;
  for (const ip of text.match(/\b\d{1,3}(\.\d{1,3}){3}\b/g)!) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0|0\.0\.0)\./);
  for (const mail of text.match(/[\w.]+@[\w.]+\.\w+/g)!) assert.match(mail, /@(example\.com|192\.0\.2\.\d+)$/);

  const later = data.made + 90 * 86_400_000, ask = createDemo(data, later), state = () => ask('/api/state').body as State;
  assert.ok(Math.abs(state().bans[0].since - later) < 3_600_000 * 200); // the times moved along
  assert.ok(state().bans.length > 20 && state().servers.length === 4);
  for (const p of ['/api/backups', '/api/env', '/api/protection', '/api/releases']) assert.equal(ask(p).status, 200, p);
  const overview = ask('/api/overview', { hours: 24 }).body as { countries: unknown[]; typed: unknown[] };
  assert.ok(overview.countries.length > 5 && overview.typed.length > 3);
  assert.ok((ask('/api/honeypot', { hours: 0 }).body as { visits: number }).visits > 100);
  const seen = ask('/api/attacks', { starts: [later - 7 * 86_400_000, later - 86_400_000], source: '', q: '', limit: 25 }).body as { total: number; counts: number[]; rows: unknown[] };
  assert.ok(seen.rows.length === 25 && seen.counts[0] + seen.counts[1] === seen.total);
  const caught = state().bans.find((b) => b.sources.includes('honeypot'))!, about = ask('/api/address', { target: caught.value }).body as { usernames: unknown[]; alerts: { id: number }[] };
  assert.ok(about.usernames.length && about.alerts.length);
  assert.equal(ask('/api/attacks/one', { id: about.alerts[0].id }).status, 200);
  const first = state().bans[0].value;
  assert.deepEqual(ask('/api/unblock', { target: first }).body, { lifted: [first] });
  assert.ok(!state().bans.some((b) => b.value === first));
  assert.equal(ask('/api/block', { target: 'x', hours: 1 }).status, 400);
  assert.equal(ask('/api/block', { target: '203.0.113.9', hours: 1 }).status, 200);
  assert.equal(state().bans[0].value, '203.0.113.9');
  for (const p of ['/api/env/file', '/api/people/add', '/api/settings', '/api/backups/restore']) assert.equal(ask(p, {}).status, 403, p);
});
