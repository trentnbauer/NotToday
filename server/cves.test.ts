import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createCves, holeOf, NEMESIIS_PATH } from './cves.ts';
import { openDb } from './db.ts';
import { reason } from './reasons.ts';

const alert = (scenario: string, ...meta: [string, string][]) => ({ scenario, events: [{ meta: meta.map(([key, value]) => ({ key, value })) }] });
const NEMESIIS = 'CVE-2026-142748';
// The start of the harmless request CrowdSec tests its own rule with, and its variants.
const TRIES = ['1)', '%26H1)', "1)'x", '1):%20REM%20x'].map((x) => `/(X(A))/:%E2%80%9D,${x}%E2%80%A8%23If%20P=0%E2%80%A8/.../Windows/WinSxS/x/default.aspx/s/..`);

test('knows the hole from the rule, from what the engine noted, or from the address', () => {
  for (const [a, id] of [
    [alert('crowdsecurity/vpatch-CVE-2026-142748'), NEMESIIS], [alert('crowdsecurity/apache_log4j2_cve-2021-44228'), 'CVE-2021-44228'], [alert('crowdsecurity/http-cve-probing', ['cve', 'CVE-2024-4577']), 'CVE-2024-4577'],
    [alert('crowdsecurity/appsec-vpatch', ['rule_name', 'crowdsecurity/vpatch-CVE-2023-22515']), 'CVE-2023-22515'], ...TRIES.map((p) => [alert('trentnbauer/honeypot', ['http_path', p]), NEMESIIS] as const),
    [alert('crowdsecurity/http-probing', ['http_path', '/cve-2021-44228'], ['http_path', '/%E2%80%9Cquoted%E2%80%9D,%20(1)'], ['http_path', '/%zz%E2']), ''], [alert('crowdsecurity/http-cve-probing'), ''], [{ events: null }, ''],
  ] as const) assert.equal(holeOf(a as Parameters<typeof holeOf>[0]), id, JSON.stringify(a));
  assert.equal(reason(alert('trentnbauer/honeypot', ['http_path', TRIES[0]]), 'crowdsec'), 'Tried a known security hole (NemesIIS, CVE-2026-142748)');
  assert.equal(reason(alert('trentnbauer/honeypot', ['http_path', '/.env']), 'crowdsec'), 'Asked for /.env');
});

test('the rule in the wiki looks for the same thing', () => {
  const wiki = /matches `\(\?i\)(.+)`/.exec(readFileSync(new URL('../docs/wiki/Security-holes.md', import.meta.url), 'utf8'))![1];
  assert.equal(new RegExp(wiki.replace(/\\x\{(\w+)\}/g, (_, x: string) => `\\u${x.padStart(4, '0')}`), 'i').source, NEMESIIS_PATH.source);
});

test('reads both lists once a day, and keeps the last good copy', async () => {
  const db = openDb(':memory:'), H = 3_600_000;
  let asked = 0, kev: unknown = { vulnerabilities: [{ cveID: NEMESIIS, vulnerabilityName: 'Code Injection', vendorProject: 'Microsoft', product: '.NET Framework', dateAdded: '2026-12-09', knownRansomwareCampaignUse: 'Known' }, { cveID: 'CVE-2023-4966', vulnerabilityName: 'Overflow', dateAdded: '2023-10-18' }, { cveID: '<b>' }, null] };
  const label = (id: string) => ({ labels: { label: 'A rule', classification: [`cve.${id}`, 'attack.T1190'] } });
  const hub = { scenarios: { 'crowdsecurity/a': label('CVE-2021-44228'), 'crowdsecurity/b': { labels: null } }, 'appsec-rules': { 'crowdsecurity/c': label(NEMESIIS) } };
  const cves = createCves(db, (async (url: string) => { asked++; return Response.json(url.includes('kev') ? kev : hub); }) as typeof fetch);
  db.prepare("INSERT INTO attacks (source, alert, at, raised, cve) VALUES ('e', 1, 5, '', 'CVE-2021-44228')").run();
  await cves.tick(H);
  assert.deepEqual(cves.view().holes.map((x) => [x.id, x.name, x.log, x.waf, x.n]), [['CVE-2021-44228', 'Log4Shell: A rule', 1, 0, 1], [NEMESIIS, 'NemesIIS: Code Injection', 0, 1, 0], ['CVE-2023-4966', 'Overflow', 0, 0, 0]]);
  await cves.tick(2 * H);
  assert.equal(asked, 2, 'not again on the same day');
  kev = {};
  await cves.tick(26 * H);
  assert.match(cves.view().error, /CISA.*nothing in it/);
  assert.equal(cves.view().holes.length, 3);
  kev = null;
  await cves.tick(27 * H + 1);
  assert.equal(asked, 6, 'tried again after an hour');
  assert.equal(cves.view().holes.length, 3);
});
