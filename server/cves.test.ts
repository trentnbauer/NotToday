import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { checkAlerts, openAlerts } from './alerts.ts';
import { createCves, holeOf, isIn, NEMESIIS_PATH, softwareName } from './cves.ts';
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

test('finds software by name, not by accident', () => {
  for (const [software, product, fits] of [
    ['wordpress', 'WordPress Core', true], ['WordPress 6.4.2', 'WordPress Core', true], ['Windows 11', 'Microsoft Windows', true], ['Synology DSM', 'Synology DiskStation Manager (DSM)', true], ['log4j', 'Apache Log4j2', true], ['n8n', 'n8n n8n', true],
    ['Plex', 'Acme Multiplex', false], ['.NET', 'Citrix NetScaler', false], ['Go', 'Google Chromium', false], ['Apache Tomcat', 'Apache HTTP Server', false], ['.*', 'Anything', false], ['6.4', 'Anything 6.4', false],
  ] as const) assert.equal(isIn(software, product), fits, `${software} in ${product}`);
  assert.equal(softwareName('  Home   Assistant '), 'Home Assistant');
  for (const bad of ['', '6.4', '...', 'x'.repeat(61), 5, null]) assert.throws(() => softwareName(bad), /name of a product/);
});

test('warns about new and tried holes in your software, once, and never says which software', () => {
  const db = openDb(':memory:'), cves = createCves(db), now = Date.now(), day = (n: number) => new Date(now - n * 86_400_000).toISOString().slice(0, 10);
  const hole = db.prepare("INSERT INTO cves VALUES (?, 'A hole', ?, ?, 0)"), run = (name: string) => db.prepare('INSERT INTO software VALUES (?, ?)').run(name, now), warned = () => cves.view().holes.filter((x) => x.warn).map((x) => x.id).sort();
  for (const [id, product, age] of [['CVE-2026-0001', 'Acme Blog', 2], ['CVE-2026-0002', 'Acme Blog', 3], ['CVE-2020-0003', 'Acme Blog', 2000], ['CVE-2026-0004', 'Other Thing', 1]] as const) hole.run(id, product, day(age));
  const check = () => checkAlerts(db, [], now, now, cves.warnings());
  assert.deepEqual(check(), []);
  run('blog');
  assert.throws(() => run('Blog'), /UNIQUE/);
  assert.deepEqual(warned(), ['CVE-2026-0001', 'CVE-2026-0002']); // the old one is known, but no warning
  assert.deepEqual(cves.view().software.map((s) => [s.name, s.n]), [['blog', 3]]);
  const [first, ...rest] = check();
  assert.equal(rest.length, 0, 'one message for both');
  assert.doesNotMatch(first.text, /blog|CVE/i);
  assert.deepEqual(check(), []);
  db.prepare("INSERT INTO attacks (source, alert, at, raised, cve) VALUES ('e', 1, 5, '', 'CVE-2020-0003')").run();
  const tried = check();
  assert.deepEqual(tried.map((a) => a.key), ['tried:CVE-2020-0003']);
  assert.match(tried[0].text, /^Someone tried/);
  assert.doesNotMatch(tried[0].text, /blog|CVE/i);
  for (const id of ['CVE-2026-0001', 'CVE-2020-0003']) cves.check(id, true);
  cves.settle();
  assert.deepEqual(warned(), ['CVE-2026-0002']);
  assert.deepEqual(openAlerts(db).map((a) => a.key), ['hole:CVE-2026-0002']);
  cves.check('CVE-2026-0001', false);
  assert.deepEqual(warned(), ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.throws(() => cves.check("x'", true), /not a CVE/);
  db.exec('DELETE FROM software');
  cves.settle();
  assert.deepEqual([warned(), openAlerts(db)], [[], []]);
});
