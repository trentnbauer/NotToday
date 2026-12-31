// Known security holes: which one an alert is about, and the lists of them, read again every day.
// The names come from CISA's list of holes that are really being used, the detection rules from CrowdSec's Hub. The rules run in the engines, not here.
import type { DatabaseSync } from 'node:sqlite';
import { tx } from '../lib/i18n.ts';
import { transaction } from './db.ts';
import { type Alert, explain } from './engines.ts';

const NEMESIIS = 'CVE-2026-142748', NICK: Record<string, string> = { [NEMESIIS]: 'NemesIIS', 'CVE-2021-44228': 'Log4Shell' };
/** A hole's number, after the name people know it by. */
export const holeName = (id: string) => (NICK[id] ? `${NICK[id]}, ${id}` : id);

/** NemesIIS closes a quote in the address and starts a new line of code: a quote, a comma, a number, a bracket, a line break. The same pattern is in the wiki's rule for engines (Security-holes.md). */
export const NEMESIIS_PATH = /(?:["\u201c\u201d\uff02]|%u(?:201[cd]|ff02)|\\xe2\\x80\\x9[cd])[^,)]{0,20},[^)]{1,40}\)[^\r\n\u0085\u2028\u2029]{0,200}?(?:[\r\n\u0085\u2028\u2029]|%u202[89]|\\xe2\\x80\\xa[89])/i;
const decoded = (s: string) => s.replace(/(?:%[0-9a-f]{2})+/gi, (x) => { try { return decodeURIComponent(x); } catch { return x; } });
const numberIn = (s: string) => { const m = /cve[-_](\d{4})[-_](\d{4,7})(?!\d)/i.exec(s); return m ? `CVE-${m[1]}-${m[2]}` : ''; };

/** The hole someone tried to use, or nothing. The rule's name says it, or what the engine noted, or the address they asked for. */
export function holeOf(a: Pick<Alert, 'scenario' | 'events'>): string {
  const own = numberIn(String(a.scenario ?? ''));
  if (own) return own;
  const meta = (Array.isArray(a.events) ? a.events : []).flatMap((e) => e?.meta ?? []), of = (...keys: string[]) => meta.filter((m) => keys.includes(m?.key)).map((m) => String(m.value));
  return of('cve', 'rule_name').map(numberIn).find(Boolean) ?? (of('http_path', 'target_uri').some((p) => NEMESIIS_PATH.test(decoded(p.slice(0, 8192)))) ? NEMESIIS : '');
}

const KNOWN = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json', HUB = 'https://raw.githubusercontent.com/crowdsecurity/hub/master/.index.json';
const text = (v: unknown, max = 200) => (typeof v === 'string' ? v.slice(0, max) : ''), ID = /^CVE-\d{4}-\d{4,7}$/;
type Rule = { description?: unknown; labels?: { label?: unknown; classification?: unknown } };
export type Hole = { id: string; name: string; product: string; added: string; ransom: number; log: number; waf: number; n: number; last: number | null };

export function createCves(db: DatabaseSync, doFetch: typeof fetch = fetch) {
  let next = 0, read: number | null = null, error = '';
  const get = async (url: string): Promise<Record<string, unknown>> => {
    const r = await doFetch(url, { headers: { 'user-agent': 'nottonight' }, signal: AbortSignal.timeout(60_000) });
    if (!r.ok) throw new Error(tx('It answered with an error ({status}).', { status: r.status }));
    return await r.json() as Record<string, unknown> ?? {};
  };
  /** Replaces a table with what was just read. An empty answer is a mistake, so what was there stays. */
  const replace = (table: 'cves' | 'cve_rules', rows: (string | number)[][]) => {
    if (!rows.length) throw new Error(tx('There was nothing in it.'));
    transaction(db, () => {
      db.exec(`DELETE FROM ${table}`);
      const add = db.prepare(`INSERT OR REPLACE INTO ${table} VALUES (${rows[0].map(() => '?').join(', ')})`);
      for (const r of rows) add.run(...r);
    });
  };
  const known = async () => {
    const list = (await get(KNOWN)).vulnerabilities as Record<string, unknown>[];
    replace('cves', (Array.isArray(list) ? list : []).filter((v) => ID.test(text(v?.cveID))).map((v) => [text(v.cveID), text(v.vulnerabilityName), [text(v.vendorProject), text(v.product)].filter(Boolean).join(' '), text(v.dateAdded, 10), Number(v.knownRansomwareCampaignUse === 'Known')]));
  };
  const rules = async () => {
    const hub = await get(HUB);
    replace('cve_rules', (['scenarios', 'appsec-rules'] as const).flatMap((kind) => Object.entries((hub[kind] ?? {}) as Record<string, Rule>).flatMap(([name, r]) => {
      const c = r?.labels?.classification;
      return (Array.isArray(c) ? c : []).map((x) => text(x).replace(/^cve\./i, '').toUpperCase()).filter((x) => ID.test(x)).map((id) => [id, text(name), Number(kind === 'appsec-rules'), text(r.labels?.label) || text(r.description)]);
    })));
  };
  return {
    /** Reads both lists once a day, or an hour after it went wrong. Never throws. */
    async tick(now = Date.now()): Promise<void> {
      if (now < next) return;
      next = now + 24 * 3_600_000;
      const failed: string[] = [];
      for (const [who, job] of [['CISA', known], ['CrowdSec Hub', rules]] as const) try { await job(); } catch (e) { failed.push(`${who}: ${explain(e, 60)}`); }
      if (failed.length) next = now + 3_600_000; else read = now;
      if (failed.length && !error) console.log(`The lists of security holes can't be read. ${failed.join(' ')}`);
      error = failed[0] ?? '';
    },
    /** Every known hole: the ones tried here first, then the newest. */
    view(): { read: number | null; error: string; holes: Hole[] } {
      const holes = db.prepare(`WITH rules AS (SELECT cve, max(about) AS about, max(NOT waf) AS log, max(waf) AS waf FROM cve_rules GROUP BY cve),
        tried AS (SELECT cve, count(*) AS n, max(at) AS last FROM attacks WHERE cve <> '' GROUP BY cve),
        ids AS (SELECT id FROM cves UNION SELECT cve FROM rules UNION SELECT cve FROM tried)
        SELECT ids.id, coalesce(c.name, r.about, '') AS name, coalesce(c.product, '') AS product, coalesce(c.added, '') AS added, coalesce(c.ransom, 0) AS ransom, coalesce(r.log, 0) AS log, coalesce(r.waf, 0) AS waf, coalesce(t.n, 0) AS n, t.last
        FROM ids LEFT JOIN cves c ON c.id = ids.id LEFT JOIN rules r ON r.cve = ids.id LEFT JOIN tried t ON t.cve = ids.id ORDER BY t.last IS NULL, t.last DESC, added DESC, ids.id DESC`).all() as Hole[];
      return { read, error, holes: holes.map((x) => (NICK[x.id] ? { ...x, name: `${NICK[x.id]}: ${x.name}` } : x)) };
    },
  };
}
export type Cves = ReturnType<typeof createCves>;
