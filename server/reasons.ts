import { tx } from '../lib/i18n.ts';
import { holeName, holeOf } from './cves.ts';

type Alert = { scenario?: string; events?: { meta?: { key: string; value: string }[] | null }[] | null };

/** A rule's own name, such as crowdsecurity/ssh-bf. */
export const RULE = /^[\w.-]+\/[\w.:-]+$/;
/** How every text below starts. Anything else was typed by whoever made the ban, so people who aren't signed in don't see it (open.ts). */
export const PLAIN = /^(Tried|Asked for|Opened the fake|Opened Redis|Touched|Guessed|Looked for|Flooded|Failed Plex|Scraped|Scanned|Blocked by hand)\b/;

/** What an attacker did, in plain words. Saved in English and shown with tlog(). A scenario nobody described keeps CrowdSec's own name. */
export function reason(a: Alert, origin: string): string {
  const scenario = String(a.scenario ?? '').slice(0, 200);
  if (origin === 'cscli') return tx('Blocked by hand on the engine');
  const hole = holeOf(a);
  if (hole) return tx('Tried a known security hole ({name})', { name: holeName(hole) });
  const meta = (k: string) => a.events?.flatMap((e) => e.meta ?? []).find((m) => m.key === k)?.value ?? '';
  if (/honeypot/i.test(scenario)) {
    const path = meta('http_path');
    if (path && path !== '/') return tx('Asked for {path}', { path: path.slice(0, 80) });
    switch (meta('dest_port')) {
      case '21': return tx('Tried FTP');
      case '22': return tx('Tried SSH logins');
      case '23': return tx('Tried Telnet logins');
      case '80': case '443': return tx('Opened the fake website');
      case '1433': return tx('Tried Microsoft SQL');
      case '3306': return tx('Tried MySQL');
      case '3389': return tx('Tried Remote Desktop');
      case '5900': return tx('Tried VNC');
      case '6379': return tx('Opened Redis');
      default: return tx('Touched the honeypot');
    }
  }
  if (scenario === 'nottonight/sign-in') return tx('Guessed at the NotTonight sign-in');
  if (scenario === 'nottonight/probe') return tx('Looked for weak spots in NotTonight');
  if (scenario === 'nottonight/flood') return tx('Flooded NotTonight with requests');
  if (scenario === 'nottonight/firewall') return tx('Tried a known attack on NotTonight');
  if (/\s/.test(scenario)) return scenario; // a note someone typed, not a rule
  const s = scenario.toLowerCase().split('/').at(-1)!;
  if (/ssh/.test(s)) return tx('Guessed SSH passwords');
  if (/plex/.test(s)) return tx('Failed Plex logins');
  if (/cve|log4j|rce|exploit/.test(s)) return tx('Tried a known security hole ({name})', { name: s });
  if (/sqli/.test(s)) return tx('Tried to break into a database through a website');
  if (/xss/.test(s)) return tx('Tried to plant a script on a website');
  if (/path-traversal|sensitive-files|backdoors|admin-interface|probing/.test(s)) return tx('Looked for weak spots on a website');
  if (/crawl|scraping|bad-user-agent/.test(s)) return tx('Scraped a website');
  if (/portscan|scan-multi_ports|iptables-scan/.test(s)) return tx('Scanned for open ports');
  if (/bf|bruteforce|brute-force/.test(s)) return tx('Guessed passwords ({name})', { name: s });
  return scenario;
}
