// Addresses and networks, IPv4 and IPv6. A network is its family, its first address as a number, and its prefix length.
import { isIP } from 'node:net';

export type Net = { v: 4 | 6; start: bigint; len: number };
const width = (v: 4 | 6) => (v === 4 ? 32 : 128);

function toNumber(ip: string): [4 | 6, bigint] | null {
  if (isIP(ip) === 4) return [4, ip.split('.').reduce((n, x) => (n << 8n) + BigInt(x), 0n)];
  if (isIP(ip) !== 6 || ip.includes('%')) return null;
  const [head, tail] = new URL(`http://[${ip}]`).hostname.slice(1, -1).split('::'); // the URL parser writes it in its short form, without dots
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const n = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t].reduce((a, x) => (a << 16n) + BigInt(`0x${x}`), 0n);
  return n >> 32n === 0xffffn ? [4, n & 0xffffffffn] : [6, n]; // ::ffff:1.2.3.4 is 1.2.3.4
}

/** "1.2.3.4", "1.2.3.0/24" or the same in IPv6, else null. Bits after the prefix are cleared. */
export function parseNet(text: string): Net | null {
  const m = /^([0-9a-fA-F:.]+)(?:\/(\d{1,3}))?$/.exec(text.trim());
  const ip = m && toNumber(m[1]);
  if (!m || !ip) return null;
  const [v, n] = ip, mapped = v === 4 && m[1].includes(':') ? 96 : 0;
  const len = m[2] === undefined ? width(v) : Number(m[2]) - mapped;
  if (len < 0 || len > width(v)) return null;
  const host = BigInt(width(v) - len);
  return { v, start: (n >> host) << host, len };
}

export function formatNet({ v, start, len }: Net): string {
  const ip = v === 4
    ? [24n, 16n, 8n, 0n].map((s) => (start >> s) & 255n).join('.')
    : new URL(`http://[${Array.from({ length: 8 }, (_, i) => ((start >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':')}]`).hostname.slice(1, -1);
  return len === width(v) ? ip : `${ip}/${len}`;
}

/** Whether network a holds all of b. */
export const contains = (a: Net, b: Net) => a.v === b.v && a.len <= b.len && (b.start >> BigInt(width(a.v) - a.len)) === (a.start >> BigInt(width(a.v) - a.len));

/** What is left of net once every allowed network is cut out of it. */
export function subtract(net: Net, allowed: Net[]): Net[] {
  const hit = allowed.filter((a) => contains(a, net) || contains(net, a));
  if (!hit.length) return [net];
  if (hit.some((a) => contains(a, net))) return [];
  const len = net.len + 1, half = 1n << BigInt(width(net.v) - len);
  return [net.start, net.start + half].flatMap((start) => subtract({ v: net.v, start, len }, hit));
}

/** Allowed networks, sorted and without overlap, so the few that touch a network are found without trying them all. */
export function allowIndex(allowed: Net[]): (net: Net) => Net[] {
  const sorted = { 4: [] as Net[], 6: [] as Net[] };
  for (const n of [...allowed].sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.len - b.len))) {
    const last = sorted[n.v].at(-1);
    if (!last || !contains(last, n)) sorted[n.v].push(n);
  }
  return (net) => {
    const list = sorted[net.v];
    let lo = 0, hi = list.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid].start <= net.start) lo = mid + 1; else hi = mid; }
    const hit = lo && contains(list[lo - 1], net) ? [list[lo - 1]] : lo && list[lo - 1].start === net.start ? [list[lo - 1]] : [];
    for (let i = lo; i < list.length && contains(net, list[i]); i++) hit.push(list[i]);
    return hit;
  };
}

const nets = (list: string) => list.split(' ').map((x) => parseNet(x)!);
/** Home, private and other addresses that are never on the internet: always let through. */
export const PRIVATE = nets('0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/3 ::/127 fc00::/7 fe80::/10 ff00::/8');
export const isPrivate = (n: Net) => PRIVATE.some((p) => contains(p, n));
/** Too much of the internet for one ban: a typo here could lock everyone out. */
export const tooBroad = (n: Net) => n.len < (n.v === 4 ? 8 : 16);
/** How much a written network holds, where 1 is the biggest one ban may be: a /8, or a /16 for IPv6. */
export const sizeOf = (net: string): number => { const [ip, len] = net.split('/'), v6 = ip.includes(':'); return 2 ** ((v6 ? 16 : 8) - Number(len ?? (v6 ? 128 : 32))); };
