// A QR code for the authenticator app, made here in the browser so the secret goes nowhere else.
// Byte mode, error correction L, versions 1 to 10 (271 bytes), always mask 0. Follows ISO/IEC 18004.
const ECC = [7, 10, 15, 20, 26, 18, 20, 24, 30, 18], BLOCKS = [1, 1, 1, 1, 1, 2, 2, 2, 2, 4];
const spots = (v: number): number[] => { if (v === 1) return []; const n = Math.floor(v / 7) + 2, last = v * 4 + 10, step = n === 2 ? 0 : Math.ceil((last - 6) / (n - 1) / 2) * 2; return [6, ...Array.from({ length: n - 1 }, (_, i) => last - step * (n - 2 - i))]; };
/** How many bytes fit in all, once the fixed patterns are taken off. */
const room = (v: number): number => { let n = (16 * v + 128) * v + 64; if (v > 1) { const a = Math.floor(v / 7) + 2; n -= (25 * a - 10) * a - 55; if (v > 6) n -= 36; } return n >> 3; };
const times = (a: number, b: number): number => { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((b >>> i) & 1) * a; } return z; };

/** Rows of dark (true) and light squares, or null when the text is too long. */
export function qr(text: string): boolean[][] | null {
  const bytes = [...new TextEncoder().encode(text)];
  const v = ECC.findIndex((e, i) => bytes.length + (i > 8 ? 3 : 2) <= room(i + 1) - e * BLOCKS[i]) + 1;
  if (!v) return null;
  const ecc = ECC[v - 1], blocks = BLOCKS[v - 1], total = room(v), fits = total - ecc * blocks, size = v * 4 + 17;
  // The data: mode, length, bytes, end mark, padding.
  const bits: number[] = [], put = (x: number, n: number) => { for (let i = n - 1; i >= 0; i--) bits.push((x >>> i) & 1); };
  put(4, 4); put(bytes.length, v > 9 ? 16 : 8); for (const b of bytes) put(b, 8);
  put(0, Math.min(4, fits * 8 - bits.length)); put(0, (8 - (bits.length % 8)) % 8);
  for (let p = 0xec; bits.length < fits * 8; p ^= 0xec ^ 0x11) put(p, 8);
  const data = Array.from({ length: fits }, (_, i) => bits.slice(i * 8, i * 8 + 8).reduce((a, b) => a * 2 + b, 0));
  // Error correction, per block, then the blocks woven together.
  const div = Array<number>(ecc).fill(0); div[ecc - 1] = 1;
  for (let i = 0, root = 1; i < ecc; i++, root = times(root, 2)) for (let j = 0; j < ecc; j++) div[j] = times(div[j], root) ^ (div[j + 1] ?? 0);
  const short = blocks - (total % blocks), len = Math.floor(total / blocks), all: { d: number[]; e: number[] }[] = [];
  for (let i = 0, k = 0; i < blocks; i++) {
    const d = data.slice(k, k += len - ecc + (i < short ? 0 : 1)), e = Array<number>(ecc).fill(0);
    for (const b of d) { const f = b ^ e.shift()!; e.push(0); div.forEach((c, j) => { e[j] ^= times(c, f); }); }
    all.push({ d, e });
  }
  const out: number[] = [];
  for (let i = 0; i <= len - ecc; i++) for (const b of all) if (i < b.d.length) out.push(b.d[i]);
  for (let i = 0; i < ecc; i++) for (const b of all) out.push(b.e[i]);
  // The fixed patterns.
  const m = Array.from({ length: size }, () => Array<boolean>(size).fill(false)), fixed = m.map((r) => [...r]);
  const set = (x: number, y: number, dark: boolean) => { if (x >= 0 && y >= 0 && x < size && y < size) { m[y][x] = dark; fixed[y][x] = true; } };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) for (let y = -4; y <= 4; y++) for (let x = -4; x <= 4; x++) { const d = Math.max(Math.abs(x), Math.abs(y)); set(cx + x, cy + y, d !== 2 && d !== 4); }
  const at = spots(v), end = at.length - 1;
  at.forEach((cy, i) => at.forEach((cx, j) => { if (!(i === 0 && (j === 0 || j === end)) && !(i === end && j === 0)) for (let y = -2; y <= 2; y++) for (let x = -2; x <= 2; x++) set(cx + x, cy + y, Math.max(Math.abs(x), Math.abs(y)) !== 1); }));
  const format = 0x77c4, bit = (x: number, i: number) => ((x >>> i) & 1) === 1; // level L, mask 0
  for (let i = 0; i < 6; i++) set(8, i, bit(format, i));
  set(8, 7, bit(format, 6)); set(8, 8, bit(format, 7)); set(7, 8, bit(format, 8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, bit(format, i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(format, i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(format, i));
  set(8, size - 8, true);
  if (v > 6) { let r = v; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25); const w = (v << 12) | r; for (let i = 0; i < 18; i++) { const a = size - 11 + (i % 3), b = Math.floor(i / 3); set(a, b, bit(w, i)); set(b, a, bit(w, i)); } }
  // The data, up and down in pairs of columns from the right.
  let k = 0;
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right = 5;
    for (let i = 0; i < size; i++) for (const x of [right, right - 1]) {
      const y = ((right + 1) & 2) === 0 ? size - 1 - i : i;
      if (fixed[y][x]) continue;
      m[y][x] = (k < out.length * 8 && bit(out[k >> 3], 7 - (k & 7))) !== ((x + y) % 2 === 0);
      k++;
    }
  }
  return m;
}
