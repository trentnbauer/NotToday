// The world map: a dot in the middle of each country, bigger when more came from there.
import { tl } from '../../lib/i18n.ts';
import { country, num } from './ui.ts';
import { LAND, MIDDLE, SIZE } from './world.ts';

const svg = (tag: string, props: Record<string, unknown>, ...kids: (SVGElement | string)[]): SVGElement => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(props)) el.setAttribute(k, String(v));
  el.append(...kids);
  return el;
};
export type Place = { country: string; n: number };

/** `what` says what is counted, in a whole sentence with {country} and {n}. */
export function worldMap(places: Place[], what: (v: { country: string; n: string }) => string): SVGElement {
  const scale = matchMedia('(max-width: 760px)').matches ? 1.9 : 1, font = 15 * scale, known = places.filter((p) => MIDDLE[p.country]), most = Math.max(1, ...known.map((p) => p.n));
  const text = (p: Place) => what({ country: country(p.country), n: num(p.n) });
  const dots = known.map((p) => { const [x, y] = MIDDLE[p.country]; return { p, x, y, r: scale * (4 + 18 * Math.sqrt(p.n / most)) }; }); // the area shows the number
  type Box = [number, number, number, number];
  const taken: Box[] = dots.map((d) => [d.x - d.r, d.y - d.r, d.x + d.r, d.y + d.r]), labels: SVGElement[] = [];
  for (const d of dots.slice(0, 3)) {
    // The biggest three get their name next to them, on a side where nothing is in the way.
    const label = `${country(d.p.country)} ${num(d.p.n)}`, w = label.length * font * .56, gap = d.r + 6 * scale;
    for (const side of [1, -1]) {
      const from = side === 1 ? d.x + gap : d.x - gap - w, box: Box = [from, d.y - font / 2, from + w, d.y + font / 2];
      if (box[0] < 0 || box[2] > SIZE[0] || taken.some((t) => t[0] < box[2] && t[2] > box[0] && t[1] < box[3] && t[3] > box[1])) continue;
      taken.push(box);
      labels.push(svg('text', { x: d.x + side * gap, y: d.y + font * .35, 'font-size': font, 'text-anchor': side === 1 ? 'start' : 'end' }, label));
      break;
    }
  }
  return svg('svg', { class: 'map', viewBox: `0 0 ${SIZE.join(' ')}`, role: 'img', 'aria-label': known.length ? known.slice(0, 10).map(text).join('. ') : tl('Nothing on the map yet') },
    svg('path', { d: LAND }), ...dots.map((d) => svg('circle', { cx: d.x, cy: d.y, r: d.r }, svg('title', {}, text(d.p)))), ...labels);
}
