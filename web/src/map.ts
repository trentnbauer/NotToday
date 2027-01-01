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

/** With `pick`, a dot is a button that chooses its country, and `on` is the one chosen. `fade` lets the top of the map run out under a headline. `what` says what is counted, in a whole sentence with {country} and {n}. */
export function worldMap(places: Place[], what: (v: { country: string; n: string }) => string, fade = false, on = '', pick?: (code: string) => void): SVGElement {
  const phone = matchMedia('(max-width: 800px)').matches, scale = !fade ? (phone ? 2.4 : 1.8) : phone ? 1.9 : 1.15, font = (phone ? 13 : 15) * scale, known = places.filter((p) => MIDDLE[p.country]), most = Math.max(1, ...known.map((p) => p.n));
  const text = (p: Place) => what({ country: country(p.country), n: num(p.n) });
  const dots = known.map((p) => { const [x, y] = MIDDLE[p.country]; return { p, x, y, r: scale * (2 + 8 * Math.sqrt(p.n / most)) }; }); // the area shows the number
  type Box = [number, number, number, number];
  // The Overview's map is wider than a phone, and its sides are cut off there.
  const taken: Box[] = dots.map((d) => [d.x - d.r, d.y - d.r, d.x + d.r, d.y + d.r]), labels: SVGElement[] = [], left = phone && fade ? 170 : 0, right = phone && fade ? 875 : SIZE[0];
  for (const d of dots.slice(0, phone || !fade ? 4 : 10)) {
    // The biggest get their name next to them, on a side where nothing is in the way.
    const label = `${country(d.p.country)} ${num(d.p.n)}`, w = label.length * font * .55, gap = d.r + 7 * scale;
    for (const [x, y] of [[d.x + gap, d.y], [d.x - gap - w, d.y], [d.x - w / 2, d.y + gap + font / 2], [d.x - w / 2, d.y - gap - font / 2]]) {
      const box: Box = [x, y - font / 2, x + w, y + font / 2];
      if (box[0] < left || box[2] > right || taken.some((t) => t[0] < box[2] && t[2] > box[0] && t[1] < box[3] && t[3] > box[1])) continue;
      taken.push(box);
      labels.push(svg('text', { x: x + w / 2, y: y + font * .35, 'font-size': font, 'text-anchor': 'middle' }, `${country(d.p.country)} `, svg('tspan', {}, num(d.p.n))));
      break;
    }
  }
  return svg('svg', { class: 'map', viewBox: `0 0 ${SIZE.join(' ')}`, role: pick ? 'group' : 'img', 'aria-label': known.length ? known.slice(0, 10).map(text).join('. ') : tl('Nothing on the map yet') },
    svg('path', { class: 'land', d: LAND }), ...(fade ? [svg('linearGradient', { id: 'fade', x2: 0, y2: 1 }, svg('stop', { offset: '.04' }), svg('stop', { offset: '.34', 'stop-opacity': 0 })), svg('rect', { width: SIZE[0], height: SIZE[1], fill: 'url(#fade)' })] : []),
    ...dots.map((d) => {
      const shapes = [svg('circle', { class: 'glow', cx: d.x, cy: d.y, r: d.r * 1.8 }), svg('circle', { cx: d.x, cy: d.y, r: d.r }, svg('title', {}, text(d.p)))];
      if (!pick) return svg('g', {}, ...shapes);
      const go = () => pick(d.p.country), g = svg('g', { class: on && on !== d.p.country ? 'dot off' : 'dot', role: 'button', tabindex: 0, 'aria-label': text(d.p), 'aria-pressed': on === d.p.country, 'data-k': `m${d.p.country}` }, ...shapes);
      g.addEventListener('click', go);
      g.addEventListener('keydown', (e) => { if (['Enter', ' '].includes((e as KeyboardEvent).key)) { e.preventDefault(); go(); } });
      return g;
    }), ...labels);
}
