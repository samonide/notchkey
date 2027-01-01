// Deterministic domain -> colour + bitting key tile and plate edge, from design/js/keycut.js.
import { ICONS, type IconName } from './icons.js';

const COLOURS: ReadonlyArray<readonly [number, number, number]> = [
  [38, 0.15, 0.76],
  [58, 0.15, 0.8],
  [132, 0.115, 0.84],
  [148, 0.145, 0.77],
  [183, 0.105, 0.8],
  [225, 0.105, 0.79],
  [258, 0.125, 0.735],
  [350, 0.115, 0.815],
  [300, 0.105, 0.77],
  [78, 0.055, 0.83],
];

const OWN = [2, 3, 1, 3, 2, 1, 2, 3, 1, 1, 3, 2, 1, 3];

function hash(s: string): number {
  let h = 2166136261;
  for (const c of s) {
    h ^= c.codePointAt(0) ?? 0;
    h = Math.imul(h, 16777619);
  }
  h ^= h >>> 15;
  h = Math.imul(h, 2246822519);
  h ^= h >>> 13;
  return h >>> 0;
}

export function hueStyle(domain: string): string {
  const c = COLOURS[hash('v7522' + domain) % COLOURS.length]!;
  return `--h:${c[0]};--c:${c[1]};--l:${c[2]}`;
}

function cuts(domain: string, n: number): number[] {
  let x = hash('cut' + domain) || 1;
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out.push(1 + ((x >>> 4) % 3));
  }
  if (new Set(out).size === 1) out[0] = (out[0]! % 3) + 1;
  return out;
}

export function tile(
  domain: string,
  letter: string,
  opts: { size?: number; own?: boolean; blank?: boolean; glyph?: IconName; inverted?: boolean } = {},
): string {
  const s = opts.size ?? 32;
  const ds = opts.blank ? [] : opts.own ? [3, 1, 2] : cuts(domain, 3);
  let p = 'M8 0H26Q32 0 32 6';
  ds.forEach((k, i) => {
    const y = 8 + i * 8;
    const x = k * 1.75;
    p += `V${(y - x * 0.55 - 0.8).toFixed(2)}L${(32 - x).toFixed(2)} ${(y - 0.8).toFixed(2)}V${(y + 0.8).toFixed(2)}L32 ${(y + x * 0.55 + 0.8).toFixed(2)}`;
  });
  p += 'V26Q32 32 26 32H8Q0 32 0 24V8Q0 0 8 0Z';

  const style = opts.inverted
    ? '--tile:var(--inv);--tile-ink:var(--inv-dot)'
    : opts.own || opts.blank
      ? ''
      : hueStyle(domain);

  const inner = opts.own
    ? '<circle cx="12.5" cy="16" r="5"/>'
    : opts.glyph
      ? `<g class="gl" transform="translate(${opts.blank ? 6.4 : 3.9} 6.4) scale(.8)">${ICONS[opts.glyph]}</g>`
      : `<text x="13.4" y="22">${letter}</text>`;

  return `<svg class="tile hue ${opts.own ? 'own' : ''} ${opts.blank ? 'blank' : ''}" style="${style}" width="${s}" height="${s}" viewBox="0 0 32 32" aria-hidden="true"><path d="${p}"/>${inner}</svg>`;
}

export function plateEdge(
  domain: string,
  width = 400,
  opts: { own?: boolean; blank?: boolean } = {},
): string {
  const isTabMode =
    width === 400 &&
    typeof document !== 'undefined' &&
    document.documentElement?.dataset?.mode === 'tab';
  const w = isTabMode ? 1040 : width;
  const pitch = 33;
  const n = Math.floor((w - 24) / pitch);
  const src = opts.own ? OWN : cuts(domain || '', 14);
  const ds = Array.from({ length: n }, (_, i) => src[i % 14]!);
  const H = 16;
  const x0 = (w - n * pitch) / 2 + pitch / 2;
  let p = `M0 0H${w}V${H}`;
  let dash = '';
  for (let i = ds.length - 1; i >= 0; i--) {
    const c = x0 + i * pitch;
    const k = ds[i]! * 4.6;
    const f = 4;
    const s = k * 0.62;
    const v = `L${(c + f).toFixed(2)} ${(H - k).toFixed(2)}H${(c - f).toFixed(2)}L${(c - f - s).toFixed(2)} ${H}`;
    if (opts.blank) dash += `M${(c + f + s).toFixed(2)} ${H}${v}`;
    else p += `H${(c + f + s).toFixed(2)}${v}`;
  }
  const par = isTabMode ? ' preserveAspectRatio="xMinYMin slice"' : '';
  return `<svg class="cutsvg" width="${w}" height="${H}" viewBox="0 0 ${w} ${H}"${par} aria-hidden="true"><path fill="currentColor" d="${p}H0Z"/>${dash && domain ? `<path class="tocut" d="${dash}"/>` : ''}</svg>`;
}
