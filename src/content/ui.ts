// Closed Shadow DOM inline icon + dropdown UI for v2 inline autofill.
// Invariants:
// - Host appended lazily to document.documentElement only when an eligible login field has matches.
// - Closed shadow root (host.shadowRoot === null from page JS).
// - Zero external fonts, zero url() loads, zero network requests, zero page CSS/DOM mutation.
// - Anti-clickjacking: trusted events only, 300ms dwell, visibility/opacity walk, topmost hit test,
//   rect-stability tolerance (2px), and host attribute MutationObserver.
// - Renders only non-secret { itemId, name, usernameMasked } via textContent.

import type { InlineMenuItem, InlinePasswordStrength, InlineResultKind } from '../types/inline.js';

export const INLINE_DWELL_MS = 300;
export const INLINE_MOVE_TOLERANCE_PX = 2;
export const INLINE_MIN_OPACITY = 0.9;
export const INLINE_ICON_SIZE = 22;
export const INLINE_MENU_MIN_WIDTH = 220;
export const INLINE_MENU_PREF_MIN_WIDTH = 260;
export const INLINE_MENU_MAX_WIDTH = 360;
export const INLINE_MENU_MIN_HEIGHT = 44;

export interface RectLike {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface ViewportLike {
  width: number;
  height: number;
  offsetLeft?: number;
  offsetTop?: number;
}

export interface AncestorStyleLike {
  display?: string;
  visibility?: string;
  opacity?: string;
  contentVisibility?: string;
  filter?: string;
}

// Clockwise 3-notch key-plate outer contour + counter-clockwise circular bow cutout
// (punches cleanly under both nonzero and evenodd fill rules, matching scripts/build.mjs).
export const INLINE_KEY_MARK_PATH =
  'M8 1H25.5Q31 1 31 5.5L24.2 8V9.6L31 12.1V14.3L27.2 15.8V17.2L31 18.7V21L25.6 23V24.6L31 26.6Q31 31 25.5 31H8Q1 31 1 24V8Q1 1 8 1ZM12 10.8A5.2 5.2 0 1 0 12 21.2A5.2 5.2 0 1 0 12 10.8Z';

const INLINE_SEARCH_PATH = 'M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14Zm5.7 12.7L21 21';
const INLINE_CHECK_PATH = 'M20 6 9 17l-5-5';
const INLINE_SPARKLE_PATH = 'M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z';
const INLINE_REFRESH_PATH = 'M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6';

export const INLINE_KEY_ICON_SVG =
  `<svg class="nk-mark" xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 32 32" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="${INLINE_KEY_MARK_PATH}"/></svg>`;

const HOST_CRITICAL_STYLES: ReadonlyArray<readonly [string, string]> = [
  ['all', 'initial'],
  ['position', 'fixed'],
  ['z-index', '2147483647'],
  ['display', 'block'],
  ['visibility', 'visible'],
  ['opacity', '1'],
  ['pointer-events', 'auto'],
  ['contain', 'layout style'],
  ['color-scheme', 'light dark'],
  ['margin', '0'],
  ['padding', '0'],
  ['border', '0'],
  ['background', 'transparent'],
  ['transform', 'none'],
];

const CRITICAL_HOST_ATTRS = new Set(['style', 'class', 'hidden', 'inert', 'aria-hidden']);

export function makeHostTagName(suffix?: string): string {
  if (suffix) {
    const clean = suffix.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16) || 'x';
    return `nk-ui-${clean}`;
  }
  try {
    const bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    return `nk-ui-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
  } catch {
    return `nk-ui-${Math.random().toString(36).slice(2, 10)}`;
  }
}

export function isOpacityValueVisible(raw: string | number | undefined, min = INLINE_MIN_OPACITY): boolean {
  if (raw === undefined || raw === '') return true;
  const n = typeof raw === 'number' ? raw : Number.parseFloat(raw);
  if (!Number.isFinite(n)) return false;
  return n >= min;
}

export function parseFilterOpacity(filter: string | undefined): number {
  if (!filter || filter === 'none') return 1;
  let minOpacity = 1;
  const re = /opacity\(\s*([0-9]*\.?[0-9]+)(%)?\s*\)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(filter)) !== null) {
    const num = Number.parseFloat(m[1] ?? '');
    if (!Number.isFinite(num)) return 0;
    const val = m[2] === '%' ? num / 100 : num;
    if (val < minOpacity) minOpacity = val;
  }
  return minOpacity;
}

export function isStyleVisible(style: AncestorStyleLike, minOpacity = INLINE_MIN_OPACITY): boolean {
  const display = (style.display ?? '').trim().toLowerCase();
  if (display === 'none') return false;
  const visibility = (style.visibility ?? '').trim().toLowerCase();
  if (visibility === 'hidden' || visibility === 'collapse') return false;
  const cv = (style.contentVisibility ?? '').trim().toLowerCase();
  if (cv === 'hidden') return false;
  if (!isOpacityValueVisible(style.opacity, minOpacity)) return false;
  if (parseFilterOpacity(style.filter) < minOpacity) return false;
  return true;
}

export function rectMovedBeyondTolerance(
  a: RectLike,
  b: RectLike,
  tolerance = INLINE_MOVE_TOLERANCE_PX,
): boolean {
  return (
    Math.abs(a.left - b.left) > tolerance ||
    Math.abs(a.top - b.top) > tolerance ||
    Math.abs(a.width - b.width) > tolerance ||
    Math.abs(a.height - b.height) > tolerance
  );
}

export function isRectInsideViewport(
  rect: RectLike,
  vp: ViewportLike,
  minWidth: number,
  minHeight: number,
): boolean {
  if (rect.width < minWidth - 1 || rect.height < minHeight - 1) return false;
  const vx = vp.offsetLeft ?? 0;
  const vy = vp.offsetTop ?? 0;
  if (vp.width <= 0 || vp.height <= 0) return false;
  return (
    rect.left >= vx - 1 &&
    rect.top >= vy - 1 &&
    rect.left + rect.width <= vx + vp.width + 1 &&
    rect.top + rect.height <= vy + vp.height + 1
  );
}

export function isTopmostAtPoint(elements: readonly unknown[], host: unknown): boolean {
  if (!host || elements.length === 0) return false;
  return elements[0] === host;
}

export interface DwellGuard {
  reset(nowMs?: number): void;
  isReady(nowMs?: number): boolean;
  remainingMs(nowMs?: number): number;
}

export function createDwellGuard(
  now: () => number = () => Date.now(),
  dwellMs = INLINE_DWELL_MS,
): DwellGuard {
  let startedAt = now();
  return {
    reset(nowMs = now()) {
      startedAt = nowMs;
    },
    isReady(nowMs = now()) {
      return nowMs - startedAt >= dwellMs;
    },
    remainingMs(nowMs = now()) {
      return Math.max(0, dwellMs - (nowMs - startedAt));
    },
  };
}

export function shouldAcceptPointerEvent(
  ev: { isTrusted?: boolean } | null | undefined,
  dwell: DwellGuard,
  requireDwell: boolean,
  nowMs?: number,
): { ok: true } | { ok: false; reason: 'untrusted' | 'dwell' } {
  if (!ev || ev.isTrusted !== true) {
    return { ok: false, reason: 'untrusted' };
  }
  if (requireDwell && !dwell.isReady(nowMs)) {
    return { ok: false, reason: 'dwell' };
  }
  return { ok: true };
}

export function computeIconPosition(
  fieldRect: RectLike,
  vp: ViewportLike,
  size = INLINE_ICON_SIZE,
): { left: number; top: number } {
  const vx = vp.offsetLeft ?? 0;
  const vy = vp.offsetTop ?? 0;
  const rawLeft = fieldRect.left + fieldRect.width - size - 6;
  const rawTop = fieldRect.top + (fieldRect.height - size) / 2;
  const left = Math.max(vx + 2, Math.min(rawLeft, vx + vp.width - size - 2));
  const top = Math.max(vy + 2, Math.min(rawTop, vy + vp.height - size - 2));
  return { left: Math.round(left), top: Math.round(top) };
}

export function computeMenuWidth(
  fieldWidth: number,
  vpWidth: number,
  minWidth = INLINE_MENU_PREF_MIN_WIDTH,
  maxWidth = INLINE_MENU_MAX_WIDTH,
): number {
  const avail = Math.max(INLINE_MENU_MIN_WIDTH, Math.floor(vpWidth - 8));
  const desired = Math.max(minWidth, Math.min(Math.round(fieldWidth || minWidth), maxWidth));
  return Math.min(desired, avail);
}

export function computeMenuPosition(
  fieldRect: RectLike,
  vp: ViewportLike,
  menuW: number,
  menuH: number,
): { left: number; top: number } {
  const vx = vp.offsetLeft ?? 0;
  const vy = vp.offsetTop ?? 0;
  const preferredTop = fieldRect.top + fieldRect.height + 4;
  const flipTop = fieldRect.top - menuH - 4;
  const rawTop = preferredTop + menuH <= vy + vp.height - 4 ? preferredTop : flipTop >= vy + 4 ? flipTop : preferredTop;
  const rawLeft = fieldRect.left;
  const left = Math.max(vx + 4, Math.min(rawLeft, vx + vp.width - menuW - 4));
  const top = Math.max(vy + 4, Math.min(rawTop, vy + vp.height - menuH - 4));
  return { left: Math.round(left), top: Math.round(top) };
}

export function resultMessageFor(kind: InlineResultKind, code?: string): string {
  if (kind === 'filled' && code === 'totp_filled') return '2FA code filled';
  if (kind === 'filled') return 'Filled';
  if (kind === 'userStep') return 'Username filled';
  if (kind === 'passStep') return 'Password filled';
  if (kind === 'warn' || code === 'confirm_in_popup' || code === 'tohttp') {
    return 'Open notchkey to confirm';
  }
  switch (code) {
    case 'locked':
      return 'Unlock notchkey to fill';
    case 'reprompt':
      return 'Enter master password in notchkey';
    case 'paused':
      return 'Paused on this site';
    case 'refused':
      return 'Blocked: form sends elsewhere';
    case 'unsaved':
      return 'No matching login field value';
    case 'no_totp':
      return 'No 2FA code for this login';
    case 'no_otp':
      return 'No 2FA field found';
    case 'invalid_code':
      return 'Could not generate 2FA code';
    case 'expired':
    case 'stale':
    case 'changed':
      return 'Page changed. Try again.';
    case 'rate_limited':
      return 'Too many tries. Wait a moment.';
    default:
      return 'Open notchkey to fill';
  }
}

export function filterMenuItems(
  items: readonly InlineMenuItem[],
  query: string,
): InlineMenuItem[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter(
    (item) =>
      (item.name || '').toLowerCase().includes(q) ||
      (item.usernameMasked || '').toLowerCase().includes(q),
  );
}

export function moveActiveIndex(current: number, delta: number, count: number): number {
  if (count <= 0) return -1;
  if (current < 0) return delta >= 0 ? 0 : count - 1;
  return (current + delta + count) % count;
}

export function suggestErrorMessageFor(code?: string): string {
  switch (code) {
    case 'length_too_short':
      return 'Max length is too short for a strong password';
    case 'locked':
      return 'Unlock notchkey to suggest passwords';
    case 'paused':
      return 'Paused on this site';
    case 'rate_limited':
      return 'Too many tries. Wait a moment.';
    case 'no_field':
    case 'changed':
      return 'Page changed. Focus the password field again.';
    default:
      return 'Open notchkey generator to create a password';
  }
}

export function buildShadowStyles(): string {
  return `
:host {
  --nk-bg: #ffffff;
  --nk-menu-bg: rgba(255, 255, 255, 0.84);
  --nk-plate: #f6f5f1;
  --nk-plate-glass: rgba(246, 245, 241, 0.78);
  --nk-ink: #1e1d19;
  --nk-ink-2: #5b584f;
  --nk-edge: rgba(30, 29, 25, 0.16);
  --nk-line: rgba(30, 29, 25, 0.09);
  --nk-sunk: #f2f1ec;
  --nk-hover: #eae8e1;
  --nk-active: #e6e4dc;
  --nk-good: #1f6b47;
  --nk-chip-bg: #1e1d19;
  --nk-chip-ink: #fbfaf7;
  --nk-btn-bg: #f6f5f1;
  --nk-btn-hover: #e8e6de;
  --nk-btn-edge: rgba(30, 29, 25, 0.18);
  --nk-tile-bg: #eceae2;
  --nk-tile-ink: #1e1d19;
  --nk-shadow: 0 2px 6px rgba(0, 0, 0, 0.08), 0 12px 32px -4px rgba(0, 0, 0, 0.18);
}
:host, *:not(style), *::before, *::after {
  all: initial;
  box-sizing: border-box;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
style {
  display: none !important;
}
svg {
  display: block;
  flex: none;
  color: var(--nk-ink);
  fill: none;
  stroke: currentColor;
  stroke-width: 1.9;
  stroke-linecap: round;
  stroke-linejoin: round;
}
svg path, svg circle {
  fill: inherit;
  stroke: inherit;
  stroke-width: inherit;
  stroke-linecap: inherit;
  stroke-linejoin: inherit;
}
.nk-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: ${INLINE_ICON_SIZE}px;
  height: ${INLINE_ICON_SIZE}px;
  border-radius: 6px;
  border: 1px solid var(--nk-btn-edge);
  background: var(--nk-btn-bg);
  color: var(--nk-ink);
  cursor: pointer;
  padding: 0;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.1);
  transition: background 110ms ease, border-color 110ms ease, transform 90ms ease;
}
.nk-btn svg,
.nk-btn .nk-mark {
  width: 16px;
  height: 16px;
  color: var(--nk-ink);
  fill: var(--nk-ink);
  stroke: none;
}
.nk-btn .nk-mark path {
  d: path("${INLINE_KEY_MARK_PATH}");
  fill: inherit;
  stroke: none;
  fill-rule: evenodd;
}
.nk-ic-search path {
  d: path("${INLINE_SEARCH_PATH}");
}
.nk-ic-check path {
  d: path("${INLINE_CHECK_PATH}");
}
.nk-ic-sparkle path {
  d: path("${INLINE_SPARKLE_PATH}");
}
.nk-ic-refresh path {
  d: path("${INLINE_REFRESH_PATH}");
}
.nk-btn:hover {
  background: var(--nk-btn-hover);
  border-color: var(--nk-ink-2);
}
.nk-btn:active {
  transform: scale(0.94);
}
.nk-btn:focus-visible {
  outline: 2px solid var(--nk-ink);
  outline-offset: 1px;
}
.nk-menu {
  position: fixed;
  display: flex;
  flex-direction: column;
  min-width: ${INLINE_MENU_MIN_WIDTH}px;
  max-width: ${INLINE_MENU_MAX_WIDTH}px;
  max-height: 296px;
  overflow: hidden;
  border-radius: 12px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-menu-bg);
  -webkit-backdrop-filter: blur(12px) saturate(1.2);
  backdrop-filter: blur(12px) saturate(1.2);
  color: var(--nk-ink);
  box-shadow: var(--nk-shadow);
  padding: 0;
  margin: 0;
}
.nk-filter-wrap {
  display: block;
  padding: 7px 7px 6px;
  background: var(--nk-plate-glass);
  border-bottom: 1px solid var(--nk-line);
}
.nk-filter {
  display: flex;
  align-items: center;
  gap: 7px;
  height: 32px;
  padding: 0 8px 0 9px;
  border-radius: 8px;
  background: var(--nk-sunk);
  color: var(--nk-ink);
  box-shadow: inset 0 0 0 1px var(--nk-line);
}
.nk-filter svg {
  width: 14px;
  height: 14px;
  color: var(--nk-ink-2);
  stroke: var(--nk-ink-2);
}
.nk-filter:focus-within {
  background: var(--nk-bg);
  box-shadow: inset 0 0 0 1.5px var(--nk-ink);
}
.nk-filter-inp {
  flex: 1;
  min-width: 0;
  height: 100%;
  border: 0;
  background: transparent;
  color: var(--nk-ink);
  caret-color: var(--nk-ink);
  font-size: 13px;
  line-height: 18px;
  outline: none;
}
.nk-filter-inp::placeholder {
  color: var(--nk-ink-2);
  opacity: 1;
}
.nk-badge {
  display: inline-flex;
  align-items: center;
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  font-variant-numeric: tabular-nums;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--nk-bg);
  color: var(--nk-ink-2);
  box-shadow: inset 0 0 0 1px var(--nk-line);
  white-space: nowrap;
}
.nk-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 6px 6px 8px;
  max-height: 238px;
  overflow-y: auto;
  scroll-padding-block: 6px;
  scrollbar-width: thin;
  scrollbar-color: var(--nk-edge) transparent;
}
.nk-list::-webkit-scrollbar {
  width: 6px;
}
.nk-list::-webkit-scrollbar-track {
  background: transparent;
}
.nk-list::-webkit-scrollbar-thumb {
  background: var(--nk-edge);
  border-radius: 3px;
}
.nk-empty {
  padding: 14px 10px;
  text-align: center;
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
}
.nk-row {
  display: flex;
  flex-direction: row;
  align-items: center;
  width: 100%;
  padding: 7px 9px;
  border-radius: 8px;
  background: transparent;
  color: var(--nk-ink);
  cursor: pointer;
  text-align: left;
  gap: 10px;
  flex: none;
  transition: background 90ms ease;
}
.nk-row:hover {
  background: var(--nk-hover);
}
.nk-row.on {
  background: var(--nk-active);
  box-shadow: inset 0 0 0 1px var(--nk-edge);
}
.nk-row:focus-visible {
  outline: 2px solid var(--nk-ink);
  outline-offset: -2px;
}
.nk-row-tile {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 28px;
  height: 28px;
  border-radius: 7px;
  background: var(--nk-tile-bg);
  color: var(--nk-tile-ink);
  font-size: 12px;
  font-weight: 700;
  line-height: 1;
  text-transform: uppercase;
}
.nk-row-tx {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
  gap: 1px;
}
.nk-menu[data-dwell="1"] .nk-row,
.nk-suggest[data-dwell="1"] button {
  pointer-events: none;
  opacity: 0.72;
  cursor: default;
}
.nk-name {
  display: block;
  font-size: 13px;
  font-weight: 600;
  line-height: 18px;
  color: var(--nk-ink);
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nk-user {
  display: block;
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nk-suggest {
  position: fixed;
  display: flex;
  flex-direction: column;
  min-width: ${INLINE_MENU_MIN_WIDTH}px;
  max-width: ${INLINE_MENU_MAX_WIDTH}px;
  border-radius: 12px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-bg);
  color: var(--nk-ink);
  box-shadow: var(--nk-shadow);
  padding: 8px;
  gap: 8px;
}
.nk-chip-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 9px 11px;
  border-radius: 8px;
  background: var(--nk-chip-bg);
  color: var(--nk-chip-ink);
  cursor: pointer;
  text-align: left;
  transition: opacity 100ms ease;
}
.nk-chip-row svg {
  width: 16px;
  height: 16px;
  color: var(--nk-chip-ink);
  stroke: var(--nk-chip-ink);
}
.nk-chip-row .nk-tx b {
  color: var(--nk-chip-ink);
}
.nk-chip-row .nk-tx small {
  color: var(--nk-chip-ink);
  opacity: 0.84;
}
.nk-chip-row:hover {
  opacity: 0.92;
}
.nk-chip-row:focus-visible {
  outline: 2px solid var(--nk-ink);
  outline-offset: 2px;
}
.nk-2fa-badge {
  flex: none;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.02em;
  line-height: 1;
  padding: 2px 5px;
  border-radius: 5px;
  background: var(--nk-sunk);
  color: var(--nk-ink-2);
  border: 1px solid var(--nk-edge);
}
.nk-filled-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 11px;
  border-radius: 8px;
  background: var(--nk-sunk);
  color: var(--nk-ink);
}
.nk-filled-bar .nk-tx b {
  color: var(--nk-ink);
}
.nk-filled-bar .nk-tx small {
  color: var(--nk-ink-2);
}
.ok-dot {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: var(--nk-good);
  color: var(--nk-bg);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.ok-dot svg {
  width: 13px;
  height: 13px;
  color: var(--nk-bg);
  stroke: var(--nk-bg);
  stroke-width: 2.3;
}
.nk-tx {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  gap: 1px;
}
.nk-tx b {
  display: block;
  font-size: 13px;
  font-weight: 700;
  line-height: 17px;
  color: var(--nk-ink);
}
.nk-tx small {
  display: block;
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
}
.nk-chip-acts {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nk-regen {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 10px;
  border-radius: 7px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-sunk);
  color: var(--nk-ink);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.nk-regen svg {
  width: 13px;
  height: 13px;
  color: var(--nk-ink);
  stroke: var(--nk-ink);
}
.nk-regen span {
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  color: var(--nk-ink);
}
.nk-regen:hover {
  background: var(--nk-hover);
}
.nk-regen:focus-visible {
  outline: 2px solid var(--nk-ink);
  outline-offset: 1px;
}
.nk-meta {
  flex: 1;
  min-width: 0;
  font-size: 12px;
  line-height: 15px;
  color: var(--nk-ink-2);
}
.nk-toast {
  position: fixed;
  padding: 7px 11px;
  border-radius: 8px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-chip-bg);
  color: var(--nk-chip-ink);
  font-size: 12px;
  line-height: 16px;
  font-weight: 600;
  box-shadow: var(--nk-shadow);
  pointer-events: none;
  max-width: calc(100vw - 16px);
  white-space: normal;
}
@media (prefers-color-scheme: dark) {
  :host {
    --nk-bg: #1f1e1b;
    --nk-menu-bg: rgba(31, 30, 27, 0.84);
    --nk-plate: #272622;
    --nk-plate-glass: rgba(39, 38, 34, 0.78);
    --nk-ink: #f4f2ec;
    --nk-ink-2: #b8b3a6;
    --nk-edge: rgba(244, 242, 236, 0.16);
    --nk-line: rgba(244, 242, 236, 0.1);
    --nk-sunk: #2a2925;
    --nk-hover: #35332e;
    --nk-active: #3a3832;
    --nk-good: #5ad197;
    --nk-chip-bg: #f4f2ec;
    --nk-chip-ink: #1e1d19;
    --nk-btn-bg: #262521;
    --nk-btn-hover: #36342e;
    --nk-btn-edge: rgba(244, 242, 236, 0.2);
    --nk-tile-bg: #32302b;
    --nk-tile-ink: #f4f2ec;
    --nk-shadow: 0 2px 8px rgba(0, 0, 0, 0.36), 0 16px 38px -4px rgba(0, 0, 0, 0.6);
  }
}
`.trim();
}

export interface InlineUiCallbacks {
  onOpenMenu(): void;
  onSelect(itemId: string): void;
  onSelectTotp?(itemId: string): void;
  onSuggest?(regen: boolean): void;
  onClose(): void;
}

export interface InlineUiController {
  showIcon(anchor: HTMLInputElement): void;
  showMenu(items: InlineMenuItem[], opts?: { mode?: 'fill' | 'otp' }): void;
  showSuggest(anchor: HTMLInputElement): void;
  showSuggestFilled(length: number, strength: InlinePasswordStrength, fillCount: number): void;
  showSuggestError(code?: string): void;
  showResult(kind: InlineResultKind, code?: string, fallbackAnchor?: HTMLInputElement | null): void;
  hide(): void;
  repositionIfVisible(): void;
  getHost(): HTMLElement | null;
  getAnchor(): HTMLInputElement | null;
  isMenuOpen(): boolean;
  isSuggestOpen(): boolean;
  isVisible(): boolean;
}

function currentViewport(): ViewportLike {
  const vv = window.visualViewport;
  if (vv) {
    return {
      width: vv.width,
      height: vv.height,
      offsetLeft: vv.offsetLeft,
      offsetTop: vv.offsetTop,
    };
  }
  return {
    width: window.innerWidth,
    height: window.innerHeight,
    offsetLeft: 0,
    offsetTop: 0,
  };
}

function checkHostAncestorsVisible(host: HTMLElement): boolean {
  const checkVis = (host as HTMLElement & {
    checkVisibility?: (opts?: Record<string, boolean>) => boolean;
  }).checkVisibility;
  if (typeof checkVis === 'function') {
    const ok = checkVis.call(host, {
      opacityProperty: true,
      visibilityProperty: true,
      contentVisibilityAuto: true,
    });
    if (!ok) return false;
  }
  let cur: Element | null = host;
  while (cur) {
    const cs = window.getComputedStyle(cur);
    if (!isStyleVisible(cs, INLINE_MIN_OPACITY)) return false;
    cur = cur.parentElement;
  }
  return true;
}

function applyCriticalHostStyles(host: HTMLElement): void {
  for (const [prop, val] of HOST_CRITICAL_STYLES) {
    host.style.setProperty(prop, val, 'important');
  }
}

function createKeyIconSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'nk-mark');
  svg.setAttribute('width', '16');
  svg.setAttribute('height', '16');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('fill', 'currentColor');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('fill-rule', 'evenodd');
  path.setAttribute('d', INLINE_KEY_MARK_PATH);
  svg.appendChild(path);
  return svg;
}

function createInlineSvg(size: number, cls: string, pathData: string): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', pathData);
  svg.appendChild(p);
  return svg;
}

function createCheckSvg(): SVGSVGElement {
  return createInlineSvg(13, 'nk-ic-check', INLINE_CHECK_PATH);
}

function createSparkleSvg(): SVGSVGElement {
  return createInlineSvg(15, 'nk-ic-sparkle', INLINE_SPARKLE_PATH);
}

function createRefreshSvg(): SVGSVGElement {
  return createInlineSvg(13, 'nk-ic-refresh', INLINE_REFRESH_PATH);
}

function createSearchSvg(): SVGSVGElement {
  return createInlineSvg(14, 'nk-ic-search', INLINE_SEARCH_PATH);
}

export function createInlineUi(callbacks: InlineUiCallbacks): InlineUiController {
  let host: HTMLElement | null = null;
  let shadow: ShadowRoot | null = null;
  let iconBtn: HTMLButtonElement | null = null;
  let menuEl: HTMLDivElement | null = null;
  let suggestEl: HTMLDivElement | null = null;
  let toastEl: HTMLDivElement | null = null;
  let anchor: HTMLInputElement | null = null;
  let hostObserver: MutationObserver | null = null;
  let applyingOwnStyle = false;
  let capturedRect: RectLike | null = null;
  let lastAnchorRect: RectLike | null = null;
  let menuOpen = false;
  let menuMode: 'fill' | 'otp' = 'fill';
  let suggestOpen = false;
  let activeMenuIndex = -1;
  let filteredItems: InlineMenuItem[] = [];
  let dwellTimer: number | null = null;
  let toastTimer: number | null = null;
  let posRaf = 0;
  let listenersAttached = false;
  let menuItems: InlineMenuItem[] = [];
  const dwell = createDwellGuard();

  const clearTimers = (): void => {
    if (dwellTimer !== null) {
      window.clearTimeout(dwellTimer);
      dwellTimer = null;
    }
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (posRaf !== 0) {
      window.cancelAnimationFrame(posRaf);
      posRaf = 0;
    }
  };

  const detachHostObserver = (): void => {
    hostObserver?.disconnect();
    hostObserver = null;
  };

  const onViewportEvent = (): void => {
    if (!host || posRaf !== 0) return;
    posRaf = window.requestAnimationFrame(() => {
      posRaf = 0;
      handleReposition();
    });
  };

  const onOutsidePointerDown = (ev: PointerEvent): void => {
    if (!host) return;
    if (!ev.isTrusted) return;
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    if (path.includes(host) || (anchor && path.includes(anchor))) return;
    hide();
    callbacks.onClose();
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    if (!host || !ev.isTrusted) return;
    if (ev.key === 'Escape') {
      ev.preventDefault();
      const prevAnchor = anchor;
      const prevHost = host;
      const focusWasInside =
        document.activeElement === prevHost ||
        document.activeElement === document.body ||
        document.activeElement === null;
      hide();
      callbacks.onClose();
      if (focusWasInside && prevAnchor?.isConnected) {
        try {
          prevAnchor.focus({ preventScroll: true });
        } catch {}
      }
    }
  };

  const attachViewportListeners = (): void => {
    if (listenersAttached) return;
    listenersAttached = true;
    window.addEventListener('scroll', onViewportEvent, { capture: true, passive: true });
    window.addEventListener('resize', onViewportEvent, { passive: true });
    window.visualViewport?.addEventListener('scroll', onViewportEvent, { passive: true });
    window.visualViewport?.addEventListener('resize', onViewportEvent, { passive: true });
    document.addEventListener('pointerdown', onOutsidePointerDown, { capture: true });
    document.addEventListener('keydown', onKeyDown, { capture: true });
  };

  const detachViewportListeners = (): void => {
    if (!listenersAttached) return;
    listenersAttached = false;
    window.removeEventListener('scroll', onViewportEvent, { capture: true });
    window.removeEventListener('resize', onViewportEvent);
    window.visualViewport?.removeEventListener('scroll', onViewportEvent);
    window.visualViewport?.removeEventListener('resize', onViewportEvent);
    document.removeEventListener('pointerdown', onOutsidePointerDown, { capture: true });
    document.removeEventListener('keydown', onKeyDown, { capture: true });
  };

  const destroyHost = (): void => {
    detachHostObserver();
    if (menuEl) {
      const m = menuEl as HTMLDivElement & { hidePopover?: () => void };
      try {
        m.hidePopover?.();
      } catch {}
    }
    host?.remove();
    host = null;
    shadow = null;
    iconBtn = null;
    menuEl = null;
    suggestEl = null;
    toastEl = null;
    capturedRect = null;
  };

  const hide = (): void => {
    clearTimers();
    detachViewportListeners();
    menuOpen = false;
    menuMode = 'fill';
    suggestOpen = false;
    activeMenuIndex = -1;
    filteredItems = [];
    menuItems = [];
    anchor = null;
    lastAnchorRect = null;
    destroyHost();
  };

  const setMenuDwellActive = (waiting: boolean): void => {
    const target = menuEl ?? suggestEl;
    if (!target) return;
    if (waiting) {
      target.setAttribute('data-dwell', '1');
      target.setAttribute('inert', '');
    } else {
      target.removeAttribute('data-dwell');
      target.removeAttribute('inert');
    }
  };

  const resetDwell = (): void => {
    dwell.reset();
    if (dwellTimer !== null) {
      window.clearTimeout(dwellTimer);
      dwellTimer = null;
    }
    if (!menuOpen && !suggestOpen) return;
    setMenuDwellActive(true);
    const unlock = (): void => {
      dwellTimer = null;
      if (!menuOpen && !suggestOpen) return;
      const rem = dwell.remainingMs();
      if (rem > 0) {
        dwellTimer = window.setTimeout(unlock, rem);
        return;
      }
      setMenuDwellActive(false);
    };
    dwellTimer = window.setTimeout(unlock, INLINE_DWELL_MS);
  };

  const handleTamper = (): void => {
    hide();
    callbacks.onClose();
  };

  const setHostBox = (left: number, top: number, width?: number, height?: number): void => {
    if (!host) return;
    applyingOwnStyle = true;
    try {
      applyCriticalHostStyles(host);
      host.style.setProperty('left', `${left}px`, 'important');
      host.style.setProperty('top', `${top}px`, 'important');
      if (width !== undefined) host.style.setProperty('width', `${width}px`, 'important');
      if (height !== undefined) host.style.setProperty('height', `${height}px`, 'important');
    } finally {
      hostObserver?.takeRecords();
      applyingOwnStyle = false;
    }
  };

  const watchHost = (el: HTMLElement): void => {
    detachHostObserver();
    hostObserver = new MutationObserver((records) => {
      if (applyingOwnStyle || !host) return;
      for (const r of records) {
        if (r.type === 'attributes' && r.attributeName && CRITICAL_HOST_ATTRS.has(r.attributeName)) {
          handleTamper();
          return;
        }
      }
    });
    hostObserver.observe(el, { attributes: true });
  };

  const ensureHost = (): boolean => {
    if (host && !host.isConnected) {
      destroyHost();
    }
    if (host && shadow) return true;
    const rootEl = document.documentElement;
    if (!rootEl) return false;
    const el = document.createElement(makeHostTagName());
    applyingOwnStyle = true;
    try {
      applyCriticalHostStyles(el);
    } finally {
      applyingOwnStyle = false;
    }
    let sr: ShadowRoot;
    try {
      sr = el.attachShadow({ mode: 'closed' });
    } catch {
      return false;
    }
    const style = document.createElement('style');
    style.textContent = buildShadowStyles();
    sr.appendChild(style);
    rootEl.appendChild(el);
    host = el;
    shadow = sr;
    watchHost(el);
    return true;
  };

  const verifySafeAtEvent = (
    ev: PointerEvent | MouseEvent,
    requireDwell: boolean,
  ): boolean => {
    if (!host || !host.isConnected) {
      handleTamper();
      return false;
    }
    const gate = shouldAcceptPointerEvent(ev, dwell, requireDwell);
    if (!gate.ok) return false;

    if (!checkHostAncestorsVisible(host)) {
      handleTamper();
      return false;
    }
    const vp = currentViewport();
    const overlayEl = menuOpen ? menuEl : suggestOpen ? suggestEl : null;
    const targetEl = overlayEl ?? host;
    const rect = targetEl.getBoundingClientRect();
    const minW = overlayEl ? INLINE_MENU_MIN_WIDTH : INLINE_ICON_SIZE;
    const minH = overlayEl ? INLINE_MENU_MIN_HEIGHT : INLINE_ICON_SIZE;
    if (!isRectInsideViewport(rect, vp, minW, minH)) {
      handleTamper();
      return false;
    }
    if (capturedRect && rectMovedBeyondTolerance(rect, capturedRect)) {
      handleTamper();
      return false;
    }
    const hit = typeof document.elementsFromPoint === 'function'
      ? document.elementsFromPoint(ev.clientX, ev.clientY)
      : [];
    if (!isTopmostAtPoint(hit, host)) {
      return false;
    }
    return true;
  };

  const handleReposition = (): void => {
    if (!host || !host.isConnected || !anchor || !anchor.isConnected) {
      handleTamper();
      return;
    }
    const nextAnchorRect = anchor.getBoundingClientRect();
    if (lastAnchorRect && rectMovedBeyondTolerance(nextAnchorRect, lastAnchorRect)) {
      if (menuOpen || suggestOpen) {
        resetDwell();
        hide();
        callbacks.onClose();
        return;
      }
      lastAnchorRect = nextAnchorRect;
      positionIcon(nextAnchorRect);
      return;
    }
    const overlayEl = menuOpen ? menuEl : suggestOpen ? suggestEl : null;
    if (overlayEl && capturedRect) {
      const cur = overlayEl.getBoundingClientRect();
      if (rectMovedBeyondTolerance(cur, capturedRect)) {
        handleTamper();
      }
    }
  };

  const positionIcon = (fieldRect: RectLike): void => {
    if (!host) return;
    const vp = currentViewport();
    const pos = computeIconPosition(fieldRect, vp, INLINE_ICON_SIZE);
    setHostBox(pos.left, pos.top, INLINE_ICON_SIZE, INLINE_ICON_SIZE);
    const rect = host.getBoundingClientRect();
    if (!checkHostAncestorsVisible(host) || !isRectInsideViewport(rect, vp, INLINE_ICON_SIZE, INLINE_ICON_SIZE)) {
      handleTamper();
      return;
    }
    capturedRect = rect;
  };

  const showIcon = (target: HTMLInputElement): void => {
    if (!target.isConnected) return;
    if (anchor === target && host && !menuOpen && !toastEl) {
      const r = target.getBoundingClientRect();
      lastAnchorRect = r;
      positionIcon(r);
      return;
    }
    hide();
    anchor = target;
    if (!ensureHost() || !shadow || !host) return;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'nk-btn';
    btn.setAttribute('aria-label', 'Fill with notchkey');
    btn.appendChild(createKeyIconSvg());

    const guardNoFill = (ev: PointerEvent) => {
      if (!ev.isTrusted) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      // Keep focus on the input so focusout does not dismiss before click fires.
      ev.preventDefault();
    };
    btn.addEventListener('pointerdown', guardNoFill);
    btn.addEventListener('pointerup', (ev) => {
      if (!ev.isTrusted) {
        ev.preventDefault();
        ev.stopPropagation();
      }
    });
    btn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!verifySafeAtEvent(ev, false)) return;
      callbacks.onOpenMenu();
    });

    shadow.appendChild(btn);
    iconBtn = btn;

    const fieldRect = target.getBoundingClientRect();
    lastAnchorRect = fieldRect;
    positionIcon(fieldRect);
    if (host) {
      attachViewportListeners();
    }
  };

  const showMenu = (items: InlineMenuItem[], opts?: { mode?: 'fill' | 'otp' }): void => {
    const requestedMode: 'fill' | 'otp' = opts?.mode === 'otp' ? 'otp' : 'fill';
    const eligibleItems =
      requestedMode === 'otp'
        ? items.slice(0, 50).filter((it) => it.hasTotp === true)
        : items.slice(0, 50);
    if (!anchor || !anchor.isConnected || eligibleItems.length === 0) {
      hide();
      return;
    }
    if (!ensureHost() || !shadow || !host) return;
    if (menuEl) {
      menuEl.remove();
      menuEl = null;
    }
    if (toastEl) {
      toastEl.remove();
      toastEl = null;
    }
    menuMode = requestedMode;
    menuItems = eligibleItems;
    filteredItems = [...menuItems];
    activeMenuIndex = filteredItems.length > 0 ? 0 : -1;

    const list = document.createElement('div');
    list.className = 'nk-menu';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', menuMode === 'otp' ? 'notchkey 2FA codes' : 'notchkey logins');
    if (typeof (list as HTMLDivElement & { showPopover?: unknown }).showPopover === 'function') {
      list.setAttribute('popover', 'manual');
    }

    const rowsWrap = document.createElement('div');
    rowsWrap.className = 'nk-list';

    let badgeEl: HTMLSpanElement | null = null;
    const syncMenuGeometry = (): void => {
      if (!anchor || !host) return;
      const fieldRect = anchor.getBoundingClientRect();
      lastAnchorRect = fieldRect;
      const vp = currentViewport();
      const menuW = computeMenuWidth(fieldRect.width, vp.width);
      list.style.setProperty('width', `${menuW}px`, 'important');
      const measured = list.getBoundingClientRect();
      const menuH = Math.max(INLINE_MENU_MIN_HEIGHT, measured.height || INLINE_MENU_MIN_HEIGHT);
      const pos = computeMenuPosition(fieldRect, vp, menuW, menuH);
      list.style.setProperty('left', `${pos.left}px`, 'important');
      list.style.setProperty('top', `${pos.top}px`, 'important');
      setHostBox(pos.left, pos.top, menuW, menuH);
      capturedRect = list.getBoundingClientRect();
    };

    const renderRows = (query: string): void => {
      filteredItems = filterMenuItems(menuItems, query);
      if (badgeEl) {
        badgeEl.textContent = `${filteredItems.length}/${menuItems.length}`;
      }
      activeMenuIndex = filteredItems.length > 0 ? Math.min(Math.max(0, activeMenuIndex), filteredItems.length - 1) : -1;
      rowsWrap.textContent = '';
      if (filteredItems.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'nk-empty';
        empty.textContent = `No logins match \u201c${query.trim()}\u201d.`;
        rowsWrap.appendChild(empty);
        syncMenuGeometry();
        return;
      }
      filteredItems.forEach((item, idx) => {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = idx === activeMenuIndex ? 'nk-row on' : 'nk-row';
        row.setAttribute('role', 'option');
        row.setAttribute('aria-selected', idx === activeMenuIndex ? 'true' : 'false');
        const labelText = item.name || 'Login';
        const tile = document.createElement('span');
        tile.className = 'nk-row-tile';
        tile.setAttribute('aria-hidden', 'true');
        tile.textContent = (labelText.trim()[0] || 'N').toUpperCase();
        row.appendChild(tile);
        const tx = document.createElement('span');
        tx.className = 'nk-row-tx';
        const nameEl = document.createElement('span');
        nameEl.className = 'nk-name';
        nameEl.textContent = labelText;
        tx.appendChild(nameEl);
        if (menuMode === 'otp') {
          const userEl = document.createElement('span');
          userEl.className = 'nk-user';
          userEl.textContent = item.usernameMasked
            ? `${item.usernameMasked} \u00b7 Fill 2FA code`
            : 'Fill 2FA code';
          tx.appendChild(userEl);
        } else if (item.usernameMasked) {
          const userEl = document.createElement('span');
          userEl.className = 'nk-user';
          userEl.textContent = item.usernameMasked;
          tx.appendChild(userEl);
        }
        row.appendChild(tx);
        if (item.hasTotp === true) {
          const badge = document.createElement('span');
          badge.className = 'nk-2fa-badge';
          badge.textContent = '2FA';
          row.appendChild(badge);
        }
        row.addEventListener('pointerdown', (ev) => {
          if (!ev.isTrusted || !dwell.isReady()) {
            ev.preventDefault();
            ev.stopPropagation();
            return;
          }
          ev.preventDefault();
        });
        row.addEventListener('pointerup', (ev) => {
          if (!ev.isTrusted || !dwell.isReady()) {
            ev.preventDefault();
            ev.stopPropagation();
          }
        });
        row.addEventListener('click', (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (!verifySafeAtEvent(ev, true)) return;
          if (menuMode === 'otp') {
            callbacks.onSelectTotp?.(item.itemId);
          } else {
            callbacks.onSelect(item.itemId);
          }
        });
        rowsWrap.appendChild(row);
      });
      if (menuOpen) syncMenuGeometry();
    };

    const handleMenuKey = (ev: KeyboardEvent): void => {
      if (!ev.isTrusted) return;
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
        ev.preventDefault();
        ev.stopPropagation();
        activeMenuIndex = moveActiveIndex(activeMenuIndex, ev.key === 'ArrowDown' ? 1 : -1, filteredItems.length);
        const rows = rowsWrap.querySelectorAll('.nk-row');
        rows.forEach((node, idx) => {
          node.classList.toggle('on', idx === activeMenuIndex);
          node.setAttribute('aria-selected', idx === activeMenuIndex ? 'true' : 'false');
          if (idx === activeMenuIndex && typeof (node as Element & { scrollIntoView?: (arg?: ScrollIntoViewOptions) => void }).scrollIntoView === 'function') {
            (node as Element).scrollIntoView({ block: 'nearest' });
          }
        });
      } else if (ev.key === 'Enter' && activeMenuIndex >= 0 && activeMenuIndex < filteredItems.length) {
        if (!dwell.isReady()) {
          ev.preventDefault();
          return;
        }
        ev.preventDefault();
        ev.stopPropagation();
        const chosenId = filteredItems[activeMenuIndex]!.itemId;
        if (menuMode === 'otp') {
          callbacks.onSelectTotp?.(chosenId);
        } else {
          callbacks.onSelect(chosenId);
        }
      }
    };

    let filterInp: HTMLInputElement | null = null;
    if (menuItems.length > 1) {
      const filterWrap = document.createElement('div');
      filterWrap.className = 'nk-filter-wrap';
      const filterBar = document.createElement('div');
      filterBar.className = 'nk-filter';
      filterBar.appendChild(createSearchSvg());
      filterInp = document.createElement('input');
      filterInp.type = 'text';
      filterInp.className = 'nk-filter-inp';
      filterInp.placeholder = 'Type to filter logins\u2026';
      filterInp.setAttribute('aria-label', 'Filter logins');
      filterInp.setAttribute('autocomplete', 'off');
      filterInp.addEventListener('input', () => {
        activeMenuIndex = 0;
        renderRows(filterInp?.value ?? '');
      });
      filterInp.addEventListener('keydown', handleMenuKey);
      filterBar.appendChild(filterInp);
      badgeEl = document.createElement('span');
      badgeEl.className = 'nk-badge';
      badgeEl.textContent = `${menuItems.length}/${menuItems.length}`;
      filterBar.appendChild(badgeEl);
      filterWrap.appendChild(filterBar);
      list.appendChild(filterWrap);
    }
    list.addEventListener('keydown', handleMenuKey);
    list.appendChild(rowsWrap);
    renderRows('');

    shadow.appendChild(list);
    menuEl = list;
    menuOpen = true;
    resetDwell();

    const maybePopover = list as HTMLDivElement & { showPopover?: () => void };
    if (typeof maybePopover.showPopover === 'function') {
      try {
        maybePopover.showPopover();
      } catch {
        // Fallback to fixed positioning below.
      }
    }

    syncMenuGeometry();
    const vp = currentViewport();
    if (!checkHostAncestorsVisible(host) || !capturedRect) {
      handleTamper();
      return;
    }
    if (!isRectInsideViewport(capturedRect, vp, INLINE_MENU_MIN_WIDTH, INLINE_MENU_MIN_HEIGHT)) {
      handleTamper();
      return;
    }
    if (iconBtn) {
      iconBtn.style.setProperty('display', 'none', 'important');
    }
    attachViewportListeners();
  };

  const positionSuggestCard = (card: HTMLDivElement): boolean => {
    if (!anchor || !host) return false;
    const fieldRect = anchor.getBoundingClientRect();
    lastAnchorRect = fieldRect;
    const vp = currentViewport();
    const cardW = computeMenuWidth(fieldRect.width, vp.width, 280, 340);
    card.style.setProperty('width', `${cardW}px`, 'important');
    const measured = card.getBoundingClientRect();
    const cardH = Math.max(INLINE_MENU_MIN_HEIGHT, measured.height || 88);
    const pos = computeMenuPosition(fieldRect, vp, cardW, cardH);
    card.style.setProperty('left', `${pos.left}px`, 'important');
    card.style.setProperty('top', `${pos.top}px`, 'important');
    setHostBox(pos.left, pos.top, cardW, cardH);
    capturedRect = card.getBoundingClientRect();
    return checkHostAncestorsVisible(host) && isRectInsideViewport(capturedRect, vp, INLINE_MENU_MIN_WIDTH, INLINE_MENU_MIN_HEIGHT);
  };

  const renderSuggestCard = (
    target: HTMLInputElement,
    state:
      | { kind: 'prompt' }
      | { kind: 'filled'; length: number; strength: InlinePasswordStrength; fillCount: number }
      | { kind: 'error'; code?: string },
  ): void => {
    hide();
    if (!target.isConnected) return;
    anchor = target;
    if (!ensureHost() || !shadow || !host) return;

    const card = document.createElement('div');
    card.className = 'nk-suggest';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-label', 'Suggest strong password');

    const triggerSuggest = (ev: MouseEvent, regen: boolean): void => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!verifySafeAtEvent(ev, true)) return;
      if (anchor && document.activeElement !== anchor) {
        try {
          anchor.focus();
        } catch {}
      }
      callbacks.onSuggest?.(regen);
    };

    const guardDown = (ev: PointerEvent) => {
      if (!ev.isTrusted || !dwell.isReady()) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      ev.preventDefault();
    };

    if (state.kind === 'prompt') {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'nk-chip-row';
      chip.appendChild(createSparkleSvg());
      const tx = document.createElement('span');
      tx.className = 'nk-tx';
      const title = document.createElement('b');
      title.textContent = 'Suggest strong password';
      const sub = document.createElement('small');
      sub.textContent = 'Generates in background; never exposed to page JS';
      tx.appendChild(title);
      tx.appendChild(sub);
      chip.appendChild(tx);
      chip.addEventListener('pointerdown', guardDown);
      chip.addEventListener('click', (ev) => triggerSuggest(ev, false));
      card.appendChild(chip);
    } else if (state.kind === 'filled') {
      const bar = document.createElement('div');
      bar.className = 'nk-filled-bar';
      bar.setAttribute('role', 'status');
      const dot = document.createElement('span');
      dot.className = 'ok-dot';
      dot.appendChild(createCheckSvg());
      bar.appendChild(dot);
      const tx = document.createElement('span');
      tx.className = 'nk-tx';
      const title = document.createElement('b');
      title.textContent = 'Strong password filled';
      const sub = document.createElement('small');
      const fieldNote = state.fillCount > 1 ? `${state.fillCount} fields filled` : 'filled';
      sub.textContent = `${state.length} chars \u00b7 ${state.strength} \u00b7 ${fieldNote}`;
      tx.appendChild(title);
      tx.appendChild(sub);
      bar.appendChild(tx);
      card.appendChild(bar);
    } else {
      const msg = document.createElement('div');
      msg.className = 'nk-empty';
      msg.setAttribute('role', 'status');
      msg.textContent = suggestErrorMessageFor(state.code);
      card.appendChild(msg);
    }

    if (state.kind !== 'error') {
      const acts = document.createElement('div');
      acts.className = 'nk-chip-acts';
      const regen = document.createElement('button');
      regen.type = 'button';
      regen.className = 'nk-regen';
      regen.appendChild(createRefreshSvg());
      const lbl = document.createElement('span');
      lbl.textContent = 'Regenerate';
      regen.appendChild(lbl);
      regen.addEventListener('pointerdown', guardDown);
      regen.addEventListener('click', (ev) => triggerSuggest(ev, true));
      acts.appendChild(regen);
      const meta = document.createElement('span');
      meta.className = 'nk-meta';
      meta.textContent = state.kind === 'filled' ? 'Ready to save when you submit' : 'Applies to matching confirm field';
      acts.appendChild(meta);
      card.appendChild(acts);
    }

    shadow.appendChild(card);
    suggestEl = card;
    suggestOpen = true;
    resetDwell();
    if (!positionSuggestCard(card)) {
      handleTamper();
      return;
    }
    attachViewportListeners();
  };

  const showSuggest = (target: HTMLInputElement): void => {
    renderSuggestCard(target, { kind: 'prompt' });
  };

  const showSuggestFilled = (length: number, strength: InlinePasswordStrength, fillCount: number): void => {
    if (!anchor || !anchor.isConnected) return;
    renderSuggestCard(anchor, { kind: 'filled', length, strength, fillCount });
  };

  const showSuggestError = (code?: string): void => {
    if (!anchor || !anchor.isConnected) return;
    renderSuggestCard(anchor, { kind: 'error', code });
  };

  const showResult = (
    kind: InlineResultKind,
    code?: string,
    fallbackAnchor?: HTMLInputElement | null,
  ): void => {
    const savedAnchor = anchor ?? fallbackAnchor ?? null;
    hide();
    if (!savedAnchor || !savedAnchor.isConnected) return;
    anchor = savedAnchor;
    if (!ensureHost() || !shadow || !host) return;
    const toast = document.createElement('div');
    toast.className = 'nk-toast';
    toast.setAttribute('role', 'status');
    toast.textContent = resultMessageFor(kind, code);
    shadow.appendChild(toast);
    toastEl = toast;
    const vp = currentViewport();
    const fieldRect = savedAnchor.getBoundingClientRect();
    const pos = computeMenuPosition(fieldRect, vp, 190, 32);
    toast.style.setProperty('left', `${pos.left}px`, 'important');
    toast.style.setProperty('top', `${pos.top}px`, 'important');
    setHostBox(pos.left, pos.top, 0, 0);
    toastTimer = window.setTimeout(() => {
      hide();
    }, 2200);
  };

  return {
    showIcon,
    showMenu,
    showSuggest,
    showSuggestFilled,
    showSuggestError,
    showResult,
    hide,
    repositionIfVisible: handleReposition,
    getHost: () => host,
    getAnchor: () => anchor,
    isMenuOpen: () => menuOpen,
    isSuggestOpen: () => suggestOpen,
    isVisible: () => host !== null && host.isConnected,
  };
}
