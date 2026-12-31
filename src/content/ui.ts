// Closed Shadow DOM inline icon + dropdown UI for v2 inline autofill.
// Invariants:
// - Host appended lazily to document.documentElement only when an eligible login field has matches.
// - Closed shadow root (host.shadowRoot === null from page JS).
// - Zero external fonts, zero url() loads, zero network requests, zero page CSS/DOM mutation.
// - Anti-clickjacking: trusted events only, 300ms dwell, visibility/opacity walk, topmost hit test,
//   rect-stability tolerance (2px), and host attribute MutationObserver.
// - Renders only non-secret { itemId, name, usernameMasked } via textContent.

import type { InlineMenuItem, InlineResultKind } from '../types/inline.js';

export const INLINE_DWELL_MS = 300;
export const INLINE_MOVE_TOLERANCE_PX = 2;
export const INLINE_MIN_OPACITY = 0.9;
export const INLINE_ICON_SIZE = 22;
export const INLINE_MENU_MIN_WIDTH = 220;
export const INLINE_MENU_MAX_WIDTH = 280;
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

export const INLINE_KEY_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="m10.85 12.15 8.15-8.15"/><path d="m18 5 2 2"/><path d="m15 8 2 2"/></svg>';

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

export function buildShadowStyles(): string {
  return `
:host, *, *::before, *::after {
  all: initial;
  box-sizing: border-box;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
.nk-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: ${INLINE_ICON_SIZE}px;
  height: ${INLINE_ICON_SIZE}px;
  border-radius: 5px;
  border: 1px solid rgba(30, 29, 25, 0.22);
  background: #f6f4ef;
  color: #1e1d19;
  cursor: pointer;
  padding: 0;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14);
}
.nk-btn:hover {
  background: #ebe7de;
}
.nk-btn:focus-visible {
  outline: 2px solid #1e1d19;
  outline-offset: 1px;
}
.nk-menu {
  position: fixed;
  display: flex;
  flex-direction: column;
  min-width: ${INLINE_MENU_MIN_WIDTH}px;
  max-width: ${INLINE_MENU_MAX_WIDTH}px;
  max-height: 240px;
  overflow-y: auto;
  border-radius: 8px;
  border: 1px solid rgba(30, 29, 25, 0.2);
  background: #fbfaf7;
  color: #1e1d19;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.18);
  padding: 4px;
  margin: 0;
  gap: 2px;
}
.nk-row {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  width: 100%;
  padding: 7px 10px;
  border-radius: 6px;
  background: transparent;
  color: #1e1d19;
  cursor: pointer;
  text-align: left;
  gap: 1px;
}
.nk-row:hover {
  background: rgba(30, 29, 25, 0.08);
}
.nk-row:focus-visible {
  outline: 2px solid #1e1d19;
  outline-offset: -2px;
}
.nk-menu[data-dwell="1"] .nk-row {
  pointer-events: none;
  opacity: 0.72;
  cursor: default;
}
.nk-name {
  font-size: 13px;
  font-weight: 600;
  line-height: 17px;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nk-user {
  font-size: 11px;
  line-height: 15px;
  color: rgba(30, 29, 25, 0.72);
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.nk-toast {
  position: fixed;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid rgba(30, 29, 25, 0.2);
  background: #1e1d19;
  color: #fbfaf7;
  font-size: 12px;
  line-height: 16px;
  font-weight: 600;
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
  pointer-events: none;
  white-space: nowrap;
}
@media (prefers-color-scheme: dark) {
  .nk-btn {
    background: #23221f;
    color: #f4f2ec;
    border-color: rgba(244, 242, 236, 0.24);
  }
  .nk-btn:hover {
    background: #2f2d29;
  }
  .nk-btn:focus-visible {
    outline-color: #f4f2ec;
  }
  .nk-menu {
    background: #1f1e1b;
    color: #f4f2ec;
    border-color: rgba(244, 242, 236, 0.2);
  }
  .nk-row {
    color: #f4f2ec;
  }
  .nk-row:hover {
    background: rgba(244, 242, 236, 0.12);
  }
  .nk-row:focus-visible {
    outline-color: #f4f2ec;
  }
  .nk-user {
    color: rgba(244, 242, 236, 0.72);
  }
  .nk-toast {
    background: #f4f2ec;
    color: #1e1d19;
    border-color: rgba(30, 29, 25, 0.2);
  }
}
`.trim();
}

export interface InlineUiCallbacks {
  onOpenMenu(): void;
  onSelect(itemId: string): void;
  onClose(): void;
}

export interface InlineUiController {
  showIcon(anchor: HTMLInputElement): void;
  showMenu(items: InlineMenuItem[]): void;
  showResult(kind: InlineResultKind, code?: string): void;
  hide(): void;
  repositionIfVisible(): void;
  getHost(): HTMLElement | null;
  getAnchor(): HTMLInputElement | null;
  isMenuOpen(): boolean;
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
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const circle = document.createElementNS(ns, 'circle');
  circle.setAttribute('cx', '8');
  circle.setAttribute('cy', '15');
  circle.setAttribute('r', '4');
  svg.appendChild(circle);
  for (const d of ['m10.85 12.15 8.15-8.15', 'm18 5 2 2', 'm15 8 2 2']) {
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', d);
    svg.appendChild(path);
  }
  return svg;
}

export function createInlineUi(callbacks: InlineUiCallbacks): InlineUiController {
  let host: HTMLElement | null = null;
  let shadow: ShadowRoot | null = null;
  let iconBtn: HTMLButtonElement | null = null;
  let menuEl: HTMLDivElement | null = null;
  let toastEl: HTMLDivElement | null = null;
  let anchor: HTMLInputElement | null = null;
  let hostObserver: MutationObserver | null = null;
  let applyingOwnStyle = false;
  let capturedRect: RectLike | null = null;
  let lastAnchorRect: RectLike | null = null;
  let menuOpen = false;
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
      hide();
      callbacks.onClose();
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
    toastEl = null;
    capturedRect = null;
  };

  const hide = (): void => {
    clearTimers();
    detachViewportListeners();
    menuOpen = false;
    menuItems = [];
    anchor = null;
    lastAnchorRect = null;
    destroyHost();
  };

  const setMenuDwellActive = (waiting: boolean): void => {
    if (!menuEl) return;
    if (waiting) {
      menuEl.setAttribute('data-dwell', '1');
      menuEl.setAttribute('inert', '');
    } else {
      menuEl.removeAttribute('data-dwell');
      menuEl.removeAttribute('inert');
    }
  };

  const resetDwell = (): void => {
    dwell.reset();
    if (dwellTimer !== null) {
      window.clearTimeout(dwellTimer);
      dwellTimer = null;
    }
    if (!menuOpen) return;
    setMenuDwellActive(true);
    dwellTimer = window.setTimeout(() => {
      dwellTimer = null;
      if (menuOpen && dwell.isReady()) {
        setMenuDwellActive(false);
      }
    }, INLINE_DWELL_MS);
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
    const targetEl = menuOpen && menuEl ? menuEl : host;
    const rect = targetEl.getBoundingClientRect();
    const minW = menuOpen ? INLINE_MENU_MIN_WIDTH : INLINE_ICON_SIZE;
    const minH = menuOpen ? INLINE_MENU_MIN_HEIGHT : INLINE_ICON_SIZE;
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
      if (menuOpen) {
        resetDwell();
        hide();
        callbacks.onClose();
        return;
      }
      lastAnchorRect = nextAnchorRect;
      positionIcon(nextAnchorRect);
      return;
    }
    if (menuOpen && menuEl && capturedRect) {
      const cur = menuEl.getBoundingClientRect();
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

  const showMenu = (items: InlineMenuItem[]): void => {
    if (!anchor || !anchor.isConnected || items.length === 0) {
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
    menuItems = items.slice(0, 50);
    const list = document.createElement('div');
    list.className = 'nk-menu';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', 'notchkey logins');
    if (typeof (list as HTMLDivElement & { showPopover?: unknown }).showPopover === 'function') {
      list.setAttribute('popover', 'manual');
    }

    for (const item of menuItems) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'nk-row';
      row.setAttribute('role', 'option');
      const nameEl = document.createElement('span');
      nameEl.className = 'nk-name';
      nameEl.textContent = item.name || 'Login';
      row.appendChild(nameEl);
      if (item.usernameMasked) {
        const userEl = document.createElement('span');
        userEl.className = 'nk-user';
        userEl.textContent = item.usernameMasked;
        row.appendChild(userEl);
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
        callbacks.onSelect(item.itemId);
      });
      list.appendChild(row);
    }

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

    const fieldRect = anchor.getBoundingClientRect();
    lastAnchorRect = fieldRect;
    const vp = currentViewport();
    const measured = list.getBoundingClientRect();
    const menuW = Math.max(INLINE_MENU_MIN_WIDTH, Math.min(measured.width || INLINE_MENU_MIN_WIDTH, INLINE_MENU_MAX_WIDTH));
    const menuH = Math.max(INLINE_MENU_MIN_HEIGHT, measured.height || INLINE_MENU_MIN_HEIGHT);
    const pos = computeMenuPosition(fieldRect, vp, menuW, menuH);
    list.style.setProperty('width', `${menuW}px`, 'important');
    list.style.setProperty('left', `${pos.left}px`, 'important');
    list.style.setProperty('top', `${pos.top}px`, 'important');
    // Expand host box to cover the menu when popover isn't active (and keep hit test honest).
    setHostBox(pos.left, pos.top, menuW, menuH);
    if (!checkHostAncestorsVisible(host)) {
      handleTamper();
      return;
    }
    capturedRect = list.getBoundingClientRect();
    if (!isRectInsideViewport(capturedRect, vp, INLINE_MENU_MIN_WIDTH, INLINE_MENU_MIN_HEIGHT)) {
      handleTamper();
      return;
    }
    if (iconBtn) {
      iconBtn.style.setProperty('display', 'none', 'important');
    }
    attachViewportListeners();
  };

  const showResult = (kind: InlineResultKind, code?: string): void => {
    const savedAnchor = anchor;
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
    showResult,
    hide,
    repositionIfVisible: handleReposition,
    getHost: () => host,
    getAnchor: () => anchor,
    isMenuOpen: () => menuOpen,
    isVisible: () => host !== null && host.isConnected,
  };
}
