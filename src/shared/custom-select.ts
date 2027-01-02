// Progressive-enhancement custom themed <select> matching design/css/custom-select.css.
// Keeps native <select> synced in place (visually hidden via .nk-sel-native) so existing
// ids, values, disabled states, aria-labels, and change listeners keep working unchanged.
// Zero dependencies, zero inline styles, zero hardcoded colors.

export interface CustomSelectOptions {
  compact?: boolean;
  quiet?: boolean;
  block?: boolean;
  align?: 'start' | 'end';
}

interface OpenSelectController {
  wrap: HTMLElement;
  close(returnFocus: boolean): void;
}

export const DEFAULT_MENU_MAX_HEIGHT = 260;
export const COMPACT_MENU_MAX_HEIGHT = 204;

const SVG_NS = 'http://www.w3.org/2000/svg';
const TYPEAHEAD_RESET_MS = 500;

let openSelect: OpenSelectController | null = null;
const boundDocs = new WeakSet<Document>();
let uid = 0;

function nextId(prefix: string): string {
  uid += 1;
  return `${prefix}-${uid}`;
}

function makePathIcon(cls: string, strokeWidth: string, d: string): SVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', strokeWidth);
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', d);
  svg.appendChild(path);
  return svg;
}

/**
 * Pure flip-up heuristic: open upward when space below is tighter than the menu
 * and there is more room above (prevents clipping near the bottom of 400x600 popup).
 */
export function shouldFlipUp(
  rect: { top?: number; bottom: number },
  viewportHeight: number,
  menuHeight = DEFAULT_MENU_MAX_HEIGHT,
): boolean {
  const spaceBelow = viewportHeight - rect.bottom;
  const spaceAbove = rect.top ?? viewportHeight - spaceBelow;
  return spaceBelow < menuHeight && spaceAbove > spaceBelow;
}

export function hasOpenCustomSelect(): boolean {
  if (openSelect && !openSelect.wrap.isConnected) {
    openSelect = null;
  }
  return openSelect !== null;
}

export function closeOpenCustomSelect(returnFocus = false): boolean {
  if (!openSelect) return false;
  const active = openSelect;
  if (!active.wrap.isConnected) {
    openSelect = null;
    return false;
  }
  active.close(returnFocus);
  return true;
}

function ensureGlobalListeners(): void {
  if (typeof document === 'undefined' || boundDocs.has(document)) return;
  boundDocs.add(document);

  document.addEventListener('click', (ev) => {
    if (!openSelect) return;
    if (!openSelect.wrap.isConnected) {
      openSelect = null;
      return;
    }
    const target = ev.target;
    if (target && (typeof Node === 'undefined' || target instanceof Node) && !openSelect.wrap.contains(target as Node)) {
      openSelect.close(false);
    }
  });

  // Capture phase ensures Escape closes only the open dropdown menu, not parent drawers/popups.
  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev.key !== 'Escape' || !openSelect) return;
      if (!openSelect.wrap.isConnected) {
        openSelect = null;
        return;
      }
      ev.preventDefault();
      ev.stopPropagation();
      openSelect.close(true);
    },
    true,
  );
}

function findLabelForSelect(select: HTMLSelectElement): HTMLLabelElement | null {
  if (!select.id || typeof document === 'undefined') return null;
  const labels = document.querySelectorAll('label');
  for (let i = 0; i < labels.length; i += 1) {
    const lbl = labels[i];
    if (lbl && lbl.tagName === 'LABEL' && (lbl as HTMLLabelElement).htmlFor === select.id) {
      return lbl as HTMLLabelElement;
    }
  }
  return null;
}

export function syncCustomSelect(select: HTMLSelectElement): void {
  const wrap = select.parentElement;
  if (!wrap || !wrap.classList.contains('nk-sel')) return;
  const btn = wrap.querySelector('.nk-sel-btn') as HTMLButtonElement | null;
  const valSpan = wrap.querySelector('.nk-sel-val');
  const menu = wrap.querySelector('.nk-sel-menu');
  if (!btn || !valSpan || !menu) return;

  btn.disabled = select.disabled;
  const selectedOpt = select.options[select.selectedIndex] ?? null;
  valSpan.textContent = selectedOpt ? selectedOpt.textContent || '' : '';
  btn.classList.toggle('nk-sel-placeholder', !selectedOpt);

  const opts = menu.querySelectorAll('[role="option"]');
  for (let i = 0; i < opts.length; i += 1) {
    const el = opts[i] as HTMLElement;
    el.setAttribute('aria-selected', el.dataset.value === select.value ? 'true' : 'false');
  }
}

export function enhanceCustomSelect(
  select: HTMLSelectElement,
  opts: CustomSelectOptions = {},
): HTMLElement | null {
  if (select.dataset.nkEnhanced === '1') {
    const existing = select.parentElement;
    if (existing && existing.classList.contains('nk-sel')) {
      syncCustomSelect(select);
      return existing;
    }
  }
  const parent = select.parentNode;
  if (!parent || typeof document === 'undefined') return null;

  ensureGlobalListeners();

  const wrap = document.createElement('div');
  wrap.className = 'nk-sel';
  if (opts.compact) wrap.classList.add('nk-sel-compact');
  if (opts.quiet) wrap.classList.add('nk-sel-quiet');
  if (opts.block) wrap.classList.add('nk-sel-block');
  if (opts.align === 'end') wrap.classList.add('nk-sel-end');

  const listId = nextId('nk-list');
  const valId = nextId('nk-val');

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'nk-sel-btn';
  btn.setAttribute('aria-haspopup', 'listbox');
  btn.setAttribute('aria-expanded', 'false');
  btn.setAttribute('aria-controls', listId);
  btn.disabled = select.disabled;

  const ariaLabel = select.getAttribute('aria-label');
  const assocLabel = findLabelForSelect(select);
  if (assocLabel) {
    if (!assocLabel.id) assocLabel.id = nextId('nk-lbl');
    btn.setAttribute('aria-labelledby', `${assocLabel.id} ${valId}`);
  } else if (ariaLabel) {
    btn.setAttribute('aria-label', ariaLabel);
  }

  const valSpan = document.createElement('span');
  valSpan.id = valId;
  valSpan.className = 'nk-sel-val';
  btn.appendChild(valSpan);
  btn.appendChild(makePathIcon('nk-sel-chev', '2', 'M6 9l6 6l6 -6'));

  const menu = document.createElement('div');
  menu.id = listId;
  menu.className = 'nk-sel-menu';
  menu.setAttribute('role', 'listbox');
  menu.tabIndex = -1;
  menu.hidden = true;
  if (ariaLabel) {
    menu.setAttribute('aria-label', ariaLabel);
  } else if (assocLabel?.id) {
    menu.setAttribute('aria-labelledby', assocLabel.id);
  }

  const optionEls: HTMLElement[] = [];
  let activeIndex = -1;
  let typeBuffer = '';
  let typeTimer: ReturnType<typeof setTimeout> | null = null;

  function enabledIndices(): number[] {
    const indices: number[] = [];
    for (let i = 0; i < optionEls.length; i += 1) {
      const optEl = optionEls[i];
      if (optEl && optEl.getAttribute('aria-disabled') !== 'true') {
        indices.push(i);
      }
    }
    return indices;
  }

  function setActive(idx: number, shouldScroll = true): void {
    for (const el of optionEls) {
      el.removeAttribute('data-active');
    }
    activeIndex = idx;
    const el = idx >= 0 ? optionEls[idx] : undefined;
    if (el) {
      el.setAttribute('data-active', 'true');
      menu.setAttribute('aria-activedescendant', el.id);
      if (shouldScroll && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ block: 'nearest' });
      }
    } else {
      menu.removeAttribute('aria-activedescendant');
    }
  }

  function moveActive(delta: number): void {
    const enabled = enabledIndices();
    if (enabled.length === 0) return;
    const pos = enabled.indexOf(activeIndex);
    const nextPos = pos === -1 ? 0 : (pos + delta + enabled.length) % enabled.length;
    const nextIdx = enabled[nextPos];
    if (nextIdx !== undefined) setActive(nextIdx, true);
  }

  function clearTypeAhead(): void {
    typeBuffer = '';
    if (typeTimer !== null) {
      clearTimeout(typeTimer);
      typeTimer = null;
    }
  }

  function updatePlacement(): void {
    const rect = btn.getBoundingClientRect();
    const vh =
      (typeof window !== 'undefined' && window.innerHeight) ||
      document.documentElement.clientHeight ||
      0;
    const vw =
      (typeof window !== 'undefined' && window.innerWidth) ||
      document.documentElement.clientWidth ||
      0;
    let boundTop = 0;
    let boundBottom = vh;
    const gcs = typeof window !== 'undefined' ? window.getComputedStyle : undefined;
    if (typeof gcs === 'function') {
      let cur = wrap.parentElement;
      while (cur && cur !== document.body && cur !== document.documentElement) {
        const oy = gcs.call(window, cur).overflowY;
        if (oy === 'auto' || oy === 'scroll') {
          const cr = cur.getBoundingClientRect();
          boundTop = Math.max(boundTop, cr.top);
          boundBottom = vh > 0 ? Math.min(boundBottom, cr.bottom) : cr.bottom;
          break;
        }
        cur = cur.parentElement;
      }
    }
    const maxMenuH = opts.compact ? COMPACT_MENU_MAX_HEIGHT : DEFAULT_MENU_MAX_HEIGHT;
    const measuredH = menu.scrollHeight > 0 ? Math.min(menu.scrollHeight, maxMenuH) : maxMenuH;
    const availH = boundBottom - boundTop;
    const relRect = { top: rect.top - boundTop, bottom: rect.bottom - boundTop };
    wrap.classList.toggle('nk-sel-up', availH > 0 && shouldFlipUp(relRect, availH, measuredH));

    if (opts.align !== 'end' && vw > 0 && !opts.block) {
      const minW = Math.max(rect.width, opts.compact ? 152 : 172);
      const overflowRight = rect.left + minW > vw - 8;
      wrap.classList.toggle('nk-sel-end', overflowRight && rect.right > minW * 0.5);
    }
  }

  function closeMenu(returnFocus: boolean): void {
    if (menu.hidden) return;
    menu.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    wrap.classList.remove('nk-sel-open');
    wrap.classList.remove('nk-sel-up');
    setActive(-1, false);
    clearTypeAhead();
    if (openSelect?.wrap === wrap) openSelect = null;
    if (returnFocus) btn.focus();
  }

  const controller: OpenSelectController = { wrap, close: closeMenu };

  function openMenu(mode: 'selected' | 'first' | 'last'): void {
    if (btn.disabled) return;
    if (openSelect && openSelect.wrap !== wrap) {
      if (openSelect.wrap.isConnected) openSelect.close(false);
      else openSelect = null;
    }
    menu.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
    wrap.classList.add('nk-sel-open');
    updatePlacement();
    openSelect = controller;

    const enabled = enabledIndices();
    const firstEnabled = enabled[0];
    const lastEnabled = enabled[enabled.length - 1];
    if (firstEnabled === undefined || lastEnabled === undefined) {
      setActive(-1, false);
    } else if (mode === 'first') {
      setActive(firstEnabled, true);
    } else if (mode === 'last') {
      setActive(lastEnabled, true);
    } else {
      const selIdx = optionEls.findIndex(
        (el) => el.dataset.value === select.value && el.getAttribute('aria-disabled') !== 'true',
      );
      setActive(selIdx >= 0 ? selIdx : firstEnabled, true);
    }
    menu.focus();
  }

  function syncOptionsSelected(): void {
    const selectedOpt = select.options[select.selectedIndex] ?? null;
    valSpan.textContent = selectedOpt ? selectedOpt.textContent || '' : '';
    btn.classList.toggle('nk-sel-placeholder', !selectedOpt);
    btn.disabled = select.disabled;
    for (const el of optionEls) {
      el.setAttribute('aria-selected', el.dataset.value === select.value ? 'true' : 'false');
    }
  }

  function commitValue(nextValue: string): void {
    const changed = select.value !== nextValue;
    if (changed) {
      select.value = nextValue;
    }
    syncOptionsSelected();
    closeMenu(true);
    if (changed) {
      select.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }

  function jumpTypeAhead(key: string): boolean {
    if (key.length !== 1 || /\s/.test(key)) return false;
    typeBuffer += key.toLowerCase();
    if (typeTimer !== null) clearTimeout(typeTimer);
    typeTimer = setTimeout(() => {
      typeBuffer = '';
      typeTimer = null;
    }, TYPEAHEAD_RESET_MS);
    const start = activeIndex >= 0 ? activeIndex + 1 : 0;
    for (let i = 0; i < optionEls.length; i += 1) {
      const idx = (start + i) % optionEls.length;
      const el = optionEls[idx];
      if (!el || el.getAttribute('aria-disabled') === 'true') continue;
      const lbl = el.querySelector('.nk-sel-opt-lbl');
      if (lbl && (lbl.textContent || '').toLowerCase().startsWith(typeBuffer)) {
        setActive(idx, true);
        return true;
      }
    }
    return false;
  }

  function appendOption(opt: HTMLOptionElement, groupDisabled = false): void {
    const el = document.createElement('div');
    el.id = nextId('nk-opt');
    el.className = 'nk-sel-opt';
    el.setAttribute('role', 'option');
    el.dataset.value = opt.value;
    const isDisabled = opt.disabled || groupDisabled;
    el.setAttribute('aria-selected', opt.value === select.value ? 'true' : 'false');
    if (isDisabled) el.setAttribute('aria-disabled', 'true');

    const tx = document.createElement('span');
    tx.className = 'nk-sel-opt-tx';
    const lbl = document.createElement('span');
    lbl.className = 'nk-sel-opt-lbl';
    lbl.textContent = opt.textContent || '';
    tx.appendChild(lbl);
    el.appendChild(tx);
    el.appendChild(makePathIcon('nk-sel-check', '2.2', 'M5 12l5 5l10 -10'));

    el.addEventListener('pointermove', () => {
      if (isDisabled) return;
      const idx = optionEls.indexOf(el);
      if (idx !== activeIndex) setActive(idx, false);
    });

    el.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (isDisabled) return;
      commitValue(opt.value);
    });

    optionEls.push(el);
    menu.appendChild(el);
  }

  const children = select.children;
  if (children.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'nk-sel-empty';
    empty.textContent = 'No options available';
    menu.appendChild(empty);
  } else {
    for (let i = 0; i < children.length; i += 1) {
      const child = children[i];
      if (!child) continue;
      if (child.tagName === 'OPTGROUP') {
        const grp = child as HTMLOptGroupElement;
        const grpEl = document.createElement('div');
        grpEl.className = 'nk-sel-group';
        grpEl.setAttribute('role', 'presentation');
        grpEl.textContent = grp.label || '';
        menu.appendChild(grpEl);
        for (let j = 0; j < grp.children.length; j += 1) {
          const opt = grp.children[j];
          if (opt && opt.tagName === 'OPTION') appendOption(opt as HTMLOptionElement, grp.disabled);
        }
      } else if (child.tagName === 'OPTION') {
        appendOption(child as HTMLOptionElement, false);
      }
    }
  }

  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (menu.hidden) openMenu('selected');
    else closeMenu(true);
  });

  btn.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') {
      ev.preventDefault();
      openMenu(ev.altKey ? 'selected' : 'first');
    } else if (ev.key === 'ArrowUp') {
      ev.preventDefault();
      openMenu('last');
    } else if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      openMenu('selected');
    } else if (ev.key === 'Home') {
      ev.preventDefault();
      openMenu('first');
    } else if (ev.key === 'End') {
      ev.preventDefault();
      openMenu('last');
    }
  });

  menu.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      closeMenu(true);
    } else if (ev.key === 'ArrowDown') {
      ev.preventDefault();
      moveActive(1);
    } else if (ev.key === 'ArrowUp') {
      ev.preventDefault();
      moveActive(-1);
    } else if (ev.key === 'Home') {
      ev.preventDefault();
      const first = enabledIndices()[0];
      if (first !== undefined) setActive(first, true);
    } else if (ev.key === 'End') {
      ev.preventDefault();
      const enabled = enabledIndices();
      const last = enabled[enabled.length - 1];
      if (last !== undefined) setActive(last, true);
    } else if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      const activeEl = activeIndex >= 0 ? optionEls[activeIndex] : undefined;
      const val = activeEl?.dataset.value;
      if (val !== undefined) commitValue(val);
    } else if (ev.key === 'Tab') {
      closeMenu(false);
    } else if (!ev.ctrlKey && !ev.metaKey && !ev.altKey) {
      jumpTypeAhead(ev.key);
    }
  });

  select.addEventListener('change', () => {
    syncOptionsSelected();
  });

  select.addEventListener('focus', () => {
    btn.focus();
  });

  // Insert wrapper around native <select>, keeping id/name/value/listeners untouched.
  parent.insertBefore(wrap, select);
  select.classList.add('nk-sel-native');
  select.tabIndex = -1;
  select.setAttribute('aria-hidden', 'true');
  select.dataset.nkEnhanced = '1';

  wrap.appendChild(btn);
  wrap.appendChild(menu);
  wrap.appendChild(select);

  syncOptionsSelected();
  return wrap;
}

export function enhanceCustomSelects(
  root: ParentNode,
  selector = 'select',
  optsOrFn: CustomSelectOptions | ((select: HTMLSelectElement) => CustomSelectOptions) = {},
): number {
  const nodes = root.querySelectorAll(selector);
  let count = 0;
  for (let i = 0; i < nodes.length; i += 1) {
    const node = nodes[i];
    if (!node || node.tagName !== 'SELECT') continue;
    const sel = node as HTMLSelectElement;
    const opts = typeof optsOrFn === 'function' ? optsOrFn(sel) : optsOrFn;
    if (enhanceCustomSelect(sel, opts)) count += 1;
  }
  return count;
}
