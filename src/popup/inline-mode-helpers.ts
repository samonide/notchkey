// Pure rendering & state helpers for v3.1 default and per-site inline autofill modes.
// Zero DOM access, zero inline styles, strict HTML escaping.

import type {
  BgInlineStateSnapshot,
  InlineOpenMode,
  InlineSiteMode,
} from '../types/inline.js';

export function escapeInlineText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function normalizeInlineOpenMode(raw: unknown): InlineOpenMode {
  return raw === 'icon' ? 'icon' : 'auto';
}

export function normalizeInlineSiteMode(raw: unknown): InlineSiteMode {
  if (raw === 'icon') return 'icon';
  if (raw === 'off') return 'off';
  return 'auto';
}

export function isHttpPageUrl(raw: string | null | undefined): boolean {
  if (!raw) return false;
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

export function effectiveInlineSiteMode(
  state: Pick<BgInlineStateSnapshot, 'openMode' | 'siteMode' | 'paused'> | null | undefined,
): InlineSiteMode {
  if (!state) return 'auto';
  if (state.paused) return 'off';
  if (state.siteMode === 'auto' || state.siteMode === 'icon' || state.siteMode === 'off') {
    return state.siteMode;
  }
  return normalizeInlineOpenMode(state.openMode);
}

export interface SiteModeOverrideEntry {
  site: string;
  mode: InlineSiteMode;
}

/**
 * Lists active per-site mode overrides that differ from the current global default.
 * Merges legacy pausedList entries as 'off' so every override appears in one list.
 */
export function visibleSiteModeOverrides(
  siteModes: Record<string, InlineSiteMode> | undefined,
  defaultOpenMode: InlineOpenMode,
  pausedList: readonly string[] = [],
): SiteModeOverrideEntry[] {
  const bySite = new Map<string, InlineSiteMode>();
  if (siteModes) {
    for (const [site, rawMode] of Object.entries(siteModes)) {
      const clean = site.trim().toLowerCase();
      if (!clean) continue;
      bySite.set(clean, normalizeInlineSiteMode(rawMode));
    }
  }
  for (const rawSite of pausedList) {
    const clean = rawSite.trim().toLowerCase();
    if (!clean) continue;
    bySite.set(clean, 'off');
  }
  const out: SiteModeOverrideEntry[] = [];
  for (const [site, mode] of bySite.entries()) {
    if (mode === defaultOpenMode) continue;
    out.push({ site, mode });
  }
  out.sort((a, b) => a.site.localeCompare(b.site));
  return out;
}

export function renderInlineOpenModeHtml(openMode: InlineOpenMode, busy: boolean): string {
  const disabledAttr = busy ? ' disabled' : '';
  const autoOn = openMode === 'auto';
  const iconOn = openMode === 'icon';
  return `<div class="opt inline-mode-opt">
    <span class="g">Inline menu trigger<small>Default for matching login fields</small></span>
    <div class="inline-seg" role="group" aria-label="Default inline menu trigger">
      <button type="button" class="inline-seg-btn${autoOn ? ' on' : ''}" data-act="setInlineOpenMode" data-x="auto" aria-pressed="${autoOn ? 'true' : 'false'}"${disabledAttr}>Open on click/Tab</button>
      <button type="button" class="inline-seg-btn${iconOn ? ' on' : ''}" data-act="setInlineOpenMode" data-x="icon" aria-pressed="${iconOn ? 'true' : 'false'}"${disabledAttr}>Icon click only</button>
    </div>
  </div>`;
}

export function renderInlineCurrentSiteModeHtml(
  siteKey: string | null | undefined,
  siteMode: InlineSiteMode,
  busy: boolean,
): string {
  if (!siteKey) return '';
  const disabledAttr = busy ? ' disabled' : '';
  const safeSite = escapeInlineText(siteKey);
  const btn = (mode: InlineSiteMode, label: string) => {
    const active = siteMode === mode;
    return `<button type="button" class="inline-seg-btn${active ? ' on' : ''}" data-act="setCurrentInlineSiteMode" data-x="${mode}" aria-pressed="${active ? 'true' : 'false'}"${disabledAttr}>${label}</button>`;
  };
  return `<div class="opt inline-mode-opt" id="inline-site-mode-row">
    <span class="g trunc">This site<small>${safeSite}</small></span>
    <div class="inline-seg inline-seg-3" role="group" aria-label="Inline autofill mode for ${safeSite}">
      ${btn('auto', 'Auto')}${btn('icon', 'Icon')}${btn('off', 'Off')}
    </div>
  </div>`;
}

export function renderInlineSiteOverridesHtml(
  overrides: readonly SiteModeOverrideEntry[],
  busy: boolean,
): string {
  if (overrides.length === 0) return '';
  const disabledAttr = busy ? ' disabled' : '';
  const rows = overrides
    .map(({ site, mode }) => {
      const safeSite = escapeInlineText(site);
      return `<div class="opt inline-ov-row">
        <span class="g trunc">${safeSite}</span>
        <div class="inline-ov-acts">
          <select class="inline-mode-sel" data-inline-site-mode="${safeSite}" aria-label="Inline mode for ${safeSite}"${disabledAttr}>
            <option value="auto"${mode === 'auto' ? ' selected' : ''}>Auto</option>
            <option value="icon"${mode === 'icon' ? ' selected' : ''}>Icon</option>
            <option value="off"${mode === 'off' ? ' selected' : ''}>Off</option>
          </select>
          <button type="button" class="btn bare" data-act="clearInlineSiteMode" data-x="${safeSite}"${disabledAttr}>Remove</button>
        </div>
      </div>`;
    })
    .join('');
  return `<p class="fine inline-ov-label">Site inline mode overrides</p>${rows}`;
}

export function renderHomeInlineSiteBarHtml(opts: {
  enabled: boolean;
  pageUrl: string | null | undefined;
  siteKey: string | null | undefined;
  siteMode: InlineSiteMode;
  openMode?: InlineOpenMode;
  busy: boolean;
}): string {
  const defaultMode = normalizeInlineOpenMode(opts.openMode);
  if (!opts.enabled || !isHttpPageUrl(opts.pageUrl) || !opts.siteKey) return '';
  if (opts.siteMode === defaultMode) return '';
  const disabledAttr = opts.busy ? ' disabled' : '';
  const safeSite = escapeInlineText(opts.siteKey);
  const modeLabel =
    opts.siteMode === 'off' ? 'Off' : opts.siteMode === 'icon' ? 'Icon only' : 'Auto';
  return `<div class="inline-site-bar" role="group" aria-label="Inline autofill override for ${safeSite}">
    <button type="button" class="inline-site-pill trunc" data-act="openInlineSettings" aria-label="Inline: ${modeLabel} on ${safeSite}. Open inline settings."${disabledAttr}>Inline: ${modeLabel}</button>
    <button type="button" class="inline-plate-btn" data-act="setHomeInlineMode" data-x="${defaultMode}" aria-label="Reset inline autofill on ${safeSite} to default"${disabledAttr}>Reset</button>
  </div>`;
}
