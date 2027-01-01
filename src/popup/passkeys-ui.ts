// Pure rendering & state helpers for opt-in WebAuthn Passkeys popup UI.
// Zero DOM access, zero inline styles, zero private-key handling, strict HTML escaping.

import type { BgPendingPasskeyPrompt } from '../types/messages.js';

export function escapePasskeyText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function extractHostFromPageUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const host = u.hostname.trim().toLowerCase();
    return host.length > 0 ? host : null;
  } catch {
    return null;
  }
}

export function normalizeExcludedSites(raw: readonly string[] | undefined): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const clean = item.trim().toLowerCase();
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  out.sort((a, b) => a.localeCompare(b));
  return out;
}

export function updateExcludedSiteList(
  current: readonly string[],
  host: string,
  exclude: boolean,
): string[] {
  const clean = host.trim().toLowerCase();
  const base = normalizeExcludedSites(current);
  if (!clean) return base;
  if (!exclude) return base.filter((site) => site !== clean);
  if (base.includes(clean)) return base;
  return normalizeExcludedSites([...base, clean]);
}

export function renderPasskeySettingsHtml(opts: {
  enabled: boolean;
  excludedSites: readonly string[];
  currentHost: string | null;
  busy: boolean;
  error: string;
}): string {
  const disabledAttr = opts.busy ? ' disabled' : '';
  const excluded = normalizeExcludedSites(opts.excludedSites);
  const currentHost = opts.currentHost ? opts.currentHost.trim().toLowerCase() : null;
  const currentExcluded = Boolean(currentHost && excluded.includes(currentHost));

  const errHtml = opts.error
    ? `<p class="fine pk-err" role="alert">${escapePasskeyText(opts.error)}</p>`
    : '';

  const excludeCurrentHtml =
    currentHost && !currentExcluded
      ? `<div class="opt pk-row">
          <span class="g trunc">Exclude current site<small>${escapePasskeyText(currentHost)}</small></span>
          <button type="button" class="btn bare" data-act="excludePasskeySite" data-x="${escapePasskeyText(currentHost)}"${disabledAttr}>Exclude</button>
        </div>`
      : '';

  const listHtml =
    excluded.length > 0
      ? `<p class="fine pk-list-lbl">Excluded sites</p>` +
        excluded
          .map((site) => {
            const safeSite = escapePasskeyText(site);
            return `<div class="opt pk-row">
              <span class="g trunc">${safeSite}</span>
              <button type="button" class="btn bare" data-act="removePasskeyExcluded" data-x="${safeSite}"${disabledAttr}>Remove</button>
            </div>`;
          })
          .join('')
      : '';

  return `<label class="opt pk-toggle-row">
    <span class="g">Passkeys (WebAuthn)<small>Off by default. Falls back to device or browser passkeys when locked or declined.</small></span>
    <input type="checkbox" class="sw" id="passkeys-enabled"${opts.enabled ? ' checked' : ''}${disabledAttr}>
  </label>${errHtml}${opts.enabled ? `${excludeCurrentHtml}${listHtml}` : listHtml}`;
}

export interface PasskeyTargetLoginOption {
  id: string;
  name: string;
  username: string;
}

export function renderPasskeyPromptBannerHtml(opts: {
  prompt: BgPendingPasskeyPrompt | null;
  selectedCredentialId: string | null;
  selectedTargetCipherId: string;
  targetLogins: readonly PasskeyTargetLoginOption[];
  busy: boolean;
  error: string;
}): string {
  const p = opts.prompt;
  if (!p) return '';
  const disabledAttr = opts.busy ? ' disabled' : '';
  const safeRpId = escapePasskeyText(p.rpId);
  const safeOrigin = escapePasskeyText(p.origin);
  const errHtml = opts.error
    ? `<p class="fine pk-err" role="alert">${escapePasskeyText(opts.error)}</p>`
    : '';

  if (p.op === 'create') {
    const userLabel = p.userName ? escapePasskeyText(p.userName) : '';
    const rpNameLabel = p.rpName && p.rpName !== p.rpId ? escapePasskeyText(p.rpName) : '';
    const targetSelectHtml =
      opts.targetLogins.length > 0
        ? `<label class="pk-field">
            <span class="pk-field-lbl">Save to login</span>
            <select class="pk-sel" id="pk-target-cipher"${disabledAttr}>
              <option value=""${opts.selectedTargetCipherId === '' ? ' selected' : ''}>Create new login</option>
              ${opts.targetLogins
                .map((item) => {
                  const safeId = escapePasskeyText(item.id);
                  const display = item.username
                    ? `${item.name} (${item.username})`
                    : item.name;
                  return `<option value="${safeId}"${opts.selectedTargetCipherId === item.id ? ' selected' : ''}>${escapePasskeyText(display)}</option>`;
                })
                .join('')}
            </select>
          </label>`
        : '';

    return `<section class="pk-prompt" role="dialog" aria-label="Save passkey request">
      <div class="pk-prompt-hd">
        <b>Save passkey?</b>
        <span class="pk-rp trunc">${safeRpId}</span>
      </div>
      <div class="pk-meta">
        ${rpNameLabel ? `<div class="pk-meta-line"><span class="pk-k">Site</span><span class="trunc">${rpNameLabel}</span></div>` : ''}
        <div class="pk-meta-line"><span class="pk-k">Origin</span><span class="pk-origin">${safeOrigin}</span></div>
        ${userLabel ? `<div class="pk-meta-line"><span class="pk-k">Account</span><span class="trunc">${userLabel}</span></div>` : ''}
      </div>
      ${targetSelectHtml}
      ${errHtml}
      <div class="pk-acts">
        <button type="button" class="btn solid pk-btn" data-act="resolvePasskey" data-x="approve"${disabledAttr}>Save passkey</button>
        <button type="button" class="btn quiet pk-btn" data-act="resolvePasskey" data-x="native"${disabledAttr}>Use device passkey</button>
        <button type="button" class="btn quiet pk-btn" data-act="resolvePasskey" data-x="cancel"${disabledAttr}>Cancel</button>
      </div>
    </section>`;
  }

  const candidates = p.candidates ?? [];
  const activeCredId =
    opts.selectedCredentialId && candidates.some((c) => c.summary.credentialId === opts.selectedCredentialId)
      ? opts.selectedCredentialId
      : (candidates[0]?.summary.credentialId ?? null);

  const listHtml = candidates
    .map((c, idx) => {
      const credId = c.summary.credentialId;
      const safeCredId = escapePasskeyText(credId);
      const checked = credId === activeCredId;
      const title = escapePasskeyText(c.name || c.summary.rpName || c.summary.rpId);
      const subText = c.summary.userName || c.summary.userDisplayName || c.summary.rpId;
      const safeSub = escapePasskeyText(subText);
      return `<label class="pk-cand${checked ? ' on' : ''}">
        <input type="radio" name="pk-cand" value="${safeCredId}" id="pk-cand-${idx}"${checked ? ' checked' : ''}${disabledAttr}>
        <span class="pk-cand-tx">
          <b class="trunc">${title}</b>
          <small class="trunc">${safeSub}</small>
        </span>
      </label>`;
    })
    .join('');

  return `<section class="pk-prompt" role="dialog" aria-label="Choose passkey request">
    <div class="pk-prompt-hd">
      <b>Sign in with a passkey</b>
      <span class="pk-rp trunc">${safeRpId}</span>
    </div>
    <div class="pk-meta">
      <div class="pk-meta-line"><span class="pk-k">Origin</span><span class="pk-origin">${safeOrigin}</span></div>
    </div>
    <div class="pk-cand-list" role="radiogroup" aria-label="Matching passkeys">${listHtml}</div>
    ${errHtml}
    <div class="pk-acts">
      <button type="button" class="btn solid pk-btn" data-act="resolvePasskey" data-x="approve"${activeCredId ? disabledAttr : ' disabled'}>Use passkey</button>
      <button type="button" class="btn quiet pk-btn" data-act="resolvePasskey" data-x="native"${disabledAttr}>Use device passkey</button>
      <button type="button" class="btn quiet pk-btn" data-act="resolvePasskey" data-x="cancel"${disabledAttr}>Cancel</button>
    </div>
  </section>`;
}
