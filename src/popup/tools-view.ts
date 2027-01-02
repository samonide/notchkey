/**
 * Pure DOM-builder views for v3 Tools & Settings panels (Health, Aliases,
 * Import/Export, Hygiene, Local Custom Icons).
 *
 * Security invariants:
 * - Zero `innerHTML` usage: every node is built via `createElement` / `textContent`.
 * - Zero inline `style=` attributes: all styling comes from `home.css` anchor tokens.
 * - Canonical raster data URL check before assigning `<img src>` (PNG/JPEG/WebP only).
 * - HIBP breach check, external alias API, and plaintext CSV export are strictly opt-in.
 * - `resetToolsState` wipes sensitive inputs and cached tool data on lock / sign-out.
 */

import type { AliasProvider } from '../background/alias.js';
import type { HibpCheckSummary, LocalHealthAuditResult } from '../background/health-controller.js';
import type { IconQuotaStatus } from '../background/icons.js';
import type { ImportCommitResult, ImportPreviewSummary } from '../background/import-export.js';
import type { DuplicateLoginGroup, LoginAuthKind, MergePreviewResult } from '../core/hygiene.js';
import type { ImportFormat } from '../core/import-parsers.js';
import type { LocalIconRecord } from '../core/custom-icons.js';
import type { VaultItemSummary } from '../types/vault.js';

export type ToolsTab = 'health' | 'alias' | 'impexp' | 'hygiene' | 'icons';
export type HealthFilter = 'weak' | 'reused' | 'old' | 'noTotp';
export type AliasMode = 'plus' | 'catchAll' | 'words';
export type ExportFormat = 'json-enc' | 'csv';

export const SAFE_ICON_DATA_URL_RE =
  /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;

export const TOOLS_TABS: readonly { id: ToolsTab; label: string; desc: string }[] = [
  { id: 'health', label: 'Vault Health', desc: 'Weak, reused, old, missing 2FA & opt-in HIBP' },
  { id: 'alias', label: 'Email Aliases', desc: 'Local plus/catch-all/word aliases & opt-in API' },
  { id: 'impexp', label: 'Import / Export', desc: 'Encrypted JSON export & validated import preview' },
  { id: 'hygiene', label: 'Vault Hygiene', desc: 'Duplicates, safe merge, archive & SSO badges' },
  { id: 'icons', label: 'Custom Icons', desc: 'Local PNG/JPEG/WebP icon picker per item' },
];

export interface ToolsState {
  tab: ToolsTab;
  locked: boolean;
  busy: boolean;
  error: string;
  notice: string;
  noticeKind: 'info' | 'good' | 'bad';

  // 1. Health
  healthFilter: HealthFilter;
  healthAudit: LocalHealthAuditResult | null;
  hibpOptIn: boolean;
  hibpSummary: HibpCheckSummary | null;

  // 2. Aliases
  aliasMode: AliasMode;
  aliasBaseEmail: string;
  aliasLabel: string;
  aliasDomain: string;
  aliasPrefix: string;
  aliasWords: number;
  aliasValue: string;
  aliasApiOptIn: boolean;
  aliasProvider: AliasProvider;
  aliasApiKeyInput: string;
  aliasNote: string;
  aliasProvidersConfigured: Record<AliasProvider, boolean>;

  // 3. Import / Export
  exportFormat: ExportFormat;
  exportPassphrase: string;
  exportRepromptOpen: boolean;
  exportMasterPassword: string;
  csvAck: boolean;
  importFormat: ImportFormat;
  importFileName: string;
  importRaw: string;
  importPreview: ImportPreviewSummary | null;
  importIncludeDuplicates: boolean;
  importResult: ImportCommitResult | null;

  // 4. Hygiene
  dupGroups: DuplicateLoginGroup[];
  mergeKeepId: string;
  mergeRemoveIds: string[];
  mergePreview: MergePreviewResult | null;
  archivedIds: string[];
  showArchivedOnly: boolean;
  authKinds: Record<string, LoginAuthKind>;

  // 5. Local Custom Icons
  iconItemId: string;
  iconRecord: LocalIconRecord | null;
  iconQuota: IconQuotaStatus | null;
}

export function createToolsState(defaultEmail = ''): ToolsState {
  return {
    tab: 'health',
    locked: false,
    busy: false,
    error: '',
    notice: '',
    noticeKind: 'info',

    healthFilter: 'weak',
    healthAudit: null,
    hibpOptIn: false,
    hibpSummary: null,

    aliasMode: 'plus',
    aliasBaseEmail: defaultEmail,
    aliasLabel: '',
    aliasDomain: '',
    aliasPrefix: '',
    aliasWords: 2,
    aliasValue: '',
    aliasApiOptIn: false,
    aliasProvider: 'simplelogin',
    aliasApiKeyInput: '',
    aliasNote: '',
    aliasProvidersConfigured: { simplelogin: false, addyio: false, relay: false },

    exportFormat: 'json-enc',
    exportPassphrase: '',
    exportRepromptOpen: false,
    exportMasterPassword: '',
    csvAck: false,
    importFormat: 'bitwarden-json',
    importFileName: '',
    importRaw: '',
    importPreview: null,
    importIncludeDuplicates: false,
    importResult: null,

    dupGroups: [],
    mergeKeepId: '',
    mergeRemoveIds: [],
    mergePreview: null,
    archivedIds: [],
    showArchivedOnly: false,
    authKinds: {},

    iconItemId: '',
    iconRecord: null,
    iconQuota: null,
  };
}

/** Wipe all sensitive inputs and cached tool outputs on lock / sign-out. */
export function resetToolsState(state: ToolsState): void {
  state.locked = false;
  state.busy = false;
  state.error = '';
  state.notice = '';
  state.noticeKind = 'info';

  state.healthAudit = null;
  state.hibpOptIn = false;
  state.hibpSummary = null;

  state.aliasValue = '';
  state.aliasApiOptIn = false;
  state.aliasApiKeyInput = '';
  state.aliasNote = '';
  state.aliasProvidersConfigured = { simplelogin: false, addyio: false, relay: false };

  state.exportPassphrase = '';
  state.exportRepromptOpen = false;
  state.exportMasterPassword = '';
  state.csvAck = false;
  state.importFileName = '';
  state.importRaw = '';
  state.importPreview = null;
  state.importIncludeDuplicates = false;
  state.importResult = null;

  state.dupGroups = [];
  state.mergeKeepId = '';
  state.mergeRemoveIds = [];
  state.mergePreview = null;
  state.archivedIds = [];
  state.showArchivedOnly = false;
  state.authKinds = {};

  state.iconRecord = null;
  state.iconQuota = null;
}

export function isSafeRasterDataUrl(url: unknown): url is string {
  return typeof url === 'string' && SAFE_ICON_DATA_URL_RE.test(url);
}

export function computeHealthScore(audit: LocalHealthAuditResult | null): number {
  if (!audit) return 0;
  const { scannedCount, weakCount, reusedItemCount, oldCount, noTotpCount } = audit.summary;
  if (scannedCount <= 0) return 100;
  const penalty =
    weakCount * 15 + reusedItemCount * 12 + oldCount * 6 + noTotpCount * 3;
  const normalized = Math.round((penalty / scannedCount) * 2.5);
  return Math.max(0, Math.min(100, 100 - normalized));
}

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  return kb < 10 ? `${kb.toFixed(1)} KB` : `${Math.round(kb)} KB`;
}

export function isToolsTab(val: string | undefined): val is ToolsTab {
  return (
    val === 'health' ||
    val === 'alias' ||
    val === 'impexp' ||
    val === 'hygiene' ||
    val === 'icons'
  );
}

/** Compact Settings entry card linking to the 5 v3 Tools panels (static markup only). */
export function renderToolsSettingsEntry(): string {
  const rows = TOOLS_TABS.map(
    (t) =>
      `<button type="button" class="tools-menu-row" data-act="openTools" data-x="${t.id}"><span class="tools-menu-tx">${t.label}<small>${t.desc}</small></span><span class="tools-menu-go" aria-hidden="true">Open</span></button>`,
  ).join('');
  return `<div class="v3-card" aria-label="Vault tools"><h3>Vault tools</h3><div class="tools-menu-list">${rows}</div></div>`;
}

export interface ToolsActions {
  onBack(): void;
  onSelectTab(tab: ToolsTab): void;
  onChange(): void;

  // Health
  onRunHealthAudit(): void;
  onSelectHealthFilter(filter: HealthFilter): void;
  onOpenHealthItem(itemId: string): void;
  onToggleHibpOptIn(checked: boolean): void;
  onRunHibpCheck(): void;

  // Aliases
  onSelectAliasMode(mode: AliasMode): void;
  onGenerateLocalAlias(): void;
  onCopyAlias(): void;
  onToggleAliasApiOptIn(checked: boolean): void;
  onSelectAliasProvider(provider: AliasProvider): void;
  onSaveAliasApiKey(): void;
  onRemoveAliasApiKey(): void;
  onCreateProviderAlias(): void;

  // Import / Export
  onSelectExportFormat(fmt: ExportFormat): void;
  onToggleCsvAck(checked: boolean): void;
  onExportEncryptedJson(): void;
  onExportPlaintextCsv(): void;
  onSelectImportFile(file: File | null): void;
  onPreviewImport(): void;
  onCommitImport(): void;

  // Hygiene
  onScanDuplicates(): void;
  onPreviewMerge(keepId: string, removeIds: string[]): void;
  onExecuteMerge(): void;
  onCancelMerge(): void;
  onToggleShowArchived(checked: boolean): void;
  onSetArchived(itemId: string, archived: boolean): void;

  // Custom Icons
  onSelectIconItem(itemId: string): void;
  onUploadIconFile(file: File | null): void;
  onRemoveIcon(): void;
  onPruneOrphanIcons(): void;
}

export interface ToolsRenderContext {
  doc: Document;
  state: ToolsState;
  items: readonly VaultItemSummary[];
  actions: ToolsActions;
}

type ElTag = keyof HTMLElementTagNameMap;

function el<K extends ElTag>(
  doc: Document,
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function btn(
  doc: Document,
  label: string,
  className: string,
  onClick: () => void,
  disabled = false,
): HTMLButtonElement {
  const b = el(doc, 'button', className, label);
  b.type = 'button';
  b.disabled = disabled;
  b.addEventListener('click', onClick);
  return b;
}

function itemNameMap(items: readonly VaultItemSummary[]): Map<string, VaultItemSummary> {
  const m = new Map<string, VaultItemSummary>();
  for (const it of items) m.set(it.id, it);
  return m;
}

function renderStatusBox(doc: Document, state: ToolsState): HTMLElement | null {
  if (state.error) {
    const box = el(doc, 'div', 'tools-msg bad', state.error);
    box.setAttribute('role', 'alert');
    return box;
  }
  if (state.notice) {
    const cls =
      state.noticeKind === 'bad'
        ? 'tools-msg bad'
        : state.noticeKind === 'good'
          ? 'tools-msg good'
          : 'tools-msg';
    const box = el(doc, 'div', cls, state.notice);
    box.setAttribute('role', state.noticeKind === 'bad' ? 'alert' : 'status');
    return box;
  }
  return null;
}

function renderLockedCard(doc: Document): HTMLElement {
  const card = el(doc, 'div', 'v3-card bad');
  card.setAttribute('role', 'alert');
  card.appendChild(el(doc, 'h3', undefined, 'Vault is locked'));
  card.appendChild(
    el(doc, 'p', undefined, 'Unlock your vault to use Vault Health, Aliases, Import/Export, Hygiene, or Custom Icons.'),
  );
  return card;
}

function weakReasonText(reasons: readonly string[]): string {
  const labels: Record<string, string> = {
    too_short: 'too short',
    low_diversity: 'low variety',
    repeated_chars: 'repeated chars',
    sequential: 'sequential pattern',
    common_pattern: 'common word',
    matches_username: 'matches username',
    matches_domain: 'matches site',
  };
  return reasons.map((r) => labels[r] ?? r).join(', ');
}

function renderHealthPanel(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const byId = itemNameMap(items);
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const summaryCard = el(doc, 'div', 'v3-card');
  const scoreRow = el(doc, 'div', 'health-score-row');
  scoreRow.appendChild(el(doc, 'h3', undefined, 'Health score'));
  scoreRow.appendChild(
    el(
      doc,
      'span',
      'health-score',
      state.healthAudit ? `${computeHealthScore(state.healthAudit)}/100` : '--',
    ),
  );
  summaryCard.appendChild(scoreRow);
  summaryCard.appendChild(
    el(
      doc,
      'p',
      undefined,
      state.healthAudit
        ? `Scanned ${state.healthAudit.summary.scannedCount} personal logins locally. Passwords never leave this device.`
        : 'Run a local check to spot weak, reused, old, or unprotected logins.',
    ),
  );
  summaryCard.appendChild(
    btn(
      doc,
      state.busy ? 'Scanning…' : 'Run local check',
      'btn solid tools-btn-wide',
      () => actions.onRunHealthAudit(),
      state.busy,
    ),
  );
  pad.appendChild(summaryCard);

  if (state.healthAudit) {
    const { summary, findings } = state.healthAudit;
    const tabList = el(doc, 'div', 'health-tabs');
    tabList.setAttribute('role', 'tablist');
    const defs: Array<{ id: HealthFilter; label: string; count: number }> = [
      { id: 'weak', label: 'Weak', count: summary.weakCount },
      { id: 'reused', label: 'Reused', count: summary.reusedItemCount },
      { id: 'old', label: 'Old', count: summary.oldCount },
      { id: 'noTotp', label: 'No 2FA', count: summary.noTotpCount },
    ];
    for (const d of defs) {
      const tb = el(doc, 'button', 'health-tab');
      tb.type = 'button';
      tb.setAttribute('role', 'tab');
      tb.setAttribute('aria-selected', String(state.healthFilter === d.id));
      tb.appendChild(el(doc, 'b', undefined, String(d.count)));
      tb.appendChild(el(doc, 'small', undefined, d.label));
      tb.addEventListener('click', () => actions.onSelectHealthFilter(d.id));
      tabList.appendChild(tb);
    }
    pad.appendChild(tabList);

    const filtered = findings.filter((f) => {
      if (state.healthFilter === 'weak') return f.weakReasons.length > 0;
      if (state.healthFilter === 'reused') return f.reused;
      if (state.healthFilter === 'old') return f.old;
      return f.noTotp;
    });

    const list = el(doc, 'div', 'tools-list');
    if (filtered.length === 0) {
      list.appendChild(el(doc, 'p', 'tools-fine', 'No logins flagged in this category.'));
    } else {
      for (const f of filtered) {
        const it = byId.get(f.id);
        const row = el(doc, 'div', 'tools-item');
        const tx = el(doc, 'div', 'tools-item-tx');
        tx.appendChild(el(doc, 'span', 'tools-item-nm', it?.name || f.id));
        const note =
          state.healthFilter === 'weak'
            ? weakReasonText(f.weakReasons)
            : state.healthFilter === 'reused'
              ? 'Password reused on another login'
              : state.healthFilter === 'old'
                ? 'Unchanged for over a year'
                : 'No 2FA secret saved';
        tx.appendChild(el(doc, 'span', 'tools-item-sub', note));
        row.appendChild(tx);
        const badgeCls =
          state.healthFilter === 'weak'
            ? 'pill-badge bad'
            : state.healthFilter === 'reused'
              ? 'pill-badge warn'
              : 'pill-badge';
        const badgeLabel =
          state.healthFilter === 'weak'
            ? 'Weak'
            : state.healthFilter === 'reused'
              ? 'Reused'
              : state.healthFilter === 'old'
                ? 'Old'
                : 'No 2FA';
        row.appendChild(el(doc, 'span', badgeCls, badgeLabel));
        const openBtn = btn(
          doc,
          'Open',
          'btn quiet tools-item-open',
          () => actions.onOpenHealthItem(f.id),
          !it,
        );
        openBtn.setAttribute('aria-label', `Open ${it?.name || f.id}`);
        openBtn.setAttribute('data-health-open-id', f.id);
        row.appendChild(openBtn);
        list.appendChild(row);
      }
    }
    pad.appendChild(list);
  }

  // Opt-in HIBP k-anonymity card
  const hibpCard = el(doc, 'div', 'v3-card warn');
  hibpCard.appendChild(el(doc, 'h3', undefined, 'Breach check (HIBP k-anonymity)'));
  hibpCard.appendChild(
    el(
      doc,
      'p',
      undefined,
      'Off by default. Sends only the first 5 characters of each password SHA-1 hash. Full passwords never leave your device.',
    ),
  );
  const optRow = el(doc, 'div', 'tools-opt');
  const lbl = el(doc, 'label', undefined, 'Allow HIBP prefix lookup');
  lbl.setAttribute('for', 'tools-hibp-optin');
  const sw = el(doc, 'input', 'sw');
  sw.type = 'checkbox';
  sw.id = 'tools-hibp-optin';
  sw.checked = state.hibpOptIn;
  sw.addEventListener('change', () => actions.onToggleHibpOptIn(sw.checked));
  optRow.appendChild(lbl);
  optRow.appendChild(sw);
  hibpCard.appendChild(optRow);

  const hibpBtn = btn(
    doc,
    state.busy ? 'Checking…' : 'Run breach check',
    'btn solid tools-btn-wide',
    () => actions.onRunHibpCheck(),
    state.busy || !state.hibpOptIn,
  );
  hibpBtn.id = 'tools-hibp-run';
  hibpCard.appendChild(hibpBtn);

  if (state.hibpSummary) {
    const hs = state.hibpSummary;
    const msg =
      hs.breachedItemIds.length === 0
        ? `Checked ${hs.checkedCount} logins: 0 breached.`
        : `Checked ${hs.checkedCount} logins: ${hs.breachedItemIds.length} found in breaches.`;
    hibpCard.appendChild(
      el(doc, 'p', hs.breachedItemIds.length > 0 ? 'tools-msg bad' : 'tools-msg good', msg),
    );
    if (hs.breachedItemIds.length > 0) {
      const bList = el(doc, 'div', 'tools-list');
      for (const id of hs.breachedItemIds) {
        const it = byId.get(id);
        const row = el(doc, 'div', 'tools-item');
        const tx = el(doc, 'div', 'tools-item-tx');
        tx.appendChild(el(doc, 'span', 'tools-item-nm', it?.name || id));
        const count = hs.breachedCounts[id] ?? 0;
        tx.appendChild(el(doc, 'span', 'tools-item-sub', `Seen ${count} times`));
        row.appendChild(tx);
        row.appendChild(el(doc, 'span', 'pill-badge bad', 'Breached'));
        bList.appendChild(row);
      }
      hibpCard.appendChild(bList);
    }
  }
  pad.appendChild(hibpCard);

  return pad;
}

function renderAliasPanel(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const seg = el(doc, 'div', 'seg');
  seg.setAttribute('role', 'radiogroup');
  seg.setAttribute('aria-label', 'Local alias style');
  const modes: Array<{ id: AliasMode; label: string }> = [
    { id: 'plus', label: 'Plus (+)' },
    { id: 'catchAll', label: 'Catch-all' },
    { id: 'words', label: 'Words' },
  ];
  for (const m of modes) {
    const rb = el(doc, 'button', undefined, m.label);
    rb.type = 'button';
    rb.setAttribute('role', 'radio');
    rb.setAttribute('aria-checked', String(state.aliasMode === m.id));
    rb.addEventListener('click', () => actions.onSelectAliasMode(m.id));
    seg.appendChild(rb);
  }
  pad.appendChild(seg);
  pad.appendChild(
    el(doc, 'p', 'tools-fine', 'Generated locally from your address or domain with zero network calls.'),
  );

  const localCard = el(doc, 'div', 'v3-card');
  if (state.aliasMode === 'plus') {
    const f1 = el(doc, 'div', 'tools-fld');
    const l1 = el(doc, 'label', undefined, 'Base email');
    l1.setAttribute('for', 'tools-alias-base');
    const i1 = el(doc, 'input', 'tools-inp');
    i1.id = 'tools-alias-base';
    i1.type = 'email';
    i1.placeholder = 'you@example.test';
    i1.value = state.aliasBaseEmail;
    i1.addEventListener('input', () => {
      state.aliasBaseEmail = i1.value;
      actions.onChange();
    });
    f1.appendChild(l1);
    f1.appendChild(i1);
    localCard.appendChild(f1);

    const f2 = el(doc, 'div', 'tools-fld');
    const l2 = el(doc, 'label', undefined, 'Label (optional)');
    l2.setAttribute('for', 'tools-alias-label');
    const i2 = el(doc, 'input', 'tools-inp');
    i2.id = 'tools-alias-label';
    i2.type = 'text';
    i2.placeholder = 'shop';
    i2.value = state.aliasLabel;
    i2.addEventListener('input', () => {
      state.aliasLabel = i2.value;
      actions.onChange();
    });
    f2.appendChild(l2);
    f2.appendChild(i2);
    localCard.appendChild(f2);
  } else {
    const f1 = el(doc, 'div', 'tools-fld');
    const l1 = el(doc, 'label', undefined, 'Domain');
    l1.setAttribute('for', 'tools-alias-domain');
    const i1 = el(doc, 'input', 'tools-inp');
    i1.id = 'tools-alias-domain';
    i1.type = 'text';
    i1.placeholder = 'mail.example.test';
    i1.value = state.aliasDomain;
    i1.addEventListener('input', () => {
      state.aliasDomain = i1.value;
      actions.onChange();
    });
    f1.appendChild(l1);
    f1.appendChild(i1);
    localCard.appendChild(f1);

    if (state.aliasMode === 'catchAll') {
      const f2 = el(doc, 'div', 'tools-fld');
      const l2 = el(doc, 'label', undefined, 'Prefix (optional)');
      l2.setAttribute('for', 'tools-alias-prefix');
      const i2 = el(doc, 'input', 'tools-inp');
      i2.id = 'tools-alias-prefix';
      i2.type = 'text';
      i2.placeholder = 'site';
      i2.value = state.aliasPrefix;
      i2.addEventListener('input', () => {
        state.aliasPrefix = i2.value;
        actions.onChange();
      });
      f2.appendChild(l2);
      f2.appendChild(i2);
      localCard.appendChild(f2);
    } else {
      const f2 = el(doc, 'div', 'tools-fld');
      const l2 = el(doc, 'label', undefined, 'Word count');
      l2.setAttribute('for', 'tools-alias-words');
      const i2 = el(doc, 'input', 'tools-inp');
      i2.id = 'tools-alias-words';
      i2.type = 'number';
      i2.min = '1';
      i2.max = '4';
      i2.value = String(state.aliasWords);
      i2.addEventListener('input', () => {
        const n = Number(i2.value);
        if (Number.isFinite(n)) state.aliasWords = Math.max(1, Math.min(4, Math.round(n)));
        actions.onChange();
      });
      f2.appendChild(l2);
      f2.appendChild(i2);
      localCard.appendChild(f2);
    }
  }

  localCard.appendChild(
    btn(
      doc,
      'Generate local alias',
      'btn solid tools-btn-wide',
      () => actions.onGenerateLocalAlias(),
      state.busy,
    ),
  );
  pad.appendChild(localCard);

  // Opt-in third-party alias provider API
  const provCard = el(doc, 'div', 'v3-card warn');
  provCard.appendChild(el(doc, 'h3', undefined, 'Third-party alias API (opt-in)'));
  provCard.appendChild(
    el(
      doc,
      'p',
      undefined,
      'Off by default. API keys are sealed locally and never echoed back. Enabling sends requests to the chosen provider.',
    ),
  );
  const optRow = el(doc, 'div', 'tools-opt');
  const lbl = el(doc, 'label', undefined, 'Enable external provider');
  lbl.setAttribute('for', 'tools-alias-optin');
  const sw = el(doc, 'input', 'sw');
  sw.type = 'checkbox';
  sw.id = 'tools-alias-optin';
  sw.checked = state.aliasApiOptIn;
  sw.addEventListener('change', () => actions.onToggleAliasApiOptIn(sw.checked));
  optRow.appendChild(lbl);
  optRow.appendChild(sw);
  provCard.appendChild(optRow);

  if (state.aliasApiOptIn) {
    const pf = el(doc, 'div', 'tools-fld');
    const pl = el(doc, 'label', undefined, 'Provider');
    pl.setAttribute('for', 'tools-alias-provider');
    const ps = el(doc, 'select', 'tools-sel');
    ps.id = 'tools-alias-provider';
    const opts: Array<{ id: AliasProvider; label: string }> = [
      { id: 'simplelogin', label: 'SimpleLogin' },
      { id: 'addyio', label: 'addy.io (AnonAddy)' },
      { id: 'relay', label: 'Firefox Relay' },
    ];
    for (const o of opts) {
      const opt = el(doc, 'option', undefined, o.label);
      opt.value = o.id;
      opt.selected = state.aliasProvider === o.id;
      ps.appendChild(opt);
    }
    ps.addEventListener('change', () => {
      const next = ps.value as AliasProvider;
      state.aliasProvider = next;
      actions.onSelectAliasProvider(next);
    });
    pf.appendChild(pl);
    pf.appendChild(ps);
    provCard.appendChild(pf);

    const configured = state.aliasProvidersConfigured[state.aliasProvider];
    provCard.appendChild(
      el(
        doc,
        'span',
        configured ? 'pill-badge good' : 'pill-badge',
        configured ? 'API key saved (sealed)' : 'No API key saved',
      ),
    );

    const kf = el(doc, 'div', 'tools-fld');
    const kl = el(doc, 'label', undefined, 'Provider API key');
    kl.setAttribute('for', 'tools-alias-apikey');
    const ki = el(doc, 'input', 'tools-inp');
    ki.id = 'tools-alias-apikey';
    ki.type = 'password';
    ki.autocomplete = 'off';
    ki.placeholder = 'Paste API key';
    ki.value = state.aliasApiKeyInput;
    const saveKeyBtn = btn(
      doc,
      'Save key',
      'btn tint',
      () => actions.onSaveAliasApiKey(),
      state.busy || state.aliasApiKeyInput.trim().length === 0,
    );
    saveKeyBtn.id = 'tools-alias-save-key';
    ki.addEventListener('input', () => {
      state.aliasApiKeyInput = ki.value;
      saveKeyBtn.disabled = state.busy || ki.value.trim().length === 0;
    });
    kf.appendChild(kl);
    kf.appendChild(ki);
    provCard.appendChild(kf);

    const actRow = el(doc, 'div', 'tools-row-actions');
    actRow.appendChild(saveKeyBtn);
    if (configured) {
      actRow.appendChild(
        btn(doc, 'Remove key', 'btn quiet', () => actions.onRemoveAliasApiKey(), state.busy),
      );
    }
    provCard.appendChild(actRow);

    provCard.appendChild(
      btn(
        doc,
        state.busy ? 'Creating…' : 'Create remote alias',
        'btn solid tools-btn-wide',
        () => actions.onCreateProviderAlias(),
        state.busy || !configured,
      ),
    );
  }
  pad.appendChild(provCard);

  return pad;
}

function renderImportExportPanel(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const expFld = el(doc, 'div', 'tools-fld');
  expFld.appendChild(el(doc, 'span', undefined, 'Export format'));
  const seg = el(doc, 'div', 'seg');
  seg.setAttribute('role', 'radiogroup');
  seg.setAttribute('aria-label', 'Export format');
  for (const [id, label] of [
    ['json-enc', 'Encrypted JSON'],
    ['csv', 'Plaintext CSV'],
  ] as const) {
    const rb = el(doc, 'button', undefined, label);
    rb.type = 'button';
    rb.setAttribute('role', 'radio');
    rb.setAttribute('aria-checked', String(state.exportFormat === id));
    rb.addEventListener('click', () => actions.onSelectExportFormat(id));
    seg.appendChild(rb);
  }
  expFld.appendChild(seg);
  pad.appendChild(expFld);

  const appendExportReprompt = (): void => {
    if (!state.exportRepromptOpen) return;
    const mf = el(doc, 'div', 'tools-fld');
    const ml = el(doc, 'label', undefined, 'Master password (required for protected items)');
    ml.setAttribute('for', 'tools-export-mp');
    const mi = el(doc, 'input', 'tools-inp');
    mi.id = 'tools-export-mp';
    mi.type = 'password';
    mi.autocomplete = 'current-password';
    mi.value = state.exportMasterPassword;
    mi.addEventListener('input', () => {
      state.exportMasterPassword = mi.value;
    });
    mf.appendChild(ml);
    mf.appendChild(mi);
    pad.appendChild(mf);
  };

  if (state.exportFormat === 'json-enc') {
    pad.appendChild(
      el(doc, 'p', 'tools-fine', 'Recommended default. Protects your backup with a passphrase (12+ characters).'),
    );
    const pf = el(doc, 'div', 'tools-fld');
    const pl = el(doc, 'label', undefined, 'Export passphrase');
    pl.setAttribute('for', 'tools-export-pw');
    const pi = el(doc, 'input', 'tools-inp');
    pi.id = 'tools-export-pw';
    pi.type = 'password';
    pi.autocomplete = 'new-password';
    pi.placeholder = 'At least 12 characters';
    pi.value = state.exportPassphrase;
    pi.addEventListener('input', () => {
      state.exportPassphrase = pi.value;
    });
    pf.appendChild(pl);
    pf.appendChild(pi);
    pad.appendChild(pf);

    appendExportReprompt();
    pad.appendChild(
      btn(
        doc,
        state.busy ? 'Exporting…' : 'Export encrypted JSON',
        'btn solid tools-btn-wide',
        () => actions.onExportEncryptedJson(),
        state.busy,
      ),
    );
  } else {
    const warn = el(doc, 'div', 'v3-card bad');
    warn.appendChild(el(doc, 'h3', undefined, 'Unencrypted CSV warning'));
    warn.appendChild(
      el(
        doc,
        'p',
        undefined,
        'Plaintext CSV stores every password in readable text. Delete the file as soon as you finish moving it.',
      ),
    );
    const chkLbl = el(doc, 'label', 'gate-check');
    const cb = el(doc, 'input');
    cb.type = 'checkbox';
    cb.id = 'tools-csv-ack';
    cb.checked = state.csvAck;
    cb.addEventListener('change', () => actions.onToggleCsvAck(cb.checked));
    chkLbl.appendChild(cb);
    chkLbl.appendChild(el(doc, 'span', undefined, 'I understand this export is not encrypted.'));
    warn.appendChild(chkLbl);
    pad.appendChild(warn);

    appendExportReprompt();
    const csvBtn = btn(
      doc,
      state.busy ? 'Exporting…' : 'Export plaintext CSV',
      'btn danger tools-btn-wide',
      () => actions.onExportPlaintextCsv(),
      state.busy || !state.csvAck,
    );
    csvBtn.id = 'tools-csv-export';
    pad.appendChild(csvBtn);
  }

  pad.appendChild(el(doc, 'hr', 'tools-rule'));

  const impCard = el(doc, 'div', 'v3-card');
  impCard.appendChild(el(doc, 'h3', undefined, 'Import from another manager'));
  impCard.appendChild(
    el(doc, 'p', undefined, 'Validated locally before saving. Preview detects duplicates before commit.'),
  );
  const ff = el(doc, 'div', 'tools-fld');
  const fl = el(doc, 'label', undefined, 'Source format');
  fl.setAttribute('for', 'tools-import-format');
  const fs = el(doc, 'select', 'tools-sel');
  fs.id = 'tools-import-format';
  const formats: Array<{ id: ImportFormat; label: string }> = [
    { id: 'bitwarden-json', label: 'Bitwarden JSON' },
    { id: 'bitwarden-csv', label: 'Bitwarden CSV' },
    { id: 'chrome-csv', label: 'Chrome CSV' },
    { id: 'lastpass-csv', label: 'LastPass CSV' },
    { id: '1password-csv', label: '1Password CSV' },
  ];
  for (const fm of formats) {
    const opt = el(doc, 'option', undefined, fm.label);
    opt.value = fm.id;
    opt.selected = state.importFormat === fm.id;
    fs.appendChild(opt);
  }
  fs.addEventListener('change', () => {
    state.importFormat = fs.value as ImportFormat;
    state.importPreview = null;
    state.importResult = null;
    actions.onChange();
  });
  ff.appendChild(fl);
  ff.appendChild(fs);
  impCard.appendChild(ff);

  const fileFld = el(doc, 'div', 'tools-fld');
  const fileLbl = el(doc, 'label', undefined, 'Import file (JSON or CSV)');
  fileLbl.setAttribute('for', 'tools-import-file');
  const fi = el(doc, 'input', 'tools-file-input');
  fi.id = 'tools-import-file';
  fi.type = 'file';
  fi.accept = '.json,.csv,application/json,text/csv';
  fi.addEventListener('change', () => {
    actions.onSelectImportFile(fi.files?.[0] ?? null);
  });
  fileFld.appendChild(fileLbl);
  fileFld.appendChild(fi);
  if (state.importFileName) {
    fileFld.appendChild(el(doc, 'span', 'tools-fine', `Selected: ${state.importFileName}`));
  }
  impCard.appendChild(fileFld);

  impCard.appendChild(
    btn(
      doc,
      state.busy ? 'Checking…' : 'Preview import',
      'btn tint tools-btn-wide',
      () => actions.onPreviewImport(),
      state.busy || state.importRaw.trim().length === 0,
    ),
  );

  if (state.importPreview) {
    const p = state.importPreview;
    const grid = el(doc, 'div', 'diff-grid');
    for (const [k, v] of [
      ['Parsed', String(p.totalParsed)],
      ['New', String(p.uniqueCount)],
      ['Duplicates', String(p.duplicateCount)],
      ['Skipped', String(p.skippedCount)],
      ['Malformed', String(p.malformedCount)],
      ['Folders', p.folders.length > 0 ? p.folders.join(', ') : 'None'],
    ]) {
      const dr = el(doc, 'div', 'diff-row');
      dr.appendChild(el(doc, 'span', 'k', k));
      dr.appendChild(el(doc, 'span', 'val', v));
      grid.appendChild(dr);
    }
    impCard.appendChild(grid);

    if (p.duplicateCount > 0) {
      const dupLbl = el(doc, 'label', 'gate-check');
      const dupCb = el(doc, 'input');
      dupCb.type = 'checkbox';
      dupCb.id = 'tools-import-dups';
      dupCb.checked = state.importIncludeDuplicates;
      dupCb.addEventListener('change', () => {
        state.importIncludeDuplicates = dupCb.checked;
        actions.onChange();
      });
      dupLbl.appendChild(dupCb);
      dupLbl.appendChild(el(doc, 'span', undefined, 'Also import duplicate entries'));
      impCard.appendChild(dupLbl);
    }

    const commitBtn = btn(
      doc,
      state.busy ? 'Importing…' : 'Confirm import',
      'btn solid tools-btn-wide',
      () => actions.onCommitImport(),
      state.busy,
    );
    commitBtn.id = 'tools-import-commit';
    impCard.appendChild(commitBtn);
  }

  if (state.importResult) {
    const r = state.importResult;
    impCard.appendChild(
      el(
        doc,
        'p',
        r.failedCount > 0 ? 'tools-msg bad' : 'tools-msg good',
        `Imported ${r.createdCount}, skipped ${r.skippedDuplicateCount} duplicates, failed ${r.failedCount}.`,
      ),
    );
  }

  pad.appendChild(impCard);
  return pad;
}

function authKindLabel(kind: LoginAuthKind | undefined): { text: string; cls: string } {
  if (kind === 'sso') return { text: 'SSO', cls: 'pill-badge warn' };
  if (kind === 'passkey') return { text: 'Passkey', cls: 'pill-badge good' };
  if (kind === 'empty') return { text: 'Empty', cls: 'pill-badge' };
  return { text: 'Password', cls: 'pill-badge' };
}

function renderHygienePanel(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const byId = itemNameMap(items);
  const archivedSet = new Set(state.archivedIds);
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const dupCard = el(doc, 'div', 'v3-card');
  dupCard.appendChild(el(doc, 'h3', undefined, 'Duplicate finder & safe merge'));
  dupCard.appendChild(
    el(
      doc,
      'p',
      undefined,
      'Merging saves the combined item first and moves extras to Trash. Nothing is permanently deleted.',
    ),
  );
  dupCard.appendChild(
    btn(
      doc,
      state.busy ? 'Scanning…' : 'Scan duplicates',
      'btn solid tools-btn-wide',
      () => actions.onScanDuplicates(),
      state.busy,
    ),
  );
  pad.appendChild(dupCard);

  if (state.dupGroups.length > 0) {
    for (const g of state.dupGroups) {
      const card = el(doc, 'div', 'v3-card');
      const title = `${g.host || 'No host'} · ${g.username || 'No username'}`;
      const hd = el(doc, 'h3', undefined, title);
      hd.appendChild(
        el(doc, 'span', g.kind === 'exact' ? 'pill-badge bad' : 'pill-badge warn', g.kind),
      );
      card.appendChild(hd);
      const list = el(doc, 'div', 'tools-list');
      for (const id of g.itemIds) {
        const it = byId.get(id);
        const r = el(doc, 'div', 'tools-item');
        const tx = el(doc, 'div', 'tools-item-tx');
        tx.appendChild(el(doc, 'span', 'tools-item-nm', it?.name || id));
        tx.appendChild(el(doc, 'span', 'tools-item-sub', it?.username || id));
        r.appendChild(tx);
        list.appendChild(r);
      }
      card.appendChild(list);
      if (g.itemIds.length >= 2) {
        const [keepId, ...removeIds] = g.itemIds;
        card.appendChild(
          btn(
            doc,
            'Preview merge',
            'btn tint tools-btn-wide',
            () => actions.onPreviewMerge(keepId!, removeIds),
            state.busy,
          ),
        );
      }
      pad.appendChild(card);
    }
  }

  if (state.mergePreview) {
    const mp = state.mergePreview;
    const card = el(doc, 'div', 'v3-card warn');
    card.appendChild(el(doc, 'h3', undefined, 'Merge preview'));
    const grid = el(doc, 'div', 'diff-grid');
    const keepItem = byId.get(state.mergeKeepId);
    const rows: Array<[string, string]> = [
      ['Keep', keepItem?.name || state.mergeKeepId],
      ['Trash', mp.droppedDuplicateIds.map((id) => byId.get(id)?.name || id).join(', ')],
      ['Conflicts', String(mp.conflicts.length)],
      [
        'Preserved',
        mp.unknownFieldsPreserved.length > 0
          ? mp.unknownFieldsPreserved.join(', ')
          : 'URIs, 2FA, notes & custom fields',
      ],
    ];
    for (const [k, v] of rows) {
      const dr = el(doc, 'div', 'diff-row');
      dr.appendChild(el(doc, 'span', 'k', k));
      dr.appendChild(el(doc, 'span', 'val', v));
      grid.appendChild(dr);
    }
    card.appendChild(grid);
    const actRow = el(doc, 'div', 'tools-row-actions');
    actRow.appendChild(
      btn(doc, 'Merge into 1 item', 'btn solid', () => actions.onExecuteMerge(), state.busy),
    );
    actRow.appendChild(
      btn(doc, 'Cancel', 'btn quiet', () => actions.onCancelMerge(), state.busy),
    );
    card.appendChild(actRow);
    pad.appendChild(card);
  }

  pad.appendChild(el(doc, 'hr', 'tools-rule'));

  const archCard = el(doc, 'div', 'v3-card');
  archCard.appendChild(el(doc, 'h3', undefined, 'Archive & SSO badges'));
  const optRow = el(doc, 'div', 'tools-opt');
  const lbl = el(doc, 'label', undefined, 'Show archived only');
  lbl.setAttribute('for', 'tools-show-archived');
  const sw = el(doc, 'input', 'sw');
  sw.type = 'checkbox';
  sw.id = 'tools-show-archived';
  sw.checked = state.showArchivedOnly;
  sw.addEventListener('change', () => actions.onToggleShowArchived(sw.checked));
  optRow.appendChild(lbl);
  optRow.appendChild(sw);
  archCard.appendChild(optRow);

  const loginItems = items.filter((it) => it.type === 1);
  const shown = state.showArchivedOnly
    ? loginItems.filter((it) => archivedSet.has(it.id))
    : loginItems;
  const list = el(doc, 'div', 'tools-list');
  if (shown.length === 0) {
    list.appendChild(
      el(
        doc,
        'p',
        'tools-fine',
        state.showArchivedOnly ? 'No archived logins.' : 'No logins in vault.',
      ),
    );
  } else {
    for (const it of shown.slice(0, 40)) {
      const isArch = archivedSet.has(it.id);
      const row = el(doc, 'div', 'tools-item');
      const tx = el(doc, 'div', 'tools-item-tx');
      tx.appendChild(el(doc, 'span', 'tools-item-nm', it.name || it.host || it.id));
      tx.appendChild(el(doc, 'span', 'tools-item-sub', it.username || it.host || ''));
      row.appendChild(tx);
      const kind = authKindLabel(state.authKinds[it.id]);
      row.appendChild(el(doc, 'span', kind.cls, kind.text));
      row.appendChild(
        btn(
          doc,
          isArch ? 'Unarchive' : 'Archive',
          'btn quiet tools-btn-inline',
          () => actions.onSetArchived(it.id, !isArch),
          state.busy,
        ),
      );
      list.appendChild(row);
    }
  }
  archCard.appendChild(list);
  pad.appendChild(archCard);

  return pad;
}

function renderIconsPanel(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const card = el(doc, 'div', 'v3-card');
  card.appendChild(el(doc, 'h3', undefined, 'Custom local icon'));
  card.appendChild(
    el(
      doc,
      'p',
      undefined,
      'Local PNG, JPEG, or WebP only (max 32 KB, 256×256). SVG and remote favicon fetches are blocked.',
    ),
  );

  const itemFld = el(doc, 'div', 'tools-fld');
  const itemLbl = el(doc, 'label', undefined, 'Vault item');
  itemLbl.setAttribute('for', 'tools-icon-item');
  const sel = el(doc, 'select', 'tools-sel');
  sel.id = 'tools-icon-item';
  if (items.length === 0) {
    const opt = el(doc, 'option', undefined, 'No items available');
    opt.value = '';
    sel.appendChild(opt);
  } else {
    for (const it of items) {
      const opt = el(doc, 'option', undefined, it.name || it.host || it.id);
      opt.value = it.id;
      opt.selected = state.iconItemId === it.id;
      sel.appendChild(opt);
    }
  }
  sel.addEventListener('change', () => actions.onSelectIconItem(sel.value));
  itemFld.appendChild(itemLbl);
  itemFld.appendChild(sel);
  card.appendChild(itemFld);

  const selectedItem = items.find((i) => i.id === state.iconItemId) ?? items[0] ?? null;
  const previewBox = el(doc, 'div', 'upload-box');
  const imgWrap = el(doc, 'div', 'tools-icon-preview');
  if (state.iconRecord && isSafeRasterDataUrl(state.iconRecord.dataUrl)) {
    const img = el(doc, 'img');
    img.src = state.iconRecord.dataUrl;
    img.alt = 'Custom local icon preview';
    imgWrap.appendChild(img);
  } else {
    const initial = selectedItem?.name?.trim().charAt(0).toUpperCase() || '?';
    imgWrap.appendChild(el(doc, 'span', undefined, initial));
  }
  previewBox.appendChild(imgWrap);

  const tx = el(doc, 'div', 'tx');
  tx.appendChild(
    el(
      doc,
      'b',
      undefined,
      state.iconRecord ? `${state.iconRecord.mime} · ${state.iconRecord.width}×${state.iconRecord.height}` : 'Default letter tile',
    ),
  );
  tx.appendChild(
    el(
      doc,
      'small',
      undefined,
      state.iconRecord
        ? formatBytesCompact(state.iconRecord.bytesLength)
        : 'No custom icon stored for this item',
    ),
  );
  previewBox.appendChild(tx);
  card.appendChild(previewBox);

  const fileFld = el(doc, 'div', 'tools-fld');
  const fileLbl = el(doc, 'label', undefined, 'Upload local raster image');
  fileLbl.setAttribute('for', 'tools-icon-file');
  const fi = el(doc, 'input', 'tools-file-input');
  fi.id = 'tools-icon-file';
  fi.type = 'file';
  fi.accept = 'image/png,image/jpeg,image/webp';
  fi.disabled = state.busy || !selectedItem;
  fi.addEventListener('change', () => {
    actions.onUploadIconFile(fi.files?.[0] ?? null);
  });
  fileFld.appendChild(fileLbl);
  fileFld.appendChild(fi);
  card.appendChild(fileFld);

  const actRow = el(doc, 'div', 'tools-row-actions');
  actRow.appendChild(
    btn(
      doc,
      'Remove icon',
      'btn quiet',
      () => actions.onRemoveIcon(),
      state.busy || !state.iconRecord,
    ),
  );
  actRow.appendChild(
    btn(
      doc,
      'Prune orphans',
      'btn quiet',
      () => actions.onPruneOrphanIcons(),
      state.busy,
    ),
  );
  card.appendChild(actRow);

  if (state.iconQuota) {
    const q = state.iconQuota;
    card.appendChild(
      el(
        doc,
        'p',
        'tools-fine',
        `Storage: ${q.count}/${q.maxCount} icons · ${formatBytesCompact(q.totalBytes)}/${formatBytesCompact(q.maxBytes)}`,
      ),
    );
  }
  pad.appendChild(card);

  return pad;
}

/** Build the complete Tools view DOM tree without `innerHTML` or inline styles. */
export function buildToolsView(ctx: ToolsRenderContext): HTMLElement {
  const { doc, state, actions } = ctx;
  const root = el(doc, 'div', 'v tools-root');

  // Top plate header matching anchor `.plate.hue.own`
  const plate = el(doc, 'section', 'plate hue own tools-plate');
  const dh = el(doc, 'div', 'dh');
  const backBtn = btn(doc, 'Back', 'btn bare tools-btn-inline', () => actions.onBack());
  backBtn.setAttribute('data-act', 'toolsBack');
  backBtn.setAttribute('aria-label', 'Back to Settings');
  dh.appendChild(backBtn);

  const meta = TOOLS_TABS.find((t) => t.id === state.tab) ?? TOOLS_TABS[0]!;
  dh.appendChild(el(doc, 'h1', 'tools-title', meta.label));
  dh.appendChild(el(doc, 'span', 'tools-badge', 'Local-first'));
  plate.appendChild(dh);

  if (state.tab === 'alias' && !state.locked && state.aliasValue) {
    const out = el(doc, 'div', 'alias-out');
    const valSpan = el(doc, 'span', undefined, state.aliasValue);
    valSpan.id = 'tools-alias-output';
    out.appendChild(valSpan);
    out.appendChild(
      btn(doc, 'New', 'btn tint tools-btn-inline', () => actions.onGenerateLocalAlias(), state.busy),
    );
    out.appendChild(
      btn(doc, 'Copy', 'btn solid tools-btn-inline', () => actions.onCopyAlias(), state.busy),
    );
    plate.appendChild(out);
  }
  root.appendChild(plate);

  // Subtabs navigation
  const subtabs = el(doc, 'div', 'tools-subtabs');
  subtabs.setAttribute('role', 'tablist');
  subtabs.setAttribute('aria-label', 'Vault tools sections');
  const shortLabels: Record<ToolsTab, string> = {
    health: 'Health',
    alias: 'Aliases',
    impexp: 'Import/Export',
    hygiene: 'Hygiene',
    icons: 'Icons',
  };
  for (const t of TOOLS_TABS) {
    const tb = el(doc, 'button', undefined, shortLabels[t.id]);
    tb.type = 'button';
    tb.setAttribute('role', 'tab');
    tb.setAttribute('data-tools-tab', t.id);
    tb.setAttribute('aria-selected', String(state.tab === t.id));
    tb.addEventListener('click', () => actions.onSelectTab(t.id));
    subtabs.appendChild(tb);
  }
  root.appendChild(subtabs);

  // Scrollable body
  const scroll = el(doc, 'div', 'tools-scroll');
  if (state.locked) {
    const pad = el(doc, 'div', 'v3-pad');
    pad.appendChild(renderLockedCard(doc));
    scroll.appendChild(pad);
  } else if (state.tab === 'health') {
    scroll.appendChild(renderHealthPanel(ctx));
  } else if (state.tab === 'alias') {
    scroll.appendChild(renderAliasPanel(ctx));
  } else if (state.tab === 'impexp') {
    scroll.appendChild(renderImportExportPanel(ctx));
  } else if (state.tab === 'hygiene') {
    scroll.appendChild(renderHygienePanel(ctx));
  } else {
    scroll.appendChild(renderIconsPanel(ctx));
  }
  root.appendChild(scroll);

  return root;
}
