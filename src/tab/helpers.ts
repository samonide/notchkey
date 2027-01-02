// Pure helpers for the full-tab desktop vault dashboard (tab.html).
// Zero DOM access, zero inline styles, zero hardcoded colors, strict HTML escaping.

import type { HealthItemFinding, LocalHealthAuditResult } from '../background/health-controller.js';
import type { LoginAuthKind } from '../core/hygiene.js';
import type { LoginItemDetail } from '../crypto/vault.js';
import type { BgPendingPasskeyPrompt, PopupStateSnapshot, SaveResult } from '../types/messages.js';
import type { TrashedItemSummary, VaultItemSummary, VaultSortMode } from '../types/vault.js';
import { ICONS } from '../popup/icons.js';

export const DASHBOARD_ICONS: Record<string, string> = {
  ...ICONS,
  home: '<path d="M5 12l-2 0l9 -9l9 9l-2 0" /><path d="M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2 -2v-7" /><path d="M9 21v-6a2 2 0 0 1 2 -2h2a2 2 0 0 1 2 2v6" />',
  'layout-grid':
    '<path d="M4 4m0 1a1 1 0 0 1 1 -1h4a1 1 0 0 1 1 1v4a1 1 0 0 1 -1 1h-4a1 1 0 0 1 -1 -1z" /><path d="M14 4m0 1a1 1 0 0 1 1 -1h4a1 1 0 0 1 1 1v4a1 1 0 0 1 -1 1h-4a1 1 0 0 1 -1 -1z" /><path d="M4 14m0 1a1 1 0 0 1 1 -1h4a1 1 0 0 1 1 1v4a1 1 0 0 1 -1 1h-4a1 1 0 0 1 -1 -1z" /><path d="M14 14m0 1a1 1 0 0 1 1 -1h4a1 1 0 0 1 1 1v4a1 1 0 0 1 -1 1h-4a1 1 0 0 1 -1 -1z" />',
  list: '<path d="M9 6l11 0" /><path d="M9 12l11 0" /><path d="M9 18l11 0" /><path d="M5 6l0 .01" /><path d="M5 12l0 .01" /><path d="M5 18l0 .01" />',
  folder:
    '<path d="M5 4h4l3 3h7a2 2 0 0 1 2 2v8a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-11a2 2 0 0 1 2 -2" />',
  shield:
    '<path d="M12 3a12 12 0 0 0 8.5 3a12 12 0 0 1 -8.5 15a12 12 0 0 1 -8.5 -15a12 12 0 0 0 8.5 -3" />',
  fingerprint:
    '<path d="M18.9 7a8 8 0 0 1 1.1 5v1a6 6 0 0 0 .8 3" /><path d="M8 11a4 4 0 0 1 8 0v1a10 10 0 0 0 2 6" /><path d="M12 11v2a14 14 0 0 0 2.5 8" /><path d="M8 15a18 18 0 0 0 1.8 6" /><path d="M4.9 19a22 22 0 0 1 -.9 -7v-1a8 8 0 0 1 12 -6.95" />',
  id: '<path d="M3 4m0 3a3 3 0 0 1 3 -3h12a3 3 0 0 1 3 3v10a3 3 0 0 1 -3 3h-12a3 3 0 0 1 -3 -3z" /><path d="M9 10m-2 0a2 2 0 1 0 4 0a2 2 0 1 0 -4 0" /><path d="M15 8l2 0" /><path d="M15 12l2 0" /><path d="M7 16l10 0" />',
  menu: '<path d="M4 6l16 0" /><path d="M4 12l16 0" /><path d="M4 18l16 0" />',
  download: '<path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2 -2v-2" /><path d="M7 11l5 5l5 -5" /><path d="M12 4l0 12" />',
  star: '<path d="M12 17.75l-6.172 3.245l1.179 -6.873l-5 -4.867l6.9 -1l3.086 -6.253l3.086 6.253l6.9 1l-5 4.867l1.179 6.873z" />',
  sun: '<circle cx="12" cy="12" r="4" /><path d="M12 2v2" /><path d="M12 20v2" /><path d="M4.93 4.93l1.41 1.41" /><path d="M17.66 17.66l1.41 1.41" /><path d="M2 12h2" /><path d="M20 12h2" /><path d="M6.34 17.66l-1.41 1.41" /><path d="M19.07 4.93l-1.41 1.41" />',
  moon: '<path d="M12 3c.132 0 .263 0 .393 0a7.5 7.5 0 0 0 7.92 12.446a9 9 0 1 1 -8.313 -12.454z" />',
};

export function esc(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      default:
        return '&#39;';
    }
  });
}

export function ic(name: string, size = 17): string {
  return `<svg class="td-icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${DASHBOARD_ICONS[name] ?? ''}</svg>`;
}

function hashStr(s: string): number {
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

export function hueClass(domain: string): string {
  const clean = domain.trim().toLowerCase();
  if (!clean) return 'blank';
  return `hue-${hashStr('v7522' + clean) % 10}`;
}

function cutsFor(domain: string, n: number): number[] {
  let x = hashStr('cut' + domain) || 1;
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

export function keyTile(
  domain: string,
  letter: string,
  opts: { size?: number; own?: boolean; blank?: boolean; glyph?: string } = {},
): string {
  const s = opts.size ?? 32;
  const ds = opts.blank ? [] : opts.own ? [3, 1, 2] : cutsFor(domain || '', 3);
  let p = 'M8 0H26Q32 0 32 6';
  ds.forEach((k, i) => {
    const y = 8 + i * 8;
    const x = k * 1.75;
    p += `V${(y - x * 0.55 - 0.8).toFixed(2)}L${(32 - x).toFixed(2)} ${(y - 0.8).toFixed(2)}V${(y + 0.8).toFixed(2)}L32 ${(y + x * 0.55 + 0.8).toFixed(2)}`;
  });
  p += 'V26Q32 32 26 32H8Q0 32 0 24V8Q0 0 8 0Z';
  const cls = opts.own ? 'own' : opts.blank ? 'blank' : hueClass(domain);
  const inner = opts.own
    ? '<circle cx="12.5" cy="16" r="5"/>'
    : opts.glyph
      ? `<g class="td-gl" transform="translate(4.2 6.4) scale(.78)">${DASHBOARD_ICONS[opts.glyph] ?? ''}</g>`
      : `<text x="13.4" y="22">${esc(letter)}</text>`;
  return `<svg class="td-tile hue ${cls}" width="${s}" height="${s}" viewBox="0 0 32 32" aria-hidden="true"><path d="${p}"/>${inner}</svg>`;
}

export function cutEdge(domain: string, opts: { own?: boolean } = {}): string {
  const w = 400;
  const pitch = 33;
  const n = Math.floor((w - 24) / pitch);
  const own = [2, 3, 1, 3, 2, 1, 2, 3, 1, 1, 3, 2, 1, 3];
  const src = opts.own ? own : cutsFor(domain || '', 14);
  const ds = Array.from({ length: n }, (_, i) => src[i % 14]!);
  const H = 16;
  const x0 = (w - n * pitch) / 2 + pitch / 2;
  let p = `M0 0H${w}V${H}`;
  for (let i = ds.length - 1; i >= 0; i--) {
    const c = x0 + i * pitch;
    const k = ds[i]! * 4.6;
    const f = 4;
    const s = k * 0.62;
    p += `H${(c + f + s).toFixed(2)}L${(c + f).toFixed(2)} ${(H - k).toFixed(2)}H${(c - f).toFixed(2)}L${(c - f - s).toFixed(2)} ${H}`;
  }
  return `<svg class="td-cutsvg" width="${w}" height="${H}" viewBox="0 0 ${w} ${H}" preserveAspectRatio="none" aria-hidden="true"><path fill="currentColor" d="${p}H0Z"/></svg>`;
}

export function colorPw(pw: string): string {
  return [...pw]
    .map((ch) => {
      if (/\d/.test(ch)) return `<span class="d">${esc(ch)}</span>`;
      if (/[^A-Za-z0-9]/.test(ch)) return `<span class="s">${esc(ch)}</span>`;
      return esc(ch);
    })
    .join('');
}

export function safeLaunchUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const u = new URL(candidate);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return u.href;
  } catch {
    return null;
  }
}

export function glyphForItemType(type: number): string | null {
  if (type === 2) return 'note';
  if (type === 3) return 'credit-card';
  if (type === 4) return 'id';
  return null;
}

export function labelForItemType(type: number): string {
  if (type === 1) return 'Login';
  if (type === 2) return 'Note';
  if (type === 3) return 'Card';
  if (type === 4) return 'Identity';
  return 'Other';
}

export type DashboardSection =
  | 'start'
  | 'all'
  | 'login'
  | 'card'
  | 'identity'
  | 'note'
  | 'passkeys'
  | 'fav'
  | 'trash'
  | `folder:${string}`
  | 'generator'
  | 'security'
  | 'import'
  | 'settings';

export type DashboardSort = 'used' | 'name' | 'site' | 'recent';

export interface DashboardFilterOpts {
  section: DashboardSection;
  query: string;
  sort: DashboardSort;
  authKinds?: Record<string, LoginAuthKind>;
  usageById?: PopupStateSnapshot['usageById'];
  recentIds?: readonly string[];
}

export function filterDashboardItems(
  items: readonly VaultItemSummary[],
  opts: DashboardFilterOpts,
): VaultItemSummary[] {
  const q = opts.query.trim().toLowerCase();
  const filtered = items.filter((item) => {
    if (opts.section === 'login' && item.type !== 1) return false;
    if (opts.section === 'card' && item.type !== 3) return false;
    if (opts.section === 'identity' && item.type !== 4) return false;
    if (opts.section === 'note' && item.type !== 2) return false;
    if (opts.section === 'fav' && !item.favorite) return false;
    if (opts.section === 'passkeys') {
      if (opts.authKinds?.[item.id] !== 'passkey') return false;
    }
    if (opts.section.startsWith('folder:')) {
      const targetFolderId = opts.section.slice('folder:'.length);
      if (!targetFolderId || item.folderId !== targetFolderId) return false;
    }
    if (q) {
      const hit =
        item.name.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q) ||
        item.host.toLowerCase().includes(q) ||
        (item.organisation ?? '').toLowerCase().includes(q);
      if (!hit) return false;
    }
    return true;
  });

  const out = [...filtered];
  if (opts.sort === 'name') {
    out.sort((a, b) => a.name.localeCompare(b.name));
  } else if (opts.sort === 'site') {
    out.sort((a, b) => (a.host || a.name).localeCompare(b.host || b.name));
  } else if (opts.sort === 'recent') {
    const rank = new Map((opts.recentIds ?? []).map((id, i) => [id, i]));
    out.sort((a, b) => (rank.get(a.id) ?? Number.MAX_SAFE_INTEGER) - (rank.get(b.id) ?? Number.MAX_SAFE_INTEGER));
  } else {
    const usage = opts.usageById ?? {};
    out.sort((a, b) => {
      const diff = (usage[b.id]?.count ?? 0) - (usage[a.id]?.count ?? 0);
      return diff !== 0 ? diff : a.name.localeCompare(b.name);
    });
  }
  return out;
}

export function filterTrashedItems(
  items: readonly TrashedItemSummary[],
  query: string,
): TrashedItemSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter(
    (item) =>
      item.name.toLowerCase().includes(q) ||
      item.username.toLowerCase().includes(q) ||
      item.host.toLowerCase().includes(q) ||
      (item.organisation ?? '').toLowerCase().includes(q),
  );
}

export function formatDeletedDate(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return 'Unknown date';
  return new Date(ts).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function computeFolderCounts(items: readonly VaultItemSummary[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) {
    const fid = item.folderId;
    if (typeof fid !== 'string' || fid.length === 0) continue;
    if (fid === '__proto__' || fid === 'constructor' || fid === 'prototype') continue;
    counts[fid] = (Object.prototype.hasOwnProperty.call(counts, fid) ? counts[fid]! : 0) + 1;
  }
  return counts;
}

export function resolveDashboardSection(
  section: DashboardSection,
  folders: readonly { id: string }[],
): DashboardSection {
  if (!section.startsWith('folder:')) return section;
  const id = section.slice('folder:'.length);
  return folders.some((f) => f.id === id) ? section : 'all';
}

export function defaultFolderForSection(
  section: DashboardSection,
  folders: readonly { id: string }[],
): string | null {
  if (!section.startsWith('folder:')) return null;
  const id = section.slice('folder:'.length);
  if (!id) return null;
  return folders.some((f) => f.id === id) ? id : null;
}

export interface DashboardOverview {
  total: number;
  logins: number;
  cards: number;
  identities: number;
  notes: number;
  favs: number;
  passkeys: number;
  totpCount: number;
  weakCount: number;
  reusedCount: number;
  noTotpCount: number;
  score: number | null;
}

export function computeDashboardOverview(
  items: readonly VaultItemSummary[],
  health: LocalHealthAuditResult | null,
  authKinds?: Record<string, LoginAuthKind>,
): DashboardOverview {
  let logins = 0;
  let cards = 0;
  let identities = 0;
  let notes = 0;
  let favs = 0;
  let passkeys = 0;
  let totpCount = 0;
  for (const item of items) {
    if (item.type === 1) logins++;
    else if (item.type === 3) cards++;
    else if (item.type === 4) identities++;
    else if (item.type === 2) notes++;
    if (item.favorite) favs++;
    if (item.hasTotp) totpCount++;
    if (authKinds?.[item.id] === 'passkey') passkeys++;
  }
  const weakCount = health?.summary.weakCount ?? 0;
  const reusedCount = health?.summary.reusedItemCount ?? 0;
  const noTotpCount = health?.summary.noTotpCount ?? 0;
  let score: number | null = null;
  if (health) {
    const denom = Math.max(1, health.summary.scannedCount);
    const penalty = (weakCount * 12 + reusedCount * 10 + noTotpCount * 3) / denom;
    score = Math.max(0, Math.min(100, Math.round(100 - penalty * 5)));
  }
  return {
    total: items.length,
    logins,
    cards,
    identities,
    notes,
    favs,
    passkeys,
    totpCount,
    weakCount,
    reusedCount,
    noTotpCount,
    score,
  };
}

export function sortModeFromDashboard(sort: DashboardSort): VaultSortMode {
  if (sort === 'name') return 'name';
  if (sort === 'site') return 'site';
  if (sort === 'recent') return 'recent';
  return 'used';
}

export function isEditableElement(
  el: { tagName?: string | null; isContentEditable?: boolean } | null | undefined,
): boolean {
  if (!el) return false;
  const tag = (el.tagName ?? '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(el.isContentEditable);
}

export interface RefreshGuardPrev {
  screen: string | null;
  email: string | null;
  serverUrl: string | null;
  selectedId: string | null;
  detailReprompt: boolean;
}

export interface RefreshGuardDecision {
  force: boolean;
  wipe: boolean;
  accountChanged: boolean;
  itemRemoved: boolean;
  itemGainedReprompt: boolean;
}

export function evaluateRefreshGuard(
  prev: RefreshGuardPrev,
  next: PopupStateSnapshot,
  nextDetailReprompt?: boolean,
): RefreshGuardDecision {
  const becameLocked = next.screen !== 'unlocked';
  const accountChanged =
    prev.screen === 'unlocked' &&
    next.screen === 'unlocked' &&
    (prev.email !== next.email || prev.serverUrl !== next.serverUrl);
  const itemSelected = Boolean(prev.selectedId && prev.selectedId !== '__new__');
  const itemRemoved =
    prev.screen === 'unlocked' &&
    next.screen === 'unlocked' &&
    itemSelected &&
    !next.items.some((x) => x.id === prev.selectedId);
  const itemGainedReprompt =
    prev.screen === 'unlocked' &&
    next.screen === 'unlocked' &&
    itemSelected &&
    !prev.detailReprompt &&
    Boolean(nextDetailReprompt);
  const wipe = (prev.screen === 'unlocked' && becameLocked) || accountChanged || itemRemoved || itemGainedReprompt;
  const force = becameLocked || accountChanged || itemRemoved || itemGainedReprompt;
  return { force, wipe, accountChanged, itemRemoved, itemGainedReprompt };
}

export function shouldSearchAutoSwitch(section: DashboardSection): boolean {
  return (
    section === 'settings' ||
    section === 'security' ||
    section === 'generator' ||
    section === 'passkeys' ||
    section === 'import'
  );
}

export const VIRTUAL_THRESHOLD = 80;
export const LIST_ROW_HEIGHT = 53;
export const GRID_CARD_HEIGHT = 186;
export const GRID_CARD_MIN_WIDTH = 244;
export const GRID_GAP = 14;
export const VIRTUAL_OVERSCAN_ROWS = 4;

export interface WindowSlice {
  windowed: boolean;
  startIndex: number;
  endIndex: number;
  topHeight: number;
  bottomHeight: number;
  columns: number;
}

export function computeGridColumns(containerWidth: number): number {
  const w = Math.max(0, containerWidth);
  if (w <= 0) return 1;
  return Math.max(1, Math.floor((w + GRID_GAP) / (GRID_CARD_MIN_WIDTH + GRID_GAP)));
}

export function computeWindowSlice(opts: {
  total: number;
  viewMode: 'grid' | 'list';
  scrollTop: number;
  viewportHeight: number;
  containerWidth?: number;
  threshold?: number;
  overscanRows?: number;
}): WindowSlice {
  const threshold = opts.threshold ?? VIRTUAL_THRESHOLD;
  const overscan = opts.overscanRows ?? VIRTUAL_OVERSCAN_ROWS;
  const total = Math.max(0, opts.total);
  const columns = opts.viewMode === 'grid' ? computeGridColumns(opts.containerWidth ?? 0) : 1;

  if (total <= threshold) {
    return { windowed: false, startIndex: 0, endIndex: total, topHeight: 0, bottomHeight: 0, columns };
  }

  const rowHeight = opts.viewMode === 'grid' ? GRID_CARD_HEIGHT : LIST_ROW_HEIGHT;
  const totalRows = Math.ceil(total / columns);
  const safeScrollTop = Math.max(0, opts.scrollTop);
  const safeViewport = Math.max(rowHeight, opts.viewportHeight);
  const visibleRows = Math.ceil(safeViewport / rowHeight);
  const firstVisibleRow = Math.min(Math.max(0, totalRows - visibleRows), Math.floor(safeScrollTop / rowHeight));
  const startRow = Math.max(0, firstVisibleRow - overscan);
  const endRow = Math.min(totalRows, firstVisibleRow + visibleRows + overscan);
  const startIndex = startRow * columns;
  const endIndex = Math.min(total, endRow * columns);
  const topHeight = startRow * rowHeight;
  const bottomHeight = Math.max(0, (totalRows - endRow) * rowHeight);

  return { windowed: true, startIndex, endIndex, topHeight, bottomHeight, columns };
}

export type SecurityFilter = 'all' | 'weak' | 'reused' | 'old' | 'noTotp';

export function computeHealthFilterCounts(
  findings: readonly HealthItemFinding[],
): Record<SecurityFilter, number> {
  let weak = 0;
  let reused = 0;
  let old = 0;
  let noTotp = 0;
  for (const f of findings) {
    if (f.weakReasons.length > 0) weak++;
    if (f.reused) reused++;
    if (f.old) old++;
    if (f.noTotp) noTotp++;
  }
  return { all: findings.length, weak, reused, old, noTotp };
}

export function filterHealthFindings(
  findings: readonly HealthItemFinding[],
  filter: SecurityFilter,
): HealthItemFinding[] {
  if (filter === 'all') return [...findings];
  return findings.filter((f) => {
    if (filter === 'weak') return f.weakReasons.length > 0;
    if (filter === 'reused') return f.reused;
    if (filter === 'old') return f.old;
    return f.noTotp;
  });
}

export interface DashboardTransientSecrets {
  detail: LoginItemDetail | null;
  revealedPassword: string | null;
  revealedFields: Record<number, string>;
  totpCode: string | null;
  totpValidUntil: number;
  totpPeriod: number;
  editOpen: boolean;
  editKind: 'login' | 'note' | 'card' | 'identity';
  editFormId: string | null;
  editRev: number;
  editBase: string | null;
  editName: string;
  editUsername: string;
  editPassword: string;
  editMasterPassword: string;
  editTotp: string;
  editUri: string;
  editNotes: string;
  editCardNumber: string;
  editCardCode: string;
  editCardHolder: string;
  editCardExpMonth: string;
  editCardExpYear: string;
  editIdentityEmail: string;
  editIdentityPhone: string;
  editIdentityFirst: string;
  editIdentityLast: string;
  editFolderId: string | null;
  editFavorite: boolean;
  genValue: string;
  passkeyPrompt: BgPendingPasskeyPrompt | null;
  exportPassword: string;
  exportMasterPassword: string;
  importRaw: string;
  unlockPassword: string;
  pinValue: string;
  health: LocalHealthAuditResult | null;
  repromptOpen: boolean;
  repromptGranted: boolean;
  repromptError: string;
  confirmDeleteId: string | null;
}

export function createEmptyTransientSecrets(): DashboardTransientSecrets {
  return {
    detail: null,
    revealedPassword: null,
    revealedFields: {},
    totpCode: null,
    totpValidUntil: 0,
    totpPeriod: 30,
    editOpen: false,
    editKind: 'login',
    editFormId: null,
    editRev: 0,
    editBase: null,
    editName: '',
    editUsername: '',
    editPassword: '',
    editMasterPassword: '',
    editTotp: '',
    editUri: '',
    editNotes: '',
    editCardNumber: '',
    editCardCode: '',
    editCardHolder: '',
    editCardExpMonth: '',
    editCardExpYear: '',
    editIdentityEmail: '',
    editIdentityPhone: '',
    editIdentityFirst: '',
    editIdentityLast: '',
    editFolderId: null,
    editFavorite: false,
    genValue: '',
    passkeyPrompt: null,
    exportPassword: '',
    exportMasterPassword: '',
    importRaw: '',
    unlockPassword: '',
    pinValue: '',
    health: null,
    repromptOpen: false,
    repromptGranted: false,
    repromptError: '',
    confirmDeleteId: null,
  };
}

/** Wipes all in-memory sensitive strings and transient state on lock, sign-out, or unload. */
export function wipeDashboardState(secrets: DashboardTransientSecrets): void {
  const clean = createEmptyTransientSecrets();
  Object.assign(secrets, clean);
}

export interface LoginSaveMetaOutcome {
  saved: boolean;
  error: string | null;
  toast: string | null;
  updatedFavorite: boolean | null;
}

export async function finalizeLoginSaveMeta(
  opts: {
    isEdit: boolean;
    editItemId: string | null;
    prevFolderId: string | null;
    prevFavorite: boolean;
    nextFolderId: string | null;
    nextFavorite: boolean;
    saveRes: SaveResult | null;
  },
  applyMeta: (
    itemId: string,
    patch: { folderId: string | null; favorite: boolean },
  ) => Promise<{ ok: true } | { ok: false; error?: string } | null>,
): Promise<LoginSaveMetaOutcome> {
  const needsMeta = opts.isEdit
    ? opts.nextFolderId !== opts.prevFolderId || opts.nextFavorite !== opts.prevFavorite
    : opts.nextFolderId !== null || opts.nextFavorite;
  const metaOnly =
    opts.isEdit &&
    needsMeta &&
    opts.editItemId !== null &&
    opts.saveRes?.kind === 'notSaved' &&
    opts.saveRes.reason === 'nothing_changed';

  if (metaOnly) {
    const metaRes = await applyMeta(opts.editItemId!, {
      folderId: opts.nextFolderId,
      favorite: opts.nextFavorite,
    });
    if (!metaRes?.ok) {
      return {
        saved: false,
        error: metaRes?.error || 'Could not update folder or favorite.',
        toast: null,
        updatedFavorite: null,
      };
    }
    return {
      saved: true,
      error: null,
      toast: 'Login saved',
      updatedFavorite: opts.nextFavorite,
    };
  }

  if (!opts.saveRes || opts.saveRes.kind !== 'saved') {
    const reason = opts.saveRes?.kind === 'notSaved' ? opts.saveRes.reason : null;
    const error =
      reason === 'reprompt_required'
        ? 'Enter your master password to save this login.'
        : reason === 'wrong_password'
          ? 'That master password didn’t match.'
          : reason === 'rate_limited'
            ? 'Too many wrong tries. Wait a moment and try again.'
            : 'Could not save login.';
    return {
      saved: false,
      error,
      toast: null,
      updatedFavorite: null,
    };
  }

  if (needsMeta) {
    const metaRes = await applyMeta(opts.saveRes.id, {
      folderId: opts.nextFolderId,
      favorite: opts.nextFavorite,
    });
    if (!metaRes?.ok) {
      return {
        saved: true,
        error: null,
        toast: metaRes?.error
          ? `Login saved, but ${metaRes.error}`
          : 'Login saved, but could not update folder or favorite.',
        updatedFavorite: null,
      };
    }
    return {
      saved: true,
      error: null,
      toast: 'Login saved',
      updatedFavorite: opts.nextFavorite,
    };
  }

  return {
    saved: true,
    error: null,
    toast: 'Login saved',
    updatedFavorite: null,
  };
}

export function formatSyncLabel(syncedAt: number | null, offline: boolean, syncing: boolean): string {
  if (syncing) return 'Syncing...';
  if (offline) return 'Offline';
  if (!syncedAt) return 'Local';
  const mins = Math.max(0, Math.round((Date.now() - syncedAt) / 60_000));
  if (mins < 1) return 'Synced just now';
  if (mins < 60) return `Synced ${mins}m ago`;
  const hrs = Math.round(mins / 60);
  return `Synced ${hrs}h ago`;
}
