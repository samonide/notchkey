import { parsePageUrl } from '../core/url-parts.js';
import type {
  BgCoreRequest,
  BgCoreResponse,
  BgResponse,
  CoreMatchResultItem,
} from '../types/messages.js';
import type {
  SharedOrganisationSummary,
  UsageInfo,
  VaultItemSummary,
  VaultSortMode,
} from '../types/vault.js';

export type HomeTab = 'recent' | 'logins' | 'fav' | 'cards' | 'notes' | 'other';

export const ROW_HEIGHT = 48;
export const LETTER_HEIGHT = 28;

export function esc(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Shortens only in front of `domain`, the part someone owns. Null: keep it whole. Not known yet: the last two parts. */
export function hostEnd(h: string, domain?: string | null): string {
  const p = h.split('.');
  const t = p.splice(domain === undefined ? -2 : domain === null ? 0 : -domain.split('.').length).join('.');
  return `<span class="he"><span class="trunc">${esc(p.join('.'))}</span><span>${p.length ? '.' : ''}${esc(t)}</span></span>`;
}

export function itemTypeLabel(type: number): string {
  if (type === 1) return 'Login';
  if (type === 2) return 'Secure note';
  if (type === 3) return 'Card';
  if (type === 4) return 'Identity';
  if (type === 5) return 'SSH key';
  return 'Item';
}

export function splitSearchWords(query: string): string[] {
  const trimmed = query.normalize('NFC').trim();
  if (!trimmed) return [];
  const seen = new Set<string>();
  const words: string[] = [];
  for (const raw of trimmed.split(/\s+/)) {
    const w = raw.toLowerCase();
    if (!w || seen.has(w)) continue;
    seen.add(w);
    words.push(w);
  }
  return words;
}

/**
 * Escapes `text` and wraps all case-insensitive occurrences of every word in `query`
 * with `<mark>...</mark>`. Output is strictly escaped text plus `<mark>` tags.
 */
export function highlightMatches(text: string, query: string): string {
  const src = String(text).normalize('NFC');
  const words = splitSearchWords(query);
  if (!src || words.length === 0) return esc(src);

  // Build lowercased text with UTF-16 code-unit mapping back to `src`.
  let lower = '';
  const origStarts: number[] = [];
  const origEnds: number[] = [];
  for (let i = 0; i < src.length; ) {
    const cp = src.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    const next = i + ch.length;
    const lc = ch.toLowerCase();
    lower += lc;
    for (let k = 0; k < lc.length; k++) {
      origStarts.push(i);
      origEnds.push(next);
    }
    i = next;
  }

  const ranges: Array<[number, number]> = [];
  for (const word of words) {
    let from = 0;
    while (from <= lower.length - word.length) {
      const idx = lower.indexOf(word, from);
      if (idx < 0) break;
      const start = origStarts[idx]!;
      const end = origEnds[idx + word.length - 1]!;
      ranges.push([start, end]);
      from = idx + word.length;
    }
  }

  if (ranges.length === 0) return esc(src);

  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [ranges[0]!];
  for (let i = 1; i < ranges.length; i++) {
    const cur = ranges[i]!;
    const prev = merged[merged.length - 1]!;
    if (cur[0] <= prev[1]) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      merged.push(cur);
    }
  }

  let out = '';
  let pos = 0;
  for (const [start, end] of merged) {
    if (start > pos) out += esc(src.slice(pos, start));
    out += '<mark>' + esc(src.slice(start, end)) + '</mark>';
    pos = end;
  }
  if (pos < src.length) out += esc(src.slice(pos));
  return out;
}

/**
 * Monotonic sequence tracker so older async responses can never overwrite newer ones.
 */
export class RequestTracker {
  private seq = 0;

  next(): number {
    return ++this.seq;
  }

  isLatest(id: number): boolean {
    return id === this.seq;
  }

  invalidate(): void {
    this.seq++;
  }
}

export type CoreQueryState =
  | {
      status: 'ready';
      totalMatched: number;
      matches: CoreMatchResultItem[];
      pageDomain?: string | null;
    }
  | { status: 'locked' }
  | { status: 'stale' }
  | { status: 'failed' };

/**
 * Sends `queryCore` to the background.
 * - Background interrupted (`null`): retries once (read-only query).
 * - Core `stale`: retries once.
 * - Core `locked` or `failed`: returns immediately without retrying.
 */
export async function queryCoreWithRetry(
  sendFn: (req: BgCoreRequest) => Promise<BgCoreResponse | null>,
  req: BgCoreRequest,
  isCancelled?: () => boolean,
): Promise<CoreQueryState> {
  let retriedInterrupted = false;
  let retriedStale = false;

  for (;;) {
    if (isCancelled?.()) return { status: 'stale' };
    const res = await sendFn(req);
    if (isCancelled?.()) return { status: 'stale' };

    if (!res) {
      if (!retriedInterrupted) {
        retriedInterrupted = true;
        continue;
      }
      return { status: 'failed' };
    }

    if (res.coreAvailable) {
      return {
        status: 'ready',
        totalMatched: res.totalMatched,
        matches: res.matches,
        pageDomain: res.pageDomain,
      };
    }

    if (res.reason === 'locked') {
      return { status: 'locked' };
    }

    if (res.reason === 'stale') {
      if (!retriedStale) {
        retriedStale = true;
        continue;
      }
      return { status: 'stale' };
    }

    return { status: 'failed' };
  }
}

export type SiteCoreStatus = 'idle' | 'loading' | 'ready' | 'stale' | 'failed';

export type TabReadResult =
  | { kind: 'ok'; tabId: number | null; windowId: number | null; url: string | null }
  | { kind: 'stale' }
  | { kind: 'error' };

/**
 * Reads the active tab with monotonic request numbering so a slow older
 * `tabs.query` response can never overwrite a newer tab address.
 */
export async function readActiveTab(
  tabsApi: { query(info: { active?: boolean; currentWindow?: boolean }): Promise<Array<{ id?: number; windowId?: number; url?: string }>> },
  tracker: RequestTracker,
): Promise<TabReadResult> {
  const reqId = tracker.next();
  try {
    const tabs = await tabsApi.query({ active: true, currentWindow: true });
    if (!tracker.isLatest(reqId)) return { kind: 'stale' };
    const active = tabs[0];
    return {
      kind: 'ok',
      tabId: typeof active?.id === 'number' ? active.id : null,
      windowId: typeof active?.windowId === 'number' ? active.windowId : null,
      url: typeof active?.url === 'string' ? active.url : null,
    };
  } catch {
    if (!tracker.isLatest(reqId)) return { kind: 'stale' };
    return { kind: 'error' };
  }
}

export type SearchListView = 'loading' | 'stale' | 'failed' | 'empty' | 'results';

/**
 * Maps search core status + visible count to a list state.
 * Never reports 'empty' while loading, stale, or failed.
 */
export function resolveSearchListState(
  status: SiteCoreStatus,
  visibleCount: number,
): SearchListView {
  if (status === 'stale') return 'stale';
  if (status === 'failed') return 'failed';
  if (status === 'idle' || status === 'loading') {
    return visibleCount > 0 ? 'results' : 'loading';
  }
  return visibleCount > 0 ? 'results' : 'empty';
}

export function isClosedSharedItem(item: VaultItemSummary): boolean {
  return item.sharedState === 'closed';
}

export function getClosedOrganisations(
  organizations: readonly SharedOrganisationSummary[] | undefined,
): string[] {
  if (!organizations || organizations.length === 0) return [];
  const names: string[] = [];
  let hasFallback = false;
  for (const org of organizations) {
    if (org.state === 'closed') {
      const trimmed = org.name.trim();
      if (!trimmed) {
        if (hasFallback) continue;
        hasFallback = true;
        names.push('your organisation');
      } else {
        names.push(trimmed);
      }
    }
  }
  return names;
}

export function formatOrgList(names: readonly string[]): string {
  if (names.length === 0) return 'your organisation';
  if (names.length === 1) return names[0]!;
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.length} organisations`;
}

export function closedOrgNoticeParts(
  names: readonly string[],
  synced: boolean,
): { title: string; body: string; showSync: boolean } {
  const label = formatOrgList(names);
  const head = `Can’t open shared logins from ${label}.`;
  if (!synced) {
    return {
      title: '',
      body: `${head} Try\u00a0syncing.`,
      showSync: true,
    };
  }
  return {
    title: head,
    body: `Syncing didn’t help. Ask whoever runs ${names.length > 2 ? 'them' : label}.`,
    showSync: false,
  };
}

export function noSeeText(org: string): string {
  const name = org.trim() || 'this organisation';
  return `You can fill this password, but ${name} doesn’t let you see or copy it.`;
}

export function noSeeFieldText(org: string): string {
  const name = org.trim() || 'This organisation';
  return `${name} doesn’t let you see this.`;
}

/**
 * Keeps held search results visible while a newer search is loading so
 * returning from an item or settings never flashes a false "Nothing matches".
 */
export function resolveSearchListItems(
  itemsById: Map<string, VaultItemSummary>,
  matches: CoreMatchResultItem[],
  status: SiteCoreStatus,
): VaultItemSummary[] {
  if (status === 'stale' || status === 'failed') return [];
  const out: VaultItemSummary[] = [];
  for (const m of matches) {
    const item = itemsById.get(m.id);
    if (item && !isClosedSharedItem(item)) out.push(item);
  }
  return out;
}

/**
 * Tracks Enter pressed while a search query is in flight so it opens
 * the first result of that exact newest search and never an older one.
 * While a sync refreshes the same search, it opens the login that was highlighted, or nothing if it is gone.
 */
export class PendingSearchEnter {
  private targetReqId = 0;
  private keptId: string | null = null;

  arm(reqId: number, keptId: string | null): void {
    this.targetReqId = reqId > 0 ? reqId : 0;
    this.keptId = keptId;
  }

  /** The login to open now that this search has its results. */
  consume(reqId: number, resultIds: string[]): string | null {
    if (this.targetReqId === 0 || this.targetReqId !== reqId) return null;
    const keptId = this.keptId;
    this.clear();
    if (keptId === null) return resultIds[0] ?? null;
    return resultIds.includes(keptId) ? keptId : null;
  }

  clear(): void {
    this.targetReqId = 0;
    this.keptId = null;
  }
}

export function shouldKeepViewOnSync(view: string, nextScreen: string): boolean {
  return (
    nextScreen === 'unlocked' &&
    (view === 'unlocked' ||
      view === 'item' ||
      view === 'settings' ||
      view === 'generator' ||
      view === 'form' ||
      view === 'tools' ||
      view === 'vaultOps' ||
      view === 'saveItem')
  );
}

export function shouldShowRetryButton(status: SiteCoreStatus): boolean {
  return status === 'stale' || status === 'failed';
}

export type CoreLockedAction =
  | { kind: 'ignore' }
  | { kind: 'apply'; screen: string }
  | { kind: 'failClosed' };

export function resolveCoreLockedAction(params: {
  visitChanged: boolean;
  currentView: string;
  stateScreen: string | null;
}): CoreLockedAction {
  const { visitChanged, currentView, stateScreen } = params;
  const showingVault =
    currentView === 'unlocked' ||
    currentView === 'item' ||
    currentView === 'settings' ||
    currentView === 'generator' ||
    currentView === 'form';
  if (visitChanged) {
    if (stateScreen && stateScreen !== 'unlocked') {
      return { kind: 'apply', screen: stateScreen };
    }
    if (!stateScreen && showingVault) {
      return { kind: 'failClosed' };
    }
    return { kind: 'ignore' };
  }
  if (stateScreen && stateScreen !== 'unlocked') {
    return { kind: 'apply', screen: stateScreen };
  }
  return { kind: 'failClosed' };
}

export function shouldBumpVisitOnScreenChange(
  prevScreen: string | undefined,
  nextScreen: string,
): boolean {
  if (!prevScreen || prevScreen === nextScreen) return false;
  const wasOpen = prevScreen === 'unlocked' || prevScreen === 'syncing';
  const isOpen = nextScreen === 'unlocked' || nextScreen === 'syncing';
  return wasOpen !== isOpen;
}

export async function fetchStateWithRetry(
  getState: () => Promise<BgResponse | null>,
): Promise<BgResponse | null> {
  const first = await getState();
  if (first?.ok) return first;
  return getState();
}

export class BusyGate {
  private token = 0;
  busy = false;

  start(): number {
    this.token++;
    this.busy = true;
    return this.token;
  }

  isOwner(token: number): boolean {
    return token === this.token;
  }

  finish(token: number): boolean {
    if (token !== this.token) return false;
    this.busy = false;
    return true;
  }

  reset(): void {
    this.token++;
    this.busy = false;
  }
}

export function mayShowVaultItems(
  view: string,
  stateScreen: string | undefined,
  itemCount: number,
): boolean {
  return (
    view === 'unlocked' ||
    view === 'item' ||
    view === 'settings' ||
    view === 'generator' ||
    stateScreen === 'unlocked' ||
    itemCount > 0
  );
}

export type SiteViewState =
  | { kind: 'not_site' }
  | { kind: 'loading'; host: string }
  | { kind: 'stale'; host: string }
  | { kind: 'failed'; host: string }
  | { kind: 'empty'; host: string }
  | { kind: 'matches'; host: string; matches: CoreMatchResultItem[]; hasHttpDowngrade: boolean };

export function parseCurrentWebsite(url: string | null | undefined): string | null {
  const parsed = parsePageUrl(url);
  return parsed ? parsed.host : null;
}

export function resolveSiteViewState(
  pageUrl: string | null | undefined,
  coreStatus: SiteCoreStatus,
  matches: CoreMatchResultItem[],
): SiteViewState {
  const host = parseCurrentWebsite(pageUrl);
  if (!host) return { kind: 'not_site' };
  if (coreStatus === 'idle' || coreStatus === 'loading') return { kind: 'loading', host };
  if (coreStatus === 'stale') return { kind: 'stale', host };
  if (coreStatus === 'failed') return { kind: 'failed', host };
  if (matches.length === 0) return { kind: 'empty', host };
  return {
    kind: 'matches',
    host,
    matches,
    hasHttpDowngrade: matches.some((m) => m.httpDowngrade),
  };
}

export interface TabGroups {
  logins: VaultItemSummary[];
  fav: VaultItemSummary[];
  cards: VaultItemSummary[];
  notes: VaultItemSummary[];
  other: VaultItemSummary[];
}

export function groupItemsByTab(items: VaultItemSummary[]): TabGroups {
  const logins: VaultItemSummary[] = [];
  const fav: VaultItemSummary[] = [];
  const cards: VaultItemSummary[] = [];
  const notes: VaultItemSummary[] = [];
  const other: VaultItemSummary[] = [];

  for (const item of items) {
    if (isClosedSharedItem(item)) continue;
    if (item.favorite) fav.push(item);
    if (item.type === 1) logins.push(item);
    else if (item.type === 2) notes.push(item);
    else if (item.type === 3) cards.push(item);
    else other.push(item);
  }
  return { logins, fav, cards, notes, other };
}

const baseLetters = new Intl.Collator(undefined, { sensitivity: 'base' });
const LATIN = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'];

/** Letter headings only pay for their space in a long list. */
export const LETTERS_FROM = 40;

export function headingLetter(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return '#';
  const cp = trimmed.codePointAt(0);
  if (cp === undefined) return '#';
  const ch = String.fromCodePoint(cp);
  // É files under E and Ł under L, the same way the list is sorted.
  const latin = LATIN.find((l) => baseLetters.compare(l, ch) === 0);
  if (latin) return latin;
  return /\p{L}/u.test(ch) ? ch.toUpperCase() : '#';
}

export type VirtualEntry =
  | { kind: 'letter'; letter: string; y: number; h: number }
  | { kind: 'row'; item: VaultItemSummary; index: number; letter: string; y: number; h: number };

export function buildVirtualEntries(
  items: VaultItemSummary[],
  showLetters: boolean,
): { entries: VirtualEntry[]; totalHeight: number } {
  const entries: VirtualEntry[] = [];
  let y = 0;
  let lastLetter = '';

  for (let i = 0; i < items.length; i++) {
    const item = items[i]!;
    const letter = showLetters ? headingLetter(item.name) : '';
    if (showLetters && letter !== lastLetter) {
      lastLetter = letter;
      entries.push({ kind: 'letter', letter, y, h: LETTER_HEIGHT });
      y += LETTER_HEIGHT;
    }
    entries.push({ kind: 'row', item, index: i, letter, y, h: ROW_HEIGHT });
    y += ROW_HEIGHT;
  }

  return { entries, totalHeight: y };
}

export function findVisibleSlice(
  entries: VirtualEntry[],
  scrollTop: number,
  viewportHeight: number,
  overscan = 4,
): { start: number; end: number } {
  const n = entries.length;
  if (n === 0) return { start: 0, end: 0 };

  // Binary search for first entry whose bottom > scrollTop
  let lo = 0;
  let hi = n - 1;
  let first = n;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const e = entries[mid]!;
    if (e.y + e.h > scrollTop) {
      first = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  if (first >= n) first = n - 1;

  const limitY = scrollTop + Math.max(viewportHeight, ROW_HEIGHT);
  let last = first;
  while (last < n && entries[last]!.y < limitY) {
    last++;
  }

  return {
    start: Math.max(0, first - overscan),
    end: Math.min(n, last + overscan),
  };
}

export function activeLetterAt(entries: VirtualEntry[], scrollTop: number): string {
  if (entries.length === 0) return '';
  let lo = 0;
  let hi = entries.length - 1;
  let best = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (entries[mid]!.y <= scrollTop) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return entries[best]!.letter;
}

export function findEntryByItemIndex(
  entries: VirtualEntry[],
  itemIndex: number,
): Extract<VirtualEntry, { kind: 'row' }> | null {
  if (itemIndex < 0) return null;
  // Entries are ordered monotonically by item index (plus interleaved letter rows).
  let lo = 0;
  let hi = entries.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    let e = entries[mid]!;
    if (e.kind === 'letter') {
      if (mid + 1 < entries.length) e = entries[mid + 1]!;
      else break;
    }
    if (e.kind !== 'row') break;
    if (e.index === itemIndex) return e;
    if (e.index < itemIndex) lo = mid + 1;
    else hi = mid - 1;
  }
  return null;
}

export interface HighlightTarget {
  section: 'site' | 'list';
  itemId: string;
}

/** Finds the highlighted login in the current rows, also when it moved to the other section. */
export function resolveHighlightIndex(
  target: HighlightTarget | null,
  siteIds: readonly string[],
  listIds: readonly string[],
  opts?: { searching?: boolean },
): { cur: number; target: HighlightTarget | null } {
  const searching = Boolean(opts?.searching);
  const sites = searching ? [] : siteIds;
  if (target) {
    const { itemId } = target;
    const inSite = sites.indexOf(itemId);
    const inList = listIds.indexOf(itemId);
    if (inSite >= 0 && (target.section === 'site' || inList < 0)) {
      return { cur: inSite, target: target.section === 'site' ? target : { section: 'site', itemId } };
    }
    if (inList >= 0) {
      return {
        cur: sites.length + inList,
        target: target.section === 'list' ? target : { section: 'list', itemId },
      };
    }
  }
  if (searching && listIds.length > 0) {
    return { cur: 0, target: { section: 'list', itemId: listIds[0]! } };
  }
  return { cur: -1, target: null };
}

export function buildRecentList(
  itemsById: ReadonlyMap<string, VaultItemSummary>,
  recentIds: readonly string[] | undefined,
  currentSiteIds: ReadonlySet<string>,
): VaultItemSummary[] {
  if (!recentIds || recentIds.length === 0) return [];
  const out: VaultItemSummary[] = [];
  const seen = new Set<string>();
  for (const id of recentIds) {
    if (seen.has(id) || currentSiteIds.has(id)) continue;
    const item = itemsById.get(id);
    if (!item || item.type !== 1 || item.error || isClosedSharedItem(item)) continue;
    seen.add(id);
    out.push(item);
    if (out.length >= 20) break;
  }
  return out;
}

export function formatItemSubtitle(item: VaultItemSummary, query: string): string {
  if (isClosedSharedItem(item)) return '';
  if (item.error) return `${itemTypeLabel(item.type)}, may be damaged`;
  const words = splitSearchWords(query);
  if (words.length > 0 && item.host) {
    const nameLower = item.name.normalize('NFC').toLowerCase();
    const userLower = item.username.normalize('NFC').toLowerCase();
    const hostLower = item.host.normalize('NFC').toLowerCase();
    const hostMatched = words.some(
      (w) => hostLower.includes(w) && !nameLower.includes(w) && !userLower.includes(w),
    );
    if (hostMatched) return item.host;
  }
  return item.username || item.host || itemTypeLabel(item.type);
}

export function formatSearchResultCount(count: number, query: string): string {
  const trimmed = query.trim();
  if (!trimmed) return '';
  if (count === 0) return `Nothing matches ${trimmed}`;
  if (count === 1) return '1 result';
  return `${count.toLocaleString('en')} results`;
}

export const SORT_MODE_LABELS: Readonly<Record<VaultSortMode, string>> = {
  name: 'Name',
  site: 'Site',
  recent: 'Recent',
  used: 'Most used',
};

export function normalizeSortMode(raw: unknown): VaultSortMode {
  return raw === 'site' || raw === 'recent' || raw === 'used' ? raw : 'name';
}

const sortCollator = new Intl.Collator(undefined, { sensitivity: 'base' });

function compareByName(a: VaultItemSummary, b: VaultItemSummary): number {
  const cmp = sortCollator.compare(a.name, b.name);
  if (cmp !== 0) return cmp;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Sorts vault items according to the persisted sort mode.
 * When `currentHost` is provided and `sortMode === 'site'`, exact host matches always rank first.
 */
export function sortVaultItems(
  items: readonly VaultItemSummary[],
  sortMode: VaultSortMode,
  usageById?: Readonly<Record<string, UsageInfo>>,
  currentHost?: string | null,
): VaultItemSummary[] {
  const out = [...items];
  const hostLc = currentHost?.toLowerCase() ?? '';
  out.sort((a, b) => {
    if (sortMode === 'site') {
      const aHost = a.host.toLowerCase();
      const bHost = b.host.toLowerCase();
      if (hostLc) {
        const aExact = aHost === hostLc ? 1 : 0;
        const bExact = bHost === hostLc ? 1 : 0;
        if (aExact !== bExact) return bExact - aExact;
      }
      const aHas = aHost ? 1 : 0;
      const bHas = bHost ? 1 : 0;
      if (aHas !== bHas) return bHas - aHas;
      if (aHost !== bHost) return aHost < bHost ? -1 : 1;
      return compareByName(a, b);
    }
    if (sortMode === 'recent') {
      const aAt = usageById?.[a.id]?.at ?? 0;
      const bAt = usageById?.[b.id]?.at ?? 0;
      if (aAt !== bAt) return bAt - aAt;
      return compareByName(a, b);
    }
    if (sortMode === 'used') {
      const aCnt = usageById?.[a.id]?.count ?? 0;
      const bCnt = usageById?.[b.id]?.count ?? 0;
      if (aCnt !== bCnt) return bCnt - aCnt;
      const aAt = usageById?.[a.id]?.at ?? 0;
      const bAt = usageById?.[b.id]?.at ?? 0;
      if (aAt !== bAt) return bAt - aAt;
      return compareByName(a, b);
    }
    return compareByName(a, b);
  });
  return out;
}

/**
 * Ranks site match entries so exact-hostname matches (siteStrength === 3) ALWAYS appear first,
 * followed by host (2), base domain (1), and non-site (0). Within each strength tier, orders by
 * the selected sort mode (usage count / recent / site / name).
 */
export function rankSiteMatches(
  matches: readonly CoreMatchResultItem[],
  itemsById: ReadonlyMap<string, VaultItemSummary>,
  usageById?: Readonly<Record<string, UsageInfo>>,
  sortMode: VaultSortMode = 'name',
): CoreMatchResultItem[] {
  const out = [...matches];
  out.sort((a, b) => {
    if (a.siteStrength !== b.siteStrength) return b.siteStrength - a.siteStrength;
    if (sortMode === 'used') {
      const aCnt = usageById?.[a.id]?.count ?? 0;
      const bCnt = usageById?.[b.id]?.count ?? 0;
      if (aCnt !== bCnt) return bCnt - aCnt;
      const aAt = usageById?.[a.id]?.at ?? 0;
      const bAt = usageById?.[b.id]?.at ?? 0;
      if (aAt !== bAt) return bAt - aAt;
    } else if (sortMode === 'recent') {
      const aAt = usageById?.[a.id]?.at ?? 0;
      const bAt = usageById?.[b.id]?.at ?? 0;
      if (aAt !== bAt) return bAt - aAt;
    }
    const ai = itemsById.get(a.id);
    const bi = itemsById.get(b.id);
    if (ai && bi) return compareByName(ai, bi);
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return out;
}

/**
 * Applies a display limit to match results without ever truncating out exact-hostname matches.
 */
export function applyLimitPreservingExact(
  matches: readonly CoreMatchResultItem[],
  limit: number,
): CoreMatchResultItem[] {
  if (!Number.isFinite(limit) || limit <= 0) return [];
  const exact = matches.filter((m) => m.siteStrength === 3);
  if (exact.length >= limit) return exact;
  const rest = matches.filter((m) => m.siteStrength !== 3);
  return [...exact, ...rest.slice(0, Math.max(0, Math.floor(limit) - exact.length))];
}
