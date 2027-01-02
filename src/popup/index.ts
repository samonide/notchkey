import { isNonLocalHttp, normalizeServerUrl, serverOriginPattern } from '../api/url.js';
import { bytesToBase64 } from '../crypto/bytes.js';
import {
  clampLockMinutes,
  CUSTOM_LOCK_MAX_MINUTES,
  CUSTOM_LOCK_MIN_MINUTES,
  DEFAULT_CUSTOM_LOCK_MINUTES,
  DEFAULT_IDLE_LOCK_MINUTES,
  formatLockReason,
  formatMinutesLabel,
  formatUntilLabel,
  isValidCustomLockMinutes,
  STAY_LABELS,
} from '../lock/state.js';
import {
  GEN_CHARSET_SYMBOLS,
  GEN_DEFAULT_LENGTH,
  GEN_DEFAULT_WORDS,
  GEN_MAX_LENGTH,
  GEN_MAX_WORDS,
  GEN_MIN_LENGTH,
  GEN_MIN_WORDS,
} from '../core/generator.js';
import { ext } from '../platform/ext.js';
import {
  applyWorkspaceMode,
  isWorkspaceTabMode,
  openOrFocusWorkspaceTab,
  shouldShowPopoutButton,
} from './workspace.js';
import { requestHostPermissions } from './permissions.js';
import type { LoginItemDetail } from '../crypto/vault.js';
import {
  INLINE_MATCHES,
  type BgInlineRequest,
  type BgInlineResponse,
  type BgInlineStateSnapshot,
  type InlineOpenMode,
  type InlineSiteMode,
} from '../types/inline.js';
import {
  effectiveInlineSiteMode,
  normalizeInlineOpenMode,
  normalizeInlineSiteMode,
  renderHomeInlineSiteBarHtml,
  renderInlineCurrentSiteModeHtml,
  renderInlineOpenModeHtml,
  renderInlineSiteOverridesHtml,
  visibleSiteModeOverrides,
} from './inline-mode-helpers.js';
import type { BgAutoSaveRequest, BgAutoSaveResponse } from '../types/autosave.js';
import { FILL_PORT, NEW_LOGIN } from '../types/messages.js';
import type {
  BgCopyValueResponse,
  BgCoreRequest,
  BgCoreResponse,
  BgDraftResponse,
  BgItemDetailResponse,
  BgItemRequest,
  BgItemResponse,
  BgOpenFormResponse,
  BgRequest,
  BgResponse,
  BgRevealSecretResponse,
  BgSaveItemsRequest,
  BgSaveItemsResponse,
  BgSaveRequest,
  BgSaveResponse,
  BgSaveStatusResponse,
  BgToolRequest,
  BgToolResponse,
  BgTotpResponse,
  BgPasskeyPopupRequest,
  BgPasskeyPopupResponse,
  BgPendingPasskeyPrompt,
  BgVaultOpsRequest,
  BgVaultOpsResponse,
  BgVerifyRepromptResponse,
  CopyTarget,
  CoreMatchResultItem,
  PopupStateSnapshot,
  SaveForm,
  SaveResult,
} from '../types/messages.js';
import {
  extractHostFromPageUrl,
  normalizeExcludedSites,
  renderPasskeyPromptBannerHtml,
  renderPasskeySettingsHtml,
  updateExcludedSiteList,
} from './passkeys-ui.js';
import {
  computeDetailActionAccess,
  computeTotpRemaining,
  formatRevisionDate,
  formatTotpCode,
  passkeyDetailText,
  renderPasswordHtml,
  resolveDetailLoadRepromptState,
  safeLaunchUrl,
  shouldReturnHomeOnRepromptCancel,
} from './detail-helpers.js';
import { EarlyTyping } from './early-typing.js';
import { FillSession } from './fill-session.js';
import {
  FILL_DONE,
  fillMessageHtml,
  fillPromptHtml,
  fillWord,
  HALF_FILLED,
  LOGIN_GONE,
  NOT_KEPT,
  NOTHING_FILLED,
  promptHtml,
  staysInBar,
} from './fill-view.js';
import { GeneratorSession, type GeneratorChoices } from './generator-session.js';
import {
  applyAutoSavePrefill,
  applyDraftChanges,
  blockedDoorForForm,
  blockedDoorForState,
  buildConflicts,
  buildLoginChanges,
  canEnterSave,
  cleanUris,
  hasChanges,
  hasNewPassword,
  hostOf,
  initialNewLoginValues,
  isReadOnly,
  keptSummary,
  mapProblemToDoor,
  mapProblemToFailure,
  shouldArmAutoCheck,
  shouldAutoCheckOnOpen,
  shouldAutoReturnToForm,
  type ConflictKey,
  type DoorKey,
  type FormValues,
  type SaveFormState,
  type SaveLead,
} from './save-session.js';
import { fillIn, SAVE_TXT } from './save-texts.js';
import {
  renderDock,
  renderDoorNote,
  renderFieldHint,
  renderInlineGen,
  renderOtherRow,
  renderPwHint,
  renderSaveFormShell,
  renderSaveUris,
  renderSignOutAsk,
} from './save-view.js';
import type {
  ClipboardClearSetting,
  KdfParams,
  StayDuration,
  ThemeMode,
  VaultItemSummary,
  VaultSortMode,
} from '../types/vault.js';
import {
  activeLetterAt,
  buildRecentList,
  buildVirtualEntries,
  BusyGate,
  closedOrgNoticeParts,
  esc,
  fetchStateWithRetry,
  findEntryByItemIndex,
  findVisibleSlice,
  formatItemSubtitle,
  formatOrgList,
  formatSearchResultCount,
  getClosedOrganisations,
  groupItemsByTab,
  highlightMatches,
  hostEnd,
  isClosedSharedItem,
  itemTypeLabel,
  mayShowVaultItems,
  noSeeFieldText,
  noSeeText,
  normalizeSortMode,
  parseCurrentWebsite,
  rankSiteMatches,
  sortVaultItems,
  PendingSearchEnter,
  queryCoreWithRetry,
  readActiveTab,
  RequestTracker,
  resolveCoreLockedAction,
  resolveSearchListItems,
  resolveSearchListState,
  resolveSiteViewState,
  shouldBumpVisitOnScreenChange,
  shouldKeepViewOnSync,
  shouldShowRetryButton,
  type HomeTab,
  type SiteCoreStatus,
  type VirtualEntry,
  LETTERS_FROM,
} from './home-helpers.js';
import { HomeSelection } from './home-selection.js';
import { icon, type IconName } from './icons.js';
import { hueStyle, plateEdge, tile } from './keycut.js';
import { clearLocalFallback } from './reset-fallback.js';
import {
  buildToolsView,
  createToolsState,
  isToolsTab,
  renderToolsSettingsEntry,
  resetToolsState,
  type ToolsActions,
  type ToolsTab,
} from './tools-view.js';
import {
  buildSaveItemDraft,
  buildSaveItemView,
  createSaveItemViewState,
  isSaveItemKind,
  itemTypeToSaveKind,
  renderItemFillCardHtml,
  renderSaveItemsSettingsEntry,
  resetSaveItemViewState,
  type ItemFillFeedback,
  type SaveItemActions,
} from './save-items-view.js';
import {
  buildVaultOpsView,
  clearVaultOpsTransientSecrets,
  createDraftField,
  createDraftUri,
  createVaultOpsState,
  isVaultOpsTab,
  renderVaultOpsSettingsEntry,
  resetVaultOpsState,
  toPlainCustomFields,
  toUriMatchEntries,
  type VaultOpsActions,
  type VaultOpsTab,
} from './vault-ops-view.js';
import { enhanceCustomSelects } from '../shared/custom-select.js';

const app = document.getElementById('app')!;

type View =
  | 'setup'
  | 'http'
  | 'weak'
  | '2fa'
  | 'locked'
  | 'syncing'
  | 'unlocked'
  | 'item'
  | 'form'
  | 'settings'
  | 'tools'
  | 'vaultOps'
  | 'saveItem'
  | 'generator'
  | 'unreadable';

// Pending credentials live ONLY in popup memory while awaiting a 2FA code, HTTP opt-in, or weak-KDF confirmation, never in storage.
interface PendingTwoFactor {
  mode: 'connect' | 'unlock';
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
  acceptedWeakKdf?: KdfParams;
  allowHttp?: boolean;
}

interface PendingHttp {
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
}

interface PendingWeakKdf {
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
  kdf: KdfParams;
  allowHttp?: boolean;
}

const ui = {
  state: null as PopupStateSnapshot | null,
  view: 'setup' as View,
  busy: false,
  reveal: false,
  error: '',
  errorField: '' as '' | 'srv' | 'mp' | 'totp' | 'pin',
  statusMsg: '',
  statusBad: false,
  copiedKey: null as string | null,
  copySeq: 0,
  saveError: '',
  customLockOpen: false,
  customLockDraft: '',
  idleLockDraft: '',
  setupDraft: { serverUrl: '', email: '' },
  unlockStay: '12h' as StayDuration,
  pending2fa: null as PendingTwoFactor | null,
  pendingHttp: null as PendingHttp | null,
  pendingWeak: null as PendingWeakKdf | null,
  readFailedCount: 0,
  resetArmed: false,
  resetFailed: false,
  // Home / search / item state — lives strictly in popup memory, never stored or logged.
  tab: 'logins' as HomeTab,
  tabUserChosen: false,
  syncedAfterClosed: false,
  homeRepromptOpen: false,
  homeRepromptItemId: null as string | null,
  homeRepromptTarget: null as CopyTarget | null,
  homeRepromptCopyKey: '',
  homeRepromptLabel: '',
  homeRepromptFocus: '',
  homeRepromptReveal: false,
  homeRepromptBusy: false,
  homeRepromptError: '',
  query: '',
  isComposing: false,
  homeScrollTop: 0,
  selectedItemId: null as string | null,
  returnFocusTarget: 'q' as 'q' | 'site' | 'row',
  returnFocusItemId: null as string | null,
  activeTabId: null as number | null,
  activeWindowId: null as number | null,
  currentPageUrl: null as string | null,
  siteCoreStatus: 'idle' as SiteCoreStatus,
  siteMatches: [] as CoreMatchResultItem[],
  pageDomain: undefined as string | null | undefined,
  /** A lock stopped a fill. The Locked screen says so once. */
  fillStopped: false,
  drawnSiteCount: 0,
  searchCoreStatus: 'idle' as SiteCoreStatus,
  searchMatches: [] as CoreMatchResultItem[],
  searchTotal: 0,
  activeSearchReqId: 0,
  /** For Enter while a search loads. null: newly typed search. An id: highlighted when a sync began to refresh it. '': refresh with nothing highlighted. */
  searchKeptId: null as string | null,
  itemsById: new Map<string, VaultItemSummary>(),
  virtualEntries: [] as VirtualEntry[],
  virtualTotalHeight: 0,
  virtualShowLetters: false,
  lastSrText: '',
  renderedSliceKey: '',
  homeMounted: false,
};

const home = new HomeSelection({
  searching: () => isSearching(),
  siteIds: () => getVisibleSiteMatches().map((x) => x.item.id),
  listIds: () => getVisibleListItems().map((x) => x.id),
});
const tabTracker = new RequestTracker();
const siteTracker = new RequestTracker();
const searchTracker = new RequestTracker();
const pendingSearchEnter = new PendingSearchEnter();
let statusTimer: ReturnType<typeof setTimeout> | null = null;
let scrollRaf = 0;
// Hold non-security redraws between pointerdown and pointerup so the browser never drops a click.
const POINTER_HOLD_MAX_MS = 5000;
let pointerIsDown = false;
let activePointerId: number | null = null;
let pointerSafetyTimer: ReturnType<typeof setTimeout> | undefined;
let pointerFlushTimer: ReturnType<typeof setTimeout> | undefined;
const earlyTyping = new EarlyTyping();
let firstScreenPending = true;
const afterPointerUp = new Map<string, () => void>();
let pendingListOpts: { resetScroll?: boolean; restoreScroll?: number } | undefined;
let pendingItemFocus: string | null = null;
let pressedFill: { id: string; tab: number | null; url: string | null; ids: string; ready: boolean; msg: typeof fill.message; ask: boolean; fId: string | null } | null = null;

const fillSiteIds = () => getVisibleSiteMatches().map((m) => m.item.id).join('\0');

function pressedFillMatches(btn: HTMLElement): boolean {
  const s = pressedFill;
  pressedFill = null;
  if (!s) return true;
  return s.id === (btn.dataset.x ?? '') && s.tab === ui.activeTabId && s.url === ui.currentPageUrl && s.ids === fillSiteIds() && s.msg === fill.message && s.ask === fill.asking && s.fId === fill.itemId;
}

function flushAfterPointerUp(): void {
  pointerFlushTimer = undefined;
  if (pointerIsDown) return;
  pressedFill = null;
  const plate = afterPointerUp.get('home-plate');
  if (plate) { afterPointerUp.delete('home-plate'); plate(); }
  const fns = [...afterPointerUp.values()];
  afterPointerUp.clear();
  for (const fn of fns) fn();
}

function clearAfterPointerUp(): void {
  pointerIsDown = false;
  activePointerId = null;
  pressedFill = null;
  afterPointerUp.clear();
  pendingListOpts = undefined;
  pendingItemFocus = null;
  clearTimeout(pointerFlushTimer);
  clearTimeout(pointerSafetyTimer);
  pointerFlushTimer = pointerSafetyTimer = undefined;
}

function whenPointerUp(key: string, fn: () => void): boolean {
  if (pointerIsDown) { afterPointerUp.set(key, fn); return true; }
  afterPointerUp.delete(key);
  return false;
}

function endPointer(deferFlush: boolean): void {
  pointerIsDown = false;
  activePointerId = null;
  clearTimeout(pointerSafetyTimer);
  pointerSafetyTimer = undefined;
  if (deferFlush) {
    if ((afterPointerUp.size > 0 || pressedFill) && !pointerFlushTimer) pointerFlushTimer = setTimeout(flushAfterPointerUp, 0);
    return;
  }
  pressedFill = null;
  clearTimeout(pointerFlushTimer);
  pointerFlushTimer = undefined;
  if (afterPointerUp.size > 0) flushAfterPointerUp();
}

const releaseIfNoButtonHeld = (e: PointerEvent) => { if (pointerIsDown && (e.buttons & 1) === 0) endPointer(false); };

window.addEventListener('pointerdown', (e: PointerEvent) => {
  earlyTyping.drop();
  if (!firstScreenPending && e.isPrimary && e.button === 0) {
    pointerIsDown = true;
    activePointerId = e.pointerId;
    clearTimeout(pointerSafetyTimer);
    pointerSafetyTimer = setTimeout(() => endPointer(false), POINTER_HOLD_MAX_MS);
    const b = e.target instanceof Element ? e.target.closest<HTMLElement>('[data-act=fill]') : null;
    pressedFill = b ? { id: b.dataset.x ?? '', tab: ui.activeTabId, url: ui.currentPageUrl, ids: fillSiteIds(), ready: ui.siteCoreStatus === 'ready', msg: fill.message, ask: fill.asking, fId: fill.itemId } : null;
  }
}, true);
// Flush on the next task so click runs synchronously on the original element before queued redraws apply.
window.addEventListener('pointerup', (e: PointerEvent) => { if (pointerIsDown && e.pointerId === activePointerId) endPointer(true); }, true);
window.addEventListener('pointercancel', (e: PointerEvent) => { if (pointerIsDown && e.pointerId === activePointerId) endPointer(false); }, true);
window.addEventListener('pointermove', releaseIfNoButtonHeld, true);
window.addEventListener('pointerover', releaseIfNoButtonHeld, true);
window.addEventListener('dragstart', () => endPointer(false), true);
window.addEventListener('contextmenu', () => endPointer(false), true);
document.addEventListener('visibilitychange', () => { if (document.hidden) endPointer(false); });
window.addEventListener('blur', () => endPointer(false));
window.addEventListener('keydown', (e: KeyboardEvent) => {
  if (pointerIsDown) endPointer(false);
  if (!earlyTyping.isActive) return;
  const active = document.activeElement;
  if (active && active !== document.body && active !== app) {
    earlyTyping.drop();
    return;
  }
  earlyTyping.onKey(e);
}, true);
window.addEventListener('compositionstart', () => { earlyTyping.drop(); }, true);

// Goes up whenever the user leaves a screen or state moves between open and locked.
let visit = 0;
const busyGate = new BusyGate();
let pendingStateChanged = false;
let stateRefreshInFlight = false;

function flushPendingStateChanged(): void {
  if (!ui.busy && pendingStateChanged) {
    pendingStateChanged = false;
    void handleStateChanged();
  }
}

function startBusy(): number {
  const token = busyGate.start();
  ui.busy = true;
  return token;
}

function clearBusyForRender(token: number): void {
  if (busyGate.isOwner(token)) {
    ui.busy = false;
  }
}

function finishBusy(token: number): void {
  if (!busyGate.finish(token)) return;
  ui.busy = false;
  flushPendingStateChanged();
}

// The sign-in this page started last. Another notchkey tab has its own.
let signInId = '';

const PASSWORD_AUTOHIDE_MS = 30_000;

const detailState = {
  visitSeq: 0,
  detailReloadSeq: 0,
  secretSeq: 0,
  totpSeq: 0,
  itemId: null as string | null,
  status: 'idle' as 'idle' | 'loading' | 'ready' | 'error',
  errorKind: '' as
    | ''
    | 'unreadable'
    | 'shared_unsupported'
    | 'invalid_protection'
    | 'not_found'
    | 'failed',
  errorMsg: '',
  detail: null as LoginItemDetail | null,
  domain: undefined as string | null | undefined,
  repromptGranted: false,
  shownPassword: null as string | null,
  passwordLoading: false,
  passwordError: '',
  shownFields: new Map<number, string>(),
  loadingFieldIndex: null as number | null,
  fieldErrors: new Map<number, string>(),
  totpStatus: 'idle' as 'idle' | 'loading' | 'ok' | 'unsupported' | 'error' | 'locked_reprompt',
  totpCode: null as string | null,
  totpDigits: 6,
  totpPeriod: 30,
  totpValidUntil: 0,
  totpError: '',
  totpReason: '',
  repromptOpen: false,
  repromptReveal: false,
  repromptBusy: false,
  repromptError: '',
  repromptPending: null as
    | null
    | { kind: 'password' }
    | { kind: 'field'; index: number }
    | { kind: 'totp' }
    | { kind: 'fav'; nextFav: boolean; fromHome: boolean; focusSelector: string }
    | { kind: 'trash' }
    | { kind: 'copy'; target: CopyTarget; copyKey: string; label: string; focusSelector: string },
  repromptReturnFocus: '[data-act=back]',
  focusTotpCopyAfterLoad: false,
  trashConfirm: false,
  trashBusy: false,
  trashError: '',
};

let passwordHideTimer: ReturnType<typeof setTimeout> | null = null;
const fieldHideTimers = new Map<number, ReturnType<typeof setTimeout>>();
let totpTurnTimer: ReturnType<typeof setTimeout> | null = null;
let totpTickTimer: ReturnType<typeof setInterval> | null = null;

function stopPasswordHideTimer(): void {
  if (passwordHideTimer !== null) {
    clearTimeout(passwordHideTimer);
    passwordHideTimer = null;
  }
}

function stopFieldHideTimer(index: number): void {
  const t = fieldHideTimers.get(index);
  if (t !== undefined) {
    clearTimeout(t);
    fieldHideTimers.delete(index);
  }
}

function stopAllFieldHideTimers(): void {
  for (const t of fieldHideTimers.values()) clearTimeout(t);
  fieldHideTimers.clear();
}

function stopTotpTimers(): void {
  detailState.totpSeq++;
  if (totpTurnTimer !== null) {
    clearTimeout(totpTurnTimer);
    totpTurnTimer = null;
  }
  if (totpTickTimer !== null) {
    clearInterval(totpTickTimer);
    totpTickTimer = null;
  }
}

function hideRevealedSecretsOnly(): void {
  detailState.secretSeq++;
  stopPasswordHideTimer();
  stopAllFieldHideTimers();
  detailState.shownPassword = null;
  detailState.passwordLoading = false;
  detailState.passwordError = '';
  detailState.shownFields.clear();
  detailState.loadingFieldIndex = null;
  detailState.fieldErrors.clear();
}

function clearDetailMemory(opts?: { notifyBackground?: boolean }): void {
  const prevItemId = detailState.itemId;
  detailState.visitSeq++;
  detailState.detailReloadSeq++;
  hideRevealedSecretsOnly();
  stopTotpTimers();
  detailState.itemId = null;
  detailState.status = 'idle';
  detailState.errorKind = '';
  detailState.errorMsg = '';
  detailState.detail = null;
  detailState.repromptGranted = false;
  detailState.totpStatus = 'idle';
  detailState.totpCode = null;
  detailState.totpDigits = 6;
  detailState.totpPeriod = 30;
  detailState.totpValidUntil = 0;
  detailState.totpError = '';
  detailState.totpReason = '';
  detailState.repromptOpen = false;
  detailState.repromptReveal = false;
  detailState.repromptBusy = false;
  detailState.repromptError = '';
  detailState.repromptPending = null;
  detailState.repromptReturnFocus = '[data-act=back]';
  detailState.focusTotpCopyAfterLoad = false;
  detailState.trashConfirm = false;
  detailState.trashBusy = false;
  detailState.trashError = '';
  if (opts?.notifyBackground && prevItemId) {
    void ext.runtime.sendMessage({ type: 'clearReprompt', itemId: prevItemId }).catch(() => {});
  }
}

function clearHomeReprompt(): void {
  ui.homeRepromptOpen = false;
  ui.homeRepromptItemId = null;
  ui.homeRepromptTarget = null;
  ui.homeRepromptCopyKey = '';
  ui.homeRepromptLabel = '';
  ui.homeRepromptFocus = '';
  ui.homeRepromptReveal = false;
  ui.homeRepromptBusy = false;
  ui.homeRepromptError = '';
}

// --- Password generator ---

const GEN_SR_DELAY_MS = 700;
const GEN_FAILED_TEXT = 'notchkey couldn’t make a new one. Try again.';
let genReturnView: 'unlocked' | 'item' | 'settings' = 'unlocked';
let genSrTimer: ReturnType<typeof setTimeout> | null = null;

const genSession = new GeneratorSession({
  send: (options) => ext.runtime.sendMessage({ type: 'generatePassword', options }),
  writeClipboard: (text) => navigator.clipboard.writeText(text),
  onChange: () => {
    if (genSession.status === 'loading' && ui.statusMsg) {
      // "Password copied" was about the result before.
      clearStatusBanner();
      ui.copiedKey = null;
      updateFooterInPlace();
    }
    updateGenerator();
    announceGenerator();
  },
});

/** Screen readers hear the result once the user stops changing options, not on every slider step. */
function announceGenerator(): void {
  if (genSrTimer) clearTimeout(genSrTimer);
  genSrTimer = null;
  const srEl = document.getElementById('gen-sr');
  if (srEl) srEl.textContent = '';
  if (genSession.status !== 'ready' && genSession.status !== 'error') return;
  genSrTimer = setTimeout(() => {
    const el = document.getElementById('gen-sr');
    if (el) el.textContent = genSession.status === 'error' ? GEN_FAILED_TEXT : genSession.value;
  }, GEN_SR_DELAY_MS);
}

/** Fills the parts that change, in place: replacing the slider would end a drag. */
function updateGenerator(): void {
  if (ui.view !== 'generator') return;
  if (whenPointerUp('generator', updateGenerator)) return;
  const out = document.getElementById('gout');
  const copyBtn = app.querySelector<HTMLButtonElement>('[data-act=copyGen]');
  const againBtn = app.querySelector<HTMLButtonElement>('[data-act=again]');
  const range = document.getElementById('len') as HTMLInputElement | null;
  const rangeOut = document.getElementById('lenv');
  if (!out || !copyBtn || !againBtn || !range || !rangeOut) return;

  const { status, value } = genSession;
  if (status === 'ready') {
    const size = value.length > 44 ? ' sm' : value.length > 26 ? ' md' : '';
    out.className = `out${size}${genSession.choices.kind === 'random' ? ' rnd' : ''}`;
    out.textContent = value;
  } else {
    out.className = 'out say';
    out.innerHTML =
      status === 'error'
        ? `${icon('alert-triangle')}<span>${GEN_FAILED_TEXT}</span>`
        : status === 'loading'
          ? '<span class="site-loading">Making a new one…</span>'
          : '';
  }

  const copied = ui.copiedKey === 'gen';
  copyBtn.disabled = status !== 'ready';
  copyBtn.innerHTML = `${icon(copied ? 'check' : 'copy', 16)}${copied ? 'Copied' : 'Copy'}`;
  againBtn.innerHTML = `${icon('refresh', 16)}${status === 'error' ? 'Try again' : 'Another'}`;
  const [n, min, max] = [Number(range.value), Number(range.min), Number(range.max)];
  rangeOut.textContent = String(n);
  range.style.setProperty('--p', `${((n - min) / (max - min)) * 100}%`);

  const active = document.activeElement;
  if (active === app || active === document.body) {
    if (status === 'ready') copyBtn.focus({ preventScroll: true });
    else if (status === 'error') againBtn.focus({ preventScroll: true });
  }
}

function openGenerator(): void {
  if (ui.view !== 'unlocked' && ui.view !== 'item' && ui.view !== 'settings') return;
  pendingSearchEnter.clear();
  clearDetailMemory({ notifyBackground: true });
  clearHomeReprompt();
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.editReprompt = null;
  clearStatusBanner();
  ui.saveError = '';
  ui.copiedKey = null;
  ui.copySeq++;
  if (ui.view === 'unlocked' && !isSearching()) {
    const listEl = document.getElementById('list');
    if (listEl) ui.homeScrollTop = listEl.scrollTop;
  }
  genReturnView = ui.view;
  ui.view = 'generator';
  render();
  void genSession.request();
}

function leaveGenerator(): void {
  genSession.close();
  clearStatusBanner();
  ui.copiedKey = null;
  if (genReturnView === 'unlocked') {
    ui.returnFocusTarget = 'q';
    returnToHome();
    if (home.target) refreshSelectionVisuals(true);
    return;
  }
  ui.view = genReturnView;
  const item = ui.selectedItemId ? ui.itemsById.get(ui.selectedItemId) : undefined;
  if (ui.view === 'item' && item?.type === 1 && !item.error && !isClosedSharedItem(item)) {
    void loadLoginDetail(item.id, { focusSelector: '[data-act=gen]' });
  } else {
    render('[data-act=gen]');
  }
}

async function copyGenerated(): Promise<void> {
  const label = genSession.choices.kind === 'words' ? 'Words copied' : 'Password copied';
  const result = await genSession.copy();
  if (result === 'copied') flashStatus(label, undefined, 'gen');
  else if (result === 'refused') flashStatus('Not copied. Press copy again.', undefined, null);
}

function clearHomeMemory(): void {
  genSession.close();
  fill.onLock();
  clearDetailMemory({ notifyBackground: false });
  clearHomeReprompt();
  clearInlineUiMemory();
  clearPasskeyUiMemory();
  resetToolsState(toolsState);
  vaultOpsTrashSeq++;
  resetVaultOpsState(vaultOpsState);
  resetSaveItemViewState(saveItemState);
  itemFillFeedback = null;
  ui.copiedKey = null;
  ui.copySeq++;
  tabTracker.invalidate();
  siteTracker.invalidate();
  searchTracker.invalidate();
  pendingSearchEnter.clear();
  ui.activeSearchReqId = 0;
  ui.searchKeptId = null;
  ui.tab = 'logins';
  ui.tabUserChosen = false;
  ui.syncedAfterClosed = false;
  ui.query = '';
  ui.isComposing = false;
  home.clear();
  ui.homeScrollTop = 0;
  ui.selectedItemId = null;
  ui.returnFocusTarget = 'q';
  ui.returnFocusItemId = null;
  ui.activeTabId = null;
  ui.activeWindowId = null;
  ui.currentPageUrl = null;
  ui.siteCoreStatus = 'idle';
  ui.siteMatches = [];
  ui.drawnSiteCount = 0;
  ui.searchCoreStatus = 'idle';
  ui.searchMatches = [];
  ui.searchTotal = 0;
  ui.itemsById.clear();
  ui.virtualEntries = [];
  ui.virtualTotalHeight = 0;
  ui.virtualShowLetters = false;
  ui.lastSrText = '';
  ui.renderedSliceKey = '';
  ui.homeMounted = false;
  clearSaveMemory(false);
  if (scrollRaf) {
    cancelAnimationFrame(scrollRaf);
    scrollRaf = 0;
  }
}

// --- Add/edit personal login state (secrets live strictly in popup memory; drafts are encrypted in background). ---

interface DraftInfo {
  form: SaveForm;
  name: string;
  host: string;
  phase: 'edit' | 'saving' | 'unsure';
  checkAfter: number;
  protected: boolean;
}

const saveUi = {
  form: null as SaveFormState | null,
  serverPwText: null as string | null,
  editBusy: false,
  door: null as DoorKey | null,
  doorAddresses: [] as string[],
  doorItemId: null as string | null,
  staleSavedItemId: null as string | null,
  draftInfo: null as DraftInfo | null,
  draftLost: false,
  lockedHasDraft: false,
  askOut: false,
  editReprompt: null as {
    itemId: string;
    mode: 'edit' | 'back';
    lead: SaveLead;
    error: string;
    reveal: boolean;
    busy: boolean;
  } | null,
  gen: {
    kind: 'random',
    length: GEN_DEFAULT_LENGTH,
    words: GEN_DEFAULT_WORDS,
    caps: true,
    num: true,
    sym: true,
  } as GeneratorChoices,
  lastSayText: '',
  copiedKey: '' as '' | 'copynew',
  draftSeq: 0,
  genSeq: 0,
  draftFlushTimer: null as ReturnType<typeof setTimeout> | null,
  draftPutChain: Promise.resolve(),
  slowTimer: null as ReturnType<typeof setTimeout> | null,
  autoCheckTimer: null as ReturnType<typeof setTimeout> | null,
  copyTimer: null as ReturnType<typeof setTimeout> | null,
};

function stopSaveTimers(): void {
  if (saveUi.slowTimer !== null) {
    clearTimeout(saveUi.slowTimer);
    saveUi.slowTimer = null;
  }
  if (saveUi.autoCheckTimer !== null) {
    clearTimeout(saveUi.autoCheckTimer);
    saveUi.autoCheckTimer = null;
  }
  if (saveUi.draftFlushTimer !== null) {
    clearTimeout(saveUi.draftFlushTimer);
    saveUi.draftFlushTimer = null;
  }
  if (saveUi.copyTimer !== null) {
    clearTimeout(saveUi.copyTimer);
    saveUi.copyTimer = null;
  }
}

function clearSaveMemory(clearLockedFacts = true): void {
  stopSaveTimers();
  saveUi.form = null;
  saveUi.serverPwText = null;
  saveUi.editBusy = false;
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.draftInfo = null;
  saveUi.editReprompt = null;
  saveUi.genSeq++;
  saveUi.lastSayText = '';
  saveUi.copiedKey = '';
  saveUi.askOut = false;
  if (clearLockedFacts) {
    saveUi.lockedHasDraft = false;
    saveUi.draftLost = false;
    saveUi.staleSavedItemId = null;
  }
}

async function sendSave<T extends BgSaveResponse>(req: BgSaveRequest): Promise<T | null> {
  try {
    return ((await ext.runtime.sendMessage(req)) as T | undefined) ?? null;
  } catch {
    return null;
  }
}

function saveServerHost(): string {
  return ui.state?.serverHost || 'your server';
}

function syncDraftInfoFromForm(s: SaveFormState | null): void {
  if (!s) return;
  saveUi.draftInfo = {
    form: s.form,
    name: s.reprompt ? '' : s.v.name || SAVE_TXT.newT.t,
    host: s.reprompt ? '' : s.host || hostOf(s.v.uris[0] || ''),
    phase: s.phase === 'saving' || s.phase === 'checking' ? 'saving' : s.phase === 'unsure' ? 'unsure' : 'edit',
    checkAfter: s.checkAfter,
    protected: s.reprompt,
  };
}

function focusSave(selector: string): void {
  const el = app.querySelector<HTMLElement>(selector);
  el?.focus({ preventScroll: window.innerHeight > 480 });
}

function drawSaveFormAfterPointer(): void {
  if (!whenPointerUp('save-form', aroundSaveForm)) aroundSaveForm();
}

function applyLockedDraftFlag(hasDraft: boolean): void {
  if (hasDraft === saveUi.lockedHasDraft) return;
  saveUi.lockedHasDraft = hasDraft;
  if (!saveUi.askOut || ui.view !== 'locked') return;
  const draw = () => {
    if (saveUi.askOut && ui.view === 'locked') {
      render('[data-act=nout]');
      app.querySelector<HTMLElement>('.ask')?.scrollIntoView({ block: 'nearest' });
    }
  };
  if (!whenPointerUp('locked-ask', draw)) draw();
}

function armSlowTimer(): void {
  if (saveUi.slowTimer !== null) clearTimeout(saveUi.slowTimer);
  const f = saveUi.form;
  if (!f || f.phase !== 'saving' || f.slow) return;
  saveUi.slowTimer = setTimeout(() => {
    saveUi.slowTimer = null;
    if (saveUi.form === f && f.phase === 'saving') {
      f.slow = true;
      drawSaveFormAfterPointer();
    }
  }, 3000);
}

function armAutoCheckTimer(): void {
  if (saveUi.autoCheckTimer !== null) {
    clearTimeout(saveUi.autoCheckTimer);
    saveUi.autoCheckTimer = null;
  }
  const f = saveUi.form;
  if (!f || !shouldArmAutoCheck(f)) return;
  const waitMs = Math.max(0, f.checkAfter - Date.now());
  saveUi.autoCheckTimer = setTimeout(() => {
    saveUi.autoCheckTimer = null;
    const run = () => {
      if (saveUi.form === f && ui.view === 'form' && f.phase === 'unsure') {
        void checkSaveNow(true);
      }
    };
    if (!whenPointerUp('save-auto-check', run)) run();
  }, waitMs);
}

function drawSaveUris(): void {
  const f = saveUi.form;
  const wrap = document.getElementById('uris');
  if (!f || !wrap) return;
  wrap.innerHTML = renderSaveUris(f);
  f.v.uris.forEach((u, i) => {
    const input = document.getElementById(`e-uri${i}`) as HTMLInputElement | null;
    if (input) input.value = u;
  });
}

function aroundSaveForm(): void {
  const f = saveUi.form;
  if (ui.view !== 'form' || !f) return;
  const active = document.activeElement as HTMLElement | null;
  const keepSel =
    active && active !== document.body && !active.id?.startsWith('e-') && active.dataset?.act
      ? `[data-act="${CSS.escape(active.dataset.act)}"]${active.dataset.x ? `[data-x="${CSS.escape(active.dataset.x)}"]` : ''}`
      : active?.id === 's-len'
        ? '#s-len'
        : active?.dataset?.sg
          ? `[data-sg="${CSS.escape(active.dataset.sg)}"]`
          : null;

  const h = hostOf(f.v.uris[0] || '');
  const eh = document.getElementById('eh');
  if (eh) {
    const colored = Boolean(f.id && h);
    eh.className = `plate hue${colored ? '' : ' blank'}`;
    if (colored) eh.setAttribute('style', hueStyle(h));
    else eh.removeAttribute('style');
    const title = f.id ? esc(fillIn(SAVE_TXT.editT.t, { name: f.base0 })) : SAVE_TXT.newT.t;
    const ro = isReadOnly(f.phase);
    const backOff = ro && f.phase !== 'unsure' ? 'disabled' : '';
    eh.innerHTML = `<div class="eh"><button type="button" class="ib" data-act="saveLeave" aria-label="${BACK_LABEL}" title="${BACK_LABEL}" ${backOff}>${icon('arrow-left')}</button><h1 class="trunc" dir="auto">${title}</h1></div>${plateEdge(h, 400, { blank: !colored })}`;
  }

  const ro = isReadOnly(f.phase);
  for (const [k, val] of [
    ['name', f.v.name],
    ['user', f.v.user],
    ['pw', f.v.pw],
    ['notes', f.v.notes],
  ] as const) {
    const el = document.getElementById(`e-${k}`) as HTMLInputElement | HTMLTextAreaElement | null;
    if (!el) continue;
    if (el.value !== val) el.value = val;
    el.readOnly = ro;
  }
  app.querySelectorAll<HTMLInputElement>('[data-u]').forEach((el) => {
    el.readOnly = ro;
  });
  const pwInput = document.getElementById('e-pw') as HTMLInputElement | null;
  if (pwInput) {
    pwInput.type = f.reveal ? 'text' : 'password';
    pwInput.placeholder = f.theirs?.pw?.swapped && !f.v.pw ? 'Kept from your server' : '';
  }

  const pwb = document.getElementById('pwb');
  if (pwb) {
    const eye = f.v.pw
      ? `<button type="button" class="ib" data-act="saveReveal" aria-label="${f.reveal ? 'Hide password' : 'Show password'}" title="${f.reveal ? 'Hide password' : 'Show password'}">${icon(f.reveal ? 'eye-off' : 'eye')}</button>`
      : '';
    const cp =
      f.gen && hasNewPassword(f)
        ? `<button type="button" class="ib${saveUi.copiedKey === 'copynew' ? ' ok' : ''}" data-act="saveCopyNew" aria-label="Copy password" title="Copy password">${icon(saveUi.copiedKey === 'copynew' ? 'check' : 'copy')}</button>`
        : '';
    const dice = ro
      ? ''
      : `<button type="button" class="ib" data-act="saveDice" aria-label="${SAVE_TXT.gen.t}" title="${SAVE_TXT.gen.t}" aria-expanded="${f.open}">${icon('dice')}</button>`;
    pwb.innerHTML = eye + cp + dice;
  }

  const ginSlot = document.getElementById('gin');
  if (ginSlot) {
    const ginKey = JSON.stringify([f.open, saveUi.gen.kind, ro]);
    if (ginSlot.dataset.k !== ginKey) {
      ginSlot.innerHTML = renderInlineGen(f, saveUi.gen);
      ginSlot.dataset.k = ginKey;
    }
  }

  const bName = document.getElementById('b-name');
  if (bName) bName.classList.toggle('bad', f.noName);
  const hName = document.getElementById('h-name');
  if (hName) {
    hName.innerHTML = f.noName
      ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${SAVE_TXT.needName.t}</p>`
      : renderOtherRow(f, 'name', saveUi.serverPwText);
  }
  const hUser = document.getElementById('h-user');
  if (hUser) hUser.innerHTML = renderFieldHint(f, 'user', saveUi.serverPwText);
  const hNotes = document.getElementById('h-notes');
  if (hNotes) hNotes.innerHTML = renderFieldHint(f, 'notes', saveUi.serverPwText);
  const hUris = document.getElementById('h-uris');
  if (hUris) hUris.innerHTML = renderOtherRow(f, 'uris', saveUi.serverPwText);
  const hPw = document.getElementById('h-pw');
  if (hPw) hPw.innerHTML = renderPwHint(f, saveUi.serverPwText);

  const dock = document.getElementById('dock');
  if (dock) {
    dock.innerHTML = renderDock(f, saveServerHost(), document.activeElement?.id === 'e-notes');
  }

  const sayText = document.getElementById('say')?.textContent ?? '';
  if (sayText && sayText !== saveUi.lastSayText && window.innerHeight <= 480) {
    requestAnimationFrame(() => document.getElementById('say')?.scrollIntoView({ block: 'nearest' }));
  }
  saveUi.lastSayText = sayText;

  if (keepSel) app.querySelector<HTMLElement>(keepSel)?.focus({ preventScroll: true });
}

function settleSaveEditState(f: SaveFormState): void {
  if (f.phase === 'failed' && f.why !== 'nsKeys' && f.why !== 'deleted') {
    f.phase = 'edit';
    f.why = null;
    f.httpStatus = null;
  }
  f.lead = null;
  f.noName = false;
}

function flushDraftNow(): Promise<void> {
  if (saveUi.draftFlushTimer !== null) {
    clearTimeout(saveUi.draftFlushTimer);
    saveUi.draftFlushTimer = null;
  }
  const f = saveUi.form;
  if (!f || isReadOnly(f.phase)) return Promise.resolve();
  const snapshot = {
    form: f.form,
    base: f.conflictRev ?? f.baseRev,
    changes: buildLoginChanges(f),
  };
  saveUi.draftPutChain = saveUi.draftPutChain.then(async () => {
    if (!saveUi.form || saveUi.form !== f || isReadOnly(f.phase)) return;
    const res = await sendSave<BgDraftResponse>({
      type: 'putDraft',
      form: snapshot.form,
      rev: f.rev,
      base: snapshot.base,
      changes: snapshot.changes,
    });
    if (!res) return;
    if (!res.ok) {
      if (res.reason === 'locked') {
        void handleStateChanged();
        return;
      }
      if (res.reason === 'behind' && typeof res.rev === 'number') {
        f.rev = res.rev;
      }
      return;
    }
    if (saveUi.form === f) {
      f.rev = res.rev;
      syncDraftInfoFromForm(f);
    }
  });
  return saveUi.draftPutChain;
}

function scheduleDraftPut(): void {
  if (saveUi.draftFlushTimer !== null) clearTimeout(saveUi.draftFlushTimer);
  saveUi.draftFlushTimer = setTimeout(() => {
    saveUi.draftFlushTimer = null;
    void flushDraftNow();
  }, 120);
}

function mountSaveForm(state: SaveFormState, focusSelector: string): void {
  endPointer(false);
  fill.cancel();
  clearDetailMemory({ notifyBackground: false });
  clearHomeReprompt();
  clearStatusBanner();
  saveUi.serverPwText = null;
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.editReprompt = null;
  saveUi.genSeq++;
  saveUi.form = state;
  saveUi.lastSayText = '';
  syncDraftInfoFromForm(state);
  ui.view = 'form';
  render(focusSelector);
  armSlowTimer();
  armAutoCheckTimer();
}

function buildStateFromOpen(
  res: Extract<BgOpenFormResponse, { ok: true }>,
  opts: { lead: SaveLead; status?: { saving: boolean; result: SaveResult | null } },
): SaveFormState {
  const isNew = res.values === null;
  const initNew = initialNewLoginValues(ui.currentPageUrl);
  const base: FormValues = isNew
    ? { name: initNew.name, user: '', pw: '', uris: [initNew.uri], notes: '' }
    : {
        name: res.values!.name,
        user: res.values!.username,
        pw: '',
        uris: res.values!.uris.length > 0 ? [...res.values!.uris] : [''],
        notes: res.values!.notes,
      };
  const baseUris = isNew ? [initNew.uri].filter(Boolean) : [...res.values!.uris];
  const applied = res.draft
    ? applyDraftChanges(base, baseUris, res.draft.changes, isNew)
    : {
        v: { ...base, uris: [...base.uris] },
        uriRows: base.uris.map((u) => ({ was: isNew ? null : u, uri: u })),
        pwTouched: false,
      };
  const host = isNew
    ? hostOf(applied.v.uris[0] || '') || initNew.host
    : hostOf(applied.v.uris[0] || '') || hostOf(res.values!.uris[0] || '');

  const formState: SaveFormState = {
    form: res.form,
    id: isNew ? null : res.form,
    baseRev: res.draft ? res.draft.base : res.revision,
    rev: res.rev,
    base0: isNew ? '' : res.values!.name,
    host,
    base,
    v: applied.v,
    uriRows: applied.uriRows,
    baseUris,
    baseHasPw: !isNew && res.values!.hasPassword,
    pwTouched: applied.pwTouched,
    reprompt: Boolean(res.values?.reprompt),
    keep: isNew ? '' : keptSummary(res.values!),
    phase: 'edit',
    why: null,
    lead: opts.lead,
    gen: false,
    open: false,
    reveal: false,
    copied: false,
    noName: false,
    asking: false,
    slow: false,
    sentAt: 0,
    checkAfter: 0,
    theirs: null,
    updated: [],
    showO: false,
    conflictRev: null,
    autoCheckPending: false,
    dirtyAtOpen: Boolean(res.draft && Object.keys(res.draft.changes).length > 0),
  };

  if (opts.status?.saving) {
    formState.phase = 'saving';
    formState.slow = true;
    formState.lead = null;
  } else if (opts.status?.result) {
    const r = opts.status.result;
    if (r.kind === 'unsure') {
      formState.phase = 'unsure';
      formState.why = r.notThereYet ? 'unsureWait' : 'unsure';
      formState.checkAfter = r.checkAfter;
      formState.lead = null;
    } else if (r.kind === 'changed' && r.current && !r.needsPassword) {
      applyChangedResultToState(formState, r);
      formState.lead = null;
    } else if (r.kind === 'notSaved') {
      formState.phase = 'failed';
      formState.why = mapProblemToFailure(r.reason);
      formState.httpStatus = r.httpStatus ?? null;
      formState.lead = null;
    }
  } else if (res.draft && !isNew && res.draft.base !== res.revision) {
    const built = buildConflicts(formState, res.values!, res.draft.changed);
    if (Object.keys(built.theirs).length > 0 || built.updated.length > 0) {
      formState.phase = 'changed';
      formState.theirs = built.theirs;
      formState.updated = built.updated;
      formState.base = built.nextBase;
      formState.baseUris = built.nextBaseUris;
      formState.baseHasPw = built.nextBaseHasPw;
      formState.v = built.nextV;
      formState.uriRows = built.nextUriRows;
      formState.conflictRev = res.revision;
      formState.lead = null;
    }
  }

  // Never let a generated password stay visible after reopening.
  formState.reveal = false;
  return formState;
}

function applyChangedResultToState(
  f: SaveFormState,
  r: Extract<SaveResult, { kind: 'changed' }>,
): void {
  if (!r.current) {
    f.phase = 'failed';
    f.why = 'nsLocal';
    f.httpStatus = null;
    return;
  }
  const built = buildConflicts(f, r.current, r.changed);
  f.phase = 'changed';
  f.theirs = built.theirs;
  f.updated = built.updated;
  f.base = built.nextBase;
  f.baseUris = built.nextBaseUris;
  f.baseHasPw = built.nextBaseHasPw;
  f.v = built.nextV;
  f.uriRows = built.nextUriRows;
  f.conflictRev = r.revision;
  f.gen = f.gen && hasNewPassword(f);
  f.open = false;
  f.asking = false;
}

function applySaveResult(result: SaveResult, auto = false): void {
  const f = saveUi.form;
  if (!f) return;
  stopSaveTimers();
  if (result.kind === 'saved') {
    const savedId = result.id;
    const isBehind = result.copy === 'behind';
    saveUi.form = null;
    saveUi.draftInfo = null;
    saveUi.serverPwText = null;
    saveUi.staleSavedItemId = isBehind ? savedId : null;
    ui.selectedItemId = savedId;
    clearDetailMemory({ notifyBackground: false });
    ui.view = 'item';
    if (!isBehind) {
      ui.copiedKey = null;
      flashStatus(SAVE_TXT.saved.t);
    }
    void send({ type: 'getState' }).then((res) => {
      if (res.ok) {
        applySnapshot(res.state, true);
        if (ui.view === 'item' && ui.selectedItemId === savedId) {
          void loadLoginDetail(savedId, { focusSelector: auto ? '[data-act=back]' : isSiteLogin(savedId) ? '[data-act=fill]' : '[data-act=back]' });
        }
      }
    });
    render(auto ? '[data-act=back]' : '[data-act=back]');
    return;
  }

  if (result.kind === 'unsure') {
    f.phase = 'unsure';
    f.checkAfter = result.checkAfter;
    const early = Date.now() < result.checkAfter;
    f.why = result.notThereYet ? (early ? 'unsureWait' : 'unsure') : f.why === 'unsure' || f.why === 'unsureWait' || f.why === 'unsure2' ? 'unsure2' : 'unsure';
    syncDraftInfoFromForm(f);
    drawSaveUris();
    aroundSaveForm();
    armAutoCheckTimer();
    focusSave(auto ? '#say' : '[data-act=saveCheck]');
    return;
  }

  if (result.kind === 'changed') {
    if (result.needsPassword) {
      // Never reveal values of a reprompt-protected login before verification.
      const itemId = result.id;
      saveUi.form = null;
      saveUi.draftInfo = {
        form: itemId,
        name: '',
        host: '',
        phase: 'edit',
        checkAfter: 0,
        protected: true,
      };
      openEditReprompt(itemId, 'back', null);
      return;
    }
    applyChangedResultToState(f, result);
    saveUi.serverPwText = null;
    syncDraftInfoFromForm(f);
    drawSaveUris();
    aroundSaveForm();
    const firstKey = Object.keys(f.theirs ?? {})[0] as ConflictKey | undefined;
    const targetKey = firstKey ?? f.updated[0];
    const focusSel =
      targetKey === 'uris'
        ? '#e-uri0'
        : targetKey
          ? `#e-${targetKey}`
          : '.bar .solid';
    focusSave(auto ? '#say' : focusSel);
    return;
  }

  // notSaved
  if (result.reason === 'locked') {
    void handleStateChanged();
    return;
  }
  f.phase = 'failed';
  f.why = mapProblemToFailure(result.reason);
  f.httpStatus = result.httpStatus ?? null;
  f.asking = false;
  syncDraftInfoFromForm(f);
  drawSaveUris();
  aroundSaveForm();
  focusSave(auto ? '#say' : '.bar .solid');
}

async function submitSaveForm(): Promise<void> {
  const f = saveUi.form;
  if (!f || !['edit', 'failed', 'changed'].includes(f.phase) || f.asking) return;
  if (!hasChanges(f) && f.why !== 'deleted') {
    if (f.phase === 'changed' && f.id) void dropSaveForm();
    return;
  }
  if (!f.v.name.trim()) {
    f.noName = true;
    aroundSaveForm();
    focusSave('#e-name');
    return;
  }
  await flushDraftNow();
  if (saveUi.form !== f) return;
  const changes = buildLoginChanges(f);
  const base = f.conflictRev ?? f.baseRev;
  f.phase = 'saving';
  f.sentAt = Date.now();
  f.why = null;
  f.httpStatus = null;
  f.open = false;
  f.lead = null;
  f.theirs = null;
  f.updated = [];
  f.slow = false;
  syncDraftInfoFromForm(f);
  drawSaveUris();
  aroundSaveForm();
  armSlowTimer();

  const res = await sendSave<SaveResult>({
    type: 'save',
    form: f.form,
    rev: f.rev,
    base,
    changes,
  });
  if (saveUi.form !== f) return;
  if (!res) {
    applySaveResult({ kind: 'unsure', checkAfter: f.sentAt + 30_000 });
    return;
  }
  applySaveResult(res);
}

async function checkSaveNow(auto = false): Promise<void> {
  const f = saveUi.form;
  if (!f) return;
  if (saveUi.autoCheckTimer !== null) {
    clearTimeout(saveUi.autoCheckTimer);
    saveUi.autoCheckTimer = null;
  }
  f.phase = 'checking';
  aroundSaveForm();
  const res = await sendSave<SaveResult>({ type: 'checkSave', form: f.form });
  if (saveUi.form !== f) return;
  if (!res) {
    applySaveResult({ kind: 'unsure', checkAfter: f.checkAfter || Date.now() + 30_000 }, auto);
    return;
  }
  applySaveResult(res, auto);
}

async function generateIntoSaveForm(): Promise<boolean> {
  const f = saveUi.form;
  if (!f || isReadOnly(f.phase)) return false;
  const seq = ++saveUi.genSeq;
  await flushDraftNow();
  if (saveUi.form !== f || saveUi.genSeq !== seq) return false;
  const { kind, length, words, caps, num, sym } = saveUi.gen;
  const options = kind === 'random' ? { kind, length, caps, num, sym } : { kind, words, caps, num };
  const changes = buildLoginChanges(f);
  const res = await sendSave<BgDraftResponse>({
    type: 'generateIntoDraft',
    form: f.form,
    rev: f.rev,
    base: f.conflictRev ?? f.baseRev,
    changes,
    options,
  });
  if (!res || saveUi.form !== f || saveUi.genSeq !== seq) return false;
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleStateChanged();
      return false;
    }
    if (res.reason === 'behind' && typeof res.rev === 'number') {
      f.rev = res.rev;
    }
    return false;
  }
  if (!res.value) return false;
  // Password is already written to the encrypted draft before we show it or allow Copy.
  f.rev = res.rev;
  f.v.pw = res.value;
  f.pwTouched = true;
  f.gen = true;
  f.reveal = true;
  f.copied = false;
  settleSaveEditState(f);
  syncDraftInfoFromForm(f);
  aroundSaveForm();
  return true;
}

function leaveSaveForm(): void {
  const f = saveUi.form;
  if (!f || f.phase === 'saving' || f.phase === 'checking') return;
  if (f.phase === 'unsure') {
    syncDraftInfoFromForm(f);
    saveUi.form = null;
    stopSaveTimers();
    returnToHome();
    return;
  }
  if (hasChanges(f) && !f.asking) {
    f.asking = true;
    aroundSaveForm();
    focusSave('[data-act=saveStay]');
    return;
  }
  if (f.asking) {
    f.asking = false;
    aroundSaveForm();
    focusSave(f.phase === 'edit' || f.phase === 'changed' ? '#e-name' : '.bar .solid');
    return;
  }
  void dropSaveForm();
}

async function dropSaveForm(): Promise<void> {
  const f = saveUi.form;
  if (!f) return;
  stopSaveTimers();
  const id = f.id;
  await flushDraftNow();
  await sendSave<BgDraftResponse>({ type: 'discardForm', form: f.form, rev: f.rev });
  saveUi.form = null;
  saveUi.draftInfo = null;
  saveUi.serverPwText = null;
  if (id) {
    ui.selectedItemId = id;
    ui.view = 'item';
    void loadLoginDetail(id, { focusSelector: '[data-act=editItem]' });
  } else {
    returnToHome();
  }
}

async function saveDeletedAsNew(): Promise<void> {
  const f = saveUi.form;
  if (!f || !f.id) return;
  await flushDraftNow();
  const res = await sendSave<BgDraftResponse>({ type: 'draftToNew', form: f.form, rev: f.rev });
  if (!res || !res.ok) {
    if (res && res.reason === 'reprompt_required') {
      openEditReprompt(f.id, 'back', null);
    } else {
      f.phase = 'failed';
      f.why = 'nsLocal';
      f.httpStatus = null;
      aroundSaveForm();
    }
    return;
  }
  const opened = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId: null });
  if (!opened || !opened.ok) {
    if (opened?.reason === 'reprompt_required') {
      openEditReprompt(f.id, 'back', null);
    }
    return;
  }
  const next = buildStateFromOpen(opened, { lead: null });
  mountSaveForm(next, '#e-name');
  void submitSaveForm();
}

function openEditReprompt(itemId: string, mode: 'edit' | 'back', lead: SaveLead): void {
  clearDetailMemory({ notifyBackground: false });
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.editReprompt = {
    itemId,
    mode,
    lead,
    error: '',
    reveal: false,
    busy: false,
  };
  ui.selectedItemId = itemId;
  ui.view = 'item';
  render('#rmp');
  document.getElementById('erf')?.scrollIntoView({ block: 'nearest' });
}

function closeEditReprompt(): void {
  const input = document.getElementById('rmp') as HTMLInputElement | null;
  if (input) input.value = '';
  const wasItem = saveUi.editReprompt?.itemId ?? ui.selectedItemId;
  saveUi.editReprompt = null;
  if (wasItem && ui.itemsById.has(wasItem)) {
    ui.selectedItemId = wasItem;
    ui.view = 'item';
    void loadLoginDetail(wasItem, { focusSelector: '[data-act=editItem]' });
  } else {
    returnToHome();
  }
}

async function handleEditRepromptSubmit(): Promise<void> {
  const er = saveUi.editReprompt;
  if (!er || er.busy) return;
  const input = document.getElementById('rmp') as HTMLInputElement | null;
  const masterPassword = input?.value ?? '';
  if (!masterPassword) {
    er.error = 'Enter your master password.';
    render('#rmp');
    return;
  }
  er.busy = true;
  er.error = '';
  render(null);
  const res = await sendSave<BgOpenFormResponse>({
    type: 'openForm',
    itemId: er.itemId,
    masterPassword,
  });
  if (saveUi.editReprompt !== er) return;
  er.busy = false;
  if (!res) {
    er.error = 'notchkey didn’t answer. Try again.';
    render('#rmp');
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleStateChanged();
      return;
    }
    er.error = res.error;
    render('#rmp');
    if (res.reason === 'wrong_password') {
      const next = document.getElementById('rmp') as HTMLInputElement | null;
      if (next) next.value = '';
    }
    return;
  }
  saveUi.editReprompt = null;
  const formState = buildStateFromOpen(res, {
    lead: er.mode === 'back' ? er.lead : null,
  });
  mountSaveForm(formState, er.mode === 'back' && formState.phase === 'edit' ? '#e-user' : '#e-name');
}

async function startAddLogin(): Promise<void> {
  if (saveUi.draftInfo) {
    await continueExistingDraft('oneFirst');
    return;
  }
  const block = blockedDoorForState(ui.state);
  if (block) {
    flashStatus(block === 'dOffline' ? SAVE_TXT.addOffline.t : SAVE_TXT.addStop.t, '[data-act=add]', null);
    ui.statusBad = true;
    updateHomeFooter();
    return;
  }
  const started = visit;
  const res = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId: null });
  if (started !== visit) return;
  if (!res) {
    flashStatus('notchkey didn’t answer. Try again.', '[data-act=add]', null);
    ui.statusBad = true;
    updateHomeFooter();
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleStateChanged();
      return;
    }
    const door = mapProblemToDoor(res.reason);
    flashStatus(door === 'dOffline' ? SAVE_TXT.addOffline.t : SAVE_TXT.addStop.t, '[data-act=add]', null);
    ui.statusBad = true;
    updateHomeFooter();
    return;
  }
  const blockForm = blockedDoorForForm(res.blocked);
  if (blockForm) {
    flashStatus(SAVE_TXT.addStop.t, '[data-act=add]', null);
    ui.statusBad = true;
    updateHomeFooter();
    return;
  }
  const next = buildStateFromOpen(res, { lead: null });
  mountSaveForm(next, next.host ? '#e-user' : '#e-name');
}

async function startEditLogin(itemId: string): Promise<void> {
  if (saveUi.draftInfo) {
    if (saveUi.draftInfo.form === itemId) {
      await continueExistingDraft('back');
      return;
    }
    await continueExistingDraft('oneFirst');
    return;
  }
  const item = ui.itemsById.get(itemId);
  if (item?.shared) {
    saveUi.door = 'dShared';
    saveUi.doorAddresses = [];
    saveUi.doorItemId = itemId;
    renderItemPreservingScroll('[data-act=editItem]');
    document.getElementById('door')?.scrollIntoView({ block: 'nearest' });
    return;
  }
  const block = blockedDoorForState(ui.state);
  saveUi.editBusy = true;
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  updateFooterInPlace();
  const started = visit;
  const res = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId });
  saveUi.editBusy = false;
  if (started !== visit) return;
  if (!res) {
    updateFooterInPlace();
    flashStatus('notchkey didn’t answer. Try again.', '[data-act=editItem]', null);
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleStateChanged();
      return;
    }
    if (res.reason === 'reprompt_required') {
      openEditReprompt(itemId, 'edit', null);
      return;
    }
    const door = mapProblemToDoor(res.reason) ?? block ?? 'dParts';
    saveUi.door = door;
    saveUi.doorAddresses = res.addresses ?? [];
    saveUi.doorItemId = itemId;
    renderItemPreservingScroll('[data-act=editItem]');
    document.getElementById('door')?.scrollIntoView({ block: 'nearest' });
    return;
  }
  const blockForm = block ?? blockedDoorForForm(res.blocked);
  if (blockForm) {
    saveUi.door = blockForm;
    saveUi.doorAddresses = [];
    saveUi.doorItemId = itemId;
    renderItemPreservingScroll('[data-act=editItem]');
    document.getElementById('door')?.scrollIntoView({ block: 'nearest' });
    return;
  }
  const next = buildStateFromOpen(res, { lead: null });
  mountSaveForm(next, '#e-name');
}

async function continueExistingDraft(lead: SaveLead): Promise<void> {
  const info = saveUi.draftInfo;
  if (!info) return;
  const itemId = info.form === NEW_LOGIN ? null : info.form;
  if (info.protected && itemId) {
    openEditReprompt(itemId, 'back', lead);
    return;
  }
  const started = visit;
  const res = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId });
  if (started !== visit || !res) return;
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleStateChanged();
      return;
    }
    if (res.reason === 'reprompt_required' && itemId) {
      info.protected = true;
      info.name = '';
      info.host = '';
      openEditReprompt(itemId, 'back', lead);
      return;
    }
    if (res.reason === 'deleted' && itemId) {
      const dummy: SaveFormState = {
        form: itemId,
        id: itemId,
        baseRev: null,
        rev: res.rev ?? 0,
        base0: '',
        host: '',
        base: { name: '', user: '', pw: '', uris: [''], notes: '' },
        v: { name: '', user: '', pw: '', uris: [''], notes: '' },
        uriRows: [{ was: null, uri: '' }],
        baseUris: [],
        baseHasPw: false,
        pwTouched: false,
        reprompt: false,
        keep: '',
        phase: 'failed',
        why: 'deleted',
        lead: null,
        gen: false,
        open: false,
        reveal: false,
        copied: false,
        noName: false,
        asking: false,
        slow: false,
        sentAt: 0,
        checkAfter: 0,
        theirs: null,
        updated: [],
        showO: false,
        conflictRev: null,
        autoCheckPending: false,
        dirtyAtOpen: true,
      };
      mountSaveForm(dummy, '.bar .solid');
    }
    return;
  }
  const statusRes = await sendSave<BgSaveStatusResponse>({ type: 'saveStatus' });
  if (started !== visit) return;
  const entry = statusRes?.ok ? statusRes.forms.find((x) => x.form === res.form) : undefined;
  const next = buildStateFromOpen(res, {
    lead: entry?.result?.kind === 'unsure' || entry?.saving ? null : lead,
    status: entry ? { saving: entry.saving, result: entry.result } : undefined,
  });
  const focusSel =
    next.phase === 'unsure'
      ? '[data-act=saveCheck]'
      : next.phase === 'failed'
        ? '.bar .solid'
        : lead === 'back' && next.phase === 'edit'
          ? '#e-user'
          : '#e-name';
  mountSaveForm(next, focusSel);
  if (shouldAutoCheckOnOpen(next, Date.now())) {
    void checkSaveNow(true);
  }
}

async function syncSaveStatusOnOpen(opts: { fromUnlock: boolean }): Promise<void> {
  const res = await sendSave<BgSaveStatusResponse>({ type: 'saveStatus' });
  if (!res) return;
  if (!res.ok) {
    if (res.reason === 'locked') applyLockedDraftFlag(Boolean(res.hasDraft));
    return;
  }
  saveUi.draftLost = res.draftLost;
  const entry =
    res.forms.find((x) => x.saving) ??
    res.forms.find((x) => x.result?.kind === 'unsure') ??
    res.forms.find((x) => x.hasDraft) ??
    null;

  if (!entry) {
    saveUi.draftInfo = null;
    if (ui.view === 'unlocked' && ui.homeMounted) updateHomeNotes();
    return;
  }

  const itemId = entry.form === NEW_LOGIN ? null : entry.form;
  const opened = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId });
  if (!opened) return;
  if (!opened.ok) {
    if (opened.reason === 'reprompt_required') {
      saveUi.draftInfo = {
        form: entry.form,
        name: '',
        host: '',
        phase: entry.result?.kind === 'unsure' ? 'unsure' : entry.saving ? 'saving' : 'edit',
        checkAfter: entry.result?.kind === 'unsure' ? entry.result.checkAfter : 0,
        protected: true,
      };
      if (ui.view === 'unlocked' && ui.homeMounted) updateHomeNotes();
    }
    return;
  }

  const draftState = buildStateFromOpen(opened, {
    lead: null,
    status: { saving: entry.saving, result: entry.result },
  });
  syncDraftInfoFromForm(draftState);

  const shouldOpen =
    ui.view === 'unlocked' &&
    shouldAutoReturnToForm(draftState.host, ui.currentPageUrl, entry.saving);
  if (shouldOpen) {
    if (draftState.phase === 'edit' || draftState.phase === 'failed') {
      draftState.lead = opts.fromUnlock || ui.view === 'unlocked' ? 'back' : null;
    }
    const focusSel =
      draftState.phase === 'unsure'
        ? '[data-act=saveCheck]'
        : draftState.phase === 'failed'
          ? '.bar .solid'
          : draftState.lead === 'back' && draftState.phase === 'edit'
            ? '#e-user'
            : '#e-name';
    mountSaveForm(draftState, focusSel);
    if (shouldAutoCheckOnOpen(draftState, Date.now())) {
      void checkSaveNow(true);
    }
  } else if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeNotes();
  }
}

async function pollRunningSave(): Promise<void> {
  const f = saveUi.form;
  if (!f || f.phase !== 'saving') return;
  const res = await sendSave<BgSaveStatusResponse>({ type: 'saveStatus' });
  if (!res?.ok || saveUi.form !== f) return;
  const entry = res.forms.find((x) => x.form === f.form);
  if (!entry) return;
  if (!entry.saving && entry.result) {
    applySaveResult(entry.result, true);
  }
}

async function toggleOtherPw(): Promise<void> {
  const f = saveUi.form;
  if (!f || !f.theirs?.pw) return;
  if (f.showO) {
    f.showO = false;
    saveUi.serverPwText = null;
    aroundSaveForm();
    return;
  }
  if (f.theirs.pw.swapped) {
    f.showO = true;
    aroundSaveForm();
    return;
  }
  if (!f.id) return;
  const res = await sendItemRequest<BgRevealSecretResponse>({
    type: 'revealItemSecret',
    itemId: f.id,
    target: { kind: 'password' },
  });
  if (saveUi.form !== f) return;
  if (!res?.ok) {
    if (res?.reason === 'locked') void handleStateChanged();
    return;
  }
  saveUi.serverPwText = res.value;
  f.showO = true;
  aroundSaveForm();
}

function indexItemsById(items: VaultItemSummary[]): void {
  const map = new Map<string, VaultItemSummary>();
  for (const item of items) map.set(item.id, item);
  ui.itemsById = map;
}

/** Saves a setting. Always ends showing what is really in force, also after leaving Settings. */
async function saveSetting(
  req: Extract<
    BgRequest,
    {
      type:
        | 'setStayDuration'
        | 'setTheme'
        | 'setSortMode'
        | 'setIdleLock'
        | 'setContextMenus'
        | 'setClipboardSettings';
    }
  >,
  focus: string,
): Promise<void> {
  ui.saveError = '';
  const started = visit;
  const res = await send(req);
  if (started !== visit || !res.state) return; // Locked or signed out since
  applySnapshot(res.state, true);
  ui.saveError = res.ok ? '' : res.error;
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render(focus))) render(focus);
  } else if (ui.saveError) {
    if (ui.view === 'unlocked' && ui.homeMounted) {
      updateHomeNotes();
      updateHomeFooter();
    } else {
      render();
    }
  } else if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeFooter();
    updateHomeNotes();
  } else {
    // Only the lock time can have changed. Leave the list and its scroll position alone.
    updateFooterInPlace();
  }
}

/** The disk message, with what counts now, because the change itself may not. */
function renderSaveError(st: PopupStateSnapshot): string {
  if (!ui.saveError) return '';
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  return `<div class="note tall" role="alert">${icon('alert-triangle')}<p><b>${esc(ui.saveError)}</b>Unlocked until ${esc(until)}.</p></div>`;
}

function leaveScreen(): void {
  visit++;
  busyGate.reset();
  ui.busy = false;
  ui.statusMsg = '';
  ui.saveError = '';
  if (statusTimer) clearTimeout(statusTimer);
  flushPendingStateChanged();
}

/** For leaving a sign-in screen: the background must not finish what the user backed out of. */
function leaveSignIn(mode: 'connect' | 'unlock'): void {
  const cancelled = ui.busy ? trySend({ type: 'cancelSignIn', mode, signInId }) : null;
  leaveScreen();
  const started = visit;
  void cancelled?.then((res) => {
    // It had just finished, and its data could not be removed
    if (!res || res.ok || started !== visit || !res.state) return;
    applySnapshot(res.state);
    render();
  });
}

function applyTheme(theme: ThemeMode | null): void {
  const resolved: ThemeMode =
    theme ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = resolved;
}

function currentTheme(): ThemeMode {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

function ib(act: string, ic: IconName, label: string, disabled = false, current = false): string {
  return `<button type="button" class="ib" data-act="${act}" aria-label="${esc(label)}" title="${esc(label)}" ${disabled ? 'disabled' : ''}${current ? ' aria-current="page"' : ''}>${icon(ic)}</button>`;
}

function staySelect(selected: StayDuration): string {
  const options = (Object.entries(STAY_LABELS) as [StayDuration, string][])
    .map(([k, v]) => `<option value="${k}" ${k === selected ? 'selected' : ''}>${esc(v)}</option>`)
    .join('');
  return `<span class="sel"><select id="stay" aria-label="Stay unlocked for">${options}</select>${icon('chevron-down', 15)}</span>`;
}

function formatSyncClock(ts: number | null): string {
  if (!ts) return '';
  const d = new Date(ts);
  const time = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === new Date().toDateString()) return time;
  return `${d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}, ${time}`;
}

const POPUP_ORIGIN_ID =
  typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `popup-${Date.now()}-${Math.random().toString(36).slice(2)}`;

function renderFooter(st: PopupStateSnapshot): string {
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  const syncLabel = st.offline
    ? 'Server unreachable. Try again'
    : st.syncing
      ? 'Syncing'
      : st.syncedAt
        ? `Sync now. Last synced ${formatSyncClock(st.syncedAt)}`
        : 'Sync now';

  const left = ui.statusMsg
    ? `<div class="msg ${ui.statusBad ? 'bad' : 'ok'}" role="${ui.statusBad ? 'alert' : 'status'}">${icon(ui.statusBad ? 'alert-triangle' : 'check', 16)}<span class="trunc">${esc(ui.statusMsg)}</span></div>`
    : saveUi.editBusy
      ? `<div class="msg" role="status"><span class="spin">${icon('refresh', 16)}</span><span class="trunc">${SAVE_TXT.fresh.t}</span></div>`
      : `<button type="button" class="msg" data-act="lock" title="Lock now">${icon('lock-open', 16)}<span class="trunc">Unlocked until ${esc(until)}</span></button>`;

  return `<footer class="foot">${left}${staysInBar(ui.statusMsg) ? ib('lock', 'lock-open', 'Lock now') : ''}${st.needsSignIn ? '' : `<span class="${st.syncing ? 'spin' : ''}">${ib('sync', st.offline ? 'cloud-off' : 'refresh', syncLabel, st.syncing)}</span>`}${ib('gen', 'dice', 'Password generator', false, ui.view === 'generator')}${ib('settings', 'settings', 'Settings')}</footer>`;
}

function renderItemTile(item: VaultItemSummary): string {
  if (item.error || isClosedSharedItem(item)) {
    return tile('', '', { blank: true, glyph: item.error ? 'alert-triangle' : 'user' });
  }
  if (item.type === 2) {
    return tile(item.host || item.name, '', { glyph: 'note' });
  }
  if (item.type === 3) {
    return tile(item.host || item.name, '', { glyph: 'credit-card' });
  }
  if (item.type === 4) {
    return tile(item.host || item.name, '', { glyph: 'user' });
  }
  if (item.type === 5) {
    return tile(item.host || item.name, '', { glyph: 'key' });
  }
  const trimmed = item.name.trim();
  const cp = trimmed.codePointAt(0);
  const letter = cp !== undefined ? String.fromCodePoint(cp).toUpperCase() : '?';
  return tile(item.host || item.name, esc(letter));
}

function renderSetup(): string {
  const badSrv = ui.errorField === 'srv' && Boolean(ui.error);
  const badMp = ui.errorField === 'mp' && Boolean(ui.error);
  const otherErr = ui.error && !badSrv && !badMp;
  return `<section class="plate hue own gate" style="padding-bottom:12px">
    <h1 style="margin:4px 0 4px;font-size:28px">Connect your server</h1>
    <p class="soft">notchkey talks only to the address you enter here.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <form class="gform" id="sf" style="padding-top:34px" novalidate>
    <div>
      <label class="lab" for="srv">Server address</label>
      <div class="box ${badSrv ? 'bad' : ''}">
        <input id="srv" type="url" value="${esc(ui.setupDraft.serverUrl)}" placeholder="https://vault.example.com" autocomplete="off" spellcheck="false" ${badSrv ? 'aria-invalid="true" aria-describedby="srve"' : ''}>
      </div>
      ${badSrv ? `<p class="hint bad" id="srve" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    <label class="fld">
      <span>Email</span>
      <div class="box">
        <input id="em" type="email" value="${esc(ui.setupDraft.email)}" placeholder="you@example.com" autocomplete="off" spellcheck="false">
      </div>
    </label>
    <div>
      <label class="lab" for="mp">Master password</label>
      <div class="box ${badMp ? 'bad' : ''}">
        <input id="mp" type="${ui.reveal ? 'text' : 'password'}" autocomplete="off" ${badMp ? 'aria-invalid="true" aria-describedby="mpe"' : ''}>
        ${ib('reveal', ui.reveal ? 'eye-off' : 'eye', ui.reveal ? 'Hide' : 'Show')}
      </div>
      ${badMp ? `<p class="hint bad" id="mpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    ${otherErr ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Connecting…' : 'Connect and unlock'}</button>
  </form>`;
}

function renderHttpWarning(): string {
  let host = ui.pendingHttp?.serverUrl || '';
  try {
    host = new URL(host).host;
  } catch {
    host = host.replace(/^https?:\/\//, '').replace(/\/.*/, '');
  }
  return `<section class="plate hue own gate" style="padding-bottom:12px">
    <h1 id="ht" style="margin:4px 0 6px;font-size:28px">Unencrypted connection</h1>
    <p class="soft">Stopped before signing in. No password was sent.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="gform weak" role="group" aria-labelledby="ht">
    <p id="hd"><b class="he" title="${esc(host)}">${hostEnd(host)}</b>This server address uses plain HTTP, not HTTPS. Anyone on your network or between you and the server can see or change what is sent.</p>
    <div class="opts">
      <div class="case"><b>Private network or VPN</b>If you trust the network, you can continue anyway. Using HTTPS is still safer.</div>
      <div class="case"><b>Public internet</b>Go back and use https:// instead.</div>
    </div>
    <div class="acts2">
      <button type="button" class="btn solid wide" data-act="httpback" aria-describedby="hd" ${ui.busy ? 'disabled' : ''}>Go back<span class="key">↵</span></button>
      <button type="button" class="btn quiet wide" data-act="httpgo" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Connecting…' : 'Continue anyway'}</button>
    </div>
  </div>`;
}

function renderWeakProtection(): string {
  let host = ui.pendingWeak?.serverUrl || '';
  try {
    host = new URL(host).host;
  } catch {
    host = host.replace(/^https?:\/\//, '').replace(/\/.*/, '');
  }
  return `<section class="plate hue own gate" style="padding-bottom:12px">
    <h1 id="wt" style="margin:4px 0 6px;font-size:28px">Weaker password protection</h1>
    <p class="soft">Stopped before signing in. No password was sent.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="gform weak" role="group" aria-labelledby="wt">
    <p id="wd"><b class="he" title="${esc(host)}">${hostEnd(host)}</b>This server protects your master password less than is recommended today. That makes it easier to guess if someone gets into the server.</p>
    <div class="opts">
      <div class="case"><b>Older account</b>The usual reason. Continue, then strengthen it in your server’s web vault: Settings, Security, Keys.</div>
      <div class="case"><b>New account, or not your server</b>Go back, check the address, and ask whoever runs it.</div>
    </div>
    <div class="acts2">
      <button type="button" class="btn solid wide" data-act="weakback" aria-describedby="wd" ${ui.busy ? 'disabled' : ''}>Go back<span class="key">↵</span></button>
      <button type="button" class="btn quiet wide" data-act="weakgo" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Connecting…' : 'Continue anyway'}</button>
    </div>
  </div>`;
}

function renderTwoFactor(): string {
  const email = ui.pending2fa?.email || ui.state?.email || '';
  let host = ui.state?.serverHost || '';
  if (ui.pending2fa?.serverUrl) {
    try {
      host = new URL(ui.pending2fa.serverUrl).host;
    } catch {
      host = ui.pending2fa.serverUrl;
    }
  }
  const badTotp = ui.errorField === 'totp' && Boolean(ui.error);
  return `<section class="plate hue own gate">
    <div class="who">
      ${tile('v', '', { own: true, size: 30, inverted: true })}
      <div style="min-width:0;line-height:1.3">
        <div class="trunc" style="font-weight:600">${esc(email)}</div>
        <div class="trunc soft" style="font-size:13px">${esc(host)}</div>
      </div>
    </div>
    <h1 style="margin-top:44px;display:flex;align-items:center;gap:11px">${icon('lock', 32)}Two-step code</h1>
    <p class="soft" style="font-size:15px;padding-bottom:12px">Enter the 6-digit code from your authenticator app.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <form class="gform" id="tf" novalidate>
    <div>
      <label class="lab" for="totp">Authenticator code</label>
      <div class="box ${badTotp ? 'bad' : ''}">
        <input id="totp" class="mono num" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="8" ${badTotp ? 'aria-invalid="true" aria-describedby="tpe"' : ''}>
      </div>
      ${badTotp ? `<p class="hint bad" id="tpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
      ${ui.error && !badTotp ? `<p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Checking…' : 'Verify and unlock'}<span class="key">↵</span></button>
    <div style="margin-top:auto" class="fine">
      <button type="button" class="link" data-act="cancel2fa">Back</button>
    </div>
  </form>`;
}

function renderLocked(st: PopupStateSnapshot): string {
  const reasonText = formatLockReason(st.lockReason);
  const badMp = Boolean(ui.error) && ui.errorField === 'mp';
  const badPin = Boolean(ui.error) && ui.errorField === 'pin';
  const showPinForm = Boolean(st.pinAvailable) && !pinUi.useMaster;
  const body = st.signOutNote
    ? `<div class="gform">
    <p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error || st.signOutNote)}</p>
    <button class="btn solid wide" type="button" data-act="switchAccount" ${ui.busy ? 'disabled' : ''}>Sign out again</button>
  </div>`
    : saveUi.askOut
      ? `<div class="gform">${renderSignOutAsk({
          locked: true,
          syncStopped: Boolean(st.syncStopped),
          offline: st.offline,
          hasDraft: saveUi.lockedHasDraft,
          draftName: '',
          busy: false,
        })}</div>`
      : showPinForm
        ? `<form class="gform" id="pf" novalidate>
    <div>
      <label class="lab" for="pin">PIN</label>
      <div class="box ${badPin ? 'bad' : ''}">
        <input id="pin" type="${ui.reveal ? 'text' : 'password'}" autocomplete="off" ${badPin ? 'aria-invalid="true" aria-describedby="pine"' : ''}>
        ${ib('reveal', ui.reveal ? 'eye-off' : 'eye', ui.reveal ? 'Hide' : 'Show')}
      </div>
      ${
        badPin
          ? `<p class="hint bad" id="pine" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
          : ui.error
            ? `<p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
            : st.offline
              ? `<p class="hint">${icon('cloud-off', 15)}Server unreachable. You can still unlock.</p>`
              : ''
      }
    </div>
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Unlocking…' : 'Unlock'}<span class="key">↵</span></button>
    <div style="margin-top:auto;display:flex;justify-content:space-between;gap:12px" class="fine">
      <button type="button" class="link" data-act="useMaster">Use master password</button>
      <button type="button" class="link" data-act="switchAccount">Use another account or server</button>
    </div>
  </form>`
        : `<form class="gform" id="uf" novalidate>
    <div>
      <label class="lab" for="mp">Master password</label>
      <div class="box ${badMp ? 'bad' : ''}">
        <input id="mp" type="${ui.reveal ? 'text' : 'password'}" autocomplete="off" ${badMp ? 'aria-invalid="true" aria-describedby="mpe"' : ''}>
        ${ib('reveal', ui.reveal ? 'eye-off' : 'eye', ui.reveal ? 'Hide' : 'Show')}
      </div>
      ${
        badMp
          ? `<p class="hint bad" id="mpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
          : ui.error
            ? `<p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
            : st.offline
              ? `<p class="hint">${icon('cloud-off', 15)}Server unreachable. You can still unlock.</p>`
              : ''
      }
    </div>
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Unlocking…' : 'Unlock'}<span class="key">↵</span></button>
    <div style="margin-top:auto;display:flex;justify-content:space-between;gap:12px" class="fine">
      ${st.pinAvailable ? '<button type="button" class="link" data-act="usePin">Use PIN</button>' : ''}
      <button type="button" class="link" data-act="switchAccount">Use another account or server</button>
    </div>
  </form>`;
  return `<section class="plate hue own gate">
    ${
      st.email || st.serverHost
        ? `<div class="who">
      ${tile('v', '', { own: true, size: 30, inverted: true })}
      <div style="min-width:0;line-height:1.3">
        <div class="trunc" style="font-weight:600">${esc(st.email || '')}</div>
        <div class="trunc soft" style="font-size:13px">${esc(st.serverHost || '')}</div>
      </div>
    </div>`
        : ''
    }
    <h1 style="margin-top:${st.email || st.serverHost ? '44px' : '16px'};display:flex;align-items:center;gap:11px">${icon('lock', 32)}${!st.email && st.signOutNote ? 'Sign-out unfinished' : 'Locked'}</h1>
    <p class="soft" style="font-size:15px;padding-bottom:12px" id="lock-reason" role="status">${esc(reasonText)}${ui.fillStopped ? ` ${NOTHING_FILLED}` : ''}</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${body}`;
}

function renderServerNote(st: PopupStateSnapshot, vaultText: string): string {
  const note = st.serverNote;
  const refused = note?.kind === 'refused';
  let title = 'The sync didn’t finish';
  if (refused) title = 'The server refused the sign-in';
  else if (note?.kind === 'problem') title = note.message;
  else if (note?.kind === 'account') title = 'Sync stopped for your safety';
  else if (note) title = `Can’t reach ${st.serverHost || ''}`;
  // The message for an unknown refusal starts with the title
  const reason = refused || note?.kind === 'account' ? note.message.replace(`${title}. `, '') : '';
  // Next to the button, under the longer text
  const vault = note?.kind === 'account' ? `</p><p class="keep">${esc(vaultText)}` : `${reason ? '<br>' : ''}${esc(vaultText)}`;
  // Signing in again needs the master password, so it goes through the lock screen
  const button = st.needsSignIn
    ? '<button type="button" class="btn" data-act="lock">Sign in again</button>'
    : '<button type="button" class="btn" data-act="sync">Try again</button>';
  return `<div class="note${note?.kind === 'offline' ? '' : ' tall'}" role="status">${icon(note?.kind === 'offline' ? 'cloud-off' : refused ? 'ban' : 'alert-triangle')}<p><b>${esc(title)}</b>${esc(reason)}${vault}</p>${button}</div>`;
}

function renderFirstSyncFailed(st: PopupStateSnapshot): string {
  const note = st.serverNote;
  const host = `<b>${esc(st.serverHost || '')}</b>`;
  let title = 'Download interrupted';
  let body = `Your vault didn’t finish downloading from ${host}.`;
  if (note?.kind === 'offline') {
    title = 'Can’t reach your server';
    body = `You’re signed in, but ${host} stopped answering before your vault arrived. Check your connection, or your VPN.`;
  } else if (note) {
    title = note.kind === 'refused' ? 'The server refused the sign-in' : 'Couldn’t get your vault';
    body = esc(note.message.replace(`${title}. `, ''));
  }
  const button = st.needsSignIn
    ? '<button type="button" class="btn solid" data-act="lock" aria-describedby="fsd">Sign in again</button>'
    : `<button type="button" class="btn solid" data-act="sync" aria-describedby="fsd">${icon('refresh', 16)}Try again</button>`;
  return `<div class="scroll under">
    <div class="empty" role="group" aria-labelledby="fst">
      <h2 id="fst">${title}</h2>
      <p id="fsd">${body}</p>
      <div class="btns">${button}</div>
    </div>
  </div>`;
}

function renderSyncing(st: PopupStateSnapshot): string {
  const widths = [62, 48, 80, 55, 70, 44, 66];
  const skeletons = widths
    .map(
      (w) =>
        `<div class="sk">${tile('', '', { blank: true })}<span><u style="width:${w * 1.6}px"></u><u style="width:${w * 2.3}px;margin-top:7px;opacity:.55"></u></span></div>`,
    )
    .join('');
  return `<section class="plate hue own">
    <div class="top" style="min-height:40px">
      <span style="font-size:17px;font-weight:700">notchkey</span>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${renderSaveError(st)}
  ${
    st.syncing
      ? `<div class="scroll under">
    <div style="padding:14px 18px 8px;font-weight:600" role="status">Getting your vault from ${esc(st.serverHost || '')}</div>
    <div class="rows" aria-hidden="true">${skeletons}</div>
  </div>`
      : renderFirstSyncFailed(st)
  }
  ${renderFooter(st)}`;
}

// --- Home / Search / Basic Item View (Step 2c) ---

function isSearching(): boolean {
  return ui.query.trim().length > 0;
}

function searchPlaceholder(count: number): string {
  if (count <= 0) return 'Search';
  if (count === 1) return 'Search 1 item';
  return `Search ${count.toLocaleString('en')} items`;
}

function getVisibleItemCount(): number {
  const st = ui.state;
  if (!st) return 0;
  let count = 0;
  for (const item of st.items) {
    if (!isClosedSharedItem(item)) count++;
  }
  return count;
}

function isVaultEmpty(st: PopupStateSnapshot): boolean {
  return getVisibleItemCount() === 0 && getClosedOrganisations(st.organizations).length === 0;
}

function getVisibleSiteMatches(): Array<{ match: CoreMatchResultItem; item: VaultItemSummary }> {
  const ranked = rankSiteMatches(
    ui.siteMatches,
    ui.itemsById,
    ui.state?.usageById,
    normalizeSortMode(ui.state?.sortMode),
  );
  const out: Array<{ match: CoreMatchResultItem; item: VaultItemSummary }> = [];
  for (const m of ranked) {
    const item = ui.itemsById.get(m.id);
    if (item && !isClosedSharedItem(item)) out.push({ match: m, item });
  }
  return out;
}

function orgTag(item: VaultItemSummary, size = 13): string {
  if (!item.organisation) return '';
  return `<span class="org" title="Shared from ${esc(item.organisation)}">${icon('users', size)}<span>${esc(item.organisation)}</span></span>`;
}

function getRecentItems(): VaultItemSummary[] {
  const siteIds = new Set(getVisibleSiteMatches().map((x) => x.item.id));
  return buildRecentList(ui.itemsById, ui.state?.recentIds, siteIds);
}

function syncDefaultTabIfNeeded(): void {
  // Decided once per opening, after the site check: a tab must not change under the user.
  if (ui.tabUserChosen || ui.siteCoreStatus === 'idle' || ui.siteCoreStatus === 'loading') return;
  ui.tab = getRecentItems().length > 0 ? 'recent' : 'logins';
  ui.tabUserChosen = true;
}

function recordRecentOptimistic(itemId: string): void {
  if (!ui.state) return;
  const prev = ui.state.recentIds ?? [];
  const prevUsage = ui.state.usageById ?? {};
  const existing = prevUsage[itemId];
  ui.state = {
    ...ui.state,
    recentIds: [itemId, ...prev.filter((id) => id !== itemId)].slice(0, 20),
    usageById: {
      ...prevUsage,
      [itemId]: { at: Date.now(), count: (existing?.count ?? 0) + 1 },
    },
  };
}

function getVisibleListItems(): VaultItemSummary[] {
  const st = ui.state;
  if (!st || st.items.length === 0) return [];
  if (isSearching()) {
    return resolveSearchListItems(ui.itemsById, ui.searchMatches, ui.searchCoreStatus);
  }
  if (ui.tab === 'recent') {
    return getRecentItems();
  }
  const groups = groupItemsByTab(st.items);
  if (ui.tab === 'other' && groups.other.length === 0) {
    ui.tab = 'logins';
  }
  return sortVaultItems(
    groups[ui.tab],
    normalizeSortMode(st.sortMode),
    st.usageById,
    parseCurrentWebsite(ui.currentPageUrl),
  );
}

function mountHomeShell(): void {
  clearAfterPointerUp();
  app.innerHTML = `<section class="plate plain" id="home-plate">
    <div class="top">
      <label class="search">
        ${icon('search')}
        <input id="q" type="text" placeholder="${esc(searchPlaceholder(getVisibleItemCount()))}" aria-label="Search the vault" aria-describedby="sr-status" autocomplete="off" spellcheck="false">
        <button type="button" class="ib" id="q-clear" data-act="clear" aria-label="Clear search" title="Clear search" hidden>${icon('x')}</button>
      </label>
      ${ib('add', 'plus', SAVE_TXT.plus.t)}
      ${shouldShowPopoutButton(location.hash) ? ib('popout', 'external-link', 'Open in full tab') : ''}
    </div>
    <div id="site-slot"></div>
    <div id="inline-site-slot"></div>
    <div id="edge-slot"></div>
  </section>
  <div id="notes-slot" class="notes-slot"></div>
  <div id="tabs-slot" class="tabs" role="tablist" aria-label="Vault sections"></div>
  <div id="sr-status" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
  <div id="list-wrap" class="list-wrap">
    <div id="letter-pin" class="letter-pin" hidden aria-hidden="true"></div>
    <div class="scroll vscroll" id="list"></div>
  </div>
  <div id="foot-slot"></div>`;

  ui.homeMounted = true;
  ui.renderedSliceKey = '';

  const qEl = document.getElementById('q') as HTMLInputElement;
  qEl.value = ui.query;

  qEl.addEventListener('compositionstart', () => {
    ui.isComposing = true;
  });
  qEl.addEventListener('compositionend', () => {
    ui.isComposing = false;
    handleSearchInput(qEl.value);
  });
  qEl.addEventListener('input', () => {
    if (ui.isComposing) return;
    handleSearchInput(qEl.value);
  });

  const listEl = document.getElementById('list')!;
  listEl.addEventListener(
    'scroll',
    () => {
      if (!isSearching()) {
        ui.homeScrollTop = listEl.scrollTop;
      }
      if (scrollRaf) return;
      scrollRaf = requestAnimationFrame(() => {
        scrollRaf = 0;
        if (ui.view === 'unlocked' && ui.homeMounted) {
          renderVirtualSlice(false);
        }
      });
    },
    { passive: true },
  );
}

function updateSearchInputChrome(): void {
  const qEl = document.getElementById('q') as HTMLInputElement | null;
  if (qEl && ui.state) {
    qEl.placeholder = searchPlaceholder(getVisibleItemCount());
  }
  const clearBtn = document.getElementById('q-clear') as HTMLButtonElement | null;
  if (clearBtn && !ui.isComposing) {
    clearBtn.hidden = ui.query.length === 0;
  }
}

function updateSrStatus(text: string): void {
  if (text === ui.lastSrText) return;
  ui.lastSrText = text;
  const el = document.getElementById('sr-status');
  if (el) el.textContent = text;
}

function updateHomePlate(): void {
  if (whenPointerUp('home-plate', updateHomePlate)) return;
  const plate = document.getElementById('home-plate');
  const siteSlot = document.getElementById('site-slot');
  const edgeSlot = document.getElementById('edge-slot');
  if (!plate || !siteSlot || !edgeSlot || !ui.state) return;

  const updateInlineSiteSlot = (visibleOnSite: boolean): void => {
    const slot = document.getElementById('inline-site-slot');
    if (!slot) return;
    if (!visibleOnSite) {
      slot.innerHTML = '';
      return;
    }
    const s = inlineUi.state;
    slot.innerHTML = renderHomeInlineSiteBarHtml({
      enabled: Boolean(s?.enabled),
      pageUrl: ui.currentPageUrl,
      siteKey: s?.siteKey ?? null,
      siteMode: effectiveInlineSiteMode(s),
      openMode: normalizeInlineOpenMode(s?.openMode),
      busy: inlineUi.busy,
    });
  };

  if (isVaultEmpty(ui.state)) {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    plate.className = 'plate hue own';
    plate.removeAttribute('style');
    siteSlot.innerHTML = '';
    updateInlineSiteSlot(false);
    edgeSlot.innerHTML = plateEdge('', 400, { own: true });
    return;
  }

  if (isSearching()) {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    plate.className = 'plate plain';
    plate.removeAttribute('style');
    siteSlot.innerHTML = '';
    updateInlineSiteSlot(false);
    edgeSlot.innerHTML = '';
    return;
  }

  const visibleMatches = getVisibleSiteMatches();
  const siteState = resolveSiteViewState(
    ui.currentPageUrl,
    ui.siteCoreStatus,
    visibleMatches.map((x) => x.match),
  );

  if (siteState.kind === 'not_site') {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    plate.className = 'plate plain';
    plate.removeAttribute('style');
    siteSlot.innerHTML = '';
    updateInlineSiteSlot(false);
    edgeSlot.innerHTML = '';
    return;
  }

  const hostClass = `site${siteState.host.length > 28 ? ' long' : ''}`;
  const headingHtml = `<h1 class="${hostClass}" title="${esc(siteState.host)}">${hostEnd(siteState.host, ui.pageDomain)}</h1>`;
  updateInlineSiteSlot(true);

  if (siteState.kind === 'loading') {
    plate.className = 'plate hue';
    plate.setAttribute('style', hueStyle(siteState.host));
    siteSlot.innerHTML = `${headingHtml}<div class="site-body"><p class="site-loading" role="status">Checking logins for this site…</p></div>`;
    edgeSlot.innerHTML = plateEdge(siteState.host, 400);
    return;
  }

  if (siteState.kind === 'stale') {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    plate.className = 'plate hue blank';
    plate.removeAttribute('style');
    siteSlot.innerHTML = `${headingHtml}<div class="site-body"><div class="site-err" role="status"><span>Vault updated while checking.</span><button type="button" class="btn tint" data-act="retryCore">Try again</button></div></div>`;
    edgeSlot.innerHTML = plateEdge(siteState.host, 400, { blank: true });
    return;
  }

  if (siteState.kind === 'failed') {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    plate.className = 'plate hue blank';
    plate.removeAttribute('style');
    const retryBtn = shouldShowRetryButton('failed')
      ? '<button type="button" class="btn tint" data-act="retryCore">Try again</button>'
      : '';
    siteSlot.innerHTML = `${headingHtml}<div class="site-body"><div class="site-err" role="status"><span>Search and site matching aren’t working right now.</span>${retryBtn}</div></div>`;
    edgeSlot.innerHTML = plateEdge(siteState.host, 400, { blank: true });
    return;
  }

  if (siteState.kind === 'empty') {
    if (ui.homeRepromptOpen) clearHomeReprompt();
    const hadGenFocus = Boolean(siteSlot.querySelector('[data-act=gen]:focus'));
    const closedOrgs = getClosedOrganisations(ui.state.organizations);
    const emptyText =
      closedOrgs.length > 0 ? 'No login found for this site.' : SAVE_TXT.none.t;
    plate.className = 'plate hue blank';
    plate.removeAttribute('style');
    siteSlot.innerHTML = `${headingHtml}<div class="site-body"><p class="site-none">${emptyText}</p><div class="trio" style="grid-template-columns:1fr;margin-top:12px"><button type="button" class="btn solid" data-act="add" id="add1">${icon('plus', 16)}${SAVE_TXT.none.a[0]}</button></div></div>`;
    if (hadGenFocus) siteSlot.querySelector<HTMLElement>('[data-act=add]')?.focus({ preventScroll: true });
    edgeSlot.innerHTML = plateEdge(siteState.host, 400, { blank: true });
    return;
  }

  // siteState.kind === 'matches'
  plate.className = 'plate hue';
  plate.setAttribute('style', hueStyle(siteState.host));
  const selId = home.siteLogin();
  const selItem = (visibleMatches.find((x) => x.item.id === selId) ?? visibleMatches[0]!).item;
  const fillHere = fill.itemId === selItem.id ? fill : null;
  const fillTalks = Boolean(fillHere?.message || fillHere?.asking);
  const warnHtml = siteState.hasHttpDowngrade && !fillTalks
    ? `<div class="site-warn" role="status">${icon('alert-triangle', 15)}<span>This page isn’t secure. Check the address before you type your password.</span></div>`
    : '';

  // The warning below already covers every login; the tag only helps to tell them apart.
  const mixed = visibleMatches.some((x) => !x.match.httpDowngrade);
  if (ui.homeRepromptOpen && ui.homeRepromptItemId !== selItem.id) {
    clearHomeReprompt();
  }

  const rowsHtml = visibleMatches
    .map(({ match, item }, i) => {
      if (item === selItem) return renderPick(item, i, match.httpDowngrade);
      const isCur = home.isAt('site', item.id);
      const primary = item.username || item.name;
      const secondary = item.username && item.name !== item.username ? item.name : '';
      const downgradeTag = match.httpDowngrade && mixed
        ? '<span class="http-tag">Not secure</span>'
        : '';
      const label = `${item.name}${item.username ? `, ${item.username}` : ''}${item.organisation ? `, shared from ${item.organisation}` : ''}${match.httpDowngrade ? ', page is not secure (HTTP)' : ''}`;
      return `<button type="button" id="site-opt-${i}" class="acct${isCur ? ' cur' : ''}" data-act="selectSiteAcct" data-x="${esc(item.id)}" data-item-id="${esc(item.id)}" data-site-i="${i}" aria-label="Choose ${esc(label)}"><span class="trunc">${esc(primary)}</span><span class="meta">${downgradeTag}${secondary ? `<span class="sub">${esc(secondary)}</span>` : ''}${orgTag(item, 12)}</span></button>`;
    })
    .join('');

  const cpHomeBtn = (kind: 'username' | 'password' | 'totp', label: string) => {
    if (kind === 'password' && selItem.viewPassword === false) {
      return `<button type="button" class="btn tint" aria-disabled="true" aria-describedby="nosee" aria-label="Copy password, not allowed">${icon('lock', 15)}${label}</button>`;
    }
    const key = `home:${kind}:${selItem.id}`;
    const isOk = ui.copiedKey === key;
    return `<button type="button" class="btn tint" data-act="copyHome" data-kind="${kind}" data-x="${esc(selItem.id)}" aria-label="Copy ${kind === 'totp' ? '2FA code' : kind}" ${kind === 'username' && !selItem.username ? 'disabled' : ''}>${icon(isOk ? 'check' : 'copy', 16)}${isOk ? 'Copied' : label}</button>`;
  };
  const thirdBtn = selItem.hasTotp
    ? cpHomeBtn('totp', '2FA code')
    : `<button type="button" class="btn tint" data-act="open" data-x="${esc(selItem.id)}">${icon('arrow-right', 16)}Details</button>`;
  const trioHtml = fillHere?.asking
    ? ''
    : `<div class="trio">${cpHomeBtn('username', 'Username')}${cpHomeBtn('password', 'Password')}${thirdBtn}</div>`;
  const noSeeHintHtml =
    selItem.viewPassword === false && !fillTalks && !(ui.homeRepromptOpen && ui.homeRepromptItemId === selItem.id)
      ? `<p class="plate-hint" id="nosee">${esc(noSeeText(selItem.organisation ?? ''))}</p>`
      : '';

  const homeRepromptHtml = fillHere?.asking
    ? fillPromptHtml(fillHere)
    : ui.homeRepromptOpen && ui.homeRepromptItemId === selItem.id
      ? promptHtml({
          error: ui.homeRepromptError,
          reveal: ui.homeRepromptReveal,
          busy: ui.homeRepromptBusy,
          hint: 'This login asks for it before copying anything secret.',
          submit: 'Continue',
          peekAct: 'toggleHomeRepromptReveal',
          cancelAct: 'cancelHomeReprompt',
        })
      : '';

  const prevHrmp = document.getElementById('hrmp') as HTMLInputElement | null;
  const prevHrmpState = prevHrmp
    ? {
        value: prevHrmp.value,
        start: prevHrmp.selectionStart,
        end: prevHrmp.selectionEnd,
        dir: prevHrmp.selectionDirection,
        focused: document.activeElement === prevHrmp,
      }
    : null;
  const prevSiteFocus = (() => {
    const active = document.activeElement as HTMLElement | null;
    if (!siteSlot.contains(active) || !active) return null;
    if (active.id === 'hrmp') return { kind: 'id' as const, val: 'hrmp' };
    if (active.dataset.act === 'copyHome') {
      return { kind: 'copyHome' as const, val: `${active.dataset.kind ?? ''}:${active.dataset.x ?? ''}` };
    }
    if (active.dataset.act === 'open') return { kind: 'open' as const, val: active.dataset.x ?? '' };
    if (active.dataset.act === 'fill' || active.dataset.act === 'selectSiteAcct') {
      return { kind: 'siteItem' as const, val: active.dataset.itemId ?? active.dataset.x ?? '' };
    }
    return null;
  })();
  const acctScroll = document.getElementById('site-accts')?.scrollTop ?? 0;
  siteSlot.innerHTML = `${headingHtml}<div class="site-accts" id="site-accts">${rowsHtml}</div>${trioHtml}${noSeeHintHtml}${fillMessageHtml(fillHere?.message ?? null, fillPlace(selItem))}${homeRepromptHtml}${warnHtml}`;
  if (fillHere?.message && staysInBar(ui.statusMsg)) {
    clearStatusBanner(); // The message has its place again, once is enough
    updateHomeFooter();
  }
  edgeSlot.innerHTML = plateEdge(siteState.host, 400);
  const nextAccts = document.getElementById('site-accts');
  if (nextAccts) {
    nextAccts.scrollTop = acctScroll;
    for (const sub of nextAccts.querySelectorAll<HTMLElement>('.acct .meta:has(.org) .sub')) {
      if (sub.getBoundingClientRect().width < 48) sub.hidden = true;
    }
  }
  const nextHrmp = document.getElementById('hrmp') as HTMLInputElement | null;
  if (nextHrmp && prevHrmpState) {
    nextHrmp.value = prevHrmpState.value;
  }
  if (prevSiteFocus) {
    if (prevSiteFocus.kind === 'id') {
      const targetEl = document.getElementById(prevSiteFocus.val);
      targetEl?.focus({ preventScroll: true });
      if (targetEl === nextHrmp && nextHrmp && prevHrmpState && prevHrmpState.start !== null && prevHrmpState.end !== null) {
        try {
          nextHrmp.setSelectionRange(prevHrmpState.start, prevHrmpState.end, prevHrmpState.dir ?? undefined);
        } catch {
          // Some input types do not support selection ranges.
        }
      }
    } else if (prevSiteFocus.kind === 'copyHome') {
      const [k, x] = prevSiteFocus.val.split(':');
      siteSlot
        .querySelector<HTMLElement>(`[data-act="copyHome"][data-kind="${CSS.escape(k ?? '')}"][data-x="${CSS.escape(x ?? '')}"]`)
        ?.focus({ preventScroll: true });
    } else if (prevSiteFocus.kind === 'open') {
      siteSlot
        .querySelector<HTMLElement>(`[data-act="open"][data-x="${CSS.escape(prevSiteFocus.val)}"]`)
        ?.focus({ preventScroll: true });
    } else if (prevSiteFocus.kind === 'siteItem') {
      siteSlot
        .querySelector<HTMLElement>(`#site-accts [data-item-id="${CSS.escape(prevSiteFocus.val)}"]`)
        ?.focus({ preventScroll: true });
    }
  } else if (nextHrmp && prevHrmpState?.focused) {
    nextHrmp.focus({ preventScroll: true });
    if (prevHrmpState.start !== null && prevHrmpState.end !== null) {
      try {
        nextHrmp.setSelectionRange(prevHrmpState.start, prevHrmpState.end, prevHrmpState.dir ?? undefined);
      } catch {
        // Ignore if input type does not support selection ranges.
      }
    }
  }
}

// --- Fill ---

const FILL_CLOSES_MS = 1200;
/** Buttons that leave the result of a fill on screen. */
const FILL_STAYS = new Set(['tab', 'sync', 'lock', 'retryCore']);

const fill = new FillSession({
  connect: () => ext.runtime.connect!({ name: FILL_PORT }),
  onChange: () => drawFill(),
});

function drawFill(): void {
  if (ui.view === 'item') renderItemPreservingScroll(null);
  else if (ui.view === 'unlocked' && ui.homeMounted) updateHomePlate();
  else return;
  if (document.activeElement === document.body) {
    app.querySelector<HTMLElement>('[data-act=fill]')?.focus({ preventScroll: true });
  }
}

function isSiteLogin(itemId: string | null): boolean {
  return getVisibleSiteMatches().some((x) => x.item.id === itemId);
}

function fillPlace(item: VaultItemSummary) {
  return {
    host: parseCurrentWebsite(ui.currentPageUrl) ?? '',
    pageUrl: ui.currentPageUrl,
    canCopy: item.viewPassword !== false && !item.noPassword,
  };
}

/** The chosen login: one bar with Fill, and at its end the way to its page. */
function renderPick(item: VaultItemSummary, i: number, insecure: boolean): string {
  const here = fill.itemId === item.id ? fill : null;
  const prompt = here?.asking || ui.homeRepromptOpen;
  const word = fillWord(here);
  const name = `${item.name}${item.username ? `, ${item.username}` : ''}${item.organisation ? `, shared from ${item.organisation}` : ''}`;
  const key = here?.done
    ? ''
    : `<span class="key${here?.busy || home.target?.section === 'list' ? ' off' : ''}">↵</span>`;
  const go = prompt ? '' : `${here?.done ? icon('check', 17) : ''}${word}${key}`;
  return `<div class="pick"><button type="button" class="fill on" id="site-opt-${i}" data-act="fill" data-x="${esc(item.id)}" data-item-id="${esc(item.id)}" data-site-i="${i}" aria-current="true" ${here?.message ? 'aria-describedby="fill-msg"' : ''} aria-label="${word}: ${esc(name)}${insecure ? ', page is not secure (HTTP)' : ''}"><span class="who"><span class="trunc">${esc(item.username || item.name)}</span><span class="sub2"><span class="trunc">${item.username ? esc(item.name) : 'No username'}</span>${orgTag(item, 12)}</span></span><span class="go">${go}</span></button><button type="button" class="more" data-act="open" data-x="${esc(item.id)}" aria-label="Open ${esc(name)}" title="Details">${icon('chevron-right', 17)}</button></div>`;
}

/** The same button, message and prompt on the login's own page (plus explicit Fill anyway for non-matching logins). */
function renderItemFill(item: VaultItemSummary): string {
  const matched = isSiteLogin(item.id);
  const canFillAnyway =
    !matched &&
    item.type === 1 &&
    !item.error &&
    !isClosedSharedItem(item) &&
    Boolean(parseCurrentWebsite(ui.currentPageUrl));
  if (!matched && !canFillAnyway) return '';
  const here = fill.itemId === item.id ? fill : null;
  if (here?.message && staysInBar(ui.statusMsg)) clearStatusBanner(); // As on home. The bar is drawn after this
  if (canFillAnyway) {
    const host = parseCurrentWebsite(ui.currentPageUrl) ?? '';
    const label = here?.done ? fillWord(here) : here?.busy ? 'Filling…' : `Fill anyway on ${host}`;
    return `<button type="button" class="btn tint wide" style="height:44px" data-act="fillAnyway" data-x="${esc(item.id)}" aria-label="${esc(`Fill anyway on ${host}`)}" ${here?.message ? 'aria-describedby="fill-msg"' : ''}>${here?.done ? icon('check', 17) : ''}<span class="trunc">${esc(label)}</span></button>${here ? fillMessageHtml(here.message, fillPlace(item)) + fillPromptHtml(here) : ''}`;
  }
  const key = here?.done || here?.asking ? '' : '<span class="key">↵</span>';
  return `<button type="button" class="btn solid wide" style="height:44px" data-act="fill" data-x="${esc(item.id)}" ${here?.message ? 'aria-describedby="fill-msg"' : ''}>${here?.done ? icon('check', 17) : ''}${fillWord(here)}${key}</button>${here ? fillMessageHtml(here.message, fillPlace(item)) + fillPromptHtml(here) : ''}`;
}

async function pressFill(itemId: string, masterPassword?: string, allowLoading = false, force = false): Promise<void> {
  if (!force && ui.siteCoreStatus !== 'ready' && !(allowLoading && ui.siteCoreStatus === 'loading')) return; // Which logins belong here isn't known yet
  if (masterPassword === undefined && (fill.asking || ui.homeRepromptOpen)) {
    document.getElementById('hrmp')?.focus({ preventScroll: true });
    return;
  }
  if (detailState.repromptOpen) closeRepromptPrompt();
  if (!fill.busy && !fill.done) {
    clearStatusBanner();
    ui.copiedKey = null;
    ui.copySeq++;
    updateFooterInPlace();
  }
  const result = await fill.press(itemId, { masterPassword, ...(force && { force: true }) });
  if (!result) return;
  if (result.kind === 'stop' && result.stop === 'locked') {
    ui.fillStopped = true;
    const reason = document.getElementById('lock-reason');
    if (reason) reason.textContent += ` ${NOTHING_FILLED}`;
    else if (ui.state?.screen === 'unlocked') void handleCoreLocked();
    return;
  }
  if (ui.view !== 'unlocked' && ui.view !== 'item') return;
  if (result.kind === 'done') {
    recordRecentOptimistic(itemId);
    void sendItemRequest({ type: 'recordRecent', itemId });
    flashStatus(FILL_DONE[result.done]);
    setTimeout(() => {
      if (fill.done) window.close();
    }, FILL_CLOSES_MS);
  } else if (fill.asking) {
    const input = document.getElementById('hrmp') as HTMLInputElement | null;
    if (!input) return;
    if (result.kind === 'warn' || (result.kind === 'password' && result.reason === 'wrong_password')) input.value = '';
    input.focus({ preventScroll: true });
    document.querySelector('#site-accts .pick')?.scrollIntoView({ block: 'nearest' });
  } else {
    sayIfNotOnScreen();
  }
}

/** The login can leave the screen before or after the answer, for example with the page it belongs to. */
function sayIfNotOnScreen(): void {
  if (!document.getElementById('fill-msg') && !staysInBar(ui.statusMsg)) sayInBar();
}

/** In the bottom bar, for when the login left the screen and took the place of its message with it. */
function sayInBar(): void {
  const { message, itemId } = fill;
  if (!itemId || (message?.kind !== 'stop' && !(message?.kind === 'error' && message.reason === 'not_found'))) return;
  let text = ui.itemsById.has(itemId) ? NOTHING_FILLED : LOGIN_GONE;
  if (message.kind === 'stop' && message.stop === 'half') text = HALF_FILLED;
  if (message.kind === 'stop' && message.stop === 'gone') text = NOT_KEPT;
  flashStatus(text, undefined, null);
}

/** The person did something else, so what came of the last fill can go. */
function endFill(): void {
  fill.cancel();
  if (!staysInBar(ui.statusMsg)) return;
  clearStatusBanner();
  updateFooterInPlace();
}

async function handleFillSubmit(): Promise<void> {
  if (!fill.itemId || fill.busy) return;
  const masterPassword = (document.getElementById('hrmp') as HTMLInputElement | null)?.value;
  if (masterPassword) return pressFill(fill.itemId, masterPassword);
  fill.askError = 'Enter your master password.';
  drawFill();
  document.getElementById('hrmp')?.focus({ preventScroll: true });
}

const lastHomeNotesHtml = new WeakMap<HTMLElement, string>();

function updateHomeNotes(): void {
  if (whenPointerUp('home-notes', updateHomeNotes)) return;
  const notesSlot = document.getElementById('notes-slot');
  const st = ui.state;
  if (!notesSlot || !st) return;

  const parts: string[] = [];
  if (passkeyUi.prompt) {
    const targetLogins =
      passkeyUi.prompt.op === 'create'
        ? getVisibleSiteMatches()
            .filter(({ item }) => item.type === 1 && !item.shared && !item.error)
            .map(({ item }) => ({ id: item.id, name: item.name, username: item.username }))
        : [];
    parts.push(
      renderPasskeyPromptBannerHtml({
        prompt: passkeyUi.prompt,
        selectedCredentialId: passkeyUi.selectedCredentialId,
        selectedTargetCipherId: passkeyUi.selectedTargetCipherId,
        targetLogins,
        busy: passkeyUi.busy,
        error: passkeyUi.error,
      }),
    );
  }
  if (saveUi.draftInfo) {
    const d = saveUi.draftInfo;
    const label = d.protected ? 'This login' : d.name || SAVE_TXT.newT.t;
    if (d.phase === 'unsure') {
      parts.push(
        `<div class="note" role="status">${icon('alert-triangle')}<p><b>${esc(fillIn(SAVE_TXT.waitsUnsure.t, { name: label }))}</b>${SAVE_TXT.waitsUnsure.b}</p><button type="button" class="btn" data-act="saveContinue">${SAVE_TXT.waitsUnsure.a[0]}</button></div>`,
      );
    } else {
      parts.push(
        `<div class="note" role="status">${icon('pencil')}<p><b>${esc(fillIn(SAVE_TXT.waits.t, { name: label }))}</b>${SAVE_TXT.waits.b}</p><button type="button" class="btn" data-act="saveContinue">${SAVE_TXT.waits.a[0]}</button></div>`,
      );
    }
  }
  if (saveUi.draftLost) {
    parts.push(
      `<div class="note" role="status">${icon('alert-triangle')}<p><b>${SAVE_TXT.draftLost.t}</b>${SAVE_TXT.draftLost.b}</p><button type="button" class="btn" data-act="lostOk">${SAVE_TXT.draftLost.a[0]}</button></div>`,
    );
  }
  if (ui.saveError) parts.push(renderSaveError(st));
  if (st.serverNote) {
    parts.push(
      renderServerNote(
        st,
        `Your logins still work.${st.syncedAt ? ` Last synced ${formatSyncClock(st.syncedAt)}.` : ''}`,
      ),
    );
  }
  if (st.keyRotationWarning) {
    parts.push(
      `<div class="note" role="status">${icon('alert-triangle')}<p><b>Your vault key changed on the server</b>Still using the last key checked here. If you changed it, sign out and connect again.</p><button type="button" class="btn" data-act="settings">Settings</button></div>`,
    );
  }
  const closedOrgs = getClosedOrganisations(st.organizations);
  if (closedOrgs.length > 0) {
    const notice = closedOrgNoticeParts(closedOrgs, ui.syncedAfterClosed);
    parts.push(
      `<div class="note" role="status">${icon('alert-triangle')}<p>${notice.title ? `<b>${esc(notice.title)}</b>` : ''}${esc(notice.body)}</p>${notice.showSync && !st.needsSignIn ? '<button type="button" class="btn" data-act="sync">Sync</button>' : ''}</div>`,
    );
  }
  const nextHtml = parts.join('');
  if (lastHomeNotesHtml.get(notesSlot) === nextHtml) return;
  lastHomeNotesHtml.set(notesSlot, nextHtml);
  notesSlot.innerHTML = nextHtml;
  enhanceCustomSelects(notesSlot, '#pk-target-cipher', { compact: true, block: true });
}

function updateHomeTabs(): void {
  if (whenPointerUp('home-tabs', updateHomeTabs)) return;
  const tabsSlot = document.getElementById('tabs-slot');
  const st = ui.state;
  if (!tabsSlot || !st) return;

  if (isSearching() || isVaultEmpty(st)) {
    tabsSlot.hidden = true;
    tabsSlot.innerHTML = '';
    return;
  }

  const groups = groupItemsByTab(st.items);
  if (ui.tab === 'other' && groups.other.length === 0) {
    ui.tab = 'logins';
  }

  const defs: Array<{ key: HomeTab; label: string; count: number | null }> = [
    { key: 'recent', label: 'Recent', count: null },
    { key: 'logins', label: 'Logins', count: groups.logins.length },
    { key: 'fav', label: 'Favourites', count: groups.fav.length },
    { key: 'cards', label: 'Cards', count: groups.cards.length },
    { key: 'notes', label: 'Notes', count: groups.notes.length },
  ];
  if (groups.other.length > 0) {
    defs.push({ key: 'other', label: 'Other', count: groups.other.length });
  }

  tabsSlot.hidden = false;
  tabsSlot.innerHTML = defs
    .map((t) => {
      const selected = ui.tab === t.key;
      const countText = t.count === null ? '' : t.count.toLocaleString('en');
      return `<button type="button" role="tab" id="tab-${t.key}" aria-controls="list-wrap" aria-selected="${selected}" tabindex="${selected ? 0 : -1}" data-act="tab" data-x="${t.key}">${t.label}<span class="num">${countText}</span></button>`;
    })
    .join('');
}

function updateHomeFooter(): void {
  if (whenPointerUp('home-footer', updateHomeFooter)) return;
  const footSlot = document.getElementById('foot-slot');
  const st = ui.state;
  if (!footSlot || !st) return;

  const active = document.activeElement as HTMLElement | null;
  const hadFocus = footSlot.contains(active);
  const act = active?.dataset?.act;
  footSlot.innerHTML = renderFooter(st);
  if (hadFocus && act) {
    footSlot.querySelector<HTMLElement>(`[data-act="${CSS.escape(act)}"]`)?.focus({
      preventScroll: true,
    });
  }
}

function renderListRow(item: VaultItemSummary, navIndex: number, query: string): string {
  const isCur = home.isAt('list', item.id);
  const nameHtml = query ? highlightMatches(item.name, query) : esc(item.name);
  const subtitle = formatItemSubtitle(item, query);
  const subHtml = item.error
    ? esc(subtitle)
    : query
      ? highlightMatches(subtitle, query)
      : esc(subtitle);
  const ariaLabel = item.organisation
    ? ` aria-label="${esc(`${item.name}${item.username ? `, ${item.username}` : ''}, shared from ${item.organisation}`)}"`
    : '';
  const canFav = !item.error && !item.shared && !item.organisation;
  const favInd =
    item.favorite && ui.tab !== 'fav'
      ? `<span class="fav-ind" aria-hidden="true">${icon('star', 12)}</span>`
      : '';
  let acts = '';
  const btns: string[] = [];
  if (canFav) {
    const favLabel = item.favorite
      ? `Remove ${item.name} from favourites`
      : `Add ${item.name} to favourites`;
    btns.push(
      `<button type="button" class="ib fav-btn" data-act="rowToggleFav" data-x="${esc(item.id)}" aria-pressed="${item.favorite ? 'true' : 'false'}" aria-label="${esc(favLabel)}" title="${esc(favLabel)}">${icon('star', 15)}</button>`,
    );
  }
  if (item.type === 1 && !item.error && !isClosedSharedItem(item)) {
    const nameSuffix = item.name.trim() ? ` for ${item.name.trim()}` : '';
    if (item.username) {
      btns.push(
        `<button type="button" class="ib" data-act="rowCopyUser" data-x="${esc(item.id)}" aria-label="${esc(`Copy username${nameSuffix}`)}" title="Copy username">${icon('user', 15)}</button>`,
      );
    }
    if (item.viewPassword !== false && !item.noPassword) {
      btns.push(
        `<button type="button" class="ib" data-act="rowCopyPass" data-x="${esc(item.id)}" aria-label="${esc(`Copy password${nameSuffix}`)}" title="Copy password">${icon('key', 15)}</button>`,
      );
    }
    if (item.hasTotp) {
      btns.push(
        `<button type="button" class="ib" data-act="rowCopyTotp" data-x="${esc(item.id)}" aria-label="${esc(`Copy 2FA code${nameSuffix}`)}" title="Copy 2FA code">${icon('clock', 15)}</button>`,
      );
    }
  }
  if (btns.length > 0) acts = `<div class="acts">${btns.join('')}</div>`;
  return `<div class="row${isCur ? ' cur' : ''}" id="list-opt-${navIndex}" data-item-id="${esc(item.id)}" data-nav-i="${navIndex}"><button type="button" class="open" data-act="open" data-x="${esc(item.id)}" tabindex="${isCur ? 0 : -1}"${isCur ? ' aria-current="true"' : ''}${ariaLabel}>${renderItemTile(item)}<span class="tx"><span class="nm"><span class="trunc">${nameHtml}</span>${favInd}</span><span class="us trunc" style="display:block">${subHtml}</span></span>${orgTag(item)}</button>${acts}</div>`;
}

function renderVirtualSlice(force: boolean): void {
  const listEl = document.getElementById('list');
  const sliceEl = document.getElementById('vlist-slice');
  const pinEl = document.getElementById('letter-pin');
  if (!listEl || !sliceEl) return;

  const entries = ui.virtualEntries;
  if (entries.length === 0) {
    if (pinEl) pinEl.hidden = true;
    return;
  }

  const scrollTop = listEl.scrollTop;
  const viewportHeight = listEl.clientHeight || 360;
  const { start, end } = findVisibleSlice(entries, scrollTop, viewportHeight, 5);
  const siteCount = isSearching() ? 0 : getVisibleSiteMatches().length;
  const query = isSearching() ? ui.query : '';
  const sliceKey = `${start}:${end}:${home.target?.section}:${home.target?.itemId}:${siteCount}:${query}`;

  if (pinEl) {
    if (ui.virtualShowLetters && scrollTop > 0) {
      pinEl.textContent = activeLetterAt(entries, scrollTop);
      pinEl.hidden = false;
    } else {
      pinEl.hidden = true;
    }
  }

  if (!force && sliceKey === ui.renderedSliceKey) return;
  ui.renderedSliceKey = sliceKey;

  const activeEl = document.activeElement as HTMLElement | null;
  const focusedItemId =
    sliceEl.contains(activeEl) && activeEl?.dataset?.act === 'open'
      ? activeEl.dataset.x ?? null
      : null;

  const firstY = entries[start]!.y;
  let html = '';
  for (let i = start; i < end; i++) {
    const e = entries[i]!;
    if (e.kind === 'letter') {
      html += `<div class="letter">${esc(e.letter)}</div>`;
    } else {
      html += renderListRow(e.item, siteCount + e.index, query);
    }
  }
  sliceEl.style.transform = `translateY(${firstY}px)`;
  sliceEl.innerHTML = html;
  ui.drawnSiteCount = siteCount;

  if (focusedItemId) {
    const btn = sliceEl.querySelector<HTMLElement>(
      `[data-item-id="${CSS.escape(focusedItemId)}"] .open`,
    );
    if (btn) {
      btn.setAttribute('tabindex', '0');
      btn.focus({ preventScroll: true });
    }
  }
}

function updateHomeList(opts?: { resetScroll?: boolean; restoreScroll?: number }): void {
  if (pointerIsDown) {
    if (opts?.resetScroll) pendingListOpts = { resetScroll: true };
    else if (opts && !pendingListOpts?.resetScroll) pendingListOpts = opts;
    whenPointerUp('home-list', () => {
      const merged = pendingListOpts;
      pendingListOpts = undefined;
      updateHomeList(merged);
    });
    return;
  }
  pendingListOpts = undefined;
  const listWrap = document.getElementById('list-wrap');
  const listEl = document.getElementById('list');
  const pinEl = document.getElementById('letter-pin');
  const st = ui.state;
  if (!listWrap || !listEl || !st) return;

  const searching = isSearching();
  const emptyVault = isVaultEmpty(st);
  const hasPlateEdge =
    emptyVault ||
    (!searching && Boolean(document.querySelector('#edge-slot .cutsvg')));

  // Tabs already clear the plate cut edge when visible; otherwise list-wrap clears it.
  const tabsVisible = !searching && !emptyVault;
  listWrap.classList.toggle('under', !tabsVisible && hasPlateEdge);
  listEl.style.paddingTop = searching ? '8px' : '';

  if (emptyVault) {
    ui.drawnSiteCount = 0;
    ui.virtualEntries = [];
    ui.virtualTotalHeight = 0;
    ui.virtualShowLetters = false;
    if (pinEl) pinEl.hidden = true;
    listEl.innerHTML = `<div class="empty">
      <h2>Your vault is empty</h2>
      <p>No items were found on ${esc(st.serverHost || 'your server')} yet.</p>
      ${st.needsSignIn ? '' : `<div class="btns"><button type="button" class="btn quiet" data-act="sync">${icon('refresh', 16)}Sync now</button></div>`}
    </div>`;
    return;
  }

  if (searching) {
    const listView = resolveSearchListState(
      ui.searchCoreStatus,
      getVisibleListItems().length,
    );
    if (listView === 'loading') {
      ui.drawnSiteCount = 0;
      ui.virtualEntries = [];
      ui.virtualTotalHeight = 0;
      ui.virtualShowLetters = false;
      if (pinEl) pinEl.hidden = true;
      listEl.innerHTML = `<div class="empty" role="status"><p>Searching…</p></div>`;
      return;
    } else if (listView === 'stale') {
      ui.drawnSiteCount = 0;
      ui.virtualEntries = [];
      ui.virtualTotalHeight = 0;
      ui.virtualShowLetters = false;
      if (pinEl) pinEl.hidden = true;
      listEl.innerHTML = `<div class="empty" role="status">
        <h2>Vault updated while searching</h2>
        <p>Try your search again to see the latest items.</p>
        <div class="btns"><button type="button" class="btn quiet" data-act="retryCore">${icon('refresh', 16)}Try again</button></div>
      </div>`;
      updateSrStatus('Vault updated while searching. Try again.');
      return;
    } else if (listView === 'failed') {
      ui.drawnSiteCount = 0;
      ui.virtualEntries = [];
      ui.virtualTotalHeight = 0;
      ui.virtualShowLetters = false;
      if (pinEl) pinEl.hidden = true;
      listEl.innerHTML = `<div class="empty" role="status">
        <h2>Search isn’t working right now</h2>
        <p>Try again, or clear the search to browse your vault.</p>
        <div class="btns"><button type="button" class="btn quiet" data-act="retryCore">${icon('refresh', 16)}Try again</button><button type="button" class="btn bare" data-act="clear">Clear search</button></div>
      </div>`;
      updateSrStatus('Search is not working right now.');
      return;
    }
  }

  const items = getVisibleListItems();
  if (items.length === 0) {
    ui.drawnSiteCount = 0;
    ui.virtualEntries = [];
    ui.virtualTotalHeight = 0;
    ui.virtualShowLetters = false;
    if (pinEl) pinEl.hidden = true;
    if (searching) {
      const q = ui.query.trim();
      const closedOrgs = getClosedOrganisations(st.organizations);
      const emptyDetail =
        closedOrgs.length > 0
          ? `Shared logins from ${esc(formatOrgList(closedOrgs))} aren’t included.`
          : 'Search looks at names, sites and usernames.';
      listEl.innerHTML = `<div class="empty">
        <h2>Nothing matches “${esc(q)}”</h2>
        <p>${emptyDetail}</p>
      </div>`;
      updateSrStatus(formatSearchResultCount(0, q));
    } else if (ui.tab === 'recent') {
      const onlyHere = (ui.state?.recentIds?.length ?? 0) > 0;
      listEl.innerHTML = `<div class="empty">
        <h2>${onlyHere ? 'Nothing from other sites yet' : 'No recent logins yet'}</h2>
        <p>${onlyHere ? 'The logins for this site are above. Others show up here once you use them.' : 'Copy something from a login or show its password, and it appears here.'}</p>
      </div>`;
    } else if (ui.tab === 'fav') {
      listEl.innerHTML = `<div class="empty">
        <h2>No favourites yet</h2>
        <p>Star any item in your list to pin it here.</p>
      </div>`;
    } else if (ui.tab === 'cards') {
      listEl.innerHTML = `<div class="empty"><h2>No cards yet</h2><p>Saved cards from your vault appear here.</p></div>`;
    } else if (ui.tab === 'notes') {
      listEl.innerHTML = `<div class="empty"><h2>No notes yet</h2><p>Secure notes from your vault appear here.</p></div>`;
    } else {
      listEl.innerHTML = `<div class="empty"><h2>No logins yet</h2><p>Saved logins from your vault appear here.</p></div>`;
    }
    return;
  }

  const showLetters =
    !searching &&
    ui.tab === 'logins' &&
    normalizeSortMode(st.sortMode) === 'name' &&
    items.length >= LETTERS_FROM;
  const built = buildVirtualEntries(items, showLetters);
  ui.virtualEntries = built.entries;
  ui.virtualTotalHeight = built.totalHeight;
  ui.virtualShowLetters = showLetters;

  let spacer = document.getElementById('vlist-spacer');
  if (!spacer) {
    listEl.innerHTML = `<div id="vlist-spacer" class="vlist-spacer" style="height:${built.totalHeight}px"><div id="vlist-slice" class="vlist-slice"></div></div>`;
    spacer = document.getElementById('vlist-spacer');
  } else {
    spacer.style.height = `${built.totalHeight}px`;
  }

  if (opts?.resetScroll) {
    listEl.scrollTop = 0;
  } else if (opts?.restoreScroll !== undefined) {
    listEl.scrollTop = opts.restoreScroll;
  }

  renderVirtualSlice(true);
  if (searching) {
    const srCount =
      ui.searchMatches.length >= ui.searchTotal ? items.length : ui.searchTotal || items.length;
    updateSrStatus(formatSearchResultCount(srCount, ui.query));
  } else {
    updateSrStatus('');
  }
}

function updateActiveDescendant(): void {
  // Plain search input (no combobox/listbox roles), so no aria-activedescendant is attached.
}

function refreshSelectionVisuals(scrollToActive: boolean): void {
  if (pointerIsDown) {
    whenPointerUp('selection', () => refreshSelectionVisuals(scrollToActive));
    return;
  }
  const siteId = home.siteLogin();
  const drawnId = document.querySelector<HTMLElement>('#site-accts .on')?.dataset.itemId;
  if (drawnId && drawnId !== siteId) {
    ui.copySeq++;
    clearHomeReprompt();
    updateHomePlate();
  }
  document.querySelectorAll<HTMLElement>('#site-accts .acct').forEach((btn) => {
    const itemId = btn.dataset.itemId ?? '';
    const isCur = home.isAt('site', itemId);
    btn.classList.toggle('cur', isCur);
  });
  const pick = document.querySelector('#site-accts .pick');
  pick?.querySelector('.key')?.classList.toggle('off', home.target?.section === 'list');
  if (scrollToActive && home.target?.section === 'site') pick?.scrollIntoView({ block: 'nearest' });

  if (scrollToActive && home.target?.section === 'list') {
    const siteCount = isSearching() ? 0 : getVisibleSiteMatches().length;
    const listEl = document.getElementById('list');
    const entry = findEntryByItemIndex(ui.virtualEntries, home.row() - siteCount);
    if (listEl && entry) {
      const viewTop = listEl.scrollTop;
      const viewBottom = viewTop + (listEl.clientHeight || 360);
      const pinOffset = ui.virtualShowLetters && viewTop > 0 ? 28 : 0;
      if (entry.y < viewTop + pinOffset) {
        listEl.scrollTop = Math.max(0, entry.y - pinOffset);
      } else if (entry.y + entry.h > viewBottom) {
        listEl.scrollTop = entry.y + entry.h - (listEl.clientHeight || 360);
      }
    }
  }

  renderVirtualSlice(true);
  updateActiveDescendant();
}

function updateHomeView(opts?: { resetScroll?: boolean; restoreScroll?: number }): void {
  if (!ui.state || ui.view !== 'unlocked') return;
  if (!ui.homeMounted) mountHomeShell();
  updateSearchInputChrome();
  updateHomePlate();
  updateHomeNotes();
  updateHomeTabs();
  updateHomeList(opts);
  updateHomeFooter();
  updateActiveDescendant();
}

function renderRepromptForm(opts?: { gate?: boolean }): string {
  const bad = Boolean(detailState.repromptError);
  const hintText = opts?.gate
    ? 'Master password required to view or copy this item.'
    : 'This login asks for it before showing anything secret.';
  return `<form class="detail-reprompt" id="rf">
        <div>
          <label class="lab" for="rmp">Master password</label>
          <div class="box ${bad ? 'bad' : ''}">
            <input id="rmp" type="${detailState.repromptReveal ? 'text' : 'password'}" autocomplete="off" ${bad ? 'aria-invalid="true" aria-describedby="rmpe"' : ''} ${detailState.repromptBusy ? 'disabled' : ''}>
            <button type="button" class="ib" data-act="toggleRepromptReveal" aria-label="${detailState.repromptReveal ? 'Hide' : 'Show'}" title="${detailState.repromptReveal ? 'Hide' : 'Show'}">${icon(detailState.repromptReveal ? 'eye-off' : 'eye')}</button>
          </div>
          ${bad ? `<p class="hint bad" id="rmpe" role="alert">${icon('alert-triangle', 15)}${esc(detailState.repromptError)}</p>` : `<p class="hint">${hintText}</p>`}
        </div>
        <div class="btns">
          <button type="submit" class="btn solid" ${detailState.repromptBusy ? 'disabled' : ''}>${detailState.repromptBusy ? 'Checking…' : 'Continue'}</button>
          <button type="button" class="btn bare" data-act="cancelReprompt" ${detailState.repromptBusy ? 'disabled' : ''}>Cancel</button>
        </div>
      </form>`;
}

function promptAfter(kind: 'password' | 'totp' | 'field', index = -1): string {
  const p = detailState.repromptPending;
  if (!detailState.repromptOpen || !p) return '';
  if (p.kind === 'copy') {
    if (p.target.kind === 'password' && kind === 'password') return renderRepromptForm();
    if (p.target.kind === 'totp' && kind === 'totp') return renderRepromptForm();
    if (p.target.kind === 'field' && kind === 'field' && p.target.index === index) return renderRepromptForm();
    return '';
  }
  if (p.kind !== kind) return '';
  return p.kind === 'field' && p.index !== index ? '' : renderRepromptForm();
}

function copyDetailBtn(
  copyKey: string,
  label: string,
  kind: CopyTarget['kind'],
  x = '',
): string {
  const isOk = ui.copiedKey === copyKey;
  return `<button type="button" class="ib${isOk ? ' ok' : ''}" data-act="copyDetail" data-kind="${kind}"${x !== '' ? ` data-x="${esc(x)}"` : ''} aria-label="${esc(label)}" title="${esc(label)}">${icon(isOk ? 'check' : 'copy')}</button>`;
}

function renderLoginDetailBody(detail: LoginItemDetail): string {
  if (detail.reprompt && !detailState.repromptGranted) {
    return renderRepromptForm({ gate: true });
  }
  const parts: string[] = [];

  if (detail.username) {
    parts.push(
      `<div class="f cp f-top"><div class="b"><div class="k">Username</div><div class="val" dir="auto">${esc(detail.username)}</div></div><div class="f-acts">${copyDetailBtn('detail:username', 'Copy username', 'username')}</div></div>`,
    );
  }

  if (detail.hasPassword) {
    if (!detail.viewPassword) {
      parts.push(
        `<div class="f"><div class="b"><div class="k">Password</div><div class="detail-totp-err">${esc(noSeeText(detail.organisation ?? ''))}</div></div></div>`,
      );
    } else {
      const shown = detailState.shownPassword !== null;
      const pwHtml = shown ? renderPasswordHtml(detailState.shownPassword!) : '••••••••••••';
      const label = shown ? 'Hide password' : 'Show password';
      const eyeBtn = `<button type="button" class="ib" data-act="togglePassword" aria-label="${label}" title="${label}" aria-pressed="${shown}" ${detailState.passwordLoading ? 'disabled' : ''}>${icon(shown ? 'eye-off' : 'eye')}</button>`;
      const cpBtnHtml = copyDetailBtn('detail:password', 'Copy password', 'password');
      parts.push(
        `<div class="f cp f-top"><div class="b"><div class="k">Password</div><div class="val pw mono ${shown ? '' : 'dots'}" id="detail-pw-val">${pwHtml}</div>${shown && /^\s|\s$/.test(detailState.shownPassword!) ? '<p class="hint">Each box is a space.</p>' : ''}${detailState.passwordError ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${esc(detailState.passwordError)}</p>` : ''}</div><div class="f-acts">${eyeBtn}${cpBtnHtml}</div></div>`,
        promptAfter('password'),
      );
    }
  }

  if (detail.hasTotp) {
    if (detailState.totpStatus === 'locked_reprompt') {
      parts.push(
        `<div class="f cp"><div class="b"><div class="k">2FA code</div><div class="val mono dots">••••••</div></div><div class="f-acts"><button type="button" class="ib" data-act="unlockTotp" aria-label="Show 2FA code" title="Show 2FA code">${icon('eye')}</button>${copyDetailBtn('detail:totp', 'Copy 2FA code', 'totp')}</div></div>`,
        promptAfter('totp'),
      );
    } else if (detailState.totpStatus === 'loading' || detailState.totpStatus === 'idle') {
      parts.push(
        `<div class="f"><div class="b"><div class="k">2FA code</div><div class="code detail-wait" role="status"><span>Getting the code…</span></div><div class="drain"></div></div></div>`,
      );
    } else if (detailState.totpStatus === 'ok' && detailState.totpCode !== null) {
      const { secondsLeft, ratio } = computeTotpRemaining(
        detailState.totpValidUntil,
        detailState.totpPeriod,
      );
      parts.push(
        `<div class="f cp"><div class="b"><div class="k">2FA code</div><div class="code" id="detail-totp-code">${esc(formatTotpCode(detailState.totpCode))}</div><div class="drain"><i id="detail-totp-drain" style="transform:scaleX(${ratio.toFixed(4)})"></i></div></div><span class="left num" style="padding-left:14px"><span id="detail-totp-left">${secondsLeft}</span> s</span>${copyDetailBtn('detail:totp', 'Copy 2FA code', 'totp')}</div>`,
      );
    } else if (detailState.totpStatus === 'unsupported') {
      parts.push(
        `<div class="f"><div class="b"><div class="k">2FA code</div><div class="detail-totp-err"><b>This 2FA key can’t be used here</b>${esc(detailState.totpReason)}</div></div></div>`,
      );
    } else if (detailState.totpStatus === 'error') {
      parts.push(
        `<div class="f"><div class="b"><div class="k">2FA code</div><div class="detail-totp-err">${esc(detailState.totpError || 'Couldn’t load the 2FA code.')}</div></div><button type="button" class="btn quiet" data-act="retryTotp" style="height:32px;padding:0 10px!important;font-size:var(--t-sm)">Try again</button></div>`,
      );
    }
  }

  if (detail.hasPasskey) {
    parts.push(
      `<div class="f"><div class="b"><div class="k">Passkey</div><div class="detail-totp-err" id="detail-passkey-note">${esc(passkeyDetailText(passkeyUi.enabled))}</div></div></div>`,
    );
  }

  const secondaryParts: string[] = [];

  if (detail.uris.length > 0 || detail.omittedUriCount > 0) {
    const rows = detail.uris
      .map((u, idx) => {
        const launchHref = safeLaunchUrl(u.uri);
        const launchHtml = launchHref
          ? `<a class="ib detail-launch-link" href="${esc(launchHref)}" target="_blank" rel="noopener noreferrer" aria-label="${esc(`Open ${u.uri} in a new tab`)}" title="Open in new tab">${icon('external-link', 16)}</a>`
          : '';
        return `<div class="detail-uri-row"><span class="detail-uri-main"><span class="detail-uri-text" dir="auto">${esc(u.uri)}</span>${u.missingHttps ? '<span class="detail-http-tag">Not secure</span>' : ''}</span><span class="detail-uri-acts">${launchHtml}${copyDetailBtn(`detail:uri:${idx}`, 'Copy address', 'uri', String(idx))}</span></div>`;
      })
      .join('');
    const omittedNote =
      detail.omittedUriCount > 0
        ? `<p class="detail-totp-err" style="margin-top:${detail.uris.length > 0 ? '4px' : '0'}">${
            detail.omittedUriCount === 1
              ? 'An address was left out because it may have been changed.'
              : `${detail.omittedUriCount} addresses were left out because they may have been changed.`
          }</p>`
        : '';
    const heading = detail.uris.length > 1 || detail.omittedUriCount > 1 ? 'Websites' : 'Website';
    secondaryParts.push(
      `<div class="f cp f-top"><div class="b"><div class="k">${heading}</div><div class="detail-uris">${rows}${omittedNote}</div></div></div>`,
    );
  }

  if (detail.notes) {
    secondaryParts.push(
      `<div class="f cp f-top"><div class="b"><div class="k">Notes</div><div class="val detail-notes" dir="auto">${esc(detail.notes)}</div></div><div class="f-acts">${copyDetailBtn('detail:notes', 'Copy notes', 'notes')}</div></div>`,
    );
  }

  for (const field of detail.fields) {
    const label = field.name || 'Field';
    if (field.type === 'hidden') {
      if (!field.hasValue) continue;
      if (!detail.viewPassword) {
        secondaryParts.push(
          `<div class="f"><div class="b"><div class="k" dir="auto">${esc(label)}</div><div class="detail-totp-err">${esc(noSeeFieldText(detail.organisation ?? ''))}</div></div></div>`,
        );
        continue;
      }
      const shownVal = detailState.shownFields.get(field.index);
      const shown = shownVal !== undefined;
      const errMsg = detailState.fieldErrors.get(field.index) ?? '';
      const toggleLabel = shown ? `Hide ${label}` : `Show ${label}`;
      const valHtml = shown ? renderPasswordHtml(shownVal) : '••••••••••••';
      const eyeBtn = `<button type="button" class="ib" data-act="toggleField" data-x="${field.index}" aria-label="${esc(toggleLabel)}" title="${esc(toggleLabel)}" aria-pressed="${shown}" ${detailState.loadingFieldIndex === field.index ? 'disabled' : ''}>${icon(shown ? 'eye-off' : 'eye')}</button>`;
      const cpBtnHtml = copyDetailBtn(`detail:field:${field.index}`, `Copy ${label}`, 'field', String(field.index));
      secondaryParts.push(
        `<div class="f cp f-top"><div class="b"><div class="k" dir="auto">${esc(label)}</div><div class="val pw mono ${shown ? '' : 'dots'}">${valHtml}</div>${errMsg ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${esc(errMsg)}</p>` : ''}</div><div class="f-acts">${eyeBtn}${cpBtnHtml}</div></div>`,
        promptAfter('field', field.index),
      );
    } else if (field.type === 'unknown') {
      secondaryParts.push(
        `<div class="f"><div class="b"><div class="k" dir="auto">${esc(label)}</div><div class="detail-totp-err">This field type can’t be shown here.</div></div></div>`,
      );
    } else if ((field.type === 'text' || field.type === 'boolean' || field.type === 'linked') && field.hasValue) {
      secondaryParts.push(
        `<div class="f"><div class="b"><div class="k" dir="auto">${esc(label)}</div><div class="val" dir="auto">${esc(field.value)}</div></div></div>`,
      );
    }
  }

  const revDate = formatRevisionDate(detail.passwordRevisionDate);
  if (revDate) {
    secondaryParts.push(
      `<div class="f"><div class="b"><div class="k">Password changed</div><div class="val" style="font-size:14px">${esc(revDate)}</div></div></div>`,
    );
  }

  if (secondaryParts.length > 0 && parts.length > 0) {
    parts.push('<div class="rule"></div>');
  }
  parts.push(...secondaryParts);
  if (parts.length === 0) {
    parts.push('<p class="item-note">Nothing else is saved in this login.</p>');
  }

  return parts.join('');
}

declare const __TARGET__: 'chrome' | 'firefox';
const BACK_LABEL = __TARGET__ === 'firefox' ? 'Back' : 'Back (Esc)';

function renderItemPage(): string {
  const item = ui.selectedItemId ? ui.itemsById.get(ui.selectedItemId) : undefined;
  const st = ui.state;
  if (!item || !st) {
    return `<section class="plate hue own" style="padding-bottom:10px">
      <div class="dh">${ib('back', 'arrow-left', BACK_LABEL)}</div>
      ${plateEdge('', 400, { own: true })}
    </section>
    <div class="scroll under"><div class="empty"><h2>Item not available</h2><p>This item is no longer in your vault.</p></div></div>
    ${st ? renderFooter(st) : ''}`;
  }

  const detail = detailState.itemId === item.id ? detailState.detail : null;
  const displayName = detail ? detail.name : item.name;
  const displayHost = detail ? detail.host : item.host;
  const displayOrg = detail?.organisation ?? item.organisation ?? '';
  const isClosed = isClosedSharedItem(item);
  const hueKey = item.error || isClosed ? '' : displayHost || displayName;
  const plateClass = item.error || isClosed ? 'plate hue blank' : 'plate hue';
  const styleAttr = item.error || isClosed ? '' : `style="${hueStyle(hueKey)}"`;
  const subHost = displayHost
    ? `<div class="subhost soft" title="${esc(displayHost)}">${hostEnd(displayHost, detail ? detailState.domain : undefined)}</div>`
    : `<div class="subhost soft">${esc(itemTypeLabel(item.type))}</div>`;
  const sharedFromHtml =
    displayOrg && !isClosed
      ? `<p class="shared-from">${icon('users', 16)}<span dir="auto">Shared from ${esc(displayOrg)}</span></p>`
      : '';

  let bodyHtml = '';
  if (isClosed) {
    const notice = closedOrgNoticeParts(
      displayOrg ? [displayOrg] : [],
      ui.syncedAfterClosed,
    );
    bodyHtml = `<div class="note tall" role="status" style="margin-top:8px">${icon('alert-triangle')}<p>${notice.title ? `<b>${esc(notice.title)}</b>` : ''}${esc(notice.body)}</p>${notice.showSync && !st.needsSignIn ? '<button type="button" class="btn" data-act="sync">Sync</button>' : ''}</div>`;
  } else if (item.error) {
    bodyHtml = `<div class="note tall" role="alert" style="margin-top:8px">${icon('alert-triangle')}<p><b>It may be damaged</b>Nothing was changed. Try opening it in your server’s web vault.</p></div>`;
  } else if (item.type !== 1) {
    // Cards, notes, identities, and SSH keys keep the basic page and its note in 2d1.
    const fields: string[] = [];
    if (item.username) {
      fields.push(
        `<div class="f"><div class="b"><div class="k">Username</div><div class="val" dir="auto">${esc(item.username)}</div></div></div>`,
      );
    }
    if (item.host.length > 40) {
      fields.push(
        `<div class="f"><div class="b"><div class="k">Website</div><div class="val" dir="auto">${esc(item.host)}</div></div></div>`,
      );
    }
    if (item.type === 3 || item.type === 4) {
      fields.push(renderItemFillCardHtml(item, itemFillFeedback));
    }
    fields.push(
      '<p class="item-note">The details can’t be shown here yet. For now, open this item in your server’s web vault.</p>',
    );
    bodyHtml = fields.join('');
  } else if (detailState.status === 'loading' || detailState.status === 'idle') {
    bodyHtml = '<p class="detail-loading" role="status">Loading login…</p>';
  } else if (detailState.status === 'error') {
    const canRetry = detailState.errorKind === 'failed';
    bodyHtml = `<div class="note tall" role="alert" style="margin-top:8px">${icon('alert-triangle')}<p><b>${detailState.errorKind === 'not_found' ? 'Item not available' : 'Can’t show this item'}</b>${esc(detailState.errorMsg || 'Something went wrong. Try again.')}</p>${canRetry ? '<button type="button" class="btn" data-act="retryDetail">Try again</button>' : ''}</div>`;
  } else if (detail) {
    bodyHtml = renderLoginDetailBody(detail);
  }

  const editBtnHtml =
    item.type === 1 && !item.error && !isClosed
      ? ib('editItem', 'pencil', SAVE_TXT.pencil.t)
      : (item.type === 2 || item.type === 3 || item.type === 4) && !item.error && !isClosed && !item.shared
        ? ib('editSaveItem', 'pencil', 'Edit item')
        : '';
  const staleHtml =
    saveUi.staleSavedItemId === item.id
      ? `<div class="note tall door" role="status">${icon('check')}<p><b>${SAVE_TXT.onlyServer.t}</b>${SAVE_TXT.onlyServer.b}</p><button type="button" class="btn" data-act="sync">${SAVE_TXT.onlyServer.a[0]}</button></div>`
      : '';
  const doorHtml =
    saveUi.door && saveUi.doorItemId === item.id
      ? renderDoorNote({
          door: saveUi.door,
          org: displayOrg,
          addresses: saveUi.doorAddresses,
          serverHost: saveServerHost(),
        })
      : '';
  const er = saveUi.editReprompt && saveUi.editReprompt.itemId === item.id ? saveUi.editReprompt : null;
  const erHtml = er
    ? `<form class="detail-reprompt" id="erf"><div><label class="lab" for="rmp">Master password</label><div class="box ${er.error ? 'bad' : ''}"><input id="rmp" type="${er.reveal ? 'text' : 'password'}" autocomplete="off" ${er.error ? 'aria-invalid="true" aria-describedby="rmpe"' : ''} ${er.busy ? 'disabled' : ''}><button type="button" class="ib" data-act="editRepromptPeek" aria-label="${er.reveal ? 'Hide' : 'Show'}" title="${er.reveal ? 'Hide' : 'Show'}">${icon(er.reveal ? 'eye-off' : 'eye')}</button></div><p class="hint ${er.error ? 'bad' : ''}" id="rmpe" ${er.error ? 'role="alert"' : ''}>${er.error ? `${icon('alert-triangle', 15)}${esc(er.error)}` : er.mode === 'back' ? SAVE_TXT.dAskBack.t : SAVE_TXT.dAsk.t}</p></div><div class="btns"><button type="submit" class="btn solid" ${er.busy ? 'disabled' : ''}>${er.busy ? 'Checking…' : SAVE_TXT.dAsk.a[0]}</button><button type="button" class="btn bare" data-act="editRepromptCancel" ${er.busy ? 'disabled' : ''}>${SAVE_TXT.dAsk.a[1]}</button></div></form>`
    : '';
  const itemRepromptOpen =
    detailState.repromptOpen && detailState.itemId === item.id && !detailState.repromptGranted;
  const isRepromptLocked = Boolean(
    (er &&
      (er.mode === 'back' ||
        detailState.status === 'loading' ||
        detailState.status === 'idle' ||
        (detail?.reprompt && !detailState.repromptGranted))) ||
      (detail?.reprompt && !detailState.repromptGranted) ||
      (item.type !== 1 && itemRepromptOpen),
  );
  // Reprompt-protected edit/return: reveal zero values before master password verification.
  const shownBodyHtml =
    item.type !== 1 && itemRepromptOpen
      ? renderRepromptForm({ gate: true })
      : er &&
          (er.mode === 'back' ||
            detailState.status === 'loading' ||
            detailState.status === 'idle' ||
            Boolean(detail?.reprompt && !detailState.repromptGranted))
        ? ''
        : bodyHtml;
  const { canFavorite, canTrash } = computeDetailActionAccess({
    itemType: item.type,
    hasError: Boolean(item.error),
    isClosed,
    shared: Boolean(item.shared),
    organisation: Boolean(item.organisation),
    isRepromptLocked,
    detailStatus: detailState.status,
  });
  const favBtnLabel = item.favorite
    ? `Remove ${item.name} from favourites`
    : `Add ${item.name} to favourites`;
  const favBtnHtml = canFavorite
    ? `<button type="button" class="ib fav-btn" data-act="detailToggleFav" aria-pressed="${item.favorite ? 'true' : 'false'}" aria-label="${esc(favBtnLabel)}" title="${esc(favBtnLabel)}">${icon('star')}</button>`
    : '';
  const rightDhHtml = favBtnHtml || editBtnHtml ? `<span class="sp"></span>${favBtnHtml}${editBtnHtml}` : '';
  const trashErrHtml = detailState.trashError
    ? `<p class="hint bad detail-trash-err" role="alert">${icon('alert-triangle', 15)}${esc(detailState.trashError)}</p>`
    : '';
  const trashHtml = canTrash
    ? detailState.trashConfirm
      ? `<div class="detail-trash-confirm" role="alert" aria-label="Confirm move to Trash"><p class="detail-trash-msg">Move this item to Trash?</p><div class="detail-trash-acts"><button type="button" class="btn danger" data-act="detailTrashConfirm"${detailState.trashBusy ? ' disabled' : ''}>${detailState.trashBusy ? 'Moving…' : 'Move to Trash'}</button><button type="button" class="btn quiet" data-act="detailTrashCancel"${detailState.trashBusy ? ' disabled' : ''}>Cancel</button></div></div>${trashErrHtml}`
      : `<div class="detail-trash-row"><button type="button" class="btn bare danger" data-act="detailTrashAsk">${icon('trash', 16)}Move to Trash</button></div>${trashErrHtml}`
    : '';

  return `<section class="${plateClass}" ${styleAttr}>
    <div class="dh">${ib('back', 'arrow-left', BACK_LABEL)}${rightDhHtml}</div>
    <div class="ttl"><div style="min-width:0"><h1 dir="auto">${esc(displayName)}</h1>${subHost}${sharedFromHtml}</div></div>
    ${renderItemFill(item)}
    ${plateEdge(hueKey, 400, { blank: Boolean(item.error || isClosed) })}
  </section>
  <div class="scroll under" id="detail-scroll">${staleHtml}${doorHtml}${erHtml}${shownBodyHtml}${trashHtml}</div>
  ${renderFooter(st)}`;
}

const inlineUi = {
  state: null as BgInlineStateSnapshot | null,
  neverList: [] as string[],
  busy: false,
  error: '',
  seq: 0,
};

function clearInlineUiMemory(): void {
  inlineUi.seq++;
  inlineUi.state = null;
  inlineUi.neverList = [];
  inlineUi.busy = false;
  inlineUi.error = '';
}

async function sendInlineRequest(req: BgInlineRequest): Promise<BgInlineResponse | null> {
  try {
    return (await ext.runtime.sendMessage<BgInlineResponse | undefined>(req)) ?? null;
  } catch {
    return null;
  }
}

async function sendAutoSaveRequest(req: BgAutoSaveRequest): Promise<BgAutoSaveResponse | null> {
  try {
    return (await ext.runtime.sendMessage<BgAutoSaveResponse | undefined>(req)) ?? null;
  } catch {
    return null;
  }
}

function inlineErrorText(code: string): string {
  switch (code) {
    case 'limit_reached':
      return 'Paused-site list is full (500 max). Remove a site first.';
    case 'invalid_site':
      return 'Couldn’t pause this site address.';
    case 'script_failed':
      return 'Couldn’t update the inline icon right now.';
    default:
      return 'Couldn’t save inline icon settings. Check disk space and try again.';
  }
}

async function loadInlineState(): Promise<void> {
  const seq = ++inlineUi.seq;
  const [res, neverRes] = await Promise.all([
    sendInlineRequest({
      type: 'getInlineState',
      pageUrl: ui.currentPageUrl ?? undefined,
    }),
    sendAutoSaveRequest({
      type: 'getSaveNever',
      pageUrl: ui.currentPageUrl ?? undefined,
    }),
  ]);
  if (seq !== inlineUi.seq) return;
  let updated = false;
  if (res?.ok) {
    inlineUi.state = res;
    updated = true;
  }
  if (neverRes?.ok && 'neverList' in neverRes) {
    inlineUi.neverList = neverRes.neverList;
    updated = true;
  }
  if (updated && ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render())) render();
  } else if (updated && ui.view === 'unlocked' && ui.homeMounted) {
    refreshHomeInlineSiteSlot();
  }
}

function refreshHomeInlineSiteSlot(): void {
  const slot = document.getElementById('inline-site-slot');
  if (!slot || !ui.state || isVaultEmpty(ui.state) || isSearching()) {
    if (slot) slot.innerHTML = '';
    return;
  }
  const s = inlineUi.state;
  slot.innerHTML = renderHomeInlineSiteBarHtml({
    enabled: Boolean(s?.enabled),
    pageUrl: ui.currentPageUrl,
    siteKey: s?.siteKey ?? null,
    siteMode: effectiveInlineSiteMode(s),
    openMode: normalizeInlineOpenMode(s?.openMode),
    busy: inlineUi.busy,
  });
}

async function removeSaveNeverSite(siteKey: string): Promise<void> {
  if (inlineUi.busy) return;
  inlineUi.busy = true;
  inlineUi.error = '';
  const started = visit;
  const res = await sendAutoSaveRequest({ type: 'removeSaveNever', siteKey });
  inlineUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    inlineUi.error = 'Couldn’t update never-save sites right now.';
  } else if (!res.ok) {
    inlineUi.error = inlineErrorText(res.error);
  } else if ('neverList' in res) {
    inlineUi.neverList = res.neverList;
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render('#inline-enabled'))) render('#inline-enabled');
  }
}

async function maybeConsumeAutoSaveEdit(): Promise<void> {
  const res = await sendAutoSaveRequest({ type: 'consumeAutoSaveEdit' });
  if (!res?.ok || !('edit' in res) || !res.edit || saveUi.draftInfo) return;
  const edit = res.edit;
  const formRes = await sendSave<BgOpenFormResponse>({ type: 'openForm', itemId: edit.itemId });
  if (!formRes?.ok || blockedDoorForState(ui.state) || blockedDoorForForm(formRes.blocked)) return;
  mountSaveForm(
    applyAutoSavePrefill(buildStateFromOpen(formRes, { lead: null }), edit),
    edit.kind === 'update' ? '#e-pw' : '#e-name',
  );
}

async function requestInlineHostPermission(): Promise<boolean> {
  return requestHostPermissions(ext.permissions, [...INLINE_MATCHES]);
}

async function toggleInlineEnabled(nextEnabled: boolean): Promise<void> {
  if (inlineUi.busy) return;
  inlineUi.busy = true;
  inlineUi.error = '';
  const started = visit;
  if (nextEnabled) {
    const granted = await requestInlineHostPermission();
    if (started !== visit) {
      inlineUi.busy = false;
      return;
    }
    if (!granted) {
      inlineUi.busy = false;
      inlineUi.error = 'Site access wasn’t granted, so the inline icon stays off.';
      if (ui.view === 'settings') render('#inline-enabled');
      return;
    }
  }
  const res = await sendInlineRequest({ type: 'setInlineSettings', enabled: nextEnabled });
  inlineUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    inlineUi.error = 'Couldn’t update the inline icon right now.';
  } else if (!res.ok) {
    inlineUi.error = inlineErrorText(res.error);
  } else {
    const refreshed = await sendInlineRequest({
      type: 'getInlineState',
      pageUrl: ui.currentPageUrl ?? undefined,
    });
    if (started === visit) inlineUi.state = refreshed?.ok ? refreshed : res;
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render('#inline-enabled'))) render('#inline-enabled');
  }
}

async function toggleInlineBwIgnore(nextHonor: boolean): Promise<void> {
  if (inlineUi.busy) return;
  inlineUi.busy = true;
  inlineUi.error = '';
  const started = visit;
  const res = await sendInlineRequest({ type: 'setInlineSettings', honorBwIgnore: nextHonor });
  inlineUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    inlineUi.error = 'Couldn’t update the inline icon right now.';
  } else if (!res.ok) {
    inlineUi.error = inlineErrorText(res.error);
  } else {
    const refreshed = await sendInlineRequest({
      type: 'getInlineState',
      pageUrl: ui.currentPageUrl ?? undefined,
    });
    if (started === visit) inlineUi.state = refreshed?.ok ? refreshed : res;
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render('#inline-bwignore'))) render('#inline-bwignore');
  }
}

async function setInlineDefaultOpenMode(nextMode: InlineOpenMode): Promise<void> {
  if (inlineUi.busy) return;
  inlineUi.busy = true;
  inlineUi.error = '';
  const started = visit;
  const res = await sendInlineRequest({ type: 'setInlineSettings', openMode: nextMode });
  inlineUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    inlineUi.error = 'Couldn’t update the inline menu trigger right now.';
  } else if (!res.ok) {
    inlineUi.error = inlineErrorText(res.error);
  } else {
    const refreshed = await sendInlineRequest({
      type: 'getInlineState',
      pageUrl: ui.currentPageUrl ?? undefined,
    });
    if (started === visit) inlineUi.state = refreshed?.ok ? refreshed : res;
  }
  if (ui.view === 'settings') {
    const focus = `[data-act=setInlineOpenMode][data-x="${nextMode}"]`;
    if (!whenPointerUp('settings-render', () => render(focus))) render(focus);
  } else if (ui.view === 'unlocked' && ui.homeMounted) {
    refreshHomeInlineSiteSlot();
  }
}

async function setInlineSiteModeChoice(
  target: { pageUrl: string } | { siteKey: string },
  mode: InlineSiteMode,
  focus: string,
): Promise<void> {
  if (inlineUi.busy) return;
  inlineUi.busy = true;
  inlineUi.error = '';
  const started = visit;
  const res = await sendInlineRequest({
    type: 'setInlineSiteMode',
    ...target,
    mode,
  });
  inlineUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    inlineUi.error = 'Couldn’t update the inline mode for this site right now.';
  } else if (!res.ok) {
    inlineUi.error = inlineErrorText(res.error);
  } else {
    const refreshed = await sendInlineRequest({
      type: 'getInlineState',
      pageUrl: ui.currentPageUrl ?? undefined,
    });
    if (started === visit) inlineUi.state = refreshed?.ok ? refreshed : res;
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render(focus))) render(focus);
  } else if (ui.view === 'unlocked' && ui.homeMounted) {
    refreshHomeInlineSiteSlot();
  }
}

async function sendPasskeyRequest(req: BgPasskeyPopupRequest): Promise<BgPasskeyPopupResponse | null> {
  try {
    return (await ext.runtime.sendMessage<BgPasskeyPopupResponse | undefined>(req)) ?? null;
  } catch {
    return null;
  }
}

const passkeyUi = {
  enabled: false,
  excludedSites: [] as string[],
  busy: false,
  error: '',
  seq: 0,
  prompt: null as BgPendingPasskeyPrompt | null,
  selectedCredentialId: null as string | null,
  selectedTargetCipherId: '',
};

function clearPasskeyUiMemory(): void {
  passkeyUi.seq++;
  passkeyUi.enabled = false;
  passkeyUi.excludedSites = [];
  passkeyUi.busy = false;
  passkeyUi.error = '';
  passkeyUi.prompt = null;
  passkeyUi.selectedCredentialId = null;
  passkeyUi.selectedTargetCipherId = '';
}

function passkeyErrorText(error: string): string {
  switch (error) {
    case 'script_failed':
      return 'Couldn’t update passkey browser integration right now.';
    case 'no_pending_prompt':
    case 'invalid_prompt':
      return 'This passkey request is no longer active.';
    default:
      return 'Couldn’t save passkey settings right now.';
  }
}

async function loadPasskeyState(): Promise<void> {
  const seq = ++passkeyUi.seq;
  const [settingsRes, promptRes] = await Promise.all([
    sendPasskeyRequest({ type: 'getPasskeySettings' }),
    sendPasskeyRequest({ type: 'getPendingPasskeyPrompt' }),
  ]);
  if (seq !== passkeyUi.seq) return;
  let changed = false;
  if (settingsRes?.ok && 'enabled' in settingsRes) {
    const nextExcluded = normalizeExcludedSites(settingsRes.excludedSites);
    if (
      passkeyUi.enabled !== settingsRes.enabled ||
      JSON.stringify(passkeyUi.excludedSites) !== JSON.stringify(nextExcluded)
    ) {
      passkeyUi.enabled = settingsRes.enabled;
      passkeyUi.excludedSites = nextExcluded;
      changed = true;
    }
  }
  if (promptRes?.ok && 'prompt' in promptRes) {
    const nextPrompt = promptRes.prompt;
    const prevId = passkeyUi.prompt?.promptId ?? null;
    if (JSON.stringify(passkeyUi.prompt) !== JSON.stringify(nextPrompt)) {
      passkeyUi.prompt = nextPrompt;
      changed = true;
    }
    if (!nextPrompt) {
      if (passkeyUi.selectedCredentialId !== null || passkeyUi.selectedTargetCipherId !== '') {
        passkeyUi.selectedCredentialId = null;
        passkeyUi.selectedTargetCipherId = '';
        changed = true;
      }
    } else if (nextPrompt.promptId !== prevId) {
      const nextSelected =
        nextPrompt.op === 'get'
          ? (nextPrompt.candidates?.[0]?.summary.credentialId ?? null)
          : null;
      if (
        passkeyUi.selectedCredentialId !== nextSelected ||
        passkeyUi.selectedTargetCipherId !== '' ||
        passkeyUi.error !== ''
      ) {
        passkeyUi.selectedCredentialId = nextSelected;
        passkeyUi.selectedTargetCipherId = '';
        passkeyUi.error = '';
        changed = true;
      }
    } else if (nextPrompt.op === 'get') {
      const stillValid = Boolean(
        passkeyUi.selectedCredentialId &&
          nextPrompt.candidates?.some(
            (c) => c.summary.credentialId === passkeyUi.selectedCredentialId,
          ),
      );
      if (!stillValid) {
        const fallbackCredId = nextPrompt.candidates?.[0]?.summary.credentialId ?? null;
        if (passkeyUi.selectedCredentialId !== fallbackCredId) {
          passkeyUi.selectedCredentialId = fallbackCredId;
          changed = true;
        }
      }
    }
  }
  if (!changed) return;
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render())) render();
  } else if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeNotes();
  } else if (ui.view === 'item') {
    const el = document.getElementById('detail-passkey-note');
    if (el) el.textContent = passkeyDetailText(passkeyUi.enabled);
  }
}

async function togglePasskeysEnabled(nextEnabled: boolean): Promise<void> {
  if (passkeyUi.busy) return;
  passkeyUi.busy = true;
  passkeyUi.error = '';
  const started = visit;
  const res = await sendPasskeyRequest({ type: 'setPasskeySettings', enabled: nextEnabled });
  passkeyUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    passkeyUi.error = 'Couldn’t update passkey settings right now.';
  } else if (!res.ok) {
    passkeyUi.error = passkeyErrorText(res.error);
  } else if ('enabled' in res) {
    passkeyUi.enabled = res.enabled;
    passkeyUi.excludedSites = normalizeExcludedSites(res.excludedSites);
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render('#passkeys-enabled'))) render('#passkeys-enabled');
  }
}

async function updatePasskeyExcludedSites(nextList: string[], focus: string): Promise<void> {
  if (passkeyUi.busy) return;
  passkeyUi.busy = true;
  passkeyUi.error = '';
  const started = visit;
  const res = await sendPasskeyRequest({ type: 'setPasskeySettings', excludedSites: nextList });
  passkeyUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    passkeyUi.error = 'Couldn’t update excluded sites right now.';
  } else if (!res.ok) {
    passkeyUi.error = passkeyErrorText(res.error);
  } else if ('excludedSites' in res) {
    passkeyUi.enabled = res.enabled;
    passkeyUi.excludedSites = normalizeExcludedSites(res.excludedSites);
  }
  if (ui.view === 'settings') {
    if (!whenPointerUp('settings-render', () => render(focus))) render(focus);
  }
}

async function resolveActivePasskeyPrompt(action: 'approve' | 'native' | 'cancel'): Promise<void> {
  const prompt = passkeyUi.prompt;
  if (!prompt || passkeyUi.busy) return;
  passkeyUi.busy = true;
  passkeyUi.error = '';
  const started = visit;
  if (ui.view === 'unlocked' && ui.homeMounted) updateHomeNotes();
  const res = await sendPasskeyRequest({
    type: 'resolvePasskeyPrompt',
    promptId: prompt.promptId,
    action,
    ...(action === 'approve' && prompt.op === 'get' && passkeyUi.selectedCredentialId
      ? { credentialId: passkeyUi.selectedCredentialId }
      : {}),
    ...(action === 'approve' && prompt.op === 'create' && passkeyUi.selectedTargetCipherId
      ? { targetCipherId: passkeyUi.selectedTargetCipherId }
      : {}),
  });
  passkeyUi.busy = false;
  if (started !== visit) return;
  if (!res) {
    passkeyUi.error = 'Couldn’t respond to the passkey request.';
  } else if (!res.ok) {
    passkeyUi.error = passkeyErrorText(res.error);
    if (res.error === 'no_pending_prompt' || res.error === 'invalid_prompt') {
      passkeyUi.prompt = null;
      passkeyUi.selectedCredentialId = null;
      passkeyUi.selectedTargetCipherId = '';
    }
  } else {
    passkeyUi.prompt = null;
    passkeyUi.selectedCredentialId = null;
    passkeyUi.selectedTargetCipherId = '';
    passkeyUi.error = '';
  }
  if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeNotes();
  }
}

function renderPasskeySettings(): string {
  return renderPasskeySettingsHtml({
    enabled: passkeyUi.enabled,
    excludedSites: passkeyUi.excludedSites,
    currentHost: extractHostFromPageUrl(ui.currentPageUrl),
    busy: passkeyUi.busy,
    error: passkeyUi.error,
  });
}

function renderInlineSettings(): string {
  const s = inlineUi.state;
  const enabled = Boolean(s?.enabled);
  const honorBwIgnore = Boolean(s?.honorBwIgnore);
  const openMode = normalizeInlineOpenMode(s?.openMode);
  const siteKey = s?.siteKey ?? null;
  const siteMode = effectiveInlineSiteMode(s);
  const pausedList = s?.pausedList ?? [];
  const disabledAttr = inlineUi.busy ? ' disabled' : '';

  const errHtml = inlineUi.error
    ? `<p class="tools-msg bad settings-msg" role="alert">${esc(inlineUi.error)}</p>`
    : '';
  const openModeHtml = enabled ? renderInlineOpenModeHtml(openMode, inlineUi.busy) : '';
  const siteHtml = enabled && siteKey
    ? renderInlineCurrentSiteModeHtml(siteKey, siteMode, inlineUi.busy)
    : '';
  const bwHtml = enabled
    ? `<label class="opt tall"><span class="g">Honor Bitwarden ignore attributes<small>Respect data-bwignore on pages</small></span><input type="checkbox" class="sw" id="inline-bwignore" ${honorBwIgnore ? 'checked' : ''}${disabledAttr}></label>`
    : '';
  const overridesHtml = renderInlineSiteOverridesHtml(
    visibleSiteModeOverrides(s?.siteModes, openMode, pausedList),
    inlineUi.busy,
  );
  const neverListHtml =
    inlineUi.neverList.length > 0
      ? `<p class="fine inline-ov-label">Never offer to save on</p>` +
        inlineUi.neverList
          .map(
            (site) =>
              `<div class="opt compact"><span class="g trunc">${esc(site)}</span><button type="button" class="btn bare" data-act="removeSaveNever" data-x="${esc(site)}"${disabledAttr}>Remove</button></div>`,
          )
          .join('')
      : '';

  return `<label class="opt tall">
        <span class="g">Show inline autofill icon (beta)<small>Off by default</small></span>
        <input type="checkbox" class="sw" id="inline-enabled" ${enabled ? 'checked' : ''}${disabledAttr}>
      </label>${errHtml}${openModeHtml}${siteHtml}${bwHtml}${overridesHtml}${neverListHtml}`;
}

const pinUi = {
  useMaster: false,
  error: '',
  success: '',
  busy: false,
  open: false,
  mode: 'set' as 'set' | 'remove',
  lockOnRestart: true,
};

function clearPinInputs(): void {
  for (const id of ['pin', 'pin-mp', 'pin-new']) {
    const el = document.getElementById(id) as HTMLInputElement | null;
    if (el) el.value = '';
  }
}

function clearPinSettingsState(): void {
  clearPinInputs();
  pinUi.error = '';
  pinUi.success = '';
  pinUi.busy = false;
  pinUi.open = false;
  pinUi.mode = 'set';
}

function renderPinSettings(st: PopupStateSnapshot): string {
  const configured = Boolean(st.pinConfigured);
  const available = Boolean(st.pinAvailable);
  const restartOn = st.pinLockOnRestart !== false;
  const sub = !configured
    ? 'Off'
    : !available && restartOn
      ? 'Set PIN again after restart'
      : restartOn
        ? 'On (locks on restart)'
        : 'On (stays across restart)';
  const disabledAttr = pinUi.busy ? ' disabled' : '';
  const warnText = pinUi.lockOnRestart
    ? 'A PIN weakens local protection. If this device is stolen, a weak PIN can be guessed offline. Use 5 or more characters. Five wrong tries disable it.'
    : 'With this off, your PIN-wrapped key stays saved on this computer across browser restarts. Anyone with access to this computer could try guessing your PIN offline. Use 5 or more characters. Five wrong tries disable it.';

  const actions = configured
    ? `<button type="button" class="btn bare" data-act="openPinSet"${disabledAttr}>Change</button><button type="button" class="btn bare danger" data-act="openPinRemove"${disabledAttr}>Remove</button>`
    : `<button type="button" class="btn bare" data-act="openPinSet"${disabledAttr}>Set PIN</button>`;

  const restartToggle = configured
    ? `<label class="opt tall">
        <span class="g">Require master password on browser restart<small>${restartOn ? 'PIN cleared when browser closes' : 'PIN kept on this computer'}</small></span>
        <input type="checkbox" class="sw" id="pin-restart" ${restartOn ? 'checked' : ''}${disabledAttr}>
      </label>`
    : '';

  const formHtml = pinUi.open
    ? `<form class="form pin-form" id="pinf" novalidate>
        <p class="fine" role="note">${esc(pinUi.mode === 'remove' ? 'Enter your master password to remove your PIN.' : warnText)}</p>
        <div>
          <label class="lab" for="pin-mp">Current master password</label>
          <div class="box"><input id="pin-mp" type="password" autocomplete="off"${disabledAttr}></div>
        </div>
        ${
          pinUi.mode === 'set'
            ? `<div>
          <label class="lab" for="pin-new">New PIN (5–64 characters)</label>
          <div class="box"><input id="pin-new" type="password" autocomplete="off"${disabledAttr}></div>
        </div>
        <label class="opt compact">
          <span class="g">Require master password on browser restart</span>
          <input type="checkbox" class="sw" id="pin-form-restart" ${pinUi.lockOnRestart ? 'checked' : ''}${disabledAttr}>
        </label>`
            : ''
        }
        ${pinUi.error ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${esc(pinUi.error)}</p>` : ''}
        <div class="pin-form-acts">
          <button type="submit" class="btn solid"${disabledAttr}>${pinUi.busy ? 'Saving…' : pinUi.mode === 'remove' ? 'Remove PIN' : 'Save PIN'}</button>
          <button type="button" class="btn quiet" data-act="closePinForm"${disabledAttr}>Cancel</button>
        </div>
      </form>`
    : `${pinUi.error ? `<p class="tools-msg bad settings-msg" role="alert">${esc(pinUi.error)}</p>` : ''}${
        pinUi.success ? `<p class="tools-msg good settings-msg" role="status">${esc(pinUi.success)}</p>` : ''
      }`;

  return `<div class="opt tall">
        <span class="g">Unlock with PIN<small>${esc(sub)}</small></span>
        <span class="pin-row-acts">${actions}</span>
      </div>${restartToggle}${formHtml}`;
}

function formatShortcutKbd(shortcut: string): string {
  const parts = shortcut
    .split('+')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return '<kbd>Not set</kbd>';
  return parts.map((p) => `<kbd>${esc(p)}</kbd>`).join('');
}

function renderPowerToolsSettings(st: PopupStateSnapshot): string {
  const clearVal: ClipboardClearSetting =
    st.clipboardClear === '30s' || st.clipboardClear === '60s' || st.clipboardClear === '120s'
      ? st.clipboardClear
      : 'off';
  const fallbackShortcuts = [
    { name: 'autofill-login', description: 'Autofill login', shortcut: 'Ctrl+Shift+L' },
    { name: 'lock-vault', description: 'Lock vault', shortcut: 'Alt+Shift+K' },
    { name: 'copy-totp', description: 'Copy 2FA code', shortcut: 'Alt+Shift+T' },
    { name: 'generate-password', description: 'Password generator', shortcut: 'Alt+Shift+G' },
  ];
  const labels: Record<string, string> = {
    'autofill-login': 'Autofill login',
    'lock-vault': 'Lock vault',
    'copy-totp': 'Copy 2FA code',
    'generate-password': 'Password generator',
  };
  const rows =
    st.shortcuts && st.shortcuts.length > 0 ? st.shortcuts : fallbackShortcuts;
  const shortcutRowsHtml = rows
    .map(
      (s) =>
        `<div class="kbd-row"><span>${esc(labels[s.name] ?? s.description)}</span><span class="kbd-combo">${formatShortcutKbd(s.shortcut)}</span></div>`,
    )
    .join('');

  return `<div class="opt tall">
        <label class="g" for="context-menus-enabled">Right-click context menu<small>${st.contextMenusEnabled ? 'Fill or copy from page menus' : 'Asks browser permission to add page menus'}</small></label>
        <input type="checkbox" class="sw" id="context-menus-enabled" ${st.contextMenusEnabled ? 'checked' : ''}>
      </div>
      <div class="opt tall">
        <label class="g" for="auto-copy-totp">Auto-copy 2FA code after fill<small>Asks permission to copy codes after fill</small></label>
        <input type="checkbox" class="sw" id="auto-copy-totp" ${st.autoCopyTotp ? 'checked' : ''}>
      </div>
      <div class="opt tall">
        <label class="g" for="clipboard-clear">Clear clipboard after<small>Opt-in wipe for copied secrets</small></label>
        <span class="sel">
          <select id="clipboard-clear">
            <option value="off" ${clearVal === 'off' ? 'selected' : ''}>Off</option>
            <option value="30s" ${clearVal === '30s' ? 'selected' : ''}>30 seconds</option>
            <option value="60s" ${clearVal === '60s' ? 'selected' : ''}>60 seconds</option>
            <option value="120s" ${clearVal === '120s' ? 'selected' : ''}>2 minutes</option>
          </select>
          ${icon('chevron-down', 15)}
        </span>
      </div>
      <div class="v3-card" aria-label="Keyboard shortcuts">
        <h3>${icon('key', 16)} Keyboard shortcuts</h3>
        <div>${shortcutRowsHtml}</div>
        <button class="btn bare v3-card-link" type="button" data-act="openShortcuts">Customize in browser shortcuts</button>
      </div>`;
}

const toolsState = createToolsState();

async function sendTool(req: BgToolRequest): Promise<BgToolResponse> {
  try {
    const res = await ext.runtime.sendMessage<BgToolResponse | undefined>(req);
    if (!res || typeof res !== 'object') {
      return { ok: false, reason: 'unavailable', error: 'No response from extension background.' };
    }
    return res;
  } catch {
    return { ok: false, reason: 'unavailable', error: 'Could not reach extension background.' };
  }
}

function handleToolFailure(res: Extract<BgToolResponse, { ok: false }>): void {
  if (res.reason === 'locked') {
    resetToolsState(toolsState);
    toolsState.locked = true;
    toolsState.error = '';
    return;
  }
  toolsState.error = res.error || 'Action failed.';
  toolsState.notice = '';
}

function triggerDownload(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setToolsNotice(text: string, kind: 'info' | 'good' | 'bad' = 'good'): void {
  toolsState.error = '';
  toolsState.notice = text;
  toolsState.noticeKind = kind;
}

function getToolItems(): VaultItemSummary[] {
  return ui.state?.items ?? [];
}

function clearToolsTransientSecrets(): void {
  toolsState.exportPassphrase = '';
  toolsState.exportRepromptOpen = false;
  toolsState.exportMasterPassword = '';
  toolsState.aliasApiKeyInput = '';
  toolsState.importFileName = '';
  toolsState.importRaw = '';
  toolsState.importPreview = null;
  toolsState.importIncludeDuplicates = false;
  toolsState.mergeKeepId = '';
  toolsState.mergeRemoveIds = [];
  toolsState.mergePreview = null;
}

function closeToolsToSettings(): void {
  resetToolsState(toolsState);
  ui.view = 'settings';
  render();
}

function rerenderToolsIfActive(focusSelector?: string | null): void {
  if (ui.view !== 'tools' || !ui.state) return;
  mountToolsScreen(ui.state, focusSelector);
}

async function runToolTask(fn: (started: number) => Promise<void>): Promise<void> {
  if (toolsState.busy) return;
  const started = visit;
  toolsState.busy = true;
  toolsState.error = '';
  rerenderToolsIfActive(null);
  try {
    await fn(started);
  } finally {
    if (started === visit) {
      toolsState.busy = false;
      rerenderToolsIfActive(null);
    }
  }
}

async function loadToolsTabData(tab: ToolsTab): Promise<void> {
  if (tab === 'health' && !toolsState.healthAudit) {
    await runToolTask(async (started) => {
      const res = await sendTool({ type: 'healthAudit' });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('audit' in res) toolsState.healthAudit = res.audit;
    });
  } else if (tab === 'alias') {
    if (!toolsState.aliasBaseEmail && ui.state?.email) {
      toolsState.aliasBaseEmail = ui.state.email;
    }
    await runToolTask(async (started) => {
      const res = await sendTool({ type: 'aliasListProviders' });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('configured' in res) toolsState.aliasProvidersConfigured = res.configured;
    });
  } else if (tab === 'hygiene') {
    await runToolTask(async (started) => {
      const [archRes, clsRes] = await Promise.all([
        sendTool({ type: 'hygieneListArchived' }),
        sendTool({ type: 'hygieneClassifyLogins' }),
      ]);
      if (started !== visit) return;
      if (!archRes.ok) {
        handleToolFailure(archRes);
        return;
      }
      if ('archivedIds' in archRes) toolsState.archivedIds = archRes.archivedIds;
      if (clsRes.ok && 'authKinds' in clsRes) toolsState.authKinds = clsRes.authKinds;
    });
  } else if (tab === 'icons') {
    const items = getToolItems();
    if (!toolsState.iconItemId && items.length > 0) {
      toolsState.iconItemId = items[0]!.id;
    }
    await runToolTask(async (started) => {
      const quotaRes = await sendTool({ type: 'iconQuota' });
      if (started !== visit) return;
      if (!quotaRes.ok) {
        handleToolFailure(quotaRes);
        return;
      }
      if ('quota' in quotaRes) toolsState.iconQuota = quotaRes.quota;
      if (toolsState.iconItemId) {
        const iconRes = await sendTool({ type: 'iconGet', itemId: toolsState.iconItemId });
        if (started !== visit) return;
        if (iconRes.ok && 'record' in iconRes) toolsState.iconRecord = iconRes.record;
      }
    });
  }
}

function openTools(tab: ToolsTab): void {
  clearStatusBanner();
  toolsState.tab = tab;
  toolsState.locked = false;
  toolsState.error = '';
  toolsState.notice = '';
  if (!toolsState.aliasBaseEmail && ui.state?.email) {
    toolsState.aliasBaseEmail = ui.state.email;
  }
  ui.view = 'tools';
  render();
  void loadToolsTabData(tab);
}

const toolsActions: ToolsActions = {
  onBack: () => closeToolsToSettings(),
  onSelectTab: (tab) => {
    if (toolsState.tab === tab) return;
    clearToolsTransientSecrets();
    toolsState.tab = tab;
    toolsState.error = '';
    toolsState.notice = '';
    rerenderToolsIfActive(`[data-tools-tab="${tab}"]`);
    void loadToolsTabData(tab);
  },
  onChange: () => {
    // Controlled local edits update state directly without stealing focus.
  },

  // Health
  onRunHealthAudit: () => {
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'healthAudit' });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('audit' in res) {
        toolsState.healthAudit = res.audit;
        setToolsNotice('Local health check complete.');
      }
    });
  },
  onSelectHealthFilter: (filter) => {
    toolsState.healthFilter = filter;
    rerenderToolsIfActive(null);
  },
  onOpenHealthItem: (itemId) => {
    if (!itemId || !ui.itemsById.has(itemId)) return;
    clearToolsTransientSecrets();
    openItem(itemId, 'row');
  },
  onToggleHibpOptIn: (checked) => {
    toolsState.hibpOptIn = checked;
    if (!checked) toolsState.hibpSummary = null;
    rerenderToolsIfActive('#tools-hibp-optin');
  },
  onRunHibpCheck: () => {
    if (!toolsState.hibpOptIn) return;
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'healthHibpCheck', confirmedNetworkOptIn: true });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('hibp' in res) {
        toolsState.hibpSummary = res.hibp;
        setToolsNotice(
          res.hibp.breachedItemIds.length === 0
            ? 'No breached passwords found.'
            : `${res.hibp.breachedItemIds.length} breached login(s) found.`,
          res.hibp.breachedItemIds.length === 0 ? 'good' : 'bad',
        );
      }
    });
  },

  // Aliases
  onSelectAliasMode: (mode) => {
    toolsState.aliasMode = mode;
    toolsState.error = '';
    rerenderToolsIfActive(null);
  },
  onGenerateLocalAlias: () => {
    void runToolTask(async (started) => {
      let req: BgToolRequest;
      if (toolsState.aliasMode === 'plus') {
        req = {
          type: 'aliasGenerateLocal',
          mode: 'plus',
          baseEmail: toolsState.aliasBaseEmail.trim(),
          label: toolsState.aliasLabel.trim() || undefined,
        };
      } else if (toolsState.aliasMode === 'catchAll') {
        req = {
          type: 'aliasGenerateLocal',
          mode: 'catchAll',
          domain: toolsState.aliasDomain.trim(),
          prefix: toolsState.aliasPrefix.trim() || undefined,
        };
      } else {
        req = {
          type: 'aliasGenerateLocal',
          mode: 'words',
          domain: toolsState.aliasDomain.trim(),
          words: toolsState.aliasWords,
        };
      }
      const res = await sendTool(req);
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('alias' in res) {
        toolsState.aliasValue = res.alias;
        setToolsNotice('Generated locally (zero network).');
      }
    });
  },
  onCopyAlias: () => {
    if (!toolsState.aliasValue) return;
    void (async () => {
      try {
        await navigator.clipboard.writeText(toolsState.aliasValue);
        setToolsNotice('Alias copied.');
      } catch {
        toolsState.error = 'Could not copy alias to clipboard.';
      }
      rerenderToolsIfActive(null);
    })();
  },
  onToggleAliasApiOptIn: (checked) => {
    toolsState.aliasApiOptIn = checked;
    if (!checked) toolsState.aliasApiKeyInput = '';
    rerenderToolsIfActive('#tools-alias-optin');
  },
  onSelectAliasProvider: (provider) => {
    toolsState.aliasProvider = provider;
    toolsState.aliasApiKeyInput = '';
    rerenderToolsIfActive('#tools-alias-provider');
  },
  onSaveAliasApiKey: () => {
    const key = toolsState.aliasApiKeyInput.trim();
    if (!key) return;
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'aliasSaveApiKey',
        provider: toolsState.aliasProvider,
        apiKey: key,
      });
      toolsState.aliasApiKeyInput = '';
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else {
        toolsState.aliasProvidersConfigured[toolsState.aliasProvider] = true;
        setToolsNotice('API key sealed locally.');
      }
    });
  },
  onRemoveAliasApiKey: () => {
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'aliasRemoveApiKey',
        provider: toolsState.aliasProvider,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else {
        toolsState.aliasProvidersConfigured[toolsState.aliasProvider] = false;
        setToolsNotice('API key removed.');
      }
    });
  },
  onCreateProviderAlias: () => {
    if (!toolsState.aliasApiOptIn) return;
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'aliasCreateProvider',
        provider: toolsState.aliasProvider,
        confirmedNetworkOptIn: true,
        note: toolsState.aliasNote.trim() || undefined,
        domain: toolsState.aliasDomain.trim() || undefined,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('alias' in res) {
        toolsState.aliasValue = res.alias;
        setToolsNotice('Remote alias created.');
      }
    });
  },

  // Import / Export
  onSelectExportFormat: (fmt) => {
    toolsState.exportFormat = fmt;
    toolsState.exportRepromptOpen = false;
    toolsState.exportMasterPassword = '';
    toolsState.csvAck = false;
    toolsState.error = '';
    rerenderToolsIfActive(null);
  },
  onToggleCsvAck: (checked) => {
    toolsState.csvAck = checked;
    rerenderToolsIfActive('#tools-csv-ack');
  },
  onExportEncryptedJson: () => {
    const pw = toolsState.exportPassphrase;
    if (pw.length < 12) {
      toolsState.error = 'Export passphrase must be at least 12 characters.';
      rerenderToolsIfActive('#tools-export-pw');
      return;
    }
    const mp = toolsState.exportMasterPassword;
    toolsState.exportMasterPassword = '';
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'exportEncryptedJson', password: pw, ...(mp ? { masterPassword: mp } : {}) });
      if (started !== visit) return;
      if (!res.ok) {
        if (res.reason === 'reprompt_required') {
          toolsState.exportRepromptOpen = true;
        } else {
          toolsState.exportPassphrase = '';
        }
        handleToolFailure(res);
      } else if ('serialized' in res) {
        toolsState.exportPassphrase = '';
        toolsState.exportRepromptOpen = false;
        triggerDownload('notchkey-export-encrypted.json', res.serialized, 'application/json');
        setToolsNotice(`Exported encrypted JSON (${res.metadata.byteLength} bytes).`);
      }
    });
  },
  onExportPlaintextCsv: () => {
    if (!toolsState.csvAck) return;
    const mp = toolsState.exportMasterPassword;
    toolsState.exportMasterPassword = '';
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'exportPlaintextCsv', allowPlaintextCsv: true, ...(mp ? { masterPassword: mp } : {}) });
      if (started !== visit) return;
      if (!res.ok) {
        if (res.reason === 'reprompt_required') {
          toolsState.exportRepromptOpen = true;
        } else {
          toolsState.csvAck = false;
        }
        handleToolFailure(res);
      } else if ('csv' in res) {
        toolsState.csvAck = false;
        toolsState.exportRepromptOpen = false;
        triggerDownload('notchkey-export-plaintext.csv', res.csv, 'text/csv;charset=utf-8');
        const note =
          res.formulaRiskCount > 0
            ? `Exported CSV (${res.formulaRiskCount} formula-escaped cell(s)). Delete after import.`
            : 'Exported plaintext CSV. Delete after import.';
        setToolsNotice(note, 'info');
      }
    });
  },
  onSelectImportFile: (file) => {
    toolsState.importPreview = null;
    toolsState.importResult = null;
    if (!file) {
      toolsState.importFileName = '';
      toolsState.importRaw = '';
      rerenderToolsIfActive(null);
      return;
    }
    toolsState.importFileName = file.name;
    const started = visit;
    void file.text().then(
      (raw) => {
        if (started !== visit) return;
        toolsState.importRaw = raw;
        toolsState.error = '';
        rerenderToolsIfActive(null);
      },
      () => {
        if (started !== visit) return;
        toolsState.error = 'Could not read selected file.';
        rerenderToolsIfActive(null);
      },
    );
  },
  onPreviewImport: () => {
    if (!toolsState.importRaw.trim()) return;
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'importPreview',
        format: toolsState.importFormat,
        raw: toolsState.importRaw,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('preview' in res) {
        toolsState.importPreview = res.preview;
        toolsState.importResult = null;
        setToolsNotice('Preview ready. Confirm to import.');
      }
    });
  },
  onCommitImport: () => {
    if (!toolsState.importPreview) return;
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'importCommit',
        format: toolsState.importFormat,
        raw: toolsState.importRaw,
        includeDuplicates: toolsState.importIncludeDuplicates,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('result' in res) {
        toolsState.importResult = res.result;
        toolsState.importPreview = null;
        toolsState.importRaw = '';
        toolsState.importFileName = '';
        setToolsNotice(
          `Imported ${res.result.createdCount} item(s).`,
          res.result.failedCount > 0 ? 'bad' : 'good',
        );
      }
    });
  },

  // Hygiene
  onScanDuplicates: () => {
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'hygieneScanDuplicates' });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('groups' in res) {
        toolsState.dupGroups = res.groups;
        toolsState.mergePreview = null;
        setToolsNotice(
          res.groups.length === 0
            ? 'No duplicate logins found.'
            : `${res.groups.length} duplicate group(s) found.`,
        );
      }
    });
  },
  onPreviewMerge: (keepId, removeIds) => {
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'hygienePreviewMerge', keepId, removeIds });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('mergePreview' in res) {
        toolsState.mergeKeepId = keepId;
        toolsState.mergeRemoveIds = removeIds;
        toolsState.mergePreview = res.mergePreview;
      }
    });
  },
  onExecuteMerge: () => {
    if (!toolsState.mergePreview || !toolsState.mergeKeepId) return;
    void runToolTask(async (started) => {
      const res = await sendTool({
        type: 'hygieneExecuteMerge',
        confirmed: true,
        keepId: toolsState.mergeKeepId,
        removeIds: toolsState.mergeRemoveIds,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else {
        toolsState.mergePreview = null;
        toolsState.mergeKeepId = '';
        toolsState.mergeRemoveIds = [];
        setToolsNotice('Merged safely. Duplicates moved to Trash.');
        const scanRes = await sendTool({ type: 'hygieneScanDuplicates' });
        if (started === visit && scanRes.ok && 'groups' in scanRes) {
          toolsState.dupGroups = scanRes.groups;
        }
      }
    });
  },
  onCancelMerge: () => {
    toolsState.mergePreview = null;
    toolsState.mergeKeepId = '';
    toolsState.mergeRemoveIds = [];
    rerenderToolsIfActive(null);
  },
  onToggleShowArchived: (checked) => {
    toolsState.showArchivedOnly = checked;
    rerenderToolsIfActive('#tools-show-archived');
  },
  onSetArchived: (itemId, archived) => {
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'hygieneSetArchived', itemId, archived });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('archivedIds' in res) {
        toolsState.archivedIds = res.archivedIds;
        setToolsNotice(archived ? 'Item archived locally.' : 'Item unarchived.');
      }
    });
  },

  // Custom Icons
  onSelectIconItem: (itemId) => {
    toolsState.iconItemId = itemId;
    toolsState.iconRecord = null;
    void runToolTask(async (started) => {
      if (!itemId) return;
      const res = await sendTool({ type: 'iconGet', itemId });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('record' in res) toolsState.iconRecord = res.record;
    });
  },
  onUploadIconFile: (file) => {
    const itemId = toolsState.iconItemId;
    if (!file || !itemId) return;
    void runToolTask(async (started) => {
      let bytesB64: string;
      try {
        const buf = await file.arrayBuffer();
        bytesB64 = bytesToBase64(new Uint8Array(buf));
      } catch {
        toolsState.error = 'Could not read image file.';
        return;
      }
      if (started !== visit) return;
      const res = await sendTool({
        type: 'iconSet',
        itemId,
        bytesB64,
        mime: file.type || undefined,
      });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('record' in res) {
        toolsState.iconRecord = res.record;
        setToolsNotice('Custom local icon saved.');
        const qRes = await sendTool({ type: 'iconQuota' });
        if (started === visit && qRes.ok && 'quota' in qRes) {
          toolsState.iconQuota = qRes.quota;
        }
      }
    });
  },
  onRemoveIcon: () => {
    const itemId = toolsState.iconItemId;
    if (!itemId) return;
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'iconRemove', itemId });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else {
        toolsState.iconRecord = null;
        setToolsNotice('Custom icon removed.');
        const qRes = await sendTool({ type: 'iconQuota' });
        if (started === visit && qRes.ok && 'quota' in qRes) {
          toolsState.iconQuota = qRes.quota;
        }
      }
    });
  },
  onPruneOrphanIcons: () => {
    void runToolTask(async (started) => {
      const res = await sendTool({ type: 'iconPruneOrphans' });
      if (started !== visit) return;
      if (!res.ok) handleToolFailure(res);
      else if ('removedIds' in res) {
        setToolsNotice(`Pruned ${res.removedIds.length} orphan icon(s).`);
        const qRes = await sendTool({ type: 'iconQuota' });
        if (started === visit && qRes.ok && 'quota' in qRes) {
          toolsState.iconQuota = qRes.quota;
        }
      }
    });
  },
};

function mountToolsScreen(st: PopupStateSnapshot, focusSelector?: string | null): void {
  clearAfterPointerUp();
  ui.homeMounted = false;
  const view = buildToolsView({
    doc: document,
    state: toolsState,
    items: st.items ?? [],
    actions: toolsActions,
  });
  const tpl = document.createElement('template');
  tpl.innerHTML = renderFooter(st).trim();
  const foot = tpl.content.firstElementChild;
  if (foot) view.appendChild(foot);
  app.replaceChildren(view);
  if (focusSelector === null) return;
  focusScreen(focusSelector || '[data-act=toolsBack]');
}

const vaultOpsState = createVaultOpsState();

async function sendVaultOps(req: BgVaultOpsRequest): Promise<BgVaultOpsResponse> {
  try {
    const res = await ext.runtime.sendMessage<BgVaultOpsResponse | undefined>(req);
    if (!res || typeof res !== 'object') {
      return { ok: false, code: 'network_error', error: 'No response from extension background.' };
    }
    return res;
  } catch {
    return { ok: false, code: 'network_error', error: 'Could not reach extension background.' };
  }
}

function handleVaultOpsFailure(res: Extract<BgVaultOpsResponse, { ok: false }>): void {
  if (res.code === 'locked') {
    vaultOpsTrashSeq++;
    resetVaultOpsState(vaultOpsState);
    vaultOpsState.locked = true;
    vaultOpsState.error = '';
    return;
  }
  vaultOpsState.error = res.error || 'Action failed.';
  vaultOpsState.notice = '';
}

function setVaultOpsNotice(text: string, kind: 'info' | 'good' | 'bad' = 'good'): void {
  vaultOpsState.error = '';
  vaultOpsState.notice = text;
  vaultOpsState.noticeKind = kind;
}

function closeVaultOpsToSettings(): void {
  vaultOpsTrashSeq++;
  resetVaultOpsState(vaultOpsState);
  ui.view = 'settings';
  render();
}

function rerenderVaultOpsIfActive(focusSelector?: string | null): void {
  if (ui.view !== 'vaultOps' || !ui.state) return;
  mountVaultOpsScreen(ui.state, focusSelector);
}

async function runVaultOpsTask(fn: (started: number) => Promise<void>): Promise<void> {
  if (vaultOpsState.busy) return;
  const started = visit;
  vaultOpsState.busy = true;
  vaultOpsState.error = '';
  rerenderVaultOpsIfActive(null);
  try {
    await fn(started);
  } finally {
    if (started === visit) {
      vaultOpsState.busy = false;
      rerenderVaultOpsIfActive(null);
    }
  }
}

let vaultOpsFoldersSeq = 0;
let vaultOpsTrashSeq = 0;

function hydrateVaultOpsFolders(started: number): void {
  const seq = ++vaultOpsFoldersSeq;
  void sendVaultOps({ type: 'vaultListFolders' }).then((res) => {
    if (started !== visit || seq !== vaultOpsFoldersSeq || ui.view !== 'vaultOps') return;
    if (!res.ok) {
      if (res.code === 'locked') {
        handleVaultOpsFailure(res);
        rerenderVaultOpsIfActive(null);
      }
      return;
    }
    if ('folders' in res) {
      vaultOpsState.folders = res.folders.map((f) => ({ id: f.id, name: f.name }));
      rerenderVaultOpsIfActive(null);
    }
  });
}

async function refreshVaultOpsTrash(started: number): Promise<void> {
  const seq = ++vaultOpsTrashSeq;
  const res = await sendVaultOps({ type: 'vaultListTrash' });
  if (
    started !== visit ||
    seq !== vaultOpsTrashSeq ||
    ui.view !== 'vaultOps' ||
    vaultOpsState.tab !== 'trash'
  ) {
    return;
  }
  vaultOpsState.trashLoading = false;
  if (!res.ok) {
    handleVaultOpsFailure(res);
    rerenderVaultOpsIfActive(null);
    return;
  }
  if ('items' in res) {
    vaultOpsState.trashedItems = res.items;
    vaultOpsState.trashLoaded = true;
    if (vaultOpsState.trashConfirmId) {
      const target = res.items.find((it) => it.id === vaultOpsState.trashConfirmId);
      if (!target || target.locked === true) vaultOpsState.trashConfirmId = '';
    }
    rerenderVaultOpsIfActive(null);
  }
}

function hydrateVaultOpsTrash(started: number): void {
  void refreshVaultOpsTrash(started);
}

function openVaultOps(tab: VaultOpsTab): void {
  clearStatusBanner();
  vaultOpsState.tab = tab;
  vaultOpsState.locked = false;
  vaultOpsState.error = '';
  vaultOpsState.notice = '';
  if (tab === 'trash') {
    vaultOpsState.trashLoading = !vaultOpsState.trashLoaded;
  }
  const items = ui.state?.items ?? [];
  if (!vaultOpsState.editorItemId && items.length > 0) {
    vaultOpsState.editorItemId = items[0]!.id;
  }
  if (!vaultOpsState.metaItemId && items.length > 0) {
    vaultOpsState.metaItemId = items[0]!.id;
  }
  if (!vaultOpsState.orgId && ui.state?.organizations?.length) {
    const openOrg = ui.state.organizations.find((o) => o.state === 'open');
    if (openOrg) vaultOpsState.orgId = openOrg.id;
  }
  ui.view = 'vaultOps';
  render();
  hydrateVaultOpsFolders(visit);
  if (tab === 'trash') hydrateVaultOpsTrash(visit);
}

const vaultOpsActions: VaultOpsActions = {
  onBack: () => closeVaultOpsToSettings(),
  onSelectTab: (tab) => {
    if (vaultOpsState.tab === tab) return;
    vaultOpsTrashSeq++;
    clearVaultOpsTransientSecrets(vaultOpsState);
    vaultOpsState.tab = tab;
    vaultOpsState.error = '';
    vaultOpsState.notice = '';
    if (tab === 'trash') {
      vaultOpsState.trashLoading = true;
    }
    rerenderVaultOpsIfActive(`[data-vo-tab="${tab}"]`);
    if (tab === 'trash') hydrateVaultOpsTrash(visit);
  },
  onRenderOnly: () => {
    rerenderVaultOpsIfActive(null);
  },

  // Trash
  onTrashItem: (itemId) => {
    if (!itemId) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({ type: 'vaultTrashCipher', itemId });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        setVaultOpsNotice('Moved item to Trash.');
        await refreshVaultOpsTrash(started);
      }
    });
  },
  onRestoreCipher: (itemId) => {
    if (!itemId) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({ type: 'vaultRestoreCipher', itemId });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        vaultOpsState.trashedItems = vaultOpsState.trashedItems.filter((it) => it.id !== itemId);
        if (vaultOpsState.trashConfirmId === itemId) vaultOpsState.trashConfirmId = '';
        setVaultOpsNotice('Item restored from Trash.');
        await refreshVaultOpsTrash(started);
      }
    });
  },
  onRequestPermanentDelete: (itemId) => {
    const target = vaultOpsState.trashedItems.find((it) => it.id === itemId);
    if (!itemId || !target || target.locked === true) return;
    vaultOpsState.trashConfirmId = itemId;
    vaultOpsState.error = '';
    rerenderVaultOpsIfActive('#vo-trash-confirm-no');
  },
  onCancelPermanentDelete: () => {
    const prevId = vaultOpsState.trashConfirmId;
    vaultOpsState.trashConfirmId = '';
    rerenderVaultOpsIfActive(null);
    if (prevId) {
      const target = [...app.querySelectorAll<HTMLElement>('[data-vo-trash-delete]')].find(
        (node) => node.getAttribute('data-vo-trash-delete') === prevId,
      );
      target?.focus();
    }
  },
  onConfirmPermanentDelete: (itemId) => {
    const target = vaultOpsState.trashedItems.find((it) => it.id === itemId);
    if (!itemId || vaultOpsState.trashConfirmId !== itemId || !target || target.locked === true) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({
        type: 'vaultPermanentDeleteCipher',
        itemId,
        confirmed: true,
      });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        vaultOpsState.trashedItems = vaultOpsState.trashedItems.filter((it) => it.id !== itemId);
        vaultOpsState.trashConfirmId = '';
        setVaultOpsNotice('Item permanently deleted.', 'info');
        await refreshVaultOpsTrash(started);
      }
    });
  },

  // Folders
  onCreateFolder: (name) => {
    if (!name) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({ type: 'vaultCreateFolder', name });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else if ('folder' in res) {
        vaultOpsFoldersSeq++;
        vaultOpsState.folders.push(res.folder);
        vaultOpsState.newFolderName = '';
        setVaultOpsNotice('Folder created.');
      }
    });
  },
  onStartRenameFolder: (folderId) => {
    const f = vaultOpsState.folders.find((item) => item.id === folderId);
    if (!f) return;
    vaultOpsState.renameFolderId = f.id;
    vaultOpsState.renameFolderDraft = f.name;
    vaultOpsState.error = '';
    rerenderVaultOpsIfActive('#vo-folder-rename-input');
  },
  onCancelRenameFolder: () => {
    vaultOpsState.renameFolderId = '';
    vaultOpsState.renameFolderDraft = '';
    rerenderVaultOpsIfActive(null);
  },
  onSaveRenameFolder: (folderId, name) => {
    if (!folderId || !name) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({ type: 'vaultRenameFolder', folderId, name });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else if ('folder' in res) {
        vaultOpsFoldersSeq++;
        vaultOpsState.folders = vaultOpsState.folders.map((f) =>
          f.id === folderId ? res.folder : f,
        );
        vaultOpsState.renameFolderId = '';
        vaultOpsState.renameFolderDraft = '';
        setVaultOpsNotice('Folder renamed.');
      }
    });
  },
  onRequestDeleteFolder: (folderId) => {
    vaultOpsState.deleteFolderConfirmId = folderId;
    vaultOpsState.error = '';
    rerenderVaultOpsIfActive('#vo-folder-confirm-no');
  },
  onCancelDeleteFolder: () => {
    vaultOpsState.deleteFolderConfirmId = '';
    rerenderVaultOpsIfActive(null);
  },
  onConfirmDeleteFolder: (folderId) => {
    if (!folderId) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({
        type: 'vaultDeleteFolder',
        folderId,
        confirmed: true,
      });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        vaultOpsFoldersSeq++;
        vaultOpsState.folders = vaultOpsState.folders.filter((f) => f.id !== folderId);
        if (vaultOpsState.metaFolderId === folderId) vaultOpsState.metaFolderId = '';
        vaultOpsState.deleteFolderConfirmId = '';
        setVaultOpsNotice('Folder deleted. Items kept under No folder.');
      }
    });
  },
  onApplyCipherMeta: (itemId, folderId, favorite) => {
    if (!itemId) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({
        type: 'vaultSetCipherMeta',
        itemId,
        patch: { folderId, favorite },
      });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        applyLocalItemFavorite(itemId, favorite);
        setVaultOpsNotice('Item folder and favourite saved.');
      }
    });
  },

  // Editor: custom fields & URI match modes
  onSelectEditorMode: (mode) => {
    if (vaultOpsState.editorMode === mode) return;
    vaultOpsState.editorMode = mode;
    vaultOpsState.orgPassword = '';
    vaultOpsState.orgTotp = '';
    vaultOpsState.orgPasswordRevealed = false;
    vaultOpsState.error = '';
    vaultOpsState.notice = '';
    rerenderVaultOpsIfActive(null);
  },
  onSelectEditorItem: (itemId) => {
    vaultOpsState.editorItemId = itemId;
    vaultOpsState.fields = [];
    vaultOpsState.uris = [];
    vaultOpsState.uriMatchResults = null;
    vaultOpsState.orgPassword = '';
    vaultOpsState.orgTotp = '';
    vaultOpsState.orgPasswordRevealed = false;
    const item = (ui.state?.items ?? []).find((i) => i.id === itemId);
    if (item && vaultOpsState.editorMode === 'org' && vaultOpsState.orgAction === 'edit') {
      vaultOpsState.orgName = item.name || '';
      vaultOpsState.orgUsername = item.username || '';
    }
    rerenderVaultOpsIfActive(null);
  },
  onAddField: () => {
    vaultOpsState.fields.push(createDraftField(0));
    rerenderVaultOpsIfActive(null);
  },
  onRemoveField: (localId) => {
    vaultOpsState.fields = vaultOpsState.fields.filter((f) => f.localId !== localId);
    rerenderVaultOpsIfActive(null);
  },
  onToggleFieldReveal: (localId) => {
    const f = vaultOpsState.fields.find((item) => item.localId === localId);
    if (!f) return;
    f.revealed = !f.revealed;
    rerenderVaultOpsIfActive(null);
  },
  onSaveCustomFields: () => {
    const itemId = vaultOpsState.editorItemId || ui.state?.items?.[0]?.id || '';
    if (!itemId) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({
        type: 'vaultSaveCustomFields',
        itemId,
        fields: toPlainCustomFields(vaultOpsState.fields),
      });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else {
        vaultOpsState.fields = vaultOpsState.fields.map((f) => ({ ...f, revealed: false }));
        setVaultOpsNotice('Custom fields saved.');
      }
    });
  },
  onAddUri: () => {
    vaultOpsState.uris.push(createDraftUri('', null));
    rerenderVaultOpsIfActive(null);
  },
  onRemoveUri: (localId) => {
    vaultOpsState.uris = vaultOpsState.uris.filter((u) => u.localId !== localId);
    vaultOpsState.uriMatchResults = null;
    rerenderVaultOpsIfActive(null);
  },
  onTestUriMatch: () => {
    const uris = toUriMatchEntries(vaultOpsState.uris);
    if (uris.length === 0) return;
    void runVaultOpsTask(async (started) => {
      const res = await sendVaultOps({
        type: 'vaultMatchItemUris',
        uris,
        pageUrl: vaultOpsState.uriTestUrl.trim() || undefined,
      });
      if (started !== visit) return;
      if (!res.ok) handleVaultOpsFailure(res);
      else if ('results' in res) {
        vaultOpsState.uriMatchResults = res.results;
        setVaultOpsNotice(res.matched ? 'URI matched test page.' : 'No URI matched test page.', 'info');
      }
    });
  },

  // Shared org login
  onSelectOrgAction: (action) => {
    if (vaultOpsState.orgAction === action) return;
    vaultOpsState.orgAction = action;
    vaultOpsState.orgPassword = '';
    vaultOpsState.orgTotp = '';
    vaultOpsState.orgPasswordRevealed = false;
    vaultOpsState.error = '';
    vaultOpsState.notice = '';
    if (action === 'edit') {
      const shared = (ui.state?.items ?? []).find((i) => i.shared && i.id === vaultOpsState.editorItemId)
        ?? (ui.state?.items ?? []).find((i) => i.shared);
      if (shared) {
        vaultOpsState.editorItemId = shared.id;
        vaultOpsState.orgName = shared.name || '';
        vaultOpsState.orgUsername = shared.username || '';
      }
    } else {
      vaultOpsState.orgName = '';
      vaultOpsState.orgUsername = '';
      vaultOpsState.orgNotes = '';
      vaultOpsState.orgUri = '';
      vaultOpsState.orgUriMatch = null;
    }
    rerenderVaultOpsIfActive(null);
  },
  onToggleOrgPasswordReveal: () => {
    vaultOpsState.orgPasswordRevealed = !vaultOpsState.orgPasswordRevealed;
    rerenderVaultOpsIfActive('#vo-org-pw-reveal');
  },
  onSubmitOrgLogin: () => {
    const uri = vaultOpsState.orgUri.trim();
    const uris = uri ? [{ uri, match: vaultOpsState.orgUriMatch }] : undefined;
    if (vaultOpsState.orgAction === 'create') {
      const draft = {
        organizationId: vaultOpsState.orgId.trim(),
        collectionIds: [vaultOpsState.orgCollectionId.trim()],
        name: vaultOpsState.orgName.trim(),
        username: vaultOpsState.orgUsername.trim() || null,
        password: vaultOpsState.orgPassword || null,
        notes: vaultOpsState.orgNotes.trim() || null,
        uris,
        favorite: vaultOpsState.orgFavorite,
      };
      void runVaultOpsTask(async (started) => {
        const res = await sendVaultOps({ type: 'vaultCreateOrgLogin', draft });
        vaultOpsState.orgPassword = '';
        vaultOpsState.orgTotp = '';
        vaultOpsState.orgPasswordRevealed = false;
        if (started !== visit) return;
        if (!res.ok) handleVaultOpsFailure(res);
        else {
          vaultOpsState.orgName = '';
          vaultOpsState.orgUsername = '';
          vaultOpsState.orgNotes = '';
          vaultOpsState.orgUri = '';
          vaultOpsState.orgUriMatch = null;
          setVaultOpsNotice('Shared login created.');
        }
      });
    } else {
      const shared = (ui.state?.items ?? []).find((i) => i.shared && i.id === vaultOpsState.editorItemId)
        ?? (ui.state?.items ?? []).find((i) => i.shared);
      if (!shared) return;
      const hidePw = shared.viewPassword === false;
      const changes: {
        name?: string;
        username?: string | null;
        password?: string | null;
        notes?: string | null;
        uris?: Array<{ uri: string; match?: number | null }>;
      } = {
        name: vaultOpsState.orgName.trim(),
        username: vaultOpsState.orgUsername.trim() || null,
        notes: vaultOpsState.orgNotes.trim() || null,
        uris,
      };
      if (!hidePw && vaultOpsState.orgPassword.length > 0) {
        changes.password = vaultOpsState.orgPassword;
      }
      void runVaultOpsTask(async (started) => {
        const res = await sendVaultOps({
          type: 'vaultEditOrgLogin',
          itemId: shared.id,
          changes,
        });
        vaultOpsState.orgPassword = '';
        vaultOpsState.orgTotp = '';
        vaultOpsState.orgPasswordRevealed = false;
        if (started !== visit) return;
        if (!res.ok) handleVaultOpsFailure(res);
        else setVaultOpsNotice('Shared login updated.');
      });
    }
  },
};

function mountVaultOpsScreen(st: PopupStateSnapshot, focusSelector?: string | null): void {
  clearAfterPointerUp();
  ui.homeMounted = false;
  const view = buildVaultOpsView({
    doc: document,
    state: vaultOpsState,
    items: st.items ?? [],
    organizations: st.organizations ?? [],
    actions: vaultOpsActions,
  });
  const tpl = document.createElement('template');
  tpl.innerHTML = renderFooter(st).trim();
  const foot = tpl.content.firstElementChild;
  if (foot) view.appendChild(foot);
  app.replaceChildren(view);
  if (focusSelector === null) return;
  focusScreen(focusSelector || '[data-act=vaultOpsBack]');
}

const saveItemState = createSaveItemViewState();
let itemFillFeedback: ItemFillFeedback | null = null;
let saveItemReturnTo: 'settings' | 'item' = 'settings';

async function sendSaveItems(req: BgSaveItemsRequest): Promise<BgSaveItemsResponse> {
  try {
    const res = await ext.runtime.sendMessage<BgSaveItemsResponse | undefined>(req);
    if (!res || typeof res !== 'object') {
      return { ok: false, code: 'fill_failed', error: 'No response from extension background.' };
    }
    return res;
  } catch {
    return { ok: false, code: 'fill_failed', error: 'Could not reach extension background.' };
  }
}

function closeSaveItem(): void {
  resetSaveItemViewState(saveItemState);
  ui.view = saveItemReturnTo;
  render();
}

function rerenderSaveItemIfActive(focusSelector?: string | null): void {
  if (ui.view !== 'saveItem' || !ui.state) return;
  mountSaveItemScreen(ui.state, focusSelector);
}

function openSaveItemCreate(kind: 'note' | 'card' | 'identity'): void {
  clearStatusBanner();
  resetSaveItemViewState(saveItemState);
  saveItemState.mode = 'create';
  saveItemState.kind = kind;
  saveItemReturnTo = 'settings';
  ui.view = 'saveItem';
  render('#si-name');
}

function openSaveItemEdit(
  itemId: string,
  kind: 'note' | 'card' | 'identity',
  name: string,
  favorite = false,
): void {
  clearStatusBanner();
  resetSaveItemViewState(saveItemState);
  saveItemState.mode = 'edit';
  saveItemState.kind = kind;
  saveItemState.itemId = itemId;
  saveItemState.name = name;
  saveItemState.favorite = favorite;
  saveItemReturnTo = 'item';
  ui.view = 'saveItem';
  render('#si-name');
}

async function runClickOnlyItemFill(itemId: string, kind: 'card' | 'identity'): Promise<void> {
  const started = visit;
  itemFillFeedback = { itemId, busy: true, ok: null, message: '' };
  if (ui.view === 'item') renderItemPreservingScroll('#si-detail-fill');
  try {
    const res = await sendSaveItems(
      kind === 'card'
        ? { type: 'fillCardItem', itemId }
        : { type: 'fillIdentityItem', itemId },
    );
    if (started !== visit) return;
    if (!res.ok) {
      itemFillFeedback = { itemId, busy: false, ok: false, message: res.error || 'Could not fill item.' };
    } else if ('origin' in res) {
      itemFillFeedback = { itemId, busy: false, ok: true, message: `Filled on ${res.origin}.` };
    } else {
      itemFillFeedback = { itemId, busy: false, ok: true, message: 'Filled active page.' };
    }
  } finally {
    if (started === visit && ui.view === 'item') {
      renderItemPreservingScroll('#si-detail-fill');
    }
  }
}

const saveItemActions: SaveItemActions = {
  onBack: () => closeSaveItem(),
  onToggleReveal: (fieldKey) => {
    saveItemState.revealed[fieldKey] = !saveItemState.revealed[fieldKey];
    rerenderSaveItemIfActive(null);
  },
  onSubmit: () => {
    if (saveItemState.busy || saveItemState.name.trim().length === 0) return;
    const draft = buildSaveItemDraft(saveItemState);
    const kind = saveItemState.kind;
    const isEdit = saveItemState.mode === 'edit';
    const itemId = saveItemState.itemId;
    const started = visit;
    saveItemState.busy = true;
    saveItemState.error = '';
    rerenderSaveItemIfActive(null);
    void (async () => {
      try {
        const res = await sendSaveItems(
          isEdit
            ? { type: 'vaultEditItem', itemId, kind, draft }
            : { type: 'vaultCreateItem', kind, draft },
        );
        if (started !== visit) return;
        if (!res.ok) {
          if (res.code === 'locked') {
            resetSaveItemViewState(saveItemState);
            saveItemState.locked = true;
          } else {
            saveItemState.error = res.error || 'Could not save item.';
          }
          saveItemState.busy = false;
          rerenderSaveItemIfActive(null);
          return;
        }
        const hadLuhnWarn = 'warnings' in res && Array.isArray(res.warnings) && res.warnings.includes('luhn_check_failed');
        const nextStatus = hadLuhnWarn
          ? 'Saved item (card number failed Luhn check).'
          : isEdit
            ? 'Item updated.'
            : 'Item saved.';
        resetSaveItemViewState(saveItemState);
        ui.view = saveItemReturnTo;
        flashStatus(nextStatus, undefined, 'saveItem');
        render();
      } catch {
        if (started === visit) {
          saveItemState.busy = false;
          saveItemState.error = 'Could not save item.';
          rerenderSaveItemIfActive(null);
        }
      }
    })();
  },
};

function mountSaveItemScreen(st: PopupStateSnapshot, focusSelector?: string | null): void {
  clearAfterPointerUp();
  ui.homeMounted = false;
  const view = buildSaveItemView({
    doc: document,
    state: saveItemState,
    actions: saveItemActions,
  });
  const tpl = document.createElement('template');
  tpl.innerHTML = renderFooter(st).trim();
  const foot = tpl.content.firstElementChild;
  if (foot) view.appendChild(foot);
  app.replaceChildren(view);
  if (focusSelector === null) return;
  focusScreen(focusSelector || '[data-act=saveItemBack]');
}

function renderSettings(st: PopupStateSnapshot): string {
  const theme = currentTheme();
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  return `<section class="plate hue own settings-plate">
    <div class="dh">
      ${ib('back', 'arrow-left', BACK_LABEL)}
      <h1 class="settings-title">Settings</h1>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${renderSaveError(st)}
  <div class="scroll">
    <div class="form settings-form">
      <h2 class="settings-sec-hd">Security</h2>
      <div class="opt tall">
        <label class="g" for="stay">Stay unlocked for<small>${st.lockAt === null ? '' : `Until ${esc(until)}`}</small></label>
        ${staySelect(ui.customLockOpen ? 'custom' : st.stayDuration)}
      </div>
      ${
        ui.customLockOpen || st.stayDuration === 'custom'
          ? `<div class="opt num-row">
        <label class="g settings-num-lbl" for="stay-custom-min">Custom minutes (${CUSTOM_LOCK_MIN_MINUTES}–${CUSTOM_LOCK_MAX_MINUTES})</label>
        <input id="stay-custom-min" class="settings-num-inp" type="number" min="${CUSTOM_LOCK_MIN_MINUTES}" max="${CUSTOM_LOCK_MAX_MINUTES}" step="1" value="${esc(ui.customLockDraft || String(st.customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES))}">
        <button type="button" class="btn quiet" data-act="saveCustomLock">Save</button>
      </div>`
          : ''
      }
      <div class="opt tall">
        <label class="g" for="idle-lock-enabled">Lock when idle<small>${st.idleLockEnabled ? `After ${esc(formatMinutesLabel(st.idleLockMinutes ?? DEFAULT_IDLE_LOCK_MINUTES))} of inactivity` : 'Asks permission to detect browser inactivity'}</small></label>
        <input type="checkbox" class="sw" id="idle-lock-enabled" ${st.idleLockEnabled ? 'checked' : ''}>
      </div>
      ${
        st.idleLockEnabled
          ? `<div class="opt num-row">
        <label class="g settings-num-lbl" for="idle-lock-min">Idle minutes (${CUSTOM_LOCK_MIN_MINUTES}–${CUSTOM_LOCK_MAX_MINUTES})</label>
        <input id="idle-lock-min" class="settings-num-inp" type="number" min="${CUSTOM_LOCK_MIN_MINUTES}" max="${CUSTOM_LOCK_MAX_MINUTES}" step="1" value="${esc(ui.idleLockDraft || String(st.idleLockMinutes ?? DEFAULT_IDLE_LOCK_MINUTES))}">
        <button type="button" class="btn quiet" data-act="saveIdleLock">Save</button>
      </div>`
          : ''
      }
      ${renderPinSettings(st)}
      <h2 class="settings-sec-hd">Appearance &amp; List</h2>
      <div class="opt tall">
        <label class="g" for="theme">Look</label>
        <span class="sel">
          <select id="theme" aria-label="Look">
            <option value="light" ${theme === 'light' ? 'selected' : ''}>Light</option>
            <option value="dark" ${theme === 'dark' ? 'selected' : ''}>Dark</option>
          </select>
          ${icon('chevron-down', 15)}
        </span>
      </div>
      <div class="opt tall">
        <label class="g" for="sort-mode">Sort list by</label>
        <span class="sel">
          <select id="sort-mode" aria-label="Sort list by">
            <option value="name" ${normalizeSortMode(st.sortMode) === 'name' ? 'selected' : ''}>Name</option>
            <option value="site" ${normalizeSortMode(st.sortMode) === 'site' ? 'selected' : ''}>Site</option>
            <option value="recent" ${normalizeSortMode(st.sortMode) === 'recent' ? 'selected' : ''}>Recent</option>
            <option value="used" ${normalizeSortMode(st.sortMode) === 'used' ? 'selected' : ''}>Most used</option>
          </select>
          ${icon('chevron-down', 15)}
        </span>
      </div>
      <h2 class="settings-sec-hd">Autofill &amp; Passkeys</h2>
      ${renderInlineSettings()}
      ${renderPasskeySettings()}
      ${renderPowerToolsSettings(st)}
      <h2 class="settings-sec-hd">Tools &amp; Account</h2>
      ${renderSaveItemsSettingsEntry()}
      ${renderToolsSettingsEntry()}
      ${renderVaultOpsSettingsEntry()}
      <div class="opt tall${saveUi.askOut ? ' asks' : ''}">
        ${
          saveUi.askOut
            ? renderSignOutAsk({
                locked: false,
                syncStopped: Boolean(st.syncStopped || st.serverNote?.kind === 'account'),
                offline: st.offline,
                hasDraft: Boolean(saveUi.draftInfo),
                draftName: saveUi.draftInfo?.protected ? 'This login' : (saveUi.draftInfo?.name ?? ''),
                busy: ui.busy,
              })
            : `<span class="g trunc">${esc(st.email || '')}<small>${esc(st.serverHost || '')}</small></span><button type="button" class="btn bare danger" data-act="signOut">Sign out</button>`
        }
      </div>
    </div>
  </div>
  ${renderFooter(st)}`;
}

function renderGenerator(st: PopupStateSnapshot): string {
  const { kind, length, words, caps, num, sym, excludeAmbiguous, symbols, excludeSymbols } =
    genSession.choices;
  const isWords = kind === 'words';
  const rangeLabel = isWords ? 'Words' : 'Length';
  const kindBtn = (k: 'random' | 'words', label: string) =>
    `<button type="button" role="radio" aria-checked="${kind === k}" tabindex="${kind === k ? 0 : -1}" data-act="genKind" data-x="${k}">${label}</button>`;
  const toggle = (key: 'caps' | 'num' | 'sym' | 'excludeAmbiguous', label: string, on: boolean) =>
    `<label class="opt"><span class="g">${label}</span><input type="checkbox" class="sw" data-g="${key}" ${on ? 'checked' : ''}></label>`;
  const symControls =
    !isWords && sym
      ? `<div class="gen-syms">
        <div>
          <label class="lab" for="gen-sym-set">Symbols</label>
          <div class="box"><input id="gen-sym-set" type="text" data-g-text="symbols" value="${esc(symbols)}" autocomplete="off" spellcheck="false" maxlength="64"></div>
        </div>
        <div>
          <label class="lab" for="gen-sym-ex">Exclude</label>
          <div class="box"><input id="gen-sym-ex" type="text" data-g-text="excludeSymbols" value="${esc(excludeSymbols)}" placeholder="None" autocomplete="off" spellcheck="false" maxlength="64"></div>
        </div>
      </div>`
      : '';
  return `<section class="plate hue own gen">
    <div class="dh">
      ${ib('back', 'arrow-left', BACK_LABEL)}
      <h1 style="font-size:16px;font-weight:700;padding-left:9px">Password generator</h1>
    </div>
    <div class="out" id="gout"></div>
    <div class="row2"><button type="button" class="btn solid" data-act="copyGen"></button><button type="button" class="btn tint" data-act="again"></button></div>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="sr-only" id="gen-sr" role="status"></div>
  <div class="scroll">
    <div class="form" style="gap:10px;padding-top:30px">
      <div class="seg" role="radiogroup" aria-label="Kind">${kindBtn('random', 'Random')}${kindBtn('words', 'Words')}</div>
      <label>
        <div class="opt" style="min-height:34px"><span class="g" style="font-weight:600">${rangeLabel}</span><output id="lenv" class="num" aria-live="off" style="font-weight:700;font-size:17px"></output></div>
        <input type="range" id="len" aria-label="${rangeLabel}" min="${isWords ? GEN_MIN_WORDS : GEN_MIN_LENGTH}" max="${isWords ? GEN_MAX_WORDS : GEN_MAX_LENGTH}" value="${isWords ? words : length}">
      </label>
      <div>${toggle('caps', 'Capital letters', caps)}${toggle('num', 'Numbers', num)}${isWords ? '' : toggle('sym', 'Symbols', sym) + toggle('excludeAmbiguous', 'Leave out look-alikes', excludeAmbiguous)}</div>
      ${symControls}
      <p class="fine">${isWords ? 'Easier to type on a TV or phone.' : excludeAmbiguous ? 'Leaves out look-alikes such as 0, O, 1, l, I and |.' : 'Includes look-alikes such as 0, O, 1, l, I and |.'}</p>
    </div>
  </div>
  ${renderFooter(st)}`;
}

function renderUnreadable(): string {
  let extra = '';
  if (ui.readFailedCount >= 2) {
    if (ui.resetFailed) {
      extra = `<p class="fine" role="alert" style="margin-top:16px">${esc(ui.error || 'notchkey couldn’t clear its data on this computer. Remove and add the extension in your browser to start fresh. Your vault on the server isn’t touched.')}</p>`;
    } else if (ui.resetArmed) {
      extra = `<p class="fine" role="alert" style="margin-top:16px">This removes notchkey’s saved data on this computer only. Your vault on the server isn’t touched.</p>
      <div class="btns" style="margin-top:10px">
        <button type="button" class="btn" data-act="confirmReset" ${ui.busy ? 'disabled' : ''}>Remove data on this computer</button>
        <button type="button" class="link" data-act="cancelReset" ${ui.busy ? 'disabled' : ''}>Cancel</button>
      </div>`;
    } else {
      extra = `<p class="fine" style="margin-top:16px">Still not working? You can clear notchkey’s data on this computer only. Your vault on the server isn’t touched.</p>
      <div class="btns" style="margin-top:8px">
        <button type="button" class="link" data-act="armReset" ${ui.busy ? 'disabled' : ''}>Reset notchkey on this computer</button>
      </div>`;
    }
  }
  return `<section class="plate hue own">
    <div class="top" style="min-height:40px">
      <span style="font-size:17px;font-weight:700">notchkey</span>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="scroll under">
    <div class="empty" role="alert" aria-labelledby="urt">
      <h2 id="urt">notchkey can’t read its saved data</h2>
      <p id="urd">${esc(ui.error && !ui.resetFailed ? ui.error : 'Free up some disk space, then restart your browser.')}</p>
      <div class="btns">
        <button type="button" class="btn solid" data-act="retryInit" aria-describedby="urd" ${ui.busy ? 'disabled' : ''}>${icon('refresh', 16)}${ui.busy ? 'Checking…' : 'Try again'}</button>
      </div>
      ${extra}
    </div>
  </div>`;
}

// Firefox runs the popup before it is on screen and can drop a focus() without a word. The newest dropped one is kept
// and tried once more when the popup gets the keyboard, unless the person already chose something.
let focusWish: { view: View; selector: string } | null = null;

const findEnabled = (selector: string) => app.querySelector<HTMLElement>(`${selector}:not(:disabled)`);

function applyEarlyTyping(target: HTMLElement): void {
  if (!earlyTyping.isActive) return;
  const text = earlyTyping.drain(ui.view, target.id);
  if (!text || !(target instanceof HTMLInputElement)) return;
  target.value = text;
  target.setSelectionRange(text.length, text.length);
  if (ui.view === 'unlocked' && target.id === 'q') {
    // Dispatch a real input event so listeners (and search) observe drained early typing once.
    // Never emit synthetic input events for #mp (master password).
    target.dispatchEvent(new Event('input', { bubbles: true }));
  }
}

window.addEventListener('focus', () => {
  const wish = focusWish;
  focusWish = null;
  if (!wish) return;
  if (wish.view !== ui.view || document.activeElement !== document.body) {
    earlyTyping.drop();
    return;
  }
  const target = findEnabled(wish.selector);
  target?.focus({ preventScroll: true });
  if (target && document.activeElement === target) applyEarlyTyping(target);
  else earlyTyping.drop();
});

function focusScreen(selector: string): HTMLElement {
  const target = findEnabled(selector) || app;
  target.focus({ preventScroll: true });
  focusWish = document.activeElement === target ? null : { view: ui.view, selector };
  if (document.activeElement === target) {
    applyEarlyTyping(target);
  } else if (
    !(ui.view === 'unlocked' && target.id === 'q') &&
    !(ui.view === 'locked' && target.id === 'mp')
  ) {
    earlyTyping.drop();
  }
  return target;
}

function render(focusSelector?: string | null): void {
  const st = ui.state;
  if (!st && ui.view !== 'unreadable') return;
  if (!firstScreenPending) {
    earlyTyping.drop();
  } else {
    firstScreenPending = false;
    clearAfterPointerUp();
    if (focusSelector === null) earlyTyping.drop();
  }
  if (focusWish?.view !== ui.view) focusWish = null;

  if (ui.view === 'unlocked') {
    updateHomeView(
      isSearching() ? undefined : { restoreScroll: ui.homeScrollTop },
    );
    if (focusSelector === null) return;
    const target = focusScreen(focusSelector || '#q');
    if (target.id === 'q') {
      const len = (target as HTMLInputElement).value.length;
      (target as HTMLInputElement).setSelectionRange(len, len);
    }
    return;
  }

  ui.homeMounted = false;
  let html = '';
  if (ui.view === 'unreadable') html = renderUnreadable();
  else if (ui.view === 'setup') html = renderSetup();
  else if (ui.view === 'http') html = renderHttpWarning();
  else if (ui.view === 'weak') html = renderWeakProtection();
  else if (ui.view === '2fa') html = renderTwoFactor();
  else if (ui.view === 'locked') html = renderLocked(st!);
  else if (ui.view === 'syncing') html = renderSyncing(st!);
  else if (ui.view === 'item') html = renderItemPage();
  else if (ui.view === 'form' && saveUi.form) html = renderSaveFormShell(saveUi.form);
  else if (ui.view === 'settings') html = renderSettings(st!);
  else if (ui.view === 'tools') {
    mountToolsScreen(st!, focusSelector);
    return;
  }
  else if (ui.view === 'vaultOps') {
    mountVaultOpsScreen(st!, focusSelector);
    return;
  }
  else if (ui.view === 'saveItem') {
    mountSaveItemScreen(st!, focusSelector);
    return;
  }
  else if (ui.view === 'generator') html = renderGenerator(st!);

  clearAfterPointerUp();
  app.innerHTML = html;
  enhanceCustomSelects(
    app,
    '#stay, #clipboard-clear, #theme, #sort-mode, [data-inline-site-mode]',
    (sel) =>
      sel.hasAttribute('data-inline-site-mode')
        ? { compact: true, align: 'end' }
        : { compact: true, quiet: true, align: 'end' },
  );
  if (ui.view === 'form' && saveUi.form) {
    drawSaveUris();
    aroundSaveForm();
  }
  updateGenerator();

  if (focusSelector === null) return;
  const defaultFocus: Record<View, string> = {
    setup: '#srv',
    http: '[data-act=httpback]',
    weak: '[data-act=weakback]',
    '2fa': '#totp',
    locked: st?.signOutNote ? '[data-act=switchAccount]' : saveUi.askOut ? '[data-act=nout]' : '#mp',
    syncing: '.empty .btn',
    unlocked: '#q',
    item: '[data-act=back]',
    form: '#e-name',
    settings: saveUi.askOut ? '[data-act=nout]' : '[data-act=back]',
    tools: '[data-act=toolsBack]',
    vaultOps: '[data-act=vaultOpsBack]',
    saveItem: '[data-act=saveItemBack]',
    generator: '[data-act=copyGen]',
    unreadable: '[data-act=retryInit]',
  };
  if (ui.view === 'form') {
    focusSave(focusSelector || defaultFocus.form);
  } else {
    focusScreen(focusSelector || defaultFocus[ui.view]);
  }
}

function updateFooterInPlace(): void {
  if (whenPointerUp('footer', updateFooterInPlace)) return;
  const st = ui.state;
  if (!st) return;
  const oldFoot = app.querySelector('footer.foot');
  if (!oldFoot) return;
  const active = document.activeElement as HTMLElement | null;
  const inFooter = Boolean(active && oldFoot.contains(active));
  const activeAct = inFooter ? (active?.dataset?.act ?? '') : '';
  const tpl = document.createElement('template');
  tpl.innerHTML = renderFooter(st).trim();
  const nextFoot = tpl.content.firstElementChild;
  if (!nextFoot) return;
  oldFoot.replaceWith(nextFoot);
  if (inFooter && activeAct) {
    nextFoot
      .querySelector<HTMLElement>(`[data-act="${CSS.escape(activeAct)}"]:not(:disabled)`)
      ?.focus({ preventScroll: true });
  }
}

function clearStatusBanner(): void {
  ui.statusMsg = '';
  ui.statusBad = false;
  if (statusTimer) {
    clearTimeout(statusTimer);
    statusTimer = null;
  }
}

function flashStatus(msg: string, refocusSelector?: string, copiedKey?: string | null): void {
  ui.statusMsg = msg;
  ui.statusBad = copiedKey === null;
  if (copiedKey !== undefined) {
    ui.copiedKey = copiedKey;
  }
  if (statusTimer) clearTimeout(statusTimer);
  if (ui.view === 'unlocked' && ui.homeMounted) {
    if (copiedKey !== undefined) updateHomePlate();
    updateHomeFooter();
    if (refocusSelector && !pointerIsDown) {
      app.querySelector<HTMLElement>(`${refocusSelector}:not(:disabled)`)?.focus({
        preventScroll: true,
      });
    }
  } else if (ui.view === 'item') {
    if (copiedKey !== undefined) {
      renderItemPreservingScroll(refocusSelector ?? null);
    } else {
      updateFooterInPlace();
      if (refocusSelector && !pointerIsDown) {
        app.querySelector<HTMLElement>(`${refocusSelector}:not(:disabled)`)?.focus({
          preventScroll: true,
        });
      }
    }
  } else if (ui.view === 'generator') {
    updateFooterInPlace();
    updateGenerator();
  } else if (!whenPointerUp('flash-render', () => render(refocusSelector ?? null))) {
    render(refocusSelector ?? null);
  }
  const clearLater = () => {
    if (pointerIsDown) {
      statusTimer = setTimeout(clearLater, 120);
      return;
    }
    const active = document.activeElement as HTMLElement | null;
    const activeAct = active?.dataset?.act;
    const hadCopied = ui.copiedKey !== null;
    ui.statusMsg = '';
    ui.statusBad = false;
    ui.copiedKey = null;
    if (ui.view === 'unlocked' && ui.homeMounted) {
      if (hadCopied) updateHomePlate();
      updateHomeFooter();
    } else if (ui.view === 'item') {
      if (hadCopied) {
        renderItemPreservingScroll(null);
      } else {
        updateFooterInPlace();
      }
    } else if (ui.view === 'generator') {
      updateFooterInPlace();
      updateGenerator();
    } else {
      render(activeAct ? `[data-act=${CSS.escape(activeAct)}]` : (refocusSelector ?? null));
    }
  };
  if (staysInBar(msg)) return;
  statusTimer = setTimeout(clearLater, ui.statusBad ? 5000 : 1800);
}

// --- Core messaging ---

// Null when no answer came, for example because the browser stopped the background part. The message
// then rejects (seen in Chrome and Firefox), and an empty reply means the same.
async function trySend(req: BgRequest): Promise<BgResponse | null> {
  try {
    return (await ext.runtime.sendMessage<BgResponse | undefined>(req)) ?? null;
  } catch {
    return null;
  }
}

async function trySendCore(req: BgCoreRequest): Promise<BgCoreResponse | null> {
  try {
    const res = await ext.runtime.sendMessage<BgCoreResponse | undefined>(req);
    return res && typeof res === 'object' && 'coreAvailable' in res ? res : null;
  } catch {
    return null;
  }
}

async function handleCoreLocked(): Promise<void> {
  const started = visit;
  clearHomeMemory();
  const res = await trySend({ type: 'getState' });
  const action = resolveCoreLockedAction({
    visitChanged: started !== visit,
    currentView: ui.view,
    stateScreen: res?.ok ? res.state.screen : null,
  });
  if (action.kind === 'ignore') return;
  if (action.kind === 'apply' && res?.ok) {
    applySnapshot(res.state);
    render();
  } else if (res?.ok) {
    // Core reported locked while getState still said unlocked: fail closed to the lock screen with zero vault items.
    applySnapshot({ ...res.state, screen: 'locked', items: [] });
    render();
  } else if (ui.state) {
    ui.state = { ...ui.state, screen: 'locked', items: [] };
    ui.view = 'locked';
    render();
  }
}

async function send(req: BgRequest): Promise<BgResponse> {
  if (req.type === 'connect' || req.type === 'unlock') {
    signInId = crypto.randomUUID();
    req = { ...req, signInId };
  }
  const res = await trySend(req);
  if (res) return res;
  // Interrupted: asking again starts the background part, which knows the true state.
  const state = (await trySend({ type: 'getState' }))?.state;
  const unfinished =
    req.type === 'sync' ||
    (req.type === 'connect' && state?.screen === 'setup') ||
    (req.type === 'unlock' && state?.screen === 'locked');
  if (state && !unfinished) return { ok: true, state };
  return {
    ok: false,
    error:
      req.type === 'unlock'
        ? 'Unlocking was interrupted. Try again.'
        : 'That was interrupted before it finished. Try again.',
    errorCode: 'interrupted',
    state: state ?? (ui.state ? { ...ui.state, syncing: false } : undefined),
  };
}

// --- Active tab reading (activeTab only, no URL override or test hook) ---

function resetSelectionForSiteChange(): void {
  fill.onPageChange();
  if (!isSearching() && home.target) {
    home.choose(null);
    if (ui.view === 'unlocked' && ui.homeMounted) {
      refreshSelectionVisuals(false);
    }
  }
}

function syncHomeAfterSiteChange(): void {
  const prevTab = ui.tab;
  const prevTarget = home.target;
  if (ui.state?.screen === 'unlocked') syncDefaultTabIfNeeded();
  home.reconcile();
  if (ui.view === 'item' && Boolean(app.querySelector('[data-act=fill]')) !== isSiteLogin(ui.selectedItemId)) {
    renderItemPreservingScroll(null);
  }
  if (ui.view === 'item') sayIfNotOnScreen();
  if (ui.view !== 'unlocked' || !ui.homeMounted || isSearching()) return;
  updateHomePlate();
  sayIfNotOnScreen();
  if (ui.tab !== prevTab) {
    updateHomeTabs();
    updateHomeList({ resetScroll: true });
  } else if (
    getVisibleSiteMatches().length !== ui.drawnSiteCount ||
    ui.tab === 'recent' ||
    home.target !== prevTarget
  ) {
    updateHomeList();
  }
  updateActiveDescendant();
}

async function querySiteMatches(): Promise<void> {
  const st = ui.state;
  if (!st || st.screen !== 'unlocked') return;

  const reqId = siteTracker.next();
  if (!ui.currentPageUrl || st.items.length === 0) {
    ui.siteMatches = [];
    ui.siteCoreStatus = 'ready';
    syncHomeAfterSiteChange();
    return;
  }

  ui.siteCoreStatus = 'loading';
  if (ui.view === 'unlocked' && ui.homeMounted && !isSearching() && !ui.homeRepromptOpen) {
    updateHomePlate();
  }

  const pageUrl = ui.currentPageUrl;
  const result = await queryCoreWithRetry(
    trySendCore,
    { type: 'queryCore', pageUrl, pageOnly: true },
    () => !siteTracker.isLatest(reqId),
  );
  if (!siteTracker.isLatest(reqId)) return;

  if (result.status === 'locked') {
    void handleCoreLocked();
    return;
  }

  if (result.status === 'stale') {
    ui.siteMatches = [];
    ui.siteCoreStatus = 'stale';
  } else if (result.status === 'failed') {
    ui.siteMatches = [];
    ui.siteCoreStatus = 'failed';
  } else {
    ui.siteMatches = result.matches;
    ui.pageDomain = result.pageDomain;
    ui.siteCoreStatus = 'ready';
  }

  syncHomeAfterSiteChange();
}

async function refreshCurrentTab(): Promise<void> {
  const tabsApi = ext.tabs;
  if (!tabsApi) {
    tabTracker.invalidate();
    siteTracker.invalidate();
    ui.activeTabId = null;
    ui.activeWindowId = null;
    ui.currentPageUrl = null;
    ui.siteMatches = [];
    ui.siteCoreStatus = 'ready';
    resetSelectionForSiteChange();
    syncHomeAfterSiteChange();
    return;
  }

  const prevUrl = ui.currentPageUrl;
  const result = await readActiveTab(tabsApi, tabTracker);
  if (result.kind === 'stale') return;
  if (result.kind === 'error') {
    siteTracker.invalidate();
    ui.activeTabId = null;
    ui.activeWindowId = null;
    ui.currentPageUrl = null;
    ui.siteMatches = [];
    ui.siteCoreStatus = 'ready';
    resetSelectionForSiteChange();
    syncHomeAfterSiteChange();
    return;
  }

  ui.activeTabId = result.tabId;
  ui.activeWindowId = result.windowId;
  ui.currentPageUrl = result.url;
  void loadInlineState();
  void loadPasskeyState();
  if (result.url !== prevUrl) {
    resetSelectionForSiteChange();
    ui.siteMatches = [];
    ui.siteCoreStatus = 'loading';
    syncHomeAfterSiteChange();
    void querySiteMatches();
  } else if (ui.siteCoreStatus === 'idle' || ui.siteCoreStatus === 'loading') {
    ui.siteMatches = [];
    void querySiteMatches();
  }
}

// --- Search ---

function handleSearchInput(raw: string): void {
  endFill();
  const wasSearching = isSearching();
  ui.query = raw;
  const nowSearching = isSearching();

  if (!nowSearching) {
    searchTracker.invalidate();
    pendingSearchEnter.clear();
    ui.activeSearchReqId = 0;
    ui.searchKeptId = null;
    ui.searchMatches = [];
    ui.searchTotal = 0;
    ui.searchCoreStatus = 'idle';
    home.choose(null);
    updateSearchInputChrome();
    if (wasSearching) {
      updateHomePlate();
      updateHomeTabs();
      updateHomeList({ restoreScroll: ui.homeScrollTop });
      updateActiveDescendant();
    }
    return;
  }

  pendingSearchEnter.clear();
  if (!wasSearching) {
    const listEl = document.getElementById('list');
    if (listEl) ui.homeScrollTop = listEl.scrollTop;
  }

  updateSearchInputChrome();
  void runSearchQuery(raw.trim(), !wasSearching);
}

async function runSearchQuery(
  trimmed: string,
  transitionedToSearch: boolean,
  opts?: { preserveHighlight?: boolean },
): Promise<void> {
  const st = ui.state;
  if (!st || st.screen !== 'unlocked' || !trimmed) return;

  const reqId = searchTracker.next();
  ui.activeSearchReqId = reqId;
  ui.searchCoreStatus = 'loading';
  if (!opts?.preserveHighlight) ui.searchKeptId = null;
  if (transitionedToSearch) {
    updateHomePlate();
    updateHomeTabs();
    updateHomeList({ resetScroll: true });
  }

  const result = await queryCoreWithRetry(
    trySendCore,
    { type: 'queryCore', pageUrl: ui.currentPageUrl, query: trimmed },
    () => !searchTracker.isLatest(reqId),
  );
  if (!searchTracker.isLatest(reqId) || ui.query.trim() !== trimmed) return;

  if (result.status === 'locked') {
    void handleCoreLocked();
    return;
  }

  if (result.status === 'stale') {
    pendingSearchEnter.clear();
    ui.searchMatches = [];
    ui.searchTotal = 0;
    ui.searchCoreStatus = 'stale';
    home.choose(null);
  } else if (result.status === 'failed') {
    pendingSearchEnter.clear();
    ui.searchMatches = [];
    ui.searchTotal = 0;
    ui.searchCoreStatus = 'failed';
    home.choose(null);
  } else {
    ui.searchMatches = result.matches;
    ui.searchTotal = result.totalMatched;
    ui.searchCoreStatus = 'ready';
    const visible = getVisibleListItems();
    if (!opts?.preserveHighlight) home.choose(null);
    home.reconcile();
    const openId = pendingSearchEnter.consume(reqId, visible.map((x) => x.id));
    if (openId !== null && ui.view === 'unlocked') {
      openItem(openId, 'row');
      return;
    }
  }

  if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeList(opts?.preserveHighlight ? undefined : { resetScroll: true });
    updateActiveDescendant();
  }
}

function clearSearch(): void {
  const qEl = document.getElementById('q') as HTMLInputElement | null;
  if (qEl) qEl.value = '';
  ui.isComposing = false;
  handleSearchInput('');
  qEl?.focus({ preventScroll: true });
}

function renderItemPreservingScroll(focusSelector?: string | null): void {
  if (ui.view !== 'item') return;
  if (pointerIsDown) {
    if (typeof focusSelector === 'string' && focusSelector) pendingItemFocus = focusSelector;
    whenPointerUp('item', () => {
      const nextFocus = pendingItemFocus;
      pendingItemFocus = null;
      renderItemPreservingScroll(nextFocus);
    });
    return;
  }
  pendingItemFocus = null;
  const sc = document.getElementById('detail-scroll')?.scrollTop ?? 0;
  const rmpBefore = app.querySelector<HTMLInputElement>('#rmp,#hrmp');
  const rmpVal = rmpBefore ? rmpBefore.value : null;
  const rmpSelStart = rmpBefore ? rmpBefore.selectionStart : null;
  const rmpSelEnd = rmpBefore ? rmpBefore.selectionEnd : null;

  const active = document.activeElement as HTMLElement | null;
  const activeInApp = Boolean(active && app.contains(active));
  const activeId = activeInApp ? (active?.id ?? '') : '';
  const inFillPrompt = Boolean(active?.closest('#hrf'));
  const activeAct = activeInApp ? (active?.dataset?.act ?? '') : '';
  const activeX = activeInApp ? (active?.dataset?.x ?? '') : '';

  render(null);

  const nextSc = document.getElementById('detail-scroll');
  if (nextSc) nextSc.scrollTop = sc;

  const rmpAfter = app.querySelector<HTMLInputElement>('#rmp,#hrmp');
  if (rmpAfter && rmpVal !== null) {
    rmpAfter.value = rmpVal;
  }

  let target: HTMLElement | null = null;
  if (typeof focusSelector === 'string' && focusSelector) {
    target = app.querySelector<HTMLElement>(`${focusSelector}:not(:disabled)`);
  } else if (activeId && activeId === rmpAfter?.id && !rmpAfter.disabled) {
    target = rmpAfter;
  } else if (activeAct) {
    const sel =
      activeX !== ''
        ? `[data-act="${CSS.escape(activeAct)}"][data-x="${CSS.escape(activeX)}"]:not(:disabled)`
        : `[data-act="${CSS.escape(activeAct)}"]:not(:disabled)`;
    target = app.querySelector<HTMLElement>(sel);
  } else if (activeId) {
    target = app.querySelector<HTMLElement>(`#${CSS.escape(activeId)}:not(:disabled)`);
  }
  if (!target && inFillPrompt) target = app.querySelector<HTMLElement>('[data-act=fill]');
  if (!target) {
    target = app.querySelector<HTMLElement>('[data-act=back]:not(:disabled)') || app;
  }
  target.focus({ preventScroll: true });
  if (target === rmpAfter && rmpSelStart !== null && rmpSelEnd !== null) {
    try {
      rmpAfter.setSelectionRange(rmpSelStart, rmpSelEnd);
    } catch {}
  }
}

async function sendItemRequest<T extends BgItemResponse>(req: BgItemRequest): Promise<T | null> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = (await ext.runtime.sendMessage(req)) as T | undefined;
      if (res && typeof res === 'object' && 'ok' in res) return res;
    } catch {
      // Background worker may have been interrupted; retry once.
    }
  }
  return null;
}

async function handleLockedFromItem(): Promise<void> {
  clearDetailMemory({ notifyBackground: false });
  const res = await fetchStateWithRetry(() => trySend({ type: 'getState' }));
  if (res?.ok) {
    applySnapshot(res.state);
    render();
  } else {
    clearHomeMemory();
    if (ui.state) {
      ui.state = { ...ui.state, screen: 'locked', items: [] };
      ui.view = 'locked';
      render();
    }
  }
}

function updateTotpDomInPlace(): void {
  if (ui.view !== 'item' || detailState.totpStatus !== 'ok' || detailState.totpCode === null) {
    stopTotpTimers();
    return;
  }
  const { secondsLeft, ratio } = computeTotpRemaining(
    detailState.totpValidUntil,
    detailState.totpPeriod,
  );
  const leftEl = document.getElementById('detail-totp-left');
  if (leftEl) {
    const nextText = String(secondsLeft);
    if (leftEl.textContent !== nextText) leftEl.textContent = nextText;
  }
  const drainEl = document.getElementById('detail-totp-drain');
  if (drainEl) {
    drainEl.style.transform = `scaleX(${ratio.toFixed(4)})`;
  }
}

function scheduleTotpTimers(itemId: string, visitSeq: number, totpSeq: number): void {
  if (totpTurnTimer !== null) {
    clearTimeout(totpTurnTimer);
    totpTurnTimer = null;
  }
  if (totpTickTimer !== null) {
    clearInterval(totpTickTimer);
    totpTickTimer = null;
  }
  const delayMs = Math.max(50, detailState.totpValidUntil - Date.now() + 20);
  totpTurnTimer = setTimeout(() => {
    totpTurnTimer = null;
    if (
      visitSeq !== detailState.visitSeq ||
      totpSeq !== detailState.totpSeq ||
      ui.view !== 'item' ||
      ui.selectedItemId !== itemId ||
      detailState.itemId !== itemId
    ) {
      return;
    }
    void loadTotp(itemId, visitSeq, true);
  }, delayMs);

  totpTickTimer = setInterval(() => {
    if (visitSeq !== detailState.visitSeq || totpSeq !== detailState.totpSeq || ui.view !== 'item') {
      if (totpTickTimer !== null) {
        clearInterval(totpTickTimer);
        totpTickTimer = null;
      }
      return;
    }
    updateTotpDomInPlace();
  }, 250);
}

async function loadTotp(
  itemId: string,
  visitSeq: number,
  silentTurn = false,
  promptIfExpired = false,
): Promise<void> {
  const totpSeq = ++detailState.totpSeq;
  if (!silentTurn) {
    detailState.totpStatus = 'loading';
    detailState.totpError = '';
    detailState.totpReason = '';
    if (ui.view === 'item' && detailState.visitSeq === visitSeq) {
      renderItemPreservingScroll(null);
    }
  }
  const res = await sendItemRequest<BgTotpResponse>({ type: 'getItemTotp', itemId });
  if (
    visitSeq !== detailState.visitSeq ||
    totpSeq !== detailState.totpSeq ||
    ui.view !== 'item' ||
    ui.selectedItemId !== itemId ||
    detailState.itemId !== itemId
  ) {
    return;
  }
  if (!res) {
    stopTotpTimers();
    endPointer(false);
    detailState.totpCode = null;
    detailState.totpStatus = 'error';
    detailState.totpError = 'notchkey didn’t answer. Try again.';
    renderItemPreservingScroll(null);
    return;
  }
  if (!res.ok) {
    stopTotpTimers();
    detailState.totpCode = null;
    if (res.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    endPointer(false);
    if (res.reason === 'reprompt_required') {
      detailState.repromptGranted = false;
      detailState.totpStatus = 'locked_reprompt';
      if (promptIfExpired) {
        openRepromptPrompt({ kind: 'totp' }, '[data-act=unlockTotp]');
      } else {
        renderItemPreservingScroll(null);
      }
      return;
    }
    if (res.reason === 'totp_unsupported') {
      detailState.totpStatus = 'unsupported';
      detailState.totpReason = res.detail || res.error;
      renderItemPreservingScroll(null);
      return;
    }
    detailState.totpStatus = 'error';
    detailState.totpError = res.error;
    renderItemPreservingScroll(null);
    return;
  }

  const prevStatus = detailState.totpStatus;
  detailState.totpStatus = 'ok';
  detailState.totpCode = res.code;
  detailState.totpDigits = res.digits;
  detailState.totpPeriod = res.period;
  detailState.totpValidUntil = res.validUntil;
  detailState.totpError = '';
  detailState.totpReason = '';

  // Avoid full re-render on period turnover so there is zero flicker and focus is untouched.
  const codeEl = document.getElementById('detail-totp-code');
  if (silentTurn && prevStatus === 'ok' && codeEl) {
    codeEl.textContent = formatTotpCode(res.code);
    updateTotpDomInPlace();
  } else {
    const moveFocusToCopy = detailState.focusTotpCopyAfterLoad;
    detailState.focusTotpCopyAfterLoad = false;
    renderItemPreservingScroll(moveFocusToCopy ? '[data-act=copyDetail][data-kind=totp]' : null);
  }
  scheduleTotpTimers(itemId, visitSeq, totpSeq);
}

async function loadLoginDetail(
  itemId: string,
  opts?: { preserveScroll?: boolean; focusSelector?: string | null; silent?: boolean },
): Promise<void> {
  const prevDetail =
    opts?.silent && detailState.itemId === itemId ? detailState.detail : null;
  const isSilent = Boolean(opts?.silent && prevDetail);
  const visitSeq = isSilent ? detailState.visitSeq : ++detailState.visitSeq;
  const reloadSeq = ++detailState.detailReloadSeq;
  const hadShownSecrets =
    detailState.shownPassword !== null || detailState.shownFields.size > 0;

  hideRevealedSecretsOnly();
  detailState.itemId = itemId;

  if (isSilent) {
    // Keep the current page, scroll, focus, and any open reprompt prompt until the fresh answer arrives.
    if (hadShownSecrets) {
      endPointer(false);
      renderItemPreservingScroll(null);
    }
  } else {
    stopTotpTimers();
    detailState.status = 'loading';
    detailState.errorKind = '';
    detailState.errorMsg = '';
    detailState.detail = null;
    detailState.totpStatus = 'idle';
    detailState.totpCode = null;
    detailState.totpError = '';
    detailState.totpReason = '';
    detailState.repromptOpen = false;
    detailState.repromptBusy = false;
    detailState.repromptPending = null;
    detailState.repromptError = '';
    if (opts?.preserveScroll) {
      renderItemPreservingScroll(opts.focusSelector ?? null);
    } else {
      render(opts?.focusSelector ?? '[data-act=back]');
    }
  }

  const res = await sendItemRequest<BgItemDetailResponse>({ type: 'getItemDetail', itemId });
  if (
    visitSeq !== detailState.visitSeq ||
    reloadSeq !== detailState.detailReloadSeq ||
    ui.view !== 'item' ||
    ui.selectedItemId !== itemId
  ) {
    return;
  }
  if (!res) {
    stopTotpTimers();
    hideRevealedSecretsOnly();
    detailState.detail = null;
    detailState.repromptGranted = false;
    detailState.repromptOpen = false;
    detailState.repromptBusy = false;
    detailState.repromptPending = null;
    detailState.repromptError = '';
    detailState.status = 'error';
    detailState.errorKind = 'failed';
    detailState.errorMsg = 'notchkey didn’t answer.';
    endPointer(false);
    renderItemPreservingScroll(null);
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    stopTotpTimers();
    hideRevealedSecretsOnly();
    detailState.detail = null;
    detailState.repromptGranted = false;
    detailState.repromptOpen = false;
    detailState.repromptBusy = false;
    detailState.repromptPending = null;
    detailState.repromptError = '';
    detailState.status = 'error';
    detailState.errorKind =
      res.reason === 'not_found' ||
      res.reason === 'unreadable' ||
      res.reason === 'shared_unsupported' ||
      res.reason === 'invalid_protection'
        ? res.reason
        : 'failed';
    detailState.errorMsg = res.error;
    endPointer(false);
    renderItemPreservingScroll(null);
    return;
  }

  const prevRepromptGranted = detailState.repromptGranted;
  const hadTotp = detailState.totpCode !== null;
  const hadSecret =
    prevRepromptGranted ||
    hadTotp ||
    detailState.shownPassword !== null ||
    detailState.shownFields.size > 0;
  const unchanged =
    prevDetail !== null && JSON.stringify(prevDetail) === JSON.stringify(res.detail);
  const shouldFocusGate = !isSilent && !res.repromptGranted && !detailState.repromptOpen;
  detailState.status = 'ready';
  detailState.detail = res.detail;
  detailState.domain = res.domain;
  detailState.repromptGranted = res.repromptGranted;
  const nextReprompt = resolveDetailLoadRepromptState(
    {
      repromptOpen: detailState.repromptOpen,
      repromptBusy: detailState.repromptBusy,
      repromptPending: detailState.repromptPending,
      repromptError: detailState.repromptError,
    },
    {
      unchanged,
      resRepromptGranted: res.repromptGranted,
      currentItemId: detailState.itemId,
      loadedItemId: itemId,
    },
  );
  detailState.repromptOpen = nextReprompt.repromptOpen;
  detailState.repromptBusy = nextReprompt.repromptBusy;
  detailState.repromptPending = nextReprompt.repromptPending;
  detailState.repromptError = nextReprompt.repromptError;
  if (!res.repromptGranted) {
    hideRevealedSecretsOnly();
    stopTotpTimers();
    detailState.totpCode = null;
    detailState.totpStatus = res.detail.hasTotp ? 'locked_reprompt' : 'idle';
    if (hadSecret) endPointer(false);
  } else if (res.detail.hasTotp) {
    if (!isSilent || detailState.totpStatus !== 'ok') {
      detailState.totpStatus = 'loading';
    }
  } else {
    stopTotpTimers();
    detailState.totpCode = null;
    detailState.totpStatus = 'idle';
    if (hadTotp) endPointer(false);
  }
  if (!res.detail.viewPassword && prevDetail?.viewPassword !== false) {
    hideRevealedSecretsOnly();
    endPointer(false);
  }
  const hasEditReprompt = Boolean(saveUi.editReprompt && saveUi.editReprompt.itemId === itemId);
  renderItemPreservingScroll(shouldFocusGate && !hasEditReprompt ? '#rmp' : null);
  if (res.detail.hasTotp && (!res.detail.reprompt || res.repromptGranted)) {
    // Always refresh TOTP after reload (quietly on silent sync) so timers stay live and a changed 2FA key updates immediately.
    void loadTotp(itemId, visitSeq, Boolean(isSilent && detailState.totpCode !== null));
  }
}

function openRepromptPrompt(
  pending:
    | { kind: 'password' }
    | { kind: 'field'; index: number }
    | { kind: 'totp' }
    | { kind: 'copy'; target: CopyTarget; copyKey: string; label: string; focusSelector: string },
  returnFocus: string,
): void {
  clearStatusBanner();
  ui.copiedKey = null;
  detailState.repromptOpen = true;
  detailState.repromptReveal = false;
  detailState.repromptBusy = false;
  detailState.repromptError = '';
  detailState.repromptPending = pending;
  detailState.repromptReturnFocus = returnFocus;
  renderItemPreservingScroll('#rmp');
  document.getElementById('rf')?.scrollIntoView({ block: 'nearest' });
}

function closeRepromptPrompt(): void {
  const focusBack = detailState.repromptReturnFocus || '[data-act=back]';
  const input = document.getElementById('rmp') as HTMLInputElement | null;
  if (input) input.value = '';
  const gateOnly = shouldReturnHomeOnRepromptCancel({
    hasRepromptDetail: Boolean(detailState.detail?.reprompt),
    repromptGranted: detailState.repromptGranted,
    repromptPending: detailState.repromptPending,
  });
  detailState.repromptOpen = false;
  detailState.repromptReveal = false;
  detailState.repromptBusy = false;
  detailState.repromptError = '';
  detailState.repromptPending = null;
  if (gateOnly) {
    returnToHome();
    return;
  }
  renderItemPreservingScroll(focusBack);
}

async function togglePasswordReveal(): Promise<void> {
  const itemId = detailState.itemId;
  const detail = detailState.detail;
  if (!itemId || !detail || !detail.hasPassword || !detail.viewPassword) return;

  if (detailState.shownPassword !== null) {
    stopPasswordHideTimer();
    detailState.shownPassword = null;
    detailState.passwordError = '';
    renderItemPreservingScroll('[data-act=togglePassword]');
    return;
  }

  if (detail.reprompt && !detailState.repromptGranted) {
    openRepromptPrompt({ kind: 'password' }, '[data-act=togglePassword]');
    return;
  }

  const visitSeq = detailState.visitSeq;
  const secretSeq = detailState.secretSeq;
  detailState.passwordLoading = true;
  detailState.passwordError = '';
  renderItemPreservingScroll('[data-act=togglePassword]');

  const res = await sendItemRequest<BgRevealSecretResponse>({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'password' },
  });
  if (
    visitSeq !== detailState.visitSeq ||
    secretSeq !== detailState.secretSeq ||
    ui.view !== 'item' ||
    detailState.itemId !== itemId
  ) {
    return;
  }
  detailState.passwordLoading = false;
  if (!res) {
    detailState.passwordError = 'notchkey didn’t answer. Try again.';
    renderItemPreservingScroll('[data-act=togglePassword]');
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    if (res.reason === 'reprompt_required') {
      endPointer(false);
      detailState.repromptGranted = false;
      openRepromptPrompt({ kind: 'password' }, '[data-act=togglePassword]');
      return;
    }
    detailState.passwordError = res.error;
    renderItemPreservingScroll('[data-act=togglePassword]');
    return;
  }

  detailState.shownPassword = res.value;
  detailState.passwordError = '';
  recordRecentOptimistic(itemId);
  stopPasswordHideTimer();
  passwordHideTimer = setTimeout(() => {
    passwordHideTimer = null;
    if (visitSeq !== detailState.visitSeq || detailState.shownPassword === null) return;
    const hadFocus = document.activeElement?.getAttribute('data-act') === 'togglePassword';
    detailState.shownPassword = null;
    if (ui.view === 'item' && detailState.itemId === itemId) {
      endPointer(false);
      renderItemPreservingScroll(hadFocus ? '[data-act=togglePassword]' : null);
    }
  }, PASSWORD_AUTOHIDE_MS);
  renderItemPreservingScroll('[data-act=togglePassword]');
}

async function toggleFieldReveal(index: number): Promise<void> {
  const itemId = detailState.itemId;
  const detail = detailState.detail;
  if (!itemId || !detail || !detail.viewPassword) return;
  const focusSel = `[data-act=toggleField][data-x="${index}"]`;

  if (detailState.shownFields.has(index)) {
    stopFieldHideTimer(index);
    detailState.shownFields.delete(index);
    detailState.fieldErrors.delete(index);
    renderItemPreservingScroll(focusSel);
    return;
  }

  if (detail.reprompt && !detailState.repromptGranted) {
    openRepromptPrompt({ kind: 'field', index }, focusSel);
    return;
  }

  const visitSeq = detailState.visitSeq;
  const secretSeq = detailState.secretSeq;
  detailState.loadingFieldIndex = index;
  detailState.fieldErrors.delete(index);
  renderItemPreservingScroll(focusSel);

  const res = await sendItemRequest<BgRevealSecretResponse>({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'field', index },
  });
  if (
    visitSeq !== detailState.visitSeq ||
    secretSeq !== detailState.secretSeq ||
    ui.view !== 'item' ||
    detailState.itemId !== itemId
  ) {
    return;
  }
  detailState.loadingFieldIndex = null;
  if (!res) {
    detailState.fieldErrors.set(index, 'notchkey didn’t answer. Try again.');
    renderItemPreservingScroll(focusSel);
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    if (res.reason === 'reprompt_required') {
      endPointer(false);
      detailState.repromptGranted = false;
      openRepromptPrompt({ kind: 'field', index }, focusSel);
      return;
    }
    detailState.fieldErrors.set(index, res.error);
    renderItemPreservingScroll(focusSel);
    return;
  }

  detailState.shownFields.set(index, res.value);
  stopFieldHideTimer(index);
  fieldHideTimers.set(
    index,
    setTimeout(() => {
      fieldHideTimers.delete(index);
      if (visitSeq !== detailState.visitSeq || !detailState.shownFields.has(index)) return;
      detailState.shownFields.delete(index);
      if (ui.view === 'item' && detailState.itemId === itemId) {
        endPointer(false);
        renderItemPreservingScroll(null);
      }
    }, PASSWORD_AUTOHIDE_MS),
  );
  renderItemPreservingScroll(focusSel);
}

async function handleRepromptSubmit(): Promise<void> {
  const itemId = detailState.itemId;
  if (!itemId || !detailState.repromptOpen || detailState.repromptBusy) return;
  const input = document.getElementById('rmp') as HTMLInputElement | null;
  const masterPassword = input?.value ?? '';
  if (!masterPassword) {
    detailState.repromptError = 'Enter your master password.';
    renderItemPreservingScroll('#rmp');
    return;
  }

  const visitSeq = detailState.visitSeq;
  const pending = detailState.repromptPending;
  detailState.repromptBusy = true;
  detailState.repromptError = '';
  renderItemPreservingScroll(null);

  const res = await sendItemRequest<BgVerifyRepromptResponse>({
    type: 'verifyReprompt',
    itemId,
    masterPassword,
  });
  if (
    visitSeq !== detailState.visitSeq ||
    ui.view !== 'item' ||
    detailState.itemId !== itemId ||
    !detailState.repromptOpen
  ) {
    detailState.repromptBusy = false;
    return;
  }
  detailState.repromptBusy = false;

  if (!res) {
    detailState.repromptError = 'notchkey didn’t answer. Try again.';
    renderItemPreservingScroll('#rmp');
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    detailState.repromptError = res.error;
    if (res.reason === 'wrong_password') {
      const rmpEl = document.getElementById('rmp') as HTMLInputElement | null;
      if (rmpEl) rmpEl.value = '';
    }
    renderItemPreservingScroll('#rmp');
    return;
  }

  detailState.repromptGranted = true;
  detailState.repromptOpen = false;
  detailState.repromptReveal = false;
  detailState.repromptError = '';
  detailState.repromptPending = null;

  const item = ui.itemsById.get(itemId);
  if (item && item.type !== 1) {
    if (pending?.kind === 'fav') {
      void toggleItemFavorite(itemId, pending.nextFav, {
        fromHome: pending.fromHome,
        focusSelector: pending.focusSelector,
      });
      return;
    }
    if (pending?.kind === 'trash') {
      void confirmDetailTrash(itemId);
      return;
    }
    renderItemPreservingScroll('[data-act=back]');
    return;
  }

  const reloadSeq = ++detailState.detailReloadSeq;
  const detRes = await sendItemRequest<BgItemDetailResponse>({ type: 'getItemDetail', itemId });
  if (
    visitSeq !== detailState.visitSeq ||
    ui.view !== 'item' ||
    detailState.itemId !== itemId
  ) {
    return;
  }
  if (!detRes) {
    renderItemPreservingScroll('[data-act=back]');
    return;
  }
  if (!detRes.ok) {
    if (detRes.reason === 'locked') {
      void handleLockedFromItem();
      return;
    }
    renderItemPreservingScroll('[data-act=back]');
    return;
  }
  if (reloadSeq === detailState.detailReloadSeq) {
    detailState.status = 'ready';
    detailState.detail = detRes.detail;
    detailState.domain = detRes.domain;
    detailState.repromptGranted = detRes.repromptGranted;
  }
  if (!detRes.repromptGranted) {
    detailState.repromptOpen = true;
    detailState.totpCode = null;
    detailState.totpStatus = detRes.detail.hasTotp ? 'locked_reprompt' : 'idle';
    renderItemPreservingScroll('#rmp');
    return;
  }
  if (pending?.kind === 'fav') {
    if (item?.type === 1) {
      renderItemPreservingScroll('[data-act=detailToggleFav]');
      if (detRes?.ok && detRes.detail.hasTotp) void loadTotp(itemId, visitSeq, false);
    }
    void toggleItemFavorite(itemId, pending.nextFav, {
      fromHome: pending.fromHome,
      focusSelector: pending.focusSelector,
    });
    return;
  }
  if (pending?.kind === 'trash') {
    void confirmDetailTrash(itemId);
    return;
  }
  if (detRes.detail.hasTotp) {
    detailState.totpStatus = 'loading';
  }
  if (pending?.kind === 'password') {
    void togglePasswordReveal();
    if (detailState.detail?.hasTotp) void loadTotp(itemId, visitSeq, false);
  } else if (pending?.kind === 'field') {
    void toggleFieldReveal(pending.index);
    if (detailState.detail?.hasTotp) void loadTotp(itemId, visitSeq, false);
  } else if (pending?.kind === 'totp') {
    detailState.focusTotpCopyAfterLoad = true;
    renderItemPreservingScroll('[data-act=back]');
    void loadTotp(itemId, visitSeq, false);
  } else if (pending?.kind === 'copy') {
    renderItemPreservingScroll(pending.focusSelector);
    void performCopy({
      itemId,
      target: pending.target,
      copyKey: pending.copyKey,
      copiedLabel: pending.label,
      focusSelector: pending.focusSelector,
      fromDetail: true,
    });
    if (detailState.detail?.hasTotp && pending.target.kind !== 'totp') {
      void loadTotp(itemId, visitSeq, false);
    }
  } else {
    renderItemPreservingScroll('[data-act=back]');
    if (detailState.detail?.hasTotp) {
      void loadTotp(itemId, visitSeq, false);
    }
  }
}

function copiedMessageFor(kind: CopyTarget['kind']): string {
  switch (kind) {
    case 'username':
      return 'Username copied';
    case 'password':
      return 'Password copied';
    case 'totp':
      return '2FA code copied';
    case 'field':
      return 'Field copied';
    case 'uri':
      return 'Address copied';
    case 'notes':
      return 'Notes copied';
  }
}

function openHomeReprompt(
  itemId: string,
  target: CopyTarget,
  copyKey: string,
  label: string,
  focusSelector: string,
): void {
  clearStatusBanner();
  ui.copiedKey = null;
  ui.homeRepromptOpen = true;
  ui.homeRepromptItemId = itemId;
  ui.homeRepromptTarget = target;
  ui.homeRepromptCopyKey = copyKey;
  ui.homeRepromptLabel = label;
  ui.homeRepromptFocus = focusSelector;
  ui.homeRepromptReveal = false;
  ui.homeRepromptBusy = false;
  ui.homeRepromptError = '';
  updateHomePlate();
  updateHomeFooter();
  document.querySelector('#site-accts .pick')?.scrollIntoView({ block: 'nearest' });
  document.getElementById('hrmp')?.focus({ preventScroll: true });
}

function closeHomeReprompt(): void {
  const focusSel = ui.homeRepromptFocus;
  const input = document.getElementById('hrmp') as HTMLInputElement | null;
  if (input) input.value = '';
  clearHomeReprompt();
  updateHomePlate();
  if (focusSel) {
    app.querySelector<HTMLElement>(focusSel)?.focus({ preventScroll: true });
  }
}

async function handleHomeRepromptSubmit(): Promise<void> {
  const itemId = ui.homeRepromptItemId;
  const target = ui.homeRepromptTarget;
  if (!itemId || !target || !ui.homeRepromptOpen || ui.homeRepromptBusy) return;
  const input = document.getElementById('hrmp') as HTMLInputElement | null;
  const masterPassword = input?.value ?? '';
  if (!masterPassword) {
    ui.homeRepromptError = 'Enter your master password.';
    updateHomePlate();
    document.getElementById('hrmp')?.focus({ preventScroll: true });
    return;
  }

  const startVisit = visit;
  const copyKey = ui.homeRepromptCopyKey;
  const label = ui.homeRepromptLabel;
  const focusSelector = ui.homeRepromptFocus;
  ui.homeRepromptBusy = true;
  ui.homeRepromptError = '';
  updateHomePlate();

  const res = await sendItemRequest<BgVerifyRepromptResponse>({
    type: 'verifyReprompt',
    itemId,
    masterPassword,
  });
  if (startVisit !== visit || ui.view !== 'unlocked' || !ui.homeRepromptOpen || ui.homeRepromptItemId !== itemId) {
    ui.homeRepromptBusy = false;
    return;
  }
  ui.homeRepromptBusy = false;

  if (!res) {
    ui.homeRepromptError = 'notchkey didn’t answer. Try again.';
    updateHomePlate();
    document.getElementById('hrmp')?.focus({ preventScroll: true });
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      clearHomeReprompt();
      void handleStateChanged();
      return;
    }
    ui.homeRepromptError = res.error;
    if (res.reason === 'wrong_password') {
      const curInput = document.getElementById('hrmp') as HTMLInputElement | null;
      if (curInput) curInput.value = '';
    }
    updateHomePlate();
    const hrmpEl = document.getElementById('hrmp') as HTMLInputElement | null;
    if (hrmpEl) {
      if (res.reason === 'wrong_password') hrmpEl.value = '';
      hrmpEl.focus({ preventScroll: true });
    }
    return;
  }

  clearHomeReprompt();
  updateHomePlate();
  await performCopy({
    itemId,
    target,
    copyKey,
    copiedLabel: label,
    focusSelector,
    fromDetail: false,
  });
}

async function performCopy(opts: {
  itemId: string;
  target: CopyTarget;
  copyKey: string;
  copiedLabel: string;
  focusSelector: string;
  fromDetail: boolean;
}): Promise<void> {
  const { itemId, target, copyKey, copiedLabel, focusSelector, fromDetail } = opts;
  const seq = ++ui.copySeq;
  const startVisit = visit;
  const startDetailVisit = detailState.visitSeq;

  const isStale = () =>
    seq !== ui.copySeq ||
    startVisit !== visit ||
    (fromDetail
      ? ui.view !== 'item' || startDetailVisit !== detailState.visitSeq || detailState.itemId !== itemId
      : ui.view !== 'unlocked');

  let res = await sendItemRequest<BgCopyValueResponse>({
    type: 'copyItemValue',
    itemId,
    target,
  });
  if (isStale()) return;
  if (!res) {
    // Background may have been stopped; retry once.
    res = await sendItemRequest<BgCopyValueResponse>({
      type: 'copyItemValue',
      itemId,
      target,
    });
    if (isStale()) return;
  }

  if (!res) {
    flashStatus('notchkey didn’t answer. Try again.', focusSelector, null);
    return;
  }
  if (!res.ok) {
    if (res.reason === 'locked') {
      if (fromDetail) void handleLockedFromItem();
      else void handleStateChanged();
      return;
    }
    if (res.reason === 'reprompt_required') {
      if (fromDetail) {
        detailState.repromptGranted = false;
        openRepromptPrompt(
          { kind: 'copy', target, copyKey, label: copiedLabel, focusSelector },
          focusSelector,
        );
      } else {
        openHomeReprompt(itemId, target, copyKey, copiedLabel, focusSelector);
      }
      return;
    }
    const msg =
      res.reason === 'not_found'
        ? 'This login is no longer in your vault.'
        : res.reason === 'unreadable'
          ? 'Not copied. This login may be damaged.'
          : res.reason === 'view_password_denied'
            ? 'Not allowed by the owner of this item.'
            : res.reason === 'value_missing' || res.reason === 'totp_missing'
              ? target.kind === 'password'
                ? 'No password saved in this login.'
                : target.kind === 'username'
                  ? 'No username saved in this login.'
                  : target.kind === 'totp'
                    ? 'No 2FA code saved in this login.'
                    : target.kind === 'notes'
                      ? 'No notes saved in this login.'
                      : 'Not saved in this login.'
              : res.error;
    flashStatus(msg, focusSelector, null);
    return;
  }

  // Keep open 2FA display in sync if the code turned over right as copy ran.
  if (
    fromDetail &&
    target.kind === 'totp' &&
    res.validUntil &&
    res.digits &&
    res.period &&
    detailState.totpStatus === 'ok'
  ) {
    detailState.totpCode = res.value;
    detailState.totpDigits = res.digits;
    detailState.totpPeriod = res.period;
    detailState.totpValidUntil = res.validUntil;
  }

  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('Clipboard API unavailable');
    }
    await navigator.clipboard.writeText(res.value);
  } catch {
    if (isStale()) return;
    flashStatus('Not copied. Press copy again.', focusSelector, null);
    return;
  }

  if (isStale()) return;
  if (
    (target.kind === 'password' || target.kind === 'totp' || target.kind === 'field') &&
    ui.state?.clipboardClear &&
    ui.state.clipboardClear !== 'off'
  ) {
    void send({ type: 'scheduleClipboardClear' });
  }
  recordRecentOptimistic(itemId);
  void sendItemRequest({ type: 'recordRecent', itemId });
  flashStatus(copiedLabel, focusSelector, copyKey);
}

function refreshOpenItemAfterSync(): void {
  if (ui.view !== 'item' || !ui.selectedItemId) return;
  const item = ui.itemsById.get(ui.selectedItemId);
  if (!item) {
    clearDetailMemory({ notifyBackground: true });
    endPointer(false);
    render('[data-act=back]');
    return;
  }
  if (item.type === 1 && !item.error && !isClosedSharedItem(item)) {
    // Let silent loadLoginDetail check reprompt/viewPassword/TOTP immediately; benign redraws still defer in renderItemPreservingScroll.
    void loadLoginDetail(item.id, { preserveScroll: true, focusSelector: null, silent: true });
  } else {
    clearDetailMemory({ notifyBackground: true });
    detailState.itemId = item.id;
    endPointer(false);
    renderItemPreservingScroll(null);
  }
}

function openItem(itemId: string, source: 'q' | 'site' | 'row'): void {
  const item = ui.itemsById.get(itemId);
  if (!item) return;
  pendingSearchEnter.clear();
  clearDetailMemory({ notifyBackground: true });
  clearHomeReprompt();
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.editReprompt = null;
  ui.copiedKey = null;
  ui.copySeq++;
  if (ui.view === 'unlocked' && !isSearching()) {
    const listEl = document.getElementById('list');
    if (listEl) ui.homeScrollTop = listEl.scrollTop;
  }
  ui.returnFocusTarget = source;
  ui.returnFocusItemId = itemId;
  ui.selectedItemId = itemId;
  detailState.itemId = itemId;
  clearStatusBanner();
  ui.view = 'item';
  if (item.type === 1 && !item.error && !isClosedSharedItem(item)) {
    void loadLoginDetail(itemId, { focusSelector: isSiteLogin(itemId) ? '[data-act=fill]' : '[data-act=back]' });
  } else {
    render('[data-act=back]');
  }
}

function returnToHome(): void {
  fill.cancel();
  clearDetailMemory({ notifyBackground: true });
  saveUi.door = null;
  saveUi.doorAddresses = [];
  saveUi.doorItemId = null;
  saveUi.editReprompt = null;
  saveUi.askOut = false;
  clearStatusBanner();
  ui.copiedKey = null;
  ui.copySeq++;
  ui.view = ui.state?.screen === 'unlocked' ? 'unlocked' : (ui.state?.screen ?? 'locked');
  if (ui.view !== 'unlocked') {
    render();
    return;
  }
  updateHomeView(isSearching() ? undefined : { restoreScroll: ui.homeScrollTop });
  const qEl = document.getElementById('q') as HTMLInputElement | null;
  if (ui.returnFocusTarget === 'site' && ui.returnFocusItemId && !isSearching()) {
    const el = document.querySelector<HTMLElement>(
      `#site-accts [data-item-id="${CSS.escape(ui.returnFocusItemId)}"]`,
    );
    if (el) {
      el.focus({ preventScroll: true });
      return;
    }
  } else if (ui.returnFocusTarget === 'row' && ui.returnFocusItemId) {
    const el = document.querySelector<HTMLElement>(
      `[data-item-id="${CSS.escape(ui.returnFocusItemId)}"] .open`,
    );
    if (el) {
      el.focus({ preventScroll: true });
      return;
    }
  }
  qEl?.focus({ preventScroll: true });
}

function applySnapshot(st: PopupStateSnapshot, keepView = false): void {
  const prevScreen = ui.state?.screen;
  const wasUnlocked = prevScreen === 'unlocked';
  if (shouldBumpVisitOnScreenChange(prevScreen, st.screen)) {
    visit++;
  }
  ui.state = st;
  ui.unlockStay = st.stayDuration;
  applyTheme(st.theme);
  indexItemsById(st.items);
  if (getClosedOrganisations(st.organizations).length === 0) {
    ui.syncedAfterClosed = false;
  }
  if (st.screen !== 'unlocked') {
    clearAfterPointerUp();
    clearHomeMemory();
    clearPinSettingsState();
  }
  if (!st.pinAvailable) {
    pinUi.useMaster = false;
  }
  home.reconcile();
  if (!keepView) {
    ui.view = st.screen;
  }
  if (ui.view !== 'http') ui.pendingHttp = null;
  if (ui.view !== 'generator') genSession.close();
  if (st.screen === 'unlocked' && !wasUnlocked) {
    syncDefaultTabIfNeeded();
    ui.fillStopped = false;
    fill.start();
    void refreshCurrentTab();
  }
}

/** Every new vault state that arrives while the vault is open, whichever screen is on top of home. */
function applyVaultUpdate(st: PopupStateSnapshot): void {
  // Before the new items move the highlight. A search still loading keeps what it had: a login, or null when new.
  if (ui.searchCoreStatus !== 'loading') ui.searchKeptId = home.target?.itemId ?? '';
  applySnapshot(st, shouldKeepViewOnSync(ui.view, st.screen));
  if (st.screen !== 'unlocked') return;
  fill.onSync();
  if (ui.view === 'unlocked' && ui.homeMounted) {
    // Keep query, focus, tab, and scroll intact while refreshing data.
    updateSearchInputChrome();
    updateHomeNotes();
    updateHomeTabs();
    updateHomeFooter();
    if (!isSearching()) updateHomeList();
  } else if (ui.view === 'item') {
    if (saveUi.staleSavedItemId && !st.serverNote) {
      saveUi.staleSavedItemId = null;
    }
    refreshOpenItemAfterSync();
  } else if (ui.view === 'form') {
    void pollRunningSave();
  } else {
    updateFooterInPlace();
  }
  if (fill.itemId && !ui.itemsById.has(fill.itemId)) sayInBar();
  void querySiteMatches();
  if (isSearching()) void runSearchQuery(ui.query.trim(), false, { preserveHighlight: true });
}

async function ensureHostPermission(serverUrl: string): Promise<boolean> {
  const origin = serverOriginPattern(serverUrl);
  try {
    const has = await ext.permissions.contains({ origins: [origin] });
    if (has) return true;
    return await ext.permissions.request({ origins: [origin] });
  } catch {
    return false;
  }
}

async function triggerInitialSync(): Promise<void> {
  if (ui.state?.needsSignIn) return; // Nothing to sync with until the password is entered
  if (ui.state) {
    ui.state = { ...ui.state, syncing: true };
    render();
  }
  const started = visit;
  const res = await send({ type: 'sync' });
  if (started !== visit) return;
  if (res.ok || res.state) {
    applySnapshot(res.state!);
    render();
  }
}

async function runConnectRequest(params: {
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
  allowHttp?: boolean;
  acceptedWeakKdf?: KdfParams;
}): Promise<void> {
  const { serverUrl, email, masterPassword, stayDuration, allowHttp, acceptedWeakKdf } = params;
  const started = visit;
  const busyTok = startBusy();
  render(null);
  const busyMp = document.getElementById('mp') as HTMLInputElement | null;
  if (busyMp) busyMp.value = masterPassword;
  try {
    const res = await send({
      type: 'connect',
      serverUrl,
      email,
      masterPassword,
      stayDuration,
      ...(allowHttp ? { allowHttp: true } : {}),
      ...(acceptedWeakKdf ? { acceptedWeakKdf } : {}),
    });
    if (started !== visit) return;
    clearBusyForRender(busyTok);

    if (res.ok) {
      ui.pending2fa = null;
      ui.pendingHttp = null;
      ui.pendingWeak = null;
      ui.reveal = false;
      saveUi.askOut = false;
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'syncing') {
        void triggerInitialSync();
      } else if (res.state.screen === 'unlocked') {
        void refreshCurrentTab().then(() => syncSaveStatusOnOpen({ fromUnlock: true }));
      }
      return;
    }

    if (res.errorCode === 'http_warning') {
      ui.pendingHttp = { serverUrl, email, masterPassword, stayDuration };
      ui.pendingWeak = null;
      ui.view = 'http';
      ui.error = '';
      ui.errorField = '';
      render('[data-act=httpback]');
      return;
    }

    if (res.errorCode === 'weak_kdf' && res.weakKdf) {
      ui.pendingWeak = {
        serverUrl,
        email,
        masterPassword,
        stayDuration,
        kdf: res.weakKdf,
        ...(allowHttp ? { allowHttp: true } : {}),
      };
      ui.pendingHttp = null;
      ui.view = 'weak';
      ui.error = '';
      ui.errorField = '';
      render('[data-act=weakback]');
      return;
    }

    if (res.errorCode === '2fa_required') {
      ui.pending2fa = {
        mode: 'connect',
        serverUrl,
        email,
        masterPassword,
        stayDuration,
        ...(acceptedWeakKdf ? { acceptedWeakKdf } : {}),
        ...(allowHttp ? { allowHttp: true } : {}),
      };
      ui.pendingHttp = null;
      ui.pendingWeak = null;
      ui.view = '2fa';
      ui.error = '';
      ui.errorField = '';
      render('#totp');
      return;
    }

    ui.pendingHttp = null;
    ui.pendingWeak = null;
    ui.view = 'setup';
    ui.error = res.error;
    ui.errorField =
      res.errorCode === 'invalid_url' || res.errorCode === 'network'
        ? 'srv'
        : res.errorCode === 'auth'
          ? 'mp'
          : '';
    render(ui.errorField === 'srv' ? '#srv' : '#mp');
    // D4: keep master password in the field on non-auth setup errors (field only, never storage).
    if (res.errorCode !== 'auth') {
      const nextMp = document.getElementById('mp') as HTMLInputElement | null;
      if (nextMp) nextMp.value = masterPassword;
    }
  } finally {
    finishBusy(busyTok);
  }
}

async function handleSetupSubmit(): Promise<void> {
  const srvInput = document.getElementById('srv') as HTMLInputElement | null;
  const emInput = document.getElementById('em') as HTMLInputElement | null;
  const mpInput = document.getElementById('mp') as HTMLInputElement | null;

  const rawServer = srvInput?.value ?? '';
  const email = emInput?.value ?? '';
  const masterPassword = mpInput?.value ?? '';
  const stayDuration: StayDuration = '12h';

  ui.setupDraft = { serverUrl: rawServer, email };
  ui.error = '';
  ui.errorField = '';

  let normalizedUrl: string;
  try {
    normalizedUrl = normalizeServerUrl(rawServer, { allowHttp: true });
  } catch (err) {
    ui.error = err instanceof Error ? err.message : 'Enter a valid HTTPS server address.';
    ui.errorField = 'srv';
    render('#srv');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
    return;
  }

  // Stop before requesting permission or sending anything for non-localhost plain HTTP.
  if (isNonLocalHttp(normalizedUrl)) {
    ui.pendingHttp = { serverUrl: normalizedUrl, email, masterPassword, stayDuration };
    ui.view = 'http';
    render('[data-act=httpback]');
    return;
  }

  // Confirm host permission (granted at install, or re-request if user revoked site access).
  const granted = await ensureHostPermission(normalizedUrl);
  if (!granted) {
    ui.error = 'Permission to connect to that server was not granted.';
    ui.errorField = 'srv';
    render('#srv');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
    return;
  }

  await runConnectRequest({ serverUrl: normalizedUrl, email, masterPassword, stayDuration });
}

async function handleUnlockSubmit(): Promise<void> {
  const mpInput = document.getElementById('mp') as HTMLInputElement | null;
  const masterPassword = mpInput?.value ?? '';
  const stayDuration = ui.unlockStay;
  ui.error = '';
  ui.errorField = '';
  const started = visit;
  const busyTok = startBusy();
  render(null);
  try {
    const res = await send({
      type: 'unlock',
      masterPassword,
      stayDuration,
    });
    if (started !== visit) return;
    clearBusyForRender(busyTok);

    if (res.ok) {
      ui.pending2fa = null;
      ui.reveal = false;
      saveUi.askOut = false;
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'syncing') {
        void triggerInitialSync();
      } else if (res.state.screen === 'unlocked') {
        void refreshCurrentTab().then(() => syncSaveStatusOnOpen({ fromUnlock: true }));
      }
      return;
    }

    if (res.errorCode === '2fa_required' && ui.state) {
      ui.pending2fa = {
        mode: 'unlock',
        serverUrl: ui.state.serverUrl || '',
        email: ui.state.email || '',
        masterPassword,
        stayDuration,
      };
      ui.view = '2fa';
      ui.error = '';
      ui.errorField = '';
      render('#totp');
      return;
    }

    if (res.state) applySnapshot(res.state);
    // D8: when session ended during unlock, the Locked plate already explains it; do not repeat or turn field red.
    if (res.errorCode === 'session_ended') {
      ui.error = '';
      ui.errorField = '';
    } else {
      ui.error = res.error;
      ui.errorField = res.errorCode === 'auth' ? 'mp' : '';
    }
    render('#mp');
    // Keep the password in the field (nowhere else) when it wasn't the problem.
    if (ui.view === 'locked' && res.errorCode !== 'auth' && res.errorCode !== 'session_ended') {
      const nextMp = document.getElementById('mp') as HTMLInputElement | null;
      if (nextMp) nextMp.value = masterPassword;
    }
  } finally {
    finishBusy(busyTok);
  }
}

async function handleTwoFactorSubmit(): Promise<void> {
  const pending = ui.pending2fa;
  if (!pending) return;
  const codeInput = document.getElementById('totp') as HTMLInputElement | null;
  const code = codeInput?.value.trim() ?? '';
  if (!code) {
    ui.error = 'Enter the 6-digit code from your authenticator app.';
    ui.errorField = 'totp';
    render('#totp');
    return;
  }

  const started = visit;
  const busyTok = startBusy();
  ui.error = '';
  render(null);
  try {
    const res =
      pending.mode === 'connect'
        ? await send({
            type: 'connect',
            serverUrl: pending.serverUrl,
            email: pending.email,
            masterPassword: pending.masterPassword,
            stayDuration: pending.stayDuration,
            twoFactorCode: code,
            acceptedWeakKdf: pending.acceptedWeakKdf,
            ...(pending.allowHttp ? { allowHttp: true } : {}),
          })
        : await send({
            type: 'unlock',
            masterPassword: pending.masterPassword,
            stayDuration: pending.stayDuration,
            twoFactorCode: code,
          });

    if (started !== visit) return;
    clearBusyForRender(busyTok);

    if (res.ok) {
      ui.pending2fa = null;
      ui.pendingHttp = null;
      ui.pendingWeak = null;
      ui.reveal = false;
      saveUi.askOut = false;
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'syncing') {
        void triggerInitialSync();
      } else if (res.state.screen === 'unlocked') {
        void refreshCurrentTab().then(() => syncSaveStatusOnOpen({ fromUnlock: true }));
      }
      return;
    }

    // R8: if server KDF weakened during 2FA, switch to the weaker protection screen.
    if (res.errorCode === 'weak_kdf' && res.weakKdf) {
      ui.pendingWeak = {
        serverUrl: pending.serverUrl,
        email: pending.email,
        masterPassword: pending.masterPassword,
        stayDuration: pending.stayDuration,
        kdf: res.weakKdf,
        ...(pending.allowHttp ? { allowHttp: true } : {}),
      };
      ui.pending2fa = null;
      ui.view = 'weak';
      ui.error = '';
      ui.errorField = '';
      render('[data-act=weakback]');
      return;
    }

    ui.error = res.error;
    ui.errorField = res.errorCode === 'auth' ? 'totp' : '';
    render('#totp');
  } finally {
    finishBusy(busyTok);
  }
}

async function handlePinUnlockSubmit(): Promise<void> {
  const pinInput = document.getElementById('pin') as HTMLInputElement | null;
  const pin = pinInput?.value ?? '';
  if (pinInput) pinInput.value = '';
  ui.error = '';
  ui.errorField = '';
  if (!pin || pin.trim().length === 0) {
    ui.error = 'Enter your PIN.';
    ui.errorField = 'pin';
    render('#pin');
    return;
  }
  const attemptId = crypto.randomUUID();
  signInId = attemptId;
  const started = visit;
  const busyTok = startBusy();
  render(null);
  try {
    const res = await send({ type: 'unlockWithPin', pin, signInId: attemptId });
    if (started !== visit) return;
    clearBusyForRender(busyTok);

    if (res.ok) {
      pinUi.useMaster = false;
      ui.pending2fa = null;
      ui.reveal = false;
      saveUi.askOut = false;
      ui.error = '';
      ui.errorField = '';
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'syncing') {
        void triggerInitialSync();
      } else if (res.state.screen === 'unlocked') {
        void refreshCurrentTab().then(() => syncSaveStatusOnOpen({ fromUnlock: true }));
      }
      return;
    }

    if (res.state) applySnapshot(res.state);
    if (
      res.errorCode === 'pin_wiped' ||
      res.errorCode === 'pin_unavailable' ||
      res.errorCode === 'pin_storage' ||
      res.errorCode === 'session_ended'
    ) {
      pinUi.useMaster = true;
      ui.errorField = 'mp';
      ui.error = res.error;
      render('#mp');
      return;
    }
    ui.errorField = 'pin';
    ui.error = res.error;
    render('#pin');
  } finally {
    finishBusy(busyTok);
  }
}

async function handlePinSettingsSubmit(): Promise<void> {
  if (pinUi.busy) return;
  const mpEl = document.getElementById('pin-mp') as HTMLInputElement | null;
  const pinEl = document.getElementById('pin-new') as HTMLInputElement | null;
  const restartEl = document.getElementById('pin-form-restart') as HTMLInputElement | null;
  const masterPassword = mpEl?.value ?? '';
  const pin = pinEl?.value ?? '';
  const lockOnRestart = restartEl ? restartEl.checked : pinUi.lockOnRestart;
  clearPinInputs();
  pinUi.error = '';
  pinUi.success = '';
  pinUi.lockOnRestart = lockOnRestart;

  if (!masterPassword) {
    pinUi.error = 'Enter your current master password.';
    render('#pin-mp');
    return;
  }

  pinUi.busy = true;
  if (ui.view === 'settings') render();
  const res =
    pinUi.mode === 'remove'
      ? await send({ type: 'removePin', masterPassword })
      : await send({ type: 'setPin', masterPassword, pin, lockOnRestart });
  pinUi.busy = false;
  if (res.state) {
    applySnapshot(res.state, res.state.screen === 'unlocked');
  }
  if (!res.ok) {
    pinUi.error = res.error;
    if (ui.view === 'settings') render(pinUi.mode === 'remove' ? '#pin-mp' : '#pin-new');
    return;
  }
  pinUi.open = false;
  pinUi.success = pinUi.mode === 'remove' ? 'PIN removed.' : 'PIN saved.';
  if (ui.view === 'settings') render();
}

app.addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.target as HTMLFormElement;
  if (form.id === 'sf') void handleSetupSubmit();
  else if (form.id === 'uf') void handleUnlockSubmit();
  else if (form.id === 'pf') void handlePinUnlockSubmit();
  else if (form.id === 'pinf') void handlePinSettingsSubmit();
  else if (form.id === 'tf') void handleTwoFactorSubmit();
  else if (form.id === 'rf') void handleRepromptSubmit();
  else if (form.id === 'erf') void handleEditRepromptSubmit();
  else if (form.id === 'hrf') void (fill.asking ? handleFillSubmit() : handleHomeRepromptSubmit());
});

const favBusyIds = new Set<string>();

function applyLocalItemFavorite(itemId: string, favorite: boolean): void {
  const existing = ui.itemsById.get(itemId);
  if (existing) existing.favorite = favorite;
  if (ui.state) {
    const listItem = ui.state.items.find((it) => it.id === itemId);
    if (listItem) listItem.favorite = favorite;
  }
}

function removeLocalItem(itemId: string): void {
  ui.itemsById.delete(itemId);
  if (ui.state) {
    ui.state.items = ui.state.items.filter((it) => it.id !== itemId);
  }
}

function openItemForRepromptAction(
  itemId: string,
  pending:
    | { kind: 'fav'; nextFav: boolean; fromHome: boolean; focusSelector: string }
    | { kind: 'trash' },
): void {
  const item = ui.itemsById.get(itemId);
  if (!item) return;
  if (ui.view !== 'item' || detailState.itemId !== itemId) {
    openItem(itemId, 'row');
  }
  detailState.itemId = itemId;
  detailState.repromptGranted = false;
  detailState.repromptOpen = true;
  detailState.repromptReveal = false;
  detailState.repromptBusy = false;
  detailState.repromptError = '';
  detailState.repromptPending = pending;
  detailState.repromptReturnFocus =
    pending.kind === 'fav' ? pending.focusSelector : '[data-act=detailTrashAsk]';
  renderItemPreservingScroll('#rmp');
}

async function toggleItemFavorite(
  itemId: string,
  nextFav: boolean,
  opts: { fromHome: boolean; focusSelector: string },
): Promise<void> {
  const item = ui.itemsById.get(itemId);
  if (!item || item.error || item.shared || item.organisation) return;
  if (favBusyIds.has(itemId)) return;
  favBusyIds.add(itemId);
  const started = visit;
  const res = await sendVaultOps({
    type: 'vaultSetCipherMeta',
    itemId,
    patch: { favorite: nextFav },
  });
  favBusyIds.delete(itemId);
  if (started !== visit) return;

  if (!res.ok) {
    if (res.code === 'locked') {
      if (ui.view === 'item') void handleLockedFromItem();
      else void handleStateChanged();
      return;
    }
    if (res.code === 'reprompt_required') {
      openItemForRepromptAction(itemId, {
        kind: 'fav',
        nextFav,
        fromHome: opts.fromHome,
        focusSelector: opts.focusSelector,
      });
      return;
    }
    flashStatus(res.error || 'Could not update favourite.', opts.focusSelector, null);
    return;
  }

  applyLocalItemFavorite(itemId, nextFav);
  const msg = nextFav ? 'Added to favourites' : 'Removed from favourites';
  if (ui.view === 'item' && detailState.itemId === itemId) {
    renderItemPreservingScroll('[data-act=detailToggleFav]');
    updateSrStatus(msg);
    return;
  }
  if (ui.view === 'unlocked' && ui.homeMounted) {
    updateHomeTabs();
    const removingFromFavTab = !nextFav && ui.tab === 'fav' && !isSearching();
    if (removingFromFavTab) {
      const prevItems = getVisibleListItems();
      const idx = prevItems.findIndex((it) => it.id === itemId);
      const nextItem = prevItems[idx + 1] ?? prevItems[idx - 1] ?? null;
      updateHomeList();
      if (nextItem) {
        const nextBtn = document.querySelector<HTMLElement>(
          `[data-act="rowToggleFav"][data-x="${CSS.escape(nextItem.id)}"]`,
        );
        if (nextBtn) nextBtn.focus({ preventScroll: true });
        else document.querySelector<HTMLElement>(`[data-item-id="${CSS.escape(nextItem.id)}"] .open`)?.focus({ preventScroll: true });
      } else {
        document.getElementById('tab-fav')?.focus({ preventScroll: true });
      }
    } else {
      ui.renderedSliceKey = '';
      renderVirtualSlice(true);
      document
        .querySelector<HTMLElement>(`[data-act="rowToggleFav"][data-x="${CSS.escape(itemId)}"]`)
        ?.focus({ preventScroll: true });
    }
    updateSrStatus(msg);
  }
}

async function confirmDetailTrash(itemId: string): Promise<void> {
  if (detailState.trashBusy || detailState.itemId !== itemId) return;
  const item = ui.itemsById.get(itemId);
  if (!item || item.type !== 1 || detailState.status !== 'ready' || item.error || item.shared || item.organisation) return;
  if (detailState.detail?.reprompt && !detailState.repromptGranted) return;
  const started = visit;
  const visitSeq = detailState.visitSeq;
  detailState.trashBusy = true;
  detailState.trashError = '';
  renderItemPreservingScroll(null);
  const res = await sendVaultOps({ type: 'vaultTrashCipher', itemId });
  if (started !== visit || visitSeq !== detailState.visitSeq || ui.view !== 'item' || detailState.itemId !== itemId) {
    detailState.trashBusy = false;
    return;
  }
  detailState.trashBusy = false;
  if (!res.ok) {
    if (res.code === 'locked') {
      void handleLockedFromItem();
      return;
    }
    if (res.code === 'reprompt_required') {
      detailState.trashConfirm = false;
      openItemForRepromptAction(itemId, { kind: 'trash' });
      return;
    }
    detailState.trashError = res.error || 'Could not move item to Trash.';
    renderItemPreservingScroll('[data-act=detailTrashCancel]');
    return;
  }
  removeLocalItem(itemId);
  returnToHome();
  flashStatus('Moved to Trash.', undefined, null);
}

app.addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;

  if (act === 'fill') {
    // The second half of a double click must not fill the login that the first half chose
    const wasReady = Boolean(pressedFill?.ready);
    if (e.detail < 2 && btn.dataset.x && pressedFillMatches(btn)) void pressFill(btn.dataset.x, undefined, wasReady);
    return;
  }
  if (act === 'fillAnyway') {
    if (e.detail < 2 && btn.dataset.x) void pressFill(btn.dataset.x, undefined, true, true);
    return;
  }
  if (act === 'rowToggleFav') {
    const itemId = btn.dataset.x;
    if (!itemId) return;
    const item = ui.itemsById.get(itemId);
    if (!item || item.error || item.shared || item.organisation) return;
    void toggleItemFavorite(itemId, !item.favorite, {
      fromHome: true,
      focusSelector: `[data-act="rowToggleFav"][data-x="${CSS.escape(itemId)}"]`,
    });
    return;
  }
  if (act === 'detailToggleFav') {
    const itemId = detailState.itemId;
    if (!itemId) return;
    const item = ui.itemsById.get(itemId);
    if (!item || item.error || item.shared || item.organisation) return;
    if ((detailState.detail?.reprompt || (item.type !== 1 && detailState.repromptOpen)) && !detailState.repromptGranted) return;
    void toggleItemFavorite(itemId, !item.favorite, {
      fromHome: false,
      focusSelector: '[data-act=detailToggleFav]',
    });
    return;
  }
  if (act === 'detailTrashAsk') {
    const itemId = detailState.itemId;
    if (!itemId) return;
    const item = ui.itemsById.get(itemId);
    if (!item || item.type !== 1 || detailState.status !== 'ready' || item.error || item.shared || item.organisation) return;
    if (detailState.detail?.reprompt && !detailState.repromptGranted) return;
    detailState.trashConfirm = true;
    detailState.trashError = '';
    renderItemPreservingScroll('[data-act=detailTrashCancel]');
    return;
  }
  if (act === 'detailTrashCancel') {
    detailState.trashConfirm = false;
    detailState.trashError = '';
    renderItemPreservingScroll('[data-act=detailTrashAsk]');
    return;
  }
  if (act === 'detailTrashConfirm') {
    const itemId = detailState.itemId;
    if (!itemId) return;
    const item = ui.itemsById.get(itemId);
    if (!item || item.type !== 1 || detailState.status !== 'ready' || item.error || item.shared || item.organisation) return;
    if (detailState.detail?.reprompt && !detailState.repromptGranted) return;
    void confirmDetailTrash(itemId);
    return;
  }
  if (act === 'rowCopyUser' || act === 'rowCopyPass' || act === 'rowCopyTotp') {
    const itemId = btn.dataset.x;
    if (!itemId) return;
    const item = ui.itemsById.get(itemId);
    if (!item || item.type !== 1 || item.error || isClosedSharedItem(item)) return;
    if (act === 'rowCopyPass' && (item.viewPassword === false || item.noPassword)) {
      flashStatus('Not allowed by the owner of this item.', `[data-act="${act}"][data-x="${CSS.escape(itemId)}"]`, null);
      return;
    }
    const target: CopyTarget =
      act === 'rowCopyUser'
        ? { kind: 'username' }
        : act === 'rowCopyPass'
          ? { kind: 'password' }
          : { kind: 'totp' };
    const copiedLabel =
      act === 'rowCopyUser'
        ? 'Username copied'
        : act === 'rowCopyPass'
          ? 'Password copied'
          : '2FA code copied';
    void performCopy({
      itemId,
      target,
      copyKey: `${act}:${itemId}`,
      copiedLabel,
      focusSelector: `[data-act="${act}"][data-x="${CSS.escape(itemId)}"]`,
      fromDetail: false,
    });
    return;
  }
  if (act === 'fillPeek') {
    fill.reveal = !fill.reveal;
    drawFill();
    app.querySelector<HTMLElement>('[data-act=fillPeek]')?.focus({ preventScroll: true });
    return;
  }
  if (act === 'fillCancel') {
    fill.cancel();
    return;
  }
  if (act && !FILL_STAYS.has(act)) endFill();

  if (act === 'clear') {
    clearSearch();
    return;
  }

  if (act === 'saveCustomLock') {
    const inp = document.getElementById('stay-custom-min') as HTMLInputElement | null;
    const raw = inp?.value.trim() ?? '';
    const parsed = raw !== '' && /^\d+$/.test(raw) ? Number(raw) : NaN;
    if (!isValidCustomLockMinutes(parsed)) {
      ui.customLockDraft = raw;
      ui.saveError = `Enter a whole number of minutes between ${CUSTOM_LOCK_MIN_MINUTES} and ${CUSTOM_LOCK_MAX_MINUTES}.`;
      render('#stay-custom-min');
      return;
    }
    ui.customLockOpen = false;
    ui.customLockDraft = String(parsed);
    void saveSetting(
      { type: 'setStayDuration', stayDuration: 'custom', customLockMinutes: parsed },
      '#stay',
    );
    return;
  }

  if (act === 'openShortcuts') {
    void (async () => {
      if (typeof navigator !== 'undefined' && /Firefox/i.test(navigator.userAgent)) {
        flashStatus('Open Add-ons settings to customize shortcuts.', '[data-act=openShortcuts]', null);
        return;
      }
      try {
        await ext.tabs?.create?.({ url: 'chrome://extensions/shortcuts' });
      } catch {
        flashStatus('Open browser extension shortcuts settings to customize.', '[data-act=openShortcuts]', null);
      }
    })();
    return;
  }

  if (act === 'saveIdleLock') {
    const inp = document.getElementById('idle-lock-min') as HTMLInputElement | null;
    const raw = inp?.value.trim() ?? '';
    const parsed = raw !== '' && /^\d+$/.test(raw) ? Number(raw) : NaN;
    if (!isValidCustomLockMinutes(parsed)) {
      ui.idleLockDraft = raw;
      ui.saveError = `Enter a whole number of minutes between ${CUSTOM_LOCK_MIN_MINUTES} and ${CUSTOM_LOCK_MAX_MINUTES}.`;
      render('#idle-lock-min');
      return;
    }
    ui.idleLockDraft = String(parsed);
    void saveSetting({ type: 'setIdleLock', enabled: true, minutes: parsed }, '#idle-lock-min');
    return;
  }

  if (act === 'useMaster') {
    clearPinInputs();
    pinUi.useMaster = true;
    ui.error = '';
    ui.errorField = '';
    ui.reveal = false;
    render('#mp');
    return;
  }
  if (act === 'usePin') {
    const mpEl = document.getElementById('mp') as HTMLInputElement | null;
    if (mpEl) mpEl.value = '';
    pinUi.useMaster = false;
    ui.error = '';
    ui.errorField = '';
    ui.reveal = false;
    render('#pin');
    return;
  }
  if (act === 'openPinSet') {
    clearPinInputs();
    pinUi.error = '';
    pinUi.success = '';
    pinUi.mode = 'set';
    pinUi.lockOnRestart = ui.state?.pinLockOnRestart !== false;
    pinUi.open = true;
    render('#pin-mp');
    return;
  }
  if (act === 'openPinRemove') {
    clearPinInputs();
    pinUi.error = '';
    pinUi.success = '';
    pinUi.mode = 'remove';
    pinUi.open = true;
    render('#pin-mp');
    return;
  }
  if (act === 'closePinForm') {
    clearPinSettingsState();
    render();
    return;
  }
  if (act === 'add') {
    void startAddLogin();
    return;
  }

  if (act === 'popout') {
    void openOrFocusWorkspaceTab().then((res) => {
      if (res.action !== 'unavailable' && !isWorkspaceTabMode(location.hash)) {
        window.close();
      }
    });
    return;
  }

  if (act === 'editItem') {
    if (ui.selectedItemId) void startEditLogin(ui.selectedItemId);
    return;
  }

  if (act === 'saveContinue') {
    void continueExistingDraft('back');
    return;
  }

  if (act === 'lostOk') {
    void sendSave({ type: 'draftLostSeen' }).then(() => {
      saveUi.draftLost = false;
      updateHomeNotes();
    });
    return;
  }

  if (act === 'saveNop') {
    return;
  }

  if (act === 'saveLeave') {
    leaveSaveForm();
    return;
  }

  if (act === 'saveStay') {
    const f = saveUi.form;
    if (!f) return;
    f.asking = false;
    aroundSaveForm();
    focusSave(f.phase === 'edit' || f.phase === 'changed' ? '#e-name' : '.bar .solid');
    return;
  }

  if (act === 'saveDrop') {
    void dropSaveForm();
    return;
  }

  if (act === 'saveSubmit') {
    if (btn.getAttribute('aria-disabled') === 'true') return;
    void submitSaveForm();
    return;
  }

  if (act === 'saveAsNew') {
    void saveDeletedAsNew();
    return;
  }

  if (act === 'saveCheck') {
    void checkSaveNow(false);
    return;
  }

  if (act === 'saveReveal') {
    const f = saveUi.form;
    if (!f) return;
    f.reveal = !f.reveal;
    aroundSaveForm();
    return;
  }

  if (act === 'saveShowOtherPw') {
    void toggleOtherPw();
    return;
  }

  if (act === 'saveCopyNew') {
    const f = saveUi.form;
    if (!f || !f.gen || !hasNewPassword(f)) return;
    void (async () => {
      try {
        await navigator.clipboard?.writeText(f.v.pw);
      } catch {
        return;
      }
      if (saveUi.form !== f) return;
      f.copied = true;
      saveUi.copiedKey = 'copynew';
      aroundSaveForm();
      if (saveUi.copyTimer !== null) clearTimeout(saveUi.copyTimer);
      saveUi.copyTimer = setTimeout(() => {
        saveUi.copyTimer = null;
        if (saveUi.copiedKey === 'copynew') {
          saveUi.copiedKey = '';
          drawSaveFormAfterPointer();
        }
      }, 1800);
    })();
    return;
  }

  if (act === 'saveDice') {
    const f = saveUi.form;
    if (!f || isReadOnly(f.phase)) return;
    f.open = !f.open;
    if (f.open && !f.gen) void generateIntoSaveForm();
    else aroundSaveForm();
    return;
  }

  if (act === 'saveGenAgain') {
    void generateIntoSaveForm();
    return;
  }

  if (act === 'saveGenKind') {
    const kind = btn.dataset.x === 'words' ? 'words' : 'random';
    saveUi.gen.kind = kind;
    void generateIntoSaveForm().then((ok) => { if (ok) focusSave('[aria-checked=true]'); });
    return;
  }

  if (act === 'saveOldPw') {
    const f = saveUi.form;
    if (!f || !f.id) return;
    saveUi.genSeq++;
    f.v.pw = '';
    f.pwTouched = false;
    f.gen = false;
    f.open = false;
    f.reveal = false;
    f.copied = false;
    settleSaveEditState(f);
    scheduleDraftPut();
    aroundSaveForm();
    focusSave('#e-pw');
    return;
  }

  if (act === 'saveSwap') {
    const f = saveUi.form;
    const k = btn.dataset.x as ConflictKey | undefined;
    if (!f || !k || !f.theirs?.[k]) return;
    const o = f.theirs[k]!;
    if (k === 'pw') {
      saveUi.genSeq++;
      saveUi.serverPwText = null;
      if (!o.swapped) {
        o.v = f.v.pw;
        o.swapped = true;
        f.v.pw = '';
        f.pwTouched = false;
        f.gen = false;
        f.copied = false;
        f.showO = false;
      } else {
        f.v.pw = o.v;
        o.v = '';
        o.swapped = false;
        f.pwTouched = true;
        f.showO = false;
      }
    } else if (k === 'uris') {
      const prev = cleanUris(f.v.uris).join('\n');
      const nextList = o.v ? o.v.split('\n') : [''];
      f.v.uris = nextList.length > 0 ? nextList : [''];
      f.uriRows = f.v.uris.map((u) => ({ was: f.baseUris.includes(u) ? u : null, uri: u }));
      o.v = prev;
      o.swapped = !o.swapped;
      drawSaveUris();
    } else {
      const tmp = f.v[k];
      f.v[k] = o.v;
      o.v = tmp;
      o.swapped = !o.swapped;
    }
    scheduleDraftPut();
    aroundSaveForm();
    return;
  }

  if (act === 'saveAddUri') {
    const f = saveUi.form;
    if (!f || isReadOnly(f.phase)) return;
    f.v.uris.push('');
    f.uriRows.push({ was: null, uri: '' });
    settleSaveEditState(f);
    drawSaveUris();
    aroundSaveForm();
    focusSave(`#e-uri${f.v.uris.length - 1}`);
    return;
  }

  if (act === 'saveRmUri') {
    const f = saveUi.form;
    const idx = Number(btn.dataset.x);
    if (!f || isReadOnly(f.phase) || !Number.isInteger(idx) || idx < 0 || idx >= f.v.uris.length) return;
    f.v.uris.splice(idx, 1);
    f.uriRows.splice(idx, 1);
    settleSaveEditState(f);
    scheduleDraftPut();
    drawSaveUris();
    aroundSaveForm();
    focusSave(`#e-uri${Math.max(0, idx - 1)}`);
    return;
  }

  if (act === 'editRepromptPeek') {
    const er = saveUi.editReprompt;
    if (!er) return;
    const input = document.getElementById('rmp') as HTMLInputElement | null;
    const val = input?.value ?? '';
    er.reveal = !er.reveal;
    render('#rmp');
    const next = document.getElementById('rmp') as HTMLInputElement | null;
    if (next) next.value = val;
    return;
  }

  if (act === 'editRepromptCancel') {
    closeEditReprompt();
    return;
  }

  if (act === 'nout') {
    const backSel = ui.view === 'locked' ? '[data-act=switchAccount]' : '[data-act=signOut]';
    saveUi.askOut = false;
    render(backSel);
    return;
  }

  if (act === 'retryCore') {
    if (isSearching()) {
      void runSearchQuery(ui.query.trim(), false);
    } else {
      void querySiteMatches();
    }
    return;
  }

  if (act === 'tab') {
    const nextTab = btn.dataset.x as HomeTab | undefined;
    if (!nextTab) return;
    ui.tab = nextTab;
    ui.tabUserChosen = true;
    home.choose(null);
    ui.homeScrollTop = 0;
    updateHomeTabs();
    updateHomeList({ resetScroll: true });
    updateActiveDescendant();
    document.getElementById(`tab-${nextTab}`)?.focus({ preventScroll: true });
    return;
  }

  if (act === 'selectSiteAcct') {
    const itemId = btn.dataset.itemId || btn.dataset.x || '';
    const visibleMatches = getVisibleSiteMatches();
    const idx = visibleMatches.findIndex((m) => m.item.id === itemId);
    if (idx >= 0) {
      home.choose({ section: 'site', itemId });
      ui.copySeq++;
      clearHomeReprompt();
      updateHomePlate();
      const row = document.getElementById(`site-opt-${idx}`);
      row?.focus({ preventScroll: true });
      row?.scrollIntoView({ block: 'nearest' });
    }
    return;
  }

  if (act === 'copyHome') {
    const itemId = btn.dataset.x;
    const kind = btn.dataset.kind as 'username' | 'password' | 'totp' | undefined;
    if (!itemId || !kind) return;
    const focusSelector = `[data-act="copyHome"][data-kind="${kind}"][data-x="${CSS.escape(itemId)}"]`;
    void performCopy({
      itemId,
      target: { kind },
      copyKey: `home:${kind}:${itemId}`,
      copiedLabel: copiedMessageFor(kind),
      focusSelector,
      fromDetail: false,
    });
    return;
  }

  if (act === 'toggleHomeRepromptReveal') {
    const hrmp = document.getElementById('hrmp') as HTMLInputElement | null;
    const val = hrmp?.value ?? '';
    ui.homeRepromptReveal = !ui.homeRepromptReveal;
    updateHomePlate();
    const next = document.getElementById('hrmp') as HTMLInputElement | null;
    if (next) next.value = val;
    document.querySelector<HTMLElement>('[data-act="toggleHomeRepromptReveal"]')?.focus({ preventScroll: true });
    return;
  }

  if (act === 'cancelHomeReprompt') {
    closeHomeReprompt();
    return;
  }

  if (act === 'copyDetail') {
    const itemId = detailState.itemId;
    const kind = btn.dataset.kind as CopyTarget['kind'] | undefined;
    if (!itemId || !kind) return;
    let target: CopyTarget;
    let copyKey: string;
    let focusSelector: string;
    if (kind === 'field' || kind === 'uri') {
      const idx = Number(btn.dataset.x);
      if (!Number.isInteger(idx) || idx < 0) return;
      target = { kind, index: idx };
      copyKey = `detail:${kind}:${idx}`;
      focusSelector = `[data-act="copyDetail"][data-kind="${kind}"][data-x="${idx}"]`;
    } else {
      target = { kind };
      copyKey = `detail:${kind}`;
      focusSelector = `[data-act="copyDetail"][data-kind="${kind}"]`;
    }
    void performCopy({
      itemId,
      target,
      copyKey,
      copiedLabel: copiedMessageFor(kind),
      focusSelector,
      fromDetail: true,
    });
    return;
  }

  if (act === 'open') {
    const itemId = btn.dataset.x;
    if (!itemId) return;
    const source = btn.closest('#site-accts') ? 'site' : 'row';
    openItem(itemId, source);
    return;
  }

  if (act === 'togglePassword') {
    void togglePasswordReveal();
    return;
  }

  if (act === 'toggleField') {
    const idx = Number(btn.dataset.x);
    if (Number.isInteger(idx) && idx >= 0) {
      void toggleFieldReveal(idx);
    }
    return;
  }

  if (act === 'unlockTotp') {
    if (detailState.repromptGranted && detailState.itemId) {
      detailState.focusTotpCopyAfterLoad = true;
      void loadTotp(detailState.itemId, detailState.visitSeq, false, true);
      return;
    }
    openRepromptPrompt({ kind: 'totp' }, '[data-act=unlockTotp]');
    return;
  }

  if (act === 'retryTotp') {
    if (detailState.itemId) {
      void loadTotp(detailState.itemId, detailState.visitSeq, false);
    }
    return;
  }

  if (act === 'retryDetail') {
    if (ui.selectedItemId) {
      void loadLoginDetail(ui.selectedItemId, { focusSelector: '[data-act=back]' });
    }
    return;
  }

  if (act === 'toggleRepromptReveal') {
    const rmp = document.getElementById('rmp') as HTMLInputElement | null;
    const val = rmp?.value ?? '';
    detailState.repromptReveal = !detailState.repromptReveal;
    renderItemPreservingScroll('[data-act=toggleRepromptReveal]');
    const nextRmp = document.getElementById('rmp') as HTMLInputElement | null;
    if (nextRmp) nextRmp.value = val;
    return;
  }

  if (act === 'cancelReprompt') {
    closeRepromptPrompt();
    return;
  }

  if (act === 'retryInit') {
    void loadInitialState();
    return;
  }

  if (act === 'armReset') {
    ui.resetArmed = true;
    render('[data-act=cancelReset]');
    return;
  }

  if (act === 'cancelReset') {
    ui.resetArmed = false;
    render('[data-act=armReset]');
    return;
  }

  if (act === 'confirmReset') {
    void handleLocalReset();
    return;
  }

  if (act === 'reveal') {
    const mpEl = document.getElementById('mp') as HTMLInputElement | null;
    const pinEl = document.getElementById('pin') as HTMLInputElement | null;
    const srvEl = document.getElementById('srv') as HTMLInputElement | null;
    const emEl = document.getElementById('em') as HTMLInputElement | null;
    const mpVal = mpEl?.value ?? '';
    const pinVal = pinEl?.value ?? '';
    if (srvEl) ui.setupDraft.serverUrl = srvEl.value;
    if (emEl) ui.setupDraft.email = emEl.value;
    ui.reveal = !ui.reveal;
    render('[data-act=reveal]');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    const nextPin = document.getElementById('pin') as HTMLInputElement | null;
    if (nextMp) nextMp.value = mpVal;
    if (nextPin) nextPin.value = pinVal;
    return;
  }

  if (act === 'lock') {
    const prevTab = ui.tab;
    leaveScreen();
    clearHomeMemory();
    void send({ type: 'lock' }).then((res) => {
      if (res.ok) {
        ui.error = '';
        ui.saveError = '';
        ui.reveal = false;
        applySnapshot(res.state);
        render();
      } else {
        ui.saveError = res.error;
        if (ui.state?.screen === 'unlocked') {
          ui.tab = prevTab;
          indexItemsById(ui.state.items);
          if (ui.view === 'item' || ui.view === 'generator') ui.view = 'unlocked';
        }
        render('[data-act=lock]');
        if (ui.state?.screen === 'unlocked') {
          void refreshCurrentTab();
        }
      }
    });
    return;
  }

  if (act === 'sync') {
    const fromNotice = Boolean(btn.closest('#notes-slot, #detail-scroll .note'));
    ui.saveError = '';
    clearStatusBanner(); // "Up to date" may still show from the sync before
    if (ui.state) {
      ui.state = { ...ui.state, syncing: true };
      if (ui.view === 'unlocked' && ui.homeMounted) {
        updateHomeFooter();
      } else if (ui.view === 'item' || ui.view === 'generator') {
        updateFooterInPlace();
      } else {
        render('[data-act=sync]');
      }
    }
    const started = visit;
    void send({ type: 'sync', syncOriginId: POPUP_ORIGIN_ID }).then((res) => {
      if (started !== visit) return;
      if (res.ok) {
        if (!res.state.serverNote) {
          ui.syncedAfterClosed = getClosedOrganisations(res.state.organizations).length > 0;
          saveUi.staleSavedItemId = null;
        }
        applyVaultUpdate(res.state);
        const inPlace =
          ui.view === 'item' || ui.view === 'generator' || (ui.view === 'unlocked' && ui.homeMounted);
        if (!res.state.serverNote) {
          flashStatus(ui.syncedAfterClosed ? 'Synced' : 'Up to date', inPlace ? undefined : '[data-act=sync]');
        } else if (!inPlace) render('[data-act=sync]');
        if (fromNotice && document.activeElement === document.body) {
          focusScreen('.foot [data-act=sync]');
        }
      } else if (res.state) {
        applySnapshot(res.state);
        render();
      }
    });
    return;
  }

  if (act === 'settings') {
    genSession.close();
    pendingSearchEnter.clear();
    clearDetailMemory({ notifyBackground: true });
    clearStatusBanner();
    ui.saveError = '';
    if (ui.view === 'unlocked' && !isSearching()) {
      const listEl = document.getElementById('list');
      if (listEl) ui.homeScrollTop = listEl.scrollTop;
    }
    ui.view = 'settings';
    inlineUi.error = '';
    passkeyUi.error = '';
    void loadInlineState();
    void loadPasskeyState();
    render();
    return;
  }

  if (act === 'openTools') {
    const rawTab = btn.dataset.x;
    openTools(isToolsTab(rawTab) ? rawTab : 'health');
    return;
  }

  if (act === 'openVaultOps') {
    const rawTab = btn.dataset.x;
    openVaultOps(isVaultOpsTab(rawTab) ? rawTab : 'trash');
    return;
  }

  if (act === 'openSaveItem') {
    const rawKind = btn.dataset.x;
    openSaveItemCreate(isSaveItemKind(rawKind) ? rawKind : 'note');
    return;
  }

  if (act === 'editSaveItem') {
    const item = ui.selectedItemId ? ui.itemsById.get(ui.selectedItemId) : undefined;
    if (item && !item.shared && !item.error && !isClosedSharedItem(item)) {
      const kind = itemTypeToSaveKind(item.type);
      if (kind) openSaveItemEdit(item.id, kind, item.name, Boolean(item.favorite));
    }
    return;
  }

  if (act === 'fillSaveItem') {
    const item = ui.selectedItemId ? ui.itemsById.get(ui.selectedItemId) : undefined;
    if (item && (item.type === 3 || item.type === 4) && !item.shared && !item.error && !isClosedSharedItem(item)) {
      void runClickOnlyItemFill(item.id, item.type === 3 ? 'card' : 'identity');
    }
    return;
  }

  if (act === 'openInlineSettings') {
    genSession.close();
    pendingSearchEnter.clear();
    clearDetailMemory({ notifyBackground: true });
    clearStatusBanner();
    ui.saveError = '';
    if (ui.view === 'unlocked' && !isSearching()) {
      const listEl = document.getElementById('list');
      if (listEl) ui.homeScrollTop = listEl.scrollTop;
    }
    ui.view = 'settings';
    inlineUi.error = '';
    passkeyUi.error = '';
    void loadInlineState();
    void loadPasskeyState();
    const curMode = effectiveInlineSiteMode(inlineUi.state);
    render(`[data-act=setCurrentInlineSiteMode][data-x="${curMode}"]`);
    return;
  }

  if (act === 'setCurrentInlineSiteMode') {
    const mode = normalizeInlineSiteMode(btn.dataset.x);
    if (ui.currentPageUrl) {
      void setInlineSiteModeChoice(
        { pageUrl: ui.currentPageUrl },
        mode,
        `[data-act=setCurrentInlineSiteMode][data-x="${mode}"]`,
      );
    }
    return;
  }

  if (act === 'excludePasskeySite') {
    const host = btn.dataset.x;
    if (host) {
      const next = updateExcludedSiteList(passkeyUi.excludedSites, host, true);
      void updatePasskeyExcludedSites(next, '#passkeys-enabled');
    }
    return;
  }

  if (act === 'removePasskeyExcluded') {
    const host = btn.dataset.x;
    if (host) {
      const next = updateExcludedSiteList(passkeyUi.excludedSites, host, false);
      void updatePasskeyExcludedSites(next, '#passkeys-enabled');
    }
    return;
  }

  if (act === 'resolvePasskey') {
    const raw = btn.dataset.x;
    if (raw === 'approve' || raw === 'native' || raw === 'cancel') {
      void resolveActivePasskeyPrompt(raw);
    }
    return;
  }

  if (act === 'setInlineOpenMode') {
    const mode = normalizeInlineOpenMode(btn.dataset.x);
    void setInlineDefaultOpenMode(mode);
    return;
  }

  if (act === 'clearInlineSiteMode') {
    const siteKey = btn.dataset.x;
    if (siteKey) {
      const fallbackMode = normalizeInlineOpenMode(inlineUi.state?.openMode);
      void setInlineSiteModeChoice({ siteKey }, fallbackMode, '#inline-enabled');
    }
    return;
  }

  if (act === 'setHomeInlineMode') {
    const mode = normalizeInlineSiteMode(btn.dataset.x);
    if (ui.currentPageUrl) {
      void setInlineSiteModeChoice(
        { pageUrl: ui.currentPageUrl },
        mode,
        `[data-act=setHomeInlineMode][data-x="${mode}"]`,
      );
    }
    return;
  }

  if (act === 'removeSaveNever') {
    const siteKey = btn.dataset.x;
    if (siteKey) {
      void removeSaveNeverSite(siteKey);
    }
    return;
  }

  if (act === 'gen') {
    openGenerator();
    return;
  }

  if (act === 'genKind') {
    const kind = btn.dataset.x === 'words' ? 'words' : 'random';
    if (kind === genSession.choices.kind) return;
    void genSession.choose({ kind });
    render('[aria-checked=true]');
    return;
  }

  if (act === 'again') {
    void genSession.request();
    return;
  }

  if (act === 'copyGen') {
    void copyGenerated();
    return;
  }

  if (act === 'back' && ui.view === 'generator') {
    leaveGenerator();
    return;
  }

  if (act === 'back') {
    if (ui.view === 'item' || ui.view === 'settings') {
      returnToHome();
    } else {
      ui.view = ui.state?.screen || 'unlocked';
      render();
    }
    return;
  }

  if (act === 'cancel2fa') {
    goBackFromTwoFactor();
    return;
  }

  if (act === 'httpback') {
    goBackFromHttp();
    return;
  }

  if (act === 'httpgo') {
    void continueFromHttp();
    return;
  }

  if (act === 'weakback') {
    goBackFromWeak();
    return;
  }

  if (act === 'weakgo') {
    void continueFromWeak();
    return;
  }

  if (act === 'switchAccount' || act === 'signOut') {
    // Unfinished sign-out ("Sign out again") skips asking because it was decided already.
    if (!ui.state?.signOutNote && (ui.state?.email || ui.state?.serverHost)) {
      saveUi.askOut = true;
      if (ui.view === 'locked') {
        void sendSave<BgSaveStatusResponse>({ type: 'saveStatus' }).then((res) => {
          if (res && !res.ok && res.reason === 'locked') {
            applyLockedDraftFlag(Boolean(res.hasDraft));
          }
        });
      }
      render('[data-act=nout]');
      app.querySelector<HTMLElement>('.ask')?.scrollIntoView({ block: 'nearest' });
      return;
    }
    actSignOutConfirmed(act);
    return;
  }

  if (act === 'out') {
    actSignOutConfirmed(ui.view === 'locked' ? 'switchAccount' : 'signOut');
    return;
  }
});

function actSignOutConfirmed(act: 'switchAccount' | 'signOut'): void {
  saveUi.askOut = false;
  leaveScreen();
  clearHomeMemory();
  clearSaveMemory(true);
  clearInlineUiMemory();
  void send({ type: 'signOut' }).then((res) => {
    if (!res.ok) {
      if (res.state) {
        // The data could not be removed. The Locked screen says so.
        ui.error = '';
        ui.saveError = '';
        applySnapshot(res.state);
        render('[data-act=switchAccount]');
      } else {
        ui.error = res.error;
        ui.saveError = res.error;
        render(act === 'signOut' ? '[data-act=signOut]' : '[data-act=switchAccount]');
      }
    } else {
      ui.pending2fa = null;
      ui.pendingHttp = null;
      ui.pendingWeak = null;
      ui.error = '';
      ui.errorField = '';
      ui.saveError = '';
      ui.reveal = false;
      ui.setupDraft = { serverUrl: '', email: '' };
      applySnapshot(res.state);
      render();
    }
  });
}

function goBackFromTwoFactor(): void {
  const mode = ui.pending2fa?.mode ?? 'connect';
  leaveSignIn(mode);
  ui.pending2fa = null;
  ui.error = '';
  ui.errorField = '';
  ui.view = mode === 'unlock' ? 'locked' : 'setup';
  render();
}

function goBackFromHttp(): void {
  leaveSignIn('connect');
  const savedPw = ui.pendingHttp?.masterPassword ?? '';
  ui.pendingHttp = null;
  ui.error = '';
  ui.errorField = '';
  ui.view = 'setup';
  render('#srv');
  const nextMp = document.getElementById('mp') as HTMLInputElement | null;
  if (nextMp) nextMp.value = savedPw;
}

async function continueFromHttp(): Promise<void> {
  const pending = ui.pendingHttp;
  if (!pending || ui.busy) return;
  const started = visit;
  // Lock out double-clicks before awaiting the OS permission prompt.
  const busyTok = startBusy();
  try {
    const granted = await ensureHostPermission(pending.serverUrl);
    if (started !== visit) return;
    if (!granted) {
      clearBusyForRender(busyTok);
      ui.pendingHttp = null;
      ui.view = 'setup';
      ui.error = 'Permission to connect to that server was not granted.';
      ui.errorField = 'srv';
      render('#srv');
      const nextMp = document.getElementById('mp') as HTMLInputElement | null;
      if (nextMp) nextMp.value = pending.masterPassword;
      return;
    }
    await runConnectRequest({
      serverUrl: pending.serverUrl,
      email: pending.email,
      masterPassword: pending.masterPassword,
      stayDuration: pending.stayDuration,
      allowHttp: true,
    });
  } finally {
    finishBusy(busyTok);
  }
}

function goBackFromWeak(): void {
  leaveSignIn('connect');
  const savedPw = ui.pendingWeak?.masterPassword ?? '';
  ui.pendingWeak = null;
  ui.pendingHttp = null;
  ui.error = '';
  ui.errorField = '';
  ui.view = 'setup';
  render('#srv');
  const nextMp = document.getElementById('mp') as HTMLInputElement | null;
  if (nextMp) nextMp.value = savedPw;
}

async function continueFromWeak(): Promise<void> {
  const pending = ui.pendingWeak;
  if (!pending || ui.busy) return;
  await runConnectRequest({
    serverUrl: pending.serverUrl,
    email: pending.email,
    masterPassword: pending.masterPassword,
    stayDuration: pending.stayDuration,
    acceptedWeakKdf: pending.kdf,
    allowHttp: pending.allowHttp,
  });
}

app.addEventListener('input', (e) => {
  const el = e.target as HTMLInputElement | HTMLTextAreaElement;
  if (ui.view === 'form' && saveUi.form) {
    const f = saveUi.form;
    if (el.id === 's-len') {
      const n = Number(el.value);
      const min = Number(el.getAttribute('min'));
      const max = Number(el.getAttribute('max'));
      if (saveUi.gen.kind === 'words') saveUi.gen.words = n;
      else saveUi.gen.length = n;
      el.style.setProperty('--p', `${((n - min) / (max - min)) * 100}%`);
      const out = document.getElementById('s-lenv');
      if (out) out.textContent = String(n);
      void generateIntoSaveForm();
      return;
    }
    if ((el as HTMLInputElement).dataset?.sg) {
      const key = (el as HTMLInputElement).dataset.sg as 'caps' | 'num' | 'sym';
      saveUi.gen[key] = (el as HTMLInputElement).checked;
      void generateIntoSaveForm();
      return;
    }
    if (isReadOnly(f.phase)) return;
    if (el.dataset?.u !== undefined) {
      const idx = Number(el.dataset.u);
      f.v.uris[idx] = el.value;
      if (f.uriRows[idx]) f.uriRows[idx]!.uri = el.value;
      else f.uriRows[idx] = { was: null, uri: el.value };
      if (f.updated.includes('uris')) f.updated = f.updated.filter((x) => x !== 'uris');
    } else if (el.id === 'e-name' || el.id === 'e-user' || el.id === 'e-pw' || el.id === 'e-notes') {
      const k = el.id.slice(2) as 'name' | 'user' | 'pw' | 'notes';
      f.v[k] = el.value;
      if (k === 'pw') {
        saveUi.genSeq++;
        f.pwTouched = true;
        f.gen = false;
        f.copied = false;
      }
      if (f.updated.includes(k)) f.updated = f.updated.filter((x) => x !== k);
    } else {
      return;
    }
    settleSaveEditState(f);
    scheduleDraftPut();
    aroundSaveForm();
    return;
  }
  if (ui.view !== 'generator') return;
  if (el.id === 'len') {
    const n = Number(el.value);
    void genSession.choose(genSession.choices.kind === 'words' ? { words: n } : { length: n });
  } else if (el.dataset.g) {
    const key = el.dataset.g;
    const checked = (el as HTMLInputElement).checked;
    void genSession.choose({ [key]: checked });
    if (key === 'sym' || key === 'excludeAmbiguous') render(`[data-g="${key}"]`);
  } else if (el.dataset.gText) {
    void genSession.choose({ [el.dataset.gText]: el.value });
  }
});

app.addEventListener('focusin', (e) => {
  const target = e.target as HTMLElement | null;
  if (window.innerHeight <= 480 && target?.tagName === 'TEXTAREA') {
    requestAnimationFrame(() => target.scrollIntoView({ block: 'nearest' }));
  }
  if (ui.view === 'form' && saveUi.form && target?.id?.startsWith('e-') && saveUi.form.phase === 'edit' && !saveUi.form.asking) {
    const dock = document.getElementById('dock');
    if (dock) dock.innerHTML = renderDock(saveUi.form, saveServerHost(), target.id === 'e-notes');
  }
});

app.addEventListener('change', (e) => {
  const el = e.target as HTMLSelectElement;
  if (el.id === 'stay') {
    const nextStay = el.value as StayDuration;
    if (ui.view === 'settings') {
      if (nextStay === 'custom') {
        ui.customLockOpen = true;
        ui.customLockDraft = String(ui.state?.customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES);
        render('#stay-custom-min');
      } else {
        ui.customLockOpen = false;
        void saveSetting({ type: 'setStayDuration', stayDuration: nextStay }, '#stay');
      }
    }
  } else if (el.id === 'idle-lock-enabled') {
    const want = (el as unknown as HTMLInputElement).checked;
    if (!want) {
      void saveSetting({ type: 'setIdleLock', enabled: false }, '#idle-lock-enabled');
    } else {
      void (async () => {
        let granted = false;
        try {
          granted = await ext.permissions.request({ permissions: ['idle'] });
        } catch {
          granted = false;
        }
        if (!granted) {
          try {
            granted = await ext.permissions.contains({ permissions: ['idle'] });
          } catch {
            granted = false;
          }
        }
        if (!granted) {
          ui.saveError = 'Idle permission was not granted. Idle lock stayed off.';
          render('#idle-lock-enabled');
          return;
        }
        const mins = clampLockMinutes(ui.state?.idleLockMinutes, DEFAULT_IDLE_LOCK_MINUTES);
        await saveSetting({ type: 'setIdleLock', enabled: true, minutes: mins }, '#idle-lock-enabled');
      })();
    }
  } else if (el.id === 'context-menus-enabled') {
    const want = (el as unknown as HTMLInputElement).checked;
    if (!want) {
      void saveSetting({ type: 'setContextMenus', enabled: false }, '#context-menus-enabled');
    } else {
      void (async () => {
        let granted = false;
        try {
          granted = await ext.permissions.request({ permissions: ['contextMenus'] });
        } catch {
          granted = false;
        }
        if (!granted) {
          try {
            granted = await ext.permissions.contains({ permissions: ['contextMenus'] });
          } catch {
            granted = false;
          }
        }
        if (!granted) {
          ui.saveError = 'Context menu permission was not granted. Menu stayed off.';
          render('#context-menus-enabled');
          return;
        }
        await saveSetting({ type: 'setContextMenus', enabled: true }, '#context-menus-enabled');
      })();
    }
  } else if (el.id === 'auto-copy-totp') {
    const want = (el as unknown as HTMLInputElement).checked;
    if (!want) {
      void saveSetting({ type: 'setClipboardSettings', autoCopyTotp: false }, '#auto-copy-totp');
    } else {
      void (async () => {
        let granted = true;
        if (typeof ext.permissions?.request === 'function') {
          try {
            granted = await ext.permissions.request({ permissions: ['clipboardWrite'] });
          } catch {
            granted = false;
          }
          if (!granted) {
            try {
              granted = await ext.permissions.contains({ permissions: ['clipboardWrite'] });
            } catch {
              granted = false;
            }
          }
        }
        if (!granted) {
          ui.saveError = 'Clipboard permission was not granted. Auto-copy stayed off.';
          render('#auto-copy-totp');
          return;
        }
        await saveSetting({ type: 'setClipboardSettings', autoCopyTotp: true }, '#auto-copy-totp');
      })();
    }
  } else if (el.id === 'clipboard-clear') {
    const nextVal = (
      el.value === '30s' || el.value === '60s' || el.value === '120s' ? el.value : 'off'
    ) as ClipboardClearSetting;
    if (nextVal === 'off') {
      void saveSetting({ type: 'setClipboardSettings', clipboardClear: 'off' }, '#clipboard-clear');
    } else {
      void (async () => {
        let granted = true;
        if (typeof ext.permissions?.request === 'function') {
          try {
            granted = await ext.permissions.request({ permissions: ['clipboardWrite'] });
          } catch {
            granted = false;
          }
          if (!granted) {
            try {
              granted = await ext.permissions.contains({ permissions: ['clipboardWrite'] });
            } catch {
              granted = false;
            }
          }
        }
        if (!granted) {
          ui.saveError = 'Clipboard permission was not granted. Auto-clear stayed off.';
          render('#clipboard-clear');
          return;
        }
        await saveSetting({ type: 'setClipboardSettings', clipboardClear: nextVal }, '#clipboard-clear');
      })();
    }
  } else if (el.id === 'theme') {
    const nextTheme = el.value as ThemeMode;
    applyTheme(nextTheme);
    void saveSetting({ type: 'setTheme', theme: nextTheme }, '#theme');
  } else if (el.id === 'sort-mode') {
    const nextSort = normalizeSortMode(el.value) as VaultSortMode;
    void saveSetting({ type: 'setSortMode', sortMode: nextSort }, '#sort-mode');
  } else if (el.id === 'inline-enabled') {
    void toggleInlineEnabled((el as unknown as HTMLInputElement).checked);
  } else if (el.id === 'passkeys-enabled') {
    void togglePasskeysEnabled((el as unknown as HTMLInputElement).checked);
  } else if (el.id === 'pk-target-cipher') {
    passkeyUi.selectedTargetCipherId = el.value;
  } else if (el.getAttribute('name') === 'pk-cand') {
    passkeyUi.selectedCredentialId = el.value;
    if (ui.view === 'unlocked' && ui.homeMounted) updateHomeNotes();
  } else if (el.id === 'pin-restart') {
    clearPinInputs();
    pinUi.error = '';
    pinUi.success = '';
    pinUi.mode = 'set';
    pinUi.lockOnRestart = (el as unknown as HTMLInputElement).checked;
    pinUi.open = true;
    render('#pin-mp');
  } else if (el.id === 'pin-form-restart') {
    pinUi.lockOnRestart = (el as unknown as HTMLInputElement).checked;
    const savedMp = (document.getElementById('pin-mp') as HTMLInputElement | null)?.value ?? '';
    const savedPin = (document.getElementById('pin-new') as HTMLInputElement | null)?.value ?? '';
    render('#pin-form-restart');
    const mpEl = document.getElementById('pin-mp') as HTMLInputElement | null;
    const pinEl = document.getElementById('pin-new') as HTMLInputElement | null;
    if (mpEl) mpEl.value = savedMp;
    if (pinEl) pinEl.value = savedPin;
  } else if (el.id === 'inline-bwignore') {
    void toggleInlineBwIgnore((el as unknown as HTMLInputElement).checked);
  } else if (el.dataset.inlineSiteMode) {
    const siteKey = el.dataset.inlineSiteMode;
    const mode = normalizeInlineSiteMode(el.value);
    void setInlineSiteModeChoice(
      { siteKey },
      mode,
      `select[data-inline-site-mode="${siteKey.replace(/"/g, '\\"')}"]`,
    );
  }
});

window.addEventListener('keydown', (e: KeyboardEvent) => {
  // A held Enter from the screen before must not press "Go back" or Copy on arrival, confirm a local reset, or save.
  if (
    e.key === 'Enter' &&
    e.repeat &&
    (ui.view === 'http' ||
      ui.view === 'weak' ||
      ui.view === 'generator' ||
      ui.view === 'form' ||
      (ui.view === 'unreadable' && ui.resetArmed) ||
      document.activeElement?.matches('#q,#hrmp,#hrf [type=submit],[data-act=fill]'))
  ) {
    e.preventDefault();
    return;
  }

  if (e.key === 'Escape') {
    if (ui.view === 'form') {
      e.preventDefault();
      leaveSaveForm();
      return;
    }
    if (saveUi.askOut) {
      e.preventDefault();
      const backSel = ui.view === 'locked' ? '[data-act=switchAccount]' : '[data-act=signOut]';
      saveUi.askOut = false;
      render(backSel);
      return;
    }
    if (saveUi.editReprompt) {
      e.preventDefault();
      closeEditReprompt();
      return;
    }
    if (saveUi.door) {
      e.preventDefault();
      saveUi.door = null;
      saveUi.doorAddresses = [];
      saveUi.doorItemId = null;
      renderItemPreservingScroll('[data-act=editItem]');
      return;
    }
    if (fill.busy || fill.message || fill.asking || staysInBar(ui.statusMsg)) {
      e.preventDefault();
      endFill();
      return;
    }
    if (ui.view === 'http') {
      e.preventDefault();
      goBackFromHttp();
      return;
    }
    if (ui.view === 'weak') {
      e.preventDefault();
      goBackFromWeak();
      return;
    }
    if (ui.view === 'item') {
      e.preventDefault();
      if (detailState.repromptOpen) {
        closeRepromptPrompt();
      } else if (detailState.trashConfirm) {
        if (!detailState.trashBusy) {
          detailState.trashConfirm = false;
          detailState.trashError = '';
          renderItemPreservingScroll('[data-act=detailTrashAsk]');
        }
      } else {
        returnToHome();
      }
      return;
    }
    if (ui.view === 'settings') {
      e.preventDefault();
      returnToHome();
      return;
    }
    if (ui.view === 'tools') {
      e.preventDefault();
      closeToolsToSettings();
      return;
    }
    if (ui.view === 'vaultOps') {
      e.preventDefault();
      closeVaultOpsToSettings();
      return;
    }
    if (ui.view === 'saveItem') {
      e.preventDefault();
      closeSaveItem();
      return;
    }
    if (ui.view === 'generator') {
      e.preventDefault();
      leaveGenerator();
      return;
    }
    if (ui.view === '2fa') {
      e.preventDefault();
      goBackFromTwoFactor();
      return;
    }
    if (ui.view === 'unlocked' && ui.homeRepromptOpen) {
      e.preventDefault();
      closeHomeReprompt();
      return;
    }
    if (ui.view === 'unlocked' && ui.query.length > 0 && !ui.isComposing) {
      e.preventDefault();
      clearSearch();
      return;
    }
    // When on home with empty search, do not preventDefault so the browser closes the popup.
    return;
  }

  if (
    (ui.view === 'generator' || ui.view === 'form') &&
    e.key.startsWith('Arrow') &&
    document.activeElement?.getAttribute('role') === 'radio'
  ) {
    e.preventDefault();
    app.querySelector<HTMLElement>('[role=radio][aria-checked=false]')?.click();
    return;
  }

  if (ui.view === 'form' && saveUi.form && e.key === 'Enter' && !e.isComposing) {
    const f = saveUi.form;
    const active = document.activeElement as HTMLElement | null;
    const isSingleLineText = Boolean(
      active?.matches('input:not([type=range]):not([type=checkbox])'),
    );
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl && f.phase === 'edit' && f.lead !== 'back' && !f.asking) {
      e.preventDefault();
      void submitSaveForm();
      return;
    }
    if (!isSingleLineText) return;
    e.preventDefault();
    if (f.asking) return;
    if (canEnterSave(f)) {
      void submitSaveForm();
      return;
    }
    if (f.phase === 'edit' && f.lead !== 'back' && !f.id) {
      for (const id of ['e-name', 'e-user', 'e-pw']) {
        const input = document.getElementById(id) as HTMLInputElement | null;
        if (input && !input.value && id !== active?.id) {
          focusSave(`#${id}`);
          break;
        }
      }
    }
    return;
  }

  if (ui.view !== 'unlocked') return;

  const active = document.activeElement as HTMLElement | null;
  const tag = active?.tagName ?? '';
  const inField = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

  if (e.key === '/' && !inField && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    document.getElementById('q')?.focus({ preventScroll: true });
    return;
  }

  // Standard ARIA tablist keyboard pattern: Left/Right/Home/End move and activate tabs.
  if (active?.getAttribute('role') === 'tab') {
    const tablist = active.closest('[role="tablist"]');
    if (tablist) {
      const tabs = Array.from(tablist.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
      const idx = tabs.indexOf(active as HTMLButtonElement);
      let nextIdx = -1;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        tabs[nextIdx]?.click();
        tabs[nextIdx]?.focus({ preventScroll: true });
      }
      return;
    }
  }

  const onSearch = active?.id === 'q';
  const onSiteRow = Boolean(active?.closest('#site-accts'));
  const onListRow = Boolean(active?.closest('#list'));
  const onNavArea = onSearch || onSiteRow || onListRow || active === app;

  if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && onNavArea && !ui.isComposing) {
    pendingSearchEnter.clear();
    const before = home.target;
    if (!home.move(e.key === 'ArrowDown' ? 1 : -1)) return;
    if (home.target?.itemId !== before?.itemId) endFill();
    if (ui.searchKeptId !== null) ui.searchKeptId = home.target?.itemId ?? '';
    e.preventDefault();
    refreshSelectionVisuals(true);
    document.getElementById('q')?.focus({ preventScroll: true });
    return;
  }

  if (onSearch && e.key === 'Enter' && !ui.isComposing) {
    const searching = isSearching();
    if (searching && (ui.searchCoreStatus === 'loading' || ui.searchCoreStatus === 'idle')) {
      // Never open an older search's result; wait for the newest search response.
      e.preventDefault();
      if (ui.activeSearchReqId > 0) pendingSearchEnter.arm(ui.activeSearchReqId, ui.searchKeptId);
      return;
    }
    const target = home.enterTarget();
    if (!target) return;
    e.preventDefault();
    if (target.section === 'site') void pressFill(target.itemId);
    else openItem(target.itemId, 'row');
  }
});

async function handleLocalReset(): Promise<void> {
  const busyTok = startBusy();
  render(null);
  try {
    const res = await trySend({ type: 'resetLocal' });
    if (res === null) {
      // Background did not answer at all: clear directly and bump stateEpoch so a later wakeup cannot restore data.
      try {
        await clearLocalFallback(ext);
        ui.pending2fa = null;
        ui.pendingHttp = null;
        ui.pendingWeak = null;
        ui.error = '';
        ui.resetArmed = false;
        ui.resetFailed = false;
        clearBusyForRender(busyTok);
        await loadInitialState();
      } catch {
        ui.error = '';
        clearBusyForRender(busyTok);
        ui.resetArmed = false;
        ui.resetFailed = true;
        render('[data-act=retryInit]');
      }
      return;
    }
    clearBusyForRender(busyTok);
    if (res.ok) {
      ui.pending2fa = null;
      ui.pendingHttp = null;
      ui.pendingWeak = null;
      ui.error = '';
      ui.readFailedCount = 0;
      ui.resetArmed = false;
      ui.resetFailed = false;
      applySnapshot(res.state);
      render();
    } else {
      ui.error = res.error;
      ui.resetArmed = false;
      ui.resetFailed = true;
      render('[data-act=retryInit]');
    }
  } finally {
    finishBusy(busyTok);
  }
}

async function loadInitialState(): Promise<void> {
  const busyTok = startBusy();
  if (ui.view === 'unreadable') render(null);
  try {
    const res = await send({ type: 'getState' });
    clearBusyForRender(busyTok);
    if (res.ok) {
      ui.error = '';
      ui.readFailedCount = 0;
      ui.resetArmed = false;
      ui.resetFailed = false;
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'syncing') {
        void triggerInitialSync();
      } else if (res.state.screen === 'unlocked') {
        if (!res.state.syncing) {
          const started = visit;
          const prevSyncedAt = res.state.syncedAt;
          const prevOffline = res.state.offline;
          const prevNoteKind = res.state.serverNote?.kind;
          void send({ type: 'sync', syncOriginId: POPUP_ORIGIN_ID, ifStaleMs: 5 * 60 * 1000 })
            .then((syncRes) => {
              if (!syncRes.state) return;
              if (syncRes.state.screen !== 'unlocked') {
                applySnapshot(syncRes.state);
                render();
                return;
              }
              if (
                started === visit &&
                ui.state?.screen === 'unlocked' &&
                (syncRes.state.syncedAt !== prevSyncedAt ||
                  syncRes.state.offline !== prevOffline ||
                  syncRes.state.serverNote?.kind !== prevNoteKind)
              ) {
                applyVaultUpdate(syncRes.state);
              }
            })
            .catch(() => {});
        }
        void refreshCurrentTab()
          .then(() => syncSaveStatusOnOpen({ fromUnlock: false }))
          .then(() => maybeConsumeAutoSaveEdit());
      } else if (res.state.screen === 'locked') {
        void syncSaveStatusOnOpen({ fromUnlock: false });
      }
    } else {
      ui.error = res.errorCode === 'interrupted' ? '' : res.error;
      ui.readFailedCount++;
      ui.view = 'unreadable';
      render();
    }
  } finally {
    finishBusy(busyTok);
  }
}

function handleTabActivated(activeInfo: { tabId: number; windowId: number }): void {
  if (ui.state?.screen !== 'unlocked') return;
  if (ui.activeWindowId !== null && activeInfo.windowId !== ui.activeWindowId) return;
  if (ui.activeTabId !== null && activeInfo.tabId === ui.activeTabId) return;
  // Never keep the previous tab's logins on screen.
  tabTracker.invalidate();
  siteTracker.invalidate();
  ui.siteMatches = [];
  ui.currentPageUrl = null;
  ui.activeTabId = activeInfo.tabId;
  ui.activeWindowId = activeInfo.windowId;
  ui.siteCoreStatus = 'loading';
  resetSelectionForSiteChange();
  syncHomeAfterSiteChange();
  void refreshCurrentTab();
}

function handleTabUpdated(
  tabId: number,
  changeInfo: { url?: string; status?: string },
): void {
  if (ui.state?.screen !== 'unlocked') return;
  if (ui.activeTabId === null || tabId !== ui.activeTabId) return;

  if (changeInfo.url !== undefined) {
    if (changeInfo.url === ui.currentPageUrl) return;
    tabTracker.invalidate();
    siteTracker.invalidate();
    ui.siteMatches = [];
    ui.currentPageUrl = changeInfo.url;
    ui.siteCoreStatus = 'loading';
    resetSelectionForSiteChange();
    syncHomeAfterSiteChange();
    void querySiteMatches();
    return;
  }

  if (changeInfo.status === 'loading') {
    // Cross-origin navigation may drop activeTab URL visibility; clear old logins at once.
    tabTracker.invalidate();
    siteTracker.invalidate();
    ui.siteMatches = [];
    ui.currentPageUrl = null;
    ui.siteCoreStatus = 'loading';
    resetSelectionForSiteChange();
    syncHomeAfterSiteChange();
    void refreshCurrentTab();
  } else if (changeInfo.status === 'complete') {
    void refreshCurrentTab();
  }
}

function handleTabRemoved(tabId: number): void {
  if (ui.state?.screen !== 'unlocked') return;
  if (ui.activeTabId === null || tabId !== ui.activeTabId) return;
  tabTracker.invalidate();
  siteTracker.invalidate();
  ui.siteMatches = [];
  ui.currentPageUrl = null;
  ui.activeTabId = null;
  ui.siteCoreStatus = 'loading';
  resetSelectionForSiteChange();
  syncHomeAfterSiteChange();
  void refreshCurrentTab();
}

async function handleStateChanged(): Promise<void> {
  if (ui.busy || stateRefreshInFlight) {
    pendingStateChanged = true;
    return;
  }
  stateRefreshInFlight = true;
  const started = visit;
  try {
    const res = await fetchStateWithRetry(() => trySend({ type: 'getState' }));
    if (ui.busy || started !== visit) {
      pendingStateChanged = true;
      return;
    }
    if (!res?.ok) {
      if (!mayShowVaultItems(ui.view, ui.state?.screen, ui.state?.items.length ?? 0)) {
        return;
      }
      clearHomeMemory();
      if (ui.state) {
        ui.state = { ...ui.state, items: [] };
      }
      visit++;
      ui.error =
        res && !res.ok && res.error
          ? res.error
          : 'notchkey couldn’t check your vault right now. Try again.';
      ui.readFailedCount = Math.max(ui.readFailedCount, 1);
      ui.view = 'unreadable';
      render();
      return;
    }
    const prevScreen = ui.state?.screen;
    if (ui.view === 'setup' && res.state.screen === 'setup') {
      return;
    }
    if (res.state.screen !== prevScreen || ui.view === 'unreadable') {
      ui.error = '';
      ui.errorField = '';
      ui.saveError = '';
      ui.readFailedCount = 0;
      applySnapshot(res.state);
      render();
      if (res.state.screen === 'unlocked') void loadPasskeyState();
    } else if (shouldKeepViewOnSync(ui.view, res.state.screen)) {
      applyVaultUpdate(res.state);
      if (res.state.screen === 'unlocked') void loadPasskeyState();
    }
  } finally {
    stateRefreshInFlight = false;
    flushPendingStateChanged();
  }
}

async function init(): Promise<void> {
  if (new URLSearchParams(location.search).get('onboarding') === '1') {
    document.documentElement.dataset.tab = '1';
  }
  applyWorkspaceMode(document.documentElement, location.hash, document);
  applyTheme(null);
  ext.tabs?.onActivated?.addListener(handleTabActivated);
  ext.tabs?.onUpdated?.addListener(handleTabUpdated);
  ext.tabs?.onRemoved?.addListener(handleTabRemoved);

  ext.runtime.onMessage?.addListener((msg, sender) => {
    // Only accept stateChanged from our own extension background, never from a tab.
    if (sender.id !== ext.runtime.id || sender.tab) return;
    const ev = msg as { type?: string; source?: string; originId?: string } | null;
    if (ev?.type !== 'stateChanged') return;
    if (ev.source === 'sync' && ev.originId === POPUP_ORIGIN_ID) return;
    if (ev.source === 'sync' && !shouldKeepViewOnSync(ui.view, 'unlocked')) return;
    void handleStateChanged();
  });
  await loadInitialState();
}

function wipeOnClose(): void {
  ui.pending2fa = null;
  ui.pendingHttp = null;
  ui.pendingWeak = null;
  clearAfterPointerUp();
  earlyTyping.drop();
  genSession.close();
  clearHomeReprompt();
  clearDetailMemory({ notifyBackground: true });
  clearSaveMemory(true);
  clearPinSettingsState();
  app.textContent = '';
}
window.addEventListener('pagehide', wipeOnClose);
window.addEventListener('unload', wipeOnClose);

void init();
