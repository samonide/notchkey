// Production full-tab desktop vault dashboard (tab.html).
// Uses design/css/tokens.css + design/css/tab-dashboard.css exclusively.
// Zero inline styles, zero hardcoded colors, zero query-string parsing, zero private-key handling.

import type { HibpCheckSummary } from '../background/health-controller.js';
import type { ImportPreviewSummary } from '../background/import-export.js';
import type { LoginAuthKind } from '../core/hygiene.js';
import type { ImportFormat } from '../core/import-parsers.js';
import type { LoginChanges } from '../crypto/save.js';
import { ext } from '../platform/ext.js';
import { clearWorkspaceTabId, registerWorkspaceTabId } from '../popup/workspace.js';
import { enhanceCustomSelects } from '../shared/custom-select.js';
import type {
  BgInlineResponse,
  BgInlineStateSnapshot,
  InlineOpenMode,
} from '../types/inline.js';
import type {
  BgCopyValueResponse,
  BgItemDetailResponse,
  BgOpenFormResponse,
  BgPasskeyPopupResponse,
  BgRevealSecretResponse,
  BgSaveItemsResponse,
  BgToolResponse,
  BgTotpResponse,
  BgVaultOpsResponse,
  BgVerifyRepromptResponse,
  CopyTarget,
  PopupStateSnapshot,
  SaveResult,
} from '../types/messages.js';
import type { StayDuration, ThemeMode, TrashedItemSummary, VaultItemSummary } from '../types/vault.js';
import {
  colorPw,
  computeDashboardOverview,
  computeFolderCounts,
  computeHealthFilterCounts,
  computeWindowSlice,
  createEmptyTransientSecrets,
  cutEdge,
  defaultFolderForSection,
  esc,
  evaluateRefreshGuard,
  filterDashboardItems,
  filterHealthFindings,
  filterTrashedItems,
  finalizeLoginSaveMeta,
  formatDeletedDate,
  formatSyncLabel,
  glyphForItemType,
  hueClass,
  ic,
  isEditableElement,
  keyTile,
  labelForItemType,
  resolveDashboardSection,
  safeLaunchUrl,
  shouldSearchAutoSwitch,
  sortModeFromDashboard,
  wipeDashboardState,
  type DashboardSection,
  type DashboardSort,
  type SecurityFilter,
  type WindowSlice,
} from './helpers.js';

const TAB_ORIGIN_ID = `tab-${Math.random().toString(36).slice(2, 10)}`;

const rootEl = document.getElementById('root')!;
const secrets = createEmptyTransientSecrets();

const ui = {
  state: null as PopupStateSnapshot | null,
  section: 'start' as DashboardSection,
  viewMode: 'grid' as 'grid' | 'list',
  query: '',
  sort: 'used' as DashboardSort,
  selectedId: null as string | null,
  mobileNavOpen: false,
  toast: '',
  busy: false,
  error: '',
  authUsePin: false,
  authServerUrl: '',
  authEmail: '',
  authTotp: '',
  authNeeds2fa: false,
  revealPwTimer: null as ReturnType<typeof setTimeout> | null,
  totpTimer: null as ReturnType<typeof setInterval> | null,
  toastTimer: null as ReturnType<typeof setTimeout> | null,
  folders: [] as Array<{ id: string; name: string }>,
  trashedItems: [] as TrashedItemSummary[],
  confirmPurgeId: null as string | null,
  confirmDeleteFolderId: null as string | null,
  sidebarFolderOpen: false,
  sidebarFolderName: '',
  newFolderName: '',
  renamingFolderId: null as string | null,
  renamingFolderName: '',
  securityFilter: 'all' as SecurityFilter,
  editPwVisible: false,
  pendingRefresh: false,
  genSeq: 0,
  renderedSection: 'start' as DashboardSection,
  lastWindow: null as { total: number; mode: 'grid' | 'list'; start: number; end: number; cols: number } | null,
  scrollRaf: 0,
  authKinds: {} as Record<string, LoginAuthKind>,
  hibpOptIn: false,
  hibpResult: null as HibpCheckSummary | null,
  healthBusy: false,
  genMode: 'random' as 'random' | 'words',
  genLen: 22,
  genWords: 4,
  genCaps: true,
  genNum: true,
  genSym: true,
  genExcludeAmbig: true,
  inlineState: null as BgInlineStateSnapshot | null,
  passkeyEnabled: false,
  passkeyExcluded: [] as string[],
  passkeyExcludeInput: '',
  passkeySelectedCredId: null as string | null,
  passkeyTargetCipherId: '',
  exportMode: 'json-enc' as 'json-enc' | 'csv',
  exportRepromptOpen: false,
  editRepromptNeeded: false,
  csvAck: false,
  importFormat: 'bitwarden-json' as ImportFormat,
  importPreview: null as ImportPreviewSummary | null,
  importMsg: '',
  signOutConfirm: false,
  loadSeq: 0,
};

async function rpc<T>(req: unknown): Promise<T | null> {
  try {
    return ((await ext.runtime.sendMessage(req)) as T | undefined) ?? null;
  } catch {
    return null;
  }
}

function clearTimers(): void {
  if (ui.revealPwTimer) {
    clearTimeout(ui.revealPwTimer);
    ui.revealPwTimer = null;
  }
  if (ui.totpTimer) {
    clearInterval(ui.totpTimer);
    ui.totpTimer = null;
  }
  if (ui.toastTimer) {
    clearTimeout(ui.toastTimer);
    ui.toastTimer = null;
  }
}

function wipeAllSecrets(): void {
  clearTimers();
  if (ui.scrollRaf && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(ui.scrollRaf);
  }
  ui.scrollRaf = 0;
  ui.pendingRefresh = false;
  ui.genSeq++;
  ui.lastWindow = null;
  ui.editPwVisible = false;
  wipeDashboardState(secrets);
  ui.selectedId = null;
  ui.error = '';
  ui.authTotp = '';
  ui.authNeeds2fa = false;
  ui.folders = [];
  ui.trashedItems = [];
  ui.confirmPurgeId = null;
  ui.confirmDeleteFolderId = null;
  ui.sidebarFolderOpen = false;
  ui.sidebarFolderName = '';
  ui.renamingFolderId = null;
  ui.renamingFolderName = '';
  ui.securityFilter = 'all';
  if (ui.section.startsWith('folder:')) ui.section = 'start';
  if (ui.section === 'trash') ui.section = 'start';
  ui.authKinds = {};
  ui.hibpResult = null;
  ui.importPreview = null;
  ui.importMsg = '';
  ui.passkeySelectedCredId = null;
  ui.passkeyTargetCipherId = '';
  ui.exportRepromptOpen = false;
  ui.editRepromptNeeded = false;
  ui.signOutConfirm = false;
}

function isDashboardEditingFocused(): boolean {
  const active = document.activeElement as HTMLElement | null;
  return Boolean(active && rootEl.contains(active) && isEditableElement(active));
}

function flushPendingRefresh(): void {
  if (!ui.pendingRefresh) return;
  ui.pendingRefresh = false;
  void refreshState(true);
}

function applyTheme(theme: ThemeMode | null): void {
  if (theme === 'dark') {
    document.documentElement.dataset.theme = 'dark';
  } else if (theme === 'light') {
    document.documentElement.dataset.theme = 'light';
  } else {
    const dark = typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches;
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  }
}

function showToast(msg: string): void {
  ui.toast = msg;
  render();
  if (ui.toastTimer) clearTimeout(ui.toastTimer);
  ui.toastTimer = setTimeout(() => {
    ui.toast = '';
    const el = document.querySelector('.td-toast');
    if (el) el.remove();
  }, 2200);
}

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    void rpc({ type: 'scheduleClipboardClear' });
    showToast(`${label} copied`);
  } catch {
    showToast(`Could not copy ${label.toLowerCase()}`);
  }
}

async function copyItemTarget(itemId: string, target: CopyTarget, label: string): Promise<void> {
  const res = await rpc<BgCopyValueResponse>({ type: 'copyItemValue', itemId, target });
  if (!res) {
    showToast(`Could not copy ${label.toLowerCase()}`);
    return;
  }
  if (!res.ok) {
    if (res.reason === 'reprompt_required') {
      if (ui.selectedId !== itemId) {
        void loadDetail(itemId);
        return;
      }
      secrets.repromptGranted = false;
      secrets.repromptOpen = true;
      secrets.repromptError = '';
      render();
      return;
    }
    showToast(res.error || `Could not copy ${label.toLowerCase()}`);
    return;
  }
  await copyText(res.value, label);
}

function itemTile(item: { type: number; name: string; host: string }, size = 32): string {
  const g = glyphForItemType(item.type);
  if (g) return keyTile('', '', { blank: true, glyph: g, size });
  const initial = (item.name.trim()[0] || 'N').toUpperCase();
  return keyTile(item.host, initial, { size });
}

function formatTotpDisplay(code: string): string {
  const clean = code.replace(/\s+/g, '');
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
  return clean;
}

async function loadAuxiliaryData(): Promise<void> {
  if (!ui.state || ui.state.screen !== 'unlocked') return;
  const seq = ui.loadSeq;
  const [foldersRes, trashRes, healthRes, hygieneRes, inlineRes, pkSettingsRes, pkPromptRes] =
    await Promise.all([
      rpc<BgVaultOpsResponse>({ type: 'vaultListFolders' }),
      rpc<BgVaultOpsResponse>({ type: 'vaultListTrash' }),
      rpc<BgToolResponse>({ type: 'healthAudit' }),
      rpc<BgToolResponse>({ type: 'hygieneClassifyLogins' }),
      rpc<BgInlineResponse>({ type: 'getInlineState' }),
      rpc<BgPasskeyPopupResponse>({ type: 'getPasskeySettings' }),
      rpc<BgPasskeyPopupResponse>({ type: 'getPendingPasskeyPrompt' }),
    ]);
  if (seq !== ui.loadSeq) return;
  let changed = false;
  const jsonChanged = (prev: unknown, next: unknown): boolean =>
    JSON.stringify(prev) !== JSON.stringify(next);
  if (foldersRes?.ok && 'folders' in foldersRes) {
    if (jsonChanged(ui.folders, foldersRes.folders)) {
      ui.folders = foldersRes.folders;
      changed = true;
    }
    const prevSection = ui.section;
    ui.section = resolveDashboardSection(ui.section, ui.folders);
    if (ui.section !== prevSection) {
      changed = true;
    }
    if (ui.renamingFolderId && !ui.folders.some((f) => f.id === ui.renamingFolderId)) {
      ui.renamingFolderId = null;
      ui.renamingFolderName = '';
      changed = true;
    }
    if (ui.confirmDeleteFolderId && !ui.folders.some((f) => f.id === ui.confirmDeleteFolderId)) {
      ui.confirmDeleteFolderId = null;
      changed = true;
    }
  }
  if (trashRes?.ok && 'items' in trashRes) {
    if (jsonChanged(ui.trashedItems, trashRes.items)) {
      ui.trashedItems = trashRes.items;
      changed = true;
    }
    if (ui.confirmPurgeId && !ui.trashedItems.some((it) => it.id === ui.confirmPurgeId)) {
      ui.confirmPurgeId = null;
      changed = true;
    }
  }
  if (healthRes?.ok && 'audit' in healthRes && jsonChanged(secrets.health, healthRes.audit)) {
    secrets.health = healthRes.audit;
    changed = true;
  }
  if (hygieneRes?.ok && 'authKinds' in hygieneRes && jsonChanged(ui.authKinds, hygieneRes.authKinds)) {
    ui.authKinds = hygieneRes.authKinds;
    changed = true;
  }
  if (inlineRes?.ok && jsonChanged(ui.inlineState, inlineRes)) {
    ui.inlineState = inlineRes;
    changed = true;
  }
  if (pkSettingsRes?.ok && 'enabled' in pkSettingsRes) {
    if (
      ui.passkeyEnabled !== pkSettingsRes.enabled ||
      jsonChanged(ui.passkeyExcluded, pkSettingsRes.excludedSites)
    ) {
      ui.passkeyEnabled = pkSettingsRes.enabled;
      ui.passkeyExcluded = pkSettingsRes.excludedSites;
      changed = true;
    }
  }
  if (pkPromptRes?.ok && 'prompt' in pkPromptRes) {
    const nextPrompt = pkPromptRes.prompt;
    const prevPromptId = secrets.passkeyPrompt?.promptId ?? null;
    if (jsonChanged(secrets.passkeyPrompt, nextPrompt)) {
      secrets.passkeyPrompt = nextPrompt;
      changed = true;
    }
    if (!nextPrompt) {
      if (ui.passkeySelectedCredId !== null || ui.passkeyTargetCipherId !== '') {
        ui.passkeySelectedCredId = null;
        ui.passkeyTargetCipherId = '';
        changed = true;
      }
    } else if (nextPrompt.promptId !== prevPromptId) {
      const nextSelected =
        nextPrompt.op === 'get'
          ? (nextPrompt.candidates?.[0]?.summary.credentialId ?? null)
          : null;
      if (ui.passkeySelectedCredId !== nextSelected || ui.passkeyTargetCipherId !== '') {
        ui.passkeySelectedCredId = nextSelected;
        ui.passkeyTargetCipherId = '';
        changed = true;
      }
    } else if (nextPrompt.op === 'get') {
      const stillValid = Boolean(
        ui.passkeySelectedCredId &&
          nextPrompt.candidates?.some((c) => c.summary.credentialId === ui.passkeySelectedCredId),
      );
      if (!stillValid) {
        const fallbackCredId = nextPrompt.candidates?.[0]?.summary.credentialId ?? null;
        if (ui.passkeySelectedCredId !== fallbackCredId) {
          ui.passkeySelectedCredId = fallbackCredId;
          changed = true;
        }
      }
    }
  }
  if (isDashboardEditingFocused()) {
    if (changed) ui.pendingRefresh = true;
    return;
  }
  if (changed) render();
}

async function refreshState(loadAux = true, opts?: { fromStateChanged?: boolean }): Promise<void> {
  const prevScreen = ui.state?.screen ?? null;
  const prevEmail = ui.state?.email ?? null;
  const prevServerUrl = ui.state?.serverUrl ?? null;
  const prevSelectedId = ui.selectedId;
  const prevDetailReprompt = Boolean(secrets.detail?.reprompt);
  const res = await rpc<{ ok: true; state: PopupStateSnapshot }>({ type: 'getState' });
  if (!res?.ok || !res.state) return;
  const next = res.state;

  let nextDetailReprompt = prevDetailReprompt;
  let openItemCheck: BgItemDetailResponse | null = null;
  let openItemMissing = false;
  if (
    prevScreen === 'unlocked' &&
    next.screen === 'unlocked' &&
    prevSelectedId &&
    prevSelectedId !== '__new__' &&
    next.items.some((x) => x.id === prevSelectedId) &&
    !prevDetailReprompt
  ) {
    openItemCheck = await rpc<BgItemDetailResponse>({ type: 'getItemDetail', itemId: prevSelectedId });
    if (openItemCheck?.ok) {
      nextDetailReprompt = openItemCheck.detail.reprompt;
    } else if (openItemCheck?.reason === 'locked') {
      wipeAllSecrets();
      ui.state = { ...next, screen: 'locked', items: [] };
      ui.loadSeq++;
      applyTheme(next.theme);
      render();
      return;
    } else if (openItemCheck?.reason === 'not_found') {
      openItemMissing = true;
    }
  }

  const guard = evaluateRefreshGuard(
    {
      screen: prevScreen,
      email: prevEmail,
      serverUrl: prevServerUrl,
      selectedId: prevSelectedId,
      detailReprompt: prevDetailReprompt,
    },
    next,
    nextDetailReprompt,
  );

  if (guard.wipe || openItemMissing) {
    if (
      guard.itemGainedReprompt &&
      !guard.accountChanged &&
      next.screen === 'unlocked' &&
      openItemCheck?.ok &&
      ui.selectedId === prevSelectedId
    ) {
      clearTimers();
      ui.pendingRefresh = false;
      ui.editPwVisible = false;
      wipeDashboardState(secrets);
      ui.selectedId = prevSelectedId;
      secrets.detail = openItemCheck.detail;
      secrets.repromptGranted = false;
      secrets.repromptOpen = true;
      ui.editRepromptNeeded = true;
      ui.state = next;
      ui.loadSeq++;
      applyTheme(next.theme);
      render();
      if (loadAux) void loadAuxiliaryData();
      return;
    }
    wipeAllSecrets();
  } else if (!guard.force && opts?.fromStateChanged && isDashboardEditingFocused()) {
    ui.pendingRefresh = true;
    return;
  }

  ui.pendingRefresh = false;
  ui.state = next;
  ui.loadSeq++;
  applyTheme(next.theme);
  if (next.screen === 'locked') {
    ui.authUsePin = Boolean(next.pinAvailable);
  }
  if (next.screen === 'unlocked' && next.sortMode) {
    ui.sort = next.sortMode;
  }
  render();
  if (loadAux && next.screen === 'unlocked') {
    void loadAuxiliaryData();
  }
}

async function loadDetail(itemId: string): Promise<void> {
  if (ui.totpTimer) {
    clearInterval(ui.totpTimer);
    ui.totpTimer = null;
  }
  if (ui.revealPwTimer) {
    clearTimeout(ui.revealPwTimer);
    ui.revealPwTimer = null;
  }
  ui.selectedId = itemId;
  secrets.detail = null;
  secrets.revealedPassword = null;
  secrets.revealedFields = {};
  secrets.totpCode = null;
  secrets.editOpen = false;
  secrets.editMasterPassword = '';
  ui.editPwVisible = false;
  ui.editRepromptNeeded = false;
  secrets.confirmDeleteId = null;
  secrets.repromptOpen = false;
  secrets.repromptGranted = false;
  secrets.repromptError = '';
  ui.error = '';
  render();

  const res = await rpc<BgItemDetailResponse>({ type: 'getItemDetail', itemId });
  if (ui.selectedId !== itemId) return;
  if (!res || !res.ok) {
    ui.error = res?.error || 'Could not load item details.';
    render();
    return;
  }
  secrets.detail = res.detail;
  secrets.repromptGranted = res.repromptGranted;
  if (res.detail.reprompt && !res.repromptGranted) {
    secrets.repromptOpen = true;
  }
  if (res.detail.hasTotp && (!res.detail.reprompt || res.repromptGranted)) {
    void loadTotp(itemId);
  }
  render();
}

async function loadTotp(itemId: string): Promise<void> {
  const res = await rpc<BgTotpResponse>({ type: 'getItemTotp', itemId });
  if (ui.selectedId !== itemId || !res?.ok) return;
  secrets.totpCode = res.code;
  secrets.totpPeriod = res.period;
  secrets.totpValidUntil = res.validUntil;
  if (ui.totpTimer) clearInterval(ui.totpTimer);
  ui.totpTimer = setInterval(() => {
    if (ui.selectedId !== itemId || ui.state?.screen !== 'unlocked') {
      if (ui.totpTimer) clearInterval(ui.totpTimer);
      ui.totpTimer = null;
      return;
    }
    const left = Math.max(0, Math.ceil((secrets.totpValidUntil - Date.now()) / 1000));
    const prog = document.getElementById('td-totp-prog') as HTMLProgressElement | null;
    const lbl = document.getElementById('td-totp-rem');
    if (prog) prog.value = left;
    if (lbl) lbl.textContent = `${left}s`;
    if (left <= 0) {
      void loadTotp(itemId);
    }
  }, 1000);
  render();
}

async function revealPassword(): Promise<void> {
  const d = secrets.detail;
  if (!d) return;
  if (secrets.revealedPassword !== null) {
    secrets.revealedPassword = null;
    if (ui.revealPwTimer) clearTimeout(ui.revealPwTimer);
    ui.revealPwTimer = null;
    render();
    return;
  }
  const res = await rpc<BgRevealSecretResponse>({
    type: 'revealItemSecret',
    itemId: d.id,
    target: { kind: 'password' },
  });
  if (!res?.ok) {
    if (res?.reason === 'reprompt_required') {
      secrets.repromptGranted = false;
      secrets.repromptOpen = true;
      secrets.repromptError = '';
      render();
      return;
    }
    showToast(res?.error || 'Could not reveal password');
    return;
  }
  secrets.revealedPassword = res.value;
  if (ui.revealPwTimer) clearTimeout(ui.revealPwTimer);
  ui.revealPwTimer = setTimeout(() => {
    secrets.revealedPassword = null;
    ui.revealPwTimer = null;
    render();
  }, 30_000);
  render();
}

async function openNewItem(kind: 'login' | 'note' | 'card' | 'identity'): Promise<void> {
  ui.selectedId = '__new__';
  secrets.detail = null;
  secrets.revealedPassword = null;
  secrets.totpCode = null;
  secrets.confirmDeleteId = null;
  secrets.editOpen = true;
  secrets.editKind = kind;
  secrets.editFormId = null;
  secrets.editRev = 0;
  secrets.editBase = null;
  secrets.editName = '';
  secrets.editUsername = '';
  secrets.editPassword = '';
  secrets.editMasterPassword = '';
  ui.editPwVisible = false;
  ui.editRepromptNeeded = false;
  secrets.editTotp = '';
  secrets.editUri = '';
  secrets.editNotes = '';
  secrets.editCardNumber = '';
  secrets.editCardCode = '';
  secrets.editCardHolder = '';
  secrets.editCardExpMonth = '';
  secrets.editCardExpYear = '';
  secrets.editIdentityEmail = '';
  secrets.editIdentityPhone = '';
  secrets.editIdentityFirst = '';
  secrets.editIdentityLast = '';
  secrets.editFolderId = defaultFolderForSection(ui.section, ui.folders);
  secrets.editFavorite = false;
  ui.error = '';

  if (kind === 'login') {
    const res = await rpc<BgOpenFormResponse>({ type: 'openForm', itemId: null });
    if (res?.ok) {
      secrets.editFormId = res.form;
      secrets.editRev = res.rev;
      secrets.editBase = res.revision;
    }
  }
  render();
}

async function openEditCurrent(): Promise<void> {
  const d = secrets.detail;
  if (!d) return;
  const item = ui.state?.items.find((x) => x.id === d.id);
  const kind: 'login' | 'note' | 'card' | 'identity' =
    item?.type === 2 ? 'note' : item?.type === 3 ? 'card' : item?.type === 4 ? 'identity' : 'login';
  secrets.editOpen = true;
  secrets.editKind = kind;
  secrets.editName = d.name;
  secrets.editUsername = d.username;
  secrets.editPassword = '';
  secrets.editMasterPassword = '';
  ui.editRepromptNeeded = Boolean(d.reprompt && !secrets.repromptGranted);
  secrets.editFormId = null;
  secrets.editRev = 0;
  secrets.editBase = null;
  secrets.editTotp = '';
  secrets.editUri = d.uris[0]?.uri ?? '';
  secrets.editNotes = d.notes;
  secrets.editCardNumber = '';
  secrets.editCardCode = '';
  secrets.editCardHolder = '';
  secrets.editCardExpMonth = '';
  secrets.editCardExpYear = '';
  secrets.editIdentityEmail = '';
  secrets.editIdentityPhone = '';
  secrets.editIdentityFirst = '';
  secrets.editIdentityLast = '';
  secrets.editFolderId = item?.folderId ? item.folderId : null;
  secrets.editFavorite = Boolean(d.favorite ?? item?.favorite);
  ui.error = '';

  if (kind === 'login') {
    const res = await rpc<BgOpenFormResponse>({ type: 'openForm', itemId: d.id });
    if (res?.ok) {
      secrets.editFormId = res.form;
      secrets.editRev = res.rev;
      secrets.editBase = res.revision;
      ui.editRepromptNeeded = false;
    } else if (res?.reason === 'reprompt_required') {
      ui.editRepromptNeeded = true;
    }
  }
  render();
}

async function saveEditor(): Promise<void> {
  if (ui.busy) return;
  const name = secrets.editName.trim();
  if (!name) {
    ui.error = 'Name is required.';
    render();
    return;
  }
  ui.busy = true;
  ui.error = '';
  render();

  try {
    const mp = secrets.editMasterPassword;
    secrets.editMasterPassword = '';
    if (secrets.editKind === 'login') {
      const isEdit = Boolean(secrets.detail && ui.selectedId !== '__new__');
      if (isEdit && secrets.detail && secrets.editFormId === null) {
        const opened = await rpc<BgOpenFormResponse>({
          type: 'openForm',
          itemId: secrets.detail.id,
          ...(mp ? { masterPassword: mp } : {}),
        });
        if (!opened?.ok) {
          if (opened?.reason === 'reprompt_required' || opened?.reason === 'wrong_password') {
            ui.editRepromptNeeded = true;
          }
          ui.error = opened?.error || 'Could not save login.';
          return;
        }
        secrets.editFormId = opened.form;
        secrets.editRev = opened.rev;
        secrets.editBase = opened.revision;
      }
      const prevItem =
        isEdit && secrets.detail ? ui.state?.items.find((x) => x.id === secrets.detail!.id) : undefined;
      const prevFolderId = prevItem?.folderId ? prevItem.folderId : null;
      const prevFavorite =
        isEdit && secrets.detail ? Boolean(secrets.detail.favorite ?? prevItem?.favorite) : false;
      const nextFolderId = secrets.editFolderId;
      const nextFavorite = secrets.editFavorite;
      const formId = secrets.editFormId ?? 'new';
      const changes: LoginChanges = {
        name,
        username: secrets.editUsername,
        notes: secrets.editNotes,
        ...(secrets.editUri.trim() ? { uris: [{ was: null, uri: secrets.editUri.trim() }] } : {}),
        ...(secrets.editPassword ? { password: secrets.editPassword } : {}),
        ...(secrets.editTotp.trim() ? { totp: secrets.editTotp.trim() } : {}),
      };
      const res = await rpc<SaveResult>({
        type: 'save',
        form: formId,
        rev: secrets.editRev,
        base: secrets.editBase,
        changes,
        ...(mp ? { masterPassword: mp } : {}),
      });
      if (res?.kind === 'notSaved' && (res.reason === 'reprompt_required' || res.reason === 'wrong_password')) {
        ui.editRepromptNeeded = true;
      }
      const outcome = await finalizeLoginSaveMeta(
        {
          isEdit,
          editItemId: isEdit && secrets.detail ? secrets.detail.id : null,
          prevFolderId,
          prevFavorite,
          nextFolderId,
          nextFavorite,
          saveRes: res,
        },
        (itemId, patch) =>
          rpc<BgVaultOpsResponse>({
            type: 'vaultSetCipherMeta',
            itemId,
            patch,
          }),
      );
      if (!outcome.saved) {
        ui.error = outcome.error ?? 'Could not save login.';
        return;
      }
      if (isEdit && secrets.detail && outcome.updatedFavorite !== null) {
        secrets.detail = { ...secrets.detail, favorite: outcome.updatedFavorite };
      }
      secrets.editOpen = false;
      secrets.editPassword = '';
      secrets.editMasterPassword = '';
      ui.editPwVisible = false;
      ui.editRepromptNeeded = false;
      secrets.editTotp = '';
      secrets.editFolderId = null;
      secrets.editFavorite = false;
      await refreshState(true);
      showToast(outcome.toast ?? 'Login saved');
      if (ui.selectedId === '__new__') ui.selectedId = null;
      return;
    }

    const isEdit = Boolean(secrets.detail && ui.selectedId !== '__new__');
    const metaFields = { folderId: secrets.editFolderId, favorite: secrets.editFavorite };
    const draft =
      secrets.editKind === 'note'
        ? { name, notes: secrets.editNotes, ...metaFields }
        : secrets.editKind === 'card'
          ? {
              name,
              notes: secrets.editNotes,
              ...metaFields,
              ...(secrets.editCardHolder.trim() ? { cardholderName: secrets.editCardHolder.trim() } : {}),
              ...(secrets.editCardNumber.trim() ? { number: secrets.editCardNumber.replace(/\s+/g, '') } : {}),
              ...(secrets.editCardExpMonth.trim() ? { expMonth: secrets.editCardExpMonth.trim() } : {}),
              ...(secrets.editCardExpYear.trim() ? { expYear: secrets.editCardExpYear.trim() } : {}),
              ...(secrets.editCardCode.trim() ? { code: secrets.editCardCode.trim() } : {}),
            }
          : {
              name,
              notes: secrets.editNotes,
              ...metaFields,
              ...(secrets.editIdentityFirst.trim() ? { firstName: secrets.editIdentityFirst.trim() } : {}),
              ...(secrets.editIdentityLast.trim() ? { lastName: secrets.editIdentityLast.trim() } : {}),
              ...(secrets.editIdentityEmail.trim() ? { email: secrets.editIdentityEmail.trim() } : {}),
              ...(secrets.editIdentityPhone.trim() ? { phone: secrets.editIdentityPhone.trim() } : {}),
            };
    if (isEdit && secrets.detail && mp) {
      const ver = await rpc<BgVerifyRepromptResponse>({
        type: 'verifyReprompt',
        itemId: secrets.detail.id,
        masterPassword: mp,
      });
      if (!ver?.ok) {
        ui.editRepromptNeeded = true;
        ui.error = ver?.error || 'That master password didn’t match.';
        return;
      }
      secrets.repromptGranted = true;
    }
    const res = await rpc<BgSaveItemsResponse>(
      isEdit && secrets.detail
        ? { type: 'vaultEditItem', itemId: secrets.detail.id, kind: secrets.editKind, draft }
        : { type: 'vaultCreateItem', kind: secrets.editKind, draft },
    );
    if (!res?.ok) {
      if (res?.code === 'reprompt_required') {
        ui.editRepromptNeeded = true;
      }
      ui.error = res?.error || 'Could not save item.';
      return;
    }
    if (isEdit && secrets.detail) {
      secrets.detail = { ...secrets.detail, favorite: secrets.editFavorite };
    }
    secrets.editOpen = false;
    secrets.editMasterPassword = '';
    ui.editRepromptNeeded = false;
    secrets.editCardNumber = '';
    secrets.editCardCode = '';
    secrets.editFolderId = null;
    secrets.editFavorite = false;
    await refreshState(true);
    showToast('Item saved');
    if (ui.selectedId === '__new__') ui.selectedId = null;
  } finally {
    ui.busy = false;
    render();
  }
}

async function updateItemMeta(
  itemId: string,
  folderId: string | null,
  favorite: boolean,
  okMsg: string,
  errMsg: string,
): Promise<void> {
  if (ui.busy) return;
  ui.busy = true;
  ui.error = '';
  render();
  try {
    const res = await rpc<BgVaultOpsResponse>({
      type: 'vaultSetCipherMeta',
      itemId,
      patch: { folderId, favorite },
    });
    if (!res?.ok) {
      if (res?.code === 'reprompt_required') {
        if (ui.selectedId !== itemId) {
          void loadDetail(itemId);
          return;
        }
        secrets.repromptGranted = false;
        secrets.repromptOpen = true;
        secrets.repromptError = '';
        render();
        return;
      }
      ui.error = res?.error || errMsg;
      return;
    }
    if (secrets.detail?.id === itemId) {
      secrets.detail = { ...secrets.detail, favorite };
    }
    await refreshState(true);
    showToast(okMsg);
  } finally {
    ui.busy = false;
    render();
  }
}

async function saveFolderRename(): Promise<void> {
  if (ui.busy || !ui.renamingFolderId) return;
  const folderId = ui.renamingFolderId;
  const name = ui.renamingFolderName.trim();
  if (!name) {
    showToast('Folder name is required');
    return;
  }
  ui.busy = true;
  render();
  try {
    const res = await rpc<BgVaultOpsResponse>({ type: 'vaultRenameFolder', folderId, name });
    if (!res?.ok) {
      showToast(res?.error || 'Could not rename folder');
      return;
    }
    ui.renamingFolderId = null;
    ui.renamingFolderName = '';
    await refreshState(true);
    showToast('Folder renamed');
  } finally {
    ui.busy = false;
    render();
  }
}

function renderFolderOptions(selectedFolderId: string | null): string {
  const known = selectedFolderId ? ui.folders.some((f) => f.id === selectedFolderId) : true;
  return [
    `<option value=""${selectedFolderId === null ? ' selected' : ''}>No folder</option>`,
    ...(!known && selectedFolderId
      ? [`<option value="${esc(selectedFolderId)}" selected>Current folder</option>`]
      : []),
    ...ui.folders.map(
      (f) => `<option value="${esc(f.id)}"${selectedFolderId === f.id ? ' selected' : ''}>${esc(f.name)}</option>`,
    ),
  ].join('');
}

async function trashItem(itemId: string): Promise<void> {
  const res = await rpc<BgVaultOpsResponse>({ type: 'vaultTrashCipher', itemId });
  if (!res?.ok) {
    ui.error = res?.error || 'Could not move item to Trash.';
    render();
    return;
  }
  secrets.confirmDeleteId = null;
  ui.selectedId = null;
  secrets.detail = null;
  await refreshState(true);
  showToast('Moved to Trash');
}

async function restoreTrashItem(itemId: string): Promise<void> {
  if (ui.busy) return;
  ui.busy = true;
  ui.error = '';
  render();
  let ok = false;
  try {
    const res = await rpc<BgVaultOpsResponse>({ type: 'vaultRestoreCipher', itemId });
    if (!res?.ok) {
      ui.error = res?.error || 'Could not restore item.';
      return;
    }
    ok = true;
    if (ui.confirmPurgeId === itemId) ui.confirmPurgeId = null;
  } finally {
    ui.busy = false;
    render();
  }
  if (ok) {
    await refreshState(true);
    showToast('Item restored');
  }
}

async function purgeTrashItem(itemId: string): Promise<void> {
  if (ui.busy) return;
  if (ui.confirmPurgeId !== itemId) return;
  const target = ui.trashedItems.find((it) => it.id === itemId);
  if (!target || target.locked) {
    ui.confirmPurgeId = null;
    render();
    return;
  }
  ui.busy = true;
  ui.error = '';
  render();
  let ok = false;
  try {
    const res = await rpc<BgVaultOpsResponse>({
      type: 'vaultPermanentDeleteCipher',
      itemId,
      confirmed: true,
    });
    if (!res?.ok) {
      ui.error = res?.error || 'Could not permanently delete item.';
      return;
    }
    ok = true;
  } finally {
    ui.confirmPurgeId = null;
    ui.busy = false;
    render();
  }
  if (ok) {
    await refreshState(true);
    showToast('Permanently deleted');
  }
}

function focusPurgeTrigger(itemId: string): void {
  const buttons = rootEl.querySelectorAll<HTMLButtonElement>('[data-act="askPurge"]');
  for (const b of buttons) {
    if (b.dataset.x === itemId) {
      b.focus();
      return;
    }
  }
}

function focusFolderDeleteTrigger(folderId: string): void {
  const buttons = rootEl.querySelectorAll<HTMLButtonElement>('[data-act="askDeleteFolder"]');
  for (const b of buttons) {
    if (b.dataset.x === folderId) {
      b.focus();
      return;
    }
  }
}

async function createFolderByName(rawName: string): Promise<boolean> {
  const name = rawName.trim();
  if (!name || ui.busy) return false;
  ui.busy = true;
  render();
  try {
    const res = await rpc<BgVaultOpsResponse>({ type: 'vaultCreateFolder', name });
    if (!res?.ok) {
      showToast(res?.error || 'Could not create folder');
      return false;
    }
    return true;
  } finally {
    ui.busy = false;
  }
}

async function deleteFolderConfirmed(folderId: string): Promise<void> {
  if (ui.busy || ui.confirmDeleteFolderId !== folderId) return;
  ui.busy = true;
  ui.error = '';
  render();
  let ok = false;
  try {
    const res = await rpc<BgVaultOpsResponse>({ type: 'vaultDeleteFolder', folderId, confirmed: true });
    if (!res?.ok) {
      showToast(res?.error || 'Could not delete folder');
      return;
    }
    ok = true;
  } finally {
    ui.confirmDeleteFolderId = null;
    ui.busy = false;
    render();
  }
  if (ok) {
    if (ui.section === `folder:${folderId}`) ui.section = 'all';
    if (ui.renamingFolderId === folderId) {
      ui.renamingFolderId = null;
      ui.renamingFolderName = '';
    }
    await refreshState(true);
    showToast('Folder deleted');
    (document.getElementById('td-new-folder') as HTMLInputElement | null)?.focus();
  }
}

function buildGeneratorOptions() {
  return ui.genMode === 'words'
    ? { kind: 'words' as const, words: ui.genWords, separator: '-', capitalize: ui.genCaps, includeNumber: ui.genNum }
    : {
        kind: 'random' as const,
        length: ui.genLen,
        lower: true,
        caps: ui.genCaps,
        num: ui.genNum,
        sym: ui.genSym,
        excludeAmbiguous: ui.genExcludeAmbig,
      };
}

function updateGeneratorPlateInPlace(): boolean {
  const outEl = rootEl.querySelector<HTMLElement>('.td-gen-plate .td-gen-out');
  if (!outEl) return false;
  outEl.innerHTML = secrets.genValue ? colorPw(secrets.genValue) : 'Press Generate to create a password';
  const acts = rootEl.querySelector<HTMLElement>('.td-gen-plate .td-gen-acts');
  if (acts) {
    const copyBtn = acts.querySelector<HTMLButtonElement>('[data-act="genCopy"]');
    if (secrets.genValue && !copyBtn) {
      acts.insertAdjacentHTML('beforeend', `<button type="button" class="td-btn quiet" data-act="genCopy">${ic('copy', 15)}Copy</button>`);
    } else if (!secrets.genValue && copyBtn) {
      copyBtn.remove();
    }
  }
  return true;
}

async function generateValue(): Promise<void> {
  const seq = ++ui.genSeq;
  const res = await rpc<{ ok: true; value: string } | { ok: false; error: string }>({
    type: 'generatePassword',
    options: buildGeneratorOptions(),
  });
  if (seq !== ui.genSeq || ui.state?.screen !== 'unlocked') return;
  if (res?.ok) {
    secrets.genValue = res.value;
    if (ui.section === 'generator' && updateGeneratorPlateInPlace()) return;
    render();
  }
}

function renderSidebar(st: PopupStateSnapshot): string {
  const ov = computeDashboardOverview(st.items, secrets.health, ui.authKinds);
  const folderCounts = computeFolderCounts(st.items);
  const navBtn = (id: DashboardSection, iconName: string, label: string, count?: number) =>
    `<button type="button" class="td-nav-btn" data-nav="${esc(id)}"${ui.section === id ? ' aria-current="page"' : ''}>
      ${ic(iconName, 16)}<span class="td-trunc">${esc(label)}</span>${count !== undefined ? `<span class="td-nav-cnt">${count}</span>` : ''}
    </button>`;

  const folderHtml =
    ui.folders.length > 0
      ? ui.folders
          .map((f) =>
            navBtn(
              `folder:${f.id}`,
              'folder',
              f.name,
              Object.prototype.hasOwnProperty.call(folderCounts, f.id) ? folderCounts[f.id]! : 0,
            ),
          )
          .join('')
      : '<p class="td-nav-label">No folders yet</p>';

  return `${ui.mobileNavOpen ? '<div class="td-nav-scrim" data-act="closeNav" aria-hidden="true"></div>' : ''}<aside class="td-sidebar${ui.mobileNavOpen ? ' open' : ''}" aria-label="Vault navigation">
    <div class="td-brand">
      ${keyTile('', '', { own: true, size: 30 })}
      <div class="td-brand-tx">
        <span class="td-brand-name">notchkey</span>
        <span class="td-acct-pill td-trunc">${esc(st.email || st.serverHost || '')}</span>
      </div>
    </div>
    <div class="td-nav-scroll">
      <div class="td-nav-group">
        ${navBtn('start', 'home', 'Start Page')}
        ${navBtn('all', 'list', 'All Items', ov.total)}
        ${navBtn('login', 'key', 'Logins', ov.logins)}
        ${navBtn('card', 'credit-card', 'Cards', ov.cards)}
        ${navBtn('identity', 'id', 'Identities', ov.identities)}
        ${navBtn('note', 'note', 'Notes', ov.notes)}
        ${navBtn('passkeys', 'fingerprint', 'Passkeys', ov.passkeys)}
        ${navBtn('fav', 'star', 'Favorites', ov.favs)}
        ${navBtn('trash', 'trash', 'Trash', ui.trashedItems.length)}
      </div>
      <div class="td-nav-group">
        <div class="td-nav-hd">
          <span class="td-nav-label">Folders</span>
          <button type="button" class="td-ib sm td-nav-add" data-act="sidebarFolderOpen" aria-label="Create folder" aria-expanded="${ui.sidebarFolderOpen}">${ic('plus', 14)}</button>
        </div>
        ${
          ui.sidebarFolderOpen
            ? `<div class="td-sidebar-fld-add">
                <input class="td-inp" id="td-sidebar-folder-inp" type="text" value="${esc(ui.sidebarFolderName)}" placeholder="Folder name" aria-label="New folder name">
                <button type="button" class="td-ib sm" data-act="sidebarFolderSave" aria-label="Save folder"${ui.busy ? ' disabled' : ''}>${ic('check', 14)}</button>
                <button type="button" class="td-ib sm" data-act="sidebarFolderCancel" aria-label="Cancel creating folder">${ic('x', 14)}</button>
              </div>`
            : ''
        }
        ${folderHtml}
      </div>
      <div class="td-nav-group">
        <div class="td-nav-label">Tools</div>
        ${navBtn('generator', 'dice', 'Generator')}
        ${navBtn('security', 'shield', 'Security Center', ov.weakCount + ov.reusedCount)}
        ${navBtn('import', 'file-import', 'Import / Export')}
      </div>
    </div>
    <div class="td-sidebar-foot">
      <button type="button" class="td-foot-btn" data-nav="settings"${ui.section === 'settings' ? ' aria-current="page"' : ''}>${ic('settings', 15)}Settings</button>
      <button type="button" class="td-foot-btn" data-act="lock">${ic('lock', 15)}Lock</button>
    </div>
  </aside>`;
}

function renderTopbar(st: PopupStateSnapshot): string {
  const isDark = document.documentElement.dataset.theme === 'dark';
  const showItemControls =
    ui.section !== 'trash' &&
    ui.section !== 'generator' &&
    ui.section !== 'security' &&
    ui.section !== 'import' &&
    ui.section !== 'settings';
  const searchPlaceholder = ui.section === 'trash' ? 'Search trash...' : 'Search vault...';
  const searchLabel = ui.section === 'trash' ? 'Search trash...' : 'Search vault';
  return `<header class="td-topbar">
    <button type="button" class="td-menu-btn" data-act="toggleNav" aria-label="Toggle navigation">${ic('menu', 18)}</button>
    <label class="td-search">
      ${ic('search', 16)}
      <input id="td-q" type="text" value="${esc(ui.query)}" placeholder="${searchPlaceholder}" aria-label="${searchLabel}" autocomplete="off" spellcheck="false">
      <button type="button" class="td-ib sm td-q-clear${ui.query ? '' : ' td-hidden'}" id="td-q-clear" data-act="clearSearch" aria-label="Clear search">${ic('x', 14)}</button>
      <span class="td-kbd${ui.query ? ' td-hidden' : ''}" id="td-q-kbd">/</span>
    </label>
    <div class="td-topbar-right">
      ${
        showItemControls
          ? `<div class="td-select-wrap">
              <select class="td-select" id="td-sort" aria-label="Sort items">
                <option value="used"${ui.sort === 'used' ? ' selected' : ''}>Most used</option>
                <option value="name"${ui.sort === 'name' ? ' selected' : ''}>Name A-Z</option>
                <option value="site"${ui.sort === 'site' ? ' selected' : ''}>Site</option>
                <option value="recent"${ui.sort === 'recent' ? ' selected' : ''}>Recent</option>
              </select>
              ${ic('chevron-down', 14)}
            </div>
            <div class="td-seg" role="group" aria-label="View mode">
              <button type="button" data-act="viewMode" data-x="grid" aria-pressed="${ui.viewMode === 'grid'}" aria-label="Grid view">${ic('layout-grid', 15)}</button>
              <button type="button" data-act="viewMode" data-x="list" aria-pressed="${ui.viewMode === 'list'}" aria-label="List view">${ic('list', 15)}</button>
            </div>`
          : ''
      }
      <button type="button" class="td-btn solid" data-act="newItem">${ic('plus', 15)}New Item</button>
      <button type="button" class="td-sync-pill" data-act="syncNow" title="Sync vault now">
        <span class="td-sync-dot"></span>
        <span>${esc(formatSyncLabel(st.syncedAt, st.offline, st.syncing))}</span>
      </button>
      <button type="button" class="td-ib" data-act="toggleTheme" aria-label="Switch theme">${ic(isDark ? 'sun' : 'moon', 17)}</button>
    </div>
  </header>`;
}

function renderOverviewStrip(st: PopupStateSnapshot): string {
  const ov = computeDashboardOverview(st.items, secrets.health, ui.authKinds);
  const scoreVal = ov.score !== null ? `${ov.score}%` : '--';
  const scoreCls = ov.score === null ? '' : ov.score >= 80 ? ' good' : ' bad';
  return `<div class="td-overview">
    <button type="button" class="td-stat-btn" data-nav="security" data-sec-filter="all">
      <span class="td-stat-meta"><span class="td-stat-val${scoreCls}">${esc(scoreVal)}</span><span class="td-stat-lbl">Vault Score</span></span>
      ${ic('chevron-right', 16)}
    </button>
    <button type="button" class="td-stat-btn" data-nav="security" data-sec-filter="weak">
      <span class="td-stat-meta"><span class="td-stat-val${ov.weakCount > 0 ? ' bad' : ''}">${ov.weakCount}</span><span class="td-stat-lbl">Weak passwords</span></span>
      ${ic('chevron-right', 16)}
    </button>
    <button type="button" class="td-stat-btn" data-nav="security" data-sec-filter="reused">
      <span class="td-stat-meta"><span class="td-stat-val${ov.reusedCount > 0 ? ' bad' : ''}">${ov.reusedCount}</span><span class="td-stat-lbl">Reused passwords</span></span>
      ${ic('chevron-right', 16)}
    </button>
    <button type="button" class="td-stat-btn" data-nav="passkeys">
      <span class="td-stat-meta"><span class="td-stat-val">${ov.passkeys}</span><span class="td-stat-lbl">Passkeys</span></span>
      ${ic('chevron-right', 16)}
    </button>
  </div>`;
}

function renderItemCard(it: VaultItemSummary): string {
  const launch = safeLaunchUrl(it.host);
  const selected = ui.selectedId === it.id;
  const canFav = !it.organisation && !it.shared;
  const isFav = Boolean(it.favorite);
  const favHtml = canFav
    ? `<button type="button" class="td-ib sm td-fav-btn" data-act="cardToggleFav" data-x="${esc(it.id)}" aria-pressed="${isFav}" aria-label="${isFav ? `Remove ${esc(it.name)} from favorites` : `Add ${esc(it.name)} to favorites`}">${ic('star', 14)}</button>`
    : isFav
      ? `<span class="td-fav-ind" role="img" aria-label="Favorite">${ic('star', 13)}</span>`
      : '';
  const tags = [
    it.hasTotp ? '<span class="td-pill good">2FA</span>' : '',
    ui.authKinds[it.id] === 'passkey' ? '<span class="td-pill">Passkey</span>' : '',
    it.shared && it.organisation ? `<span class="td-pill">${esc(it.organisation)}</span>` : '',
  ].join('');
  return `<article class="td-card${selected ? ' selected' : ''}">
    <div class="td-card-head hue ${hueClass(it.host)}" data-open="${esc(it.id)}">
      ${itemTile(it, 30)}
      <span class="td-card-dom td-trunc">${esc(it.host || labelForItemType(it.type))}</span>
      ${favHtml}
      ${launch ? `<a class="td-ib sm" href="${esc(launch)}" target="_blank" rel="noopener noreferrer" aria-label="Launch ${esc(it.name)}">${ic('external-link', 14)}</a>` : ''}
    </div>
    <div class="td-card-body" data-open="${esc(it.id)}">
      <div class="td-card-title td-trunc">${esc(it.name)}</div>
      <div class="td-card-user">${esc(it.username || labelForItemType(it.type))}</div>
      ${tags ? `<div class="td-card-tags">${tags}</div>` : ''}
    </div>
    <div class="td-card-acts">
      ${it.username ? `<button type="button" class="td-btn sm" data-act="copyUser" data-x="${esc(it.id)}">User</button>` : ''}
      ${it.type === 1 && it.viewPassword !== false && !it.noPassword ? `<button type="button" class="td-btn sm" data-act="copyPass" data-x="${esc(it.id)}">Pass</button>` : ''}
      ${it.hasTotp ? `<button type="button" class="td-btn sm" data-act="copyTotp" data-x="${esc(it.id)}" aria-label="Copy 2FA code for ${esc(it.name)}">2FA</button>` : ''}
      <button type="button" class="td-btn sm" data-open="${esc(it.id)}">Open</button>
    </div>
  </article>`;
}

function renderItemRow(it: VaultItemSummary): string {
  const launch = safeLaunchUrl(it.host);
  const selected = ui.selectedId === it.id;
  const canFav = !it.organisation && !it.shared;
  const isFav = Boolean(it.favorite);
  const favHtml = canFav
    ? `<button type="button" class="td-ib sm td-fav-btn" data-act="cardToggleFav" data-x="${esc(it.id)}" aria-pressed="${isFav}" aria-label="${isFav ? `Remove ${esc(it.name)} from favorites` : `Add ${esc(it.name)} to favorites`}">${ic('star', 14)}</button>`
    : isFav
      ? `<span class="td-fav-ind" role="img" aria-label="Favorite">${ic('star', 13)}</span>`
      : '';
  return `<div class="td-list-row${selected ? ' selected' : ''}" data-open="${esc(it.id)}">
    <div class="td-list-main">
      ${itemTile(it, 28)}
      <span class="td-list-title td-trunc">${esc(it.name)}</span>
    </div>
    <span class="td-list-user td-trunc"${it.username ? ` title="${esc(it.username)}"` : ''}>${esc(it.username || '')}</span>
    <div class="td-list-meta">
      <span class="td-pill">${esc(labelForItemType(it.type))}</span>
      ${it.hasTotp ? '<span class="td-pill good">2FA</span>' : ''}
      ${ui.authKinds[it.id] === 'passkey' ? '<span class="td-pill">Passkey</span>' : ''}
    </div>
    <div class="td-list-acts">
      ${favHtml}
      ${it.hasTotp ? `<button type="button" class="td-ib sm" data-act="copyTotp" data-x="${esc(it.id)}" aria-label="Copy 2FA code for ${esc(it.name)}">${ic('clock', 14)}</button>` : ''}
      ${launch ? `<a class="td-ib sm" href="${esc(launch)}" target="_blank" rel="noopener noreferrer" aria-label="Launch ${esc(it.name)}">${ic('external-link', 14)}</a>` : ''}
      ${it.username ? `<button type="button" class="td-ib sm" data-act="copyUser" data-x="${esc(it.id)}" aria-label="Copy username">${ic('user', 14)}</button>` : ''}
      ${it.type === 1 && it.viewPassword !== false && !it.noPassword ? `<button type="button" class="td-ib sm" data-act="copyPass" data-x="${esc(it.id)}" aria-label="Copy password">${ic('copy', 14)}</button>` : ''}
    </div>
  </div>`;
}

function getFilteredWorkspaceItems(st: PopupStateSnapshot): VaultItemSummary[] {
  return filterDashboardItems(st.items, {
    section: ui.section,
    query: ui.query,
    sort: ui.sort,
    authKinds: ui.authKinds,
    usageById: st.usageById,
    recentIds: st.recentIds,
  });
}

function computeCurrentWindow(
  items: readonly VaultItemSummary[],
  bodyEl?: HTMLElement | null,
  scrollTopOverride?: number,
): WindowSlice {
  const virtualEl = bodyEl?.querySelector<HTMLElement>('[data-virtual]') ?? null;
  const bodyRect = bodyEl?.getBoundingClientRect();
  const rawScrollTop = scrollTopOverride ?? (bodyEl?.scrollTop ?? 0);
  const virtualOffset =
    rawScrollTop > 0 && bodyEl && virtualEl && bodyRect
      ? Math.max(0, virtualEl.getBoundingClientRect().top - bodyRect.top + rawScrollTop)
      : 0;
  const scrollTop = Math.max(0, rawScrollTop - virtualOffset);
  const viewportHeight = bodyEl?.clientHeight || (typeof window !== 'undefined' ? window.innerHeight : 800);
  const gridEl = bodyEl?.querySelector<HTMLElement>('.td-grid') ?? null;
  const bodyWidth = bodyEl ? Math.min(1180, Math.max(0, bodyEl.clientWidth - 56)) : 0;
  const containerWidth =
    gridEl?.clientWidth ||
    bodyWidth ||
    (typeof window !== 'undefined' ? Math.max(0, window.innerWidth - 320) : 900);
  return computeWindowSlice({
    total: items.length,
    viewMode: ui.viewMode,
    scrollTop,
    viewportHeight,
    containerWidth,
  });
}

function renderItemsSliceInner(items: readonly VaultItemSummary[], slice: WindowSlice): string {
  const visible = slice.windowed ? items.slice(slice.startIndex, slice.endIndex) : items;
  if (ui.viewMode === 'grid') {
    const cards = visible.map(renderItemCard).join('');
    if (!slice.windowed) return cards;
    return `<div class="td-vspacer" data-spacer="top" aria-hidden="true"></div><div class="td-grid">${cards}</div><div class="td-vspacer" data-spacer="bottom" aria-hidden="true"></div>`;
  }
  const rows = visible.map(renderItemRow).join('');
  if (!slice.windowed) return rows;
  return `<div class="td-vspacer" data-spacer="top" aria-hidden="true"></div>${rows}<div class="td-vspacer" data-spacer="bottom" aria-hidden="true"></div>`;
}

function syncWindowSpacers(slice?: WindowSlice): void {
  const st = ui.state;
  if (!st || st.screen !== 'unlocked') {
    ui.lastWindow = null;
    return;
  }
  const bodyEl = rootEl.querySelector<HTMLElement>('.td-body');
  const virtualEl = bodyEl?.querySelector<HTMLElement>('[data-virtual]') ?? null;
  if (!bodyEl || !virtualEl) {
    ui.lastWindow = null;
    return;
  }
  const items = getFilteredWorkspaceItems(st);
  const s = slice ?? computeCurrentWindow(items, bodyEl);
  const top = virtualEl.querySelector<HTMLElement>('[data-spacer="top"]');
  const bottom = virtualEl.querySelector<HTMLElement>('[data-spacer="bottom"]');
  if (top) top.style.height = `${s.topHeight}px`;
  if (bottom) bottom.style.height = `${s.bottomHeight}px`;
  ui.lastWindow = {
    total: items.length,
    mode: ui.viewMode,
    start: s.startIndex,
    end: s.endIndex,
    cols: s.columns,
  };
}

function updateVirtualSlice(): void {
  const st = ui.state;
  if (!st || st.screen !== 'unlocked') return;
  const bodyEl = rootEl.querySelector<HTMLElement>('.td-body');
  const virtualEl = bodyEl?.querySelector<HTMLElement>('[data-virtual]') ?? null;
  if (!bodyEl || !virtualEl) return;
  const items = getFilteredWorkspaceItems(st);
  const slice = computeCurrentWindow(items, bodyEl);
  const prev = ui.lastWindow;
  if (
    prev &&
    prev.total === items.length &&
    prev.mode === ui.viewMode &&
    prev.start === slice.startIndex &&
    prev.end === slice.endIndex &&
    prev.cols === slice.columns
  ) {
    return;
  }
  virtualEl.innerHTML = renderItemsSliceInner(items, slice);
  syncWindowSpacers(slice);
}

function bindBodyScroll(): void {
  const bodyEl = rootEl.querySelector<HTMLElement>('.td-body');
  if (!bodyEl) return;
  bodyEl.addEventListener(
    'scroll',
    () => {
      if (!bodyEl.querySelector('[data-virtual]')) return;
      if (ui.scrollRaf) return;
      if (typeof requestAnimationFrame === 'function') {
        ui.scrollRaf = requestAnimationFrame(() => {
          ui.scrollRaf = 0;
          updateVirtualSlice();
        });
      } else {
        updateVirtualSlice();
      }
    },
    { passive: true },
  );
}

function renderItemWorkspace(st: PopupStateSnapshot, scrollTop?: number): string {
  const items = getFilteredWorkspaceItems(st);
  const bodyEl = rootEl.querySelector<HTMLElement>('.td-body');
  const slice = computeCurrentWindow(items, bodyEl, scrollTop);

  const heading =
    ui.section === 'start'
      ? 'Start Page'
      : ui.section === 'all'
        ? 'All Items'
        : ui.section === 'login'
          ? 'Logins'
          : ui.section === 'card'
            ? 'Cards'
            : ui.section === 'identity'
              ? 'Identities'
              : ui.section === 'note'
                ? 'Notes'
                : ui.section === 'fav'
                  ? 'Favorites'
                  : ui.section.startsWith('folder:')
                    ? ui.folders.find((f) => `folder:${f.id}` === ui.section)?.name || 'Folder'
                    : 'Items';

  const body =
    items.length === 0
      ? `<div class="td-empty"><h2>No items match</h2><p>Try a different search or create a new item.</p><button type="button" class="td-btn solid" data-act="newItem">${ic('plus', 15)}New Item</button></div>`
      : ui.viewMode === 'grid'
        ? slice.windowed
          ? `<div class="td-vwrap" data-virtual="grid">${renderItemsSliceInner(items, slice)}</div>`
          : `<div class="td-grid">${renderItemsSliceInner(items, slice)}</div>`
        : slice.windowed
          ? `<div class="td-list" data-virtual="list">${renderItemsSliceInner(items, slice)}</div>`
          : `<div class="td-list">${renderItemsSliceInner(items, slice)}</div>`;

  return `<div class="td-container">
    <div class="td-page-hd">
      <div><h1>${esc(heading)}</h1><p>${items.length} item${items.length === 1 ? '' : 's'}</p></div>
    </div>
    ${ui.section === 'start' ? renderOverviewStrip(st) : ''}
    ${body}
  </div>`;
}

function renderTrashView(): string {
  const items = filterTrashedItems(ui.trashedItems, ui.query);
  const hasQuery = ui.query.trim().length > 0;
  const countLabel = hasQuery
    ? `${items.length} of ${ui.trashedItems.length} deleted item${ui.trashedItems.length === 1 ? '' : 's'}`
    : `${ui.trashedItems.length} deleted item${ui.trashedItems.length === 1 ? '' : 's'}`;
  const body =
    ui.trashedItems.length === 0
      ? `<div class="td-empty">${ic('trash', 24)}<h2>Trash is empty</h2><p>Deleted items stay here for 30 days before Vaultwarden removes them.</p></div>`
      : items.length === 0
        ? `<div class="td-empty"><h2>No trashed items match</h2><p>Try a different search query.</p></div>`
        : `<section class="td-panel">${items
            .map((it) => {
              const parts = [it.username || labelForItemType(it.type)];
              if (it.username) parts.push(labelForItemType(it.type));
              if (it.shared && it.organisation) parts.push(it.organisation);
              parts.push(`Deleted ${formatDeletedDate(it.deletedDate)}`);
              const meta = parts.join(' · ');
              const canPurge = !it.locked;
              return `<div class="td-opt">
                <div class="td-list-main">
                  ${itemTile(it, 30)}
                  <span class="td-opt-tx">
                    <b class="td-trunc">${esc(it.name)}</b>
                    <small class="td-trunc">${esc(meta)}</small>
                  </span>
                </div>
                <div class="td-list-acts">
                  ${
                    canPurge && ui.confirmPurgeId === it.id
                      ? `<button type="button" class="td-btn danger-solid sm" data-act="confirmPurge" data-x="${esc(it.id)}" aria-label="Confirm permanent delete of ${esc(it.name)}"${ui.busy ? ' disabled' : ''}>Confirm delete</button>
                         <button type="button" class="td-btn quiet sm" data-act="cancelPurge" aria-label="Cancel deleting ${esc(it.name)}"${ui.busy ? ' disabled' : ''}>Cancel</button>`
                      : `<button type="button" class="td-btn quiet sm" data-act="restoreTrash" data-x="${esc(it.id)}" aria-label="Restore ${esc(it.name)}"${ui.busy ? ' disabled' : ''}>Restore</button>
                         ${
                           canPurge
                             ? `<button type="button" class="td-btn danger sm" data-act="askPurge" data-x="${esc(it.id)}" aria-label="Delete ${esc(it.name)} permanently"${ui.busy ? ' disabled' : ''}>Delete permanently</button>`
                             : ''
                         }`
                  }
                </div>
              </div>`;
            })
            .join('')}</section>`;

  return `<div class="td-container">
    <div class="td-page-hd">
      <div><h1>Trash</h1><p>${esc(countLabel)}</p></div>
    </div>
    <div class="td-notice">
      ${ic('alert-triangle', 16)}
      <div><b>Trash retention</b>Items in Trash are removed by Vaultwarden after 30 days. Permanent deletion cannot be undone.</div>
    </div>
    ${ui.error ? `<div class="td-notice bad" role="alert">${ic('alert-triangle', 16)}<div>${esc(ui.error)}</div></div>` : ''}
    ${body}
  </div>`;
}

function renderPasskeyPromptBanner(): string {
  const prompt = secrets.passkeyPrompt;
  if (!prompt) return '';
  return `<section class="td-panel wide" role="region" aria-label="${prompt.op === 'create' ? 'Save passkey request' : 'Sign in with passkey request'}" aria-live="polite">
        <h2>${ic('fingerprint', 18)}${prompt.op === 'create' ? 'Pending request: Save passkey' : 'Pending request: Sign in with passkey'}</h2>
        <p class="td-sub">RP ID: <span class="td-mono">${esc(prompt.rpId)}</span> &middot; Origin: <span class="td-mono">${esc(prompt.origin)}</span></p>
        ${prompt.userName ? `<p class="td-sub">Account: ${esc(prompt.userName)}</p>` : ''}
        ${
          prompt.op === 'get' && prompt.candidates && prompt.candidates.length > 0
            ? `<div class="td-form-grid" role="radiogroup" aria-label="Matching passkeys">${prompt.candidates
                .map(
                  (c) => `<label class="td-opt">
                    <span class="td-opt-tx"><b>${esc(c.name)}</b><small>${esc(c.summary.userName || c.summary.rpId)}</small></span>
                    <input type="radio" name="td-pk-cand" value="${esc(c.summary.credentialId)}"${ui.passkeySelectedCredId === c.summary.credentialId ? ' checked' : ''}>
                  </label>`,
                )
                .join('')}</div>`
            : ''
        }
        <div class="td-gen-acts">
          <button type="button" class="td-btn solid" data-act="resolvePk" data-x="approve"${prompt.op === 'get' && !ui.passkeySelectedCredId ? ' disabled' : ''}>${prompt.op === 'create' ? 'Save passkey' : 'Use passkey'}</button>
          <button type="button" class="td-btn quiet" data-act="resolvePk" data-x="native">Use device passkey</button>
          <button type="button" class="td-btn bare" data-act="resolvePk" data-x="cancel">Cancel</button>
        </div>
      </section>`;
}

function renderPasskeysView(st: PopupStateSnapshot): string {
  const passkeyItems = st.items.filter((it) => ui.authKinds[it.id] === 'passkey');
  const promptHtml = renderPasskeyPromptBanner();

  return `<div class="td-container">
    <div class="td-page-hd"><div><h1>Passkeys</h1><p>Opt-in WebAuthn ES256 passkeys with instant device fallback.</p></div></div>
    <div class="td-panel-grid">
      ${promptHtml}
      <section class="td-panel">
        <h2>${ic('settings', 18)}Passkey settings</h2>
        <label class="td-opt">
          <span class="td-opt-tx"><b>Enable WebAuthn passkeys</b><small>Off by default. Falls back instantly when locked or declined.</small></span>
          <input type="checkbox" class="td-switch" id="td-pk-enabled"${ui.passkeyEnabled ? ' checked' : ''}>
        </label>
        <div class="td-fld">
          <label for="td-pk-ex">Excluded sites</label>
          <div class="td-inp-row">
            <input class="td-inp" id="td-pk-ex" type="text" value="${esc(ui.passkeyExcludeInput)}" placeholder="example.com">
            <button type="button" class="td-btn quiet" data-act="pkExcludeAdd">Exclude</button>
          </div>
        </div>
        ${ui.passkeyExcluded
          .map(
            (site) => `<div class="td-opt"><span class="td-opt-tx"><b>${esc(site)}</b></span><button type="button" class="td-btn bare sm" data-act="pkExcludeRemove" data-x="${esc(site)}">Remove</button></div>`,
          )
          .join('')}
      </section>
      <section class="td-panel">
        <h2>${ic('fingerprint', 18)}Saved passkeys (${passkeyItems.length})</h2>
        ${
          passkeyItems.length === 0
            ? '<p class="td-sub">No passkey logins found in this vault yet.</p>'
            : passkeyItems
                .map(
                  (it) => `<div class="td-opt"><span class="td-opt-tx"><b>${esc(it.name)}</b><small>${esc(it.username || it.host)}</small></span><button type="button" class="td-btn quiet sm" data-open="${esc(it.id)}">Open</button></div>`,
                )
                .join('')
        }
      </section>
    </div>
  </div>`;
}

function renderGeneratorView(): string {
  return `<div class="td-container">
    <div class="td-page-hd"><div><h1>Generator</h1><p>Generated locally in background memory.</p></div></div>
    <div class="td-panel">
      <div class="td-gen-plate hue own">
        <div class="td-gen-out td-mono">${secrets.genValue ? colorPw(secrets.genValue) : 'Press Generate to create a password'}</div>
        <div class="td-gen-acts">
          <button type="button" class="td-btn solid" data-act="genRun">Generate</button>
          ${secrets.genValue ? `<button type="button" class="td-btn quiet" data-act="genCopy">${ic('copy', 15)}Copy</button>` : ''}
        </div>
      </div>
      <div class="td-seg" role="group" aria-label="Generator mode">
        <button type="button" data-act="genMode" data-x="random" aria-pressed="${ui.genMode === 'random'}">Random</button>
        <button type="button" data-act="genMode" data-x="words" aria-pressed="${ui.genMode === 'words'}">Words</button>
      </div>
      ${
        ui.genMode === 'random'
          ? `<div class="td-fld"><label for="td-gen-len">Length: ${ui.genLen}</label><input id="td-gen-len" class="td-range" type="range" min="8" max="64" value="${ui.genLen}"></div>`
          : `<div class="td-fld"><label for="td-gen-words">Words: ${ui.genWords}</label><input id="td-gen-words" class="td-range" type="range" min="3" max="8" value="${ui.genWords}"></div>`
      }
      <label class="td-opt"><span class="td-opt-tx"><b>Uppercase letters</b></span><input type="checkbox" class="td-switch" id="td-gen-caps"${ui.genCaps ? ' checked' : ''}></label>
      <label class="td-opt"><span class="td-opt-tx"><b>Numbers</b></span><input type="checkbox" class="td-switch" id="td-gen-num"${ui.genNum ? ' checked' : ''}></label>
      ${ui.genMode === 'random' ? `<label class="td-opt"><span class="td-opt-tx"><b>Symbols</b></span><input type="checkbox" class="td-switch" id="td-gen-sym"${ui.genSym ? ' checked' : ''}></label>` : ''}
    </div>
  </div>`;
}

function renderSecurityView(st: PopupStateSnapshot): string {
  const byId = new Map(st.items.map((x) => [x.id, x]));
  const allFindings = secrets.health?.findings ?? [];
  const counts = computeHealthFilterCounts(allFindings);
  const findings = filterHealthFindings(allFindings, ui.securityFilter);
  const filterDefs: Array<{ key: SecurityFilter; label: string }> = [
    { key: 'all', label: 'All' },
    { key: 'weak', label: 'Weak' },
    { key: 'reused', label: 'Reused' },
    { key: 'old', label: 'Old' },
    { key: 'noTotp', label: 'No 2FA' },
  ];
  return `<div class="td-container">
    <div class="td-page-hd">
      <div><h1>Security Center</h1><p>Local password audit with optional opt-in breach lookup.</p></div>
      <button type="button" class="td-btn solid" data-act="runHealth"${ui.healthBusy ? ' disabled' : ''}>Run audit</button>
    </div>
    ${renderOverviewStrip(st)}
    <div class="td-panel-grid">
      <section class="td-panel">
        <h2>${ic('shield', 18)}Findings (${findings.length})</h2>
        <div class="td-filter-pills" role="group" aria-label="Filter security findings">
          ${filterDefs
            .map(
              (d) => `<button type="button" class="td-filter-pill" data-act="secFilter" data-x="${d.key}" aria-pressed="${ui.securityFilter === d.key}"><span>${d.label}</span><span class="td-pill-cnt">${counts[d.key]}</span></button>`,
            )
            .join('')}
        </div>
        ${
          findings.length === 0
            ? `<p class="td-sub">${allFindings.length === 0 ? 'No issues flagged by the local audit.' : 'No findings match this filter.'}</p>`
            : findings
                .slice(0, 40)
                .map((f) => {
                  const item = byId.get(f.id);
                  if (!item) return '';
                  const badges = [
                    f.weakReasons.length > 0 ? '<span class="td-pill bad">Weak</span>' : '',
                    f.reused ? '<span class="td-pill bad">Reused</span>' : '',
                    f.old ? '<span class="td-pill warn">Old</span>' : '',
                    f.noTotp ? '<span class="td-pill">No 2FA</span>' : '',
                  ].join('');
                  return `<div class="td-opt"><span class="td-opt-tx"><b>${esc(item.name)}</b><small>${esc(item.username || item.host)}</small></span><div class="td-list-meta">${badges}<button type="button" class="td-btn quiet sm" data-open="${esc(item.id)}">Open</button></div></div>`;
                })
                .join('')
        }
      </section>
      <section class="td-panel">
        <h2>${ic('alert-triangle', 18)}Breach check (opt-in)</h2>
        <p class="td-sub">Sends only 5-character SHA-1 prefixes to Have I Been Pwned. Off unless checked.</p>
        <label class="td-opt">
          <span class="td-opt-tx"><b>Allow prefix-only HIBP network check</b></span>
          <input type="checkbox" class="td-switch" id="td-hibp-opt"${ui.hibpOptIn ? ' checked' : ''}>
        </label>
        <button type="button" class="td-btn quiet" data-act="runHibp"${ui.hibpOptIn && !ui.healthBusy ? '' : ' disabled'}>Check breaches</button>
        ${
          ui.hibpResult
            ? `<div class="td-notice${ui.hibpResult.breachedItemIds.length > 0 ? ' bad' : ''}"><div><b>Checked ${ui.hibpResult.checkedCount} logins</b>${ui.hibpResult.breachedItemIds.length} found in known breaches.</div></div>`
            : ''
        }
      </section>
    </div>
  </div>`;
}

function renderImportExportView(): string {
  return `<div class="td-container">
    <div class="td-page-hd"><div><h1>Import / Export</h1><p>Encrypted JSON backups and CSV/JSON import with preview.</p></div></div>
    <div class="td-panel-grid">
      <section class="td-panel">
        <h2>${ic('download', 18)}Export vault</h2>
        <div class="td-seg" role="group" aria-label="Export format">
          <button type="button" data-act="exportMode" data-x="json-enc" aria-pressed="${ui.exportMode === 'json-enc'}">Encrypted JSON</button>
          <button type="button" data-act="exportMode" data-x="csv" aria-pressed="${ui.exportMode === 'csv'}">Plaintext CSV</button>
        </div>
        ${
          ui.exportMode === 'json-enc'
            ? `<div class="td-fld"><label for="td-exp-pw">Backup password</label><input class="td-inp" id="td-exp-pw" type="password" value="${esc(secrets.exportPassword)}" autocomplete="new-password"></div>`
            : `<div class="td-notice bad"><div><b>Unencrypted CSV</b>Anyone with this file can read all passwords.</div></div>
               <label class="td-opt"><span class="td-opt-tx"><b>I understand this export is plaintext</b></span><input type="checkbox" class="td-switch" id="td-csv-ack"${ui.csvAck ? ' checked' : ''}></label>`
        }
        ${ui.exportRepromptOpen ? `<div class="td-fld"><label for="td-exp-mp">Master password (required for protected items)</label><input class="td-inp" id="td-exp-mp" type="password" value="${esc(secrets.exportMasterPassword)}" autocomplete="current-password"></div>` : ''}
        <button type="button" class="td-btn solid" data-act="runExport">Download export</button>
      </section>
      <section class="td-panel">
        <h2>${ic('upload', 18)}Import items</h2>
        <div class="td-fld">
          <label for="td-imp-fmt">Format</label>
          <select class="td-select" id="td-imp-fmt">
            <option value="bitwarden-json"${ui.importFormat === 'bitwarden-json' ? ' selected' : ''}>Bitwarden JSON</option>
            <option value="bitwarden-csv"${ui.importFormat === 'bitwarden-csv' ? ' selected' : ''}>Bitwarden CSV</option>
            <option value="chrome-csv"${ui.importFormat === 'chrome-csv' ? ' selected' : ''}>Chrome CSV</option>
            <option value="lastpass-csv"${ui.importFormat === 'lastpass-csv' ? ' selected' : ''}>LastPass CSV</option>
            <option value="1password-csv"${ui.importFormat === '1password-csv' ? ' selected' : ''}>1Password CSV</option>
          </select>
        </div>
        <div class="td-fld">
          <label for="td-imp-raw">Paste file content</label>
          <textarea class="td-textarea" id="td-imp-raw" placeholder="Paste JSON or CSV here...">${esc(secrets.importRaw)}</textarea>
        </div>
        <div class="td-gen-acts">
          <button type="button" class="td-btn quiet" data-act="importPreview">Preview import</button>
          ${ui.importPreview ? '<button type="button" class="td-btn solid" data-act="importCommit">Commit import</button>' : ''}
        </div>
        ${ui.importMsg ? `<p class="td-sub">${esc(ui.importMsg)}</p>` : ''}
      </section>
    </div>
  </div>`;
}

function renderSettingsView(st: PopupStateSnapshot): string {
  const inlineOn = Boolean(ui.inlineState?.enabled);
  const openMode: InlineOpenMode = ui.inlineState?.openMode === 'icon' ? 'icon' : 'auto';
  return `<div class="td-container">
    <div class="td-page-hd"><div><h1>Settings</h1><p>Preferences for this browser profile.</p></div></div>
    <div class="td-panel-grid">
      <section class="td-panel">
        <h2>${ic('settings', 18)}General &amp; Security</h2>
        <div class="td-opt">
          <span class="td-opt-tx"><b>Theme</b><small>Applies to popup and dashboard</small></span>
          <select class="td-select" id="td-set-theme">
            <option value="light"${st.theme !== 'dark' ? ' selected' : ''}>Light</option>
            <option value="dark"${st.theme === 'dark' ? ' selected' : ''}>Dark</option>
          </select>
        </div>
        <div class="td-opt">
          <span class="td-opt-tx"><b>Auto-lock</b><small>Lock vault after inactivity window</small></span>
          <select class="td-select" id="td-set-lock">
            <option value="browser"${st.stayDuration === 'browser' ? ' selected' : ''}>Browser close</option>
            <option value="15m"${st.stayDuration === '15m' ? ' selected' : ''}>15 minutes</option>
            <option value="1h"${st.stayDuration === '1h' ? ' selected' : ''}>1 hour</option>
            <option value="4h"${st.stayDuration === '4h' ? ' selected' : ''}>4 hours</option>
            <option value="12h"${st.stayDuration === '12h' ? ' selected' : ''}>12 hours</option>
            <option value="24h"${st.stayDuration === '24h' ? ' selected' : ''}>24 hours</option>
            <option value="7d"${st.stayDuration === '7d' ? ' selected' : ''}>7 days</option>
          </select>
        </div>
        <label class="td-opt">
          <span class="td-opt-tx"><b>Inline autofill</b><small>Show suggestions inside login forms</small></span>
          <input type="checkbox" class="td-switch" id="td-set-inline"${inlineOn ? ' checked' : ''}>
        </label>
        ${
          inlineOn
            ? `<div class="td-opt">
                <span class="td-opt-tx"><b>Inline menu trigger</b></span>
                <select class="td-select" id="td-set-inline-mode">
                  <option value="auto"${openMode === 'auto' ? ' selected' : ''}>Click or Tab</option>
                  <option value="icon"${openMode === 'icon' ? ' selected' : ''}>Icon click only</option>
                </select>
              </div>`
            : ''
        }
      </section>
      <section class="td-panel">
        <h2>${ic('folder', 18)}Folders</h2>
        <div class="td-inp-row">
          <input class="td-inp" id="td-new-folder" type="text" value="${esc(ui.newFolderName)}" placeholder="New folder name">
          <button type="button" class="td-btn quiet" data-act="createFolder">Add</button>
        </div>
        ${ui.folders
          .map((f) =>
            ui.renamingFolderId === f.id
              ? `<div class="td-opt">
                  <div class="td-inp-row td-opt-tx">
                    <input class="td-inp" id="td-rename-folder" type="text" value="${esc(ui.renamingFolderName)}" placeholder="Folder name" aria-label="Rename folder">
                    <button type="button" class="td-btn solid" data-act="renameFolderSave"${ui.busy ? ' disabled' : ''}>Save</button>
                    <button type="button" class="td-btn quiet" data-act="renameFolderCancel">Cancel</button>
                  </div>
                </div>`
              : `<div class="td-opt">
                  <span class="td-opt-tx"><b>${esc(f.name)}</b></span>
                  <div class="td-gen-acts">
                    ${
                      ui.confirmDeleteFolderId === f.id
                        ? `<span class="td-gen-acts" role="alert">
                            <span class="sr-only">Delete folder ${esc(f.name)}?</span>
                            <button type="button" class="td-btn danger-solid sm" data-act="confirmDeleteFolder" data-x="${esc(f.id)}" aria-label="Confirm delete folder ${esc(f.name)}"${ui.busy ? ' disabled' : ''}>Confirm delete</button>
                            <button type="button" class="td-btn quiet sm" data-act="cancelDeleteFolder" aria-label="Cancel deleting folder ${esc(f.name)}"${ui.busy ? ' disabled' : ''}>Cancel</button>
                          </span>`
                        : `<button type="button" class="td-btn bare sm" data-act="renameFolderStart" data-x="${esc(f.id)}">Rename</button>
                           <button type="button" class="td-btn bare sm" data-act="askDeleteFolder" data-x="${esc(f.id)}" aria-label="Delete folder ${esc(f.name)}"${ui.busy ? ' disabled' : ''}>Delete</button>`
                    }
                  </div>
                </div>`,
          )
          .join('')}
      </section>
      <section class="td-panel wide">
        <h2>${ic('user', 18)}Account &amp; Sync</h2>
        <div class="td-opt">
          <span class="td-opt-tx"><b>${esc(st.email || '')}</b><small>${esc(st.serverHost || '')} &middot; ${esc(formatSyncLabel(st.syncedAt, st.offline, st.syncing))}</small></span>
          <div class="td-gen-acts">
            <button type="button" class="td-btn quiet" data-act="syncNow">${ic('refresh', 15)}Sync now</button>
            ${
              ui.signOutConfirm
                ? '<button type="button" class="td-btn danger-solid" data-act="signOutConfirmed">Confirm sign out</button><button type="button" class="td-btn quiet" data-act="signOutCancel">Cancel</button>'
                : '<button type="button" class="td-btn danger" data-act="signOutAsk">Sign out</button>'
            }
          </div>
        </div>
      </section>
    </div>
  </div>`;
}

function renderDrawer(): string {
  if (!ui.selectedId) return '';
  if (secrets.editOpen) {
    const isNew = ui.selectedId === '__new__';
    const editItemName = !isNew
      ? secrets.detail?.name || ui.state?.items.find((x) => x.id === ui.selectedId)?.name || ''
      : '';
    const editPwLabel = editItemName
      ? `${ui.editPwVisible ? 'Hide' : 'Show'} password for ${editItemName}`
      : `${ui.editPwVisible ? 'Hide' : 'Show'} password`;
    return `<div class="td-drawer-scrim" data-act="closeDrawer"></div>
      <aside class="td-drawer" role="dialog" aria-label="${isNew ? 'New item' : 'Edit item'}">
        <div class="td-drawer-plate hue own">
          <div class="td-drawer-top">
            <span class="td-sp"></span>
            <button type="button" class="td-ib" data-act="closeDrawer" aria-label="Close">${ic('x', 18)}</button>
          </div>
          <div class="td-drawer-hd"><h2>${isNew ? 'New item' : 'Edit item'}</h2></div>
          ${cutEdge('', { own: true })}
        </div>
        <div class="td-drawer-scroll">
          ${
            isNew
              ? `<div class="td-seg" role="group" aria-label="Item type">
                  <button type="button" data-act="editKind" data-x="login" aria-pressed="${secrets.editKind === 'login'}">Login</button>
                  <button type="button" data-act="editKind" data-x="card" aria-pressed="${secrets.editKind === 'card'}">Card</button>
                  <button type="button" data-act="editKind" data-x="identity" aria-pressed="${secrets.editKind === 'identity'}">Identity</button>
                  <button type="button" data-act="editKind" data-x="note" aria-pressed="${secrets.editKind === 'note'}">Note</button>
                </div>`
              : ''
          }
          ${ui.error ? `<div class="td-notice bad"><div>${esc(ui.error)}</div></div>` : ''}
          <div class="td-form-grid">
            <div class="td-fld"><label for="td-ed-name">Name</label><input class="td-inp" id="td-ed-name" value="${esc(secrets.editName)}"></div>
            ${
              secrets.editKind === 'login'
                ? `<div class="td-fld"><label for="td-ed-user">Username or email</label><input class="td-inp" id="td-ed-user" value="${esc(secrets.editUsername)}"></div>
                   <div class="td-fld">
                     <label for="td-ed-pw">Password${isNew ? '' : ' (leave blank to keep)'}</label>
                     <div class="td-inp-row">
                       <input class="td-inp td-mono" id="td-ed-pw" type="${ui.editPwVisible ? 'text' : 'password'}" value="${esc(secrets.editPassword)}" autocomplete="new-password">
                       <button type="button" class="td-ib sm" data-act="toggleEditPw" aria-pressed="${ui.editPwVisible}" aria-label="${esc(editPwLabel)}">${ic(ui.editPwVisible ? 'eye-off' : 'eye', 15)}</button>
                       <button type="button" class="td-btn quiet sm" data-act="genEditPw" aria-label="Generate password">${ic('dice', 14)}Generate</button>
                     </div>
                   </div>
                   <div class="td-fld"><label for="td-ed-uri">Website URL</label><input class="td-inp" id="td-ed-uri" value="${esc(secrets.editUri)}" placeholder="https://example.com"></div>
                   <div class="td-fld"><label for="td-ed-totp">2FA key (optional)</label><input class="td-inp td-mono" id="td-ed-totp" type="password" value="${esc(secrets.editTotp)}" autocomplete="off"></div>`
                : secrets.editKind === 'card'
                  ? `<div class="td-fld"><label for="td-ed-ch">Cardholder</label><input class="td-inp" id="td-ed-ch" value="${esc(secrets.editCardHolder)}"></div>
                     <div class="td-fld"><label for="td-ed-cn">Card number</label><input class="td-inp td-mono" id="td-ed-cn" type="password" value="${esc(secrets.editCardNumber)}" autocomplete="off"></div>
                     <div class="td-inp-row">
                       <div class="td-fld"><label for="td-ed-cm">Month</label><input class="td-inp" id="td-ed-cm" value="${esc(secrets.editCardExpMonth)}" placeholder="08"></div>
                       <div class="td-fld"><label for="td-ed-cy">Year</label><input class="td-inp" id="td-ed-cy" value="${esc(secrets.editCardExpYear)}" placeholder="2030"></div>
                       <div class="td-fld"><label for="td-ed-cc">CVV</label><input class="td-inp td-mono" id="td-ed-cc" type="password" value="${esc(secrets.editCardCode)}" autocomplete="off"></div>
                     </div>`
                  : secrets.editKind === 'identity'
                    ? `<div class="td-inp-row">
                         <div class="td-fld"><label for="td-ed-if">First name</label><input class="td-inp" id="td-ed-if" value="${esc(secrets.editIdentityFirst)}"></div>
                         <div class="td-fld"><label for="td-ed-il">Last name</label><input class="td-inp" id="td-ed-il" value="${esc(secrets.editIdentityLast)}"></div>
                       </div>
                       <div class="td-fld"><label for="td-ed-ie">Email</label><input class="td-inp" id="td-ed-ie" value="${esc(secrets.editIdentityEmail)}"></div>
                       <div class="td-fld"><label for="td-ed-ip">Phone</label><input class="td-inp" id="td-ed-ip" value="${esc(secrets.editIdentityPhone)}"></div>`
                    : ''
            }
            <div class="td-fld"><label for="td-ed-notes">Notes</label><textarea class="td-textarea" id="td-ed-notes">${esc(secrets.editNotes)}</textarea></div>
            ${
              ui.editRepromptNeeded
                ? `<div class="td-fld"><label for="td-ed-mp">Master password (required to save)</label><input class="td-inp" id="td-ed-mp" type="password" value="${esc(secrets.editMasterPassword)}" autocomplete="current-password"></div>`
                : ''
            }
            ${
              isNew || !secrets.detail?.organisation
                ? `<div class="td-fld"><label for="td-ed-folder">Folder</label><select class="td-select" id="td-ed-folder">${renderFolderOptions(secrets.editFolderId)}</select></div>
                   <label class="td-opt"><span class="td-opt-tx"><b>Favorite</b><small>Pin this item to Favorites</small></span><input type="checkbox" class="td-switch" id="td-ed-fav"${secrets.editFavorite ? ' checked' : ''}></label>`
                : ''
            }
          </div>
        </div>
        <div class="td-drawer-foot">
          <button type="button" class="td-btn quiet" data-act="closeDrawer">Cancel</button>
          <span class="td-sp"></span>
          <button type="button" class="td-btn solid" data-act="saveEditor"${ui.busy ? ' disabled' : ''}>Save</button>
        </div>
      </aside>`;
  }

  const d = secrets.detail;
  const item = ui.state?.items.find((x) => x.id === ui.selectedId);
  const currentFolderId = item?.folderId ? item.folderId : null;
  const isFav = Boolean(d?.favorite ?? item?.favorite);
  const title = d?.name || item?.name || 'Loading...';
  const host = d?.host || item?.host || '';
  const launch = safeLaunchUrl(d?.uris[0]?.uri ?? host);
  const totpLeft = Math.max(0, Math.ceil((secrets.totpValidUntil - Date.now()) / 1000));

  const gated = Boolean(d && d.reprompt && !secrets.repromptGranted);

  return `<div class="td-drawer-scrim" data-act="closeDrawer"></div>
    <aside class="td-drawer" role="dialog" aria-label="${esc(title)}">
      <div class="td-drawer-plate hue ${hueClass(host)}">
        <div class="td-drawer-top">
          ${d && !d.organisation && !gated ? `<button type="button" class="td-btn sm" data-act="editItem">${ic('pencil', 14)}Edit</button><button type="button" class="td-btn sm td-fav-btn" data-act="toggleFavorite" aria-pressed="${isFav}"${ui.busy ? ' disabled' : ''}>${ic('star', 14)}Favorite</button>` : ''}
          <span class="td-sp"></span>
          <button type="button" class="td-ib" data-act="closeDrawer" aria-label="Close">${ic('x', 18)}</button>
        </div>
        <div class="td-drawer-hd">
          ${item ? itemTile(item, 40) : keyTile(host, (title[0] || 'N').toUpperCase(), { size: 40 })}
          <div>
            <h2>${esc(title)}</h2>
            ${launch ? `<a href="${esc(launch)}" target="_blank" rel="noopener noreferrer">${esc(host || launch)} ${ic('external-link', 13)}</a>` : ''}
          </div>
        </div>
        ${cutEdge(host)}
      </div>
      <div class="td-drawer-scroll">
        ${ui.error ? `<div class="td-notice bad"><div>${esc(ui.error)}</div></div>` : ''}
        ${
          !d
            ? '<p class="td-sub">Loading item...</p>'
            : gated
              ? `<form class="td-form-grid" id="td-rep-form">
                  <div class="td-notice"><div>Master password required to view or copy this item.</div></div>
                  <div class="td-fld">
                    <label for="td-rep-mp">Master password</label>
                    <input class="td-inp" id="td-rep-mp" type="password" autocomplete="current-password">
                  </div>
                  ${secrets.repromptError ? `<div class="td-notice bad" role="alert"><div>${esc(secrets.repromptError)}</div></div>` : ''}
                  <div>
                    <button type="submit" class="td-btn solid sm">Unlock</button>
                  </div>
                </form>`
              : `${
                d.username
                  ? `<div class="td-field-row">
                      <div class="td-field-body"><span class="td-field-k">Username</span><span class="td-field-v">${esc(d.username)}</span></div>
                      <button type="button" class="td-ib sm" data-act="copyUser" data-x="${esc(d.id)}" aria-label="Copy username">${ic('copy', 15)}</button>
                    </div>`
                  : ''
              }
              ${
                d.hasPassword
                  ? `<div class="td-field-row">
                      <div class="td-field-body">
                        <span class="td-field-k">Password</span>
                        <span class="td-field-v td-mono pw">${
                          d.viewPassword === false
                            ? 'Hidden by organisation policy'
                            : secrets.revealedPassword !== null
                              ? colorPw(secrets.revealedPassword)
                              : '••••••••••••••••'
                        }</span>
                      </div>
                      ${
                        d.viewPassword !== false
                          ? `<button type="button" class="td-ib sm" data-act="revealPw" aria-pressed="${secrets.revealedPassword !== null}" aria-label="${secrets.revealedPassword !== null ? `Hide password for ${esc(d.name)}` : `Show password for ${esc(d.name)}`}">${ic(secrets.revealedPassword !== null ? 'eye-off' : 'eye', 15)}</button>
                             <button type="button" class="td-ib sm" data-act="copyPass" data-x="${esc(d.id)}" aria-label="Copy password">${ic('copy', 15)}</button>`
                          : ''
                      }
                    </div>`
                  : ''
              }
              ${
                d.hasTotp && secrets.totpCode
                  ? `<div class="td-field-row">
                      <div class="td-field-body">
                        <span class="td-field-k">2FA code &middot; <span id="td-totp-rem">${totpLeft}s</span></span>
                        <span class="td-totp-code td-num">${esc(formatTotpDisplay(secrets.totpCode))}</span>
                        <progress class="td-progress" id="td-totp-prog" max="${secrets.totpPeriod}" value="${totpLeft}"></progress>
                      </div>
                      <button type="button" class="td-ib sm" data-act="copyTotp" data-x="${esc(d.id)}" aria-label="Copy 2FA code">${ic('copy', 15)}</button>
                    </div>`
                  : ''
              }
              ${d.hasPasskey ? `<div class="td-field-row"><div class="td-field-body"><span class="td-field-k">Passkey</span><span class="td-field-v">Saved in vault</span></div><span class="td-pill good">WebAuthn</span></div>` : ''}
              ${d.fields
                .map(
                  (f, idx) => `<div class="td-field-row">
                    <div class="td-field-body">
                      <span class="td-field-k">${esc(f.name || `Field ${idx + 1}`)}</span>
                      <span class="td-field-v">${
                        f.type === 'hidden'
                          ? secrets.revealedFields[idx] !== undefined
                            ? esc(secrets.revealedFields[idx])
                            : '••••••••'
                          : 'value' in f
                            ? esc(f.value)
                            : ''
                      }</span>
                    </div>
                    ${f.type === 'hidden' ? `<button type="button" class="td-ib sm" data-act="revealField" data-x="${idx}" aria-label="Reveal field">${ic(secrets.revealedFields[idx] !== undefined ? 'eye-off' : 'eye', 15)}</button>` : ''}
                    <button type="button" class="td-ib sm" data-act="copyField" data-x="${idx}" aria-label="Copy field">${ic('copy', 15)}</button>
                  </div>`,
                )
                .join('')}
              ${d.notes ? `<div class="td-field-row"><div class="td-field-body"><span class="td-field-k">Notes</span><span class="td-field-v">${esc(d.notes)}</span></div><button type="button" class="td-ib sm" data-act="copyNotes" data-x="${esc(d.id)}" aria-label="Copy notes">${ic('copy', 15)}</button></div>` : ''}
              ${
                !d.organisation
                  ? `<div class="td-field-row">
                      <div class="td-field-body">
                        <label class="td-field-k" for="td-det-folder">Folder</label>
                        <select class="td-select" id="td-det-folder" aria-label="Folder"${ui.busy ? ' disabled' : ''}>${renderFolderOptions(currentFolderId)}</select>
                      </div>
                    </div>`
                  : ''
              }`
        }
      </div>
      ${
        d && !d.organisation && !gated
          ? `<div class="td-drawer-foot">
              ${
                secrets.confirmDeleteId === d.id
                  ? `<button type="button" class="td-btn danger-solid sm" data-act="confirmTrash" data-x="${esc(d.id)}">Confirm delete</button><button type="button" class="td-btn quiet sm" data-act="cancelTrash">Cancel</button>`
                  : `<button type="button" class="td-btn danger sm" data-act="askTrash" data-x="${esc(d.id)}">${ic('trash', 14)}Delete</button>`
              }
              <span class="td-sp"></span>
              <button type="button" class="td-btn quiet sm" data-act="closeDrawer">Done</button>
            </div>`
          : ''
      }
    </aside>`;
}

function renderAuthScreen(st: PopupStateSnapshot): string {
  const isSetup = st.screen === 'setup';
  const title = isSetup ? 'Connect to Vaultwarden' : 'Vault is locked';
  const subtitle = isSetup
    ? 'Sign in to open your desktop vault dashboard.'
    : esc(st.email || st.serverHost || 'Enter your master password to unlock.');

  return `<main class="td-lock-wrap">
    <section class="td-lock-card">
      <div class="td-lock-plate hue own">
        ${keyTile('', '', { own: true, size: 36 })}
        <h1>${esc(title)}</h1>
        <p>${subtitle}</p>
        ${cutEdge('', { own: true })}
      </div>
      <form class="td-lock-body" id="td-auth-form">
        ${ui.error ? `<div class="td-notice bad"><div>${esc(ui.error)}</div></div>` : ''}
        ${
          isSetup
            ? `<div class="td-fld"><label for="td-srv">Server URL</label><input class="td-inp" id="td-srv" type="url" value="${esc(ui.authServerUrl)}" placeholder="https://vault.example.com" required></div>
               <div class="td-fld"><label for="td-email">Email</label><input class="td-inp" id="td-email" type="email" value="${esc(ui.authEmail)}" required></div>`
            : ''
        }
        ${
          !isSetup && ui.authUsePin && st.pinAvailable
            ? `<div class="td-fld"><label for="td-pin">PIN</label><input class="td-inp td-mono" id="td-pin" type="password" value="${esc(secrets.pinValue)}" autocomplete="off" required></div>`
            : `<div class="td-fld"><label for="td-mp">Master password</label><input class="td-inp" id="td-mp" type="password" value="${esc(secrets.unlockPassword)}" autocomplete="current-password" required></div>`
        }
        ${
          ui.authNeeds2fa
            ? `<div class="td-fld"><label for="td-2fa">2FA code</label><input class="td-inp td-mono" id="td-2fa" type="text" value="${esc(ui.authTotp)}" inputmode="numeric" autocomplete="one-time-code"></div>`
            : ''
        }
        <button type="submit" class="td-btn solid"${ui.busy ? ' disabled' : ''}>${isSetup ? 'Connect & Unlock' : 'Unlock Vault'}</button>
        ${
          !isSetup && st.pinAvailable
            ? `<button type="button" class="td-btn bare sm" data-act="togglePin">${ui.authUsePin ? 'Use master password instead' : 'Use PIN instead'}</button>`
            : ''
        }
      </form>
    </section>
  </main>`;
}

function closeDrawer(): void {
  ui.selectedId = null;
  secrets.detail = null;
  secrets.revealedPassword = null;
  secrets.revealedFields = {};
  secrets.totpCode = null;
  secrets.editOpen = false;
  secrets.editPassword = '';
  secrets.editTotp = '';
  secrets.editCardNumber = '';
  secrets.editCardCode = '';
  secrets.editMasterPassword = '';
  ui.editPwVisible = false;
  ui.editRepromptNeeded = false;
  secrets.editFolderId = null;
  secrets.editFavorite = false;
  secrets.confirmDeleteId = null;
  secrets.repromptOpen = false;
  secrets.repromptGranted = false;
  secrets.repromptError = '';
  ui.error = '';
  if (ui.totpTimer) {
    clearInterval(ui.totpTimer);
    ui.totpTimer = null;
  }
  if (ui.revealPwTimer) {
    clearTimeout(ui.revealPwTimer);
    ui.revealPwTimer = null;
  }
  render();
  if (ui.pendingRefresh) flushPendingRefresh();
}

function render(): void {
  const st = ui.state;
  if (!st) {
    rootEl.innerHTML = `<main class="td-lock-wrap"><section class="td-lock-card"><div class="td-lock-body"><p class="td-sub">Loading notchkey...</p></div></section></main>`;
    return;
  }
  if (st.screen === 'setup' || st.screen === 'locked') {
    rootEl.innerHTML = renderAuthScreen(st);
    return;
  }
  if (st.screen === 'syncing') {
    rootEl.innerHTML = `<main class="td-lock-wrap"><section class="td-lock-card"><div class="td-lock-body"><h2>Syncing vault...</h2><p class="td-sub">Fetching encrypted vault data.</p></div></section></main>`;
    return;
  }

  const prevBodyScroll =
    ui.renderedSection === ui.section
      ? (rootEl.querySelector<HTMLElement>('.td-body')?.scrollTop ?? 0)
      : 0;

  const content =
    ui.section === 'passkeys'
      ? renderPasskeysView(st)
      : ui.section === 'generator'
        ? renderGeneratorView()
        : ui.section === 'security'
          ? renderSecurityView(st)
          : ui.section === 'import'
            ? renderImportExportView()
            : ui.section === 'settings'
              ? renderSettingsView(st)
              : ui.section === 'trash'
                ? renderTrashView()
                : renderItemWorkspace(st, prevBodyScroll);

  rootEl.innerHTML = `<div class="td-shell">
    ${renderSidebar(st)}
    <div class="td-main">
      ${renderTopbar(st)}
      <div class="td-body">${ui.section !== 'passkeys' && secrets.passkeyPrompt ? `<div class="td-container td-pk-banner-wrap">${renderPasskeyPromptBanner()}</div>` : ''}${content}</div>
    </div>
    ${renderDrawer()}
    ${ui.toast ? `<div class="td-toast" role="status">${ic('check', 15)}${esc(ui.toast)}</div>` : ''}
  </div>`;
  enhanceCustomSelects(
    rootEl,
    '#td-sort, #td-imp-fmt, #td-set-theme, #td-set-lock, #td-set-inline-mode, #td-det-folder, #td-ed-folder',
    (sel) =>
      sel.id === 'td-imp-fmt' || sel.id === 'td-det-folder' || sel.id === 'td-ed-folder'
        ? { block: true }
        : { align: 'end' },
  );
  ui.renderedSection = ui.section;
  const nextBody = rootEl.querySelector<HTMLElement>('.td-body');
  if (nextBody && prevBodyScroll > 0) {
    nextBody.scrollTop = prevBodyScroll;
  }
  bindBodyScroll();
  syncWindowSpacers();
}

rootEl.addEventListener('click', (ev) => {
  const target = ev.target as HTMLElement | null;
  if (!target) return;
  const navBtn = target.closest<HTMLElement>('[data-nav]');
  if (navBtn?.dataset.nav) {
    const nextSection = navBtn.dataset.nav as DashboardSection;
    if (nextSection !== ui.section) {
      ui.confirmPurgeId = null;
      ui.confirmDeleteFolderId = null;
      ui.error = '';
    }
    if (navBtn.dataset.secFilter) {
      const sf = navBtn.dataset.secFilter as SecurityFilter;
      if (sf === 'all' || sf === 'weak' || sf === 'reused' || sf === 'old' || sf === 'noTotp') {
        ui.securityFilter = sf;
      }
    }
    ui.section = nextSection;
    ui.mobileNavOpen = false;
    render();
    if (nextSection === 'generator' && !secrets.genValue) {
      void generateValue();
    }
    return;
  }

  const openEl = target.closest<HTMLElement>('[data-open]');
  if (openEl?.dataset.open && !target.closest('a,button[data-act]')) {
    void loadDetail(openEl.dataset.open);
    return;
  }

  const btn = target.closest<HTMLElement>('[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;
  const x = btn.dataset.x ?? '';

  if (act === 'toggleNav') {
    ui.mobileNavOpen = !ui.mobileNavOpen;
    render();
  } else if (act === 'closeNav') {
    ui.mobileNavOpen = false;
    render();
  } else if (act === 'viewMode') {
    ui.viewMode = x === 'list' ? 'list' : 'grid';
    render();
  } else if (act === 'toggleTheme') {
    const next: ThemeMode = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    void rpc({ type: 'setTheme', theme: next });
    render();
  } else if (act === 'syncNow') {
    void rpc({ type: 'sync', syncOriginId: TAB_ORIGIN_ID }).then(() => refreshState(true));
  } else if (act === 'lock') {
    wipeAllSecrets();
    void rpc({ type: 'lock' }).then(() => refreshState(false));
  } else if (act === 'newItem') {
    void openNewItem('login');
  } else if (act === 'editItem') {
    void openEditCurrent();
  } else if (act === 'clearSearch') {
    ui.query = '';
    const q = document.getElementById('td-q') as HTMLInputElement | null;
    if (q) {
      q.value = '';
      q.focus();
    }
    document.getElementById('td-q-clear')?.classList.add('td-hidden');
    document.getElementById('td-q-kbd')?.classList.remove('td-hidden');
    const body = rootEl.querySelector<HTMLElement>('.td-body');
    if (body && ui.state?.screen === 'unlocked' && !shouldSearchAutoSwitch(ui.section)) {
      body.scrollTop = 0;
      body.innerHTML = ui.section === 'trash' ? renderTrashView() : renderItemWorkspace(ui.state, 0);
      syncWindowSpacers();
    }
  } else if (act === 'cardToggleFav' && x) {
    const item = ui.state?.items.find((it) => it.id === x);
    if (!item || item.organisation || item.shared) return;
    void updateItemMeta(
      item.id,
      item.folderId ? item.folderId : null,
      !item.favorite,
      !item.favorite ? 'Added to favorites' : 'Removed from favorites',
      'Could not update favorite.',
    );
  } else if (act === 'toggleFavorite' && secrets.detail && !secrets.detail.organisation) {
    const item = ui.state?.items.find((x) => x.id === secrets.detail!.id);
    const currentFolderId = item?.folderId ? item.folderId : null;
    const currentFav = Boolean(secrets.detail.favorite ?? item?.favorite);
    void updateItemMeta(
      secrets.detail.id,
      currentFolderId,
      !currentFav,
      !currentFav ? 'Added to favorites' : 'Removed from favorites',
      'Could not update favorite.',
    );
  } else if (act === 'editKind') {
    secrets.editKind =
      x === 'card' || x === 'identity' || x === 'note' ? x : 'login';
    render();
  } else if (act === 'saveEditor') {
    void saveEditor();
  } else if (act === 'toggleEditPw') {
    ui.editPwVisible = !ui.editPwVisible;
    const inp = document.getElementById('td-ed-pw') as HTMLInputElement | null;
    if (inp) {
      inp.type = ui.editPwVisible ? 'text' : 'password';
      btn.setAttribute('aria-pressed', String(ui.editPwVisible));
      const editItemName =
        ui.selectedId && ui.selectedId !== '__new__'
          ? secrets.detail?.name || ui.state?.items.find((it) => it.id === ui.selectedId)?.name || ''
          : '';
      btn.setAttribute(
        'aria-label',
        editItemName
          ? `${ui.editPwVisible ? 'Hide' : 'Show'} password for ${editItemName}`
          : `${ui.editPwVisible ? 'Hide' : 'Show'} password`,
      );
      btn.innerHTML = ic(ui.editPwVisible ? 'eye-off' : 'eye', 15);
    } else {
      render();
    }
  } else if (act === 'genEditPw') {
    const seq = ++ui.genSeq;
    void rpc<{ ok: true; value: string } | { ok: false; error: string }>({
      type: 'generatePassword',
      options: buildGeneratorOptions(),
    }).then((res) => {
      if (seq !== ui.genSeq || !secrets.editOpen || ui.state?.screen !== 'unlocked') return;
      if (res?.ok) {
        secrets.editPassword = res.value;
        const inp = document.getElementById('td-ed-pw') as HTMLInputElement | null;
        if (inp) inp.value = res.value;
        else render();
        showToast('Password generated');
      }
    });
  } else if (act === 'closeDrawer') {
    closeDrawer();
  } else if (act === 'copyUser' && x) {
    void copyItemTarget(x, { kind: 'username' }, 'Username');
  } else if (act === 'copyPass' && x) {
    void copyItemTarget(x, { kind: 'password' }, 'Password');
  } else if (act === 'copyTotp' && x) {
    void copyItemTarget(x, { kind: 'totp' }, '2FA code');
  } else if (act === 'copyNotes' && x) {
    void copyItemTarget(x, { kind: 'notes' }, 'Notes');
  } else if (act === 'copyField') {
    const idx = Number.parseInt(x, 10);
    if (secrets.detail && Number.isInteger(idx)) {
      void copyItemTarget(secrets.detail.id, { kind: 'field', index: idx }, 'Field');
    }
  } else if (act === 'revealPw') {
    void revealPassword();
  } else if (act === 'revealField' && secrets.detail) {
    const idx = Number.parseInt(x, 10);
    if (secrets.revealedFields[idx] !== undefined) {
      delete secrets.revealedFields[idx];
      render();
    } else {
      void rpc<BgRevealSecretResponse>({
        type: 'revealItemSecret',
        itemId: secrets.detail.id,
        target: { kind: 'field', index: idx },
      }).then((res) => {
        if (res?.ok) {
          secrets.revealedFields[idx] = res.value;
          render();
        } else if (res?.reason === 'reprompt_required') {
          secrets.repromptGranted = false;
          secrets.repromptOpen = true;
          secrets.repromptError = '';
          render();
        }
      });
    }
  } else if (act === 'submitReprompt' && secrets.detail) {
    void submitReprompt();
  } else if (act === 'askTrash' && x) {
    secrets.confirmDeleteId = x;
    render();
  } else if (act === 'cancelTrash') {
    secrets.confirmDeleteId = null;
    render();
  } else if (act === 'confirmTrash' && x) {
    void trashItem(x);
  } else if (act === 'restoreTrash' && x) {
    void restoreTrashItem(x);
  } else if (act === 'askPurge' && x) {
    const target = ui.trashedItems.find((it) => it.id === x);
    if (!target || target.locked) return;
    ui.confirmPurgeId = x;
    ui.error = '';
    render();
    rootEl.querySelector<HTMLButtonElement>('[data-act="cancelPurge"]')?.focus();
  } else if (act === 'cancelPurge') {
    const restoreId = ui.confirmPurgeId;
    ui.confirmPurgeId = null;
    render();
    if (restoreId) focusPurgeTrigger(restoreId);
  } else if (act === 'confirmPurge' && x && ui.confirmPurgeId === x) {
    void purgeTrashItem(x);
  } else if (act === 'genMode') {
    ui.genMode = x === 'words' ? 'words' : 'random';
    render();
    void generateValue();
  } else if (act === 'genRun') {
    void generateValue();
  } else if (act === 'genCopy' && secrets.genValue) {
    void copyText(secrets.genValue, 'Password');
  } else if (act === 'secFilter') {
    if (x === 'all' || x === 'weak' || x === 'reused' || x === 'old' || x === 'noTotp') {
      ui.securityFilter = x;
      render();
    }
  } else if (act === 'runHealth') {
    ui.healthBusy = true;
    render();
    void rpc<BgToolResponse>({ type: 'healthAudit' }).then((res) => {
      ui.healthBusy = false;
      if (res?.ok && 'audit' in res) secrets.health = res.audit;
      render();
    });
  } else if (act === 'runHibp' && ui.hibpOptIn) {
    ui.healthBusy = true;
    render();
    void rpc<BgToolResponse>({ type: 'healthHibpCheck', confirmedNetworkOptIn: true }).then((res) => {
      ui.healthBusy = false;
      if (res?.ok && 'hibp' in res) ui.hibpResult = res.hibp;
      render();
    });
  } else if (act === 'resolvePk' && secrets.passkeyPrompt) {
    const action = x === 'approve' || x === 'native' ? x : 'cancel';
    const prompt = secrets.passkeyPrompt;
    void rpc<BgPasskeyPopupResponse>({
      type: 'resolvePasskeyPrompt',
      promptId: prompt.promptId,
      action,
      ...(action === 'approve' && prompt.op === 'get' && ui.passkeySelectedCredId
        ? { credentialId: ui.passkeySelectedCredId }
        : {}),
      ...(action === 'approve' && prompt.op === 'create' && ui.passkeyTargetCipherId
        ? { targetCipherId: ui.passkeyTargetCipherId }
        : {}),
    }).then(() => {
      secrets.passkeyPrompt = null;
      render();
      showToast(action === 'approve' ? 'Passkey confirmed' : 'Using device passkey');
    });
  } else if (act === 'pkExcludeAdd') {
    const host = ui.passkeyExcludeInput.trim().toLowerCase();
    if (!host) return;
    const next = Array.from(new Set([...ui.passkeyExcluded, host])).sort();
    void rpc<BgPasskeyPopupResponse>({ type: 'setPasskeySettings', excludedSites: next }).then((res) => {
      if (res?.ok && 'excludedSites' in res) {
        ui.passkeyExcluded = res.excludedSites;
        ui.passkeyExcludeInput = '';
        render();
      }
    });
  } else if (act === 'pkExcludeRemove' && x) {
    const next = ui.passkeyExcluded.filter((s) => s !== x);
    void rpc<BgPasskeyPopupResponse>({ type: 'setPasskeySettings', excludedSites: next }).then((res) => {
      if (res?.ok && 'excludedSites' in res) {
        ui.passkeyExcluded = res.excludedSites;
        render();
      }
    });
  } else if (act === 'sidebarFolderOpen') {
    ui.sidebarFolderOpen = !ui.sidebarFolderOpen;
    ui.sidebarFolderName = '';
    render();
    if (ui.sidebarFolderOpen) {
      (document.getElementById('td-sidebar-folder-inp') as HTMLInputElement | null)?.focus();
    }
  } else if (act === 'sidebarFolderCancel') {
    ui.sidebarFolderOpen = false;
    ui.sidebarFolderName = '';
    render();
    rootEl.querySelector<HTMLButtonElement>('[data-act="sidebarFolderOpen"]')?.focus();
  } else if (act === 'sidebarFolderSave') {
    void createFolderByName(ui.sidebarFolderName).then((ok) => {
      if (ok) {
        ui.sidebarFolderOpen = false;
        ui.sidebarFolderName = '';
        showToast('Folder created');
        void refreshState(true).then(() => {
          rootEl.querySelector<HTMLButtonElement>('[data-act="sidebarFolderOpen"]')?.focus();
        });
      }
    });
  } else if (act === 'createFolder') {
    void createFolderByName(ui.newFolderName).then((ok) => {
      if (ok) {
        ui.newFolderName = '';
        void refreshState(true);
        showToast('Folder created');
      }
    });
  } else if (act === 'renameFolderStart' && x) {
    const folder = ui.folders.find((f) => f.id === x);
    if (!folder) return;
    ui.confirmDeleteFolderId = null;
    ui.renamingFolderId = x;
    ui.renamingFolderName = folder.name;
    render();
    (document.getElementById('td-rename-folder') as HTMLInputElement | null)?.focus();
  } else if (act === 'renameFolderCancel') {
    ui.renamingFolderId = null;
    ui.renamingFolderName = '';
    render();
  } else if (act === 'renameFolderSave') {
    void saveFolderRename();
  } else if (act === 'askDeleteFolder' && x) {
    const folder = ui.folders.find((f) => f.id === x);
    if (!folder) return;
    ui.renamingFolderId = null;
    ui.renamingFolderName = '';
    ui.confirmDeleteFolderId = x;
    render();
    rootEl.querySelector<HTMLButtonElement>('[data-act="cancelDeleteFolder"]')?.focus();
  } else if (act === 'cancelDeleteFolder') {
    const restoreId = ui.confirmDeleteFolderId;
    ui.confirmDeleteFolderId = null;
    render();
    if (restoreId) focusFolderDeleteTrigger(restoreId);
  } else if (act === 'confirmDeleteFolder' && x && ui.confirmDeleteFolderId === x) {
    void deleteFolderConfirmed(x);
  } else if (act === 'exportMode') {
    ui.exportMode = x === 'csv' ? 'csv' : 'json-enc';
    secrets.exportMasterPassword = '';
    ui.exportRepromptOpen = false;
    render();
  } else if (act === 'runExport') {
    const mp = secrets.exportMasterPassword;
    secrets.exportMasterPassword = '';
    const req =
      ui.exportMode === 'json-enc'
        ? { type: 'exportEncryptedJson', password: secrets.exportPassword, ...(mp ? { masterPassword: mp } : {}) }
        : { type: 'exportPlaintextCsv', allowPlaintextCsv: ui.csvAck, ...(mp ? { masterPassword: mp } : {}) };
    void rpc<BgToolResponse>(req).then((res) => {
      const payload =
        res && res.ok
          ? 'serialized' in res
            ? res.serialized
            : 'csv' in res
              ? res.csv
              : null
          : null;
      if (payload === null) {
        if (res && !res.ok && res.reason === 'reprompt_required') {
          ui.exportRepromptOpen = true;
          showToast(res.error || 'Enter your master password.');
          return;
        }
        showToast(res && !res.ok ? res.error || 'Export failed' : 'Export failed');
        return;
      }
      const blob = new Blob([payload], { type: ui.exportMode === 'csv' ? 'text/csv' : 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = ui.exportMode === 'csv' ? 'notchkey-export.csv' : 'notchkey-export.encrypted.json';
      a.click();
      URL.revokeObjectURL(url);
      secrets.exportPassword = '';
      ui.exportRepromptOpen = false;
      render();
      showToast('Export downloaded');
    });
  } else if (act === 'importPreview') {
    void rpc<BgToolResponse>({
      type: 'importPreview',
      format: ui.importFormat,
      raw: secrets.importRaw,
    }).then((res) => {
      if (res?.ok && 'preview' in res) {
        ui.importPreview = res.preview;
        ui.importMsg = `Ready: ${res.preview.uniqueCount} new, ${res.preview.duplicateCount} duplicates skipped.`;
      } else {
        ui.importMsg = 'Could not parse import file.';
      }
      render();
    });
  } else if (act === 'importCommit') {
    void rpc<BgToolResponse>({
      type: 'importCommit',
      format: ui.importFormat,
      raw: secrets.importRaw,
      confirmed: true,
    }).then((res) => {
      if (res?.ok && 'result' in res) {
        secrets.importRaw = '';
        ui.importPreview = null;
        ui.importMsg = `Imported ${res.result.createdCount} items.`;
        void refreshState(true);
      } else {
        ui.importMsg = 'Import failed.';
        render();
      }
    });
  } else if (act === 'togglePin') {
    ui.authUsePin = !ui.authUsePin;
    ui.error = '';
    render();
  } else if (act === 'signOutAsk') {
    ui.signOutConfirm = true;
    render();
  } else if (act === 'signOutCancel') {
    ui.signOutConfirm = false;
    render();
  } else if (act === 'signOutConfirmed') {
    wipeAllSecrets();
    void rpc({ type: 'signOut' }).then(() => refreshState(false));
  }
});

rootEl.addEventListener('input', (ev) => {
  const el = ev.target as HTMLInputElement | HTMLTextAreaElement | null;
  if (!el) return;
  if (el.id === 'td-q') {
    ui.query = el.value;
    if (shouldSearchAutoSwitch(ui.section)) {
      const selStart = el.selectionStart;
      const selEnd = el.selectionEnd;
      ui.section = 'all';
      ui.confirmPurgeId = null;
      ui.confirmDeleteFolderId = null;
      ui.error = '';
      render();
      const nextQ = document.getElementById('td-q') as HTMLInputElement | null;
      if (nextQ) {
        nextQ.focus();
        if (selStart !== null && selEnd !== null) nextQ.setSelectionRange(selStart, selEnd);
      }
      return;
    }
    document.getElementById('td-q-clear')?.classList.toggle('td-hidden', !ui.query);
    document.getElementById('td-q-kbd')?.classList.toggle('td-hidden', Boolean(ui.query));
    const body = rootEl.querySelector<HTMLElement>('.td-body');
    if (body && ui.state?.screen === 'unlocked') {
      body.scrollTop = 0;
      body.innerHTML = ui.section === 'trash' ? renderTrashView() : renderItemWorkspace(ui.state);
      syncWindowSpacers();
    }
  } else if (el.id === 'td-srv') ui.authServerUrl = el.value;
  else if (el.id === 'td-email') ui.authEmail = el.value;
  else if (el.id === 'td-mp') secrets.unlockPassword = el.value;
  else if (el.id === 'td-pin') secrets.pinValue = el.value;
  else if (el.id === 'td-2fa') ui.authTotp = el.value;
  else if (el.id === 'td-ed-name') secrets.editName = el.value;
  else if (el.id === 'td-ed-user') secrets.editUsername = el.value;
  else if (el.id === 'td-ed-pw') secrets.editPassword = el.value;
  else if (el.id === 'td-ed-mp') secrets.editMasterPassword = el.value;
  else if (el.id === 'td-ed-uri') secrets.editUri = el.value;
  else if (el.id === 'td-ed-totp') secrets.editTotp = el.value;
  else if (el.id === 'td-ed-ch') secrets.editCardHolder = el.value;
  else if (el.id === 'td-ed-cn') secrets.editCardNumber = el.value;
  else if (el.id === 'td-ed-cm') secrets.editCardExpMonth = el.value;
  else if (el.id === 'td-ed-cy') secrets.editCardExpYear = el.value;
  else if (el.id === 'td-ed-cc') secrets.editCardCode = el.value;
  else if (el.id === 'td-ed-if') secrets.editIdentityFirst = el.value;
  else if (el.id === 'td-ed-il') secrets.editIdentityLast = el.value;
  else if (el.id === 'td-ed-ie') secrets.editIdentityEmail = el.value;
  else if (el.id === 'td-ed-ip') secrets.editIdentityPhone = el.value;
  else if (el.id === 'td-ed-notes') secrets.editNotes = el.value;
  else if (el.id === 'td-pk-ex') ui.passkeyExcludeInput = el.value;
  else if (el.id === 'td-new-folder') ui.newFolderName = el.value;
  else if (el.id === 'td-sidebar-folder-inp') ui.sidebarFolderName = el.value;
  else if (el.id === 'td-rename-folder') ui.renamingFolderName = el.value;
  else if (el.id === 'td-exp-pw') secrets.exportPassword = el.value;
  else if (el.id === 'td-exp-mp') secrets.exportMasterPassword = el.value;
  else if (el.id === 'td-imp-raw') secrets.importRaw = el.value;
  else if (el.id === 'td-gen-len') {
    ui.genLen = Number.parseInt(el.value, 10) || 22;
    const lbl = rootEl.querySelector('label[for="td-gen-len"]');
    if (lbl) lbl.textContent = `Length: ${ui.genLen}`;
    void generateValue();
  } else if (el.id === 'td-gen-words') {
    ui.genWords = Number.parseInt(el.value, 10) || 4;
    const lbl = rootEl.querySelector('label[for="td-gen-words"]');
    if (lbl) lbl.textContent = `Words: ${ui.genWords}`;
    void generateValue();
  }
});

rootEl.addEventListener('change', (ev) => {
  const el = ev.target as HTMLInputElement | HTMLSelectElement | null;
  if (!el) return;
  if (el.id === 'td-sort') {
    ui.sort = el.value as DashboardSort;
    void rpc({ type: 'setSortMode', sortMode: sortModeFromDashboard(ui.sort) });
    render();
  } else if (el.id === 'td-set-theme') {
    const next = el.value as ThemeMode;
    applyTheme(next);
    void rpc({ type: 'setTheme', theme: next });
  } else if (el.id === 'td-set-lock') {
    void rpc({ type: 'setStayDuration', stayDuration: el.value as StayDuration });
  } else if (el.id === 'td-set-inline') {
    const enabled = (el as HTMLInputElement).checked;
    void rpc<BgInlineResponse>({ type: 'setInlineSettings', enabled }).then((res) => {
      if (res?.ok) {
        ui.inlineState = res;
        render();
      }
    });
  } else if (el.id === 'td-set-inline-mode') {
    const openMode = el.value as InlineOpenMode;
    void rpc<BgInlineResponse>({ type: 'setInlineSettings', openMode }).then((res) => {
      if (res?.ok) {
        ui.inlineState = res;
        render();
      }
    });
  } else if (el.id === 'td-pk-enabled') {
    const enabled = (el as HTMLInputElement).checked;
    void rpc<BgPasskeyPopupResponse>({ type: 'setPasskeySettings', enabled }).then((res) => {
      if (res?.ok && 'enabled' in res) {
        ui.passkeyEnabled = res.enabled;
        ui.passkeyExcluded = res.excludedSites;
        render();
      }
    });
  } else if (el.getAttribute('name') === 'td-pk-cand') {
    ui.passkeySelectedCredId = el.value;
  } else if (el.id === 'td-gen-caps') {
    ui.genCaps = (el as HTMLInputElement).checked;
    void generateValue();
  } else if (el.id === 'td-gen-num') {
    ui.genNum = (el as HTMLInputElement).checked;
    void generateValue();
  } else if (el.id === 'td-gen-sym') {
    ui.genSym = (el as HTMLInputElement).checked;
    void generateValue();
  } else if (el.id === 'td-hibp-opt') {
    ui.hibpOptIn = (el as HTMLInputElement).checked;
    render();
  } else if (el.id === 'td-csv-ack') {
    ui.csvAck = (el as HTMLInputElement).checked;
  } else if (el.id === 'td-imp-fmt') {
    ui.importFormat = el.value as ImportFormat;
  } else if (el.id === 'td-ed-folder') {
    secrets.editFolderId = el.value ? el.value : null;
  } else if (el.id === 'td-ed-fav') {
    secrets.editFavorite = (el as HTMLInputElement).checked;
  } else if (el.id === 'td-det-folder' && secrets.detail && !secrets.detail.organisation) {
    const item = ui.state?.items.find((x) => x.id === secrets.detail!.id);
    const nextFolderId = el.value ? el.value : null;
    const currentFav = Boolean(secrets.detail.favorite ?? item?.favorite);
    void updateItemMeta(
      secrets.detail.id,
      nextFolderId,
      currentFav,
      nextFolderId ? 'Moved to folder' : 'Removed from folder',
      'Could not move item to folder.',
    );
  }
});

async function submitReprompt(): Promise<void> {
  const itemId = secrets.detail?.id;
  if (!itemId) return;
  const input = document.getElementById('td-rep-mp') as HTMLInputElement | null;
  const mp = input?.value ?? '';
  if (!mp) {
    secrets.repromptError = 'Enter your master password.';
    render();
    document.getElementById('td-rep-mp')?.focus();
    return;
  }
  secrets.repromptError = '';
  const res = await rpc<BgVerifyRepromptResponse>({
    type: 'verifyReprompt',
    itemId,
    masterPassword: mp,
  });
  if (ui.selectedId !== itemId) return;
  if (!res?.ok) {
    if (res?.reason === 'locked') {
      void refreshState(true);
      return;
    }
    secrets.repromptError = res?.error || 'Incorrect master password.';
    render();
    const nextInput = document.getElementById('td-rep-mp') as HTMLInputElement | null;
    if (nextInput) {
      if (res?.reason === 'wrong_password') nextInput.value = '';
      nextInput.focus();
    }
    return;
  }
  secrets.repromptOpen = false;
  secrets.repromptGranted = true;
  secrets.repromptError = '';
  const detRes = await rpc<BgItemDetailResponse>({ type: 'getItemDetail', itemId });
  if (ui.selectedId !== itemId) return;
  if (!detRes?.ok) {
    if (detRes?.reason === 'locked') {
      void refreshState(true);
      return;
    }
    secrets.repromptGranted = false;
    secrets.repromptOpen = true;
    secrets.repromptError = detRes?.error || 'Could not load item details.';
    render();
    return;
  }
  secrets.detail = detRes.detail;
  secrets.repromptGranted = detRes.repromptGranted;
  if (!detRes.repromptGranted) {
    secrets.repromptOpen = true;
    render();
    return;
  }
  if (detRes.detail.hasTotp) {
    void loadTotp(itemId);
  }
  render();
}

rootEl.addEventListener('submit', (ev) => {
  const form = ev.target as HTMLFormElement | null;
  if (!form) return;
  if (form.id === 'td-rep-form') {
    ev.preventDefault();
    void submitReprompt();
    return;
  }
  if (form.id !== 'td-auth-form' || !ui.state) return;
  ev.preventDefault();
  ui.busy = true;
  ui.error = '';
  render();

  const isSetup = ui.state.screen === 'setup';
  const req = isSetup
    ? {
        type: 'connect',
        serverUrl: ui.authServerUrl.trim(),
        email: ui.authEmail.trim(),
        masterPassword: secrets.unlockPassword,
        ...(ui.authTotp.trim() ? { totp: ui.authTotp.trim() } : {}),
      }
    : ui.authUsePin && ui.state.pinAvailable
      ? { type: 'unlockWithPin', pin: secrets.pinValue }
      : {
          type: 'unlock',
          masterPassword: secrets.unlockPassword,
          ...(ui.authTotp.trim() ? { totp: ui.authTotp.trim() } : {}),
        };

  void rpc<{ ok: boolean; error?: string; needs2fa?: boolean; state?: PopupStateSnapshot }>(req).then(
    (res) => {
      ui.busy = false;
      secrets.unlockPassword = '';
      secrets.pinValue = '';
      if (!res?.ok) {
        if (res?.needs2fa) ui.authNeeds2fa = true;
        ui.error = res?.error || 'Could not unlock vault.';
        render();
        return;
      }
      ui.authTotp = '';
      ui.authNeeds2fa = false;
      void refreshState(true);
    },
  );
});

rootEl.addEventListener('focusout', (ev) => {
  if (!ui.pendingRefresh) return;
  const nextTarget = ev.relatedTarget as HTMLElement | null;
  if (!nextTarget || !rootEl.contains(nextTarget) || !isEditableElement(nextTarget)) {
    flushPendingRefresh();
  }
});

window.addEventListener('resize', () => {
  if (ui.viewMode === 'grid' && ui.lastWindow) {
    updateVirtualSlice();
  }
});

window.addEventListener('keydown', (ev) => {
  if (ev.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
    const q = document.getElementById('td-q') as HTMLInputElement | null;
    if (q) {
      ev.preventDefault();
      q.focus();
    }
  } else if (ev.key === 'Escape' && (ev.target as HTMLElement | null)?.id === 'td-q' && ui.query) {
    ev.preventDefault();
    ui.query = '';
    const q = ev.target as HTMLInputElement;
    q.value = '';
    document.getElementById('td-q-clear')?.classList.add('td-hidden');
    document.getElementById('td-q-kbd')?.classList.remove('td-hidden');
    const body = rootEl.querySelector<HTMLElement>('.td-body');
    if (body && ui.state?.screen === 'unlocked' && !shouldSearchAutoSwitch(ui.section)) {
      body.scrollTop = 0;
      body.innerHTML = ui.section === 'trash' ? renderTrashView() : renderItemWorkspace(ui.state, 0);
      syncWindowSpacers();
    }
  } else if (ev.key === 'Enter' && (ev.target as HTMLElement | null)?.id === 'td-sidebar-folder-inp') {
    ev.preventDefault();
    void createFolderByName(ui.sidebarFolderName).then((ok) => {
      if (ok) {
        ui.sidebarFolderOpen = false;
        ui.sidebarFolderName = '';
        showToast('Folder created');
        void refreshState(true).then(() => {
          rootEl.querySelector<HTMLButtonElement>('[data-act="sidebarFolderOpen"]')?.focus();
        });
      }
    });
  } else if (ev.key === 'Escape' && ui.sidebarFolderOpen) {
    ui.sidebarFolderOpen = false;
    ui.sidebarFolderName = '';
    render();
    rootEl.querySelector<HTMLButtonElement>('[data-act="sidebarFolderOpen"]')?.focus();
  } else if (ev.key === 'Escape' && ui.selectedId) {
    closeDrawer();
  } else if (ev.key === 'Enter' && (ev.target as HTMLElement | null)?.id === 'td-rename-folder') {
    ev.preventDefault();
    void saveFolderRename();
  } else if (ev.key === 'Escape' && ui.confirmDeleteFolderId) {
    const restoreId = ui.confirmDeleteFolderId;
    ui.confirmDeleteFolderId = null;
    render();
    focusFolderDeleteTrigger(restoreId);
  } else if (ev.key === 'Escape' && ui.confirmPurgeId) {
    const restoreId = ui.confirmPurgeId;
    ui.confirmPurgeId = null;
    render();
    focusPurgeTrigger(restoreId);
  } else if (ev.key === 'Escape' && ui.renamingFolderId) {
    ui.renamingFolderId = null;
    ui.renamingFolderName = '';
    render();
  } else if (ev.key === 'Escape' && ui.mobileNavOpen) {
    ui.mobileNavOpen = false;
    render();
  }
});

window.addEventListener('beforeunload', () => {
  wipeAllSecrets();
});

window.addEventListener('pagehide', (ev) => {
  if (!ev.persisted) void clearWorkspaceTabId();
});

const AUTO_SYNC_STALE_MS = 5 * 60 * 1000;

function maybeSyncIfStale(): void {
  if (!ui.state || ui.state.screen !== 'unlocked' || ui.state.syncing) return;
  const prevSyncedAt = ui.state.syncedAt;
  const prevOffline = ui.state.offline;
  const prevNoteKind = ui.state.serverNote?.kind;
  void rpc<{ ok: boolean; state?: PopupStateSnapshot }>({
    type: 'sync',
    syncOriginId: TAB_ORIGIN_ID,
    ifStaleMs: AUTO_SYNC_STALE_MS,
  }).then((res) => {
    if (!res?.state) return;
    if (
      res.state.screen !== 'unlocked' ||
      res.state.syncedAt !== prevSyncedAt ||
      res.state.offline !== prevOffline ||
      res.state.serverNote?.kind !== prevNoteKind
    ) {
      void refreshState(res.state.screen === 'unlocked');
    }
  });
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) maybeSyncIfStale();
});

ext.runtime.onMessage?.addListener((msg: unknown, sender: { id?: string; tab?: unknown }) => {
  if (sender.id !== ext.runtime.id || sender.tab) return;
  const ev = msg as { type?: string; source?: string; originId?: string } | null;
  if (ev?.type !== 'stateChanged') return;
  if (ev.source === 'sync' && ev.originId === TAB_ORIGIN_ID) return;
  void refreshState(true, { fromStateChanged: true });
});

void registerWorkspaceTabId();
void refreshState(true).then(() => maybeSyncIfStale());
