/**
 * Pure DOM-builder views for Wave 3 Vault Ops popup panels:
 * 1. Trash (move to trash, restore, permanent delete with explicit confirmation)
 * 2. Folders management (create, filter, rename, delete with explicit confirmation, item meta patch)
 * 3. Item editor extensions (custom fields with hidden masking, URI match modes with regex
 *    disabled, and shared organization login create/edit respecting viewPassword:false)
 *
 * Security invariants:
 * - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` usage: `createElement` + `textContent` only.
 * - Zero inline `style=` attributes: all styles resolve to existing anchor tokens in `home.css`.
 * - Destructive actions (permanent delete, delete folder) require a second confirmation click.
 * - URI match mode 4 (Regex) is excluded from every selector for safety.
 * - `resetVaultOpsState` wipes all drafts, hidden values, passwords, and pending confirmations.
 */

import type { UriMatchEntry } from '../background/vault-ops.js';
import type { UriMatchResult } from '../core/uri-match.js';
import type { CustomFieldType, PlainCustomField } from '../crypto/custom-fields.js';
import type { SharedOrganisationSummary, TrashedItemSummary, VaultItemSummary } from '../types/vault.js';
import { itemTypeLabel } from './home-helpers.js';

export type VaultOpsTab = 'trash' | 'folders' | 'editor';
export type EditorMode = 'fields' | 'org';

export interface VaultOpsFolderRecord {
  id: string;
  name: string;
  revisionDate?: string | null;
}

export interface VaultOpsDraftField {
  localId: string;
  name: string;
  value: string;
  type: CustomFieldType;
  linkedId?: number | null;
  revealed: boolean;
}

export interface VaultOpsDraftUri {
  localId: string;
  uri: string;
  match: number | null;
}

export interface VaultOpsState {
  tab: VaultOpsTab;
  locked: boolean;
  busy: boolean;
  error: string;
  notice: string;
  noticeKind: 'info' | 'good' | 'bad';

  // 1. Trash
  trashedItems: TrashedItemSummary[];
  trashLoading: boolean;
  trashLoaded: boolean;
  trashConfirmId: string;

  // 2. Folders
  folders: VaultOpsFolderRecord[];
  folderFilter: string;
  newFolderName: string;
  renameFolderId: string;
  renameFolderDraft: string;
  deleteFolderConfirmId: string;
  metaItemId: string;
  metaFolderId: string;
  metaFavorite: boolean;

  // 3. Editor (custom fields, URI match modes, shared org login)
  editorMode: EditorMode;
  editorItemId: string;
  fields: VaultOpsDraftField[];
  uris: VaultOpsDraftUri[];
  uriTestUrl: string;
  uriMatchResults: Array<UriMatchResult & { index: number }> | null;

  // Shared org login draft
  orgAction: 'create' | 'edit';
  orgId: string;
  orgCollectionId: string;
  orgName: string;
  orgUsername: string;
  orgPassword: string;
  orgTotp: string;
  orgNotes: string;
  orgUri: string;
  orgUriMatch: number | null;
  orgFavorite: boolean;
  orgPasswordRevealed: boolean;
}

export const VAULT_OPS_TABS: readonly { id: VaultOpsTab; label: string; desc: string }[] = [
  { id: 'trash', label: 'Trash', desc: 'Restore items or permanently delete with confirmation' },
  { id: 'folders', label: 'Folders', desc: 'Create, filter, rename, delete & organize items' },
  { id: 'editor', label: 'Fields, URIs & Shared', desc: 'Custom fields, URI match modes & org logins' },
];

/** Safe URI match modes (mode 4 Regex intentionally excluded). */
export const SAFE_URI_MATCH_MODES: readonly { value: string; label: string; code: number | null }[] = [
  { value: '', label: 'Default', code: null },
  { value: '0', label: '0 · Base domain', code: 0 },
  { value: '1', label: '1 · Host', code: 1 },
  { value: '2', label: '2 · Starts with', code: 2 },
  { value: '3', label: '3 · Exact', code: 3 },
  { value: '5', label: '5 · Never', code: 5 },
];

let localSeq = 0;
function nextLocalId(prefix: string): string {
  localSeq += 1;
  return `${prefix}-${localSeq}`;
}

export function isVaultOpsTab(val: string | undefined): val is VaultOpsTab {
  return val === 'trash' || val === 'folders' || val === 'editor';
}

export function isSafeUriMatchMode(code: number | null | undefined): boolean {
  return (
    code === null ||
    code === undefined ||
    code === 0 ||
    code === 1 ||
    code === 2 ||
    code === 3 ||
    code === 5
  );
}

export function normalizeUriMatchCode(raw: string): number | null {
  if (raw === '') return null;
  const n = Number(raw);
  if (n === 0 || n === 1 || n === 2 || n === 3 || n === 5) return n;
  return null;
}

export function createVaultOpsState(defaultOrgId = ''): VaultOpsState {
  return {
    tab: 'trash',
    locked: false,
    busy: false,
    error: '',
    notice: '',
    noticeKind: 'info',

    trashedItems: [],
    trashLoading: false,
    trashLoaded: false,
    trashConfirmId: '',

    folders: [],
    folderFilter: '',
    newFolderName: '',
    renameFolderId: '',
    renameFolderDraft: '',
    deleteFolderConfirmId: '',
    metaItemId: '',
    metaFolderId: '',
    metaFavorite: false,

    editorMode: 'fields',
    editorItemId: '',
    fields: [],
    uris: [],
    uriTestUrl: '',
    uriMatchResults: null,

    orgAction: 'create',
    orgId: defaultOrgId,
    orgCollectionId: '',
    orgName: '',
    orgUsername: '',
    orgPassword: '',
    orgTotp: '',
    orgNotes: '',
    orgUri: '',
    orgUriMatch: null,
    orgFavorite: false,
    orgPasswordRevealed: false,
  };
}

/** Wipe transient secrets, drafts, and pending confirmations on tab switch. */
export function clearVaultOpsTransientSecrets(state: VaultOpsState): void {
  state.trashedItems = [];
  state.trashLoading = false;
  state.trashLoaded = false;
  state.trashConfirmId = '';
  state.deleteFolderConfirmId = '';
  state.renameFolderId = '';
  state.renameFolderDraft = '';
  state.newFolderName = '';

  state.fields = [];
  state.uris = [];
  state.uriTestUrl = '';
  state.uriMatchResults = null;

  state.orgName = '';
  state.orgUsername = '';
  state.orgPassword = '';
  state.orgTotp = '';
  state.orgNotes = '';
  state.orgUri = '';
  state.orgUriMatch = null;
  state.orgFavorite = false;
  state.orgPasswordRevealed = false;
}

/** Full state wipe on close, lock, or sign-out. */
export function resetVaultOpsState(state: VaultOpsState): void {
  state.locked = false;
  state.busy = false;
  state.error = '';
  state.notice = '';
  state.noticeKind = 'info';

  state.folders = [];
  state.folderFilter = '';
  state.metaItemId = '';
  state.metaFolderId = '';
  state.metaFavorite = false;
  state.editorItemId = '';
  state.orgCollectionId = '';

  clearVaultOpsTransientSecrets(state);
}

/** Serialize draft custom fields into the wire format expected by vaultSaveCustomFields. */
export function toPlainCustomFields(fields: readonly VaultOpsDraftField[]): PlainCustomField[] {
  return fields.map((f) => {
    const out: PlainCustomField = {
      name: f.name.trim(),
      value: f.type === 2 ? (f.value === 'true' ? 'true' : 'false') : f.value,
      type: f.type,
    };
    if (f.type === 3 && typeof f.linkedId === 'number') {
      out.linkedId = f.linkedId;
    }
    return out;
  });
}

export function canSaveCustomFields(fields: readonly VaultOpsDraftField[]): boolean {
  if (fields.length === 0) return true;
  return fields.every((f) => f.name.trim().length > 0);
}

export function toUriMatchEntries(uris: readonly VaultOpsDraftUri[]): UriMatchEntry[] {
  return uris
    .filter((u) => u.uri.trim().length > 0)
    .map((u) => ({
      uri: u.uri.trim(),
      match: isSafeUriMatchMode(u.match) ? u.match : null,
    }));
}

/** Compact Settings entry card linking to Trash, Folders, and Editor panels. */
export function renderVaultOpsSettingsEntry(): string {
  const rows = VAULT_OPS_TABS.map(
    (t) =>
      `<button type="button" class="tools-menu-row" data-act="openVaultOps" data-x="${t.id}"><span class="tools-menu-tx">${t.label}<small>${t.desc}</small></span><span class="tools-menu-go" aria-hidden="true">Open</span></button>`,
  ).join('');
  return `<div class="v3-card" aria-label="Vault management"><h3>Vault management</h3><div class="tools-menu-list">${rows}</div></div>`;
}

export interface VaultOpsActions {
  onBack(): void;
  onSelectTab(tab: VaultOpsTab): void;

  // Trash
  onTrashItem(itemId: string): void;
  onRestoreCipher(itemId: string): void;
  onRequestPermanentDelete(itemId: string): void;
  onCancelPermanentDelete(): void;
  onConfirmPermanentDelete(itemId: string): void;

  // Folders
  onCreateFolder(name: string): void;
  onStartRenameFolder(folderId: string): void;
  onCancelRenameFolder(): void;
  onSaveRenameFolder(folderId: string, name: string): void;
  onRequestDeleteFolder(folderId: string): void;
  onCancelDeleteFolder(): void;
  onConfirmDeleteFolder(folderId: string): void;
  onApplyCipherMeta(itemId: string, folderId: string | null, favorite: boolean): void;

  // Editor: fields & URIs
  onSelectEditorMode(mode: EditorMode): void;
  onSelectEditorItem(itemId: string): void;
  onAddField(): void;
  onRemoveField(localId: string): void;
  onToggleFieldReveal(localId: string): void;
  onSaveCustomFields(): void;
  onAddUri(): void;
  onRemoveUri(localId: string): void;
  onTestUriMatch(): void;
  onRenderOnly(): void;

  // Shared org login
  onSelectOrgAction(action: 'create' | 'edit'): void;
  onToggleOrgPasswordReveal(): void;
  onSubmitOrgLogin(): void;
}

export interface VaultOpsRenderContext {
  doc: Document;
  state: VaultOpsState;
  items: readonly VaultItemSummary[];
  organizations: readonly SharedOrganisationSummary[];
  actions: VaultOpsActions;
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

function renderStatusBox(doc: Document, state: VaultOpsState): HTMLElement | null {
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
    el(doc, 'p', undefined, 'Unlock your vault to manage Trash, Folders, custom fields, URI match modes, or shared logins.'),
  );
  return card;
}

function buildUriMatchSelect(
  doc: Document,
  selected: number | null,
  ariaLabel: string,
  onChange: (code: number | null) => void,
): HTMLSelectElement {
  const sel = el(doc, 'select', 'tools-sel');
  sel.setAttribute('aria-label', ariaLabel);
  const effective = isSafeUriMatchMode(selected) ? selected : null;
  for (const mode of SAFE_URI_MATCH_MODES) {
    const opt = el(doc, 'option', undefined, mode.label);
    opt.value = mode.value;
    opt.selected = effective === mode.code;
    sel.appendChild(opt);
  }
  sel.addEventListener('change', () => onChange(normalizeUriMatchCode(sel.value)));
  return sel;
}

export function formatDeletedDate(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return 'Unknown date';
  return new Date(ts).toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function renderTrashPanel(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const warnCard = el(doc, 'div', 'v3-card bad');
  warnCard.appendChild(el(doc, 'h3', undefined, 'Permanent deletion'));
  warnCard.appendChild(
    el(doc, 'p', undefined, 'Items in Trash are removed after 30 days. Purging an item cannot be undone.'),
  );
  pad.appendChild(warnCard);

  // Real trashed items list backed by vaultListTrash.
  const trashCard = el(doc, 'div', 'v3-card');
  trashCard.id = 'vo-trash-list';
  const trashedCount = state.trashedItems.length;
  trashCard.appendChild(
    el(doc, 'h3', undefined, trashedCount > 0 ? `Trash (${trashedCount})` : 'Trash'),
  );

  if (state.trashLoading && trashedCount === 0) {
    const loading = el(doc, 'p', 'tools-fine', 'Loading Trash…');
    loading.id = 'vo-trash-loading';
    loading.setAttribute('role', 'status');
    loading.setAttribute('aria-live', 'polite');
    trashCard.appendChild(loading);
  } else if (trashedCount === 0) {
    const empty = el(
      doc,
      'p',
      'tools-fine',
      'Trash is empty. Deleted items stay here for 30 days before Vaultwarden removes them.',
    );
    empty.id = 'vo-trash-empty';
    trashCard.appendChild(empty);
  } else {
    const list = el(doc, 'div', 'tools-list');
    for (const it of state.trashedItems) {
      const itemName = it.name || it.host || it.id;
      const isLocked = it.locked === true;
      const row = el(doc, 'div', 'vo-cf-row');
      row.setAttribute('data-vo-trash-item', it.id);

      const tx = el(doc, 'div', 'tools-item-tx');
      tx.appendChild(el(doc, 'span', 'tools-item-nm', itemName));
      const metaParts: string[] = [];
      if (it.username) metaParts.push(it.username);
      metaParts.push(itemTypeLabel(it.type));
      if (isLocked && it.shared && it.organisation) metaParts.push(it.organisation);
      metaParts.push(`Deleted ${formatDeletedDate(it.deletedDate)}`);
      tx.appendChild(el(doc, 'span', 'tools-item-sub', metaParts.join(' · ')));
      row.appendChild(tx);

      if (isLocked || it.shared) {
        const meta = el(doc, 'div', 'vo-field-meta');
        if (isLocked) {
          meta.appendChild(el(doc, 'span', 'pill-badge warn', 'Locked'));
        } else if (it.shared) {
          meta.appendChild(el(doc, 'span', 'pill-badge warn', it.organisation || 'Shared'));
        }
        row.appendChild(meta);
      }

      if (!isLocked && state.trashConfirmId === it.id) {
        const ask = el(doc, 'div', 'v3-card bad');
        ask.id = 'vo-trash-confirm';
        ask.setAttribute('role', 'alert');
        ask.appendChild(
          el(
            doc,
            'p',
            undefined,
            `Permanently delete "${itemName}"? This removes it from your vault and server immediately. There is no undo.`,
          ),
        );
        const btns = el(doc, 'div', 'vo-confirm-btns');
        const confirmBtn = btn(
          doc,
          'Confirm delete',
          'btn danger',
          () => actions.onConfirmPermanentDelete(it.id),
          state.busy,
        );
        confirmBtn.id = 'vo-trash-confirm-yes';
        confirmBtn.setAttribute('aria-label', `Confirm permanent delete of ${itemName}`);
        const cancelBtn = btn(
          doc,
          'Cancel',
          'btn quiet',
          () => actions.onCancelPermanentDelete(),
          state.busy,
        );
        cancelBtn.id = 'vo-trash-confirm-no';
        cancelBtn.setAttribute('aria-label', `Cancel deleting ${itemName}`);
        btns.appendChild(confirmBtn);
        btns.appendChild(cancelBtn);
        ask.appendChild(btns);
        row.appendChild(ask);
      } else {
        const acts = el(doc, 'div', 'tools-row-actions');
        const restoreBtn = btn(
          doc,
          'Restore',
          'btn quiet tools-btn-inline',
          () => actions.onRestoreCipher(it.id),
          state.busy,
        );
        restoreBtn.setAttribute('aria-label', `Restore ${itemName}`);
        restoreBtn.setAttribute('data-vo-trash-restore', it.id);
        acts.appendChild(restoreBtn);
        if (!isLocked) {
          const purgeBtn = btn(
            doc,
            'Delete permanently',
            'btn quiet tools-btn-inline vo-btn-danger-txt',
            () => actions.onRequestPermanentDelete(it.id),
            state.busy,
          );
          purgeBtn.setAttribute('aria-label', `Delete ${itemName} permanently`);
          purgeBtn.setAttribute('data-vo-trash-delete', it.id);
          acts.appendChild(purgeBtn);
        }
        row.appendChild(acts);
      }
      list.appendChild(row);
    }
    trashCard.appendChild(list);
  }
  pad.appendChild(trashCard);

  // Move an active item to Trash
  const activeCard = el(doc, 'div', 'v3-card');
  activeCard.appendChild(el(doc, 'h3', undefined, 'Active items'));
  const activeList = el(doc, 'div', 'tools-list');
  const trashedIds = new Set(state.trashedItems.map((it) => it.id));
  const activeItems = items.filter((it) => !trashedIds.has(it.id));
  if (activeItems.length === 0) {
    activeList.appendChild(el(doc, 'p', 'tools-fine', 'No active items available.'));
  } else {
    for (const it of activeItems.slice(0, 30)) {
      const row = el(doc, 'div', 'tools-item');
      const tx = el(doc, 'div', 'tools-item-tx');
      tx.appendChild(el(doc, 'span', 'tools-item-nm', it.name || it.host || it.id));
      tx.appendChild(el(doc, 'span', 'tools-item-sub', it.username || it.host || ''));
      row.appendChild(tx);
      if (it.shared) {
        row.appendChild(el(doc, 'span', 'pill-badge warn', it.organisation || 'Shared'));
      }
      row.appendChild(
        btn(
          doc,
          'Move to Trash',
          'btn quiet tools-btn-inline',
          () => actions.onTrashItem(it.id),
          state.busy,
        ),
      );
      activeList.appendChild(row);
    }
  }
  activeCard.appendChild(activeList);
  pad.appendChild(activeCard);

  return pad;
}

function renderFoldersPanel(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  // Create folder
  const addCard = el(doc, 'div', 'v3-card');
  addCard.appendChild(el(doc, 'h3', undefined, 'New folder'));
  const addRow = el(doc, 'div', 'vo-inline-row');
  const newInp = el(doc, 'input', 'tools-inp');
  newInp.id = 'vo-folder-new';
  newInp.type = 'text';
  newInp.placeholder = 'e.g. Infrastructure';
  newInp.setAttribute('aria-label', 'New folder name');
  newInp.value = state.newFolderName;

  const addBtn = btn(
    doc,
    'Add',
    'btn solid tools-btn-sm',
    () => actions.onCreateFolder(state.newFolderName.trim()),
    state.busy || state.newFolderName.trim().length === 0,
  );
  addBtn.id = 'vo-folder-add-btn';
  newInp.addEventListener('input', () => {
    state.newFolderName = newInp.value;
    addBtn.disabled = state.busy || newInp.value.trim().length === 0;
  });
  addRow.appendChild(newInp);
  addRow.appendChild(addBtn);
  addCard.appendChild(addRow);
  pad.appendChild(addCard);

  // Filter & list folders
  const listCard = el(doc, 'div', 'v3-card');
  listCard.appendChild(el(doc, 'h3', undefined, 'Folders'));
  const filterFld = el(doc, 'div', 'tools-fld');
  const filterLbl = el(doc, 'label', undefined, 'Filter folders');
  filterLbl.setAttribute('for', 'vo-folder-filter');
  const filterInp = el(doc, 'input', 'tools-inp');
  filterInp.id = 'vo-folder-filter';
  filterInp.type = 'search';
  filterInp.placeholder = 'Filter by name';
  filterInp.value = state.folderFilter;
  filterInp.addEventListener('input', () => {
    state.folderFilter = filterInp.value;
    actions.onRenderOnly();
  });
  filterFld.appendChild(filterLbl);
  filterFld.appendChild(filterInp);
  listCard.appendChild(filterFld);

  const query = state.folderFilter.trim().toLowerCase();
  const visible = query
    ? state.folders.filter((f) => f.name.toLowerCase().includes(query))
    : state.folders;

  const fList = el(doc, 'div', 'tools-list');
  if (visible.length === 0) {
    fList.appendChild(
      el(
        doc,
        'p',
        'tools-fine',
        state.folders.length === 0
          ? 'Create a folder above to organize your vault items.'
          : 'No folders match this filter.',
      ),
    );
  } else {
    for (const folder of visible) {
      if (state.renameFolderId === folder.id) {
        const editRow = el(doc, 'div', 'vo-inline-row');
        const rInp = el(doc, 'input', 'tools-inp');
        rInp.id = 'vo-folder-rename-input';
        rInp.type = 'text';
        rInp.value = state.renameFolderDraft;
        rInp.setAttribute('aria-label', 'Rename folder');
        const saveBtn = btn(
          doc,
          'Save',
          'btn solid tools-btn-sm',
          () => actions.onSaveRenameFolder(folder.id, state.renameFolderDraft.trim()),
          state.busy || state.renameFolderDraft.trim().length === 0,
        );
        saveBtn.id = 'vo-folder-rename-save';
        rInp.addEventListener('input', () => {
          state.renameFolderDraft = rInp.value;
          saveBtn.disabled = state.busy || rInp.value.trim().length === 0;
        });
        editRow.appendChild(rInp);
        editRow.appendChild(saveBtn);
        editRow.appendChild(
          btn(doc, 'Cancel', 'btn quiet tools-btn-sm', () => actions.onCancelRenameFolder(), state.busy),
        );
        fList.appendChild(editRow);
      } else {
        const row = el(doc, 'div', 'vo-folder-row');
        row.appendChild(el(doc, 'span', 'vo-folder-nm', folder.name));
        row.appendChild(
          btn(
            doc,
            'Rename',
            'btn quiet tools-btn-inline',
            () => actions.onStartRenameFolder(folder.id),
            state.busy,
          ),
        );
        const delBtn = btn(
          doc,
          'Delete',
          'btn quiet tools-btn-inline vo-btn-danger-txt',
          () => actions.onRequestDeleteFolder(folder.id),
          state.busy,
        );
        delBtn.setAttribute('aria-label', `Delete folder ${folder.name}`);
        row.appendChild(delBtn);
        fList.appendChild(row);
      }
    }
  }
  listCard.appendChild(fList);
  listCard.appendChild(
    el(doc, 'p', 'tools-fine', 'Deleting a folder keeps all of its items in your vault under No folder.'),
  );
  pad.appendChild(listCard);

  // Explicit folder-delete confirmation step
  if (state.deleteFolderConfirmId) {
    const folder = state.folders.find((f) => f.id === state.deleteFolderConfirmId);
    const ask = el(doc, 'div', 'v3-card bad');
    ask.id = 'vo-folder-confirm';
    ask.setAttribute('role', 'alert');
    ask.appendChild(el(doc, 'h3', undefined, 'Delete folder?'));
    ask.appendChild(
      el(
        doc,
        'p',
        undefined,
        `Delete "${folder?.name || state.deleteFolderConfirmId}"? Items inside will stay in your vault under No folder.`,
      ),
    );
    const btns = el(doc, 'div', 'vo-confirm-btns');
    const yesBtn = btn(
      doc,
      'Delete folder',
      'btn danger',
      () => actions.onConfirmDeleteFolder(state.deleteFolderConfirmId),
      state.busy,
    );
    yesBtn.id = 'vo-folder-confirm-yes';
    const noBtn = btn(
      doc,
      'Cancel',
      'btn quiet',
      () => actions.onCancelDeleteFolder(),
      state.busy,
    );
    noBtn.id = 'vo-folder-confirm-no';
    btns.appendChild(yesBtn);
    btns.appendChild(noBtn);
    ask.appendChild(btns);
    pad.appendChild(ask);
  }

  // Quick folder move & favorite patch
  if (items.length > 0) {
    const metaCard = el(doc, 'div', 'v3-card');
    metaCard.appendChild(el(doc, 'h3', undefined, 'Move item or mark favourite'));
    const iFld = el(doc, 'div', 'tools-fld');
    const iLbl = el(doc, 'label', undefined, 'Item');
    iLbl.setAttribute('for', 'vo-meta-item');
    const iSel = el(doc, 'select', 'tools-sel');
    iSel.id = 'vo-meta-item';
    for (const it of items) {
      const opt = el(doc, 'option', undefined, it.name || it.host || it.id);
      opt.value = it.id;
      opt.selected = (state.metaItemId || items[0]!.id) === it.id;
      iSel.appendChild(opt);
    }
    iSel.addEventListener('change', () => {
      state.metaItemId = iSel.value;
    });
    iFld.appendChild(iLbl);
    iFld.appendChild(iSel);
    metaCard.appendChild(iFld);

    const fFld = el(doc, 'div', 'tools-fld');
    const fLbl = el(doc, 'label', undefined, 'Target folder');
    fLbl.setAttribute('for', 'vo-meta-folder');
    const fSel = el(doc, 'select', 'tools-sel');
    fSel.id = 'vo-meta-folder';
    const noneOpt = el(doc, 'option', undefined, 'No folder');
    noneOpt.value = '';
    noneOpt.selected = state.metaFolderId === '';
    fSel.appendChild(noneOpt);
    for (const f of state.folders) {
      const opt = el(doc, 'option', undefined, f.name);
      opt.value = f.id;
      opt.selected = state.metaFolderId === f.id;
      fSel.appendChild(opt);
    }
    fSel.addEventListener('change', () => {
      state.metaFolderId = fSel.value;
    });
    fFld.appendChild(fLbl);
    fFld.appendChild(fSel);
    metaCard.appendChild(fFld);

    const favRow = el(doc, 'div', 'tools-opt');
    const favLbl = el(doc, 'label', undefined, 'Favourite');
    favLbl.setAttribute('for', 'vo-meta-fav');
    const favSw = el(doc, 'input', 'sw');
    favSw.id = 'vo-meta-fav';
    favSw.type = 'checkbox';
    favSw.checked = state.metaFavorite;
    favSw.addEventListener('change', () => {
      state.metaFavorite = favSw.checked;
    });
    favRow.appendChild(favLbl);
    favRow.appendChild(favSw);
    metaCard.appendChild(favRow);

    metaCard.appendChild(
      btn(
        doc,
        'Save item details',
        'btn tint tools-btn-wide',
        () =>
          actions.onApplyCipherMeta(
            state.metaItemId || items[0]!.id,
            state.metaFolderId || null,
            state.metaFavorite,
          ),
        state.busy,
      ),
    );
    pad.appendChild(metaCard);
  }

  return pad;
}

function renderFieldsAndUrisSection(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const wrap = el(doc, 'div', 'tools-stack');

  const selected = items.find((i) => i.id === state.editorItemId) ?? items[0] ?? null;
  const hidePasswords = Boolean(selected?.shared && selected?.viewPassword === false);

  const itemCard = el(doc, 'div', 'v3-card');
  const iFld = el(doc, 'div', 'tools-fld');
  const iLbl = el(doc, 'label', undefined, 'Vault item');
  iLbl.setAttribute('for', 'vo-editor-item');
  const iSel = el(doc, 'select', 'tools-sel');
  iSel.id = 'vo-editor-item';
  if (items.length === 0) {
    const opt = el(doc, 'option', undefined, 'No items available');
    opt.value = '';
    iSel.appendChild(opt);
  } else {
    for (const it of items) {
      const opt = el(doc, 'option', undefined, it.name || it.host || it.id);
      opt.value = it.id;
      opt.selected = selected?.id === it.id;
      iSel.appendChild(opt);
    }
  }
  iSel.addEventListener('change', () => actions.onSelectEditorItem(iSel.value));
  iFld.appendChild(iLbl);
  iFld.appendChild(iSel);
  itemCard.appendChild(iFld);

  if (selected?.shared) {
    const meta = el(doc, 'div', 'vo-field-meta');
    meta.appendChild(
      el(doc, 'span', 'pill-badge warn', selected.organisation ? `Shared · ${selected.organisation}` : 'Shared org'),
    );
    if (selected.viewPassword === false) {
      meta.appendChild(el(doc, 'span', 'pill-badge', 'Password hidden'));
    }
    itemCard.appendChild(meta);
  }
  wrap.appendChild(itemCard);

  // Custom fields card
  const cfCard = el(doc, 'div', 'v3-card');
  cfCard.appendChild(el(doc, 'h3', undefined, 'Custom fields'));
  const saveCfBtn = btn(
    doc,
    'Save custom fields',
    'btn solid tools-btn-wide',
    () => actions.onSaveCustomFields(),
    state.busy || !selected || !canSaveCustomFields(state.fields),
  );
  saveCfBtn.id = 'vo-cf-save';

  const cfList = el(doc, 'div', 'tools-stack');
  if (state.fields.length === 0) {
    cfList.appendChild(el(doc, 'p', 'tools-fine', 'Add text, hidden, or boolean fields for this item.'));
  } else {
    for (const field of state.fields) {
      const row = el(doc, 'div', 'vo-cf-row');
      const top = el(doc, 'div', 'vo-cf-top');
      const typeSel = el(doc, 'select', 'tools-sel');
      typeSel.setAttribute('aria-label', 'Field type');
      const typeOpts: Array<{ code: CustomFieldType; label: string }> = [
        { code: 0, label: 'Text' },
        { code: 1, label: 'Hidden' },
        { code: 2, label: 'Boolean' },
      ];
      if (field.type === 3) typeOpts.push({ code: 3, label: 'Linked' });
      for (const t of typeOpts) {
        const opt = el(doc, 'option', undefined, t.label);
        opt.value = String(t.code);
        opt.selected = field.type === t.code;
        typeSel.appendChild(opt);
      }
      typeSel.disabled = field.type === 3;
      typeSel.addEventListener('change', () => {
        field.type = Number(typeSel.value) as CustomFieldType;
        field.revealed = false;
        if (field.type === 2 && field.value !== 'true') field.value = 'false';
        actions.onRenderOnly();
      });

      const nameInp = el(doc, 'input', 'tools-inp');
      nameInp.type = 'text';
      nameInp.placeholder = 'Field name';
      nameInp.setAttribute('aria-label', 'Field name');
      nameInp.value = field.name;
      nameInp.addEventListener('input', () => {
        field.name = nameInp.value;
        saveCfBtn.disabled = state.busy || !selected || !canSaveCustomFields(state.fields);
      });

      top.appendChild(typeSel);
      top.appendChild(nameInp);
      top.appendChild(
        btn(doc, 'Remove', 'btn quiet tools-btn-inline', () => actions.onRemoveField(field.localId), state.busy),
      );
      row.appendChild(top);

      const valRow = el(doc, 'div', 'vo-cf-val');
      if (field.type === 2) {
        const bSel = el(doc, 'select', 'tools-sel');
        bSel.setAttribute('aria-label', 'Boolean value');
        for (const [val, label] of [
          ['true', 'True'],
          ['false', 'False'],
        ] as const) {
          const opt = el(doc, 'option', undefined, label);
          opt.value = val;
          opt.selected = (field.value === 'true') === (val === 'true');
          bSel.appendChild(opt);
        }
        bSel.addEventListener('change', () => {
          field.value = bSel.value;
        });
        valRow.appendChild(bSel);
      } else if (field.type === 3) {
        valRow.appendChild(el(doc, 'span', 'tools-fine', `Linked field ID: ${field.linkedId ?? 0}`));
      } else {
        const isHidden = field.type === 1;
        const valInp = el(doc, 'input', 'tools-inp');
        valInp.type = isHidden && (!field.revealed || hidePasswords) ? 'password' : 'text';
        valInp.autocomplete = 'off';
        valInp.placeholder = isHidden ? 'Hidden value' : 'Value';
        valInp.setAttribute('aria-label', isHidden ? 'Hidden field value' : 'Field value');
        valInp.disabled = isHidden && hidePasswords;
        valInp.value = valInp.disabled ? '' : field.value;
        valInp.addEventListener('input', () => {
          field.value = valInp.value;
        });
        valRow.appendChild(valInp);
        if (isHidden) {
          const revBtn = btn(
            doc,
            field.revealed && !hidePasswords ? 'Hide' : 'Reveal',
            'btn quiet tools-btn-inline',
            () => actions.onToggleFieldReveal(field.localId),
            state.busy || hidePasswords,
          );
          revBtn.setAttribute('aria-label', field.revealed ? 'Hide field value' : 'Reveal field value');
          valRow.appendChild(revBtn);
        }
      }
      row.appendChild(valRow);
      cfList.appendChild(row);
    }
  }
  cfCard.appendChild(cfList);
  cfCard.appendChild(
    btn(doc, 'Add custom field', 'btn tint tools-btn-wide', () => actions.onAddField(), state.busy || !selected),
  );
  cfCard.appendChild(saveCfBtn);
  wrap.appendChild(cfCard);

  // URI match modes card (mode 4 regex strictly disabled)
  const uriCard = el(doc, 'div', 'v3-card');
  uriCard.appendChild(el(doc, 'h3', undefined, 'Websites & URI match mode'));
  const uList = el(doc, 'div', 'tools-stack');
  if (state.uris.length === 0) {
    uList.appendChild(el(doc, 'p', 'tools-fine', 'Add websites to test how URL matching behaves.'));
  } else {
    for (let i = 0; i < state.uris.length; i += 1) {
      const entry = state.uris[i]!;
      const row = el(doc, 'div', 'vo-uri-row');
      const top = el(doc, 'div', 'vo-uri-top');
      const inp = el(doc, 'input', 'tools-inp');
      inp.type = 'url';
      inp.placeholder = 'https://example.test/login';
      inp.setAttribute('aria-label', 'Website URI');
      inp.value = entry.uri;
      inp.addEventListener('input', () => {
        entry.uri = inp.value;
      });
      top.appendChild(inp);
      top.appendChild(
        btn(doc, 'Remove', 'btn quiet tools-btn-inline', () => actions.onRemoveUri(entry.localId), state.busy),
      );
      row.appendChild(top);
      row.appendChild(
        buildUriMatchSelect(doc, entry.match, 'URI match mode', (code) => {
          entry.match = code;
        }),
      );
      const result = state.uriMatchResults?.find((r) => r.index === i);
      if (result) {
        row.appendChild(
          el(
            doc,
            'span',
            result.matched ? 'pill-badge good' : 'pill-badge',
            result.matched ? 'Match' : 'No match',
          ),
        );
      }
      uList.appendChild(row);
    }
  }
  uriCard.appendChild(uList);
  uriCard.appendChild(
    btn(doc, 'Add URI', 'btn tint tools-btn-wide', () => actions.onAddUri(), state.busy),
  );

  const testFld = el(doc, 'div', 'tools-fld');
  const testLbl = el(doc, 'label', undefined, 'Test page URL');
  testLbl.setAttribute('for', 'vo-uri-test-url');
  const testInp = el(doc, 'input', 'tools-inp');
  testInp.id = 'vo-uri-test-url';
  testInp.type = 'url';
  testInp.placeholder = 'https://sub.example.test/signin';
  testInp.value = state.uriTestUrl;
  testInp.addEventListener('input', () => {
    state.uriTestUrl = testInp.value;
  });
  testFld.appendChild(testLbl);
  testFld.appendChild(testInp);
  uriCard.appendChild(testFld);

  uriCard.appendChild(
    btn(
      doc,
      'Test URI match',
      'btn tint tools-btn-wide',
      () => actions.onTestUriMatch(),
      state.busy || state.uris.length === 0,
    ),
  );
  uriCard.appendChild(
    el(doc, 'p', 'tools-fine', 'Regex match (mode 4) stays disabled for safety.'),
  );
  wrap.appendChild(uriCard);

  return wrap;
}

function renderSharedOrgSection(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, items, organizations, actions } = ctx;
  const wrap = el(doc, 'div', 'tools-stack');

  const seg = el(doc, 'div', 'seg');
  seg.setAttribute('role', 'radiogroup');
  seg.setAttribute('aria-label', 'Shared login action');
  for (const [id, label] of [
    ['create', 'Create org login'],
    ['edit', 'Edit org login'],
  ] as const) {
    const rb = el(doc, 'button', undefined, label);
    rb.type = 'button';
    rb.setAttribute('role', 'radio');
    rb.setAttribute('aria-checked', String(state.orgAction === id));
    rb.addEventListener('click', () => actions.onSelectOrgAction(id));
    seg.appendChild(rb);
  }
  wrap.appendChild(seg);

  const sharedItems = items.filter((it) => it.shared);
  const targetShared =
    state.orgAction === 'edit'
      ? (sharedItems.find((i) => i.id === state.editorItemId) ?? sharedItems[0] ?? null)
      : null;
  const readOnlyItem = Boolean(
    state.orgAction === 'edit' &&
      (!targetShared || targetShared.sharedState === 'closed' || Boolean(targetShared.error)),
  );
  const hidePasswords = Boolean(state.orgAction === 'edit' && targetShared?.viewPassword === false);

  const canSubmit = () => {
    if (state.busy) return false;
    if (state.orgAction === 'edit') return Boolean(targetShared && !readOnlyItem && state.orgName.trim().length > 0);
    return (
      state.orgId.trim().length > 0 &&
      state.orgCollectionId.trim().length > 0 &&
      state.orgName.trim().length > 0
    );
  };

  const card = el(doc, 'div', 'v3-card');
  const submitBtn = btn(
    doc,
    state.orgAction === 'edit' ? 'Save shared login' : 'Create shared login',
    'btn solid tools-btn-wide',
    () => actions.onSubmitOrgLogin(),
    !canSubmit(),
  );
  submitBtn.id = 'vo-org-submit';

  if (state.orgAction === 'edit') {
    if (sharedItems.length === 0) {
      card.appendChild(el(doc, 'p', 'tools-fine', 'No shared organization logins in vault.'));
    } else {
      const sFld = el(doc, 'div', 'tools-fld');
      const sLbl = el(doc, 'label', undefined, 'Shared login');
      sLbl.setAttribute('for', 'vo-org-item');
      const sSel = el(doc, 'select', 'tools-sel');
      sSel.id = 'vo-org-item';
      for (const it of sharedItems) {
        const opt = el(doc, 'option', undefined, `${it.name} (${it.organisation || 'Org'})`);
        opt.value = it.id;
        opt.selected = targetShared?.id === it.id;
        sSel.appendChild(opt);
      }
      sSel.addEventListener('change', () => actions.onSelectEditorItem(sSel.value));
      sFld.appendChild(sLbl);
      sFld.appendChild(sSel);
      card.appendChild(sFld);
    }
    if (hidePasswords) {
      const notice = el(
        doc,
        'div',
        'tools-msg',
        'Hidden by organisation policy (viewPassword: false). Password and 2FA cannot be edited here.',
      );
      card.appendChild(notice);
    }
    if (readOnlyItem && targetShared) {
      const ro = el(
        doc,
        'div',
        'tools-msg bad',
        'This shared item is currently locked or unreadable and cannot be edited.',
      );
      card.appendChild(ro);
    }
  } else {
    const oFld = el(doc, 'div', 'tools-fld');
    const oLbl = el(doc, 'label', undefined, 'Organisation');
    oLbl.setAttribute('for', 'vo-org-id');
    if (organizations.length > 0) {
      const oSel = el(doc, 'select', 'tools-sel');
      oSel.id = 'vo-org-id';
      const blank = el(doc, 'option', undefined, 'Select organisation');
      blank.value = '';
      blank.selected = state.orgId === '';
      oSel.appendChild(blank);
      for (const org of organizations) {
        const opt = el(doc, 'option', undefined, org.state === 'closed' ? `${org.name} (locked)` : org.name);
        opt.value = org.id;
        opt.disabled = org.state === 'closed';
        opt.selected = state.orgId === org.id;
        oSel.appendChild(opt);
      }
      oSel.addEventListener('change', () => {
        state.orgId = oSel.value;
        submitBtn.disabled = !canSubmit();
      });
      oFld.appendChild(oLbl);
      oFld.appendChild(oSel);
    } else {
      const oInp = el(doc, 'input', 'tools-inp');
      oInp.id = 'vo-org-id';
      oInp.type = 'text';
      oInp.placeholder = 'Organisation ID';
      oInp.value = state.orgId;
      oInp.addEventListener('input', () => {
        state.orgId = oInp.value;
        submitBtn.disabled = !canSubmit();
      });
      oFld.appendChild(oLbl);
      oFld.appendChild(oInp);
    }
    card.appendChild(oFld);

    const cFld = el(doc, 'div', 'tools-fld');
    const cLbl = el(doc, 'label', undefined, 'Collection ID');
    cLbl.setAttribute('for', 'vo-org-col');
    const cInp = el(doc, 'input', 'tools-inp');
    cInp.id = 'vo-org-col';
    cInp.type = 'text';
    cInp.placeholder = 'Writable collection ID';
    cInp.value = state.orgCollectionId;
    cInp.addEventListener('input', () => {
      state.orgCollectionId = cInp.value;
      submitBtn.disabled = !canSubmit();
    });
    cFld.appendChild(cLbl);
    cFld.appendChild(cInp);
    card.appendChild(cFld);
  }

  const nFld = el(doc, 'div', 'tools-fld');
  const nLbl = el(doc, 'label', undefined, 'Name');
  nLbl.setAttribute('for', 'vo-org-name');
  const nInp = el(doc, 'input', 'tools-inp');
  nInp.id = 'vo-org-name';
  nInp.type = 'text';
  nInp.placeholder = 'Login name';
  nInp.disabled = readOnlyItem;
  nInp.value = state.orgName;
  nInp.addEventListener('input', () => {
    state.orgName = nInp.value;
    submitBtn.disabled = !canSubmit();
  });
  nFld.appendChild(nLbl);
  nFld.appendChild(nInp);
  card.appendChild(nFld);

  const uFld = el(doc, 'div', 'tools-fld');
  const uLbl = el(doc, 'label', undefined, 'Username');
  uLbl.setAttribute('for', 'vo-org-user');
  const uInp = el(doc, 'input', 'tools-inp');
  uInp.id = 'vo-org-user';
  uInp.type = 'text';
  uInp.placeholder = 'member@example.test';
  uInp.disabled = readOnlyItem;
  uInp.value = state.orgUsername;
  uInp.addEventListener('input', () => {
    state.orgUsername = uInp.value;
  });
  uFld.appendChild(uLbl);
  uFld.appendChild(uInp);
  card.appendChild(uFld);

  const pFld = el(doc, 'div', 'tools-fld');
  const pLbl = el(doc, 'label', undefined, 'Password');
  pLbl.setAttribute('for', 'vo-org-pw');
  const pRow = el(doc, 'div', 'vo-cf-val');
  const pInp = el(doc, 'input', 'tools-inp');
  pInp.id = 'vo-org-pw';
  pInp.type = state.orgPasswordRevealed && !hidePasswords ? 'text' : 'password';
  pInp.autocomplete = 'new-password';
  pInp.placeholder = hidePasswords ? 'Hidden by policy' : 'Password';
  pInp.disabled = readOnlyItem || hidePasswords;
  pInp.value = hidePasswords ? '' : state.orgPassword;
  pInp.addEventListener('input', () => {
    state.orgPassword = pInp.value;
  });
  const pRev = btn(
    doc,
    state.orgPasswordRevealed && !hidePasswords ? 'Hide' : 'Reveal',
    'btn quiet tools-btn-inline',
    () => actions.onToggleOrgPasswordReveal(),
    state.busy || readOnlyItem || hidePasswords,
  );
  pRev.id = 'vo-org-pw-reveal';
  pRow.appendChild(pInp);
  pRow.appendChild(pRev);
  pFld.appendChild(pLbl);
  pFld.appendChild(pRow);
  card.appendChild(pFld);

  const uriFld = el(doc, 'div', 'tools-fld');
  const uriLbl = el(doc, 'label', undefined, 'Website URI');
  uriLbl.setAttribute('for', 'vo-org-uri');
  const uriInp = el(doc, 'input', 'tools-inp');
  uriInp.id = 'vo-org-uri';
  uriInp.type = 'url';
  uriInp.placeholder = 'https://console.example.test';
  uriInp.disabled = readOnlyItem;
  uriInp.value = state.orgUri;
  uriInp.addEventListener('input', () => {
    state.orgUri = uriInp.value;
  });
  uriFld.appendChild(uriLbl);
  uriFld.appendChild(uriInp);
  const modeSel = buildUriMatchSelect(doc, state.orgUriMatch, 'Shared login URI match mode', (code) => {
    state.orgUriMatch = code;
  });
  modeSel.disabled = readOnlyItem;
  uriFld.appendChild(modeSel);
  card.appendChild(uriFld);

  const notesFld = el(doc, 'div', 'tools-fld');
  const notesLbl = el(doc, 'label', undefined, 'Notes');
  notesLbl.setAttribute('for', 'vo-org-notes');
  const notesInp = el(doc, 'textarea', 'tools-textarea');
  notesInp.id = 'vo-org-notes';
  notesInp.disabled = readOnlyItem;
  notesInp.value = state.orgNotes;
  notesInp.addEventListener('input', () => {
    state.orgNotes = notesInp.value;
  });
  notesFld.appendChild(notesLbl);
  notesFld.appendChild(notesInp);
  card.appendChild(notesFld);

  card.appendChild(submitBtn);
  wrap.appendChild(card);

  return wrap;
}

function renderEditorPanel(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, actions } = ctx;
  const pad = el(doc, 'div', 'v3-pad');
  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  const seg = el(doc, 'div', 'seg');
  seg.setAttribute('role', 'radiogroup');
  seg.setAttribute('aria-label', 'Editor mode');
  for (const [id, label] of [
    ['fields', 'Fields & URIs'],
    ['org', 'Shared org login'],
  ] as const) {
    const rb = el(doc, 'button', undefined, label);
    rb.type = 'button';
    rb.setAttribute('role', 'radio');
    rb.setAttribute('aria-checked', String(state.editorMode === id));
    rb.addEventListener('click', () => actions.onSelectEditorMode(id));
    seg.appendChild(rb);
  }
  pad.appendChild(seg);

  pad.appendChild(
    state.editorMode === 'fields'
      ? renderFieldsAndUrisSection(ctx)
      : renderSharedOrgSection(ctx),
  );
  return pad;
}

export function createDraftField(type: CustomFieldType = 0): VaultOpsDraftField {
  return {
    localId: nextLocalId('cf'),
    name: '',
    value: type === 2 ? 'false' : '',
    type,
    revealed: false,
  };
}

export function createDraftUri(uri = '', match: number | null = null): VaultOpsDraftUri {
  return {
    localId: nextLocalId('uri'),
    uri,
    match: isSafeUriMatchMode(match) ? match : null,
  };
}

/** Build the complete Vault Ops view DOM tree without `innerHTML` or inline styles. */
export function buildVaultOpsView(ctx: VaultOpsRenderContext): HTMLElement {
  const { doc, state, items, actions } = ctx;
  const root = el(doc, 'div', 'v tools-root');

  const plate = el(doc, 'section', 'plate hue own tools-plate');
  const dh = el(doc, 'div', 'dh');
  const backBtn = btn(doc, 'Back', 'btn bare tools-btn-inline', () => actions.onBack());
  backBtn.setAttribute('data-act', 'vaultOpsBack');
  backBtn.setAttribute('aria-label', 'Back to Settings');
  dh.appendChild(backBtn);

  const meta = VAULT_OPS_TABS.find((t) => t.id === state.tab) ?? VAULT_OPS_TABS[0]!;
  dh.appendChild(el(doc, 'h1', 'tools-title', meta.label));
  dh.appendChild(el(doc, 'span', 'tools-badge', 'Vault ops'));
  plate.appendChild(dh);

  if (state.tab === 'editor' && state.editorMode === 'org' && state.orgAction === 'edit') {
    const shared = items.find((i) => i.id === state.editorItemId && i.shared);
    if (shared) {
      const banner = el(doc, 'div', 'vo-org-banner');
      banner.appendChild(el(doc, 'span', undefined, 'Shared'));
      banner.appendChild(el(doc, 'b', undefined, shared.organisation || 'Organisation'));
      plate.appendChild(banner);
    }
  }
  root.appendChild(plate);

  const subtabs = el(doc, 'div', 'tools-subtabs');
  subtabs.setAttribute('role', 'tablist');
  subtabs.setAttribute('aria-label', 'Vault management sections');
  for (const t of VAULT_OPS_TABS) {
    const tb = el(doc, 'button', undefined, t.label === 'Fields, URIs & Shared' ? 'Fields & Org' : t.label);
    tb.type = 'button';
    tb.setAttribute('role', 'tab');
    tb.setAttribute('data-vo-tab', t.id);
    tb.setAttribute('aria-selected', String(state.tab === t.id));
    tb.addEventListener('click', () => actions.onSelectTab(t.id));
    subtabs.appendChild(tb);
  }
  root.appendChild(subtabs);

  const scroll = el(doc, 'div', 'tools-scroll');
  if (state.locked) {
    const pad = el(doc, 'div', 'v3-pad');
    pad.appendChild(renderLockedCard(doc));
    scroll.appendChild(pad);
  } else if (state.tab === 'trash') {
    scroll.appendChild(renderTrashPanel(ctx));
  } else if (state.tab === 'folders') {
    scroll.appendChild(renderFoldersPanel(ctx));
  } else {
    scroll.appendChild(renderEditorPanel(ctx));
  }
  root.appendChild(scroll);

  return root;
}
