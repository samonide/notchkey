// Pure logic for the add/edit personal login form, draft diffing, conflict rows, and edit blockers.
import type { LoginChanges, LoginFormValues, LoginPart, UriChange } from '../crypto/save.js';
import type { AutoSaveEditPrefill } from '../types/autosave.js';
import type { PopupStateSnapshot, SaveForm, SaveProblem } from '../types/messages.js';
import type { SaveTextKey } from './save-texts.js';

export type SavePhase = 'edit' | 'saving' | 'checking' | 'unsure' | 'failed' | 'changed';
export type SaveLead = 'back' | 'oneFirst' | null;
export type SaveFailureKey =
  | 'nsOffline'
  | 'nsRefused'
  | 'nsPolicy'
  | 'nsSession'
  | 'nsServer'
  | 'nsStop'
  | 'nsCheck'
  | 'nsSelfCheck'
  | 'nsNoName'
  | 'nsLocal'
  | 'nsLong'
  | 'nsDisk'
  | 'nsKeys'
  | 'deleted'
  | 'unsureNo';
export type UnsureKey = 'unsure' | 'unsure2' | 'unsureWait';
export type DoorKey =
  | 'dShared'
  | 'dOld'
  | 'dUri'
  | 'dParts'
  | 'dKeys'
  | 'dStop'
  | 'dOffline'
  | 'dSignin';

export interface FormValues {
  name: string;
  user: string;
  pw: string;
  uris: string[];
  notes: string;
}

export interface UriRowState {
  was: string | null;
  uri: string;
}

export interface ConflictRow {
  v: string;
  swapped?: boolean;
}

export type ConflictKey = 'name' | 'user' | 'pw' | 'notes' | 'uris';

export interface SaveFormState {
  form: SaveForm;
  /** Item id when editing, null when adding a new login. */
  id: string | null;
  /** Revision from openForm; null for a new login. */
  baseRev: string | null;
  /** Server rev returned by background saver (optimistic concurrency). */
  rev: number;
  /** Original item name shown in "Edit {name}". */
  base0: string;
  /** Untouched host when started (used to return to the form on the same site). */
  host: string;
  /** Baseline form values (never includes secret pw unless user typed/generated one or swapped). */
  base: FormValues;
  /** Current editable form values. */
  v: FormValues;
  /** Row tracking for URI edits so untouched rows keep `was`. */
  uriRows: UriRowState[];
  /** Baseline URI strings for dirty comparison. */
  baseUris: string[];
  /** Whether the login already had a password on the server (so we know "removed" warning). */
  baseHasPw: boolean;
  /** Whether user explicitly touched the password field. */
  pwTouched: boolean;
  /** Whether this login asks for the master password. */
  reprompt: boolean;
  /** Quiet "Stays as it is: ..." summary. */
  keep: string;
  phase: SavePhase;
  why: SaveFailureKey | UnsureKey | null;
  httpStatus?: number | null;
  lead: SaveLead;
  gen: boolean;
  open: boolean;
  reveal: boolean;
  copied: boolean;
  noName: boolean;
  asking: boolean;
  slow: boolean;
  sentAt: number;
  checkAfter: number;
  theirs: Partial<Record<ConflictKey, ConflictRow>> | null;
  updated: ConflictKey[];
  showO: boolean;
  /** Server-reported revision when conflict happened (accepted on next Save). */
  conflictRev: string | null;
  /** Whether an auto-check already ran or is pending. */
  autoCheckPending: boolean;
  /** Draft belongs to a different site? Used when deciding whether to return straight to form. */
  dirtyAtOpen: boolean;
}

export function hostOf(url: string | null | undefined): string {
  if (!url) return '';
  const trimmed = url.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(/^[a-z][\w+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function originOf(url: string | null | undefined): string {
  if (!url) return '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

export function initialNewLoginValues(pageUrl: string | null): {
  name: string;
  host: string;
  uri: string;
} {
  const host = hostOf(pageUrl);
  const uri = originOf(pageUrl);
  return {
    name: host.replace(/^www\./i, ''),
    host,
    uri,
  };
}

export function keptSummary(values: Pick<LoginFormValues, 'hasTotp' | 'passkeys' | 'fields' | 'attachments'>): string {
  const parts: string[] = [];
  if (values.hasTotp) parts.push('2FA key');
  if (values.passkeys > 0) parts.push(values.passkeys === 1 ? 'passkey' : `${values.passkeys} passkeys`);
  if (values.fields > 0) parts.push(values.fields === 1 ? '1 custom field' : `${values.fields} custom fields`);
  if (values.attachments > 0) {
    parts.push(values.attachments === 1 ? '1 attachment' : `${values.attachments} attachments`);
  }
  return parts.join(', ');
}

export function cleanUris(uris: readonly string[]): string[] {
  return uris.filter((u) => u.trim().length > 0);
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function buildLoginChanges(s: Pick<SaveFormState, 'id' | 'base' | 'v' | 'uriRows' | 'baseUris' | 'pwTouched'>): LoginChanges {
  const changes: LoginChanges = {};
  if (s.v.name !== s.base.name) changes.name = s.v.name;
  if (s.v.user !== s.base.user) changes.username = s.v.user;
  if (s.v.notes !== s.base.notes) changes.notes = s.v.notes;
  if (s.pwTouched && (s.id === null ? s.v.pw !== '' : true)) {
    if (s.id !== null || s.v.pw !== '') {
      // Wait: if editing and user typed back the exact baseline pw we know, treat as untouched.
      if (!(s.base.pw !== '' && s.v.pw === s.base.pw)) {
        changes.password = s.v.pw;
      }
    }
  }
  const activeRows: UriChange[] = s.uriRows
    .filter((r) => r.uri.trim().length > 0)
    .map((r) => ({ was: r.was, uri: r.uri }));
  const curClean = activeRows.map((r) => r.uri);
  const changedUris =
    !sameList(curClean, s.baseUris) || activeRows.some((r, i) => r.was !== s.baseUris[i]);
  if (changedUris) {
    changes.uris = activeRows;
  }
  if (s.id === null && Object.keys(changes).length > 0) {
    if (changes.name === undefined && s.v.name.trim() !== '') {
      changes.name = s.v.name;
    }
    if (changes.uris === undefined && activeRows.length > 0) {
      changes.uris = activeRows.map((r) => ({ was: null, uri: r.uri }));
    }
  }
  return changes;
}

export function hasChanges(s: Pick<SaveFormState, 'id' | 'base' | 'v' | 'uriRows' | 'baseUris' | 'pwTouched'>): boolean {
  return Object.keys(buildLoginChanges(s)).length > 0;
}

export function isReadOnly(phase: SavePhase): boolean {
  return phase === 'saving' || phase === 'checking' || phase === 'unsure';
}

export function isRemovedField(
  s: Pick<SaveFormState, 'id' | 'base' | 'v' | 'baseHasPw' | 'pwTouched'>,
  key: 'user' | 'pw' | 'notes',
): boolean {
  if (!s.id) return false;
  if (key === 'pw') return s.baseHasPw && s.pwTouched && s.v.pw === '';
  return Boolean(s.base[key]) && !s.v[key];
}

export function hasNewPassword(s: Pick<SaveFormState, 'base' | 'v' | 'pwTouched'>): boolean {
  return s.pwTouched && s.v.pw !== '' && s.v.pw !== s.base.pw;
}

/**
 * Enter saves ONLY in normal edit mode, not right after unlock/reopen (`lead !== 'back'`),
 * with something changed, a non-empty name, no existing box/URI emptied, and a password on a new login.
 */
export function canEnterSave(s: SaveFormState): boolean {
  if (s.phase !== 'edit' || s.lead === 'back' || s.asking) return false;
  if (!hasChanges(s)) return false;
  if (!s.v.name.trim()) return false;
  if (isRemovedField(s, 'user') || isRemovedField(s, 'pw') || isRemovedField(s, 'notes')) return false;
  if (cleanUris(s.v.uris).length < cleanUris(s.baseUris).length) return false;
  if (!s.id && !s.v.pw) return false;
  return true;
}

/**
 * Applies a trusted Edit-handoff prefill from an auto-save encrypted draft onto a SaveFormState.
 * Marks password touched so Save works immediately through the verified round-trip save.ts engine.
 */
export function applyAutoSavePrefill(state: SaveFormState, prefill: AutoSaveEditPrefill): SaveFormState {
  const isNew = state.id === null;
  const nextUris = isNew ? [prefill.origin.replace(/\/+$/, '') + '/'] : state.v.uris;
  const nextUriRows = isNew ? nextUris.map((uri) => ({ was: null, uri })) : state.uriRows;
  const nextName = isNew ? prefill.name || prefill.host : state.v.name;
  const nextUser =
    isNew || (prefill.actionHint === 'login' && !state.v.user && prefill.username)
      ? prefill.username
      : state.v.user;
  return {
    ...state,
    v: {
      ...state.v,
      name: nextName,
      user: nextUser,
      pw: prefill.password,
      uris: nextUris,
    },
    uriRows: nextUriRows,
    pwTouched: true,
    lead: null,
  };
}

export function blockedDoorForState(st: PopupStateSnapshot | null): DoorKey | null {
  if (!st) return null;
  if (st.keyRotationWarning) return 'dKeys';
  if (st.syncStopped || st.serverNote?.kind === 'account') return 'dStop';
  if (st.needsSignIn) return 'dSignin';
  if (st.offline) return 'dOffline';
  return null;
}

export function blockedDoorForForm(blocked: 'keys_changed' | 'sync_stopped' | null): DoorKey | null {
  if (blocked === 'keys_changed') return 'dKeys';
  if (blocked === 'sync_stopped') return 'dStop';
  return null;
}

export function mapProblemToDoor(reason: SaveProblem): DoorKey | null {
  switch (reason) {
    case 'shared':
      return 'dShared';
    case 'old_format':
      return 'dOld';
    case 'bad_address':
      return 'dUri';
    case 'unknown_parts':
    case 'protection':
    case 'not_allowed':
    case 'not_login':
    case 'unreadable':
      return 'dParts';
    case 'keys_changed':
      return 'dKeys';
    case 'sync_stopped':
    case 'account_check':
      return 'dStop';
    case 'offline':
      return 'dOffline';
    case 'session':
      return 'dSignin';
    default:
      return null;
  }
}

export function mapProblemToFailure(reason: SaveProblem): SaveFailureKey {
  switch (reason) {
    case 'offline':
      return 'nsOffline';
    case 'too_big':
      return 'nsLong';
    case 'no_room':
      return 'nsDisk';
    case 'keys_changed':
      return 'nsKeys';
    case 'deleted':
      return 'deleted';
    case 'never_arrived':
      return 'unsureNo';
    case 'sync_stopped':
      return 'nsStop';
    case 'account_check':
      return 'nsCheck';
    case 'self_check':
      return 'nsSelfCheck';
    case 'no_name':
      return 'nsNoName';
    case 'policy':
      return 'nsPolicy';
    case 'session':
      return 'nsSession';
    case 'server':
      return 'nsServer';
    case 'refused':
      return 'nsRefused';
    default:
      return 'nsLocal';
  }
}

export function applyDraftChanges(
  base: FormValues,
  baseUris: string[],
  changes: LoginChanges,
  isNew = false,
): { v: FormValues; uriRows: UriRowState[]; pwTouched: boolean } {
  const uriRows: UriRowState[] = changes.uris
    ? changes.uris.map((r) => ({ was: r.was, uri: r.uri }))
    : baseUris.map((uri) => ({ was: isNew ? null : uri, uri }));
  const v: FormValues = {
    name: changes.name ?? base.name,
    user: changes.username ?? base.user,
    pw: changes.password ?? base.pw,
    uris: uriRows.length > 0 ? uriRows.map((r) => r.uri) : [''],
    notes: changes.notes ?? base.notes,
  };
  return {
    v,
    uriRows: uriRows.length > 0 ? uriRows : [{ was: null, uri: '' }],
    pwTouched: changes.password !== undefined,
  };
}

export function partToConflictKey(part: LoginPart): ConflictKey | null {
  switch (part) {
    case 'name':
      return 'name';
    case 'username':
      return 'user';
    case 'password':
      return 'pw';
    case 'notes':
      return 'notes';
    case 'uris':
      return 'uris';
    case 'totp':
      return null;
  }
}

export function buildConflicts(
  s: SaveFormState,
  current: LoginFormValues,
  changedParts: LoginPart[] | null,
): {
  theirs: Partial<Record<ConflictKey, ConflictRow>>;
  updated: ConflictKey[];
  nextBase: FormValues;
  nextBaseUris: string[];
  nextBaseHasPw: boolean;
  nextV: FormValues;
  nextUriRows: UriRowState[];
} {
  const theirs: Partial<Record<ConflictKey, ConflictRow>> = {};
  const updated: ConflictKey[] = [];
  const nextBase: FormValues = {
    name: current.name,
    user: current.username,
    pw: '',
    uris: [...current.uris],
    notes: current.notes,
  };
  const nextV: FormValues = { ...s.v, uris: [...s.v.uris] };
  const nextUriRows: UriRowState[] = s.uriRows.map((r) => ({ ...r }));

  const textMap: Array<['name' | 'user' | 'notes', LoginPart, string, string]> = [
    ['name', 'name', s.base.name, current.name],
    ['user', 'username', s.base.user, current.username],
    ['notes', 'notes', s.base.notes, current.notes],
  ];
  for (const [k, part, oldVal, curVal] of textMap) {
    const partChanged = changedParts === null || changedParts.includes(part);
    if (oldVal === curVal) {
      // On reopen or re-apply against the newer server revision (base === current),
      // keep conflict rows visible for any changed field that differs from the draft.
      if (partChanged && s.v[k] !== curVal) {
        theirs[k] = { v: curVal };
      }
      continue;
    }
    if (s.v[k] !== oldVal && s.v[k] !== curVal) {
      theirs[k] = { v: curVal };
    } else if (s.v[k] === oldVal) {
      nextV[k] = curVal;
      updated.push(k);
    }
  }

  const pwChanged = changedParts === null || changedParts.includes('password');
  if (pwChanged) {
    if (s.pwTouched) {
      theirs.pw = { v: '' };
    } else {
      updated.push('pw');
    }
  }

  const curUris = [...current.uris];
  const urisDiff = !sameList(s.baseUris, curUris);
  const urisChanged = changedParts === null || changedParts.includes('uris');
  if (urisDiff || urisChanged) {
    const userCur = cleanUris(s.v.uris);
    if (!urisDiff) {
      if (!sameList(userCur, curUris)) theirs.uris = { v: curUris.join('\n') };
    } else {
      const userTouched = !sameList(userCur, s.baseUris);
      if (userTouched && !sameList(userCur, curUris)) {
        theirs.uris = { v: curUris.join('\n') };
      } else if (!userTouched) {
        nextV.uris = curUris.length > 0 ? [...curUris] : [''];
        nextUriRows.splice(
          0,
          nextUriRows.length,
          ...(curUris.length > 0 ? curUris.map((u) => ({ was: u, uri: u })) : [{ was: null, uri: '' }]),
        );
        updated.push('uris');
      }
    }
  }

  return {
    theirs,
    updated,
    nextBase,
    nextBaseUris: curUris,
    nextBaseHasPw: current.hasPassword,
    nextV,
    nextUriRows,
  };
}

export function shouldArmAutoCheck(
  state: Pick<SaveFormState, 'phase' | 'why' | 'checkAfter'>,
): boolean {
  return state.phase === 'unsure' && state.why !== 'unsure2' && state.checkAfter > 0;
}

export function shouldAutoCheckOnOpen(
  state: Pick<SaveFormState, 'phase' | 'why' | 'checkAfter'>,
  now: number,
): boolean {
  return shouldArmAutoCheck(state) && state.checkAfter <= now;
}

export function shouldAutoReturnToForm(formHost: string, currentPageUrl: string | null, saving: boolean): boolean {
  if (saving) return true;
  const pageHost = hostOf(currentPageUrl);
  if (!formHost || !pageHost) return false;
  return formHost.toLowerCase() === pageHost.toLowerCase();
}

export function failureButtonKey(why: SaveFailureKey): SaveTextKey {
  return why;
}

/**
 * Computes the next active state label shown left of Save/Cancel.
 */
export function dockQuietStatus(s: SaveFormState): string {
  if (s.lead) return '';
  if (s.copied) return 'genCopied';
  if (hasChanges(s)) return 'stDirty';
  return s.id ? 'stIdle' : '';
}
