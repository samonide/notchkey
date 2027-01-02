// Background controller for Vaultwarden Secure Notes (type 2), Cards (type 3),
// and Identities (type 4) create/edit plus click-only Card/Identity fill dispatch.
//
// Security invariants:
// - Live session resolution per call (zero shared mutable session closures).
// - Checks isStillOpen() before and after async operations so locking mid-flight
//   never resurrects keys or dispatches stale writes/fills.
// - Wraps a fresh 64-byte itemKey (V1 `2.` or V2 `7.`) and zeros owned keys in finally.
// - Preserves unknown top-level/nested fields, attachments, fido2Credentials, and
//   untouched custom fields on edit via structuredClone(raw).
// - Never echoes secrets (card number, CVV, SSN, etc.) in errors, logs, or responses.
// - Click-only fill rejects locked, trashed, wrong-type, shared, and non-HTTP(S) URLs,
//   and dispatches one-shot to the target tab's top frame (frameId: 0) only.

import {
  fetchCipher as apiFetchCipher,
  NetworkError,
  sendCipher as apiSendCipher,
  ServerError,
  SessionEndedError,
} from '../api/client.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../crypto/bytes.js';
import { wrapV1KeyWithV2 } from '../crypto/cose.js';
import { decryptV1String, encryptV1 } from '../crypto/enc-v1.js';
import { isTrashedCipher } from '../crypto/folders.js';
import {
  buildCardCipherPayload,
  buildIdentityCipherPayload,
  buildSecureNoteCipherPayload,
  type CardDraft,
  type CardWarning,
  type CipherFieldDraft,
  type IdentityDraft,
  type ItemValidationErrorReason,
  type SecureNoteDraft,
} from '../crypto/save-items.js';
import { checkCipherProtection, isSharedCipher, unwrapCipherKey, type RawCipher, type UnwrappedUserKey } from '../crypto/vault.js';
import type { TabInfo } from '../platform/ext.js';

export type SaveItemKind = 'note' | 'card' | 'identity';
export type SaveItemDraft = SecureNoteDraft | CardDraft | IdentityDraft;

export type SaveItemsErrorCode =
  | 'locked'
  | 'item_not_found'
  | 'item_trashed'
  | 'shared_unsupported'
  | 'unsupported_format'
  | 'no_active_tab'
  | 'restricted_url'
  | 'origin_mismatch'
  | 'fill_unavailable'
  | 'fill_failed'
  | 'session_ended'
  | 'network_error'
  | 'server_error'
  | 'save_refused'
  | 'decrypt_failed'
  | 'reprompt_required'
  | 'conflict'
  | ItemValidationErrorReason;

export interface CardFillData {
  cardholderName: string | null;
  brand: string | null;
  number: string | null;
  expMonth: string | null;
  expYear: string | null;
  code: string | null;
}

export interface IdentityFillData {
  title: string | null;
  firstName: string | null;
  middleName: string | null;
  lastName: string | null;
  address1: string | null;
  address2: string | null;
  address3: string | null;
  city: string | null;
  state: string | null;
  postalCode: string | null;
  country: string | null;
  company: string | null;
  email: string | null;
  phone: string | null;
  ssn: string | null;
  username: string | null;
  passportNumber: string | null;
  licenseNumber: string | null;
}

export type SaveItemsWriteSession = {
  serverUrl: string;
  accessToken: string;
  userKey: UnwrappedUserKey;
};

export type SaveItemsReadSession = {
  userKey: UnwrappedUserKey;
  ciphers: readonly Record<string, unknown>[];
};

export interface SaveItemsTabsPort {
  query(info: {
    active?: boolean;
    currentWindow?: boolean;
    lastFocusedWindow?: boolean;
  }): Promise<TabInfo[]>;
  get?(tabId: number): Promise<TabInfo>;
  sendMessage?(tabId: number, message: unknown, options?: { frameId?: number }): Promise<unknown>;
}

export interface SaveItemsScriptingPort {
  executeScript(injection: {
    target: { tabId: number; frameIds?: number[] };
    files?: string[];
    world?: 'ISOLATED' | 'MAIN';
    injectImmediately?: boolean;
  }): Promise<Array<{ result?: unknown } | undefined> | undefined>;
}

export interface SaveItemsControllerDeps {
  getWriteSession(): Promise<SaveItemsWriteSession | null>;
  getReadSession(): Promise<SaveItemsReadSession | null>;
  fetch?: typeof fetch;
  tabs?: SaveItemsTabsPort;
  scripting?: SaveItemsScriptingPort;
  syncAfterWrite?: () => Promise<void>;
  hasRepromptAllowance?: (itemId: string) => boolean;
}

const CARD_KEYS = ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code'] as const;
const IDENTITY_KEYS = [
  'title',
  'firstName',
  'middleName',
  'lastName',
  'address1',
  'address2',
  'address3',
  'city',
  'state',
  'postalCode',
  'country',
  'company',
  'email',
  'phone',
  'ssn',
  'username',
  'passportNumber',
  'licenseNumber',
] as const;

const KIND_TO_TYPE: Record<SaveItemKind, 2 | 3 | 4> = {
  note: 2,
  card: 3,
  identity: 4,
};

const ERROR_MESSAGES: Record<SaveItemsErrorCode, string> = {
  locked: 'Vault is locked.',
  item_not_found: 'Item not found.',
  item_trashed: 'Cannot fill an item in the trash.',
  shared_unsupported: 'Shared organization items are not supported for this action.',
  unsupported_format: 'Unsupported item format.',
  no_active_tab: 'No active browser tab found.',
  restricted_url: 'Cannot fill on this page.',
  origin_mismatch: 'Active tab origin does not match the requested origin.',
  fill_unavailable: 'Tab fill messaging is unavailable.',
  fill_failed: 'Could not fill item on this page.',
  session_ended: 'Session ended. Please sign in again.',
  network_error: 'Could not reach the server.',
  server_error: 'Server error. Please try again.',
  save_refused: 'The server refused this change.',
  decrypt_failed: 'Could not decrypt item.',
  reprompt_required: 'Enter your master password.',
  conflict: 'This item was changed on another device. Synced the latest version — review and try again.',
  wrong_type: 'Item type does not match.',
  no_name: 'Name is required.',
  invalid_input: 'Invalid item request.',
  invalid_reprompt: 'Invalid reprompt setting.',
  invalid_secure_note_type: 'Invalid secure note type.',
  invalid_card_number: 'Invalid card number.',
  invalid_exp_month: 'Invalid expiration month.',
  invalid_exp_year: 'Invalid expiration year.',
  invalid_cvv: 'Invalid security code.',
  invalid_field: 'Invalid custom field.',
};

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const normalizeRevision = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

export const saveItemsErrorMessage = (code: SaveItemsErrorCode): string =>
  ERROR_MESSAGES[code] ?? 'Operation failed.';

const fail = (code: SaveItemsErrorCode): { ok: false; code: SaveItemsErrorCode; error: string } => ({
  ok: false,
  code,
  error: saveItemsErrorMessage(code),
});

function mapNetworkError(err: unknown): SaveItemsErrorCode {
  if (err instanceof SessionEndedError) return 'session_ended';
  if (err instanceof NetworkError) return 'network_error';
  if (err instanceof ServerError) return 'server_error';
  return 'server_error';
}

function buildValidatedPayload(
  kind: SaveItemKind,
  draft: SaveItemDraft,
  existingNamePlaceholder?: string,
) {
  const effectiveDraft =
    existingNamePlaceholder !== undefined && (draft as { name?: unknown }).name === undefined
      ? { ...draft, name: existingNamePlaceholder }
      : draft;
  if (kind === 'note') {
    return buildSecureNoteCipherPayload(effectiveDraft as SecureNoteDraft);
  }
  if (kind === 'card') {
    return buildCardCipherPayload(effectiveDraft as CardDraft);
  }
  return buildIdentityCipherPayload(effectiveDraft as IdentityDraft);
}

async function wrapNewItemKey(userKey: UnwrappedUserKey, itemKey: Uint8Array): Promise<string> {
  if (userKey.version === 2) {
    return `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, userKey.rawKey))}`;
  }
  return encryptV1(itemKey, userKey.rawKey);
}

async function encryptOptText(value: unknown, itemKey: Uint8Array): Promise<string | null> {
  if (typeof value !== 'string' || value.length === 0) return null;
  return encryptV1(utf8ToBytes(value), itemKey);
}

async function decryptOptText(value: unknown, itemKey: Uint8Array): Promise<string | null> {
  if (typeof value !== 'string' || value.length === 0) return null;
  return decryptV1String(value, itemKey);
}

async function encryptFields(
  fields: readonly CipherFieldDraft[],
  itemKey: Uint8Array,
): Promise<Array<Record<string, unknown>>> {
  const out: Array<Record<string, unknown>> = [];
  for (const field of fields) {
    const cloned = structuredClone(field) as Record<string, unknown>;
    cloned.name = await encryptOptText(field.name, itemKey);
    cloned.value = await encryptOptText(field.value, itemKey);
    cloned.type = typeof field.type === 'number' && Number.isInteger(field.type) ? field.type : 0;
    out.push(cloned);
  }
  return out;
}

function validateFillUrl(
  url: unknown,
  expectedOrigin?: string,
): { ok: true; origin: string } | { ok: false; code: SaveItemsErrorCode } {
  if (typeof url !== 'string' || url.trim().length === 0) {
    return { ok: false, code: 'restricted_url' };
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, code: 'restricted_url' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'restricted_url' };
  }
  if (expectedOrigin !== undefined && parsed.origin !== expectedOrigin) {
    return { ok: false, code: 'origin_mismatch' };
  }
  return { ok: true, origin: parsed.origin };
}

export function createSaveItemsController(deps: SaveItemsControllerDeps) {
  const fetchImpl = deps.fetch ?? fetch;
  let writeQueue: Promise<void> = Promise.resolve();

  const serialize = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = writeQueue.then(fn, fn);
    writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  async function notifySync(): Promise<void> {
    if (!deps.syncAfterWrite) return;
    try {
      await deps.syncAfterWrite();
    } catch {
      // Write already committed; never mask success with cache refresh failure.
    }
  }

  async function createItem(
    kind: SaveItemKind,
    draft: SaveItemDraft,
  ): Promise<
    | { ok: true; id: string | null; warnings?: CardWarning[] }
    | { ok: false; code: SaveItemsErrorCode; error: string }
  > {
    if (kind !== 'note' && kind !== 'card' && kind !== 'identity') return fail('invalid_input');
    return serialize(async () => {
      const live = await deps.getWriteSession().catch(() => null);
      if (!live) return fail('locked');

      const built = buildValidatedPayload(kind, draft);
      if (!built.ok) return fail(built.reason);

      const itemKey = randomBytes(64);
      try {
        const key = await wrapNewItemKey(live.userKey, itemKey);
        const p = built.payload as Record<string, unknown>;
        const body: Record<string, unknown> = {
          type: KIND_TO_TYPE[kind],
          key,
          name: await encryptV1(utf8ToBytes(String(p.name)), itemKey),
          notes: await encryptOptText(p.notes, itemKey),
          folderId: p.folderId ?? null,
          favorite: Boolean(p.favorite),
          reprompt: p.reprompt === 1 ? 1 : 0,
        };
        if (Array.isArray(p.fields)) {
          body.fields = await encryptFields(p.fields as readonly CipherFieldDraft[], itemKey);
        }
        if (kind === 'note') {
          const sn = p.secureNote as { type: number };
          body.secureNote = { type: sn.type };
        } else if (kind === 'card') {
          const rawCard = p.card as Record<string, unknown>;
          const card: Record<string, unknown> = {};
          for (const k of CARD_KEYS) {
            card[k] = await encryptOptText(rawCard[k], itemKey);
          }
          body.card = card;
        } else {
          const rawId = p.identity as Record<string, unknown>;
          const identity: Record<string, unknown> = {};
          for (const k of IDENTITY_KEYS) {
            identity[k] = await encryptOptText(rawId[k], itemKey);
          }
          body.identity = identity;
        }

        const stillOpen = await deps.getWriteSession().catch(() => null);
        if (!stillOpen) return fail('locked');
        const res = await apiSendCipher(
          stillOpen.serverUrl,
          stillOpen.accessToken,
          null,
          JSON.stringify(body),
          fetchImpl,
        );
        if (res.status === 401) return fail('session_ended');
        if (res.status === 429 || res.status >= 500) return fail('server_error');
        if (res.status < 200 || res.status >= 300 || res.refusal !== null) return fail('save_refused');
        await notifySync();
        return built.warnings && built.warnings.length > 0
          ? { ok: true, id: res.id, warnings: built.warnings }
          : { ok: true, id: res.id };
      } catch (err) {
        return fail(mapNetworkError(err));
      } finally {
        itemKey.fill(0);
      }
    });
  }

  function checkRepromptGate(raw: Record<string, unknown>, itemId: string): SaveItemsErrorCode | null {
    const prot = checkCipherProtection(raw as unknown as RawCipher);
    if (!prot.ok) return 'invalid_reprompt';
    if (prot.reprompt && !deps.hasRepromptAllowance?.(itemId)) return 'reprompt_required';
    return null;
  }

  async function hasRevisionConflict(
    itemId: string,
    serverRevision: unknown,
    expectedRevisionDate?: string | null,
  ): Promise<boolean> {
    const serverRev = normalizeRevision(serverRevision);
    if (!serverRev) return false;
    let expected = normalizeRevision(expectedRevisionDate);
    if (!expected) {
      const read = await deps.getReadSession().catch(() => null);
      const cached = read?.ciphers.find((c) => c && c.id === itemId);
      expected = normalizeRevision(cached?.revisionDate);
    }
    return expected !== null && expected !== serverRev;
  }

  async function editItem(
    itemId: string,
    kind: SaveItemKind,
    draft: SaveItemDraft,
    options?: { expectedRevisionDate?: string | null },
  ): Promise<
    | { ok: true; id: string; warnings?: CardWarning[] }
    | { ok: false; code: SaveItemsErrorCode; error: string }
  > {
    if (
      typeof itemId !== 'string' ||
      !itemId.trim() ||
      (kind !== 'note' && kind !== 'card' && kind !== 'identity') ||
      !isPlainObject(draft)
    ) {
      return fail('invalid_input');
    }
    return serialize(async () => {
      const live = await deps.getWriteSession().catch(() => null);
      if (!live) return fail('locked');

      let raw: Record<string, unknown> | null;
      try {
        raw = await apiFetchCipher(live.serverUrl, live.accessToken, itemId, fetchImpl);
      } catch (err) {
        return fail(mapNetworkError(err));
      }
      if (!raw) return fail('item_not_found');
      if (isSharedCipher(raw as unknown as RawCipher)) return fail('shared_unsupported');
      if (typeof raw.data === 'string') return fail('unsupported_format');
      if (raw.type !== KIND_TO_TYPE[kind]) return fail('wrong_type');
      const repErr = checkRepromptGate(raw, itemId);
      if (repErr) return fail(repErr);
      if (await hasRevisionConflict(itemId, raw.revisionDate, options?.expectedRevisionDate)) {
        await notifySync();
        return fail('conflict');
      }

      const draftRecord = draft as Record<string, unknown>;
      const hasExistingName = typeof raw.name === 'string' && raw.name.trim().length > 0;
      const built = buildValidatedPayload(
        kind,
        draft,
        draftRecord.name === undefined && hasExistingName ? 'existing' : undefined,
      );
      if (!built.ok) return fail(built.reason);

      let itemKey: Uint8Array;
      let ownsItemKey = false;
      try {
        if (typeof raw.key === 'string' && raw.key.length > 0) {
          itemKey = await unwrapCipherKey(raw.key, live.userKey);
          ownsItemKey = true;
        } else if (live.userKey.version === 1) {
          itemKey = live.userKey.rawKey;
        } else {
          return fail('unsupported_format');
        }
      } catch {
        return fail('decrypt_failed');
      }

      try {
        const patched = structuredClone(raw) as Record<string, unknown>;
        const p = built.payload as Record<string, unknown>;
        if (draftRecord.name !== undefined) {
          patched.name = await encryptV1(utf8ToBytes(String(p.name)), itemKey);
        }
        if (draftRecord.notes !== undefined) {
          patched.notes = await encryptOptText(p.notes, itemKey);
        }
        if (draftRecord.folderId !== undefined) {
          patched.folderId = p.folderId ?? null;
        }
        if (draftRecord.favorite !== undefined) {
          patched.favorite = Boolean(p.favorite);
        }
        if (draftRecord.reprompt !== undefined) {
          patched.reprompt = p.reprompt === 1 ? 1 : 0;
        }
        if (draftRecord.fields !== undefined && Array.isArray(p.fields)) {
          patched.fields = await encryptFields(p.fields as readonly CipherFieldDraft[], itemKey);
        }

        if (kind === 'note') {
          const existingNote = isPlainObject(patched.secureNote) ? patched.secureNote : {};
          const nextNote = p.secureNote as { type: number };
          patched.secureNote = { ...existingNote, type: nextNote.type };
        } else if (kind === 'card') {
          const existingCard = isPlainObject(patched.card) ? { ...patched.card } : {};
          const nextCard = p.card as Record<string, unknown>;
          for (const k of CARD_KEYS) {
            if (draftRecord[k] !== undefined) {
              existingCard[k] = await encryptOptText(nextCard[k], itemKey);
            }
          }
          patched.card = existingCard;
        } else {
          const existingIdentity = isPlainObject(patched.identity) ? { ...patched.identity } : {};
          const nextIdentity = p.identity as Record<string, unknown>;
          for (const k of IDENTITY_KEYS) {
            if (draftRecord[k] !== undefined) {
              existingIdentity[k] = await encryptOptText(nextIdentity[k], itemKey);
            }
          }
          patched.identity = existingIdentity;
        }

        const stillOpen = await deps.getWriteSession().catch(() => null);
        if (!stillOpen) return fail('locked');
        const res = await apiSendCipher(
          stillOpen.serverUrl,
          stillOpen.accessToken,
          itemId,
          JSON.stringify(patched),
          fetchImpl,
        );
        if (res.status === 401) return fail('session_ended');
        if (res.status === 429 || res.status >= 500) return fail('server_error');
        if (res.status < 200 || res.status >= 300 || res.refusal !== null) return fail('save_refused');
        await notifySync();
        return built.warnings && built.warnings.length > 0
          ? { ok: true, id: res.id ?? itemId, warnings: built.warnings }
          : { ok: true, id: res.id ?? itemId };
      } catch (err) {
        return fail(mapNetworkError(err));
      } finally {
        if (ownsItemKey) itemKey.fill(0);
      }
    });
  }

  async function resolveTargetTab(tabId?: number): Promise<TabInfo | null> {
    if (!deps.tabs) return null;
    if (tabId !== undefined) {
      if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0) return null;
      if (typeof deps.tabs.get === 'function') {
        return deps.tabs.get(tabId).catch(() => null);
      }
      return null;
    }
    const active = await deps.tabs.query({ active: true, currentWindow: true }).catch(() => []);
    if (active[0]?.id !== undefined) return active[0];
    const fallback = await deps.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
    return fallback[0] ?? null;
  }

  async function fillItem(
    kind: 'card' | 'identity',
    params: { itemId: string; tabId?: number; expectedOrigin?: string },
  ): Promise<
    | { ok: true; tabId: number; origin: string }
    | { ok: false; code: SaveItemsErrorCode; error: string }
  > {
    if (typeof params.itemId !== 'string' || !params.itemId.trim()) return fail('invalid_input');
    const live = await deps.getReadSession().catch(() => null);
    if (!live) return fail('locked');

    const raw = live.ciphers.find((c) => c && c.id === params.itemId);
    if (!raw) return fail('item_not_found');
    if (isTrashedCipher(raw as { deletedDate?: string | null })) return fail('item_trashed');
    if (isSharedCipher(raw as unknown as RawCipher)) return fail('shared_unsupported');
    if (typeof raw.data === 'string') return fail('unsupported_format');
    if (raw.type !== KIND_TO_TYPE[kind]) return fail('wrong_type');
    const repErr = checkRepromptGate(raw, params.itemId);
    if (repErr) return fail(repErr);

    if (!deps.tabs || typeof deps.tabs.sendMessage !== 'function') {
      return fail('fill_unavailable');
    }
    const tab = await resolveTargetTab(params.tabId);
    if (!tab || typeof tab.id !== 'number') return fail('no_active_tab');
    const urlCheck = validateFillUrl(tab.url, params.expectedOrigin);
    if (!urlCheck.ok) return fail(urlCheck.code);

    let itemKey: Uint8Array;
    let ownsItemKey = false;
    try {
      if (typeof raw.key === 'string' && raw.key.length > 0) {
        itemKey = await unwrapCipherKey(raw.key, live.userKey);
        ownsItemKey = true;
      } else if (live.userKey.version === 1) {
        itemKey = live.userKey.rawKey;
      } else {
        return fail('unsupported_format');
      }
    } catch {
      return fail('decrypt_failed');
    }

    try {
      let message:
        | { type: 'notchkey:fillCard'; data: CardFillData }
        | { type: 'notchkey:fillIdentity'; data: IdentityFillData };

      if (kind === 'card') {
        const rawCard = isPlainObject(raw.card) ? raw.card : {};
        message = {
          type: 'notchkey:fillCard',
          data: {
            cardholderName: await decryptOptText(rawCard.cardholderName, itemKey),
            brand: await decryptOptText(rawCard.brand, itemKey),
            number: await decryptOptText(rawCard.number, itemKey),
            expMonth: await decryptOptText(rawCard.expMonth, itemKey),
            expYear: await decryptOptText(rawCard.expYear, itemKey),
            code: await decryptOptText(rawCard.code, itemKey),
          },
        };
      } else {
        const rawIdentity = isPlainObject(raw.identity) ? raw.identity : {};
        const data = {} as IdentityFillData;
        for (const k of IDENTITY_KEYS) {
          data[k] = await decryptOptText(rawIdentity[k], itemKey);
        }
        message = { type: 'notchkey:fillIdentity', data };
      }

      const stillOpen = await deps.getReadSession().catch(() => null);
      if (!stillOpen) return fail('locked');
      const repStillErr = checkRepromptGate(raw, params.itemId);
      if (repStillErr) return fail(repStillErr);

      try {
        await deps.tabs.sendMessage(tab.id, message, { frameId: 0 });
      } catch (firstErr) {
        if (!deps.scripting || typeof deps.scripting.executeScript !== 'function') {
          throw firstErr;
        }
        if (!(await deps.getReadSession().catch(() => null))) return fail('locked');
        await deps.scripting.executeScript({
          target: { tabId: tab.id, frameIds: [0] },
          files: ['content-card-fill.js'],
          world: 'ISOLATED',
          injectImmediately: true,
        });
        if (!(await deps.getReadSession().catch(() => null))) return fail('locked');
        await deps.tabs.sendMessage(tab.id, message, { frameId: 0 });
      }
      return { ok: true, tabId: tab.id, origin: urlCheck.origin };
    } catch {
      return fail('fill_failed');
    } finally {
      if (ownsItemKey) itemKey.fill(0);
    }
  }

  return {
    createItem,
    editItem,
    fillCardItem: (params: { itemId: string; tabId?: number; expectedOrigin?: string }) =>
      fillItem('card', params),
    fillIdentityItem: (params: { itemId: string; tabId?: number; expectedOrigin?: string }) =>
      fillItem('identity', params),
  };
}
