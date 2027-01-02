// Unified Wave 3A/3B/3C background service controller wrapping merged cores:
//   - T1 #6: Trash/restore/permanent-delete, Folders CRUD (V1/V2), favourites & folderId move
//   - T1 #7: Custom fields CRUD (V1/V2, zero hidden-value echo) & URI match (mode 4 regex disabled)
//   - T1 #8: Shared organization login create/edit (strictly org key, readOnly/hidePasswords enforced)
//
// Invariants:
// - All write ops refuse when locked (getSession() === null).
// - Destructive deletes (permanentDeleteCipher, deleteFolder) fail closed unless confirmed === true.
// - Writes are strictly serialized; syncAfterWrite refreshes cache after committed writes.
// - Zero plaintext secrets, tokens, or upstream error text in returned errors/results.

import {
  createFolder as apiCreateFolder,
  deleteFolder as apiDeleteFolder,
  fetchCipher as apiFetchCipher,
  NetworkError,
  permanentDeleteCipher as apiPermanentDeleteCipher,
  renameFolder as apiRenameFolder,
  restoreCipher as apiRestoreCipher,
  sendCipher as apiSendCipher,
  ServerError,
  SessionEndedError,
  softDeleteCipher as apiSoftDeleteCipher,
} from '../api/client.js';
import {
  matchUri,
  normalizeEquivalentDomainSets,
  type RegistrableDomainFn,
  type UriMatchResult,
} from '../core/uri-match.js';
import {
  buildCipherCustomFieldsPatch,
  CustomFieldError,
  encryptCustomField,
  type CustomFieldErrorCode,
  type PlainCustomField,
} from '../crypto/custom-fields.js';
import {
  buildCipherOrgMetaPatch,
  encryptFolderName,
  FolderError,
  type CipherOrgMetaPatch,
  type FolderErrorCode,
} from '../crypto/folders.js';
import {
  buildOrgCreateCipherPayload,
  buildOrgEditCipherPayload,
  getEffectiveCipherAccess,
  OrgSaveError,
  type OrgCipherItem,
  type OrgCollectionAccess,
  type OrgCreateCipherDraft,
  type OrgCreateCipherPayload,
  type OrgEditCipherChanges,
  type OrgSaveErrorCode,
} from '../crypto/org-save.js';
import { checkCipherProtection, unwrapCipherKey, type RawCipher, type UnwrappedUserKey } from '../crypto/vault.js';

export type VaultOpsErrorCode =
  | 'locked'
  | 'confirmation_required'
  | 'item_not_found'
  | 'org_key_missing'
  | 'session_ended'
  | 'network_error'
  | 'server_error'
  | 'save_refused'
  | 'reprompt_required'
  | 'conflict'
  | FolderErrorCode
  | CustomFieldErrorCode
  | OrgSaveErrorCode;

export type VaultOpsFail = { ok: false; code: VaultOpsErrorCode };
export type VaultOpsResult<T extends object = Record<never, never>> = ({ ok: true } & T) | VaultOpsFail;

export interface VaultOpsSession {
  serverUrl: string;
  accessToken: string;
  userKey: UnwrappedUserKey;
}

export interface SendCipherResult {
  id: string | null;
  refusal: string | null;
  status: number;
}

export interface VaultOpsDeps {
  getSession(): Promise<VaultOpsSession | null>;
  fetch?: typeof fetch;
  fetchCipher?: (
    serverUrl: string,
    accessToken: string,
    id: string,
    fetchImpl: typeof fetch,
  ) => Promise<Record<string, unknown> | null>;
  sendCipher?: (
    serverUrl: string,
    accessToken: string,
    id: string | null,
    body: string,
    fetchImpl: typeof fetch,
  ) => Promise<SendCipherResult>;
  sendOrgCreate?: (
    serverUrl: string,
    accessToken: string,
    payload: OrgCreateCipherPayload,
    fetchImpl: typeof fetch,
  ) => Promise<SendCipherResult>;
  syncAfterWrite?: () => Promise<void>;
  getCachedRevisionDate?: (itemId: string) => Promise<string | null>;
  getOrgKey?: (organizationId: string) => Promise<UnwrappedUserKey | null>;
  listOrgCollections?: (organizationId: string) => Promise<readonly OrgCollectionAccess[]>;
  registrableDomain?: RegistrableDomainFn;
  defaultUriMatch?: number | null;
  hasRepromptAllowance?: (itemId: string) => boolean;
}

export interface UriMatchEntry {
  uri?: string | null;
  match?: number | null;
}

const fail = (code: VaultOpsErrorCode): VaultOpsFail => ({ ok: false, code });

const normalizeRevision = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

function mapError(err: unknown): VaultOpsErrorCode {
  if (err instanceof SessionEndedError) return 'session_ended';
  if (err instanceof NetworkError) return 'network_error';
  if (err instanceof ServerError) return 'server_error';
  if (err instanceof FolderError) return err.code;
  if (err instanceof CustomFieldError) return err.code;
  if (err instanceof OrgSaveError) return err.code;
  return 'server_error';
}

function statusToFailure(res: SendCipherResult): VaultOpsErrorCode | null {
  if (res.status === 401) return 'session_ended';
  if (res.status === 429 || res.status >= 500) return 'server_error';
  if (res.status < 200 || res.status >= 300 || res.refusal !== null) return 'save_refused';
  return null;
}

function isEquivSetArray(v: unknown): v is readonly ReadonlySet<string>[] {
  return Array.isArray(v) && (v.length === 0 || v.every((item) => item instanceof Set));
}

async function defaultSendOrgCreate(
  serverUrl: string,
  accessToken: string,
  payload: OrgCreateCipherPayload,
  fetchImpl: typeof fetch,
): Promise<SendCipherResult> {
  if (typeof serverUrl !== 'string' || !/^https?:\/\/[^/\s?#]+(?:\/[^?\s#]*)?$/i.test(serverUrl)) {
    throw new NetworkError('Invalid server address.');
  }
  if (typeof accessToken !== 'string' || accessToken.length === 0 || /[\r\n]/.test(accessToken)) {
    throw new SessionEndedError('Access token expired');
  }
  const res = await fetchImpl(`${serverUrl}/api/ciphers/create`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
    credentials: 'omit',
    redirect: 'manual',
    cache: 'no-store',
  });
  if (res.status === 401) throw new SessionEndedError('Access token expired');
  if (res.status === 429 || res.status >= 500) throw new ServerError('Server error');
  let id: string | null = null;
  try {
    const data = (await res.json()) as { id?: unknown };
    if (res.ok && typeof data?.id === 'string') id = data.id;
  } catch {
    // Non-JSON or empty response handled by status check below.
  }
  return {
    id,
    refusal: res.ok ? null : 'refused',
    status: res.status,
  };
}

export function createVaultOpsController(deps: VaultOpsDeps) {
  const fetchImpl = deps.fetch ?? fetch;
  const fetchCipherImpl = deps.fetchCipher ?? apiFetchCipher;
  const sendCipherImpl = deps.sendCipher ?? apiSendCipher;
  const sendOrgCreateImpl = deps.sendOrgCreate ?? defaultSendOrgCreate;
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
      // Write already committed on the server; never mask success with cache-refresh failure.
    }
  }

  async function runWrite<T extends object>(
    fn: (session: VaultOpsSession) => Promise<VaultOpsResult<T>>,
  ): Promise<VaultOpsResult<T>> {
    return serialize(async () => {
      const session = await deps.getSession().catch(() => null);
      if (!session) return fail('locked');
      try {
        return await fn(session);
      } catch (err) {
        return fail(mapError(err));
      }
    });
  }

  // --- T1 #6: Trash & lifecycle ---

  async function trashCipher(id: string): Promise<VaultOpsResult> {
    return runWrite(async (s) => {
      await apiSoftDeleteCipher(s.serverUrl, s.accessToken, id, fetchImpl);
      await notifySync();
      return { ok: true };
    });
  }

  async function restoreCipher(id: string): Promise<VaultOpsResult<{ cipher: Record<string, unknown> | null }>> {
    return runWrite(async (s) => {
      const cipher = await apiRestoreCipher(s.serverUrl, s.accessToken, id, fetchImpl);
      await notifySync();
      return { ok: true, cipher };
    });
  }

  async function permanentDeleteCipher(
    id: string,
    opts?: { confirmed?: boolean },
  ): Promise<VaultOpsResult> {
    if (opts?.confirmed !== true) {
      return { ok: false, code: 'confirmation_required' };
    }
    return runWrite(async (s) => {
      await apiPermanentDeleteCipher(s.serverUrl, s.accessToken, id, fetchImpl);
      await notifySync();
      return { ok: true };
    });
  }

  // --- T1 #6: Folders CRUD ---

  async function createFolder(
    name: string,
  ): Promise<VaultOpsResult<{ folder: { id: string; name: string; revisionDate?: string | null } }>> {
    return runWrite(async (s) => {
      const trimmed = typeof name === 'string' ? name.trim() : '';
      const encryptedName = await encryptFolderName(name, s.userKey);
      const created = await apiCreateFolder(s.serverUrl, s.accessToken, encryptedName, fetchImpl);
      await notifySync();
      return {
        ok: true,
        folder: {
          id: created.id,
          name: trimmed,
          ...(created.revisionDate !== undefined ? { revisionDate: created.revisionDate } : {}),
        },
      };
    });
  }

  async function renameFolder(
    id: string,
    name: string,
  ): Promise<VaultOpsResult<{ folder: { id: string; name: string; revisionDate?: string | null } }>> {
    return runWrite(async (s) => {
      const trimmed = typeof name === 'string' ? name.trim() : '';
      const encryptedName = await encryptFolderName(name, s.userKey);
      const updated = await apiRenameFolder(s.serverUrl, s.accessToken, id, encryptedName, fetchImpl);
      await notifySync();
      return {
        ok: true,
        folder: {
          id: updated.id,
          name: trimmed,
          ...(updated.revisionDate !== undefined ? { revisionDate: updated.revisionDate } : {}),
        },
      };
    });
  }

  async function deleteFolder(
    id: string,
    opts?: { confirmed?: boolean },
  ): Promise<VaultOpsResult> {
    if (opts?.confirmed !== true) {
      return { ok: false, code: 'confirmation_required' };
    }
    return runWrite(async (s) => {
      await apiDeleteFolder(s.serverUrl, s.accessToken, id, fetchImpl);
      await notifySync();
      return { ok: true };
    });
  }

  function checkRepromptGate(raw: Record<string, unknown>, itemId: string): VaultOpsErrorCode | null {
    const prot = checkCipherProtection(raw as unknown as RawCipher);
    if (!prot.ok) return 'org_protection_invalid';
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
    const expected =
      normalizeRevision(expectedRevisionDate) ??
      normalizeRevision(await deps.getCachedRevisionDate?.(itemId).catch(() => null));
    return expected !== null && expected !== serverRev;
  }

  // --- T1 #6: Favourites & folderId move ---

  async function setCipherMeta(
    itemId: string,
    patch: CipherOrgMetaPatch,
    options?: { expectedRevisionDate?: string | null },
  ): Promise<VaultOpsResult<{ id: string }>> {
    return runWrite(async (s) => {
      const raw = await fetchCipherImpl(s.serverUrl, s.accessToken, itemId, fetchImpl);
      if (!raw) return fail('item_not_found');
      const repErr = checkRepromptGate(raw, itemId);
      if (repErr) return fail(repErr);
      if (await hasRevisionConflict(itemId, raw.revisionDate, options?.expectedRevisionDate)) {
        await notifySync();
        return fail('conflict');
      }
      const patched = buildCipherOrgMetaPatch(raw, patch);
      const res = await sendCipherImpl(
        s.serverUrl,
        s.accessToken,
        itemId,
        JSON.stringify(patched),
        fetchImpl,
      );
      const bad = statusToFailure(res);
      if (bad) return fail(bad);
      await notifySync();
      return { ok: true, id: res.id ?? itemId };
    });
  }

  // --- T1 #7: Custom fields & URI match ---

  async function saveCustomFields(
    itemId: string,
    fields: readonly PlainCustomField[],
    options?: { allowNullName?: boolean; expectedRevisionDate?: string | null },
  ): Promise<VaultOpsResult<{ id: string; fieldCount: number }>> {
    return runWrite(async (s) => {
      if (!Array.isArray(fields)) return fail('invalid_input');
      const raw = await fetchCipherImpl(s.serverUrl, s.accessToken, itemId, fetchImpl);
      if (!raw) return fail('item_not_found');
      const repErr = checkRepromptGate(raw, itemId);
      if (repErr) return fail(repErr);
      if (await hasRevisionConflict(itemId, raw.revisionDate, options?.expectedRevisionDate)) {
        await notifySync();
        return fail('conflict');
      }
      if (typeof raw.data === 'string') return fail('org_unknown_format');

      const orgId = typeof raw.organizationId === 'string' ? raw.organizationId.trim() : '';
      let baseKey: UnwrappedUserKey = s.userKey;
      if (orgId) {
        const orgKey = (await deps.getOrgKey?.(orgId)) ?? null;
        if (!orgKey) return fail('org_key_missing');
        const collections = (await deps.listOrgCollections?.(orgId)) ?? [];
        const access = getEffectiveCipherAccess(raw as OrgCipherItem, collections);
        if (!access.editable) return fail('org_cipher_read_only');
        if (access.hidePasswords) return fail('org_password_hidden');
        baseKey = orgKey;
      }

      let fieldKey: Uint8Array | UnwrappedUserKey = baseKey;
      if (typeof raw.key === 'string' && raw.key.length > 0) {
        try {
          fieldKey = await unwrapCipherKey(raw.key, baseKey);
        } catch {
          return fail(orgId ? 'org_unreadable' : 'decrypt_failed');
        }
      }
      const encrypted = [];
      for (const f of fields) {
        encrypted.push(await encryptCustomField(f, fieldKey, options));
      }
      const patched = buildCipherCustomFieldsPatch(raw, encrypted);
      const res = await sendCipherImpl(
        s.serverUrl,
        s.accessToken,
        itemId,
        JSON.stringify(patched),
        fetchImpl,
      );
      const bad = statusToFailure(res);
      if (bad) return fail(bad);
      await notifySync();
      return { ok: true, id: res.id ?? itemId, fieldCount: encrypted.length };
    });
  }

  function matchItemUris(
    uris: readonly UriMatchEntry[],
    pageUrl: string | null | undefined,
    equivDomains?: unknown,
  ): { matched: boolean; results: Array<UriMatchResult & { index: number }> } {
    const equivSets = isEquivSetArray(equivDomains)
      ? equivDomains
      : normalizeEquivalentDomainSets(equivDomains, deps.registrableDomain);
    const results: Array<UriMatchResult & { index: number }> = [];
    let matched = false;
    for (let i = 0; i < uris.length; i++) {
      const entry = uris[i];
      const r = matchUri(pageUrl, entry?.uri ?? null, entry?.match ?? null, {
        defaultMatch: deps.defaultUriMatch,
        registrableDomain: deps.registrableDomain,
        equivalentDomains: equivSets,
      });
      if (r.matched) matched = true;
      results.push({ index: i, ...r });
    }
    return { matched, results };
  }

  // --- T1 #8: Shared organization login create/edit ---

  async function createOrgLogin(
    draft: OrgCreateCipherDraft,
  ): Promise<VaultOpsResult<{ id: string | null }>> {
    return runWrite(async (s) => {
      const orgId = typeof draft?.organizationId === 'string' ? draft.organizationId.trim() : '';
      if (!orgId) return fail('org_id_required');
      const orgKey = (await deps.getOrgKey?.(orgId)) ?? null;
      if (!orgKey) return fail('org_key_missing');
      const collections = (await deps.listOrgCollections?.(orgId)) ?? [];
      const payload = await buildOrgCreateCipherPayload({ draft, orgKey, collections });
      const res = await sendOrgCreateImpl(s.serverUrl, s.accessToken, payload, fetchImpl);
      const bad = statusToFailure(res);
      if (bad) return fail(bad);
      await notifySync();
      return { ok: true, id: res.id };
    });
  }

  async function editOrgLogin(
    itemId: string,
    changes: OrgEditCipherChanges,
    options?: { expectedRevisionDate?: string | null },
  ): Promise<VaultOpsResult<{ id: string }>> {
    return runWrite(async (s) => {
      const raw = await fetchCipherImpl(s.serverUrl, s.accessToken, itemId, fetchImpl);
      if (!raw) return fail('item_not_found');
      const repErr = checkRepromptGate(raw, itemId);
      if (repErr) return fail(repErr);
      if (await hasRevisionConflict(itemId, raw.revisionDate, options?.expectedRevisionDate)) {
        await notifySync();
        return fail('conflict');
      }
      const orgId = typeof raw.organizationId === 'string' ? raw.organizationId.trim() : '';
      if (!orgId) return fail('org_id_required');
      const orgKey = (await deps.getOrgKey?.(orgId)) ?? null;
      if (!orgKey) return fail('org_key_missing');
      const collections = (await deps.listOrgCollections?.(orgId)) ?? [];
      const payload = await buildOrgEditCipherPayload({
        cipher: raw as OrgCipherItem,
        changes,
        orgKey,
        collections,
      });
      const res = await sendCipherImpl(
        s.serverUrl,
        s.accessToken,
        itemId,
        JSON.stringify(payload),
        fetchImpl,
      );
      const bad = statusToFailure(res);
      if (bad) return fail(bad);
      await notifySync();
      return { ok: true, id: res.id ?? itemId };
    });
  }

  return {
    trashCipher,
    restoreCipher,
    permanentDeleteCipher,
    createFolder,
    renameFolder,
    deleteFolder,
    setCipherMeta,
    saveCustomFields,
    matchItemUris,
    createOrgLogin,
    editOrgLogin,
  };
}
