// Background service controller wrapping src/core/hygiene.ts (F1 duplicates/merge,
// F2 local encrypted archive fallback, F10 SSO/passkey badge classification).
// Invariants:
// - executeMerge requires explicit confirmation, saves merged payload FIRST, and only
//   then soft-deletes (trashes) merged duplicates. Never permanently deletes.
// - If saveMergedCipher fails or throws, trashCipher is NEVER called (zero data loss).
// - Local archive IDs are stored strictly sealed (ciphertext only) and wiped on reset().
// - Zero plaintext secrets in errors or returned conflict metadata.

import {
  buildMergePreview,
  classifyLoginAuthKind,
  filterActiveItems,
  findDuplicateLogins,
  isItemArchived,
  type DuplicateLoginGroup,
  type HygieneLoginCipher,
  type LoginAuthKind,
  type MergeConflict,
  type MergePreviewResult,
} from '../core/hygiene.js';

export const LOCAL_ARCHIVED_IDS_KEY = 'localArchivedIds';
const ARCHIVE_SEAL_PURPOSE = 'notchkey:local-archive:v1';
const MAX_ITEM_ID_LEN = 128;

export interface HygieneStoragePort {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface ArchiveSealPort {
  seal(purpose: string, plaintext: string): Promise<string>;
  open(purpose: string, box: string): Promise<string>;
}

export interface HygieneControllerDeps {
  storage: HygieneStoragePort;
  seal?: ArchiveSealPort;
  storageKey?: string;
  saveMergedCipher: (
    keepId: string,
    merged: HygieneLoginCipher,
  ) => Promise<{ ok: true } | { ok: false; error?: string }>;
  trashCipher: (itemId: string) => Promise<{ ok: true } | { ok: false; error?: string }>;
}

export type ArchiveMutationResult =
  | { ok: true; ids: string[] }
  | { ok: false; reason: 'invalid_item_id' | 'archive_unavailable' | 'storage_failed' };

export type ExecuteMergeErrorReason =
  | 'confirmation_required'
  | 'invalid_selection'
  | 'item_not_found'
  | 'save_failed'
  | 'partial_trash_failed';

export type ExecuteMergeResult =
  | {
      ok: true;
      saved: true;
      trashedIds: string[];
      failedTrashIds: string[];
      conflicts: MergeConflict[];
    }
  | {
      ok: false;
      saved: boolean;
      reason: ExecuteMergeErrorReason;
      trashedIds: string[];
      failedTrashIds: string[];
      conflicts?: MergeConflict[];
    };

function isValidItemId(id: unknown): id is string {
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ITEM_ID_LEN) return false;
  if (id.trim() !== id) return false;
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

function normalizeIdList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (!isValidItemId(item) || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function createHygieneController(deps: HygieneControllerDeps) {
  const storageKey = deps.storageKey ?? LOCAL_ARCHIVED_IDS_KEY;
  let archiveQueue: Promise<void> = Promise.resolve();

  const runSerialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = archiveQueue.then(fn, fn);
    archiveQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  async function readArchivedIdsUnsafe(): Promise<string[]> {
    if (!deps.seal) return [];
    let raw: unknown;
    try {
      raw = (await deps.storage.get(storageKey))[storageKey];
    } catch {
      return [];
    }
    if (typeof raw !== 'string' || raw.length === 0) return [];
    try {
      const plain = await deps.seal.open(ARCHIVE_SEAL_PURPOSE, raw);
      return normalizeIdList(JSON.parse(plain));
    } catch {
      // Fail closed on corrupt box or wrong/rotated key without echoing ciphertext.
      return [];
    }
  }

  async function listLocalArchivedIds(): Promise<string[]> {
    return readArchivedIdsUnsafe();
  }

  async function setLocalArchived(itemId: string, archived: boolean): Promise<ArchiveMutationResult> {
    if (!isValidItemId(itemId)) {
      return { ok: false, reason: 'invalid_item_id' };
    }
    if (!deps.seal) {
      return { ok: false, reason: 'archive_unavailable' };
    }
    const seal = deps.seal;
    return runSerialized(async () => {
      const current = new Set(await readArchivedIdsUnsafe());
      if (archived) current.add(itemId);
      else current.delete(itemId);
      const next = [...current].sort();
      try {
        if (next.length === 0) {
          await deps.storage.remove(storageKey);
        } else {
          const box = await seal.seal(ARCHIVE_SEAL_PURPOSE, JSON.stringify(next));
          await deps.storage.set({ [storageKey]: box });
        }
        return { ok: true as const, ids: next };
      } catch {
        return { ok: false as const, reason: 'storage_failed' as const };
      }
    });
  }

  async function reset(): Promise<void> {
    await runSerialized(async () => {
      await deps.storage.remove(storageKey).catch(() => {});
    });
  }

  async function scanDuplicates(items: readonly HygieneLoginCipher[]): Promise<DuplicateLoginGroup[]> {
    const archivedIds = new Set(await readArchivedIdsUnsafe());
    return findDuplicateLogins(items, archivedIds);
  }

  function previewMerge(
    primary: HygieneLoginCipher,
    duplicates: readonly HygieneLoginCipher[],
  ): MergePreviewResult {
    return buildMergePreview(primary, duplicates);
  }

  async function executeMerge(req: {
    confirmed: boolean;
    keepId: string;
    removeIds: readonly string[];
    items: readonly HygieneLoginCipher[];
  }): Promise<ExecuteMergeResult> {
    if (req.confirmed !== true) {
      return {
        ok: false,
        saved: false,
        reason: 'confirmation_required',
        trashedIds: [],
        failedTrashIds: [],
      };
    }
    if (!isValidItemId(req.keepId) || !Array.isArray(req.removeIds)) {
      return {
        ok: false,
        saved: false,
        reason: 'invalid_selection',
        trashedIds: [],
        failedTrashIds: [],
      };
    }
    const uniqueRemove = normalizeIdList(req.removeIds).filter((id) => id !== req.keepId);
    if (uniqueRemove.length === 0) {
      return {
        ok: false,
        saved: false,
        reason: 'invalid_selection',
        trashedIds: [],
        failedTrashIds: [],
      };
    }

    const byId = new Map(req.items.map((item) => [item.id, item]));
    const primary = byId.get(req.keepId);
    if (!primary) {
      return {
        ok: false,
        saved: false,
        reason: 'item_not_found',
        trashedIds: [],
        failedTrashIds: [],
      };
    }
    const duplicates: HygieneLoginCipher[] = [];
    for (const id of uniqueRemove) {
      const dup = byId.get(id);
      if (!dup) {
        return {
          ok: false,
          saved: false,
          reason: 'item_not_found',
          trashedIds: [],
          failedTrashIds: [],
        };
      }
      duplicates.push(dup);
    }

    const preview = buildMergePreview(primary, duplicates);

    // Save merged cipher FIRST; never trash duplicates if save fails (zero data loss).
    let saveOk = false;
    try {
      const res = await deps.saveMergedCipher(req.keepId, preview.merged);
      saveOk = res.ok === true;
    } catch {
      saveOk = false;
    }
    if (!saveOk) {
      return {
        ok: false,
        saved: false,
        reason: 'save_failed',
        trashedIds: [],
        failedTrashIds: [],
        conflicts: preview.conflicts,
      };
    }

    // Soft-delete (trash) merged duplicates ONLY after the merged cipher is persisted.
    const trashedIds: string[] = [];
    const failedTrashIds: string[] = [];
    for (const dupId of preview.droppedDuplicateIds) {
      try {
        const res = await deps.trashCipher(dupId);
        if (res.ok === true) trashedIds.push(dupId);
        else failedTrashIds.push(dupId);
      } catch {
        failedTrashIds.push(dupId);
      }
    }

    if (failedTrashIds.length > 0) {
      return {
        ok: false,
        saved: true,
        reason: 'partial_trash_failed',
        trashedIds,
        failedTrashIds,
        conflicts: preview.conflicts,
      };
    }

    return {
      ok: true,
      saved: true,
      trashedIds,
      failedTrashIds: [],
      conflicts: preview.conflicts,
    };
  }

  return {
    listLocalArchivedIds,
    setLocalArchived,
    reset,
    scanDuplicates,
    previewMerge,
    executeMerge,
    classifyLogin: (item: HygieneLoginCipher): LoginAuthKind => classifyLoginAuthKind(item),
    isArchived: (
      item: Pick<HygieneLoginCipher, 'id' | 'archivedDate'>,
      localIds?: ReadonlySet<string>,
    ): boolean => isItemArchived(item, localIds),
    filterActive: <T extends Pick<HygieneLoginCipher, 'id' | 'archivedDate' | 'deletedDate'>>(
      items: readonly T[],
      localIds?: ReadonlySet<string>,
    ): T[] => filterActiveItems(items, localIds),
  };
}
