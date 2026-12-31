// Why this exists:
// After Chrome runs out of disk space, its LevelDB store for extension local storage can
// stop at a damaged log tail and still reuse that same log file after a restart. New writes
// and removals then appear to succeed in memory, but the next restart silently drops them and
// brings back the old data (signed-out accounts, removed disabled flags, old passwords, lost
// logins). Calling storage.local.clear() creates a fresh log file and fixes it.
//
// How we keep the saved vault safe while healing on Chrome:
// - We keep a tiny clean marker (nk-clean) and a write counter (nk-gen) in OPFS, which uses
//   regular files instead of LevelDB. Deleting nk-clean succeeds even when the disk is full.
// - On the next session, if nk-clean is missing or the stored counter is behind nk-gen, we
//   back up the current encrypted storage.local snapshot to OPFS (temp file + atomic rename),
//   clear storage.local, restore the snapshot, verify every key's full content, confirm the
//   backup file is gone, and recreate nk-clean — all inside the single write queue.
// - Every OPFS call inside the queue has a hard time limit. If one times out, we skip further
//   OPFS calls for the rest of that background session so nothing behind it hangs, and any
//   late-finishing temp/backup artifact is aborted or removed instead of promoted.
// - If storage.local already holds a complete healthy account, OPFS errors never hide it.
// - If signingOut is set, prepareRead never restores a backup and only attempts deletion.
// - All new state is written after the heal finishes, never before.
// - Vault data and keys stay in their existing encrypted form; no new permissions are needed.

import type { VerifiedV2Account } from '../crypto/signature.js';
import type { WebExtApi } from '../platform/ext.js';
import {
  clearOpfsFilesChecked,
  isChromeOpfsAvailable,
  isNotFoundError,
  mergeAndWriteSigningOutMark,
  OPFS_BACKUP_FILE,
  OPFS_BACKUP_FILES,
  OPFS_BACKUP_TIMEOUT_MS,
  OPFS_BACKUP_TMP,
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  OPFS_PIN_WIPE_FILE,
  OPFS_SHORT_TIMEOUT_MS,
  OPFS_SIGNING_OUT_FILE,
  OPFS_V2_NOTE_FILE,
  OpfsTimeoutError,
  opfsFileExists,
  parseSigningOutMark,
  removeOpfsFileChecked,
  withOpfsTimeout,
  type OpfsClearStatus,
  type StorageAccountHint,
} from '../platform/opfs.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_PIN_META,
  LOCAL_PIN_WRAP,
  LOCAL_SIGNING_OUT,
  LOCAL_STORAGE_GEN,
} from '../platform/storage-keys.js';

type MoveableHandle = FileSystemFileHandle & { move?: (name: string) => Promise<void> };
type AbortableWritable = FileSystemWritableFileStream & { abort?: () => Promise<void> };

interface BackupEnvelope {
  v: 1;
  gen: number;
  epoch: number;
  deviceId: string | null;
  data: Record<string, unknown>;
}

/**
 * Chrome's second copy of the V2 note. 'none': no file, or one of another sign-in. 'empty': a first write
 * that didn't finish. 'damaged': there is a file, but it says nothing. 'unreadable': can't tell.
 */
export type V2NoteRead =
  | { status: 'found'; note: VerifiedV2Account }
  | { status: 'none' | 'empty' | 'damaged' | 'unreadable' };

export interface StorageHealer {
  readonly enabled: boolean;
  isDamaged(): boolean;
  /** Checks for a pending OPFS backup once per background start (and retries after failure). */
  prepareRead(opts?: { signingOut?: boolean }): Promise<'ok' | 'error'>;
  /** Checks nk-clean / nk-gen once per background start unless already marked damaged. */
  checkNeedsHeal(localGen: number): Promise<boolean>;
  markDamaged(): Promise<void>;
  markClean(gen: number): Promise<void>;
  recordGen(gen: number): Promise<void>;
  /** Writes the OPFS signing-out marker before clear() when backups could not be removed. Returns the merged epoch. */
  markSigningOut(epoch: number, storageAccount: StorageAccountHint): Promise<number>;
  /** Removes the OPFS signing-out marker once backups are confirmed gone and epoch is saved. */
  clearSigningOutMark(): Promise<void>;
  /** Highest epoch seen in or written to the OPFS signing-out marker. */
  getSigningOutEpoch(): number;
  /** True when prepareRead found an unfinished OPFS signing-out marker that must finish. */
  hasPendingSigningOut(): boolean;
  /** Deletes OPFS backup and tmp files and reports whether all are gone, leftover, or OPFS unavailable. */
  clearBackupsChecked(): Promise<OpfsClearStatus>;
  /**
   * Must only be called inside the single write queue (enqueueWrite).
   * Never clears storage.local unless the atomic OPFS backup succeeded.
   */
  healNow(
    meta: { gen: number; epoch: number; deviceId: string | null },
    opts?: { force?: boolean },
  ): Promise<boolean>;
  readV2Note(deviceId: string): Promise<V2NoteRead>;
  /** False if the second copy could not be written. */
  saveV2Note(deviceId: string, note: VerifiedV2Account): Promise<boolean>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Deterministic JSON encoding for full-content per-key restore verification. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',') + '}';
  }
  return JSON.stringify(value);
}

/** Verifies exact key sets and full content for every key. */
function verifyFullContent(
  expected: Record<string, unknown>,
  actual: Record<string, unknown>,
): boolean {
  const expKeys = Object.keys(expected).sort();
  const actKeys = Object.keys(actual).sort();
  if (expKeys.length !== actKeys.length) return false;
  for (let i = 0; i < expKeys.length; i++) {
    const k = expKeys[i]!;
    if (k !== actKeys[i]) return false;
    if (canonicalJson(expected[k]) !== canonicalJson(actual[k])) return false;
  }
  return true;
}

function hasCompleteAccount(value: unknown): value is { deviceId: string } {
  if (!isPlainObject(value)) return false;
  if (
    typeof value.serverUrl !== 'string' ||
    !value.serverUrl ||
    typeof value.email !== 'string' ||
    !value.email ||
    typeof value.wrappedUserKey !== 'string' ||
    !value.wrappedUserKey ||
    typeof value.deviceId !== 'string' ||
    !value.deviceId
  ) {
    return false;
  }
  if (!isPlainObject(value.kdf)) return false;
  return (
    typeof value.kdf.kdf === 'number' &&
    Number.isFinite(value.kdf.kdf) &&
    typeof value.kdf.iterations === 'number' &&
    Number.isFinite(value.kdf.iterations)
  );
}

function parseEnvelope(raw: string): BackupEnvelope | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainObject(parsed)) return null;
    if (parsed.v !== 1) return null;
    if (typeof parsed.gen !== 'number' || !Number.isFinite(parsed.gen) || parsed.gen < 0) return null;
    if (typeof parsed.epoch !== 'number' || !Number.isFinite(parsed.epoch) || parsed.epoch < 0) return null;
    if (parsed.deviceId !== null && typeof parsed.deviceId !== 'string') return null;
    if (!isPlainObject(parsed.data)) return null;
    return parsed as unknown as BackupEnvelope;
  } catch {
    return null;
  }
}

async function readText(
  root: FileSystemDirectoryHandle,
  name: string,
  dataTimeoutMs: number,
  onTimeout: () => void,
): Promise<{ ok: true; text: string | null } | { ok: false; exists: boolean }> {
  let fh: FileSystemFileHandle;
  try {
    fh = await withOpfsTimeout(root.getFileHandle(name), OPFS_SHORT_TIMEOUT_MS, `getFileHandle:${name}`);
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      onTimeout();
      return { ok: false, exists: false };
    }
    if (isNotFoundError(err)) return { ok: true, text: null };
    return { ok: false, exists: false };
  }
  try {
    const f = await withOpfsTimeout(fh.getFile(), dataTimeoutMs, `getFile:${name}`);
    const text = await withOpfsTimeout(f.text(), dataTimeoutMs, `readText:${name}`);
    return { ok: true, text };
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      onTimeout();
    }
    return { ok: false, exists: true };
  }
}

async function abortWritableBounded(
  w: AbortableWritable,
  label: string,
  onTimeout: () => void,
): Promise<boolean> {
  if (typeof w.abort !== 'function') return true;
  try {
    await withOpfsTimeout(w.abort(), OPFS_SHORT_TIMEOUT_MS, `abort:${label}`);
    return true;
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      onTimeout();
      return false;
    }
    return true;
  }
}

async function writeTextBounded(
  root: FileSystemDirectoryHandle,
  name: string,
  text: string,
  dataTimeoutMs: number,
  onLateArtifact?: () => void,
  onTimeout?: () => void,
): Promise<void> {
  const fh = await withOpfsTimeout(
    root.getFileHandle(name, { create: true }),
    OPFS_SHORT_TIMEOUT_MS,
    `getFileHandle:${name}`,
    () => {
      onLateArtifact?.();
    },
  );
  const notifyTimeout = () => onTimeout?.();
  const w = (await withOpfsTimeout(
    fh.createWritable(),
    OPFS_SHORT_TIMEOUT_MS,
    `createWritable:${name}`,
    (lateW) => {
      void abortWritableBounded(lateW as AbortableWritable, name, notifyTimeout).then((ok) => {
        if (ok) onLateArtifact?.();
      });
    },
  )) as AbortableWritable;
  let abortPromise: Promise<boolean> | null = null;
  const abortOnce = () => (abortPromise ??= abortWritableBounded(w, name, notifyTimeout));
  const dropLateAfterAbort = () => {
    void abortOnce().then((ok) => {
      if (ok) onLateArtifact?.();
    });
  };
  try {
    await withOpfsTimeout(w.write(text), dataTimeoutMs, `write:${name}`, dropLateAfterAbort);
    await withOpfsTimeout(w.close(), dataTimeoutMs, `close:${name}`, dropLateAfterAbort);
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      void abortOnce();
      notifyTimeout();
    } else {
      await abortOnce();
    }
    throw err;
  }
}

function cleanupQuiet(root: FileSystemDirectoryHandle, name: string): void {
  void root.removeEntry(name).catch(() => {});
}

function stripPinKeys(data: Record<string, unknown>): Record<string, unknown> {
  if (!(LOCAL_PIN_WRAP in data) && !(LOCAL_PIN_META in data)) return data;
  const next = { ...data };
  delete next[LOCAL_PIN_WRAP];
  delete next[LOCAL_PIN_META];
  return next;
}

export function createStorageHealer(ext: WebExtApi): StorageHealer {
  const enabled = isChromeOpfsAvailable(ext);
  let damaged = false;
  let suspect = false;
  let damagedThisSession = false;
  let opfsDisabledThisSession = false;
  let opfsWriteCooldownUntil = 0;
  let backupChecked = false;
  let healthChecked = false;
  let signingOutMarkEpoch = 0;
  const signingOutMarkDeviceIds = new Set<string>();
  let signingOutMarkUnknown = false;
  let pendingSigningOut = false;
  const OPFS_WRITE_RETRY_COOLDOWN_MS = 1000;
  const inWriteCooldown = () => Date.now() < opfsWriteCooldownUntil;
  const tripWriteCooldown = () => {
    opfsWriteCooldownUntil = Date.now() + OPFS_WRITE_RETRY_COOLDOWN_MS;
  };

  if (!enabled) {
    return {
      enabled: false,
      isDamaged: () => false,
      prepareRead: async () => 'ok',
      checkNeedsHeal: async () => false,
      markDamaged: async () => {},
      markClean: async () => {},
      recordGen: async () => {},
      markSigningOut: async (epoch: number) => epoch,
      clearSigningOutMark: async () => {},
      getSigningOutEpoch: () => 0,
      hasPendingSigningOut: () => false,
      clearBackupsChecked: async () => 'ok',
      healNow: async () => true,
      readV2Note: async () => ({ status: 'none' }),
      saveV2Note: async () => true,
    };
  }

  const tripTimeout = () => {
    opfsDisabledThisSession = true;
  };

  async function getRoot(): Promise<FileSystemDirectoryHandle> {
    if (opfsDisabledThisSession) {
      throw new OpfsTimeoutError('skipped-after-timeout', 0);
    }
    try {
      return await withOpfsTimeout(
        navigator.storage.getDirectory(),
        OPFS_SHORT_TIMEOUT_MS,
        'getDirectory',
      );
    } catch (err) {
      if (err instanceof OpfsTimeoutError) {
        tripTimeout();
      }
      throw err;
    }
  }

  async function markDamaged(): Promise<void> {
    damaged = true;
    damagedThisSession = true;
    if (opfsDisabledThisSession) return;
    try {
      const root = await getRoot();
      await removeOpfsFileChecked(root, OPFS_CLEAN_FILE, { onTimeout: tripTimeout });
    } catch {
      // Best-effort; localGen vs nk-gen still catches rollback on the next restart.
    }
  }

  async function dropCleanMarker(existingRoot?: FileSystemDirectoryHandle): Promise<void> {
    if (opfsDisabledThisSession) return;
    try {
      const root = existingRoot ?? (await getRoot());
      await removeOpfsFileChecked(root, OPFS_CLEAN_FILE, { onTimeout: tripTimeout });
    } catch (err) {
      if (err instanceof OpfsTimeoutError) tripTimeout();
      // Keep suspect set so the next write retries removing nk-clean.
    }
  }

  async function markClean(gen: number): Promise<void> {
    damaged = false;
    if (opfsDisabledThisSession) return;
    if (inWriteCooldown()) {
      suspect = true;
      await dropCleanMarker();
      return;
    }
    let root: FileSystemDirectoryHandle | undefined;
    try {
      root = await getRoot();
      await writeTextBounded(root, OPFS_GEN_FILE, String(gen), OPFS_SHORT_TIMEOUT_MS, undefined, tripTimeout);
      await writeTextBounded(root, OPFS_CLEAN_FILE, '1', OPFS_SHORT_TIMEOUT_MS, undefined, tripTimeout);
      suspect = false;
    } catch (err) {
      if (err instanceof OpfsTimeoutError) {
        tripTimeout();
        damaged = true;
      } else {
        tripWriteCooldown();
        suspect = true;
        await dropCleanMarker(root);
      }
      // Non-fatal; missing nk-clean simply triggers a safe heal on a later restart.
    }
  }

  async function recordGen(gen: number): Promise<void> {
    if (opfsDisabledThisSession) return;
    if (inWriteCooldown()) {
      suspect = true;
      await dropCleanMarker();
      return;
    }
    let root: FileSystemDirectoryHandle | undefined;
    try {
      root = await getRoot();
      await writeTextBounded(root, OPFS_GEN_FILE, String(gen), OPFS_SHORT_TIMEOUT_MS, undefined, tripTimeout);
      if (suspect) {
        await dropCleanMarker(root);
        return;
      }
      if (!damaged) {
        const hasClean = await opfsFileExists(root, OPFS_CLEAN_FILE).catch((err) => {
          if (err instanceof OpfsTimeoutError) throw err;
          return true;
        });
        if (!hasClean) {
          await writeTextBounded(root, OPFS_CLEAN_FILE, '1', OPFS_SHORT_TIMEOUT_MS, undefined, tripTimeout);
        }
      }
    } catch (err) {
      if (err instanceof OpfsTimeoutError) {
        tripTimeout();
      } else {
        tripWriteCooldown();
        suspect = true;
        await dropCleanMarker(root);
      }
      // Non-fatal.
    }
  }

  function resetInMemoryMark(): void {
    signingOutMarkEpoch = 0;
    signingOutMarkDeviceIds.clear();
    signingOutMarkUnknown = false;
  }

  function recordInMemoryMark(epoch: number, deviceIds: readonly string[], unknown: boolean): void {
    if (epoch > signingOutMarkEpoch) signingOutMarkEpoch = epoch;
    for (const id of deviceIds) signingOutMarkDeviceIds.add(id);
    if (unknown) signingOutMarkUnknown = true;
  }

  async function removeSigningOutMarkChecked(root: FileSystemDirectoryHandle): Promise<boolean> {
    const removed = await removeOpfsFileChecked(root, OPFS_SIGNING_OUT_FILE, {
      onTimeout: tripTimeout,
    });
    if (removed) resetInMemoryMark();
    return removed;
  }

  async function markSigningOut(epoch: number, storageAccount: StorageAccountHint): Promise<number> {
    const merged = await mergeAndWriteSigningOutMark({
      epoch,
      inMemory: {
        epoch: signingOutMarkEpoch,
        deviceIds: [...signingOutMarkDeviceIds],
        unknown: signingOutMarkUnknown,
      },
      storageAccount,
      skipOpfs: opfsDisabledThisSession,
      onTimeout: tripTimeout,
    });
    recordInMemoryMark(merged.epoch, merged.deviceIds, merged.unknown);
    return merged.epoch;
  }

  async function clearSigningOutMark(): Promise<void> {
    pendingSigningOut = false;
    if (opfsDisabledThisSession) return;
    try {
      const root = await getRoot();
      await removeSigningOutMarkChecked(root);
    } catch (err) {
      if (err instanceof OpfsTimeoutError) tripTimeout();
      // Keep in-memory mark until removal is confirmed.
    }
  }

  async function preserveNewAccountAndCleanMark(
    root: FileSystemDirectoryHandle,
    localEpoch: number,
    markEpoch: number,
  ): Promise<boolean> {
    if (localEpoch < markEpoch) {
      try {
        await ext.storage.local.set({ [LOCAL_EPOCH]: markEpoch });
      } catch {
        await markDamaged();
        // Keep the mark until an epoch >= markEpoch is saved; keep the new account usable.
        return false;
      }
    }
    await removeSigningOutMarkChecked(root);
    backupChecked = true;
    return true;
  }

  async function clearPinWipeTombstoneAfterStrip(root: FileSystemDirectoryHandle): Promise<void> {
    if (opfsDisabledThisSession) return;
    await removeOpfsFileChecked(root, OPFS_PIN_WIPE_FILE, { onTimeout: tripTimeout });
  }

  async function stripLocalPinAndClearTombstone(root: FileSystemDirectoryHandle): Promise<void> {
    try {
      const existing = await ext.storage.local.get([LOCAL_PIN_WRAP, LOCAL_PIN_META]);
      if (LOCAL_PIN_WRAP in existing || LOCAL_PIN_META in existing) {
        await ext.storage.local.remove([LOCAL_PIN_WRAP, LOCAL_PIN_META]);
        const check = await ext.storage.local.get([LOCAL_PIN_WRAP, LOCAL_PIN_META]);
        if (LOCAL_PIN_WRAP in check || LOCAL_PIN_META in check) return;
      }
      await clearPinWipeTombstoneAfterStrip(root);
    } catch {
      // Leave nk-pin-wipe in place so the next start retries stripping.
    }
  }

  async function clearBackupsChecked(): Promise<OpfsClearStatus> {
    if (opfsDisabledThisSession) return 'unavailable';
    const status = await clearOpfsFilesChecked(OPFS_BACKUP_FILES, { onTimeout: tripTimeout });
    if (status === 'ok') backupChecked = true;
    return status;
  }

  async function prepareRead(opts?: { signingOut?: boolean }): Promise<'ok' | 'error'> {
    if (backupChecked) return 'ok';

    let localMeta: Record<string, unknown>;
    try {
      localMeta = await ext.storage.local.get([
        LOCAL_ACCOUNT,
        LOCAL_STORAGE_GEN,
        LOCAL_EPOCH,
        LOCAL_SIGNING_OUT,
      ]);
    } catch {
      return 'error';
    }
    const localGen = typeof localMeta[LOCAL_STORAGE_GEN] === 'number' ? localMeta[LOCAL_STORAGE_GEN] : 0;
    const localEpoch = typeof localMeta[LOCAL_EPOCH] === 'number' ? localMeta[LOCAL_EPOCH] : 0;
    const localAcct = localMeta[LOCAL_ACCOUNT];
    const completeAccount = hasCompleteAccount(localAcct);
    const emptyStorage = !completeAccount && !localAcct;
    const canProceedWithoutOpfs = completeAccount || emptyStorage;
    const localDeviceId = completeAccount ? localAcct.deviceId : null;
    const signingOut = opts?.signingOut === true || localMeta[LOCAL_SIGNING_OUT] === true;

    // If sign-out or reset is in progress, never restore from a backup; only try to delete it.
    if (signingOut) {
      if (!opfsDisabledThisSession) {
        try {
          const root = await getRoot();
          const markRead = await readText(root, OPFS_SIGNING_OUT_FILE, OPFS_SHORT_TIMEOUT_MS, tripTimeout);
          if (!markRead.ok) {
            signingOutMarkUnknown = true;
          } else if (markRead.text !== null) {
            const parsed = parseSigningOutMark(markRead.text);
            if (parsed) {
              recordInMemoryMark(parsed.epoch, parsed.deviceIds, parsed.unknown);
            } else {
              signingOutMarkUnknown = true;
            }
          }
        } catch {
          // Best-effort; clearBackupsChecked below still runs if OPFS is available.
        }
        if (!opfsDisabledThisSession) {
          const status = await clearBackupsChecked();
          if (status === 'ok') backupChecked = true;
        }
      }
      return 'ok';
    }

    if (opfsDisabledThisSession) {
      return canProceedWithoutOpfs ? 'ok' : 'error';
    }

    let root: FileSystemDirectoryHandle;
    try {
      root = await getRoot();
    } catch {
      if (emptyStorage && !opfsDisabledThisSession) {
        try {
          root = await getRoot();
        } catch {
          return 'ok';
        }
      } else {
        return canProceedWithoutOpfs ? 'ok' : 'error';
      }
    }

    // Read the OPFS sign-out mark before inspecting or restoring any backup.
    let markState: 'none' | 'valid' | 'broken' = 'none';
    let markEpoch = 0;
    const markDeviceIds = new Set<string>();
    let markUnknown = false;
    const markRead = await readText(root, OPFS_SIGNING_OUT_FILE, OPFS_SHORT_TIMEOUT_MS, tripTimeout);
    if (opfsDisabledThisSession) {
      return canProceedWithoutOpfs ? 'ok' : 'error';
    }
    if (!markRead.ok) {
      markState = 'broken';
    } else if (markRead.text !== null) {
      const parsed = parseSigningOutMark(markRead.text);
      if (parsed !== null) {
        markState = 'valid';
        markEpoch = parsed.epoch;
        markUnknown = parsed.unknown;
        for (const id of parsed.deviceIds) markDeviceIds.add(id);
        recordInMemoryMark(markEpoch, parsed.deviceIds, markUnknown);
      } else {
        markState = 'broken';
      }
    }

    // A complete account counts as a newer sign-in only when unknown is false and its deviceId is not listed.
    const isDifferentAccount =
      completeAccount &&
      markState === 'valid' &&
      !markUnknown &&
      localDeviceId !== null &&
      !markDeviceIds.has(localDeviceId);

    // Read the OPFS PIN-wipe tombstone fail-closed: any present file (valid, corrupt, or unreadable)
    // strips pinWrap/pinMeta so restoring an older backup can never resurrect a wiped PIN wrap.
    let hasPinWipe = false;
    const pinWipeRead = await readText(root, OPFS_PIN_WIPE_FILE, OPFS_SHORT_TIMEOUT_MS, tripTimeout);
    if (opfsDisabledThisSession) {
      return canProceedWithoutOpfs ? 'ok' : 'error';
    }
    if ((pinWipeRead.ok && pinWipeRead.text !== null) || (!pinWipeRead.ok && pinWipeRead.exists)) {
      hasPinWipe = true;
    }

    // Never restore a leftover staging file; storage.local was not cleared before move().
    await removeOpfsFileChecked(root, OPFS_BACKUP_TMP, { onTimeout: tripTimeout });
    if (opfsDisabledThisSession) {
      return canProceedWithoutOpfs ? 'ok' : 'error';
    }

    const read = await readText(root, OPFS_BACKUP_FILE, OPFS_BACKUP_TIMEOUT_MS, tripTimeout);
    if (!read.ok) {
      // Only block empty storage if a backup file is confirmed present but unreadable.
      if (read.exists) return completeAccount ? 'ok' : 'error';
      return canProceedWithoutOpfs ? 'ok' : 'error';
    }
    if (read.text === null) {
      if (hasPinWipe) {
        await stripLocalPinAndClearTombstone(root);
      }
      if (markState === 'valid') {
        if (isDifferentAccount) {
          await preserveNewAccountAndCleanMark(root, localEpoch, markEpoch);
          return 'ok';
        }
        if (localEpoch < markEpoch) {
          // Keep the mark until an epoch >= markEpoch is saved to storage.local.
          pendingSigningOut = true;
          return 'ok';
        }
        await removeSigningOutMarkChecked(root);
      } else if (markState === 'broken') {
        await removeSigningOutMarkChecked(root);
      }
      backupChecked = true;
      return 'ok';
    }

    const env = parseEnvelope(read.text);
    if (!env) {
      // Broken/truncated backup: keep a complete healthy account usable and retry deleting later.
      if (completeAccount) {
        if (hasPinWipe) {
          await stripLocalPinAndClearTombstone(root);
        }
        const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, {
          onTimeout: tripTimeout,
        });
        if (removed) {
          if (isDifferentAccount) {
            await preserveNewAccountAndCleanMark(root, localEpoch, markEpoch);
          } else {
            backupChecked = true;
          }
        }
        return 'ok';
      }
      return 'error';
    }

    // Broken/unreadable sign-out mark: backup cannot be shown newer, so never restore over empty storage.
    if (markState === 'broken') {
      return completeAccount ? 'ok' : 'error';
    }

    // A backup counts as a newer sign-in only when unknown is false, its deviceId is known, and it is not listed.
    const isBackupOfDifferentAccount =
      markState === 'valid' &&
      !markUnknown &&
      env.deviceId !== null &&
      !markDeviceIds.has(env.deviceId);

    // Valid sign-out mark newer than the backup: never restore, only delete.
    // If storage already holds a new sign-in (different deviceId), keep it, bump epoch, and clean up.
    if (markState === 'valid' && env.epoch < markEpoch && !isBackupOfDifferentAccount) {
      const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, { onTimeout: tripTimeout });
      if (isDifferentAccount) {
        if (hasPinWipe) {
          await stripLocalPinAndClearTombstone(root);
        }
        if (removed) {
          await preserveNewAccountAndCleanMark(root, localEpoch, markEpoch);
        }
        return 'ok';
      }
      pendingSigningOut = true;
      return 'ok';
    }

    // Ignore and delete any backup older than what is already stored, or from a different account
    // while storage already holds a complete account.
    const isOlder =
      localEpoch > env.epoch ||
      localGen > env.gen ||
      (localDeviceId !== null && localDeviceId !== env.deviceId);
    if (isOlder) {
      if (hasPinWipe) {
        await stripLocalPinAndClearTombstone(root);
      }
      const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, {
        onTimeout: tripTimeout,
      });
      if (removed) {
        if (isDifferentAccount) {
          await preserveNewAccountAndCleanMark(root, localEpoch, markEpoch);
          return 'ok';
        }
        if (markState === 'valid' && localEpoch >= markEpoch) {
          await removeSigningOutMarkChecked(root);
        }
        backupChecked = true;
        return 'ok';
      }
      // Storage is strictly newer than the backup; keep it usable and retry deleting later.
      return completeAccount ? 'ok' : 'error';
    }

    const restoredData = hasPinWipe ? stripPinKeys(env.data) : env.data;

    // Killed after restore completed but before nk-backup.json was removed: skip redundant clear().
    if (localGen === env.gen && localEpoch === env.epoch) {
      try {
        const curAll = await ext.storage.local.get(null);
        if (verifyFullContent(restoredData, curAll)) {
          const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, {
            onTimeout: tripTimeout,
          });
          if (removed) {
            if (hasPinWipe) {
              await clearPinWipeTombstoneAfterStrip(root);
            }
            let clean = true;
            if (isBackupOfDifferentAccount) {
              clean = await preserveNewAccountAndCleanMark(root, localEpoch, markEpoch);
            } else if (markState === 'valid' && localEpoch >= markEpoch) {
              await removeSigningOutMarkChecked(root);
            }
            backupChecked = true;
            if (clean) await markClean(env.gen);
          }
          return 'ok';
        }
      } catch {
        return completeAccount ? 'ok' : 'error';
      }
    }

    // Restore from backup, verify full content per key against an unshared snapshot, and confirm backup removal.
    try {
      const expected = structuredClone(restoredData);
      await ext.storage.local.clear();
      if (Object.keys(restoredData).length > 0) {
        await ext.storage.local.set(restoredData);
      }
      const actual = await ext.storage.local.get(null);
      if (!verifyFullContent(expected, actual)) {
        return 'error';
      }
      const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, {
        onTimeout: tripTimeout,
      });
      if (!removed) {
        return 'error';
      }
      if (hasPinWipe) {
        await clearPinWipeTombstoneAfterStrip(root);
      }
      let clean = true;
      if (isBackupOfDifferentAccount) {
        clean = await preserveNewAccountAndCleanMark(root, env.epoch, markEpoch);
      } else if (markState === 'valid' && env.epoch >= markEpoch) {
        await removeSigningOutMarkChecked(root);
      }
      backupChecked = true;
      if (clean) await markClean(env.gen);
      return 'ok';
    } catch {
      // Keep nk-backup.json intact so a later start retries once there is room.
      return 'error';
    }
  }

  async function checkNeedsHeal(localGen: number): Promise<boolean> {
    if (damaged) return true;
    if (healthChecked || opfsDisabledThisSession) return damaged;
    try {
      const root = await getRoot();
      const hasClean = await opfsFileExists(root, OPFS_CLEAN_FILE);
      const genRead = await readText(root, OPFS_GEN_FILE, OPFS_SHORT_TIMEOUT_MS, tripTimeout);
      if (!genRead.ok && opfsDisabledThisSession) return false;
      const opfsGen = genRead.ok && genRead.text ? Number.parseInt(genRead.text, 10) : 0;
      healthChecked = true;
      if (!hasClean) {
        if ((Number.isFinite(opfsGen) && opfsGen > 0) || localGen > 0) {
          damaged = true;
          return true;
        }
        // First run or clean upgrade from an older version with no OPFS marker yet.
        await markClean(localGen);
        return false;
      }
      if (Number.isFinite(opfsGen) && opfsGen > localGen) {
        damaged = true;
        return true;
      }
      return false;
    } catch (err) {
      if (err instanceof OpfsTimeoutError) tripTimeout();
      return false;
    }
  }

  async function healNow(
    meta: {
      gen: number;
      epoch: number;
      deviceId: string | null;
    },
    opts?: { force?: boolean },
  ): Promise<boolean> {
    if (!damaged) return true;
    // Once Chrome refuses a storage.local write or times out in this session, skip automatic OPFS
    // backup until restart. When handleSync forces a retry, probe a 1-key write first so a still-full
    // disk fails closed without calling clear(), then fall through to full backup/clear/restore/verify.
    if (opfsDisabledThisSession || inWriteCooldown()) return false;
    if (damagedThisSession) {
      if (!opts?.force) return false;
      try {
        await ext.storage.local.set({ [LOCAL_STORAGE_GEN]: meta.gen });
      } catch {
        tripWriteCooldown();
        return false;
      }
    }

    let root: FileSystemDirectoryHandle;
    try {
      root = await getRoot();
    } catch {
      return false;
    }

    let all: Record<string, unknown>;
    try {
      all = await ext.storage.local.get(null);
    } catch {
      return false;
    }

    const envelope: BackupEnvelope = {
      v: 1,
      gen: meta.gen,
      epoch: meta.epoch,
      deviceId: meta.deviceId,
      data: all,
    };
    const serialized = JSON.stringify(envelope);
    const expected = (JSON.parse(serialized) as BackupEnvelope).data;

    let aborted = false;
    const dropLateTmp = () => cleanupQuiet(root, OPFS_BACKUP_TMP);
    const dropLateBackup = () => {
      cleanupQuiet(root, OPFS_BACKUP_FILE);
      cleanupQuiet(root, OPFS_BACKUP_TMP);
    };

    try {
      const tmp = (await withOpfsTimeout(
        root.getFileHandle(OPFS_BACKUP_TMP, { create: true }),
        OPFS_SHORT_TIMEOUT_MS,
        'getFileHandle:tmp',
        dropLateTmp,
      )) as MoveableHandle;
      if (typeof tmp.move !== 'function') {
        tripWriteCooldown();
        await removeOpfsFileChecked(root, OPFS_BACKUP_TMP, { onTimeout: tripTimeout });
        return false;
      }
      const w = (await withOpfsTimeout(
        tmp.createWritable(),
        OPFS_SHORT_TIMEOUT_MS,
        'createWritable:tmp',
        (lateW) => {
          void abortWritableBounded(lateW as AbortableWritable, 'tmp', tripTimeout).then((ok) => {
            if (ok) dropLateTmp();
          });
        },
      )) as AbortableWritable;
      let abortPromise: Promise<boolean> | null = null;
      const abortOnce = () => (abortPromise ??= abortWritableBounded(w, 'tmp', tripTimeout));
      const dropLateTmpAfterAbort = () => {
        void abortOnce().then((ok) => {
          if (ok) dropLateTmp();
        });
      };
      try {
        await withOpfsTimeout(w.write(serialized), OPFS_BACKUP_TIMEOUT_MS, 'write:tmp', dropLateTmpAfterAbort);
        await withOpfsTimeout(w.close(), OPFS_BACKUP_TIMEOUT_MS, 'close:tmp', dropLateTmpAfterAbort);
      } catch (err) {
        if (err instanceof OpfsTimeoutError) {
          void abortOnce();
          throw err;
        }
        // Abort the writable stream BEFORE removing nk-backup.tmp; deleting an open OPFS
        // writable stream on a 0-byte disk can deadlock Chrome's service worker.
        const abortedCleanly = await abortOnce();
        if (!abortedCleanly) {
          throw new OpfsTimeoutError('abort:tmp', OPFS_SHORT_TIMEOUT_MS);
        }
        throw err;
      }
      await withOpfsTimeout(
        tmp.move(OPFS_BACKUP_FILE),
        OPFS_SHORT_TIMEOUT_MS,
        'move:backup',
        dropLateBackup,
      );
    } catch (err) {
      aborted = true;
      if (err instanceof OpfsTimeoutError) {
        tripTimeout();
      } else {
        // Pause OPFS backup retries briefly so unlock/sync/lock never hammer a full disk.
        tripWriteCooldown();
        // No room for backup (or OPFS write failed): never clear storage.local.
        await removeOpfsFileChecked(root, OPFS_BACKUP_TMP, { onTimeout: tripTimeout });
      }
      return false;
    }

    if (aborted) return false;

    try {
      await ext.storage.local.clear();
      if (Object.keys(all).length > 0) {
        await ext.storage.local.set(all);
      }
      const actual = await ext.storage.local.get(null);
      if (!verifyFullContent(expected, actual)) {
        // Keep nk-backup.json intact for the next start.
        backupChecked = false;
        return false;
      }
    } catch {
      // Keep nk-backup.json intact for the next start.
      backupChecked = false;
      return false;
    }

    const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE, {
      onTimeout: tripTimeout,
    });
    if (!removed) {
      backupChecked = false;
      return false;
    }
    backupChecked = true;
    damaged = false;
    damagedThisSession = false;
    await markClean(meta.gen);
    return true;
  }

  async function readV2Note(deviceId: string): Promise<V2NoteRead> {
    let read: Awaited<ReturnType<typeof readText>>;
    try {
      read = await readText(await getRoot(), OPFS_V2_NOTE_FILE, OPFS_SHORT_TIMEOUT_MS, tripTimeout);
    } catch {
      return { status: 'unreadable' };
    }
    if (!read.ok) return { status: read.exists ? 'damaged' : 'unreadable' };
    if (read.text === null) return { status: 'none' };
    if (!read.text) return { status: 'empty' };
    try {
      const { deviceId: owner, verifyingKey, securityVersion } = JSON.parse(read.text);
      if (
        typeof owner !== 'string' ||
        typeof verifyingKey !== 'string' ||
        !Number.isSafeInteger(securityVersion) ||
        securityVersion <= 0
      ) {
        return { status: 'damaged' };
      }
      if (owner !== deviceId) return { status: 'none' };
      return { status: 'found', note: { verifyingKey, securityVersion } };
    } catch {
      return { status: 'damaged' };
    }
  }

  async function saveV2Note(deviceId: string, note: VerifiedV2Account): Promise<boolean> {
    // The browser replaces the file only when the write is complete, so a failed one keeps the old note
    try {
      const text = JSON.stringify({ deviceId, ...note });
      await writeTextBounded(await getRoot(), OPFS_V2_NOTE_FILE, text, OPFS_SHORT_TIMEOUT_MS, undefined, tripTimeout);
      return true;
    } catch {
      // A first write that failed leaves an empty file, which would look like a lost note
      if ((await readV2Note(deviceId)).status === 'empty') {
        await getRoot()
          .then((root) => removeOpfsFileChecked(root, OPFS_V2_NOTE_FILE, { onTimeout: tripTimeout }))
          .catch(() => {});
      }
      return false;
    }
  }

  return {
    enabled,
    isDamaged: () => damaged,
    prepareRead,
    checkNeedsHeal,
    markDamaged,
    markClean,
    recordGen,
    markSigningOut,
    clearSigningOutMark,
    getSigningOutEpoch: () => signingOutMarkEpoch,
    hasPendingSigningOut: () => pendingSigningOut,
    clearBackupsChecked,
    healNow,
    readV2Note,
    saveV2Note,
  };
}
