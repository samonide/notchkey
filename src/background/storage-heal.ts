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
// - All new state is written after the heal finishes, never before.
// - Vault data and keys stay in their existing encrypted form; no new permissions are needed.

import type { WebExtApi } from '../platform/ext.js';
import {
  clearOpfsFilesChecked,
  isChromeOpfsAvailable,
  isNotFoundError,
  OPFS_BACKUP_FILE,
  OPFS_BACKUP_FILES,
  OPFS_BACKUP_TMP,
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  opfsFileExists,
  removeOpfsFileChecked,
} from '../platform/opfs.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_STORAGE_GEN,
} from '../platform/storage-keys.js';

type MoveableHandle = FileSystemFileHandle & { move?: (name: string) => Promise<void> };

interface BackupEnvelope {
  v: 1;
  gen: number;
  epoch: number;
  deviceId: string | null;
  data: Record<string, unknown>;
}

export interface StorageHealer {
  readonly enabled: boolean;
  isDamaged(): boolean;
  /** Checks for a pending OPFS backup once per background start (and retries after failure). */
  prepareRead(): Promise<'ok' | 'error'>;
  /** Checks nk-clean / nk-gen once per background start unless already marked damaged. */
  checkNeedsHeal(localGen: number): Promise<boolean>;
  markDamaged(): Promise<void>;
  markClean(gen: number): Promise<void>;
  recordGen(gen: number): Promise<void>;
  /** Deletes OPFS backup and tmp files and confirms both are really gone. */
  clearBackupsChecked(): Promise<boolean>;
  /**
   * Must only be called inside the single write queue (enqueueWrite).
   * Never clears storage.local unless the atomic OPFS backup succeeded.
   */
  healNow(meta: { gen: number; epoch: number; deviceId: string | null }): Promise<boolean>;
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
): Promise<{ ok: true; text: string | null } | { ok: false }> {
  try {
    const fh = await root.getFileHandle(name);
    const f = await fh.getFile();
    return { ok: true, text: await f.text() };
  } catch (err) {
    if (isNotFoundError(err)) return { ok: true, text: null };
    return { ok: false };
  }
}

async function writeText(
  root: FileSystemDirectoryHandle,
  name: string,
  text: string,
): Promise<void> {
  const fh = await root.getFileHandle(name, { create: true });
  const w = await fh.createWritable();
  await w.write(text);
  await w.close();
}

export function createStorageHealer(ext: WebExtApi): StorageHealer {
  const enabled = isChromeOpfsAvailable(ext);
  let damaged = false;
  let damagedThisSession = false;
  let backupChecked = false;
  let healthChecked = false;

  if (!enabled) {
    return {
      enabled: false,
      isDamaged: () => false,
      prepareRead: async () => 'ok',
      checkNeedsHeal: async () => false,
      markDamaged: async () => {},
      markClean: async () => {},
      recordGen: async () => {},
      clearBackupsChecked: async () => true,
      healNow: async () => true,
    };
  }

  async function markDamaged(): Promise<void> {
    damaged = true;
    damagedThisSession = true;
    try {
      const root = await navigator.storage.getDirectory();
      await removeOpfsFileChecked(root, OPFS_CLEAN_FILE);
    } catch {
      // Best-effort; localGen vs nk-gen still catches rollback on the next restart.
    }
  }

  async function markClean(gen: number): Promise<void> {
    damaged = false;
    try {
      const root = await navigator.storage.getDirectory();
      await writeText(root, OPFS_GEN_FILE, String(gen));
      await writeText(root, OPFS_CLEAN_FILE, '1');
    } catch {
      // Non-fatal; missing nk-clean simply triggers a safe heal on a later write.
    }
  }

  async function recordGen(gen: number): Promise<void> {
    try {
      const root = await navigator.storage.getDirectory();
      await writeText(root, OPFS_GEN_FILE, String(gen));
      if (!damaged) {
        const hasClean = await opfsFileExists(root, OPFS_CLEAN_FILE).catch(() => true);
        if (!hasClean) await writeText(root, OPFS_CLEAN_FILE, '1');
      }
    } catch {
      // Non-fatal.
    }
  }

  async function clearBackupsChecked(): Promise<boolean> {
    const gone = await clearOpfsFilesChecked(OPFS_BACKUP_FILES);
    if (gone) backupChecked = true;
    return gone;
  }

  async function prepareRead(): Promise<'ok' | 'error'> {
    if (backupChecked) return 'ok';
    let root: FileSystemDirectoryHandle;
    try {
      root = await navigator.storage.getDirectory();
    } catch {
      return 'error';
    }

    // Never restore a leftover staging file; storage.local was not cleared before move().
    await removeOpfsFileChecked(root, OPFS_BACKUP_TMP);

    const read = await readText(root, OPFS_BACKUP_FILE);
    if (!read.ok) {
      return 'error';
    }
    if (read.text === null) {
      backupChecked = true;
      return 'ok';
    }

    const env = parseEnvelope(read.text);
    if (!env) {
      // Broken/truncated backup: drop it only if storage.local still holds a complete account.
      try {
        const local = await ext.storage.local.get(LOCAL_ACCOUNT);
        if (hasCompleteAccount(local[LOCAL_ACCOUNT])) {
          const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE);
          if (!removed) return 'error';
          backupChecked = true;
          return 'ok';
        }
      } catch {
        return 'error';
      }
      return 'error';
    }

    let localMeta: Record<string, unknown>;
    try {
      localMeta = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_STORAGE_GEN, LOCAL_EPOCH]);
    } catch {
      return 'error';
    }
    const localGen = typeof localMeta[LOCAL_STORAGE_GEN] === 'number' ? localMeta[LOCAL_STORAGE_GEN] : 0;
    const localEpoch = typeof localMeta[LOCAL_EPOCH] === 'number' ? localMeta[LOCAL_EPOCH] : 0;
    const localAcct = localMeta[LOCAL_ACCOUNT];
    const localDeviceId = hasCompleteAccount(localAcct) ? localAcct.deviceId : null;

    // Ignore and delete any backup older than what is already stored (or from another account at >= gen).
    const isOlder =
      localGen > env.gen ||
      (localGen === env.gen && localEpoch > env.epoch) ||
      (localDeviceId !== null &&
        env.deviceId !== null &&
        localDeviceId !== env.deviceId &&
        localGen >= env.gen);
    if (isOlder) {
      const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE);
      if (!removed) return 'error';
      backupChecked = true;
      return 'ok';
    }

    // Killed after restore completed but before nk-backup.json was removed: skip redundant clear().
    if (localGen === env.gen && localEpoch === env.epoch) {
      try {
        const curAll = await ext.storage.local.get(null);
        if (verifyFullContent(env.data, curAll)) {
          const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE);
          if (!removed) return 'error';
          backupChecked = true;
          await markClean(env.gen);
          return 'ok';
        }
      } catch {
        return 'error';
      }
    }

    // Restore from backup, verify full content per key against an unshared snapshot, and confirm backup removal.
    try {
      const expected = structuredClone(env.data);
      await ext.storage.local.clear();
      if (Object.keys(env.data).length > 0) {
        await ext.storage.local.set(env.data);
      }
      const actual = await ext.storage.local.get(null);
      if (!verifyFullContent(expected, actual)) {
        return 'error';
      }
      const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE);
      if (!removed) {
        return 'error';
      }
      backupChecked = true;
      await markClean(env.gen);
      return 'ok';
    } catch {
      // Keep nk-backup.json intact so a later start retries once there is room.
      return 'error';
    }
  }

  async function checkNeedsHeal(localGen: number): Promise<boolean> {
    if (damaged) return true;
    if (healthChecked) return damaged;
    try {
      const root = await navigator.storage.getDirectory();
      const hasClean = await opfsFileExists(root, OPFS_CLEAN_FILE);
      const genRead = await readText(root, OPFS_GEN_FILE);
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
    } catch {
      return false;
    }
  }

  async function healNow(meta: {
    gen: number;
    epoch: number;
    deviceId: string | null;
  }): Promise<boolean> {
    if (!damaged) return true;
    // Once Chrome refuses a storage.local write in this session, it keeps refusing until
    // restart. Skip creating an OPFS backup on a potentially 0-byte disk; heal after restart.
    if (damagedThisSession) return false;
    let root: FileSystemDirectoryHandle;
    try {
      root = await navigator.storage.getDirectory();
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

    try {
      const tmp = (await root.getFileHandle(OPFS_BACKUP_TMP, { create: true })) as MoveableHandle;
      const w = await tmp.createWritable();
      await w.write(serialized);
      await w.close();
      if (typeof tmp.move === 'function') {
        await tmp.move(OPFS_BACKUP_FILE);
      } else {
        await writeText(root, OPFS_BACKUP_FILE, serialized);
        if (!(await removeOpfsFileChecked(root, OPFS_BACKUP_TMP))) {
          return false;
        }
      }
    } catch {
      // No room for backup (or OPFS write failed): never clear storage.local.
      await removeOpfsFileChecked(root, OPFS_BACKUP_TMP);
      return false;
    }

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

    const removed = await removeOpfsFileChecked(root, OPFS_BACKUP_FILE);
    if (!removed) {
      backupChecked = false;
      return false;
    }
    backupChecked = true;
    damaged = false;
    await markClean(meta.gen);
    return true;
  }

  return {
    enabled,
    isDamaged: () => damaged,
    prepareRead,
    checkNeedsHeal,
    markDamaged,
    markClean,
    recordGen,
    clearBackupsChecked,
    healNow,
  };
}
