import type { WebExtApi } from '../platform/ext.js';
import { LOCAL_ACCOUNT, LOCAL_STORAGE_GEN, LOCAL_SYNC_CACHE } from '../platform/storage-keys.js';

const CLEAN_FILE = 'nk-clean';
const GEN_FILE = 'nk-gen';
const BACKUP_TMP = 'nk-backup.tmp';
const BACKUP_FILE = 'nk-backup.json';

type MoveableHandle = FileSystemFileHandle & { move?: (name: string) => Promise<void> };

export interface StorageHealer {
  readonly enabled: boolean;
  isDamaged(): boolean;
  restorePendingBackup(): Promise<boolean>;
  checkNeedsHeal(localGen: number): Promise<boolean>;
  markDamaged(): Promise<void>;
  markClean(gen: number): Promise<void>;
  recordGen(gen: number): Promise<void>;
  clearBackup(): Promise<void>;
  healNow(getEpoch: () => number): Promise<boolean>;
}

function canUseChromeOpfs(ext: WebExtApi): boolean {
  try {
    return (
      ext.runtime.getURL('').startsWith('chrome-extension:') &&
      typeof navigator !== 'undefined' &&
      typeof navigator.storage?.getDirectory === 'function'
    );
  } catch {
    return false;
  }
}

async function getRoot(): Promise<FileSystemDirectoryHandle> {
  return navigator.storage.getDirectory();
}

async function fileExists(root: FileSystemDirectoryHandle, name: string): Promise<boolean> {
  try {
    await root.getFileHandle(name);
    return true;
  } catch {
    return false;
  }
}

async function readText(root: FileSystemDirectoryHandle, name: string): Promise<string | null> {
  try {
    const fh = await root.getFileHandle(name);
    return await (await fh.getFile()).text();
  } catch {
    return null;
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

async function removeQuiet(root: FileSystemDirectoryHandle, name: string): Promise<void> {
  try {
    await root.removeEntry(name);
  } catch {
    // Missing or unreadable; safe to ignore.
  }
}

function verifyRestored(
  expected: Record<string, unknown>,
  actual: Record<string, unknown>,
): boolean {
  for (const k of Object.keys(expected)) {
    if (!(k in actual)) return false;
  }
  const expAcct = expected[LOCAL_ACCOUNT] as { deviceId?: string } | undefined;
  const actAcct = actual[LOCAL_ACCOUNT] as { deviceId?: string } | undefined;
  if (expAcct && expAcct.deviceId !== actAcct?.deviceId) return false;
  const expSync = expected[LOCAL_SYNC_CACHE] as { syncedAt?: number; ciphers?: unknown[] } | undefined;
  const actSync = actual[LOCAL_SYNC_CACHE] as { syncedAt?: number; ciphers?: unknown[] } | undefined;
  if (expSync) {
    if (!actSync || actSync.syncedAt !== expSync.syncedAt) return false;
    if ((expSync.ciphers?.length ?? 0) !== (actSync.ciphers?.length ?? 0)) return false;
  }
  return true;
}

export function createStorageHealer(ext: WebExtApi): StorageHealer {
  const enabled = canUseChromeOpfs(ext);
  let damaged = false;
  let healingPromise: Promise<boolean> | null = null;
  let checkedOnce = false;

  if (!enabled) {
    return {
      enabled: false,
      isDamaged: () => false,
      restorePendingBackup: async () => true,
      checkNeedsHeal: async () => false,
      markDamaged: async () => {},
      markClean: async () => {},
      recordGen: async () => {},
      clearBackup: async () => {},
      healNow: async () => true,
    };
  }

  async function markDamaged(): Promise<void> {
    damaged = true;
    try {
      const root = await getRoot();
      await removeQuiet(root, CLEAN_FILE);
    } catch {
      // Best-effort; localGen vs opfsGen still catches rollback on next restart.
    }
  }

  async function markClean(gen: number): Promise<void> {
    damaged = false;
    try {
      const root = await getRoot();
      await writeText(root, GEN_FILE, String(gen));
      await writeText(root, CLEAN_FILE, '1');
    } catch {
      // Non-fatal.
    }
  }

  async function recordGen(gen: number): Promise<void> {
    try {
      const root = await getRoot();
      await writeText(root, GEN_FILE, String(gen));
      if (!damaged && !(await fileExists(root, CLEAN_FILE))) {
        await writeText(root, CLEAN_FILE, '1');
      }
    } catch {
      // Non-fatal.
    }
  }

  async function clearBackup(): Promise<void> {
    try {
      const root = await getRoot();
      await removeQuiet(root, BACKUP_FILE);
      await removeQuiet(root, BACKUP_TMP);
    } catch {
      // Non-fatal.
    }
  }

  async function restorePendingBackup(): Promise<boolean> {
    try {
      const root = await getRoot();
      const raw = await readText(root, BACKUP_FILE);
      if (raw === null) return true;
      const data = JSON.parse(raw) as Record<string, unknown>;
      await ext.storage.local.clear();
      if (Object.keys(data).length > 0) {
        await ext.storage.local.set(data);
      }
      const back = await ext.storage.local.get(Object.keys(data));
      if (!verifyRestored(data, back)) return false;
      await removeQuiet(root, BACKUP_FILE);
      const gen = typeof data[LOCAL_STORAGE_GEN] === 'number' ? (data[LOCAL_STORAGE_GEN] as number) : 0;
      await markClean(gen);
      return true;
    } catch {
      // Keep backup intact so a later start can finish restoring once disk has room.
      return false;
    }
  }

  async function checkNeedsHeal(localGen: number): Promise<boolean> {
    if (damaged) return true;
    if (checkedOnce) return damaged;
    try {
      const root = await getRoot();
      const hasClean = await fileExists(root, CLEAN_FILE);
      const genText = await readText(root, GEN_FILE);
      const opfsGen = genText ? Number.parseInt(genText, 10) : 0;
      checkedOnce = true;
      if (!hasClean) {
        if (opfsGen > 0 || localGen > 0) {
          damaged = true;
          return true;
        }
        // First ever run: initialize clean sentinel.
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

  async function healNow(getEpoch: () => number): Promise<boolean> {
    if (!damaged) return true;
    if (healingPromise) return healingPromise;
    healingPromise = (async () => {
      let root: FileSystemDirectoryHandle;
      try {
        root = await getRoot();
      } catch {
        return false;
      }
      const startEpoch = getEpoch();
      let all: Record<string, unknown>;
      try {
        all = await ext.storage.local.get(null);
      } catch {
        return false;
      }
      try {
        const tmp = (await root.getFileHandle(BACKUP_TMP, { create: true })) as MoveableHandle;
        const w = await tmp.createWritable();
        await w.write(JSON.stringify(all));
        await w.close();
        if (typeof tmp.move === 'function') {
          await tmp.move(BACKUP_FILE);
        } else {
          await writeText(root, BACKUP_FILE, JSON.stringify(all));
          await removeQuiet(root, BACKUP_TMP);
        }
      } catch {
        // Disk nearly full or OPFS write failed: never clear storage.local.
        await removeQuiet(root, BACKUP_TMP);
        return false;
      }

      if (getEpoch() !== startEpoch) {
        await removeQuiet(root, BACKUP_FILE);
        return false;
      }

      try {
        await ext.storage.local.clear();
        if (Object.keys(all).length > 0) {
          await ext.storage.local.set(all);
        }
        const check = await ext.storage.local.get(Object.keys(all));
        if (!verifyRestored(all, check)) return false;
      } catch {
        // Leave BACKUP_FILE in place so next startup restores it.
        return false;
      }

      await removeQuiet(root, BACKUP_FILE);
      damaged = false;
      try {
        await writeText(root, CLEAN_FILE, '1');
      } catch {
        // Non-fatal.
      }
      return true;
    })().finally(() => {
      healingPromise = null;
    });
    return healingPromise;
  }

  return {
    enabled,
    isDamaged: () => damaged,
    restorePendingBackup,
    checkNeedsHeal,
    markDamaged,
    markClean,
    recordGen,
    clearBackup,
    healNow,
  };
}
