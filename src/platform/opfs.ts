import type { WebExtApi } from './ext.js';

// Shared OPFS file names used by the Chrome post-ENOSPC storage recovery module
// and the popup reset fallback.
export const OPFS_CLEAN_FILE = 'nk-clean';
export const OPFS_GEN_FILE = 'nk-gen';
export const OPFS_SIGNING_OUT_FILE = 'nk-signing-out';
export const OPFS_BACKUP_TMP = 'nk-backup.tmp';
export const OPFS_BACKUP_FILE = 'nk-backup.json';
export const OPFS_BACKUP_FILES = [OPFS_BACKUP_TMP, OPFS_BACKUP_FILE] as const;
export const OPFS_ALL_FILES = [
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  OPFS_BACKUP_TMP,
  OPFS_BACKUP_FILE,
] as const;

// Bounded waits for OPFS calls inside the extension write queue.
// Measured in Actions on a 12 MB vault: metadata 0-2 ms, write 34-39 ms, close 1-2 ms, read 19-22 ms, full heal 565 ms.
export const OPFS_SHORT_TIMEOUT_MS = 2000;
export const OPFS_BACKUP_TIMEOUT_MS = 3000;

export type OpfsClearStatus = 'ok' | 'leftover' | 'unavailable';

export class OpfsTimeoutError extends Error {
  readonly label: string;
  readonly timeoutMs: number;
  constructor(label: string, timeoutMs: number) {
    super(`OPFS call timed out after ${timeoutMs} ms: ${label}`);
    this.name = 'OpfsTimeoutError';
    this.label = label;
    this.timeoutMs = timeoutMs;
  }
}

/**
 * Runs an OPFS promise with a hard timeout so a hung disk call never freezes the queue.
 * If the promise resolves after timing out, onLateResolve runs to clean up any late artifact.
 */
export function withOpfsTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
  onLateResolve?: (value: T) => void,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new OpfsTimeoutError(label, timeoutMs));
    }, timeoutMs);

    promise.then(
      (value) => {
        if (settled) {
          try {
            onLateResolve?.(value);
          } catch {
            // Never leak a rejection from late cleanup.
          }
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export function isNotFoundError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as { name?: unknown }).name === 'NotFoundError'
  );
}

/**
 * Only Chrome suffers from reusing a damaged LevelDB WAL tail after a full disk.
 * Keep Firefox on its existing path by checking for a Chrome extension origin plus OPFS support.
 */
export function isChromeOpfsAvailable(ext: WebExtApi): boolean {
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

export async function opfsFileExists(
  root: FileSystemDirectoryHandle,
  name: string,
  timeoutMs: number = OPFS_SHORT_TIMEOUT_MS,
): Promise<boolean> {
  try {
    await withOpfsTimeout(root.getFileHandle(name), timeoutMs, `getFileHandle:${name}`);
    return true;
  } catch (err) {
    if (isNotFoundError(err)) return false;
    throw err;
  }
}

/**
 * Removes an OPFS file and checks that it is really gone.
 * Returns false if deletion fails, times out, or the file is still present.
 */
export async function removeOpfsFileChecked(
  root: FileSystemDirectoryHandle,
  name: string,
  opts?: { timeoutMs?: number; onTimeout?: () => void },
): Promise<boolean> {
  const timeoutMs = opts?.timeoutMs ?? OPFS_SHORT_TIMEOUT_MS;
  try {
    await withOpfsTimeout(root.removeEntry(name), timeoutMs, `removeEntry:${name}`);
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts?.onTimeout?.();
      return false;
    }
    if (!isNotFoundError(err)) return false;
  }
  try {
    return !(await opfsFileExists(root, name, timeoutMs));
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts?.onTimeout?.();
    }
    return false;
  }
}

/** Removes all named OPFS files and reports whether all are confirmed gone, left behind, or OPFS was unavailable. */
export async function clearOpfsFilesChecked(
  names: readonly string[],
  opts?: { timeoutMs?: number; onTimeout?: () => void },
): Promise<OpfsClearStatus> {
  const timeoutMs = opts?.timeoutMs ?? OPFS_SHORT_TIMEOUT_MS;
  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(navigator.storage.getDirectory(), timeoutMs, 'getDirectory');
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts?.onTimeout?.();
    }
    return 'unavailable';
  }
  let allGone = true;
  let timedOut = false;
  for (const name of names) {
    const removed = await removeOpfsFileChecked(root, name, {
      timeoutMs,
      onTimeout: () => {
        timedOut = true;
        opts?.onTimeout?.();
      },
    });
    if (timedOut) return 'unavailable';
    if (!removed) allGone = false;
  }
  return allGone ? 'ok' : 'leftover';
}

type AbortableWritable = FileSystemWritableFileStream & { abort?: () => Promise<void> };

/**
 * Writes a small OPFS text file with hard timeouts. Never throws; returns true only on clean close.
 */
export async function writeOpfsTextBounded(
  name: string,
  text: string,
  timeoutMs: number = OPFS_SHORT_TIMEOUT_MS,
): Promise<boolean> {
  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(navigator.storage.getDirectory(), timeoutMs, 'getDirectory');
  } catch {
    return false;
  }
  let w: AbortableWritable | null = null;
  try {
    const fh = await withOpfsTimeout(
      root.getFileHandle(name, { create: true }),
      timeoutMs,
      `getFileHandle:${name}`,
    );
    w = (await withOpfsTimeout(
      fh.createWritable(),
      timeoutMs,
      `createWritable:${name}`,
      (lateW) => {
        const aw = lateW as AbortableWritable;
        if (typeof aw.abort === 'function') void aw.abort().catch(() => {});
      },
    )) as AbortableWritable;
    const abortLate = () => {
      if (w && typeof w.abort === 'function') void w.abort().catch(() => {});
    };
    await withOpfsTimeout(w.write(text), timeoutMs, `write:${name}`, abortLate);
    await withOpfsTimeout(w.close(), timeoutMs, `close:${name}`, abortLate);
    return true;
  } catch (err) {
    if (w && typeof w.abort === 'function') {
      if (err instanceof OpfsTimeoutError) {
        void w.abort().catch(() => {});
      } else {
        await withOpfsTimeout(w.abort(), timeoutMs, `abort:${name}`).catch(() => {});
      }
    }
    return false;
  }
}
