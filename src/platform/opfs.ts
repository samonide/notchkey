import type { WebExtApi } from './ext.js';

// Shared OPFS file names used by the Chrome post-ENOSPC storage recovery module
// and the popup reset fallback.
export const OPFS_CLEAN_FILE = 'nk-clean';
export const OPFS_GEN_FILE = 'nk-gen';
export const OPFS_BACKUP_TMP = 'nk-backup.tmp';
export const OPFS_BACKUP_FILE = 'nk-backup.json';
export const OPFS_BACKUP_FILES = [OPFS_BACKUP_TMP, OPFS_BACKUP_FILE] as const;
export const OPFS_ALL_FILES = [
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  OPFS_BACKUP_TMP,
  OPFS_BACKUP_FILE,
] as const;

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
): Promise<boolean> {
  try {
    await root.getFileHandle(name);
    return true;
  } catch (err) {
    if (isNotFoundError(err)) return false;
    throw err;
  }
}

/**
 * Removes an OPFS file and checks that it is really gone.
 * Returns false if deletion fails or the file is still present.
 */
export async function removeOpfsFileChecked(
  root: FileSystemDirectoryHandle,
  name: string,
): Promise<boolean> {
  try {
    await root.removeEntry(name);
  } catch (err) {
    if (!isNotFoundError(err)) return false;
  }
  try {
    return !(await opfsFileExists(root, name));
  } catch {
    return false;
  }
}

/** Removes all named OPFS files and returns true only if every one is confirmed gone. */
export async function clearOpfsFilesChecked(names: readonly string[]): Promise<boolean> {
  let root: FileSystemDirectoryHandle;
  try {
    root = await navigator.storage.getDirectory();
  } catch {
    return false;
  }
  let allGone = true;
  for (const name of names) {
    if (!(await removeOpfsFileChecked(root, name))) {
      allGone = false;
    }
  }
  return allGone;
}
