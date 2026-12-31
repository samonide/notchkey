import type { WebExtApi } from './ext.js';

// Shared OPFS file names used by the Chrome post-ENOSPC storage recovery module
// and the popup reset fallback.
export const OPFS_CLEAN_FILE = 'nk-clean';
export const OPFS_GEN_FILE = 'nk-gen';
export const OPFS_SIGNING_OUT_FILE = 'nk-signing-out';
export const OPFS_PIN_WIPE_FILE = 'nk-pin-wipe';
export const OPFS_BACKUP_TMP = 'nk-backup.tmp';
export const OPFS_BACKUP_FILE = 'nk-backup.json';
/** Second copy of the V2 account note, which must outlive storage.local losing its last writes. */
export const OPFS_V2_NOTE_FILE = 'nk-v2';
export const OPFS_BACKUP_FILES = [
  OPFS_BACKUP_TMP,
  OPFS_BACKUP_FILE,
  OPFS_V2_NOTE_FILE,
  OPFS_PIN_WIPE_FILE,
] as const;
export const OPFS_ALL_FILES = [
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  ...OPFS_BACKUP_FILES,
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

/** What a crash in the middle of a write leaves next to the named files. It holds the new, unfinished text. */
async function listSwapFiles(root: FileSystemDirectoryHandle, names: readonly string[]): Promise<string[]> {
  const found: string[] = [];
  // Missing in TypeScript's own list of browser functions
  const { keys } = root as unknown as { keys(): AsyncIterable<string> };
  for await (const file of keys.call(root)) {
    if (file.endsWith('.crswap') && names.some((name) => file.startsWith(`${name}.`))) found.push(file);
  }
  return found;
}

/**
 * Removes all named OPFS files, with what a crash left of them, and reports whether all are confirmed gone,
 * left behind, or OPFS was unavailable.
 */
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
  let swapFiles: string[] = [];
  try {
    swapFiles = await withOpfsTimeout(listSwapFiles(root, names), timeoutMs, 'keys');
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts?.onTimeout?.();
      return 'unavailable';
    }
    allGone = false;
  }
  for (const name of [...names, ...swapFiles]) {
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

export interface SigningOutMark {
  epoch: number;
  deviceIds: string[];
  unknown: boolean;
}

export type StorageAccountHint =
  | { status: 'absent' }
  | { status: 'present'; deviceId: string | null }
  | { status: 'error' };

function isPlainObj(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseSigningOutMark(raw: string): SigningOutMark | null {
  try {
    const parsed: unknown = JSON.parse(raw.trim());
    if (!isPlainObj(parsed)) return null;
    const epoch = parsed.epoch;
    if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch <= 0) return null;
    const rawIds = parsed.deviceIds;
    if (!Array.isArray(rawIds)) return null;
    const seen = new Set<string>();
    const deviceIds: string[] = [];
    for (const id of rawIds) {
      if (typeof id !== 'string' || !id) return null;
      if (!seen.has(id)) {
        seen.add(id);
        deviceIds.push(id);
      }
    }
    if (typeof parsed.unknown !== 'boolean') return null;
    return { epoch, deviceIds, unknown: parsed.unknown };
  } catch {
    return null;
  }
}

async function readOpfsTextWithRoot(
  root: FileSystemDirectoryHandle,
  name: string,
  timeoutMs: number,
  onTimeout?: () => void,
): Promise<{ ok: true; text: string | null } | { ok: false; exists: boolean }> {
  let fh: FileSystemFileHandle;
  try {
    fh = await withOpfsTimeout(root.getFileHandle(name), OPFS_SHORT_TIMEOUT_MS, `getFileHandle:${name}`);
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      onTimeout?.();
      return { ok: false, exists: false };
    }
    if (isNotFoundError(err)) return { ok: true, text: null };
    return { ok: false, exists: false };
  }
  try {
    const f = await withOpfsTimeout(fh.getFile(), timeoutMs, `getFile:${name}`);
    const text = await withOpfsTimeout(f.text(), timeoutMs, `readText:${name}`);
    return { ok: true, text };
  } catch (err) {
    if (err instanceof OpfsTimeoutError) onTimeout?.();
    return { ok: false, exists: true };
  }
}

function parseBackupDeviceId(raw: string): { ok: true; deviceId: string } | { ok: false } {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainObj(parsed) || parsed.v !== 1) return { ok: false };
    if (typeof parsed.deviceId === 'string' && parsed.deviceId) {
      return { ok: true, deviceId: parsed.deviceId };
    }
    return { ok: false };
  } catch {
    return { ok: false };
  }
}

/**
 * Shared builder/merger for nk-signing-out used by both background and popup reset fallback.
 * Reads any existing mark and leftover backup with bounded timeouts, merges epoch/deviceIds/unknown,
 * and writes nk-signing-out best-effort without ever throwing or blocking clear().
 */
export async function mergeAndWriteSigningOutMark(opts: {
  epoch: number;
  inMemory?: { epoch: number; deviceIds: readonly string[]; unknown: boolean };
  storageAccount: StorageAccountHint;
  skipOpfs?: boolean;
  onTimeout?: () => void;
}): Promise<SigningOutMark> {
  const seen = new Set<string>();
  const deviceIds: string[] = [];
  const addId = (id: string | null | undefined) => {
    if (typeof id === 'string' && id && !seen.has(id)) {
      seen.add(id);
      deviceIds.push(id);
    }
  };

  let epoch = Math.max(opts.epoch, opts.inMemory?.epoch ?? 0);
  let unknown = opts.inMemory?.unknown === true;
  if (opts.inMemory) {
    for (const id of opts.inMemory.deviceIds) addId(id);
  }
  if (opts.storageAccount.status === 'error') {
    unknown = true;
  } else if (opts.storageAccount.status === 'present') {
    if (opts.storageAccount.deviceId) addId(opts.storageAccount.deviceId);
    else unknown = true;
  }

  if (opts.skipOpfs) {
    return { epoch, deviceIds, unknown };
  }

  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(
      navigator.storage.getDirectory(),
      OPFS_SHORT_TIMEOUT_MS,
      'getDirectory',
    );
  } catch (err) {
    if (err instanceof OpfsTimeoutError) opts.onTimeout?.();
    return { epoch, deviceIds, unknown: true };
  }

  let timedOut = false;
  const noteTimeout = () => {
    timedOut = true;
    opts.onTimeout?.();
  };

  // 1. Merge any existing nk-signing-out mark on disk.
  const markRead = await readOpfsTextWithRoot(
    root,
    OPFS_SIGNING_OUT_FILE,
    OPFS_SHORT_TIMEOUT_MS,
    noteTimeout,
  );
  if (!markRead.ok) {
    unknown = true;
  } else if (markRead.text !== null) {
    const existing = parseSigningOutMark(markRead.text);
    if (!existing) {
      unknown = true;
    } else {
      if (existing.epoch > epoch) epoch = existing.epoch;
      if (existing.unknown) unknown = true;
      for (const id of existing.deviceIds) addId(id);
    }
  }

  // 2. Include readable leftover nk-backup.json deviceId; unreadable/unusable backup sets unknown.
  if (!timedOut) {
    const bakRead = await readOpfsTextWithRoot(
      root,
      OPFS_BACKUP_FILE,
      OPFS_BACKUP_TIMEOUT_MS,
      noteTimeout,
    );
    if (!bakRead.ok) {
      unknown = true;
    } else if (bakRead.text !== null) {
      const parsedBak = parseBackupDeviceId(bakRead.text);
      if (parsedBak.ok) addId(parsedBak.deviceId);
      else unknown = true;
    }
  } else {
    unknown = true;
  }

  const merged: SigningOutMark = { epoch, deviceIds, unknown };
  if (timedOut) return merged;

  // 3. Write merged mark with bounded timeout; never throw or block clear().
  let w: AbortableWritable | null = null;
  try {
    const fh = await withOpfsTimeout(
      root.getFileHandle(OPFS_SIGNING_OUT_FILE, { create: true }),
      OPFS_SHORT_TIMEOUT_MS,
      `getFileHandle:${OPFS_SIGNING_OUT_FILE}`,
    );
    w = (await withOpfsTimeout(
      fh.createWritable(),
      OPFS_SHORT_TIMEOUT_MS,
      `createWritable:${OPFS_SIGNING_OUT_FILE}`,
      (lateW) => {
        const aw = lateW as AbortableWritable;
        if (typeof aw.abort === 'function') void aw.abort().catch(() => {});
      },
    )) as AbortableWritable;
    const abortLate = () => {
      if (w && typeof w.abort === 'function') void w.abort().catch(() => {});
    };
    await withOpfsTimeout(
      w.write(JSON.stringify(merged)),
      OPFS_SHORT_TIMEOUT_MS,
      `write:${OPFS_SIGNING_OUT_FILE}`,
      abortLate,
    );
    await withOpfsTimeout(
      w.close(),
      OPFS_SHORT_TIMEOUT_MS,
      `close:${OPFS_SIGNING_OUT_FILE}`,
      abortLate,
    );
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts.onTimeout?.();
      if (w && typeof w.abort === 'function') void w.abort().catch(() => {});
    } else if (w && typeof w.abort === 'function') {
      await withOpfsTimeout(w.abort(), OPFS_SHORT_TIMEOUT_MS, `abort:${OPFS_SIGNING_OUT_FILE}`).catch(
        () => {},
      );
    }
  }
  return merged;
}

export interface PinWipeTombstone {
  v: 1;
  accountBindHash: string;
  wipedAt: number;
  epoch: number;
}

const PIN_WIPE_KEYS = new Set(['v', 'accountBindHash', 'wipedAt', 'epoch']);

export function isValidPinWipeTombstone(value: unknown): value is PinWipeTombstone {
  if (!isPlainObj(value)) return false;
  const keys = Object.keys(value);
  if (keys.length !== PIN_WIPE_KEYS.size) return false;
  for (const key of keys) {
    if (!PIN_WIPE_KEYS.has(key)) return false;
  }
  if (value.v !== 1) return false;
  if (
    typeof value.accountBindHash !== 'string' ||
    value.accountBindHash.length === 0 ||
    value.accountBindHash.length > 256
  ) {
    return false;
  }
  if (typeof value.wipedAt !== 'number' || !Number.isSafeInteger(value.wipedAt) || value.wipedAt < 0) {
    return false;
  }
  if (typeof value.epoch !== 'number' || !Number.isSafeInteger(value.epoch) || value.epoch < 0) {
    return false;
  }
  return true;
}

export function parsePinWipeTombstone(raw: string): PinWipeTombstone | null {
  try {
    const parsed: unknown = JSON.parse(raw.trim());
    return isValidPinWipeTombstone(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export type PinWipeTombstoneRead =
  | { status: 'absent' }
  | { status: 'present'; tombstone: PinWipeTombstone }
  | { status: 'broken' }
  | { status: 'unavailable' };

/**
 * Writes the bounded OPFS marker recording a 5-failure PIN wipe so an older
 * OPFS backup restore cannot resurrect a wiped PIN wrap. Never throws.
 */
export async function writePinWipeTombstone(
  tombstone: PinWipeTombstone,
  opts?: { skipOpfs?: boolean; onTimeout?: () => void },
): Promise<boolean> {
  if (!isValidPinWipeTombstone(tombstone) || opts?.skipOpfs) return false;
  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(
      navigator.storage.getDirectory(),
      OPFS_SHORT_TIMEOUT_MS,
      'getDirectory',
    );
  } catch (err) {
    if (err instanceof OpfsTimeoutError) opts?.onTimeout?.();
    return false;
  }

  let w: AbortableWritable | null = null;
  try {
    const fh = await withOpfsTimeout(
      root.getFileHandle(OPFS_PIN_WIPE_FILE, { create: true }),
      OPFS_SHORT_TIMEOUT_MS,
      `getFileHandle:${OPFS_PIN_WIPE_FILE}`,
    );
    w = (await withOpfsTimeout(
      fh.createWritable(),
      OPFS_SHORT_TIMEOUT_MS,
      `createWritable:${OPFS_PIN_WIPE_FILE}`,
      (lateW) => {
        const aw = lateW as AbortableWritable;
        if (typeof aw.abort === 'function') void aw.abort().catch(() => {});
      },
    )) as AbortableWritable;
    const abortLate = () => {
      if (w && typeof w.abort === 'function') void w.abort().catch(() => {});
    };
    await withOpfsTimeout(
      w.write(JSON.stringify(tombstone)),
      OPFS_SHORT_TIMEOUT_MS,
      `write:${OPFS_PIN_WIPE_FILE}`,
      abortLate,
    );
    await withOpfsTimeout(
      w.close(),
      OPFS_SHORT_TIMEOUT_MS,
      `close:${OPFS_PIN_WIPE_FILE}`,
      abortLate,
    );
    return true;
  } catch (err) {
    if (err instanceof OpfsTimeoutError) {
      opts?.onTimeout?.();
      if (w && typeof w.abort === 'function') void w.abort().catch(() => {});
    } else if (w && typeof w.abort === 'function') {
      await withOpfsTimeout(w.abort(), OPFS_SHORT_TIMEOUT_MS, `abort:${OPFS_PIN_WIPE_FILE}`).catch(
        () => {},
      );
    }
    return false;
  }
}

/** Reads and validates the OPFS PIN-wipe tombstone with bounded timeouts. Never throws. */
export async function readPinWipeTombstone(opts?: {
  skipOpfs?: boolean;
  onTimeout?: () => void;
}): Promise<PinWipeTombstoneRead> {
  if (opts?.skipOpfs) return { status: 'unavailable' };
  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(
      navigator.storage.getDirectory(),
      OPFS_SHORT_TIMEOUT_MS,
      'getDirectory',
    );
  } catch (err) {
    if (err instanceof OpfsTimeoutError) opts?.onTimeout?.();
    return { status: 'unavailable' };
  }
  const read = await readOpfsTextWithRoot(
    root,
    OPFS_PIN_WIPE_FILE,
    OPFS_SHORT_TIMEOUT_MS,
    opts?.onTimeout,
  );
  if (!read.ok) return { status: read.exists ? 'broken' : 'unavailable' };
  if (read.text === null) return { status: 'absent' };
  const tombstone = parsePinWipeTombstone(read.text);
  return tombstone ? { status: 'present', tombstone } : { status: 'broken' };
}

/** Deletes the OPFS PIN-wipe tombstone and confirms it is gone. Never throws. */
export async function clearPinWipeTombstone(opts?: {
  skipOpfs?: boolean;
  onTimeout?: () => void;
}): Promise<boolean> {
  if (opts?.skipOpfs) return false;
  let root: FileSystemDirectoryHandle;
  try {
    root = await withOpfsTimeout(
      navigator.storage.getDirectory(),
      OPFS_SHORT_TIMEOUT_MS,
      'getDirectory',
    );
  } catch (err) {
    if (err instanceof OpfsTimeoutError) opts?.onTimeout?.();
    return false;
  }
  return removeOpfsFileChecked(root, OPFS_PIN_WIPE_FILE, { onTimeout: opts?.onTimeout });
}
