// Background service controller wrapping src/core/custom-icons.ts (F9).
// Strictly local raster icons only (PNG, JPEG, WebP verified by magic bytes & dimensions
// in src/core/custom-icons.ts; SVG/HTML/GIF/remote URLs rejected).
// Zero network access, serialized storage writes, quota-capped, wiped on sign-out/reset.

import {
  getIconStoreUsage,
  MAX_ICON_COUNT,
  MAX_TOTAL_ICON_BYTES,
  pruneOrphanIcons,
  putIconWithQuota,
  removeIconFromStore,
  toSafeIconStoreRecord,
  validateAndEncodeIcon,
  type IconValidationErrorReason,
  type LocalIconRecord,
  type LocalIconStore,
} from '../core/custom-icons.js';

export const LOCAL_CUSTOM_ICONS_KEY = 'localCustomIcons';

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

export interface CustomIconsStoragePort {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface CustomIconsControllerDeps {
  storage: CustomIconsStoragePort;
  storageKey?: string;
  maxBytes?: number;
  maxCount?: number;
  evictOldest?: boolean;
  now?: () => number;
}

export type SetIconResult =
  | { ok: true; record: LocalIconRecord; evictedIds: string[] }
  | { ok: false; reason: IconValidationErrorReason | 'storage_failed' };

export interface IconQuotaStatus {
  totalBytes: number;
  count: number;
  maxBytes: number;
  maxCount: number;
  remainingBytes: number;
  remainingCount: number;
}

export function createCustomIconsController(deps: CustomIconsControllerDeps) {
  const storageKey = deps.storageKey ?? LOCAL_CUSTOM_ICONS_KEY;
  const maxBytes = deps.maxBytes ?? MAX_TOTAL_ICON_BYTES;
  const maxCount = deps.maxCount ?? MAX_ICON_COUNT;
  const evictOldest = deps.evictOldest ?? false;
  const nowFn = deps.now ?? (() => Date.now());
  let queue: Promise<void> = Promise.resolve();

  const runSerialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = queue.then(fn, fn);
    queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  async function readStoreUnsafe(): Promise<LocalIconStore> {
    let raw: unknown;
    try {
      raw = (await deps.storage.get(storageKey))[storageKey];
    } catch {
      return {};
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
    const out: LocalIconStore = {};
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(key) || !value || typeof value !== 'object' || Array.isArray(value)) {
        continue;
      }
      const r = value as Partial<LocalIconRecord>;
      const checked = toSafeIconStoreRecord(
        key,
        {
          ok: true,
          mime: r.mime!,
          width: r.width!,
          height: r.height!,
          bytesLength: r.bytesLength!,
          dataUrl: r.dataUrl!,
        },
        typeof r.updatedAt === 'number' ? r.updatedAt : 0,
      );
      if (checked.ok) {
        out[key] = checked.record;
      }
    }
    return out;
  }

  async function writeStoreUnsafe(store: LocalIconStore): Promise<void> {
    if (Object.keys(store).length === 0) {
      await deps.storage.remove(storageKey);
    } else {
      await deps.storage.set({ [storageKey]: store });
    }
  }

  async function setIcon(
    itemId: string,
    bytes: Uint8Array,
    declaredMime?: string,
  ): Promise<SetIconResult> {
    return runSerialized(async () => {
      // Validate magic bytes, MIME match, active-content markers, dimensions, and per-icon byte cap.
      const validated = validateAndEncodeIcon(bytes, declaredMime, 0, 0);
      if (!validated.ok) return validated;

      const safe = toSafeIconStoreRecord(itemId, validated, nowFn());
      if (!safe.ok) return safe;

      const store = await readStoreUnsafe();
      const put = putIconWithQuota(store, safe.record, {
        maxBytes,
        maxCount,
        evictOldest,
      });
      if (!put.ok) return put;

      try {
        await writeStoreUnsafe(put.store);
      } catch {
        return { ok: false as const, reason: 'storage_failed' as const };
      }
      return { ok: true as const, record: safe.record, evictedIds: put.evictedIds };
    });
  }

  async function getIcon(itemId: string): Promise<LocalIconRecord | null> {
    if (FORBIDDEN_KEYS.has(itemId)) return null;
    const store = await readStoreUnsafe();
    return Object.prototype.hasOwnProperty.call(store, itemId) ? (store[itemId] ?? null) : null;
  }

  async function removeIcon(itemId: string): Promise<{ ok: true; removed: boolean } | { ok: false; reason: 'storage_failed' }> {
    return runSerialized(async () => {
      const store = await readStoreUnsafe();
      const had = Object.prototype.hasOwnProperty.call(store, itemId);
      if (!had) return { ok: true as const, removed: false };
      const next = removeIconFromStore(store, itemId);
      try {
        await writeStoreUnsafe(next);
      } catch {
        return { ok: false as const, reason: 'storage_failed' as const };
      }
      return { ok: true as const, removed: true };
    });
  }

  async function pruneOrphans(
    validItemIds: ReadonlySet<string> | readonly string[],
  ): Promise<{ removedIds: string[]; remainingCount: number }> {
    const live = validItemIds instanceof Set ? validItemIds : new Set(validItemIds);
    return runSerialized(async () => {
      const store = await readStoreUnsafe();
      const { store: next, removedIds } = pruneOrphanIcons(store, live);
      if (removedIds.length > 0) {
        await writeStoreUnsafe(next).catch(() => {});
      }
      return { removedIds, remainingCount: Object.keys(next).length };
    });
  }

  async function getQuotaStatus(): Promise<IconQuotaStatus> {
    const store = await readStoreUnsafe();
    const { totalBytes, count } = getIconStoreUsage(store);
    return {
      totalBytes,
      count,
      maxBytes,
      maxCount,
      remainingBytes: Math.max(0, maxBytes - totalBytes),
      remainingCount: Math.max(0, maxCount - count),
    };
  }

  async function wipeAll(): Promise<void> {
    await runSerialized(async () => {
      await deps.storage.remove(storageKey).catch(() => {});
    });
  }

  return {
    setIcon,
    getIcon,
    removeIcon,
    pruneOrphans,
    getQuotaStatus,
    wipeAll,
  };
}
