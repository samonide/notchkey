import type { WebExtApi } from '../platform/ext.js';
import {
  clearOpfsFilesChecked,
  isChromeOpfsAvailable,
  OPFS_ALL_FILES,
  OPFS_SHORT_TIMEOUT_MS,
  OPFS_SIGNING_OUT_FILE,
  writeOpfsTextBounded,
} from '../platform/opfs.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_SIGNING_OUT,
  LOCAL_SYNC_CACHE,
} from '../platform/storage-keys.js';

/** Popup-only fallback when the background does not answer resetLocal at all. */
export async function clearLocalFallback(ext: WebExtApi): Promise<void> {
  await ext.storage.session.clear().catch(() => {});
  const raw = await ext.storage.local
    .get([LOCAL_ACCOUNT, LOCAL_EPOCH])
    .catch(() => ({} as Record<string, unknown>));
  const savedEpoch = typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
  const epoch = Math.max(Date.now(), savedEpoch + 1);
  const acct = raw[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
  const deviceId = typeof acct?.deviceId === 'string' && acct.deviceId ? acct.deviceId : null;

  const chromeOpfs = isChromeOpfsAvailable(ext);
  const opfsGone = chromeOpfs
    ? (await clearOpfsFilesChecked(OPFS_ALL_FILES)) === 'ok'
    : true;
  if (chromeOpfs && !opfsGone) {
    await writeOpfsTextBounded(
      OPFS_SIGNING_OUT_FILE,
      JSON.stringify({ epoch, deviceId }),
      OPFS_SHORT_TIMEOUT_MS,
    );
  }
  await ext.storage.local.clear();
  const left = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE]);
  if (Object.keys(left).length > 0) {
    throw new Error('Data still present');
  }
  if (!opfsGone) {
    await ext.storage.local
      .set({ [LOCAL_EPOCH]: epoch, [LOCAL_SIGNING_OUT]: true })
      .catch(() => {});
    throw new Error('Data still present');
  }
  let epochSaved = false;
  try {
    await ext.storage.local.set({ [LOCAL_EPOCH]: epoch });
    epochSaved = true;
  } catch {
    // Keep any existing nk-signing-out mark until an epoch >= mark is saved.
  }
  if (chromeOpfs && epochSaved) {
    await clearOpfsFilesChecked([OPFS_SIGNING_OUT_FILE]).catch(() => {});
  }
}
