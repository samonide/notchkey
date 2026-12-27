import type { WebExtApi } from '../platform/ext.js';
import {
  clearOpfsFilesChecked,
  isChromeOpfsAvailable,
  mergeAndWriteSigningOutMark,
  OPFS_ALL_FILES,
  OPFS_SHORT_TIMEOUT_MS,
  OPFS_SIGNING_OUT_FILE,
  withOpfsTimeout,
  type StorageAccountHint,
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
  let savedEpoch = 0;
  let storageAccount: StorageAccountHint;
  try {
    const raw = await withOpfsTimeout(
      ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_EPOCH]),
      OPFS_SHORT_TIMEOUT_MS,
      'fallback:localGet',
    );
    savedEpoch = typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
    const acct = raw[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
    storageAccount =
      acct === undefined
        ? { status: 'absent' }
        : {
            status: 'present',
            deviceId: typeof acct?.deviceId === 'string' && acct.deviceId ? acct.deviceId : null,
          };
  } catch {
    storageAccount = { status: 'error' };
  }
  let epoch = Math.max(Date.now(), savedEpoch + 1);

  const chromeOpfs = isChromeOpfsAvailable(ext);
  const opfsGone = chromeOpfs
    ? (await clearOpfsFilesChecked(OPFS_ALL_FILES)) === 'ok'
    : true;
  if (chromeOpfs && !opfsGone) {
    const merged = await mergeAndWriteSigningOutMark({
      epoch,
      storageAccount,
    });
    if (merged.epoch > epoch) epoch = merged.epoch;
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
