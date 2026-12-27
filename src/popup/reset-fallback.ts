import type { WebExtApi } from '../platform/ext.js';
import {
  clearOpfsFilesChecked,
  isChromeOpfsAvailable,
  OPFS_ALL_FILES,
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
  const opfsGone = isChromeOpfsAvailable(ext)
    ? (await clearOpfsFilesChecked(OPFS_ALL_FILES)) === 'ok'
    : true;
  await ext.storage.local.clear();
  const left = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE]);
  if (Object.keys(left).length > 0) {
    throw new Error('Data still present');
  }
  const epoch = Date.now();
  if (!opfsGone) {
    await ext.storage.local
      .set({ [LOCAL_EPOCH]: epoch, [LOCAL_SIGNING_OUT]: true })
      .catch(() => {});
    throw new Error('Data still present');
  }
  await ext.storage.local.set({ [LOCAL_EPOCH]: epoch }).catch(() => {});
}
