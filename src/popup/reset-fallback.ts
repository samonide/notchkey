import type { ExtensionApi } from '../platform/ext.js';

/** Popup-only fallback when the background does not answer resetLocal at all. */
export async function clearLocalFallback(ext: ExtensionApi): Promise<void> {
  await ext.storage.session.clear().catch(() => {});
  await ext.storage.local.clear();
  const left = await ext.storage.local.get(['account', 'syncCache']);
  if (Object.keys(left).length > 0) throw new Error('Data still present');
  await ext.storage.local.set({ epoch: Date.now() }).catch(() => {});
}
