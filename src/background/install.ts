import type { WebExtApi } from '../platform/ext.js';

export const ONBOARDING_PATH = 'popup.html?onboarding=1';

export function handleInstalled(
  api: Pick<WebExtApi, 'runtime' | 'tabs'>,
  details: { reason?: string } | undefined,
): void {
  if (details?.reason !== 'install') return;
  const create = api.tabs?.create;
  if (typeof create !== 'function') return;
  try {
    void Promise.resolve(
      create.call(api.tabs, { url: api.runtime.getURL(ONBOARDING_PATH), active: true }),
    ).catch(() => {});
  } catch {
    // Ignore tab creation errors during install.
  }
}
