// Standalone on-demand click-only Card/Identity fill listener (ISOLATED world, top frame).
// Injected strictly when `tabs.sendMessage` finds no existing content receiver (e.g. inline
// autofill disabled or tab opened before enabling it). Zero auto-fill, zero secret storage.

import { installCardIdentityFillListener, type MinimalMessageRuntime } from './card-identity-fill.js';

const INSTALLED_KEY = '__nkCardIdentityFillInstalled';
const g = globalThis as unknown as {
  browser?: { runtime?: MinimalMessageRuntime };
  chrome?: { runtime?: MinimalMessageRuntime };
  [INSTALLED_KEY]?: boolean;
};

if (!g[INSTALLED_KEY]) {
  const runtime = g.browser?.runtime ?? g.chrome?.runtime;
  if (runtime?.onMessage?.addListener) {
    g[INSTALLED_KEY] = true;
    installCardIdentityFillListener(runtime, document);
  }
}
