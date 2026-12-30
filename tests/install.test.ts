import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { handleInstalled, ONBOARDING_PATH } from '../src/background/install.js';
import type { WebExtApi } from '../src/platform/ext.js';

function makeApi(createImpl?: (info: { url?: string; active?: boolean }) => Promise<{ id?: number }>) {
  const calls: Array<{ url?: string; active?: boolean; receiverMatches: boolean }> = [];
  const tabs: WebExtApi['tabs'] = createImpl
    ? {
        async query() {
          return [];
        },
        create(info) {
          calls.push({ ...info, receiverMatches: this === tabs });
          return createImpl(info);
        },
      }
    : undefined;
  const api: Pick<WebExtApi, 'runtime' | 'tabs'> = {
    tabs,
    runtime: {
      sendMessage: async () => undefined as never,
      getURL: (p: string) => `chrome-extension://test-id/${p}`,
      onMessage: { addListener() {} },
    },
  };
  return { api, calls };
}

describe('handleInstalled onboarding tab', () => {
  it('opens popup.html?onboarding=1 in an active tab on install', () => {
    const { api, calls } = makeApi(async () => ({ id: 1 }));
    handleInstalled(api, { reason: 'install' });
    assert.deepEqual(calls, [
      {
        url: `chrome-extension://test-id/${ONBOARDING_PATH}`,
        active: true,
        receiverMatches: true,
      },
    ]);
  });

  it('does not open a tab on update, chrome_update, or missing reason', () => {
    const { api, calls } = makeApi(async () => ({ id: 1 }));
    handleInstalled(api, { reason: 'update' });
    handleInstalled(api, { reason: 'chrome_update' });
    handleInstalled(api, { reason: 'shared_module_update' });
    handleInstalled(api, {});
    handleInstalled(api, undefined);
    assert.equal(calls.length, 0);
  });

  it('handles missing tabs.create gracefully', () => {
    const { api } = makeApi(undefined);
    assert.doesNotThrow(() => handleInstalled(api, { reason: 'install' }));
  });

  it('swallows rejected or throwing tabs.create calls', async () => {
    const rejected = makeApi(() => Promise.reject(new Error('no window')));
    assert.doesNotThrow(() => handleInstalled(rejected.api, { reason: 'install' }));
    await new Promise((r) => setImmediate(r));
    assert.equal(rejected.calls.length, 1);

    const throwing = makeApi(() => {
      throw new Error('sync failure');
    });
    assert.doesNotThrow(() => handleInstalled(throwing.api, { reason: 'install' }));
    assert.equal(throwing.calls.length, 1);
  });
});
