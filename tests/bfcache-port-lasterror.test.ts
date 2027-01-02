import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createAutoSaveHandler } from '../src/background/autosave.js';
import { createFillHandler } from '../src/background/fill.js';
import { createInlineHandler } from '../src/background/inline.js';
import type { ExtPort, WebExtApi } from '../src/platform/ext.js';
import { FillSession } from '../src/popup/fill-session.js';

const BFCACHE_LAST_ERROR =
  'The page keeping the extension port is moved into back/forward cache, so the message channel is closed.';

function makeTrackedPort(name: string, origin = 'https://example.test') {
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];
  let disconnected = false;
  const port: ExtPort = {
    name,
    sender: {
      id: 'ext-test-id',
      frameId: 0,
      url: `${origin}/login`,
      tab: { id: 1, url: `${origin}/login` },
    },
    postMessage() {},
    disconnect() {
      disconnected = true;
    },
    onMessage: { addListener: (cb) => msgListeners.push(cb) },
    onDisconnect: { addListener: (cb) => discListeners.push(cb) },
  };
  return {
    port,
    isDisconnected: () => disconnected,
    fireDisconnectWithLastError(): boolean {
      let read = false;
      const g = globalThis as { chrome?: unknown };
      const had = Object.prototype.hasOwnProperty.call(g, 'chrome');
      const prev = g.chrome;
      Object.defineProperty(g, 'chrome', {
        configurable: true,
        writable: true,
        value: {
          runtime: {
            get lastError() {
              read = true;
              return { message: BFCACHE_LAST_ERROR };
            },
          },
        },
      });
      try {
        for (const cb of discListeners) cb();
      } finally {
        if (had) {
          Object.defineProperty(g, 'chrome', { configurable: true, writable: true, value: prev });
        } else {
          delete g.chrome;
        }
      }
      return read;
    },
  };
}

function makeFakeExt(): WebExtApi {
  const noop = async () => {};
  return {
    runtime: {
      id: 'ext-test-id',
      getURL: (p) => `chrome-extension://ext-test-id/${p}`,
      sendMessage: async () => undefined as never,
      onMessage: { addListener() {} },
    },
    storage: {
      local: { get: async () => ({}), set: noop, remove: noop, clear: noop },
      session: { get: async () => ({}), set: noop, remove: noop, clear: noop },
    },
    alarms: { create() {}, clear: async () => true, onAlarm: { addListener() {} } },
    permissions: { contains: async () => true, request: async () => true },
    tabs: {
      query: async () => [],
      get: async (id) => ({ id, url: 'https://example.test/login' }),
    },
  };
}

describe('bfcache port onDisconnect runtime.lastError replay', () => {
  it('consumes chrome.runtime.lastError on nk-inline disconnect', () => {
    const ext = makeFakeExt();
    const inline = createInlineHandler({
      ext,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, matches: [], totalMatched: 0, pageDomain: null }),
      registrableDomain: () => null,
    });
    const fake = makeTrackedPort('nk-inline');
    inline.handleInlinePort(fake.port);
    assert.equal(fake.fireDisconnectWithLastError(), true, 'nk-inline onDisconnect must read chrome.runtime.lastError');
  });

  it('consumes chrome.runtime.lastError on nk-autosave disconnect', () => {
    const ext = makeFakeExt();
    const autoSave = createAutoSaveHandler({
      ext,
      isUnlocked: async () => true,
      getSession: async () => null,
    });
    const fake = makeTrackedPort('nk-autosave');
    autoSave.handleAutoSavePort(fake.port);
    assert.equal(fake.fireDisconnectWithLastError(), true, 'nk-autosave onDisconnect must read chrome.runtime.lastError');
  });

  it('consumes chrome.runtime.lastError on nk-fill disconnect', () => {
    const ext = makeFakeExt();
    const filler = createFillHandler({
      ext,
      now: () => Date.now(),
      loadItem: async () => ({ ok: false, reason: 'not_found', error: 'missing' }),
      checkSnapshot: () => 'locked',
      openLogin: async () => 'stale',
      matchPage: async () => ({ ok: true, coreAvailable: true, matches: [], totalMatched: 0, pageDomain: null }),
      registrableDomain: () => null,
      verifyPassword: async () => ({ ok: false, reason: 'locked', error: 'locked' }),
    });
    const fake = makeTrackedPort('nk-fill');
    filler.connect(fake.port);
    assert.equal(fake.fireDisconnectWithLastError(), true, 'nk-fill onDisconnect must read chrome.runtime.lastError');
  });

  it('consumes chrome.runtime.lastError on popup FillSession disconnect', () => {
    const fake = makeTrackedPort('nk-fill');
    const session = new FillSession({
      connect: () => fake.port,
      onChange: () => {},
    });
    session.start();
    assert.equal(fake.fireDisconnectWithLastError(), true, 'FillSession onDisconnect must read chrome.runtime.lastError');
  });

  it('consumes runtime.lastError and handles pagehide/pageshow bfcache lifecycle in both content scripts', () => {
    for (const rel of ['src/content/inline.ts', 'src/content/autosave.ts']) {
      const src = readFileSync(path.resolve(rel), 'utf8');
      assert.match(src, /consumeLastError/, `${rel} must consume runtime.lastError`);
      assert.match(src, /onDisconnect\.addListener\(\(\) => \{\s*consumeLastError\(\);[\s\S]{0,120}(?:handleDisconnect|teardown)\(\);/, `${rel} onDisconnect must consume lastError before handling disconnect`);
      assert.match(src, /ev\?\.persisted/, `${rel} must inspect PageTransitionEvent.persisted`);
      assert.match(src, /addEventListener\('pageshow', onBfcacheRestore\)/, `${rel} must reconnect on persisted pageshow`);
      assert.match(src, /removeEventListener\('pageshow', onBfcacheRestore\)/, `${rel} must clean up pageshow listener on teardown`);
    }
  });
});
