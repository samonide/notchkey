// ISOLATED-world relay bridging MAIN-world WebAuthn requests to the background passkey service.
// Invariants:
// - Top frame only (window.top === window).
// - Verifies ev.source === window, ev.origin === window.location.origin, source tag, and nonce.
// - Never stores or logs private keys; immediately falls back to native when background is unavailable.

import {
  PASSKEY_BRIDGE_SOURCE_ISOLATED,
  PASSKEY_BRIDGE_SOURCE_MAIN,
  PASSKEY_PORT,
  type PasskeyBgToIsolatedMsg,
  type PasskeyBridgeReply,
  type PasskeyIsolatedToBgMsg,
  type PasskeyIsolatedToMainMsg,
  type PasskeyMainToIsolatedMsg,
} from '../passkeys/protocol.js';

interface MinimalPort {
  postMessage(msg: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
}

interface MinimalRuntime {
  connect?(info: { name: string }): MinimalPort;
}

const GUARD_KEY = Symbol.for('notchkey.passkeys.bridge');

function getRuntime(): MinimalRuntime | null {
  const g = globalThis as unknown as {
    browser?: { runtime?: MinimalRuntime };
    chrome?: { runtime?: MinimalRuntime };
  };
  return g.browser?.runtime ?? g.chrome?.runtime ?? null;
}

function start(): void {
  if (typeof window === 'undefined' || window.top !== window) return;
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[GUARD_KEY]) return;
  const runtime = getRuntime();
  if (!runtime?.connect) return;
  g[GUARD_KEY] = true;

  let port: MinimalPort | null = null;
  const pendingNonces = new Map<string, string>();

  const postToMain = (msg: PasskeyIsolatedToMainMsg): void => {
    window.postMessage(msg, window.location.origin);
  };

  const replyFallback = (requestId: string, nonce: string, reason: 'disabled' | 'fallback_requested' = 'disabled'): void => {
    const reply: PasskeyBridgeReply = { kind: 'fallback', reason };
    postToMain({
      source: PASSKEY_BRIDGE_SOURCE_ISOLATED,
      nonce,
      requestId,
      op: 'reply',
      reply,
    });
  };

  const failAllPending = (): void => {
    for (const [reqId, nonce] of [...pendingNonces]) {
      pendingNonces.delete(reqId);
      replyFallback(reqId, nonce, 'disabled');
    }
  };

  const ensurePort = (): MinimalPort | null => {
    if (port) return port;
    try {
      const p = runtime.connect!({ name: PASSKEY_PORT });
      p.onMessage.addListener((raw) => {
        if (!raw || typeof raw !== 'object') return;
        const msg = raw as Partial<PasskeyBgToIsolatedMsg>;
        if (msg.t !== 'reply' || typeof msg.requestId !== 'string' || !msg.reply) return;
        const nonce = pendingNonces.get(msg.requestId);
        if (!nonce) return;
        pendingNonces.delete(msg.requestId);
        postToMain({
          source: PASSKEY_BRIDGE_SOURCE_ISOLATED,
          nonce,
          requestId: msg.requestId,
          op: 'reply',
          reply: msg.reply,
        });
      });
      p.onDisconnect.addListener(() => {
        const g = globalThis as {
          chrome?: { runtime?: { lastError?: unknown } };
          browser?: { runtime?: { lastError?: unknown } };
        };
        void g.chrome?.runtime?.lastError;
        void g.browser?.runtime?.lastError;
        port = null;
        failAllPending();
      });
      port = p;
      return p;
    } catch {
      return null;
    }
  };

  const sendToBg = (msg: PasskeyIsolatedToBgMsg): boolean => {
    const p = ensurePort();
    if (!p) return false;
    try {
      p.postMessage(msg);
      return true;
    } catch {
      port = null;
      failAllPending();
      return false;
    }
  };

  window.addEventListener('message', (ev: MessageEvent) => {
    if (ev.source !== window || ev.origin !== window.location.origin) return;
    const data = ev.data as Partial<PasskeyMainToIsolatedMsg> | null | undefined;
    if (
      !data ||
      data.source !== PASSKEY_BRIDGE_SOURCE_MAIN ||
      typeof data.nonce !== 'string' ||
      data.nonce.length === 0 ||
      typeof data.requestId !== 'string' ||
      data.requestId.length === 0
    ) {
      return;
    }

    if (data.op === 'cancel') {
      if (pendingNonces.get(data.requestId) !== data.nonce) return;
      pendingNonces.delete(data.requestId);
      sendToBg({ t: 'cancel', requestId: data.requestId });
      return;
    }

    if (data.op !== 'create' && data.op !== 'get') return;
    if (!data.options || typeof data.options !== 'object') {
      replyFallback(data.requestId, data.nonce, 'disabled');
      return;
    }

    postToMain({
      source: PASSKEY_BRIDGE_SOURCE_ISOLATED,
      nonce: data.nonce,
      requestId: data.requestId,
      op: 'ack',
    });

    pendingNonces.set(data.requestId, data.nonce);
    const sent =
      data.op === 'create'
        ? sendToBg({
            t: 'create',
            requestId: data.requestId,
            origin: window.location.origin,
            options: data.options,
          })
        : sendToBg({
            t: 'get',
            requestId: data.requestId,
            origin: window.location.origin,
            options: data.options,
          });
    if (!sent && pendingNonces.delete(data.requestId)) {
      replyFallback(data.requestId, data.nonce, 'disabled');
    }
  });
}

start();
