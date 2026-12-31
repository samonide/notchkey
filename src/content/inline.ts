// Minimal isolated-world content script for v2 inline autofill (dark in PR 1).
// Invariants:
// - Top frame only.
// - Zero Shadow DOM / UI / DOM mutation / injected stylesheets.
// - Zero network requests.
// - Zero document-wide MutationObserver, polling, or scroll listeners.
// - Zero storage reads; zero vault secrets ever received or stored.

import {
  INLINE_PORT,
  type BgToInlineMessage,
  type InlineToBgMessage,
} from '../types/inline.js';
import { classifyField, snapshotInputElement } from './field-policy.js';

interface MinimalPort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
}

interface MinimalRuntime {
  connect?(info: { name: string }): MinimalPort;
}

function getRuntime(): MinimalRuntime | null {
  const g = globalThis as unknown as {
    browser?: { runtime?: MinimalRuntime };
    chrome?: { runtime?: MinimalRuntime };
  };
  return g.browser?.runtime ?? g.chrome?.runtime ?? null;
}

function randomId(): string {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  }
}

const GUARD_KEY = Symbol.for('notchkey.inline.dark');

function start(): void {
  // Top frame only.
  if (typeof window === 'undefined' || window.top !== window) return;
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[GUARD_KEY]) return;
  const runtime = getRuntime();
  if (!runtime?.connect) return;
  g[GUARD_KEY] = true;

  const docId = randomId();
  let port: MinimalPort | null = null;
  let enabled = false;
  let paused = true;
  let locked = true;
  let honorBwIgnore = false;
  let focusInstalled = false;
  let pendingIdle = false;
  let lastTarget: EventTarget | null = null;
  let formNonce = '';
  let lastForm: HTMLFormElement | null = null;

  const send = (msg: InlineToBgMessage): void => {
    try {
      port?.postMessage(msg);
    } catch {
      // Port disconnected; teardown runs from onDisconnect.
    }
  };

  const scheduleEval = (): void => {
    if (pendingIdle) return;
    pendingIdle = true;
    const run = () => {
      pendingIdle = false;
      if (!enabled || paused || locked || !port) return;
      const target = lastTarget;
      lastTarget = null;
      const snap = snapshotInputElement(target);
      if (!snap) return;
      const result = classifyField(snap, { honorBwIgnore });
      if (!result.eligible) return;

      const form = target instanceof HTMLInputElement ? target.form : null;
      if (!formNonce || form !== lastForm) {
        lastForm = form;
        formNonce = randomId();
      }
      send({
        t: 'field',
        docId,
        formNonce,
        kind: result.kind,
        hasPassword: snap.hasPassword,
        isSignup: snap.isSignup,
        isPasswordChange: snap.isPasswordChange,
      });
    };

    const w = window as unknown as {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
    };
    if (typeof w.requestIdleCallback === 'function') {
      w.requestIdleCallback(run, { timeout: 300 });
    } else {
      window.setTimeout(run, 0);
    }
  };

  const onFocusIn = (ev: FocusEvent): void => {
    if (!enabled || paused || locked) return;
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    const target = path[0] ?? ev.target;
    if (!(target instanceof HTMLInputElement)) return;
    lastTarget = target;
    scheduleEval();
  };

  const installFocus = (): void => {
    if (focusInstalled) return;
    document.addEventListener('focusin', onFocusIn, { capture: true, passive: true });
    focusInstalled = true;
  };

  const removeFocus = (): void => {
    if (!focusInstalled) return;
    document.removeEventListener('focusin', onFocusIn, { capture: true });
    focusInstalled = false;
    lastTarget = null;
    pendingIdle = false;
  };

  const teardown = (): void => {
    removeFocus();
    enabled = false;
    paused = true;
    locked = true;
    port = null;
    window.removeEventListener('pagehide', onPageHide);
  };

  const onPageHide = (): void => {
    const p = port;
    teardown();
    try {
      p?.disconnect();
    } catch {
      // Ignore already-closed port.
    }
  };

  try {
    port = runtime.connect({ name: INLINE_PORT });
  } catch {
    g[GUARD_KEY] = undefined;
    return;
  }

  port.onMessage.addListener((raw) => {
    if (!raw || typeof raw !== 'object') return;
    const msg = raw as BgToInlineMessage;
    if (msg.t === 'state') {
      enabled = Boolean(msg.enabled);
      paused = Boolean(msg.paused);
      locked = Boolean(msg.locked);
      honorBwIgnore = Boolean(msg.honorBwIgnore);
      if (enabled && !paused && !locked) {
        installFocus();
      } else {
        removeFocus();
      }
    } else if (msg.t === 'close') {
      onPageHide();
    }
    // PR 1 dark: field/menu/result responses intentionally render no UI yet.
  });

  port.onDisconnect.addListener(teardown);
  window.addEventListener('pagehide', onPageHide);

  send({ t: 'hello', docId, origin: window.location.origin });
}

start();
