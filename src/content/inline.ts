// Isolated-world content script for v2 inline autofill.
// Invariants:
// - Top frame only.
// - Lazy closed Shadow DOM UI created only when an eligible login field has vault matches.
// - Zero network requests, zero injected page stylesheets, zero mutation of page nodes.
// - Zero document-wide MutationObserver, zero polling, zero scroll listeners while idle.
// - Zero storage reads; zero vault secrets ever received or stored.

import {
  INLINE_PORT,
  type BgToInlineMessage,
  type InlineToBgMessage,
} from '../types/inline.js';
import {
  classifyLiveIdentifierElement,
  installCardIdentityFillListener,
  resolveElementIdentifierChoices,
  type MinimalMessageRuntime,
} from './card-identity-fill.js';
import {
  classifyField,
  classifySuggestField,
  extractFieldPasswordBounds,
  snapshotInputElement,
} from './field-policy.js';
import { createInlineUi } from './ui.js';

export { resolveElementIdentifierChoices };

interface MinimalPort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
}

interface MinimalRuntime extends MinimalMessageRuntime {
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
const FIELD_OBSERVER_DEBOUNCE_MS = 150;
const FIELD_OBSERVER_ATTRS = ['type', 'autocomplete', 'disabled', 'readonly', 'style', 'class', 'hidden'];

function resolveFocusedInput(ev: FocusEvent): HTMLInputElement | null {
  const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
  const raw = path[0] ?? ev.target;
  if (raw instanceof HTMLInputElement) return raw;
  return null;
}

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
  let listenersInstalled = false;
  let pendingIdle = false;
  let lastTarget: HTMLInputElement | null = null;
  let activeInput: HTMLInputElement | null = null;
  let formNonce = '';
  let lastForm: HTMLFormElement | null = null;
  let pendingRequestId: string | null = null;
  let pendingSuggestRequestId: string | null = null;
  let awaitingFieldNonce: string | null = null;
  let activeMode: 'fill' | 'suggest' = 'fill';
  let fieldObserver: MutationObserver | null = null;
  let fieldObserverTimer: number | null = null;
  let activeIdentifierKind: ReturnType<typeof classifyLiveIdentifierElement> = null;
  const removeCardIdentityListener = installCardIdentityFillListener(runtime, document);

  const consumeLastError = (): void => {
    const gErr = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
    void gErr.chrome?.runtime?.lastError;
    void gErr.browser?.runtime?.lastError;
  };

  const send = (msg: InlineToBgMessage): void => {
    try {
      port?.postMessage(msg);
    } catch {
      consumeLastError();
      // Port disconnected; teardown runs from onDisconnect.
    }
  };

  const disconnectFieldObserver = (): void => {
    if (fieldObserverTimer !== null) {
      window.clearTimeout(fieldObserverTimer);
      fieldObserverTimer = null;
    }
    fieldObserver?.disconnect();
    fieldObserver = null;
  };

  const ui = createInlineUi({
    onOpenMenu() {
      if (!enabled || paused || locked || !port || !activeInput || !activeInput.isConnected || !formNonce) {
        ui.hide();
        return;
      }
      const reqId = randomId();
      pendingRequestId = reqId;
      send({
        t: 'openMenu',
        docId,
        formNonce,
        origin: window.location.origin,
        requestId: reqId,
      });
    },
    onSelect(itemId) {
      if (!pendingRequestId || !port) {
        ui.hide();
        return;
      }
      const reqId = pendingRequestId;
      pendingRequestId = null;
      // Hide our closed-Shadow-DOM menu before background fill runs so fillPage()'s
      // elementFromPoint() check hits the real input instead of our own overlay.
      ui.hide();
      send({
        t: 'select',
        docId,
        requestId: reqId,
        itemId,
      });
    },
    onSuggest() {
      if (!enabled || paused || locked || !port || !activeInput || !activeInput.isConnected || !formNonce) {
        ui.hide();
        return;
      }
      const reqId = randomId();
      pendingSuggestRequestId = reqId;
      const bounds = extractFieldPasswordBounds(activeInput);
      send({
        t: 'suggest',
        docId,
        formNonce,
        origin: window.location.origin,
        requestId: reqId,
        ...(bounds.minLength !== undefined ? { minLength: bounds.minLength } : {}),
        ...(bounds.maxLength !== undefined ? { maxLength: bounds.maxLength } : {}),
      });
    },
    onClose() {
      pendingRequestId = null;
      pendingSuggestRequestId = null;
    },
  });

  const clearActiveUi = (): void => {
    disconnectFieldObserver();
    pendingRequestId = null;
    pendingSuggestRequestId = null;
    awaitingFieldNonce = null;
    activeInput = null;
    activeMode = 'fill';
    activeIdentifierKind = null;
    ui.hide();
  };

  const observeActiveContainer = (input: HTMLInputElement): void => {
    disconnectFieldObserver();
    const container = input.form ?? input.parentElement;
    if (!container || container === document.body || container === document.documentElement) return;
    fieldObserver = new MutationObserver(() => {
      if (fieldObserverTimer !== null) return;
      fieldObserverTimer = window.setTimeout(() => {
        fieldObserverTimer = null;
        if (!enabled || paused || locked || !activeInput) {
          clearActiveUi();
          return;
        }
        if (!activeInput.isConnected) {
          clearActiveUi();
          return;
        }
        const snap = snapshotInputElement(activeInput);
        const stillEligible =
          snap &&
          (activeMode === 'suggest'
            ? classifySuggestField(snap, { honorBwIgnore }).eligible
            : classifyField(snap, { honorBwIgnore }).eligible);
        if (!stillEligible) {
          clearActiveUi();
          return;
        }
        ui.repositionIfVisible();
      }, FIELD_OBSERVER_DEBOUNCE_MS);
    });
    fieldObserver.observe(container, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: FIELD_OBSERVER_ATTRS,
    });
  };

  const scheduleEval = (): void => {
    if (pendingIdle) return;
    pendingIdle = true;
    const run = () => {
      pendingIdle = false;
      if (!enabled || paused || locked || !port || document.hidden) return;
      const target = lastTarget;
      lastTarget = null;
      if (!target || !target.isConnected) {
        clearActiveUi();
        return;
      }
      const snap = snapshotInputElement(target);
      if (!snap) {
        clearActiveUi();
        return;
      }
      const result = classifyField(snap, { honorBwIgnore });
      const suggestResult = !result.eligible ? classifySuggestField(snap, { honorBwIgnore }) : null;
      if (!result.eligible && !suggestResult?.eligible) {
        clearActiveUi();
        return;
      }

      if (activeInput !== target) {
        ui.hide();
        pendingRequestId = null;
        pendingSuggestRequestId = null;
      }
      activeInput = target;
      activeMode = result.eligible ? 'fill' : 'suggest';
      activeIdentifierKind =
        result.eligible && result.kind !== 'password'
          ? classifyLiveIdentifierElement(target, document)
          : null;
      void activeIdentifierKind;
      const form = target.form;
      if (!formNonce || form !== lastForm) {
        lastForm = form;
        formNonce = randomId();
      }
      awaitingFieldNonce = formNonce;
      observeActiveContainer(target);
      send({
        t: 'field',
        docId,
        formNonce,
        kind: result.eligible ? result.kind : 'password',
        hasPassword: snap.hasPassword,
        isSignup: snap.isSignup,
        isPasswordChange: snap.isPasswordChange,
        isSuggest: !result.eligible && Boolean(suggestResult?.eligible),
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
    if (!enabled || paused || locked || document.hidden) return;
    const target = resolveFocusedInput(ev);
    if (!target) return;
    lastTarget = target;
    scheduleEval();
  };

  const onFocusOut = (ev: FocusEvent): void => {
    if (!activeInput) return;
    const next = ev.relatedTarget;
    const host = ui.getHost();
    if (next && (next === activeInput || (host && next === host))) return;
    if (ui.isMenuOpen() || ui.isSuggestOpen()) return;
    clearActiveUi();
  };

  const onVisibilityChange = (): void => {
    if (document.hidden) {
      clearActiveUi();
    } else if (enabled && !paused && !locked && document.activeElement instanceof HTMLInputElement) {
      lastTarget = document.activeElement;
      scheduleEval();
    }
  };

  const onRouteChange = (): void => {
    formNonce = '';
    lastForm = null;
    clearActiveUi();
  };

  const installListeners = (): void => {
    if (listenersInstalled) return;
    document.addEventListener('focusin', onFocusIn, { capture: true, passive: true });
    document.addEventListener('focusout', onFocusOut, { capture: true, passive: true });
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('popstate', onRouteChange);
    window.addEventListener('hashchange', onRouteChange);
    window.addEventListener('pageshow', onRouteChange);
    listenersInstalled = true;
  };

  const removeListeners = (): void => {
    if (!listenersInstalled) return;
    document.removeEventListener('focusin', onFocusIn, { capture: true });
    document.removeEventListener('focusout', onFocusOut, { capture: true });
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.removeEventListener('popstate', onRouteChange);
    window.removeEventListener('hashchange', onRouteChange);
    window.removeEventListener('pageshow', onRouteChange);
    listenersInstalled = false;
    lastTarget = null;
    pendingIdle = false;
  };

  const onBfcacheRestore = (ev: PageTransitionEvent): void => {
    if (!ev.persisted) return;
    window.removeEventListener('pageshow', onBfcacheRestore);
    g[GUARD_KEY] = undefined;
    start();
  };

  const teardown = (): void => {
    removeCardIdentityListener();
    removeListeners();
    clearActiveUi();
    enabled = false;
    paused = true;
    locked = true;
    port = null;
    window.removeEventListener('pagehide', onPageHide);
    window.removeEventListener('pageshow', onBfcacheRestore);
  };

  const onPageHide = (ev?: PageTransitionEvent): void => {
    const persisted = Boolean(ev?.persisted);
    const p = port;
    teardown();
    if (persisted) {
      window.addEventListener('pageshow', onBfcacheRestore);
    }
    try {
      p?.disconnect();
    } catch {
      consumeLastError();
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
        installListeners();
        if (!document.hidden && document.activeElement instanceof HTMLInputElement) {
          lastTarget = document.activeElement;
          scheduleEval();
        }
      } else {
        removeListeners();
        clearActiveUi();
      }
    } else if (msg.t === 'field') {
      if (!enabled || paused || locked || document.hidden) {
        clearActiveUi();
        return;
      }
      if (msg.state === 'available' && activeInput && activeInput.isConnected && awaitingFieldNonce === formNonce) {
        ui.showIcon(activeInput);
      } else if (msg.state === 'suggest' && activeInput && activeInput.isConnected && awaitingFieldNonce === formNonce) {
        ui.showSuggest(activeInput);
      } else {
        clearActiveUi();
      }
    } else if (msg.t === 'suggested') {
      if (!pendingSuggestRequestId || msg.requestId !== pendingSuggestRequestId) return;
      pendingSuggestRequestId = null;
      if (!enabled || paused || locked || document.hidden || !activeInput || !activeInput.isConnected) {
        ui.hide();
        return;
      }
      if (msg.ok) {
        ui.showSuggestFilled(msg.length, msg.strength, msg.fillCount);
      } else {
        ui.showSuggestError(msg.code);
      }
    } else if (msg.t === 'menu') {
      if (!pendingRequestId || msg.requestId !== pendingRequestId) return;
      if (!enabled || paused || locked || document.hidden || !activeInput || !activeInput.isConnected) {
        pendingRequestId = null;
        ui.hide();
        return;
      }
      if (msg.items.length === 0) {
        pendingRequestId = null;
        ui.hide();
        return;
      }
      ui.showMenu(msg.items);
    } else if (msg.t === 'result') {
      pendingRequestId = null;
      ui.showResult(msg.kind, msg.code, activeInput);
    } else if (msg.t === 'close') {
      onPageHide();
    }
  });

  port.onDisconnect.addListener(() => {
    consumeLastError();
    teardown();
  });
  window.addEventListener('pagehide', onPageHide);

  send({ t: 'hello', docId, origin: window.location.origin });
}

start();
