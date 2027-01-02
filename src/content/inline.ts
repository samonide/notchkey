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
  type InlineFieldKind,
  type InlineSiteMode,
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
  classifyOtpField,
  classifySuggestField,
  extractFieldPasswordBounds,
  snapshotInputElement,
} from './field-policy.js';
import { createInlineUi } from './ui.js';

export { resolveElementIdentifierChoices };

export const AUTO_OPEN_GESTURE_WINDOW_MS = 600;

export interface AutoOpenTracker {
  recordTabKey(ev: { key?: string; isTrusted?: boolean } | null | undefined): void;
  recordPointerDown(target: unknown, ev: { isTrusted?: boolean } | null | undefined): boolean;
  shouldAutoOpen(target: unknown, siteMode: InlineSiteMode): boolean;
  suppress(target: unknown): void;
  clearSuppressionOnBlur(target: unknown): void;
  isSuppressed(target: unknown): boolean;
  clear(): void;
}

/**
 * Pure gesture tracker for Click/Tab-to-Open inline dropdown.
 * - Requires a real trusted Tab keydown or pointerdown/mousedown on the target input.
 * - Never auto-opens on page-load autofocus without a user gesture.
 * - Suppresses immediate re-open on the same focus after Escape or outside dismiss.
 */
export function createAutoOpenTracker(opts?: {
  gestureWindowMs?: number;
  now?: () => number;
}): AutoOpenTracker {
  const windowMs = opts?.gestureWindowMs ?? AUTO_OPEN_GESTURE_WINDOW_MS;
  const now = opts?.now ?? (() => Date.now());
  let lastTabKeyAt = -Infinity;
  let lastPointerTarget: unknown = null;
  let lastPointerAt = -Infinity;
  let suppressedTarget: unknown = null;

  return {
    recordTabKey(ev) {
      if (!ev || ev.isTrusted !== true || ev.key !== 'Tab') return;
      lastTabKeyAt = now();
    },
    recordPointerDown(target, ev) {
      if (!target || !ev || ev.isTrusted !== true) return false;
      lastPointerTarget = target;
      lastPointerAt = now();
      if (suppressedTarget === target) {
        suppressedTarget = null;
      }
      return true;
    },
    shouldAutoOpen(target, siteMode) {
      if (!target || siteMode !== 'auto') return false;
      if (suppressedTarget === target) return false;
      const t = now();
      const hasTab = t - lastTabKeyAt <= windowMs;
      const hasPointer = lastPointerTarget === target && t - lastPointerAt <= windowMs;
      if (!hasTab && !hasPointer) return false;
      // Consume gesture token so later programmatic focus() calls cannot spoof it.
      if (hasTab) lastTabKeyAt = -Infinity;
      if (hasPointer) {
        lastPointerTarget = null;
        lastPointerAt = -Infinity;
      }
      return true;
    },
    suppress(target) {
      if (target) suppressedTarget = target;
      lastTabKeyAt = -Infinity;
      lastPointerTarget = null;
      lastPointerAt = -Infinity;
    },
    clearSuppressionOnBlur(target) {
      if (suppressedTarget === target) {
        suppressedTarget = null;
      }
    },
    isSuppressed(target) {
      return target !== null && target !== undefined && suppressedTarget === target;
    },
    clear() {
      lastTabKeyAt = -Infinity;
      lastPointerTarget = null;
      lastPointerAt = -Infinity;
      suppressedTarget = null;
    },
  };
}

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
  const hadRuntimeId = Boolean(runtime.id);
  let port: MinimalPort | null = null;
  let destroyed = false;
  let enabled = false;
  let paused = true;
  let locked = true;
  let honorBwIgnore = false;
  let siteMode: InlineSiteMode = 'off';
  let listenersInstalled = false;
  let pendingIdle = false;
  let lastTarget: HTMLInputElement | null = null;
  let activeInput: HTMLInputElement | null = null;
  let formNonce = '';
  let lastForm: HTMLFormElement | null = null;
  let lastRoute = window.location.href;
  let attachedNavigation: {
    addEventListener?(type: string, cb: () => void): void;
    removeEventListener?(type: string, cb: () => void): void;
  } | null = null;
  let pendingRequestId: string | null = null;
  let pendingSuggestRequestId: string | null = null;
  let awaitingFieldNonce: string | null = null;
  let autoOpenPending = false;
  let reconnectAutoOpen = false;
  let activeMode: 'fill' | 'suggest' | 'otp' = 'fill';
  let activeFieldKind: InlineFieldKind = 'username';
  let fieldObserver: MutationObserver | null = null;
  let fieldObserverTimer: number | null = null;
  let activeIdentifierKind: ReturnType<typeof classifyLiveIdentifierElement> = null;
  const autoOpen = createAutoOpenTracker();
  const removeCardIdentityListener = installCardIdentityFillListener(runtime, document);

  const consumeLastError = (): void => {
    const gErr = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
    void gErr.chrome?.runtime?.lastError;
    void gErr.browser?.runtime?.lastError;
  };

  const isContextAlive = (): boolean => {
    const rt = getRuntime();
    if (!rt?.connect) return false;
    if (hadRuntimeId && !rt.id) return false;
    return true;
  };

  const send = (msg: InlineToBgMessage): void => {
    try {
      port?.postMessage(msg);
    } catch {
      consumeLastError();
      // Port disconnected; disconnect handling runs from onDisconnect.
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
      if (checkRouteChange(false) || !enabled || paused || locked || siteMode === 'off' || !port || !activeInput || !activeInput.isConnected || !formNonce) {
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
        fieldKind: activeMode === 'otp' ? 'otp' : activeFieldKind,
      });
    },
    onSelect(itemId) {
      if (checkRouteChange(false) || !pendingRequestId || !port) {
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
    onSelectTotp(itemId) {
      if (checkRouteChange(false) || !pendingRequestId || !port) {
        ui.hide();
        return;
      }
      const reqId = pendingRequestId;
      pendingRequestId = null;
      // Hide our closed-Shadow-DOM menu before background TOTP fill hits the OTP input.
      ui.hide();
      send({
        t: 'fillTotp',
        docId,
        requestId: reqId,
        itemId,
      });
    },
    onSuggest() {
      if (checkRouteChange(false) || !enabled || paused || locked || siteMode === 'off' || !port || !activeInput || !activeInput.isConnected || !formNonce) {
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
      autoOpenPending = false;
      if (activeInput) {
        autoOpen.suppress(activeInput);
      }
    },
  });

  const clearActiveUi = (): void => {
    disconnectFieldObserver();
    pendingRequestId = null;
    pendingSuggestRequestId = null;
    awaitingFieldNonce = null;
    autoOpenPending = false;
    activeInput = null;
    activeMode = 'fill';
    activeFieldKind = 'username';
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
        if (!enabled || paused || locked || siteMode === 'off' || !activeInput) {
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
            : activeMode === 'otp'
              ? classifyOtpField(snap, { honorBwIgnore }).eligible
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
    if (checkRouteChange(true)) return;
    if (pendingIdle) return;
    pendingIdle = true;
    const run = () => {
      pendingIdle = false;
      if (!enabled || paused || locked || siteMode === 'off' || !port || document.hidden) return;
      if (checkRouteChange(true)) return;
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
      const otpResult = !result.eligible ? classifyOtpField(snap, { honorBwIgnore }) : null;
      const suggestResult =
        !result.eligible && !otpResult?.eligible
          ? classifySuggestField(snap, { honorBwIgnore })
          : null;
      if (!result.eligible && !otpResult?.eligible && !suggestResult?.eligible) {
        clearActiveUi();
        return;
      }

      if (activeInput !== target) {
        ui.hide();
        pendingRequestId = null;
        pendingSuggestRequestId = null;
      }
      activeInput = target;
      activeMode = result.eligible ? 'fill' : otpResult?.eligible ? 'otp' : 'suggest';
      activeFieldKind = result.eligible
        ? result.kind
        : otpResult?.eligible
          ? 'otp'
          : 'password';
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
        kind: activeFieldKind,
        hasPassword: snap.hasPassword,
        isSignup: snap.isSignup,
        isPasswordChange: snap.isPasswordChange,
        isSuggest: !result.eligible && !otpResult?.eligible && Boolean(suggestResult?.eligible),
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

  const resolveEventInput = (ev: Event): HTMLInputElement | null => {
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    const raw = path[0] ?? ev.target;
    if (raw instanceof HTMLInputElement) return raw;
    return null;
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    checkRouteChange(false);
    if (!port) {
      if (!document.hidden && ev.isTrusted === true && ev.key === 'Tab') {
        autoOpen.recordTabKey(ev);
      }
      return;
    }
    if (!enabled || paused || locked || siteMode === 'off' || document.hidden) return;
    autoOpen.recordTabKey(ev);
  };

  const onPointerDown = (ev: Event): void => {
    if (!port) {
      if (document.hidden) return;
      const target = resolveEventInput(ev);
      if (!target) return;
      if (!autoOpen.recordPointerDown(target, ev as { isTrusted?: boolean })) return;
      lastTarget = target;
      reconnectAutoOpen = autoOpen.shouldAutoOpen(target, 'auto');
      connectPort();
      return;
    }
    if (!enabled || paused || locked || siteMode === 'off' || document.hidden) return;
    const target = resolveEventInput(ev);
    if (!target) return;
    if (!autoOpen.recordPointerDown(target, ev as { isTrusted?: boolean })) return;
    // Clicking an already-focused input will not fire focusin again; auto-open directly.
    if (
      activeInput === target &&
      activeMode !== 'suggest' &&
      siteMode === 'auto' &&
      ui.isVisible() &&
      !ui.isMenuOpen() &&
      !ui.isSuggestOpen() &&
      !pendingRequestId &&
      formNonce
    ) {
      if (autoOpen.shouldAutoOpen(target, siteMode)) {
        const reqId = randomId();
        pendingRequestId = reqId;
        send({
          t: 'openMenu',
          docId,
          formNonce,
          origin: window.location.origin,
          requestId: reqId,
          fieldKind: activeMode === 'otp' ? 'otp' : activeFieldKind,
        });
      }
    }
  };

  const onFocusIn = (ev: FocusEvent): void => {
    checkRouteChange(false);
    if (!port) {
      if (document.hidden) return;
      const target = resolveFocusedInput(ev);
      if (!target) return;
      lastTarget = target;
      reconnectAutoOpen = autoOpen.shouldAutoOpen(target, 'auto');
      connectPort();
      return;
    }
    if (!enabled || paused || locked || siteMode === 'off' || document.hidden) return;
    const target = resolveFocusedInput(ev);
    if (!target) return;
    autoOpenPending = autoOpen.shouldAutoOpen(target, siteMode);
    lastTarget = target;
    scheduleEval();
  };

  const onFocusOut = (ev: FocusEvent): void => {
    if (!activeInput) return;
    const next = ev.relatedTarget;
    const host = ui.getHost();
    if (next && (next === activeInput || (host && next === host))) return;
    if (ui.isMenuOpen() || ui.isSuggestOpen()) return;
    autoOpen.clearSuppressionOnBlur(activeInput);
    clearActiveUi();
  };

  const onVisibilityChange = (): void => {
    if (document.hidden) {
      clearActiveUi();
      lastTarget = null;
      reconnectAutoOpen = false;
    } else if (enabled && !paused && !locked && document.activeElement instanceof HTMLInputElement) {
      checkRouteChange(false);
      autoOpenPending = false;
      lastTarget = document.activeElement;
      scheduleEval();
    }
  };

  function resetRouteState(nextRoute: string, reEval: boolean): void {
    lastRoute = nextRoute;
    formNonce = '';
    lastForm = null;
    lastTarget = null;
    reconnectAutoOpen = false;
    autoOpen.clear();
    clearActiveUi();
    if (
      reEval &&
      enabled &&
      !paused &&
      !locked &&
      siteMode !== 'off' &&
      port &&
      !document.hidden &&
      document.activeElement instanceof HTMLInputElement &&
      document.activeElement.isConnected
    ) {
      lastTarget = document.activeElement;
      scheduleEval();
    }
  }

  function checkRouteChange(reEval: boolean): boolean {
    const href = window.location.href;
    if (href === lastRoute) return false;
    resetRouteState(href, reEval);
    return true;
  }

  const onRouteChange = (): void => {
    resetRouteState(window.location.href, true);
  };

  const onRouteProbeReEval = (): void => {
    checkRouteChange(true);
  };

  const onSubmitRouteProbe = (): void => {
    checkRouteChange(false);
  };

  const getNavigation = () => {
    try {
      const nav = (window as unknown as {
        navigation?: {
          addEventListener?(type: string, cb: () => void): void;
          removeEventListener?(type: string, cb: () => void): void;
        };
      }).navigation;
      return nav && typeof nav.addEventListener === 'function' ? nav : null;
    } catch {
      return null;
    }
  };

  const installListeners = (): void => {
    if (listenersInstalled) return;
    document.addEventListener('keydown', onKeyDown, { capture: true, passive: true });
    document.addEventListener('input', onRouteProbeReEval, { capture: true, passive: true });
    document.addEventListener('click', onRouteProbeReEval, { capture: true, passive: true });
    document.addEventListener('submit', onSubmitRouteProbe, { capture: true, passive: true });
    document.addEventListener('pointerdown', onPointerDown, { capture: true, passive: true });
    document.addEventListener('mousedown', onPointerDown, { capture: true, passive: true });
    document.addEventListener('focusin', onFocusIn, { capture: true, passive: true });
    document.addEventListener('focusout', onFocusOut, { capture: true, passive: true });
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('popstate', onRouteChange);
    window.addEventListener('hashchange', onRouteChange);
    window.addEventListener('pageshow', onRouteChange);
    const nav = getNavigation();
    if (nav) {
      nav.addEventListener?.('navigatesuccess', onRouteChange);
      nav.addEventListener?.('currententrychange', onRouteChange);
      attachedNavigation = nav;
    }
    listenersInstalled = true;
  };

  const removeListeners = (): void => {
    if (!listenersInstalled) return;
    document.removeEventListener('keydown', onKeyDown, { capture: true });
    document.removeEventListener('input', onRouteProbeReEval, { capture: true });
    document.removeEventListener('click', onRouteProbeReEval, { capture: true });
    document.removeEventListener('submit', onSubmitRouteProbe, { capture: true });
    document.removeEventListener('pointerdown', onPointerDown, { capture: true });
    document.removeEventListener('mousedown', onPointerDown, { capture: true });
    document.removeEventListener('focusin', onFocusIn, { capture: true });
    document.removeEventListener('focusout', onFocusOut, { capture: true });
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.removeEventListener('popstate', onRouteChange);
    window.removeEventListener('hashchange', onRouteChange);
    window.removeEventListener('pageshow', onRouteChange);
    if (attachedNavigation) {
      attachedNavigation.removeEventListener?.('navigatesuccess', onRouteChange);
      attachedNavigation.removeEventListener?.('currententrychange', onRouteChange);
      attachedNavigation = null;
    }
    listenersInstalled = false;
    lastTarget = null;
    pendingIdle = false;
    autoOpen.clear();
  };

  const onBfcacheRestore = (ev: PageTransitionEvent): void => {
    if (!ev.persisted) return;
    window.removeEventListener('pageshow', onBfcacheRestore);
    delete g[GUARD_KEY];
    start();
  };

  const teardown = (): void => {
    if (destroyed) return;
    destroyed = true;
    removeCardIdentityListener();
    removeListeners();
    clearActiveUi();
    enabled = false;
    paused = true;
    locked = true;
    reconnectAutoOpen = false;
    const p = port;
    port = null;
    window.removeEventListener('pagehide', onPageHide);
    window.removeEventListener('pageshow', onBfcacheRestore);
    delete g[GUARD_KEY];
    try {
      p?.disconnect();
    } catch {
      consumeLastError();
    }
  };

  const handleDisconnect = (): void => {
    port = null;
    clearActiveUi();
    lastTarget = null;
    pendingIdle = false;
    enabled = false;
    paused = true;
    locked = true;
    reconnectAutoOpen = false;
    if (!isContextAlive()) {
      teardown();
    }
    // Context alive (MV3 SW idle sleep): keep page listeners so the next user gesture reconnects.
  };

  const onPageHide = (ev?: PageTransitionEvent): void => {
    const persisted = Boolean(ev?.persisted);
    teardown();
    if (persisted) {
      window.addEventListener('pageshow', onBfcacheRestore);
    }
  };

  const handlePortMessage = (raw: unknown): void => {
    if (!raw || typeof raw !== 'object') return;
    const msg = raw as BgToInlineMessage;
    if (msg.t === 'state') {
      enabled = Boolean(msg.enabled);
      paused = Boolean(msg.paused);
      locked = Boolean(msg.locked);
      honorBwIgnore = Boolean(msg.honorBwIgnore);
      siteMode =
        msg.openMode === 'auto' || msg.openMode === 'icon' || msg.openMode === 'off'
          ? msg.openMode
          : paused
            ? 'off'
            : 'auto';
      if (siteMode === 'off') paused = true;
      if (enabled && !paused && !locked && siteMode !== 'off') {
        installListeners();
        const focusTarget =
          lastTarget ??
          (document.activeElement instanceof HTMLInputElement ? document.activeElement : null);
        if (!document.hidden && focusTarget) {
          autoOpenPending = lastTarget ? reconnectAutoOpen : false;
          reconnectAutoOpen = false;
          lastTarget = focusTarget;
          scheduleEval();
        }
      } else {
        reconnectAutoOpen = false;
        removeListeners();
        clearActiveUi();
      }
    } else if (msg.t === 'field') {
      if (!enabled || paused || locked || siteMode === 'off' || document.hidden) {
        clearActiveUi();
        return;
      }
      if (msg.state === 'available' && activeInput && activeInput.isConnected && awaitingFieldNonce === formNonce) {
        const shouldOpen = autoOpenPending && siteMode === 'auto' && !autoOpen.isSuppressed(activeInput);
        autoOpenPending = false;
        ui.showIcon(activeInput);
        if (shouldOpen && !pendingRequestId && port && formNonce) {
          const reqId = randomId();
          pendingRequestId = reqId;
          send({
            t: 'openMenu',
            docId,
            formNonce,
            origin: window.location.origin,
            requestId: reqId,
            fieldKind: activeMode === 'otp' ? 'otp' : activeFieldKind,
          });
        }
      } else if (msg.state === 'suggest' && activeInput && activeInput.isConnected && awaitingFieldNonce === formNonce) {
        autoOpenPending = false;
        ui.showSuggest(activeInput);
      } else {
        clearActiveUi();
      }
    } else if (msg.t === 'suggested') {
      if (!pendingSuggestRequestId || msg.requestId !== pendingSuggestRequestId) return;
      pendingSuggestRequestId = null;
      if (!enabled || paused || locked || siteMode === 'off' || document.hidden || !activeInput || !activeInput.isConnected) {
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
      if (!enabled || paused || locked || siteMode === 'off' || document.hidden || !activeInput || !activeInput.isConnected) {
        pendingRequestId = null;
        ui.hide();
        return;
      }
      if (msg.items.length === 0) {
        pendingRequestId = null;
        ui.hide();
        return;
      }
      ui.showMenu(msg.items, { mode: activeMode === 'otp' ? 'otp' : 'fill' });
    } else if (msg.t === 'result') {
      pendingRequestId = null;
      ui.showResult(msg.kind, msg.code, activeInput);
    } else if (msg.t === 'close') {
      onPageHide();
    }
  };

  function connectPort(): boolean {
    if (destroyed || port) return Boolean(port);
    const rt = getRuntime();
    if (!rt?.connect || (hadRuntimeId && !rt.id)) {
      teardown();
      return false;
    }
    let nextPort: MinimalPort;
    try {
      nextPort = rt.connect({ name: INLINE_PORT });
    } catch {
      teardown();
      return false;
    }
    port = nextPort;
    nextPort.onMessage.addListener((raw) => {
      if (port !== nextPort || destroyed) return;
      handlePortMessage(raw);
    });
    nextPort.onDisconnect.addListener(() => {
      consumeLastError();
      if (port !== nextPort || destroyed) return;
      handleDisconnect();
    });
    send({ t: 'hello', docId, origin: window.location.origin });
    return true;
  }

  window.addEventListener('pagehide', onPageHide);
  connectPort();
}

start();
