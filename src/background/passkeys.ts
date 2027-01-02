// Background opt-in WebAuthn ES256 (P-256, COSE alg -7) passkey service.
// Invariants:
// - Strictly opt-in (enabled: false by default).
// - Dynamic scripts are NEVER registered until explicitly opted in.
// - Private keys (`keyValue`) NEVER leave the background service or appear in summaries/errors.
// - Fails closed to instant native fallback when disabled, locked, excluded, disallowed frame,
//   no match, or user chooses native / cancels.

import {
  base64UrlToBytes,
  bytesToBase64Url,
  supportsEs256Alg,
  WEBAUTHN_ALG_ES256,
} from '../passkeys/cbor-webauthn.js';
import { isPasskeySiteExcluded } from '../passkeys/fallback-bridge.js';
import {
  createPasskeyAssertion,
  createPasskeyCredentialRecord,
  toPublicFido2Summary,
  type Fido2CredentialRecord,
  type PublicFido2Summary,
} from '../passkeys/fido2-record.js';
import {
  DEFAULT_PASSKEY_SETTINGS,
  PASSKEY_PORT,
  PASSKEY_SCRIPT_ISOLATED_FILE,
  PASSKEY_SCRIPT_ISOLATED_ID,
  PASSKEY_SCRIPT_MAIN_FILE,
  PASSKEY_SCRIPT_MAIN_ID,
  type BgPasskeyRequest,
  type BgPasskeyResponse,
  type PasskeyBgToIsolatedMsg,
  type PasskeyBridgeReply,
  type PasskeyIsolatedToBgMsg,
  type PasskeySettings,
  type SerializedCreateOptions,
  type SerializedGetOptions,
} from '../passkeys/protocol.js';
import { validateRpId, type RegistrableDomainFn } from '../passkeys/rp-id.js';
import type { ExtPort, WebExtApi } from '../platform/ext.js';
import { INLINE_MATCHES } from '../types/inline.js';
import { isAllowedContentSender } from './security.js';

export const LOCAL_PASSKEY_SETTINGS = 'nk_passkey_settings';
const PASSKEY_EXCLUDED_MAX = 500;
const MAX_REQUEST_ID_LEN = 128;

export interface StoredPasskeyItem {
  cipherId: string;
  name: string;
  record: Fido2CredentialRecord;
  deletedDate?: string | null;
  archivedDate?: string | null;
  archived?: boolean;
  shared?: boolean;
  readonly?: boolean;
}

export type PasskeyUserPrompt =
  | {
      op: 'create';
      origin: string;
      rpId: string;
      rpName: string | null;
      userName: string | null;
      requestId?: string;
      tabId?: number;
    }
  | {
      op: 'get';
      origin: string;
      rpId: string;
      candidates: Array<{ cipherId: string; name: string; summary: PublicFido2Summary }>;
      requestId?: string;
      tabId?: number;
    };

export type PasskeyUserDecision =
  | { action: 'approve'; credentialId?: string; targetCipherId?: string }
  | { action: 'native' }
  | { action: 'cancel' };

export interface PasskeyServiceDeps {
  ext: WebExtApi;
  isUnlocked(): Promise<boolean>;
  getLockGen?(): string | number;
  registrableDomain: RegistrableDomainFn;
  listStoredCredentials(rpId: string): Promise<readonly StoredPasskeyItem[]>;
  saveCreatedCredential(input: {
    cipherId?: string;
    rpId: string;
    rpName: string | null;
    origin: string;
    record: Fido2CredentialRecord;
  }): Promise<{ ok: true; cipherId: string } | { ok: false; error: string }>;
  updateCredentialCounter?(input: {
    cipherId: string;
    credentialId: string;
    nextCounter: string;
  }): Promise<void>;
  /** Explicit user consent hook. When omitted, defaults safely to native fallback. */
  promptUser?(req: PasskeyUserPrompt): Promise<PasskeyUserDecision>;
  /** Fired when an in-flight request is cancelled by the page or its port disconnects. */
  onRequestCancelled?(input: { requestId?: string; tabId?: number }): void;
  now?: () => number;
}

export function normalizePasskeySettings(raw: unknown): PasskeySettings {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { enabled: DEFAULT_PASSKEY_SETTINGS.enabled, excludedSites: [] };
  }
  const obj = raw as Record<string, unknown>;
  const seen = new Set<string>();
  const excludedSites: string[] = [];
  if (Array.isArray(obj.excludedSites)) {
    for (const entry of obj.excludedSites) {
      if (typeof entry !== 'string') continue;
      const clean = entry.trim().toLowerCase();
      if (!clean || clean.length > 253 || seen.has(clean)) continue;
      seen.add(clean);
      excludedSites.push(clean);
      if (excludedSites.length >= PASSKEY_EXCLUDED_MAX) break;
    }
  }
  return {
    enabled: obj.enabled === true,
    excludedSites,
  };
}

/** Filters out trashed and archived items, mismatches on RP ID, and non-allowed descriptor IDs. */
export function filterActivePasskeys(
  items: readonly StoredPasskeyItem[],
  rpId: string,
  allowIds?: readonly string[],
): StoredPasskeyItem[] {
  const targetRp = rpId.trim().toLowerCase();
  const allowSet = allowIds && allowIds.length > 0 ? new Set(allowIds) : null;
  return items.filter((item) => {
    if (!item || !item.record) return false;
    if (typeof item.deletedDate === 'string' && item.deletedDate.trim().length > 0) return false;
    if (typeof item.archivedDate === 'string' && item.archivedDate.trim().length > 0) return false;
    if (item.archived === true) return false;
    if (item.record.rpId.toLowerCase() !== targetRp) return false;
    if (allowSet && !allowSet.has(item.record.credentialId)) return false;
    return true;
  });
}

function isBoundedString(v: unknown, maxLen: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxLen;
}

function parseOrigin(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;
  } catch {
    return null;
  }
}

export function parsePasskeyPortMessage(raw: unknown): PasskeyIsolatedToBgMsg | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const m = raw as Record<string, unknown>;
  if (!isBoundedString(m.requestId, MAX_REQUEST_ID_LEN)) return null;
  if (m.t === 'cancel') {
    return { t: 'cancel', requestId: m.requestId };
  }
  if (!isBoundedString(m.origin, 512)) return null;
  if (!m.options || typeof m.options !== 'object' || Array.isArray(m.options)) return null;
  const opts = m.options as Record<string, unknown>;
  if (typeof opts.challenge !== 'string' || opts.challenge.length === 0) return null;

  if (m.t === 'create') {
    if (!opts.rp || typeof opts.rp !== 'object' || !opts.user || typeof opts.user !== 'object') {
      return null;
    }
    const user = opts.user as Record<string, unknown>;
    if (typeof user.id !== 'string' || user.id.length === 0) return null;
    return {
      t: 'create',
      requestId: m.requestId,
      origin: m.origin,
      options: opts as unknown as SerializedCreateOptions,
    };
  }
  if (m.t === 'get') {
    return {
      t: 'get',
      requestId: m.requestId,
      origin: m.origin,
      options: opts as unknown as SerializedGetOptions,
    };
  }
  return null;
}

export function createPasskeyService(deps: PasskeyServiceDeps) {
  const { ext } = deps;
  const nowFn = deps.now ?? (() => Date.now());
  const currentLockGen = (): string | number => (deps.getLockGen ? deps.getLockGen() : 0);
  const cancelledIds = new Set<string>();

  async function readSettings(): Promise<PasskeySettings> {
    try {
      const raw = await ext.storage.local.get(LOCAL_PASSKEY_SETTINGS);
      return normalizePasskeySettings(raw[LOCAL_PASSKEY_SETTINGS]);
    } catch {
      return { enabled: false, excludedSites: [] };
    }
  }

  async function syncScriptRegistration(enabled: boolean): Promise<boolean> {
    const scripting = ext.scripting;
    if (!scripting?.registerContentScripts || !scripting?.unregisterContentScripts) {
      return true;
    }
    const ids = [PASSKEY_SCRIPT_MAIN_ID, PASSKEY_SCRIPT_ISOLATED_ID];
    try {
      if (!enabled) {
        await scripting.unregisterContentScripts({ ids }).catch(() => {});
        return true;
      }
      const existing = scripting.getRegisteredContentScripts
        ? await scripting.getRegisteredContentScripts({ ids }).catch(() => [])
        : [];
      const existingIds = new Set(existing.map((s) => s.id));
      const toRegister = [];
      if (!existingIds.has(PASSKEY_SCRIPT_MAIN_ID)) {
        toRegister.push({
          id: PASSKEY_SCRIPT_MAIN_ID,
          matches: [...INLINE_MATCHES],
          js: [PASSKEY_SCRIPT_MAIN_FILE],
          runAt: 'document_start' as const,
          allFrames: false,
          world: 'MAIN' as const,
          persistAcrossSessions: false,
        });
      }
      if (!existingIds.has(PASSKEY_SCRIPT_ISOLATED_ID)) {
        toRegister.push({
          id: PASSKEY_SCRIPT_ISOLATED_ID,
          matches: [...INLINE_MATCHES],
          js: [PASSKEY_SCRIPT_ISOLATED_FILE],
          runAt: 'document_start' as const,
          allFrames: false,
          world: 'ISOLATED' as const,
          persistAcrossSessions: false,
        });
      }
      if (toRegister.length > 0) {
        await scripting.registerContentScripts(toRegister);
      }
      return true;
    } catch {
      return false;
    }
  }

  async function handleCreateRequest(req: {
    origin: string;
    frameId: number;
    requestId?: string;
    tabId?: number;
    options: SerializedCreateOptions;
    signal?: AbortSignal;
  }): Promise<PasskeyBridgeReply> {
    if (req.signal?.aborted) return { kind: 'fallback', reason: 'aborted' };

    const settings = await readSettings();
    if (!settings.enabled) return { kind: 'fallback', reason: 'disabled' };
    if (req.frameId !== 0) return { kind: 'fallback', reason: 'disallowed_frame' };
    if (
      isPasskeySiteExcluded(req.origin, {
        enabled: true,
        excludedSites: settings.excludedSites,
        registrableDomain: deps.registrableDomain,
      })
    ) {
      return { kind: 'fallback', reason: 'site_excluded' };
    }

    const rpCheck = validateRpId(
      req.origin,
      typeof req.options.rp?.id === 'string' ? req.options.rp.id : null,
      deps.registrableDomain,
    );
    if (!rpCheck.ok) return { kind: 'fallback', reason: 'invalid_rp_id' };

    if (!supportsEs256Alg(req.options.pubKeyCredParams)) {
      return {
        kind: 'error',
        name: 'NotSupportedError',
        message: 'Only ES256 (alg -7) passkeys are supported.',
      };
    }

    if (!(await deps.isUnlocked().catch(() => false))) {
      return { kind: 'fallback', reason: 'locked' };
    }

    const lockGenBefore = currentLockGen();
    const excludeIds = Array.isArray(req.options.excludeCredentials)
      ? req.options.excludeCredentials
          .map((d) => (typeof d?.id === 'string' ? d.id : ''))
          .filter(Boolean)
      : [];
    if (excludeIds.length > 0) {
      const stored = await deps.listStoredCredentials(rpCheck.rpId);
      const active = filterActivePasskeys(stored, rpCheck.rpId);
      const excludeSet = new Set(excludeIds);
      if (active.some((item) => excludeSet.has(item.record.credentialId))) {
        return { kind: 'fallback', reason: 'exclude_matched' };
      }
    }

    if (req.signal?.aborted || (req.requestId && cancelledIds.has(req.requestId))) {
      return { kind: 'fallback', reason: 'aborted' };
    }

    const decision: PasskeyUserDecision = deps.promptUser
      ? await deps.promptUser({
          op: 'create',
          origin: rpCheck.origin,
          rpId: rpCheck.rpId,
          rpName: typeof req.options.rp?.name === 'string' ? req.options.rp.name : null,
          userName: typeof req.options.user?.name === 'string' ? req.options.user.name : null,
          ...(req.requestId ? { requestId: req.requestId } : {}),
          ...(req.tabId !== undefined ? { tabId: req.tabId } : {}),
        })
      : { action: 'native' };

    if (req.signal?.aborted || (req.requestId && cancelledIds.has(req.requestId))) {
      return { kind: 'fallback', reason: 'aborted' };
    }
    if (decision.action === 'native') return { kind: 'fallback', reason: 'user_chose_native' };
    if (decision.action === 'cancel') return { kind: 'fallback', reason: 'user_cancelled' };

    if (!(await deps.isUnlocked().catch(() => false)) || currentLockGen() !== lockGenBefore) {
      return { kind: 'fallback', reason: 'locked' };
    }

    let challenge: Uint8Array;
    let userHandle: Uint8Array;
    try {
      challenge = base64UrlToBytes(req.options.challenge);
      userHandle = base64UrlToBytes(req.options.user.id);
    } catch {
      return { kind: 'error', name: 'TypeError', message: 'Invalid WebAuthn binary field.' };
    }

    const rpName = typeof req.options.rp?.name === 'string' ? req.options.rp.name : null;
    const userName = typeof req.options.user?.name === 'string' ? req.options.user.name : null;
    const userDisplayName =
      typeof req.options.user?.displayName === 'string' ? req.options.user.displayName : null;
    const discoverable = req.options.authenticatorSelection?.residentKey !== 'discouraged';
    const userVerified = req.options.authenticatorSelection?.userVerification !== 'discouraged';

    const created = await createPasskeyCredentialRecord({
      rpId: rpCheck.rpId,
      rpName,
      origin: rpCheck.origin,
      challenge,
      userHandle,
      userName,
      userDisplayName,
      discoverable,
      fmt: 'none',
      userVerified,
      now: new Date(nowFn()),
    });

    if (!(await deps.isUnlocked().catch(() => false)) || currentLockGen() !== lockGenBefore) {
      return { kind: 'fallback', reason: 'locked' };
    }

    const saved = await deps.saveCreatedCredential({
      cipherId: decision.targetCipherId,
      rpId: rpCheck.rpId,
      rpName,
      origin: rpCheck.origin,
      record: created.record,
    });
    if (!saved.ok) {
      return { kind: 'error', name: 'NotAllowedError', message: 'Could not save passkey.' };
    }

    // Never include private key (`keyValue`) in response payload.
    return {
      kind: 'credential',
      op: 'create',
      value: {
        id: created.record.credentialId,
        rawId: created.record.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: bytesToBase64Url(created.clientDataJson),
          attestationObject: bytesToBase64Url(created.attestationObject),
          authenticatorData: bytesToBase64Url(created.authenticatorData),
          publicKeyAlgorithm: WEBAUTHN_ALG_ES256,
          transports: ['internal', 'hybrid'],
        },
      },
    };
  }

  async function handleGetRequest(req: {
    origin: string;
    frameId: number;
    requestId?: string;
    tabId?: number;
    options: SerializedGetOptions;
    signal?: AbortSignal;
  }): Promise<PasskeyBridgeReply> {
    if (req.signal?.aborted) return { kind: 'fallback', reason: 'aborted' };

    const settings = await readSettings();
    if (!settings.enabled) return { kind: 'fallback', reason: 'disabled' };
    if (req.frameId !== 0) return { kind: 'fallback', reason: 'disallowed_frame' };
    if (
      isPasskeySiteExcluded(req.origin, {
        enabled: true,
        excludedSites: settings.excludedSites,
        registrableDomain: deps.registrableDomain,
      })
    ) {
      return { kind: 'fallback', reason: 'site_excluded' };
    }

    const rpCheck = validateRpId(
      req.origin,
      typeof req.options.rpId === 'string' ? req.options.rpId : null,
      deps.registrableDomain,
    );
    if (!rpCheck.ok) return { kind: 'fallback', reason: 'invalid_rp_id' };

    if (!(await deps.isUnlocked().catch(() => false))) {
      return { kind: 'fallback', reason: 'locked' };
    }

    const lockGenBefore = currentLockGen();
    const allowIds = Array.isArray(req.options.allowCredentials)
      ? req.options.allowCredentials
          .map((d) => (typeof d?.id === 'string' ? d.id : ''))
          .filter(Boolean)
      : undefined;
    const stored = await deps.listStoredCredentials(rpCheck.rpId);
    const matches = filterActivePasskeys(stored, rpCheck.rpId, allowIds);
    if (matches.length === 0) {
      return { kind: 'fallback', reason: 'no_match' };
    }

    if (req.signal?.aborted || (req.requestId && cancelledIds.has(req.requestId))) {
      return { kind: 'fallback', reason: 'aborted' };
    }

    // Pass ONLY secret-free PublicFido2Summary entries to the consent prompt.
    const decision: PasskeyUserDecision = deps.promptUser
      ? await deps.promptUser({
          op: 'get',
          origin: rpCheck.origin,
          rpId: rpCheck.rpId,
          candidates: matches.map((m) => ({
            cipherId: m.cipherId,
            name: m.name,
            summary: toPublicFido2Summary(m.record),
          })),
          ...(req.requestId ? { requestId: req.requestId } : {}),
          ...(req.tabId !== undefined ? { tabId: req.tabId } : {}),
        })
      : { action: 'native' };

    if (req.signal?.aborted || (req.requestId && cancelledIds.has(req.requestId))) {
      return { kind: 'fallback', reason: 'aborted' };
    }
    if (decision.action === 'native') return { kind: 'fallback', reason: 'user_chose_native' };
    if (decision.action === 'cancel') return { kind: 'fallback', reason: 'user_cancelled' };

    if (!(await deps.isUnlocked().catch(() => false)) || currentLockGen() !== lockGenBefore) {
      return { kind: 'fallback', reason: 'locked' };
    }

    const chosen = decision.credentialId
      ? matches.find((m) => m.record.credentialId === decision.credentialId)
      : matches[0];
    if (!chosen) return { kind: 'fallback', reason: 'no_match' };

    let challenge: Uint8Array;
    try {
      challenge = base64UrlToBytes(req.options.challenge);
    } catch {
      return { kind: 'error', name: 'TypeError', message: 'Invalid WebAuthn challenge.' };
    }

    const assertion = await createPasskeyAssertion({
      record: chosen.record,
      rpId: rpCheck.rpId,
      origin: rpCheck.origin,
      challenge,
      userVerified: req.options.userVerification !== 'discouraged',
    });

    if (deps.updateCredentialCounter) {
      await deps
        .updateCredentialCounter({
          cipherId: chosen.cipherId,
          credentialId: assertion.credentialId,
          nextCounter: assertion.nextCounter,
        })
        .catch(() => {});
    }

    return {
      kind: 'credential',
      op: 'get',
      value: {
        id: assertion.credentialId,
        rawId: assertion.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: bytesToBase64Url(assertion.clientDataJson),
          authenticatorData: bytesToBase64Url(assertion.authenticatorData),
          signature: bytesToBase64Url(assertion.signature),
          userHandle: assertion.userHandle,
        },
      },
    };
  }

  function handlePort(port: ExtPort): void {
    if (port.name !== PASSKEY_PORT) {
      port.disconnect();
      return;
    }
    const tabId = port.sender?.tab?.id;
    const frameId = port.sender?.frameId ?? -1;
    if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0 || frameId !== 0) {
      port.disconnect();
      return;
    }

    const activeRequestIds = new Set<string>();

    const postReply = (requestId: string, reply: PasskeyBridgeReply): void => {
      try {
        const msg: PasskeyBgToIsolatedMsg = { t: 'reply', requestId, reply };
        port.postMessage(msg);
      } catch {
        // Port closed.
      }
    };

    port.onDisconnect.addListener(() => {
      const g = globalThis as {
        chrome?: { runtime?: { lastError?: unknown } };
        browser?: { runtime?: { lastError?: unknown } };
      };
      void g.chrome?.runtime?.lastError;
      void g.browser?.runtime?.lastError;
      for (const reqId of [...activeRequestIds]) {
        activeRequestIds.delete(reqId);
        cancelledIds.add(reqId);
        deps.onRequestCancelled?.({ requestId: reqId, tabId });
      }
    });

    port.onMessage.addListener((raw) => {
      const msg = parsePasskeyPortMessage(raw);
      if (!msg) return;
      if (msg.t === 'cancel') {
        activeRequestIds.delete(msg.requestId);
        cancelledIds.add(msg.requestId);
        if (cancelledIds.size > 200) {
          const first = cancelledIds.values().next().value;
          if (first) cancelledIds.delete(first);
        }
        deps.onRequestCancelled?.({ requestId: msg.requestId, tabId });
        return;
      }

      activeRequestIds.add(msg.requestId);
      void (async () => {
        let tabUrl: string | undefined;
        try {
          tabUrl = (await ext.tabs?.get?.(tabId))?.url;
        } catch {
          activeRequestIds.delete(msg.requestId);
          postReply(msg.requestId, { kind: 'fallback', reason: 'disabled' });
          return;
        }
        if (!isAllowedContentSender(port.sender, ext.runtime.id, tabUrl)) {
          activeRequestIds.delete(msg.requestId);
          postReply(msg.requestId, { kind: 'fallback', reason: 'disallowed_frame' });
          return;
        }
        const tabOrigin = parseOrigin(tabUrl);
        if (!tabOrigin || tabOrigin !== msg.origin) {
          activeRequestIds.delete(msg.requestId);
          postReply(msg.requestId, { kind: 'fallback', reason: 'invalid_rp_id' });
          return;
        }
        try {
          const reply =
            msg.t === 'create'
              ? await handleCreateRequest({
                  origin: tabOrigin,
                  frameId,
                  requestId: msg.requestId,
                  tabId,
                  options: msg.options,
                })
              : await handleGetRequest({
                  origin: tabOrigin,
                  frameId,
                  requestId: msg.requestId,
                  tabId,
                  options: msg.options,
                });
          postReply(msg.requestId, reply);
        } catch {
          postReply(msg.requestId, { kind: 'fallback', reason: 'fallback_requested' });
        } finally {
          activeRequestIds.delete(msg.requestId);
          cancelledIds.delete(msg.requestId);
        }
      })();
    });
  }

  async function handleMessage(req: BgPasskeyRequest): Promise<BgPasskeyResponse> {
    if (req.type === 'getPasskeyState') {
      const settings = await readSettings();
      return { ok: true, enabled: settings.enabled, excludedSites: settings.excludedSites };
    }
    if (req.type === 'setPasskeySettings') {
      const current = await readSettings();
      const next = normalizePasskeySettings({
        enabled: typeof req.enabled === 'boolean' ? req.enabled : current.enabled,
        excludedSites: Array.isArray(req.excludedSites) ? req.excludedSites : current.excludedSites,
      });
      if (next.enabled !== current.enabled) {
        const regOk = await syncScriptRegistration(next.enabled);
        if (!regOk) return { ok: false, error: 'script_failed' };
      }
      try {
        await ext.storage.local.set({ [LOCAL_PASSKEY_SETTINGS]: next });
      } catch {
        if (next.enabled !== current.enabled) {
          await syncScriptRegistration(current.enabled).catch(() => {});
        }
        return { ok: false, error: 'storage_failed' };
      }
      return { ok: true, enabled: next.enabled, excludedSites: next.excludedSites };
    }
    return { ok: false, error: 'storage_failed' };
  }

  async function reset(): Promise<void> {
    cancelledIds.clear();
    await syncScriptRegistration(false);
  }

  return {
    handleCreateRequest,
    handleGetRequest,
    handlePort,
    handleMessage,
    syncScriptRegistration,
    reset,
  };
}
