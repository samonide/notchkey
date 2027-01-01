// Fallback-safe opt-in WebAuthn interceptor contract.
// Guarantees native hardware-key / platform authenticator calls are NEVER blocked,
// AbortSignal cancels cleanly, and FallbackRequestedError / native errors are NEVER swallowed.

import { inlineSiteKeyFromUrl, isSitePaused, normalizeRawSiteKey } from '../background/inline.js';
import { parsePageUrl } from '../core/url-parts.js';
import { bytesToBase64Url, supportsEs256Alg } from './cbor-webauthn.js';
import type { Fido2CredentialRecord } from './fido2-record.js';
import { validateRpId, type RegistrableDomainFn } from './rp-id.js';

export type FallbackReason =
  | 'disabled'
  | 'site_excluded'
  | 'invalid_rp_id'
  | 'disallowed_frame'
  | 'locked'
  | 'no_match'
  | 'exclude_matched'
  | 'user_chose_native'
  | 'user_cancelled'
  | 'aborted'
  | 'fallback_requested';

export class FallbackRequestedError extends Error {
  override readonly name = 'FallbackRequestedError';
  readonly reason: FallbackReason;

  constructor(reason: FallbackReason = 'fallback_requested') {
    super(reason);
    this.reason = reason;
  }
}

export interface PasskeyBridgeConfig {
  /** Strictly opt-in; default false. */
  enabled: boolean;
  /** Per-site exclusions normalized with inline.ts site-key rules. */
  excludedSites: readonly string[];
  registrableDomain?: RegistrableDomainFn;
}

export const DEFAULT_PASSKEY_BRIDGE_CONFIG: PasskeyBridgeConfig = {
  enabled: false,
  excludedSites: [],
};

export interface NativeCredentialsTransport {
  create(options?: unknown): Promise<unknown>;
  get(options?: unknown): Promise<unknown>;
}

export type VaultPasskeyOutcome =
  | { kind: 'credential'; value: unknown }
  | {
      kind: 'fallback';
      reason: 'user_chose_native' | 'user_cancelled' | 'no_match' | 'locked' | 'aborted';
    }
  | { kind: 'error'; name: string; message: string };

export interface PasskeyVaultPort {
  isUnlocked(): boolean | Promise<boolean>;
  listForRpId(rpId: string): readonly Fido2CredentialRecord[] | Promise<readonly Fido2CredentialRecord[]>;
  handleCreate(req: {
    origin: string;
    rpId: string;
    options: unknown;
  }): Promise<VaultPasskeyOutcome>;
  handleGet(req: {
    origin: string;
    rpId: string;
    options: unknown;
    matches: readonly Fido2CredentialRecord[];
  }): Promise<VaultPasskeyOutcome>;
}

export interface BridgeTraceEvent {
  op: 'create' | 'get';
  path: 'vault' | 'native';
  reason?: FallbackReason;
}

function toBase64UrlId(id: unknown): string | null {
  if (id instanceof Uint8Array) return bytesToBase64Url(id);
  if (id instanceof ArrayBuffer) return bytesToBase64Url(new Uint8Array(id));
  if (ArrayBuffer.isView(id)) {
    return bytesToBase64Url(new Uint8Array(id.buffer, id.byteOffset, id.byteLength));
  }
  return null;
}

function extractDescriptorIds(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const id = toBase64UrlId((item as { id?: unknown }).id);
    if (id) out.push(id);
  }
  return out;
}

function getPublicKeyOptions(options: unknown): Record<string, unknown> | null {
  if (!options || typeof options !== 'object') return null;
  const pk = (options as { publicKey?: unknown }).publicKey;
  if (!pk || typeof pk !== 'object' || Array.isArray(pk)) return null;
  return pk as Record<string, unknown>;
}

function getAbortSignal(options: unknown): AbortSignal | null {
  if (!options || typeof options !== 'object') return null;
  const sig = (options as { signal?: unknown }).signal;
  if (sig && typeof sig === 'object' && 'aborted' in sig) {
    return sig as AbortSignal;
  }
  return null;
}

export function isPasskeySiteExcluded(origin: string, config: PasskeyBridgeConfig): boolean {
  const parsed = parsePageUrl(origin);
  if (!parsed) return true;
  const reg = config.registrableDomain ?? (() => null);
  const siteKey = inlineSiteKeyFromUrl(origin, reg);
  const excluded: string[] = [];
  for (const entry of config.excludedSites) {
    const norm = normalizeRawSiteKey(entry);
    if (norm) excluded.push(norm);
  }
  return isSitePaused(siteKey, parsed.host, excluded);
}

function makeWebAuthnDomError(name: string, message: string): Error {
  if (typeof DOMException !== 'undefined') {
    return new DOMException(message, name);
  }
  const err = new Error(message);
  err.name = name;
  return err;
}

export function createFallbackPasskeyBridge(deps: {
  getConfig: () => PasskeyBridgeConfig;
  native: NativeCredentialsTransport;
  vault: PasskeyVaultPort;
  onTrace?: (event: BridgeTraceEvent) => void;
}) {
  const delegateCreate = (options: unknown, reason: FallbackReason): Promise<unknown> => {
    deps.onTrace?.({ op: 'create', path: 'native', reason });
    return deps.native.create(options);
  };

  const delegateGet = (options: unknown, reason: FallbackReason): Promise<unknown> => {
    deps.onTrace?.({ op: 'get', path: 'native', reason });
    return deps.native.get(options);
  };

  async function create(origin: string, options?: unknown): Promise<unknown> {
    const signal = getAbortSignal(options);
    if (signal?.aborted) {
      return delegateCreate(options, 'aborted');
    }

    const config = deps.getConfig();
    if (!config.enabled) return delegateCreate(options, 'disabled');
    if (isPasskeySiteExcluded(origin, config)) return delegateCreate(options, 'site_excluded');

    const pk = getPublicKeyOptions(options);
    if (!pk) return delegateCreate(options, 'invalid_rp_id');

    const rp = pk.rp && typeof pk.rp === 'object' ? (pk.rp as { id?: unknown }) : {};
    const rpCheck = validateRpId(
      origin,
      typeof rp.id === 'string' ? rp.id : null,
      config.registrableDomain,
    );
    if (!rpCheck.ok) return delegateCreate(options, 'invalid_rp_id');

    if (!supportsEs256Alg(pk.pubKeyCredParams)) {
      throw makeWebAuthnDomError('NotSupportedError', 'Only ES256 (alg -7) passkeys are supported.');
    }

    if (!(await deps.vault.isUnlocked())) return delegateCreate(options, 'locked');

    const excludeIds = extractDescriptorIds(pk.excludeCredentials);
    if (excludeIds.length > 0) {
      const stored = await deps.vault.listForRpId(rpCheck.rpId);
      const excludeSet = new Set(excludeIds);
      if (stored.some((cred) => excludeSet.has(cred.credentialId))) {
        return delegateCreate(options, 'exclude_matched');
      }
    }

    if (signal?.aborted) {
      return delegateCreate(options, 'aborted');
    }

    try {
      const outcome = await deps.vault.handleCreate({
        origin: rpCheck.origin,
        rpId: rpCheck.rpId,
        options,
      });
      if (outcome.kind === 'credential') {
        deps.onTrace?.({ op: 'create', path: 'vault' });
        return outcome.value;
      }
      if (outcome.kind === 'error') {
        throw makeWebAuthnDomError(outcome.name, outcome.message);
      }
      return delegateCreate(options, outcome.reason);
    } catch (err) {
      if (err instanceof FallbackRequestedError) {
        return delegateCreate(options, err.reason);
      }
      throw err;
    }
  }

  async function get(origin: string, options?: unknown): Promise<unknown> {
    const signal = getAbortSignal(options);
    if (signal?.aborted) {
      return delegateGet(options, 'aborted');
    }

    const config = deps.getConfig();
    if (!config.enabled) return delegateGet(options, 'disabled');
    if (isPasskeySiteExcluded(origin, config)) return delegateGet(options, 'site_excluded');

    const pk = getPublicKeyOptions(options);
    if (!pk) return delegateGet(options, 'invalid_rp_id');

    const rpCheck = validateRpId(
      origin,
      typeof pk.rpId === 'string' ? pk.rpId : null,
      config.registrableDomain,
    );
    if (!rpCheck.ok) return delegateGet(options, 'invalid_rp_id');

    if (!(await deps.vault.isUnlocked())) return delegateGet(options, 'locked');

    const stored = await deps.vault.listForRpId(rpCheck.rpId);
    const allowIds = extractDescriptorIds(pk.allowCredentials);
    const matches =
      allowIds.length > 0
        ? stored.filter((cred) => allowIds.includes(cred.credentialId))
        : stored;

    if (matches.length === 0) return delegateGet(options, 'no_match');
    if (signal?.aborted) {
      return delegateGet(options, 'aborted');
    }

    try {
      const outcome = await deps.vault.handleGet({
        origin: rpCheck.origin,
        rpId: rpCheck.rpId,
        options,
        matches,
      });
      if (outcome.kind === 'credential') {
        deps.onTrace?.({ op: 'get', path: 'vault' });
        return outcome.value;
      }
      if (outcome.kind === 'error') {
        throw makeWebAuthnDomError(outcome.name, outcome.message);
      }
      return delegateGet(options, outcome.reason);
    } catch (err) {
      if (err instanceof FallbackRequestedError) {
        return delegateGet(options, err.reason);
      }
      throw err;
    }
  }

  return { create, get };
}
