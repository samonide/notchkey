// MAIN-world opt-in WebAuthn wrapper.
// Invariants:
// - Top frame only (window.top === window).
// - Preserves original native navigator.credentials.{create,get} for instant fallback.
// - Never blocks non-publicKey credential calls or native fallback.
// - Honors AbortSignal immediately with zero hangs.
// - Communicates with the isolated relay strictly via nonce-authenticated window.postMessage.

import {
  PASSKEY_BRIDGE_SOURCE_ISOLATED,
  PASSKEY_BRIDGE_SOURCE_MAIN,
  type PasskeyBridgeReply,
  type PasskeyIsolatedToMainMsg,
  type PasskeyMainToIsolatedMsg,
  type SerializedCreateOptions,
  type SerializedGetOptions,
} from '../passkeys/protocol.js';

const GUARD_KEY = Symbol.for('notchkey.passkeys.main');
const RELAY_ACK_TIMEOUT_MS = 1_000;
const RELAY_REPLY_TIMEOUT_MS = 65_000;

function randomToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function toBase64Url(input: BufferSource): string {
  const bytes =
    input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(b64u: string): ArrayBuffer {
  const padLen = (4 - (b64u.length % 4)) % 4;
  const bin = atob(b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out.buffer;
}

function isBufferSource(v: unknown): v is BufferSource {
  return v instanceof ArrayBuffer || ArrayBuffer.isView(v);
}

function serializeDescriptors(list: unknown): Array<{ type: string; id: string; transports?: string[] }> | undefined {
  if (!Array.isArray(list)) return undefined;
  const out: Array<{ type: string; id: string; transports?: string[] }> = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const d = item as { type?: unknown; id?: unknown; transports?: unknown };
    if (typeof d.type !== 'string' || !isBufferSource(d.id)) continue;
    out.push({
      type: d.type,
      id: toBase64Url(d.id),
      ...(Array.isArray(d.transports) ? { transports: d.transports.map(String) } : {}),
    });
  }
  return out;
}

function serializeCreateOptions(pk: PublicKeyCredentialCreationOptions): SerializedCreateOptions | null {
  if (!isBufferSource(pk.challenge) || !pk.rp || !pk.user || !isBufferSource(pk.user.id)) {
    return null;
  }
  return {
    challenge: toBase64Url(pk.challenge),
    rp: {
      ...(typeof pk.rp.id === 'string' ? { id: pk.rp.id } : {}),
      ...(typeof pk.rp.name === 'string' ? { name: pk.rp.name } : {}),
    },
    user: {
      id: toBase64Url(pk.user.id),
      ...(typeof pk.user.name === 'string' ? { name: pk.user.name } : {}),
      ...(typeof pk.user.displayName === 'string' ? { displayName: pk.user.displayName } : {}),
    },
    ...(Array.isArray(pk.pubKeyCredParams)
      ? {
          pubKeyCredParams: pk.pubKeyCredParams.map((p) => ({
            type: String(p.type),
            alg: Number(p.alg),
          })),
        }
      : {}),
    ...(serializeDescriptors(pk.excludeCredentials)
      ? { excludeCredentials: serializeDescriptors(pk.excludeCredentials) }
      : {}),
    ...(pk.authenticatorSelection ? { authenticatorSelection: { ...pk.authenticatorSelection } } : {}),
    ...(pk.attestation ? { attestation: pk.attestation } : {}),
  };
}

function serializeGetOptions(pk: PublicKeyCredentialRequestOptions): SerializedGetOptions | null {
  if (!isBufferSource(pk.challenge)) return null;
  return {
    challenge: toBase64Url(pk.challenge),
    ...(typeof pk.rpId === 'string' ? { rpId: pk.rpId } : {}),
    ...(serializeDescriptors(pk.allowCredentials)
      ? { allowCredentials: serializeDescriptors(pk.allowCredentials) }
      : {}),
    ...(pk.userVerification ? { userVerification: pk.userVerification } : {}),
  };
}

function buildCredentialObject(reply: Extract<PasskeyBridgeReply, { kind: 'credential' }>): Credential {
  const rawId = fromBase64Url(reply.value.rawId);
  const clientDataJSON = fromBase64Url(reply.value.response.clientDataJSON);
  if (reply.op === 'create') {
    const attestationObject = fromBase64Url(reply.value.response.attestationObject);
    const authenticatorData = fromBase64Url(reply.value.response.authenticatorData);
    const transports = [...reply.value.response.transports];
    const response = {
      clientDataJSON,
      attestationObject,
      getAuthenticatorData: () => authenticatorData.slice(0),
      getPublicKeyAlgorithm: () => reply.value.response.publicKeyAlgorithm,
      getTransports: () => [...transports],
    };
    return {
      id: reply.value.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: reply.value.id,
        rawId: reply.value.rawId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: reply.value.response,
        clientExtensionResults: {},
      }),
    } as unknown as Credential;
  }

  const authenticatorData = fromBase64Url(reply.value.response.authenticatorData);
  const signature = fromBase64Url(reply.value.response.signature);
  const userHandle = reply.value.response.userHandle ? fromBase64Url(reply.value.response.userHandle) : null;
  const response = {
    clientDataJSON,
    authenticatorData,
    signature,
    userHandle,
  };
  return {
    id: reply.value.id,
    rawId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id: reply.value.id,
      rawId: reply.value.rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: reply.value.response,
      clientExtensionResults: {},
    }),
  } as unknown as Credential;
}

function makeAbortError(signal?: AbortSignal | null): Error {
  if (signal?.reason instanceof Error) return signal.reason;
  if (typeof DOMException !== 'undefined') {
    return new DOMException('The operation was aborted.', 'AbortError');
  }
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

function install(): void {
  if (typeof window === 'undefined' || window.top !== window) return;
  if (typeof navigator === 'undefined' || !navigator.credentials) return;
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[GUARD_KEY]) return;
  g[GUARD_KEY] = true;

  const container = navigator.credentials;
  const nativeCreate = container.create.bind(container);
  const nativeGet = container.get.bind(container);
  const pageNonce = randomToken();

  interface PendingEntry {
    timer: number | null;
    signal?: AbortSignal | null;
    onAbort?: () => void;
    resolve: (reply: PasskeyBridgeReply) => void;
  }
  const pending = new Map<string, PendingEntry>();

  const cleanup = (requestId: string): PendingEntry | undefined => {
    const entry = pending.get(requestId);
    if (!entry) return undefined;
    pending.delete(requestId);
    if (entry.timer !== null) {
      window.clearTimeout(entry.timer);
      entry.timer = null;
    }
    if (entry.signal && entry.onAbort) {
      entry.signal.removeEventListener('abort', entry.onAbort);
    }
    return entry;
  };

  window.addEventListener('message', (ev: MessageEvent) => {
    if (ev.source !== window || ev.origin !== window.location.origin) return;
    const data = ev.data as Partial<PasskeyIsolatedToMainMsg> | null | undefined;
    if (
      !data ||
      data.source !== PASSKEY_BRIDGE_SOURCE_ISOLATED ||
      data.nonce !== pageNonce ||
      typeof data.requestId !== 'string'
    ) {
      return;
    }
    const entry = pending.get(data.requestId);
    if (!entry) return;
    if (data.op === 'ack') {
      if (entry.timer !== null) {
        window.clearTimeout(entry.timer);
      }
      const reqId = data.requestId;
      entry.timer = window.setTimeout(() => {
        postToBridge({
          source: PASSKEY_BRIDGE_SOURCE_MAIN,
          nonce: pageNonce,
          requestId: reqId,
          op: 'cancel',
        });
        cleanup(reqId)?.resolve({ kind: 'fallback', reason: 'disabled' });
      }, RELAY_REPLY_TIMEOUT_MS);
      return;
    }
    if (data.op === 'reply' && data.reply) {
      cleanup(data.requestId)?.resolve(data.reply);
    }
  });

  const postToBridge = (msg: PasskeyMainToIsolatedMsg): void => {
    window.postMessage(msg, window.location.origin);
  };

  const requestViaBridge = (
    op: 'create' | 'get',
    options: SerializedCreateOptions | SerializedGetOptions,
    signal?: AbortSignal | null,
  ): Promise<PasskeyBridgeReply> => {
    if (signal?.aborted) {
      return Promise.resolve({ kind: 'fallback', reason: 'aborted' });
    }
    const requestId = randomToken();
    return new Promise<PasskeyBridgeReply>((resolve) => {
      const entry: PendingEntry = {
        timer: window.setTimeout(() => {
          cleanup(requestId)?.resolve({ kind: 'fallback', reason: 'disabled' });
        }, RELAY_ACK_TIMEOUT_MS),
        signal,
        resolve,
      };
      if (signal) {
        const onAbort = () => {
          postToBridge({
            source: PASSKEY_BRIDGE_SOURCE_MAIN,
            nonce: pageNonce,
            requestId,
            op: 'cancel',
          });
          cleanup(requestId)?.resolve({ kind: 'fallback', reason: 'aborted' });
        };
        entry.onAbort = onAbort;
        signal.addEventListener('abort', onAbort, { once: true });
      }
      pending.set(requestId, entry);
      if (op === 'create') {
        postToBridge({
          source: PASSKEY_BRIDGE_SOURCE_MAIN,
          nonce: pageNonce,
          requestId,
          op: 'create',
          options: options as SerializedCreateOptions,
        });
      } else {
        postToBridge({
          source: PASSKEY_BRIDGE_SOURCE_MAIN,
          nonce: pageNonce,
          requestId,
          op: 'get',
          options: options as SerializedGetOptions,
        });
      }
    });
  };

  container.create = async (options?: CredentialCreationOptions): Promise<Credential | null> => {
    if (!options?.publicKey) {
      return nativeCreate(options);
    }
    if (options.signal?.aborted) {
      throw makeAbortError(options.signal);
    }
    const serialized = serializeCreateOptions(options.publicKey);
    if (!serialized) {
      return nativeCreate(options);
    }
    const reply = await requestViaBridge('create', serialized, options.signal);
    if (reply.kind === 'credential' && reply.op === 'create') {
      return buildCredentialObject(reply);
    }
    if (reply.kind === 'error') {
      throw new DOMException(reply.message, reply.name);
    }
    if (options.signal?.aborted) {
      throw makeAbortError(options.signal);
    }
    return nativeCreate(options);
  };

  container.get = async (options?: CredentialRequestOptions): Promise<Credential | null> => {
    if (!options?.publicKey) {
      return nativeGet(options);
    }
    if (options.signal?.aborted) {
      throw makeAbortError(options.signal);
    }
    const serialized = serializeGetOptions(options.publicKey);
    if (!serialized) {
      return nativeGet(options);
    }
    const reply = await requestViaBridge('get', serialized, options.signal);
    if (reply.kind === 'credential' && reply.op === 'get') {
      return buildCredentialObject(reply);
    }
    if (reply.kind === 'error') {
      throw new DOMException(reply.message, reply.name);
    }
    if (options.signal?.aborted) {
      throw makeAbortError(options.signal);
    }
    return nativeGet(options);
  };
}

install();
