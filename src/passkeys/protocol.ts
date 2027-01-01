// Shared non-secret message protocol for opt-in WebAuthn passkeys.
// Invariant: private keys (`keyValue`) NEVER cross from background to content or MAIN world.

import type { FallbackReason } from './fallback-bridge.js';

export const PASSKEY_PORT = 'nk-passkeys';
export const PASSKEY_SCRIPT_MAIN_ID = 'nk-passkeys-main';
export const PASSKEY_SCRIPT_ISOLATED_ID = 'nk-passkeys-bridge';
export const PASSKEY_SCRIPT_MAIN_FILE = 'content-passkeys-main.js';
export const PASSKEY_SCRIPT_ISOLATED_FILE = 'content-passkeys-bridge.js';

export const PASSKEY_BRIDGE_SOURCE_MAIN = 'nk-passkeys-main';
export const PASSKEY_BRIDGE_SOURCE_ISOLATED = 'nk-passkeys-bridge';

export interface PasskeySettings {
  /** Strictly opt-in; default false. */
  enabled: boolean;
  excludedSites: string[];
}

export const DEFAULT_PASSKEY_SETTINGS: Readonly<PasskeySettings> = {
  enabled: false,
  excludedSites: [],
};

export interface SerializedCredentialDescriptor {
  type: string;
  id: string; // base64url
  transports?: string[];
}

export interface SerializedPubKeyCredParam {
  type: string;
  alg: number;
}

export interface SerializedCreateOptions {
  challenge: string; // base64url
  rp: { id?: string; name?: string };
  user: { id: string; name?: string; displayName?: string };
  pubKeyCredParams?: SerializedPubKeyCredParam[];
  excludeCredentials?: SerializedCredentialDescriptor[];
  authenticatorSelection?: {
    authenticatorAttachment?: string;
    residentKey?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  attestation?: 'none' | 'direct' | 'indirect' | 'enterprise';
}

export interface SerializedGetOptions {
  challenge: string; // base64url
  rpId?: string;
  allowCredentials?: SerializedCredentialDescriptor[];
  userVerification?: string;
}

export interface SerializedCreateCredentialResponse {
  id: string;
  rawId: string; // base64url
  type: 'public-key';
  authenticatorAttachment: 'platform';
  response: {
    clientDataJSON: string; // base64url
    attestationObject: string; // base64url
    authenticatorData: string; // base64url
    publicKeyAlgorithm: -7;
    transports: string[];
  };
}

export interface SerializedGetCredentialResponse {
  id: string;
  rawId: string; // base64url
  type: 'public-key';
  authenticatorAttachment: 'platform';
  response: {
    clientDataJSON: string; // base64url
    authenticatorData: string; // base64url
    signature: string; // base64url (ASN.1 DER)
    userHandle: string | null; // base64url or null
  };
}

export type PasskeyBridgeReply =
  | {
      kind: 'credential';
      op: 'create';
      value: SerializedCreateCredentialResponse;
    }
  | {
      kind: 'credential';
      op: 'get';
      value: SerializedGetCredentialResponse;
    }
  | {
      kind: 'fallback';
      reason: FallbackReason;
    }
  | {
      kind: 'error';
      name: string;
      message: string;
    };

export type PasskeyMainToIsolatedMsg =
  | {
      source: typeof PASSKEY_BRIDGE_SOURCE_MAIN;
      nonce: string;
      requestId: string;
      op: 'create';
      options: SerializedCreateOptions;
    }
  | {
      source: typeof PASSKEY_BRIDGE_SOURCE_MAIN;
      nonce: string;
      requestId: string;
      op: 'get';
      options: SerializedGetOptions;
    }
  | {
      source: typeof PASSKEY_BRIDGE_SOURCE_MAIN;
      nonce: string;
      requestId: string;
      op: 'cancel';
    };

export type PasskeyIsolatedToMainMsg =
  | {
      source: typeof PASSKEY_BRIDGE_SOURCE_ISOLATED;
      nonce: string;
      requestId: string;
      op: 'ack';
    }
  | {
      source: typeof PASSKEY_BRIDGE_SOURCE_ISOLATED;
      nonce: string;
      requestId: string;
      op: 'reply';
      reply: PasskeyBridgeReply;
    };

export type PasskeyIsolatedToBgMsg =
  | {
      t: 'create';
      requestId: string;
      origin: string;
      options: SerializedCreateOptions;
    }
  | {
      t: 'get';
      requestId: string;
      origin: string;
      options: SerializedGetOptions;
    }
  | {
      t: 'cancel';
      requestId: string;
    };

export type PasskeyBgToIsolatedMsg = {
  t: 'reply';
  requestId: string;
  reply: PasskeyBridgeReply;
};

export type BgPasskeyRequest =
  | { type: 'getPasskeyState' }
  | { type: 'setPasskeySettings'; enabled?: boolean; excludedSites?: string[] };

export type BgPasskeyResponse =
  | { ok: true; enabled: boolean; excludedSites: string[] }
  | { ok: false; error: 'storage_failed' | 'script_failed' };
