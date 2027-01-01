// Bitwarden / Vaultwarden `fido2Credentials` schema serialization, validation, and
// real ES256 passkey create/assert helpers for the isolated spike.
// Zero private-key (`keyValue`) or secret echo in errors or public summaries.

import { concatBytes, randomBytes } from '../../src/crypto/bytes.js';
import {
  base64UrlToBytes,
  buildAttestationObject,
  buildAuthenticatorData,
  buildClientDataJson,
  bytesToBase64Url,
  generateEs256KeyPair,
  sha256,
  signWithPkcs8Es256,
  WEBAUTHN_FLAG_AT,
  WEBAUTHN_FLAG_BE,
  WEBAUTHN_FLAG_BS,
  WEBAUTHN_FLAG_UP,
  WEBAUTHN_FLAG_UV,
  ZERO_AAGUID,
} from './cbor-webauthn.js';

export interface Fido2CredentialRecord {
  credentialId: string;
  keyType: 'public-key';
  keyAlgorithm: 'ECDSA';
  keyCurve: 'P-256';
  /** PKCS#8 base64url private key. Never log or pass to page/content scripts. */
  keyValue: string;
  rpId: string;
  userHandle: string | null;
  userName: string | null;
  counter: string;
  rpName: string | null;
  userDisplayName: string | null;
  discoverable: 'true' | 'false';
  creationDate: string;
}

export interface PublicFido2Summary {
  credentialId: string;
  rpId: string;
  rpName: string | null;
  userName: string | null;
  userDisplayName: string | null;
  discoverable: 'true' | 'false';
  counter: string;
  creationDate: string;
}

export type Fido2RecordErrorCode =
  | 'invalid_record'
  | 'invalid_credential_id'
  | 'invalid_key_type'
  | 'invalid_key_algorithm'
  | 'invalid_key_curve'
  | 'invalid_key_value'
  | 'invalid_rp_id'
  | 'invalid_counter'
  | 'invalid_discoverable'
  | 'invalid_creation_date'
  | 'rp_id_mismatch';

export class Fido2RecordError extends Error {
  override readonly name = 'Fido2RecordError';
  readonly code: Fido2RecordErrorCode;

  constructor(code: Fido2RecordErrorCode) {
    super(code);
    this.code = code;
  }
}

const optionalString = (v: unknown): string | null =>
  typeof v === 'string' ? v : null;

const isNonEmptyString = (v: unknown): v is string =>
  typeof v === 'string' && v.trim().length > 0;

/** Validates and returns a clean Bitwarden/Vaultwarden `fido2Credentials` object. */
export function serializeFido2Credential(record: Fido2CredentialRecord): Fido2CredentialRecord {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new Fido2RecordError('invalid_record');
  }
  if (!isNonEmptyString(record.credentialId)) throw new Fido2RecordError('invalid_credential_id');
  if (record.keyType !== 'public-key') throw new Fido2RecordError('invalid_key_type');
  if (record.keyAlgorithm !== 'ECDSA') throw new Fido2RecordError('invalid_key_algorithm');
  if (record.keyCurve !== 'P-256') throw new Fido2RecordError('invalid_key_curve');
  if (!isNonEmptyString(record.keyValue)) throw new Fido2RecordError('invalid_key_value');
  try {
    const keyBytes = base64UrlToBytes(record.keyValue);
    if (keyBytes.length === 0) throw new Error('empty');
    keyBytes.fill(0);
  } catch {
    throw new Fido2RecordError('invalid_key_value');
  }
  if (!isNonEmptyString(record.rpId)) throw new Fido2RecordError('invalid_rp_id');
  if (typeof record.counter !== 'string' || !/^\d+$/.test(record.counter)) {
    throw new Fido2RecordError('invalid_counter');
  }
  if (record.discoverable !== 'true' && record.discoverable !== 'false') {
    throw new Fido2RecordError('invalid_discoverable');
  }
  if (typeof record.creationDate !== 'string' || !Number.isFinite(Date.parse(record.creationDate))) {
    throw new Fido2RecordError('invalid_creation_date');
  }

  return {
    credentialId: record.credentialId,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: record.keyValue,
    rpId: record.rpId.toLowerCase(),
    userHandle: optionalString(record.userHandle),
    userName: optionalString(record.userName),
    counter: record.counter,
    rpName: optionalString(record.rpName),
    userDisplayName: optionalString(record.userDisplayName),
    discoverable: record.discoverable,
    creationDate: record.creationDate,
  };
}

export function parseFido2Credential(raw: unknown): Fido2CredentialRecord {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Fido2RecordError('invalid_record');
  }
  return serializeFido2Credential(raw as Fido2CredentialRecord);
}

/** Secret-free metadata summary safe for UI, logs, and bridge decisions. */
export function toPublicFido2Summary(record: Fido2CredentialRecord): PublicFido2Summary {
  return {
    credentialId: record.credentialId,
    rpId: record.rpId,
    rpName: record.rpName,
    userName: record.userName,
    userDisplayName: record.userDisplayName,
    discoverable: record.discoverable,
    counter: record.counter,
    creationDate: record.creationDate,
  };
}

export async function createPasskeyCredentialRecord(input: {
  rpId: string;
  rpName?: string | null;
  origin: string;
  challenge: Uint8Array;
  userHandle?: Uint8Array | string | null;
  userName?: string | null;
  userDisplayName?: string | null;
  discoverable?: boolean;
  fmt?: 'none' | 'packed';
  userVerified?: boolean;
  now?: Date;
}): Promise<{
  record: Fido2CredentialRecord;
  attestationObject: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJson: Uint8Array;
  cosePublicKey: Uint8Array;
  publicKeyJwk: JsonWebKey;
}> {
  const { pkcs8Base64Url, cosePublicKey, publicKeyJwk } = await generateEs256KeyPair();
  const rawCredId = randomBytes(16);
  const credentialId = bytesToBase64Url(rawCredId);
  const flags =
    WEBAUTHN_FLAG_UP |
    WEBAUTHN_FLAG_BE |
    WEBAUTHN_FLAG_BS |
    WEBAUTHN_FLAG_AT |
    (input.userVerified === false ? 0 : WEBAUTHN_FLAG_UV);
  const authenticatorData = await buildAuthenticatorData({
    rpId: input.rpId,
    flags,
    signCount: 0,
    aaguid: ZERO_AAGUID,
    credentialId: rawCredId,
    cosePublicKey,
  });
  const clientDataJson = buildClientDataJson({
    type: 'webauthn.create',
    challenge: input.challenge,
    origin: input.origin,
  });
  const attestationObject = await buildAttestationObject({
    authData: authenticatorData,
    clientDataJson,
    fmt: input.fmt ?? 'none',
    pkcs8Base64Url: input.fmt === 'packed' ? pkcs8Base64Url : undefined,
  });

  const userHandle =
    input.userHandle instanceof Uint8Array
      ? bytesToBase64Url(input.userHandle)
      : typeof input.userHandle === 'string'
        ? input.userHandle
        : null;

  const record = serializeFido2Credential({
    credentialId,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: pkcs8Base64Url,
    rpId: input.rpId,
    userHandle,
    userName: input.userName ?? null,
    counter: '0',
    rpName: input.rpName ?? null,
    userDisplayName: input.userDisplayName ?? null,
    discoverable: input.discoverable === false ? 'false' : 'true',
    creationDate: (input.now ?? new Date()).toISOString(),
  });

  return {
    record,
    attestationObject,
    authenticatorData,
    clientDataJson,
    cosePublicKey,
    publicKeyJwk,
  };
}

export async function createPasskeyAssertion(input: {
  record: Fido2CredentialRecord;
  rpId: string;
  origin: string;
  challenge: Uint8Array;
  userVerified?: boolean;
}): Promise<{
  credentialId: string;
  authenticatorData: Uint8Array;
  clientDataJson: Uint8Array;
  signature: Uint8Array;
  userHandle: string | null;
  nextCounter: string;
}> {
  const checked = serializeFido2Credential(input.record);
  if (checked.rpId !== input.rpId.toLowerCase()) {
    throw new Fido2RecordError('rp_id_mismatch');
  }
  const prevCount = Number.parseInt(checked.counter, 10);
  const nextCount = Number.isSafeInteger(prevCount) ? prevCount + 1 : 1;
  const flags =
    WEBAUTHN_FLAG_UP |
    WEBAUTHN_FLAG_BE |
    WEBAUTHN_FLAG_BS |
    (input.userVerified === false ? 0 : WEBAUTHN_FLAG_UV);
  const authenticatorData = await buildAuthenticatorData({
    rpId: checked.rpId,
    flags,
    signCount: nextCount,
  });
  const clientDataJson = buildClientDataJson({
    type: 'webauthn.get',
    challenge: input.challenge,
    origin: input.origin,
  });
  const clientDataHash = await sha256(clientDataJson);
  const signature = await signWithPkcs8Es256(
    checked.keyValue,
    concatBytes(authenticatorData, clientDataHash),
  );
  return {
    credentialId: checked.credentialId,
    authenticatorData,
    clientDataJson,
    signature,
    userHandle: checked.userHandle,
    nextCounter: String(nextCount),
  };
}
