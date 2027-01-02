import {
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './bytes.js';
import { pbkdf2Sha256Raw } from './kdf.js';
import type { UnwrappedUserKey } from './vault.js';

export const PIN_WRAP_VERSION = 1 as const;
export const PIN_KDF = 'pbkdf2-sha256' as const;
export const PIN_PBKDF2_ITERATIONS = 600_000 as const;
export const PIN_SALT_BYTES = 16;
export const PIN_IV_BYTES = 12;
export const PIN_GCM_TAG_BYTES = 16;
export const PIN_ACCOUNT_BIND_BYTES = 32;
export const PIN_MIN_LENGTH = 5;
export const PIN_MAX_LENGTH = 64;
export const PIN_MAX_FAILS = 5;
export const PIN_MAX_STORED_FAIL_COUNT = PIN_MAX_FAILS - 1;

const PIN_WRAP_AAD_PREFIX = 'notchkey:pin-wrap:v1';
const CANONICAL_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PIN_RECORD_KEYS = new Set([
  'v',
  'kdf',
  'iterations',
  'salt',
  'iv',
  'ct',
  'keyVersion',
  'accountBind',
  'createdAt',
  'failCount',
  'lockMode',
]);

export type PinLockMode = 'session' | 'persistent';

export interface PinWrapRecord {
  v: 1;
  kdf: 'pbkdf2-sha256';
  iterations: 600_000;
  salt: string;
  iv: string;
  ct: string;
  keyVersion: 1 | 2;
  accountBind: string;
  createdAt: number;
  failCount: number;
  lockMode: PinLockMode;
}

export interface PinAccountBindingInput {
  serverUrl: string;
  email: string;
  deviceId: string;
  wrappedUserKey: string;
}

export type PinValidationResult =
  | { ok: true; pin: string }
  | { ok: false; code: 'pin_invalid' | 'pin_too_short' | 'pin_too_long' | 'pin_whitespace' };

export type PinWrapErrorCode =
  | 'pin_invalid'
  | 'pin_too_short'
  | 'pin_too_long'
  | 'pin_whitespace'
  | 'pin_record_invalid'
  | 'pin_binding_mismatch'
  | 'pin_decrypt_failed'
  | 'pin_key_invalid';

export class PinWrapError extends Error {
  readonly code: PinWrapErrorCode;
  constructor(code: PinWrapErrorCode, message: string) {
    super(message);
    this.name = 'PinWrapError';
    this.code = code;
  }
}

export function zeroBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes) bytes.fill(0);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeCanonicalBase64(value: unknown, expectedLength: number): Uint8Array | null {
  if (typeof value !== 'string' || value.length === 0 || !CANONICAL_BASE64_RE.test(value)) {
    return null;
  }
  try {
    const bytes = base64ToBytes(value);
    if (bytes.length !== expectedLength) return null;
    if (bytesToBase64(bytes) !== value) return null;
    return bytes;
  } catch {
    return null;
  }
}

function expectedUserKeyLength(keyVersion: 1 | 2): number {
  return keyVersion === 1 ? 64 : 32;
}

function assertValidUserKey(userKey: UnwrappedUserKey): void {
  if (userKey.version !== 1 && userKey.version !== 2) {
    throw new PinWrapError('pin_key_invalid', 'Unsupported user key version');
  }
  if (!(userKey.rawKey instanceof Uint8Array)) {
    throw new PinWrapError('pin_key_invalid', 'Invalid user key bytes');
  }
  if (userKey.rawKey.length !== expectedUserKeyLength(userKey.version)) {
    throw new PinWrapError('pin_key_invalid', 'Invalid user key length for version');
  }
}

function validateBindingInput(binding: PinAccountBindingInput): void {
  if (
    !isPlainObject(binding) ||
    typeof binding.serverUrl !== 'string' ||
    binding.serverUrl.length === 0 ||
    typeof binding.email !== 'string' ||
    binding.email.trim().length === 0 ||
    typeof binding.deviceId !== 'string' ||
    binding.deviceId.length === 0 ||
    typeof binding.wrappedUserKey !== 'string' ||
    binding.wrappedUserKey.length === 0
  ) {
    throw new PinWrapError('pin_binding_mismatch', 'Invalid PIN account binding input');
  }
}

function buildPinWrapAad(
  accountBind: string,
  keyVersion: 1 | 2,
  lockMode: PinLockMode,
): Uint8Array {
  return utf8ToBytes(`${PIN_WRAP_AAD_PREFIX}|${accountBind}|${keyVersion}|${lockMode}`);
}

export function validatePin(pin: unknown): PinValidationResult {
  if (typeof pin !== 'string') {
    return { ok: false, code: 'pin_invalid' };
  }
  if (pin.length < PIN_MIN_LENGTH) {
    return { ok: false, code: 'pin_too_short' };
  }
  if (pin.length > PIN_MAX_LENGTH) {
    return { ok: false, code: 'pin_too_long' };
  }
  if (pin.trim().length === 0) {
    return { ok: false, code: 'pin_whitespace' };
  }
  return { ok: true, pin };
}

export function isValidPinWrapRecord(value: unknown): value is PinWrapRecord {
  if (!isPlainObject(value)) return false;
  const keys = Object.keys(value);
  if (keys.length !== PIN_RECORD_KEYS.size) return false;
  for (const key of keys) {
    if (!PIN_RECORD_KEYS.has(key)) return false;
  }

  if (value.v !== PIN_WRAP_VERSION) return false;
  if (value.kdf !== PIN_KDF) return false;
  if (value.iterations !== PIN_PBKDF2_ITERATIONS) return false;
  if (value.keyVersion !== 1 && value.keyVersion !== 2) return false;
  if (value.lockMode !== 'session' && value.lockMode !== 'persistent') return false;
  if (typeof value.createdAt !== 'number' || !Number.isSafeInteger(value.createdAt) || value.createdAt < 0) {
    return false;
  }
  if (
    typeof value.failCount !== 'number' ||
    !Number.isInteger(value.failCount) ||
    value.failCount < 0 ||
    value.failCount > PIN_MAX_STORED_FAIL_COUNT
  ) {
    return false;
  }

  if (!decodeCanonicalBase64(value.salt, PIN_SALT_BYTES)) return false;
  if (!decodeCanonicalBase64(value.iv, PIN_IV_BYTES)) return false;
  if (!decodeCanonicalBase64(value.accountBind, PIN_ACCOUNT_BIND_BYTES)) return false;
  if (!decodeCanonicalBase64(value.ct, expectedUserKeyLength(value.keyVersion) + PIN_GCM_TAG_BYTES)) {
    return false;
  }

  return true;
}

export async function computePinAccountBind(binding: PinAccountBindingInput): Promise<string> {
  validateBindingInput(binding);
  const payload = utf8ToBytes(
    `${binding.serverUrl}|${binding.email.trim().toLowerCase()}|${binding.deviceId}|${binding.wrappedUserKey}`,
  );
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(payload));
  return bytesToBase64(new Uint8Array(digest));
}

export async function hashPinAccountBind(accountBind: string): Promise<string> {
  if (!decodeCanonicalBase64(accountBind, PIN_ACCOUNT_BIND_BYTES)) {
    throw new PinWrapError('pin_binding_mismatch', 'Invalid PIN account bind digest');
  }
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(utf8ToBytes(accountBind)));
  return bytesToBase64(new Uint8Array(digest));
}

export async function wrapUserKeyWithPin(params: {
  pin: string;
  userKey: UnwrappedUserKey;
  binding: PinAccountBindingInput;
  lockMode: PinLockMode;
  now?: number;
}): Promise<PinWrapRecord> {
  const checkedPin = validatePin(params.pin);
  if (!checkedPin.ok) {
    throw new PinWrapError(checkedPin.code, 'PIN does not meet validation requirements');
  }
  assertValidUserKey(params.userKey);
  if (params.lockMode !== 'session' && params.lockMode !== 'persistent') {
    throw new PinWrapError('pin_record_invalid', 'Invalid PIN lock mode');
  }
  const createdAt = params.now ?? Date.now();
  if (typeof createdAt !== 'number' || !Number.isSafeInteger(createdAt) || createdAt < 0) {
    throw new PinWrapError('pin_record_invalid', 'Invalid PIN record timestamp');
  }

  const accountBind = await computePinAccountBind(params.binding);
  const salt = randomBytes(PIN_SALT_BYTES);
  const iv = randomBytes(PIN_IV_BYTES);
  const pinBytes = utf8ToBytes(checkedPin.pin);
  let pinKeyBytes: Uint8Array | null = null;

  try {
    pinKeyBytes = await pbkdf2Sha256Raw(pinBytes, salt, PIN_PBKDF2_ITERATIONS);
    const aesKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(pinKeyBytes),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const aad = buildPinWrapAad(accountBind, params.userKey.version, params.lockMode);
    const ctBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
      },
      aesKey,
      toArrayBuffer(params.userKey.rawKey),
    );
    return {
      v: PIN_WRAP_VERSION,
      kdf: PIN_KDF,
      iterations: PIN_PBKDF2_ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(ctBuf)),
      keyVersion: params.userKey.version,
      accountBind,
      createdAt,
      failCount: 0,
      lockMode: params.lockMode,
    };
  } finally {
    zeroBytes(pinBytes);
    zeroBytes(pinKeyBytes);
    zeroBytes(salt);
    zeroBytes(iv);
  }
}

export async function unwrapUserKeyWithPin(params: {
  pin: string;
  record: PinWrapRecord;
  binding: PinAccountBindingInput;
}): Promise<UnwrappedUserKey> {
  if (!isValidPinWrapRecord(params.record)) {
    throw new PinWrapError('pin_record_invalid', 'Invalid PIN wrap record');
  }
  if (typeof params.pin !== 'string' || params.pin.length === 0 || params.pin.length > PIN_MAX_LENGTH) {
    throw new PinWrapError('pin_invalid', 'Invalid PIN length');
  }
  if (params.pin.trim().length === 0) {
    throw new PinWrapError('pin_whitespace', 'PIN cannot be whitespace only');
  }

  const expectedBind = await computePinAccountBind(params.binding);
  const actualBindBytes = decodeCanonicalBase64(params.record.accountBind, PIN_ACCOUNT_BIND_BYTES);
  const expectedBindBytes = decodeCanonicalBase64(expectedBind, PIN_ACCOUNT_BIND_BYTES);
  if (
    !actualBindBytes ||
    !expectedBindBytes ||
    !constantTimeEqual(actualBindBytes, expectedBindBytes)
  ) {
    throw new PinWrapError('pin_binding_mismatch', 'PIN account binding mismatch');
  }

  const salt = base64ToBytes(params.record.salt);
  const iv = base64ToBytes(params.record.iv);
  const ct = base64ToBytes(params.record.ct);
  const pinBytes = utf8ToBytes(params.pin);
  let pinKeyBytes: Uint8Array | null = null;
  let plainBytes: Uint8Array | null = null;

  try {
    pinKeyBytes = await pbkdf2Sha256Raw(pinBytes, salt, params.record.iterations);
    const aesKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(pinKeyBytes),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    const aad = buildPinWrapAad(expectedBind, params.record.keyVersion, params.record.lockMode);
    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
        },
        aesKey,
        toArrayBuffer(ct),
      );
    } catch {
      throw new PinWrapError('pin_decrypt_failed', 'Could not decrypt PIN wrap');
    }
    plainBytes = new Uint8Array(plainBuf);
    if (plainBytes.length !== expectedUserKeyLength(params.record.keyVersion)) {
      zeroBytes(plainBytes);
      throw new PinWrapError('pin_key_invalid', 'Unwrapped user key has invalid length');
    }
    const out = plainBytes;
    plainBytes = null;
    return { version: params.record.keyVersion, rawKey: out };
  } finally {
    zeroBytes(pinBytes);
    zeroBytes(pinKeyBytes);
    zeroBytes(plainBytes);
    zeroBytes(salt);
    zeroBytes(iv);
    zeroBytes(ct);
  }
}
