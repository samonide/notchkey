import { argon2id } from '@noble/hashes/argon2.js';
import type { KdfParams } from '../types/vault.js';
import { bytesToBase64, concatBytes, toArrayBuffer, utf8ToBytes } from './bytes.js';

// Bounds matching Bitwarden's documented KDF limits
export const PBKDF2_MIN_ITERATIONS = 5_000;
export const PBKDF2_MAX_ITERATIONS = 2_000_000;
export const ARGON2_MIN_ITERATIONS = 1;
export const ARGON2_MAX_ITERATIONS = 20;
export const ARGON2_MIN_MEMORY_MIB = 15;
export const ARGON2_MAX_MEMORY_MIB = 1024;
export const ARGON2_MIN_PARALLELISM = 1;
export const ARGON2_MAX_PARALLELISM = 16;

// Recommended floors for first-time setup (weaker settings pause for confirmation).
export const PBKDF2_RECOMMENDED_ITERATIONS = 600_000;
export const ARGON2_RECOMMENDED_ITERATIONS = 3;
export const ARGON2_RECOMMENDED_MEMORY_MIB = 64;
export const ARGON2_RECOMMENDED_PARALLELISM = 4;

function requireSafeInt(val: unknown, label: string): number {
  if (typeof val !== 'number' || !Number.isInteger(val)) {
    throw new Error(`Missing or invalid KDF parameter: ${label}`);
  }
  return val;
}

export function validateKdfParams(raw: Record<string, unknown>): KdfParams {
  const kdf = requireSafeInt(raw.kdf, 'kdf');
  if (kdf === 0) {
    const iterations = requireSafeInt(raw.iterations, 'iterations');
    if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
      throw new Error(
        `PBKDF2 iterations must be between ${PBKDF2_MIN_ITERATIONS} and ${PBKDF2_MAX_ITERATIONS}`,
      );
    }
    return { kdf: 0, iterations };
  }
  if (kdf === 1) {
    const iterations = requireSafeInt(raw.iterations, 'iterations');
    const memory = requireSafeInt(raw.memory, 'memory');
    const parallelism = requireSafeInt(raw.parallelism, 'parallelism');
    if (iterations < ARGON2_MIN_ITERATIONS || iterations > ARGON2_MAX_ITERATIONS) {
      throw new Error(
        `Argon2id iterations must be between ${ARGON2_MIN_ITERATIONS} and ${ARGON2_MAX_ITERATIONS}`,
      );
    }
    if (memory < ARGON2_MIN_MEMORY_MIB || memory > ARGON2_MAX_MEMORY_MIB) {
      throw new Error(
        `Argon2id memory must be between ${ARGON2_MIN_MEMORY_MIB} and ${ARGON2_MAX_MEMORY_MIB} MiB`,
      );
    }
    if (parallelism < ARGON2_MIN_PARALLELISM || parallelism > ARGON2_MAX_PARALLELISM) {
      throw new Error(
        `Argon2id parallelism must be between ${ARGON2_MIN_PARALLELISM} and ${ARGON2_MAX_PARALLELISM}`,
      );
    }
    return { kdf: 1, iterations, memory, parallelism };
  }
  throw new Error(`Unsupported KDF type: ${kdf}`);
}

export function assertKdfNotWeakened(saved: KdfParams, incoming: KdfParams): void {
  if (saved.kdf === 1 && incoming.kdf === 0) {
    throw new Error(
      'Server requested weaker KDF settings (PBKDF2 instead of Argon2id). Sign-in stopped.',
    );
  }
  if (saved.kdf === 0 && incoming.kdf === 0 && incoming.iterations < saved.iterations) {
    throw new Error(
      'Server requested fewer PBKDF2 iterations than saved for this account. Sign-in stopped.',
    );
  }
  if (
    saved.kdf === 1 &&
    incoming.kdf === 1 &&
    (incoming.iterations < saved.iterations ||
      incoming.memory < saved.memory ||
      incoming.parallelism < saved.parallelism)
  ) {
    throw new Error(
      'Server requested weaker Argon2id settings than saved for this account. Sign-in stopped.',
    );
  }
}

export function isWeakKdf(params: KdfParams): boolean {
  if (params.kdf === 0) {
    return params.iterations < PBKDF2_RECOMMENDED_ITERATIONS;
  }
  return (
    params.iterations < ARGON2_RECOMMENDED_ITERATIONS ||
    params.memory < ARGON2_RECOMMENDED_MEMORY_MIB
  );
}

export function kdfParamsEqual(a: KdfParams, b: KdfParams): boolean {
  if (a.kdf !== b.kdf) return false;
  if (a.kdf === 0 && b.kdf === 0) {
    return a.iterations === b.iterations;
  }
  if (a.kdf === 1 && b.kdf === 1) {
    return (
      a.iterations === b.iterations &&
      a.memory === b.memory &&
      a.parallelism === b.parallelism
    );
  }
  return false;
}

function normalizeSalt(email: string): Uint8Array {
  return utf8ToBytes(email.trim().toLowerCase());
}

export async function pbkdf2Sha256Raw(
  passwordBytes: Uint8Array,
  saltBytes: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw new Error('Invalid PBKDF2 iteration count');
  }
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(passwordBytes),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(saltBytes),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

export async function deriveMasterKey(
  password: string,
  email: string,
  params: KdfParams,
): Promise<Uint8Array> {
  const valid = validateKdfParams(params as unknown as Record<string, unknown>);
  const saltBytes = normalizeSalt(email);
  const passBytes = utf8ToBytes(password);

  if (valid.kdf === 0) {
    return pbkdf2Sha256Raw(passBytes, saltBytes, valid.iterations);
  }

  // Bitwarden Argon2id uses SHA-256(lowercase(trimmed(email))) as the 32-byte salt
  // and memory in MiB (argon2id m parameter is in KiB).
  const saltHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', toArrayBuffer(saltBytes)),
  );
  return argon2id(passBytes, saltHash, {
    t: valid.iterations,
    m: valid.memory * 1024,
    p: valid.parallelism,
    dkLen: 32,
  });
}

async function hkdfExpandSha256(prk: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  // Single-block HKDF-Expand (RFC 5869, L=32): HMAC-SHA256(PRK, info || 0x01)
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(prk),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const input = concatBytes(info, new Uint8Array([1]));
  const out = await crypto.subtle.sign('HMAC', hmacKey, toArrayBuffer(input));
  return new Uint8Array(out);
}

export async function stretchMasterKey(masterKey: Uint8Array): Promise<Uint8Array> {
  if (masterKey.length !== 32) {
    throw new Error('Master key must be 32 bytes');
  }
  const [encKey, macKey] = await Promise.all([
    hkdfExpandSha256(masterKey, utf8ToBytes('enc')),
    hkdfExpandSha256(masterKey, utf8ToBytes('mac')),
  ]);
  return concatBytes(encKey, macKey);
}

export async function hashMasterPassword(
  masterKey: Uint8Array,
  masterPassword: string,
): Promise<string> {
  const derived = await pbkdf2Sha256Raw(masterKey, utf8ToBytes(masterPassword), 1);
  return bytesToBase64(derived);
}
