import { argon2id } from '@noble/hashes/argon2.js';
import type { KdfParams } from '../types/vault.js';
import { bytesToBase64, concatBytes, toArrayBuffer, utf8ToBytes } from './bytes.js';

function normalizeSalt(email: string): Uint8Array {
  return utf8ToBytes(email.trim().toLowerCase());
}

export async function deriveMasterKey(
  password: string,
  email: string,
  params: KdfParams,
): Promise<Uint8Array> {
  const saltBytes = normalizeSalt(email);
  const passBytes = utf8ToBytes(password);

  if (params.kdf === 0) {
    if (!Number.isInteger(params.iterations) || params.iterations < 1) {
      throw new Error('Invalid PBKDF2 iteration count');
    }
    const baseKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(passBytes),
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: toArrayBuffer(saltBytes),
        iterations: params.iterations,
        hash: 'SHA-256',
      },
      baseKey,
      256,
    );
    return new Uint8Array(bits);
  }

  if (params.kdf === 1) {
    if (
      !Number.isInteger(params.iterations) ||
      params.iterations < 1 ||
      !Number.isInteger(params.memory) ||
      params.memory < 1 ||
      !Number.isInteger(params.parallelism) ||
      params.parallelism < 1
    ) {
      throw new Error('Invalid Argon2id parameters');
    }
    // Bitwarden Argon2id uses SHA-256(lowercase(trimmed(email))) as the 32-byte salt
    // and memory in MiB (argon2id m parameter is in KiB).
    const saltHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', toArrayBuffer(saltBytes)),
    );
    return argon2id(passBytes, saltHash, {
      t: params.iterations,
      m: params.memory * 1024,
      p: params.parallelism,
      dkLen: 32,
    });
  }

  throw new Error('Unsupported KDF type');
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
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(masterKey),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(utf8ToBytes(masterPassword)),
      iterations: 1,
      hash: 'SHA-256',
    },
    baseKey,
    256,
  );
  return bytesToBase64(new Uint8Array(bits));
}
