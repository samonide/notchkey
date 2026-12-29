// Purpose-bound AES-256-GCM encryption for the refresh token stored on disk (R3).
// Derives a dedicated subkey via HKDF-SHA256 from the vault user key and binds
// ciphertext to (purpose, serverUrl, email, deviceId) via AEAD additionalData.

import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './bytes.js';
import type { UnwrappedUserKey } from './vault.js';

const PURPOSE = 'notchkey:refresh-token:v1';

export interface TokenBinding {
  serverUrl: string;
  email: string;
  deviceId: string;
}

function buildAad(purpose: string, binding: TokenBinding): Uint8Array {
  return utf8ToBytes(
    `${purpose}|${binding.serverUrl}|${binding.email.trim().toLowerCase()}|${binding.deviceId}`,
  );
}

async function deriveTokenKey(
  purpose: string,
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(userKey.rawKey),
    'HKDF',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(utf8ToBytes(binding.deviceId)),
      info: toArrayBuffer(utf8ToBytes(purpose)),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export const encryptRefreshToken = (refreshToken: string, userKey: UnwrappedUserKey, binding: TokenBinding) =>
  sealForDevice(PURPOSE, refreshToken, userKey, binding);

export const decryptRefreshToken = (encrypted: string, userKey: UnwrappedUserKey, binding: TokenBinding) =>
  openForDevice(PURPOSE, encrypted, userKey, binding);

/** Encrypts text that stays on this device, with a key of its own per purpose. */
export async function sealForDevice(
  purpose: string,
  text: string,
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
): Promise<string> {
  const key = await deriveTokenKey(purpose, userKey, binding, 'encrypt');
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(buildAad(purpose, binding)) },
      key,
      toArrayBuffer(utf8ToBytes(text)),
    ),
  );
  return `v1.${bytesToBase64(iv)}.${bytesToBase64(ct)}`;
}

export async function openForDevice(
  purpose: string,
  encrypted: string,
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
): Promise<string> {
  const parts = encrypted.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    throw new Error('Malformed encrypted value');
  }
  const iv = base64ToBytes(parts[1]!);
  const ct = base64ToBytes(parts[2]!);
  if (iv.length !== 12 || ct.length < 16) {
    throw new Error('Invalid encrypted value lengths');
  }
  const key = await deriveTokenKey(purpose, userKey, binding, 'decrypt');
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(buildAad(purpose, binding)) },
    key,
    toArrayBuffer(ct),
  );
  return bytesToUtf8(new Uint8Array(plain));
}
