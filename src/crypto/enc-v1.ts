import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  concatBytes,
  constantTimeEqual,
  randomBytes,
  toArrayBuffer,
} from './bytes.js';

export interface ParsedEncString {
  type: number;
  iv?: Uint8Array;
  ct?: Uint8Array;
  mac?: Uint8Array;
  raw?: Uint8Array;
}

export function parseEncString(enc: string): ParsedEncString {
  const dot = enc.indexOf('.');
  if (dot <= 0) throw new Error('Malformed encrypted string');
  const type = Number(enc.slice(0, dot));
  const body = enc.slice(dot + 1);
  if (!Number.isInteger(type) || !body) throw new Error('Malformed encrypted string');

  if (type === 2) {
    const parts = body.split('|');
    if (parts.length !== 3) throw new Error('Malformed EncType 2 string');
    const iv = base64ToBytes(parts[0]!);
    const ct = base64ToBytes(parts[1]!);
    const mac = base64ToBytes(parts[2]!);
    if (iv.length !== 16 || mac.length !== 32 || ct.length === 0) {
      throw new Error('Invalid EncType 2 component lengths');
    }
    return { type, iv, ct, mac };
  }

  if (type === 7) {
    return { type, raw: base64ToBytes(body) };
  }

  throw new Error(`Unsupported encryption type: ${type}`);
}

export async function encryptV1(
  plaintext: Uint8Array,
  key64: Uint8Array,
  ivOverride?: Uint8Array,
): Promise<string> {
  if (key64.length !== 64) throw new Error('V1 symmetric key must be 64 bytes');
  const encKeyBytes = key64.subarray(0, 32);
  const macKeyBytes = key64.subarray(32, 64);
  const iv = ivOverride ?? randomBytes(16);
  if (iv.length !== 16) throw new Error('AES-CBC IV must be 16 bytes');

  const aesKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(encKeyBytes),
    'AES-CBC',
    false,
    ['encrypt'],
  );
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-CBC', iv: toArrayBuffer(iv) },
      aesKey,
      toArrayBuffer(plaintext),
    ),
  );

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(macKeyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign('HMAC', hmacKey, toArrayBuffer(concatBytes(iv, ct))),
  );

  return `2.${bytesToBase64(iv)}|${bytesToBase64(ct)}|${bytesToBase64(mac)}`;
}

export async function decryptV1(enc: string, key64: Uint8Array): Promise<Uint8Array> {
  if (key64.length !== 64) throw new Error('V1 symmetric key must be 64 bytes');
  const parsed = parseEncString(enc);
  if (parsed.type !== 2 || !parsed.iv || !parsed.ct || !parsed.mac) {
    throw new Error(`Unsupported encryption type for V1 decrypt: ${parsed.type}`);
  }

  const encKeyBytes = key64.subarray(0, 32);
  const macKeyBytes = key64.subarray(32, 64);

  // Verify HMAC-SHA256 integrity BEFORE decrypting (encrypt-then-MAC).
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(macKeyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const expectedMac = new Uint8Array(
    await crypto.subtle.sign(
      'HMAC',
      hmacKey,
      toArrayBuffer(concatBytes(parsed.iv, parsed.ct)),
    ),
  );
  if (!constantTimeEqual(expectedMac, parsed.mac)) {
    throw new Error('MAC integrity check failed');
  }

  const aesKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(encKeyBytes),
    'AES-CBC',
    false,
    ['decrypt'],
  );
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-CBC', iv: toArrayBuffer(parsed.iv) },
    aesKey,
    toArrayBuffer(parsed.ct),
  );
  return new Uint8Array(plain);
}

export async function decryptV1String(enc: string, key64: Uint8Array): Promise<string> {
  return bytesToUtf8(await decryptV1(enc, key64));
}
