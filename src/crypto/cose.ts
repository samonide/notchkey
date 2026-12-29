// CBOR (RFC 8949) and COSE_Encrypt0 (RFC 9052) for Bitwarden V2 encryption,
// using browser WebCrypto (XAES-256-GCM and A256GCM).
// Adapted from BW Lite (https://github.com/yowmamasita/bw-lite), MIT License.

import {
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  constantTimeEqual,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './bytes.js';

export type CborValue =
  | null
  | boolean
  | number
  | string
  | Uint8Array
  | CborValue[]
  | Map<CborValue, CborValue>;

const A256GCM = 3;
const XAES_256_GCM = -70010; // https://c2sp.org/XAES-256-GCM

const CT_TEXT = 'application/x.bitwarden.utf8-padded';
const CT_V1_KEY = 'application/x.bitwarden.legacy-key';
const CT_V2_KEY = 101;
const CT_SEALED = 'application/x.bitwarden.cbor-padded';

const HDR_OBJECT = -80002;
const HDR_CONTENT = -80001;

const MAX_CBOR_DEPTH = 32;
const MAX_CBOR_ITEMS = 10_000;
const MAX_CBOR_BYTES = 2 * 1024 * 1024;

export function cborDecode(bytes: Uint8Array): CborValue {
  if (bytes.length > MAX_CBOR_BYTES) {
    throw new Error('CBOR size limit exceeded');
  }
  let at = 0;
  let itemCount = 0;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const take = (n: number): Uint8Array => {
    if (n < 0 || n > MAX_CBOR_BYTES || at + n > bytes.length) throw new Error('CBOR ends early');
    const slice = bytes.slice(at, at + n);
    at += n;
    return slice;
  };

  const readItem = (depth: number): CborValue => {
    if (depth > MAX_CBOR_DEPTH) throw new Error('CBOR nesting depth exceeded');
    if (++itemCount > MAX_CBOR_ITEMS) throw new Error('CBOR item count exceeded');

    const first = take(1)[0]!;
    const major = first >> 5;
    const short = first & 31;

    if (major === 7) {
      if (short === 20) return false;
      if (short === 21) return true;
      if (short === 22) return null;
      throw new Error('Unsupported CBOR simple value');
    }

    let n = short;
    if (short > 23) {
      if (short > 27) throw new Error('Unsupported CBOR length');
      const size = 1 << (short - 24);
      const start = at;
      take(size);
      if (size === 8) {
        const big = view.getBigUint64(start);
        if (big < 0x100000000n || big > BigInt(Number.MAX_SAFE_INTEGER)) {
          throw new Error('Unsafe CBOR integer precision');
        }
        n = Number(big);
      } else {
        n =
          size === 1
            ? view.getUint8(start)
            : size === 2
              ? view.getUint16(start)
              : view.getUint32(start);
        const minForSize = [24, 2 ** 8, 2 ** 16][short - 24]!;
        if (n < minForSize) throw new Error('Non-minimal CBOR integer');
      }
    }

    if (major === 0) return n;
    if (major === 1) {
      if (n > Number.MAX_SAFE_INTEGER - 1) throw new Error('Unsafe CBOR integer precision');
      return -1 - n;
    }
    if (major === 2) return take(n);
    if (major === 3) return bytesToUtf8(take(n));
    if (major === 4) {
      if (n > bytes.length - at || n > MAX_CBOR_ITEMS) throw new Error('CBOR array exceeds input');
      const arr: CborValue[] = [];
      for (let i = 0; i < n; i++) arr.push(readItem(depth + 1));
      return arr;
    }
    if (major === 5) {
      if (n > bytes.length - at || n > MAX_CBOR_ITEMS) throw new Error('CBOR map exceeds input');
      const map = new Map<CborValue, CborValue>();
      for (let i = 0; i < n; i++) {
        const key = readItem(depth + 1);
        if (map.has(key)) throw new Error('Duplicate CBOR map key');
        map.set(key, readItem(depth + 1));
      }
      return map;
    }
    throw new Error('Unsupported CBOR major type');
  };

  const out = readItem(0);
  if (at !== bytes.length) throw new Error('CBOR has trailing bytes');
  return out;
}

export function cborEncode(v: CborValue): Uint8Array {
  const head = (major: number, n: number): Uint8Array => {
    if (n < 24) return Uint8Array.of((major << 5) | n);
    const size = n < 2 ** 8 ? 1 : n < 2 ** 16 ? 2 : n < 2 ** 32 ? 4 : 8;
    const out = new Uint8Array(1 + size);
    const view = new DataView(out.buffer);
    out[0] = (major << 5) | (24 + Math.log2(size));
    if (size === 1) view.setUint8(1, n);
    else if (size === 2) view.setUint16(1, n);
    else if (size === 4) view.setUint32(1, n);
    else view.setBigUint64(1, BigInt(n));
    return out;
  };

  if (v === null || v === undefined) return Uint8Array.of(0xf6);
  if (typeof v === 'boolean') return Uint8Array.of(v ? 0xf5 : 0xf4);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('Unsupported CBOR number');
    return v < 0 ? head(1, -1 - v) : head(0, v);
  }
  if (typeof v === 'string') {
    const b = utf8ToBytes(v);
    return concatBytes(head(3, b.length), b);
  }
  if (v instanceof Uint8Array) {
    return concatBytes(head(2, v.length), v);
  }
  if (Array.isArray(v)) {
    return concatBytes(head(4, v.length), ...v.map(cborEncode));
  }
  if (v instanceof Map) {
    const parts: Uint8Array[] = [head(5, v.size)];
    for (const [k, x] of v) {
      parts.push(cborEncode(k), cborEncode(x));
    }
    return concatBytes(...parts);
  }
  throw new Error('Unsupported CBOR value');
}

function padBytes(b: Uint8Array, minLen: number): Uint8Array {
  const n = Math.max(minLen - b.length, 1);
  if (n > 255) throw new Error('Padding exceeds single-byte length');
  return concatBytes(b, new Uint8Array(n).fill(n));
}

function unpadBytes(b: Uint8Array): Uint8Array {
  if (b.length === 0) throw new Error('Bad padding');
  const n = b[b.length - 1]!;
  if (n === 0 || n > b.length) throw new Error('Bad padding');
  for (let i = b.length - n; i < b.length; i++) {
    if (b[i] !== n) throw new Error('Bad padding');
  }
  return b.slice(0, b.length - n);
}

export interface ParsedV2Key {
  alg: number;
  kid: Uint8Array;
  k: Uint8Array;
  ops: number[];
}

const keyCache = new WeakMap<Uint8Array, ParsedV2Key>();

export function parseV2Key(key: Uint8Array): ParsedV2Key {
  const cached = keyCache.get(key);
  if (cached) return cached;

  const decoded = cborDecode(unpadBytes(key));
  if (!(decoded instanceof Map)) throw new Error('Not a V2 COSE key');
  const kty = decoded.get(1);
  const k = decoded.get(-1);
  const kid = decoded.get(2);
  const alg = decoded.get(3);
  const ops = decoded.get(4);

  if (
    kty !== 4 ||
    !(k instanceof Uint8Array) ||
    k.length !== 32 ||
    !(kid instanceof Uint8Array) ||
    kid.length !== 16 ||
    typeof alg !== 'number'
  ) {
    throw new Error('Not a V2 COSE key');
  }

  const parsed: ParsedV2Key = {
    alg,
    kid,
    k,
    ops: Array.isArray(ops) ? (ops as number[]) : [],
  };
  keyCache.set(key, parsed);
  return parsed;
}

export function isV2Key(key: Uint8Array): boolean {
  try {
    return parseV2Key(key).alg === XAES_256_GCM;
  } catch {
    return false;
  }
}

export function v2KeyId(key: Uint8Array): string {
  return bytesToHex(parseV2Key(key).kid);
}

// XAES-256-GCM key & IV derivation (https://c2sp.org/XAES-256-GCM) via WebCrypto AES-CBC
export async function xaesDerive(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  usage: 'encrypt' | 'decrypt',
): Promise<[CryptoKey, Uint8Array]> {
  if (keyBytes.length !== 32 || nonce.length !== 24) {
    throw new Error('Invalid XAES-256-GCM key or nonce length');
  }
  const aes = await crypto.subtle.importKey('raw', toArrayBuffer(keyBytes), 'AES-CBC', false, [
    'encrypt',
  ]);
  const zeroIv = new Uint8Array(16);
  const block = async (b: Uint8Array): Promise<Uint8Array> =>
    new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-CBC', iv: toArrayBuffer(zeroIv) },
        aes,
        toArrayBuffer(b),
      ),
    ).slice(0, 16);

  const l = await block(new Uint8Array(16));
  const k1 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    k1[i] = ((l[i]! << 1) | ((l[i + 1] ?? 0) >> 7)) & 0xff;
  }
  if ((l[0]! >> 7) !== 0) k1[15] = (k1[15]! ^ 0x87) & 0xff;

  const deriveHalf = (counter: number): Promise<Uint8Array> => {
    const m = concatBytes(Uint8Array.of(0, counter, 0x58, 0), nonce.subarray(0, 12));
    const xored = new Uint8Array(16);
    for (let i = 0; i < 16; i++) xored[i] = m[i]! ^ k1[i]!;
    return block(xored);
  };

  const [h1, h2] = await Promise.all([deriveHalf(1), deriveHalf(2)]);
  const subKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(concatBytes(h1, h2)),
    'AES-GCM',
    false,
    [usage],
  );
  return [subKey, nonce.slice(12)];
}

async function deriveGcmKey(
  parsed: ParsedV2Key,
  nonce: unknown,
  usage: 'encrypt' | 'decrypt',
): Promise<[CryptoKey, Uint8Array]> {
  if (!(nonce instanceof Uint8Array)) throw new Error('Missing COSE nonce');
  if (parsed.alg === XAES_256_GCM && nonce.length === 24) {
    return xaesDerive(parsed.k, nonce, usage);
  }
  if (parsed.alg === A256GCM && nonce.length === 12) {
    const key = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(parsed.k),
      'AES-GCM',
      false,
      [usage],
    );
    return [key, nonce];
  }
  throw new Error(`Unsupported V2 algorithm or nonce length: ${parsed.alg}`);
}

function coseEncrypt0Aad(protectedHeader: Uint8Array): Uint8Array {
  return cborEncode(['Encrypt0', protectedHeader, new Uint8Array()]);
}

async function openCose(
  bytes: Uint8Array,
  key: Uint8Array,
): Promise<{ header: Map<CborValue, CborValue>; unprotected: Map<CborValue, CborValue>; plain: Uint8Array }> {
  const decoded = cborDecode(bytes);
  if (!Array.isArray(decoded) || decoded.length !== 3) {
    throw new Error('Malformed COSE_Encrypt0');
  }
  const [rawHeader, unprotected, ciphertext] = decoded;
  if (
    !(rawHeader instanceof Uint8Array) ||
    !(unprotected instanceof Map) ||
    !(ciphertext instanceof Uint8Array)
  ) {
    throw new Error('Malformed COSE_Encrypt0 fields');
  }

  const parsedKey = parseV2Key(key);
  if (parsedKey.ops.length > 0 && !parsedKey.ops.includes(4)) {
    throw new Error('COSE key_ops does not permit decrypt');
  }
  const header = cborDecode(rawHeader);
  if (!(header instanceof Map)) throw new Error('Malformed COSE protected header');

  const hdrAlg = header.get(1);
  const hdrKid = header.get(4);
  if (
    hdrAlg !== parsedKey.alg ||
    !(hdrKid instanceof Uint8Array) ||
    !constantTimeEqual(hdrKid, parsedKey.kid)
  ) {
    throw new Error('COSE object encrypted with a different key');
  }

  const [aesKey, iv] = await deriveGcmKey(parsedKey, unprotected.get(5), 'decrypt');
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(coseEncrypt0Aad(rawHeader)),
      },
      aesKey,
      toArrayBuffer(ciphertext),
    ),
  );
  return { header, unprotected, plain };
}

async function sealCose(
  plain: Uint8Array,
  key: Uint8Array,
  contentType: CborValue,
  extraHeaders: [number, CborValue][] = [],
): Promise<Uint8Array> {
  const parsedKey = parseV2Key(key);
  if (parsedKey.ops.length > 0 && !parsedKey.ops.includes(3)) {
    throw new Error('COSE key_ops does not permit encrypt');
  }
  const hdrMap = new Map<CborValue, CborValue>([
    [1, parsedKey.alg],
    [3, contentType],
    [4, parsedKey.kid],
    ...extraHeaders,
  ]);
  const rawHeader = cborEncode(hdrMap);
  const nonce = randomBytes(parsedKey.alg === XAES_256_GCM ? 24 : 12);
  const [aesKey, iv] = await deriveGcmKey(parsedKey, nonce, 'encrypt');
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(coseEncrypt0Aad(rawHeader)),
      },
      aesKey,
      toArrayBuffer(plain),
    ),
  );
  return cborEncode([rawHeader, new Map<CborValue, CborValue>([[5, nonce]]), ct]);
}

export async function decryptV2(bytes: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const { header, plain } = await openCose(bytes, key);
  const contentType = header.get(3);
  if (header.has(HDR_OBJECT) || contentType === CT_SEALED) {
    throw new Error('Not a plain V2 encrypted value');
  }
  if (contentType === CT_TEXT) return unpadBytes(plain);
  if (contentType === CT_V2_KEY) return padBytes(plain, 65);
  return plain;
}

/** Opens a wrapped COSE key. The caller overwrites the returned bytes after use. */
export async function openV2CoseKey(bytes: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const { header, plain } = await openCose(bytes, key);
  if (header.has(HDR_OBJECT) || header.get(3) !== CT_V2_KEY) {
    plain.fill(0);
    throw new Error('Expected COSE key content type');
  }
  return plain;
}

export async function decryptV2LegacyKey(bytes: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const { header, plain } = await openCose(bytes, key);
  if (header.has(HDR_OBJECT) || header.get(3) !== CT_V1_KEY) {
    throw new Error('Expected legacy-key content type');
  }
  if (plain.length !== 64) {
    throw new Error('Expected 64-byte legacy cipher key');
  }
  return plain;
}

export async function encryptV2Text(text: string, key: Uint8Array): Promise<Uint8Array> {
  const b = utf8ToBytes(text);
  const padded = padBytes(b, 32 * (1 + Math.floor(b.length / 32)));
  return sealCose(padded, key, CT_TEXT);
}

export async function wrapV1KeyWithV2(v1Key: Uint8Array, v2Key: Uint8Array): Promise<Uint8Array> {
  return sealCose(v1Key, v2Key, CT_V1_KEY);
}

/** An item with parts we would lose when sealing it again. */
export class UnknownPartsError extends Error {}

/** `forEdit` also refuses anything that `sealV2Item` would not write back the same. */
export async function openV2Item(
  bytes: Uint8Array,
  cek: Uint8Array,
  forEdit = false,
): Promise<Map<CborValue, CborValue>> {
  const { header, unprotected, plain } = await openCose(bytes, cek);
  if (
    header.get(HDR_OBJECT) !== 2 ||
    header.get(HDR_CONTENT) !== 1 ||
    header.get(3) !== CT_SEALED
  ) {
    throw new Error('Not a sealed V2 vault item');
  }
  const raw = unpadBytes(plain);
  const item = cborDecode(raw);
  if (!(item instanceof Map)) {
    throw new Error('Unsupported V2 vault item version');
  }
  if (item.get('version') !== '1') {
    if (forEdit) throw new UnknownPartsError('Unsupported V2 vault item version');
    throw new Error('Unsupported V2 vault item version');
  }
  // The five headers and the nonce are what we write ourselves, and so are `version` and `content`.
  if (forEdit && (header.size !== 5 || unprotected.size !== 1 || item.size !== 2)) {
    throw new UnknownPartsError('More in this item than we know');
  }
  if (forEdit && !constantTimeEqual(cborEncode(item), raw)) {
    throw new UnknownPartsError('This item can not be written back the same');
  }
  const content = item.get('content');
  if (!(content instanceof Map)) throw new Error('Malformed V2 vault item content');
  return content;
}

export async function sealV2Item(
  content: Map<CborValue, CborValue>,
): Promise<{ envelope: Uint8Array; key: Uint8Array }> {
  const kid = randomBytes(16);
  const k = randomBytes(32);
  const makeKey = (ops: number[]) =>
    padBytes(
      cborEncode(
        new Map<CborValue, CborValue>([
          [1, 4],
          [2, kid],
          [3, A256GCM],
          [4, ops],
          [-1, k],
        ]),
      ),
      65,
    );
  const payload = padBytes(
    cborEncode(
      new Map<CborValue, CborValue>([
        ['version', '1'],
        ['content', content],
      ]),
    ),
    64,
  );
  const envelope = await sealCose(payload, makeKey([3]), CT_SEALED, [
    [HDR_OBJECT, 2],
    [HDR_CONTENT, 1],
  ]);
  return { envelope, key: makeKey([4]) };
}
