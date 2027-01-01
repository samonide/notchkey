// Production ES256 (P-256) WebAuthn crypto, COSE EC2 public key encoding, attestationObject,
// authenticatorData, and ASN.1 DER ECDSA assertion signing.
// Reuses src/crypto/cose.ts CBOR encoder and src/crypto/bytes.ts helpers.

import { base64ToBytes, bytesToBase64, concatBytes, toArrayBuffer, utf8ToBytes } from '../crypto/bytes.js';
import { cborEncode, type CborValue } from '../crypto/cose.js';

export const WEBAUTHN_ALG_ES256 = -7;
export const WEBAUTHN_FLAG_UP = 0x01;
export const WEBAUTHN_FLAG_UV = 0x04;
export const WEBAUTHN_FLAG_BE = 0x08;
export const WEBAUTHN_FLAG_BS = 0x10;
export const WEBAUTHN_FLAG_AT = 0x40;
export const ZERO_AAGUID = new Uint8Array(16);

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error('invalid_base64url');
  }
  const padLen = (4 - (input.length % 4)) % 4;
  return base64ToBytes(input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen));
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes)));
}

/** Returns true iff ES256 (COSE alg -7) is acceptable for pubKeyCredParams. */
export function supportsEs256Alg(pubKeyCredParams: unknown): boolean {
  if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) {
    return true;
  }
  return pubKeyCredParams.some(
    (entry) =>
      entry &&
      typeof entry === 'object' &&
      (entry as { type?: unknown }).type === 'public-key' &&
      (entry as { alg?: unknown }).alg === WEBAUTHN_ALG_ES256,
  );
}

/** Encodes a P-256 JWK public key as a COSE_Key EC2 map (kty:2, alg:-7, crv:1, x, y). */
export function encodeCoseEc2PublicKey(jwk: JsonWebKey): Uint8Array {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('invalid_ec2_jwk');
  }
  const x = base64UrlToBytes(jwk.x);
  const y = base64UrlToBytes(jwk.y);
  if (x.length !== 32 || y.length !== 32) {
    throw new Error('invalid_ec2_coord_length');
  }
  const coseKey = new Map<CborValue, CborValue>([
    [1, 2], // kty: EC2
    [3, WEBAUTHN_ALG_ES256], // alg: ES256
    [-1, 1], // crv: P-256
    [-2, x],
    [-3, y],
  ]);
  return cborEncode(coseKey);
}

function encodeDerInt(raw: Uint8Array): Uint8Array {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start++;
  let trimmed = raw.subarray(start);
  if ((trimmed[0]! & 0x80) !== 0) {
    trimmed = concatBytes(new Uint8Array([0]), trimmed);
  }
  return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
}

/** Converts WebCrypto 64-byte IEEE P1363 (r || s) ECDSA signature to ASN.1 DER. */
export function rawEcdsaSigToDer(raw64: Uint8Array): Uint8Array {
  if (raw64.length !== 64) throw new Error('invalid_ecdsa_sig_length');
  const r = encodeDerInt(raw64.subarray(0, 32));
  const s = encodeDerInt(raw64.subarray(32, 64));
  const body = concatBytes(r, s);
  return concatBytes(new Uint8Array([0x30, body.length]), body);
}

/** Converts ASN.1 DER ECDSA signature back to 64-byte IEEE P1363 (r || s) for WebCrypto verify. */
export function derToRawEcdsaSig(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) {
    throw new Error('invalid_der_signature');
  }
  let pos = 2;
  const readInt = (): Uint8Array => {
    if (der[pos] !== 0x02) throw new Error('invalid_der_signature');
    const len = der[pos + 1]!;
    pos += 2;
    if (len === 0 || pos + len > der.length) throw new Error('invalid_der_signature');
    let slice = der.subarray(pos, pos + len);
    pos += len;
    if (slice[0] === 0 && slice.length > 1) slice = slice.subarray(1);
    if (slice.length > 32) throw new Error('invalid_der_signature');
    const out = new Uint8Array(32);
    out.set(slice, 32 - slice.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  if (pos !== der.length) throw new Error('invalid_der_signature');
  return concatBytes(r, s);
}

export interface AuthDataInput {
  rpId: string;
  flags: number;
  signCount: number;
  aaguid?: Uint8Array;
  credentialId?: Uint8Array;
  cosePublicKey?: Uint8Array;
}

export async function buildAuthenticatorData(input: AuthDataInput): Promise<Uint8Array> {
  const rpIdHash = await sha256(utf8ToBytes(input.rpId));
  const header = new Uint8Array(37);
  header.set(rpIdHash, 0);
  header[32] = input.flags & 0xff;
  new DataView(header.buffer).setUint32(33, input.signCount >>> 0, false);

  if ((input.flags & WEBAUTHN_FLAG_AT) === 0) {
    return header;
  }
  const aaguid = input.aaguid ?? ZERO_AAGUID;
  if (aaguid.length !== 16 || !input.credentialId || !input.cosePublicKey) {
    throw new Error('missing_attested_credential_data');
  }
  if (input.credentialId.length > 0xffff) {
    throw new Error('credential_id_too_long');
  }
  const lenBytes = new Uint8Array(2);
  new DataView(lenBytes.buffer).setUint16(0, input.credentialId.length, false);
  return concatBytes(header, aaguid, lenBytes, input.credentialId, input.cosePublicKey);
}

export function buildClientDataJson(input: {
  type: 'webauthn.create' | 'webauthn.get';
  challenge: Uint8Array;
  origin: string;
}): Uint8Array {
  return utf8ToBytes(
    JSON.stringify({
      type: input.type,
      challenge: bytesToBase64Url(input.challenge),
      origin: input.origin,
      crossOrigin: false,
    }),
  );
}

export async function generateEs256KeyPair(): Promise<{
  pkcs8Base64Url: string;
  cosePublicKey: Uint8Array;
  publicKeyJwk: JsonWebKey;
}> {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const cosePublicKey = encodeCoseEc2PublicKey(publicKeyJwk);
  const pkcs8Base64Url = bytesToBase64Url(pkcs8);
  pkcs8.fill(0);
  return { pkcs8Base64Url, cosePublicKey, publicKeyJwk };
}

/** Signs `authData || SHA-256(clientDataJson)` and returns an ASN.1 DER ES256 signature. */
export async function signWithPkcs8Es256(
  pkcs8Base64Url: string,
  payload: Uint8Array,
): Promise<Uint8Array> {
  const keyBytes = base64UrlToBytes(pkcs8Base64Url);
  try {
    const key = await crypto.subtle.importKey(
      'pkcs8',
      toArrayBuffer(keyBytes),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(payload)),
    );
    return rawEcdsaSigToDer(rawSig);
  } catch {
    throw new Error('passkey_sign_failed');
  } finally {
    keyBytes.fill(0);
  }
}

export async function buildAttestationObject(input: {
  authData: Uint8Array;
  clientDataJson?: Uint8Array;
  fmt?: 'none' | 'packed';
  pkcs8Base64Url?: string;
}): Promise<Uint8Array> {
  const fmt = input.fmt ?? 'none';
  if (fmt === 'packed') {
    if (!input.clientDataJson || !input.pkcs8Base64Url) {
      throw new Error('packed_attestation_requires_key');
    }
    const clientDataHash = await sha256(input.clientDataJson);
    const sig = await signWithPkcs8Es256(
      input.pkcs8Base64Url,
      concatBytes(input.authData, clientDataHash),
    );
    const attStmt = new Map<CborValue, CborValue>([
      ['alg', WEBAUTHN_ALG_ES256],
      ['sig', sig],
    ]);
    return cborEncode(
      new Map<CborValue, CborValue>([
        ['fmt', 'packed'],
        ['attStmt', attStmt],
        ['authData', input.authData],
      ]),
    );
  }
  return cborEncode(
    new Map<CborValue, CborValue>([
      ['fmt', 'none'],
      ['attStmt', new Map<CborValue, CborValue>()],
      ['authData', input.authData],
    ]),
  );
}
