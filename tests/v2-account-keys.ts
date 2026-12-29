// Test data only: signs made-up V2 account keys the way the official apps do. notchkey itself never signs.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToBase64, randomBytes, toArrayBuffer } from '../src/crypto/bytes.js';
import { cborEncode, parseV2Key, xaesDerive, type CborValue } from '../src/crypto/cose.js';

type Entries = Array<[CborValue, CborValue]>;
const COSE_KEY = 101;

/** A new V2 user key, as the official apps make them. */
export function makeV2UserKey(kid = randomBytes(16)): Uint8Array {
  const body = cborEncode(
    new Map<CborValue, CborValue>([[1, 4], [2, kid], [3, -70010], [4, [3, 4]], [-1, randomBytes(32)]]),
  );
  const pad = 69 - body.length;
  const out = new Uint8Array(69).fill(pad);
  out.set(body);
  return out;
}

/** Encrypts bytes with a V2 user key: a "7." value with the given content type. */
export async function wrapWithUserKey(
  plain: Uint8Array,
  userKey: Uint8Array,
  contentType: CborValue = COSE_KEY,
): Promise<string> {
  const { kid, k } = parseV2Key(userKey);
  const header = cborEncode(new Map<CborValue, CborValue>([[1, -70010], [3, contentType], [4, kid]]));
  const nonce = randomBytes(24);
  const [key, iv] = await xaesDerive(k, nonce, 'encrypt');
  const additionalData = toArrayBuffer(cborEncode(['Encrypt0', header, new Uint8Array()]));
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData },
    key,
    toArrayBuffer(plain),
  );
  return `7.${bytesToBase64(cborEncode([header, new Map<CborValue, CborValue>([[5, nonce]]), new Uint8Array(sealed)]))}`;
}

/** What is inside a wrapped signing key, with some fields replaced. `undefined` leaves one out. */
export function signingKeyBytes(seed: number, next: Array<[CborValue, CborValue | undefined]> = []): Uint8Array {
  const secret = new Uint8Array(32).fill(seed);
  const map = new Map<CborValue, CborValue>([
    [1, 7],
    [2, new Uint8Array(16).fill(seed)],
    [3, -48],
    [4, [1]],
    [-1, ml_dsa44.keygen(secret).publicKey],
    [-2, secret],
  ]);
  for (const [k, v] of next) {
    if (v === undefined) map.delete(k);
    else map.set(k, v);
  }
  return cborEncode(map);
}

/**
 * The `accountKeys` part of a server's answer for a V2 account. Another seed gives another signing key.
 * `userKey` is the key the signing key is wrapped with.
 */
export async function signedAccountKeys(opts: {
  userKey: Uint8Array;
  wrappedPrivateKey?: string;
  publicKey?: Uint8Array;
  version?: number;
  seed?: number;
}) {
  const { wrappedPrivateKey = '7.AAAA', version = 2, seed = 7 } = opts;
  // Without a real key: bytes that start like an RSA public key, which is all the check looks at.
  const publicKey = opts.publicKey ?? new Uint8Array(294).fill(0x5a);
  if (!opts.publicKey) publicKey.set([0x30, 0x82, 0x01, 0x22]);
  const { publicKey: verifying, secretKey } = ml_dsa44.keygen(new Uint8Array(32).fill(seed));
  const kid = new Uint8Array(16).fill(seed);

  const sign = (namespace: number, payload: Entries) => {
    const header = cborEncode(new Map<CborValue, CborValue>([[1, -48], [3, 60], [4, kid], [-80000, namespace]]));
    const body = cborEncode(new Map(payload));
    const message = cborEncode(['Signature1', header, new Uint8Array(), body]);
    return bytesToBase64(cborEncode([header, new Map(), body, ml_dsa44.sign(message, secretKey)]));
  };

  return {
    object: 'privateKeys',
    publicKeyEncryptionKeyPair: {
      object: 'publicKeyEncryptionKeyPair',
      wrappedPrivateKey,
      publicKey: bytesToBase64(publicKey),
      signedPublicKey: sign(1, [['algorithm', 0], ['contentFormat', 0], ['publicKey', publicKey]]),
    },
    signatureKeyPair: {
      object: 'signatureKeyPair',
      wrappedSigningKey: await wrapWithUserKey(signingKeyBytes(seed), opts.userKey),
      verifyingKey: bytesToBase64(
        cborEncode(new Map<CborValue, CborValue>([[1, 7], [2, kid], [3, -48], [4, [2]], [-1, verifying]])),
      ),
    },
    securityState: { securityState: sign(2, [['version', version]]), securityVersion: version },
  };
}

export type AccountKeysAnswer = Awaited<ReturnType<typeof signedAccountKeys>>;
