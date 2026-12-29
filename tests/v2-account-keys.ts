// Test data only: signs made-up V2 account keys the way the official apps do. notchkey itself never signs.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToBase64 } from '../src/crypto/bytes.js';
import { cborEncode, type CborValue } from '../src/crypto/cose.js';

/** The `accountKeys` part of a server's answer for a V2 account. Another seed gives another signing key. */
export function signedAccountKeys(opts: {
  wrappedPrivateKey?: string;
  publicKey?: Uint8Array;
  version?: number;
  seed?: number;
} = {}) {
  const { wrappedPrivateKey = '7.AAAA', version = 2, seed = 7 } = opts;
  // Without a real key: bytes that start like an RSA public key, which is all the check looks at.
  const publicKey = opts.publicKey ?? new Uint8Array(294).fill(0x5a);
  if (!opts.publicKey) publicKey.set([0x30, 0x82, 0x01, 0x22]);
  const { publicKey: verifying, secretKey } = ml_dsa44.keygen(new Uint8Array(32).fill(seed));
  const kid = new Uint8Array(16).fill(seed);

  const sign = (namespace: number, payload: Array<[CborValue, CborValue]>) => {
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
      wrappedSigningKey: '7.AAAA',
      verifyingKey: bytesToBase64(
        cborEncode(new Map<CborValue, CborValue>([[1, 7], [2, kid], [3, -48], [4, [2]], [-1, verifying]])),
      ),
    },
    securityState: { securityState: sign(2, [['version', version]]), securityVersion: version },
  };
}

export type AccountKeysAnswer = ReturnType<typeof signedAccountKeys>;
