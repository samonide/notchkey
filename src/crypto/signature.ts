import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { base64ToBytes, bytesToBase64, constantTimeEqual } from './bytes.js';
import { cborDecode, cborEncode, openV2CoseKey, type CborValue } from './cose.js';
import type { UnwrappedUserKey } from './vault.js';

export type AccountSignatureProblem =
  | 'mixed'
  | 'malformed'
  | 'algorithm'
  | 'key_id'
  | 'namespace'
  | 'content_type'
  | 'signature'
  | 'version'
  | 'public_key'
  | 'signing_key'
  | 'changed';

export class AccountSignatureError extends Error {
  readonly problem: AccountSignatureProblem;
  constructor(problem: AccountSignatureProblem) {
    super(
      problem === 'changed'
        ? 'Your account’s keys on the server have changed. If you changed them or restored a server backup, sign out and connect again. If not, don’t sign out yet: check what changed there, or ask whoever runs it.'
        : 'The server’s keys for your account didn’t pass a safety check, so they weren’t used. Check the server for problems, or ask whoever runs it.',
    );
    this.name = 'AccountSignatureError';
    this.problem = problem;
  }
}

/** Account key fields as the server sends them. Untrusted, so nothing about them is assumed. */
export interface AccountKeyFields {
  wrappedPrivateKey?: unknown;
  publicKey?: unknown;
  signedPublicKey?: unknown;
  wrappedSigningKey?: unknown;
  verifyingKey?: unknown;
  securityState?: unknown;
  securityVersion?: unknown;
}

/** Also what this computer remembers about a V2 account. */
export interface VerifiedV2Account {
  /** Standard Base64 of the verifying key, to recognise it next time. */
  verifyingKey: string;
  securityVersion: number;
}

type CborMap = Map<CborValue, CborValue>;

const KTY_AKP = 7;
const ALG_ML_DSA_44 = -48;
const KEY_OP_SIGN = 1;
const KEY_OP_VERIFY = 2;
const CONTENT_CBOR = 60;
const HDR_NAMESPACE = -80000;
const NAMESPACE_PUBLIC_KEY = 1;
const NAMESPACE_SECURITY_STATE = 2;
// The largest real field, a signed post-quantum public key, is about 5,600 characters.
const MAX_FIELD_CHARS = 16_384;

function check(ok: boolean, problem: AccountSignatureProblem): asserts ok {
  if (!ok) throw new AccountSignatureError(problem);
}

function decodeField(value: unknown): Uint8Array {
  check(
    typeof value === 'string' &&
      value.length > 0 &&
      value.length <= MAX_FIELD_CHARS &&
      value.length % 4 === 0 &&
      /^[A-Za-z0-9+/]+={0,2}$/.test(value),
    'malformed',
  );
  const bytes = base64ToBytes(value);
  // One text per value: unused bits at the end must be zero
  check(bytesToBase64(bytes) === value, 'malformed');
  return bytes;
}

function decodeCbor(bytes: Uint8Array): CborValue {
  try {
    return cborDecode(bytes);
  } catch {
    throw new AccountSignatureError('malformed');
  }
}

function decodeMap(bytes: Uint8Array): CborMap {
  const map = decodeCbor(bytes);
  check(map instanceof Map, 'malformed');
  return map;
}

function parseVerifyingKey(bytes: Uint8Array): { kid: Uint8Array; pub: Uint8Array } {
  const key = decodeMap(bytes);
  const kid = key.get(2);
  const ops = key.get(4);
  const pub = key.get(-1);
  check(kid instanceof Uint8Array && kid.length === 16, 'malformed');
  check(Array.isArray(ops) && ops.includes(KEY_OP_VERIFY), 'malformed');
  check(key.get(1) === KTY_AKP && key.get(3) === ALG_ML_DSA_44, 'algorithm');
  check(pub instanceof Uint8Array && pub.length === ml_dsa44.lengths.publicKey, 'malformed');
  return { kid, pub };
}

/** Checks a COSE_Sign1 message (RFC 9052) and only then returns what it says. */
function openSigned(
  value: unknown,
  key: { kid: Uint8Array; pub: Uint8Array },
  namespace: number,
): CborMap {
  const parts = decodeCbor(decodeField(value));
  check(Array.isArray(parts) && parts.length === 4, 'malformed');
  const [rawHeader, unprotectedHeader, payload, signature] = parts;
  check(
    rawHeader instanceof Uint8Array &&
      unprotectedHeader instanceof Map &&
      unprotectedHeader.size === 0 && // Nobody signed what is in there
      payload instanceof Uint8Array &&
      signature instanceof Uint8Array &&
      signature.length === ml_dsa44.lengths.signature,
    'malformed',
  );

  const header = decodeMap(rawHeader);
  const kid = header.get(4);
  check(header.get(1) === ALG_ML_DSA_44, 'algorithm');
  check(kid instanceof Uint8Array && constantTimeEqual(kid, key.kid), 'key_id');
  check(header.get(3) === CONTENT_CBOR, 'content_type');
  check(header.get(HDR_NAMESPACE) === namespace, 'namespace');

  // The bytes as they arrived, never encoded again: that is what was signed.
  const message = cborEncode(['Signature1', rawHeader, new Uint8Array(), payload]);
  check(ml_dsa44.verify(signature, message, key.pub), 'signature');
  return decodeMap(payload);
}

/** One DER sequence that fills all the bytes, as an RSA public key does. */
function isDerSequence(bytes: Uint8Array): boolean {
  if (bytes[0] !== 0x30 || bytes.length < 2) return false;
  const first = bytes[1]!;
  if (first < 0x80) return bytes.length === 2 + first;
  const size = first & 0x7f;
  if (size < 1 || size > 2 || bytes.length < 2 + size) return false;
  const length = size === 1 ? bytes[2]! : bytes[2]! * 256 + bytes[3]!;
  // DER allows only the shortest form
  return length >= (size === 1 ? 0x80 : 0x100) && bytes.length === 2 + size + length;
}

/** The signed kind must be one we know, and the key must really be of that kind. */
function isLabelledRight(signed: CborMap, publicKey: Uint8Array): boolean {
  const algorithm = signed.get('algorithm');
  if (signed.get('contentFormat') !== algorithm) return false;
  if (algorithm === 0) return isDerSequence(publicKey); // RSA
  if (algorithm !== 1) return false;
  try {
    return cborDecode(publicKey) instanceof Map; // Post-quantum, as a COSE key
  } catch {
    return false;
  }
}

/** Encrypted with a V2 key, which only a V2 account has. */
export const isV2Value = (v: unknown): v is string => typeof v === 'string' && v.startsWith('7.');

/**
 * Checks the two signatures of a V2 account: one over its security version, one over its public key.
 * Returns null for a V1 account, which has none. Throws for anything in between or not valid.
 */
export function verifyAccountKeys(fields: AccountKeyFields): VerifiedV2Account | null {
  const v2Parts = [
    fields.signedPublicKey,
    fields.wrappedSigningKey,
    fields.verifyingKey,
    fields.securityState,
    fields.securityVersion,
  ];
  if (!isV2Value(fields.wrappedPrivateKey)) {
    check(v2Parts.every((part) => part == null), 'mixed');
    return null;
  }
  check([fields.publicKey, ...v2Parts].every((part) => part != null), 'mixed');
  check(isV2Value(fields.wrappedSigningKey), 'mixed');

  const verifyingKey = decodeField(fields.verifyingKey);
  const key = parseVerifyingKey(verifyingKey);

  const version = openSigned(fields.securityState, key, NAMESPACE_SECURITY_STATE).get('version');
  check(typeof version === 'number' && version > 0 && version === fields.securityVersion, 'version');

  const signed = openSigned(fields.signedPublicKey, key, NAMESPACE_PUBLIC_KEY);
  const signedKey = signed.get('publicKey');
  check(
    signedKey instanceof Uint8Array &&
      constantTimeEqual(signedKey, decodeField(fields.publicKey)) &&
      isLabelledRight(signed, signedKey),
    'public_key',
  );

  return { verifyingKey: bytesToBase64(verifyingKey), securityVersion: version };
}

/** A part of the answer, which older servers leave out. */
function asRecord(v: unknown): Record<string, unknown> {
  if (v == null) return {};
  check(typeof v === 'object' && !Array.isArray(v), 'malformed');
  return v as Record<string, unknown>;
}

/**
 * Checks that the verifying key belongs to the signing key wrapped with the user key. Only someone with
 * the user key can wrap one, so a server can't use keys of its own. The opened key never leaves here.
 */
async function checkSigningKey(wrapped: string, verifyingKey: string, userKey: Uint8Array): Promise<void> {
  const secrets: Uint8Array[] = [];
  try {
    const { kid, pub } = parseVerifyingKey(base64ToBytes(verifyingKey));
    const plain = await openV2CoseKey(decodeField(wrapped.slice(2)), userKey);
    secrets.push(plain);
    const key = decodeMap(plain);
    for (const value of key.values()) if (value instanceof Uint8Array) secrets.push(value);
    const id = key.get(2);
    const ops = key.get(4);
    const statedPub = key.get(-1);
    const seed = key.get(-2);
    check(key.get(1) === KTY_AKP && key.get(3) === ALG_ML_DSA_44, 'signing_key');
    check(Array.isArray(ops) && ops.includes(KEY_OP_SIGN), 'signing_key');
    check(id instanceof Uint8Array && constantTimeEqual(id, kid), 'signing_key');
    check(statedPub instanceof Uint8Array && constantTimeEqual(statedPub, pub), 'signing_key');
    check(seed instanceof Uint8Array && seed.length === ml_dsa44.lengths.seed, 'signing_key');
    const pair = ml_dsa44.keygen(seed);
    secrets.push(pair.secretKey);
    check(constantTimeEqual(pair.publicKey, pub), 'signing_key');
  } catch {
    throw new AccountSignatureError('signing_key');
  } finally {
    for (const bytes of secrets) bytes.fill(0);
  }
}

/**
 * Checks a server's `accountKeys`, with the private key it sends next to them. Null for a V1 account.
 * A V1 user key can't open a V2 signing key: `checkSameAccount` and sign-in refuse that pair.
 */
export async function checkAccountKeys(
  accountKeys: unknown,
  privateKey: unknown,
  userKey: UnwrappedUserKey,
): Promise<VerifiedV2Account | null> {
  const keys = asRecord(accountKeys);
  const pair = asRecord(keys.publicKeyEncryptionKeyPair);
  const signing = asRecord(keys.signatureKeyPair);
  const state = asRecord(keys.securityState);
  // The server sends the same private key twice, and the saved vault keeps the one outside `accountKeys`.
  check(
    pair.wrappedPrivateKey == null || privateKey == null || pair.wrappedPrivateKey === privateKey,
    'mixed',
  );
  const found = verifyAccountKeys({
    wrappedPrivateKey: pair.wrappedPrivateKey ?? privateKey,
    publicKey: pair.publicKey,
    signedPublicKey: pair.signedPublicKey,
    wrappedSigningKey: signing.wrappedSigningKey,
    verifyingKey: signing.verifyingKey,
    securityState: state.securityState,
    securityVersion: state.securityVersion,
  });
  if (found && userKey.version === 2) {
    await checkSigningKey(signing.wrappedSigningKey as string, found.verifyingKey, userKey.rawKey);
  }
  return found;
}

/**
 * Refuses an answer of another kind than the user key, with another verifying key, or with a lower
 * version than remembered. The master password opened the user key, so its version can't be made up.
 */
export function checkSameAccount(
  found: VerifiedV2Account | null,
  userKeyVersion: 1 | 2,
  known: VerifiedV2Account | null,
): void {
  check((found !== null) === (userKeyVersion === 2), 'changed');
  if (!known) return;
  check(
    found?.verifyingKey === known.verifyingKey && found.securityVersion >= known.securityVersion,
    'changed',
  );
}
