import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { base64ToBytes, bytesToBase64 } from '../src/crypto/bytes.js';
import { cborDecode, cborEncode, type CborValue } from '../src/crypto/cose.js';
import {
  AccountSignatureError,
  checkAccountKeys,
  verifyAccountKeys,
  type AccountKeyFields,
  type AccountSignatureProblem,
} from '../src/crypto/signature.js';

// Everything here is made up: the keys come from fixed seeds and belong to no account.
type Entries = Array<[CborValue, CborValue]>;
const NAMESPACE = -80000;
const KID = new Uint8Array(16).fill(0x41);
const { publicKey: PUB, secretKey: SECRET } = ml_dsa44.keygen(new Uint8Array(32).fill(7));
const OTHER = ml_dsa44.keygen(new Uint8Array(32).fill(8));
// Starts like a 2048-bit RSA public key; only the signature module's shape check reads it.
const RSA_PUBLIC = new Uint8Array(294).fill(0x5a);
RSA_PUBLIC.set([0x30, 0x82, 0x01, 0x22]);

const b64 = (v: CborValue) => bytesToBase64(cborEncode(v));

/** Entries with some values replaced; `undefined` leaves the entry out. */
function change(entries: Entries, next: Array<[CborValue, CborValue | undefined]>): Entries {
  const map = new Map(entries);
  for (const [k, v] of next) {
    if (v === undefined) map.delete(k);
    else map.set(k, v);
  }
  return [...map];
}

function sign1(header: Entries, payload: Entries, secret = SECRET, unsigned: Entries = []): string {
  const rawHeader = cborEncode(new Map(header));
  const rawPayload = cborEncode(new Map(payload));
  const message = cborEncode(['Signature1', rawHeader, new Uint8Array(), rawPayload]);
  return b64([rawHeader, new Map(unsigned), rawPayload, ml_dsa44.sign(message, secret)]);
}

const keyEntries: Entries = [[1, 7], [2, KID], [3, -48], [4, [2]], [-1, PUB]];
const header = (namespace: number): Entries => [[1, -48], [3, 60], [4, KID], [NAMESPACE, namespace]];
const statePayload: Entries = [['version', 2]];
const publicPayload: Entries = [['algorithm', 0], ['contentFormat', 0], ['publicKey', RSA_PUBLIC]];

const GOOD: AccountKeyFields = {
  wrappedPrivateKey: '7.AAAA',
  publicKey: bytesToBase64(RSA_PUBLIC),
  signedPublicKey: sign1(header(1), publicPayload),
  wrappedSigningKey: '7.AAAA',
  verifyingKey: b64(new Map(keyEntries)),
  securityState: sign1(header(2), statePayload),
  securityVersion: 2,
};

function refused(next: AccountKeyFields, problem: AccountSignatureProblem, label: string): void {
  assert.throws(
    () => verifyAccountKeys({ ...GOOD, ...next }),
    (err: unknown) => {
      assert.ok(err instanceof AccountSignatureError, `${label}: ${String(err)}`);
      assert.equal(err.problem, problem, label);
      return true;
    },
    label,
  );
}

/** Flips one bit in the middle of one part of a COSE_Sign1 message. */
function flip(message: unknown, part: 0 | 2 | 3): string {
  const parts = cborDecode(base64ToBytes(message as string)) as CborValue[];
  const bytes = parts[part] as Uint8Array;
  bytes[bytes.length >> 1]! ^= 1;
  return b64(parts);
}

describe('Account signatures', () => {
  it('accepts a V2 account whose two signatures are right', () => {
    assert.deepEqual(verifyAccountKeys(GOOD), {
      verifyingKey: GOOD.verifyingKey,
      securityVersion: 2,
    });
  });

  it('accepts the newer public key kind, a COSE key', () => {
    const cose = cborEncode(new Map<CborValue, CborValue>([[1, 7], [2, KID]]));
    const payload: Entries = [['algorithm', 1], ['contentFormat', 1], ['publicKey', cose]];
    const ok = verifyAccountKeys({
      ...GOOD,
      publicKey: bytesToBase64(cose),
      signedPublicKey: sign1(header(1), payload),
    });
    assert.equal(ok?.securityVersion, 2);
  });

  it('says a plain V1 account is V1, with null or missing V2 parts', () => {
    const v1 = { wrappedPrivateKey: '2.AAAA|AAAA|AAAA', publicKey: GOOD.publicKey };
    assert.equal(verifyAccountKeys(v1), null);
    assert.equal(
      verifyAccountKeys({
        ...v1,
        signedPublicKey: null,
        wrappedSigningKey: null,
        verifyingKey: null,
        securityState: null,
        securityVersion: null,
      }),
      null,
    );
  });

  it('refuses a mix of V1 and V2 parts', () => {
    const parts = [
      'publicKey',
      'signedPublicKey',
      'wrappedSigningKey',
      'verifyingKey',
      'securityState',
      'securityVersion',
    ] as const;
    for (const part of parts) {
      refused({ [part]: null }, 'mixed', `V2 without ${part}`);
      refused({ [part]: undefined }, 'mixed', `V2 without ${part}`);
      if (part === 'publicKey') continue;
      const only = Object.fromEntries(parts.map((p) => [p, p === part ? GOOD[p] : null]));
      refused({ ...only, wrappedPrivateKey: '2.AAAA|AAAA|AAAA' }, 'mixed', `V1 with ${part}`);
      refused({ ...only, wrappedPrivateKey: undefined }, 'mixed', `no private key, with ${part}`);
    }
    refused({ wrappedSigningKey: '2.AAAA|AAAA|AAAA' }, 'mixed', 'V1 signing key');
  });

  it('refuses one changed bit in any signed part or in the verifying key', () => {
    for (const field of ['securityState', 'signedPublicKey'] as const) {
      refused({ [field]: flip(GOOD[field], 3) }, 'signature', `${field} signature`);
      for (const part of [0, 2] as const) {
        assert.throws(
          () => verifyAccountKeys({ ...GOOD, [field]: flip(GOOD[field], part) }),
          AccountSignatureError,
          `${field} part ${part}`,
        );
      }
    }
    const pub = PUB.slice();
    pub[600]! ^= 1;
    refused({ verifyingKey: b64(new Map(change(keyEntries, [[-1, pub]]))) }, 'signature', 'verifying key');
  });

  it('refuses a message signed by another key', () => {
    refused({ securityState: sign1(header(2), statePayload, OTHER.secretKey) }, 'signature', 'state');
    refused({ signedPublicKey: sign1(header(1), publicPayload, OTHER.secretKey) }, 'signature', 'public key');
  });

  it('refuses every algorithm but ML-DSA-44', () => {
    for (const alg of [-8, -49, -7, 'ML-DSA-44', undefined]) {
      refused({ verifyingKey: b64(new Map(change(keyEntries, [[3, alg]]))) }, 'algorithm', `key alg ${alg}`);
      refused({ securityState: sign1(change(header(2), [[1, alg]]), statePayload) }, 'algorithm', `state alg ${alg}`);
      refused({ signedPublicKey: sign1(change(header(1), [[1, alg]]), publicPayload) }, 'algorithm', `public key alg ${alg}`);
    }
    refused({ verifyingKey: b64(new Map(change(keyEntries, [[1, 1]]))) }, 'algorithm', 'key type');
  });

  it('refuses a message for another purpose', () => {
    refused({ securityState: GOOD.signedPublicKey }, 'namespace', 'public key in the state slot');
    refused({ signedPublicKey: GOOD.securityState }, 'namespace', 'state in the public key slot');
    for (const namespace of [undefined, 3, '2']) {
      refused(
        { securityState: sign1(change(header(2), [[NAMESPACE, namespace]]), statePayload) },
        'namespace',
        `namespace ${namespace}`,
      );
    }
  });

  it('refuses another key id or content type', () => {
    for (const kid of [undefined, new Uint8Array(16), KID.slice(0, 15), 'AAAA']) {
      refused({ securityState: sign1(change(header(2), [[4, kid]]), statePayload) }, 'key_id', 'state key id');
      refused({ signedPublicKey: sign1(change(header(1), [[4, kid]]), publicPayload) }, 'key_id', 'public key id');
    }
    for (const type of [undefined, 0, '60']) {
      refused({ securityState: sign1(change(header(2), [[3, type]]), statePayload) }, 'content_type', `type ${type}`);
    }
  });

  it('refuses a version that differs from the signed one, or is no version', () => {
    refused({ securityVersion: 3 }, 'version', 'answer says 3, signed 2');
    refused({ securityVersion: 1 }, 'version', 'answer says 1, signed 2');
    refused({ securityVersion: '2' }, 'version', 'text');
    for (const version of [undefined, 0, -2, '2']) {
      refused(
        { securityState: sign1(header(2), change(statePayload, [['version', version]])), securityVersion: version ?? 2 },
        'version',
        `signed version ${version}`,
      );
    }
  });

  it('refuses a public key that differs from the signed one, or is labelled as another kind', () => {
    const other = RSA_PUBLIC.slice();
    other[200]! ^= 1;
    refused({ publicKey: bytesToBase64(other) }, 'public_key', 'other key');
    for (const [algorithm, contentFormat] of [[1, 1], [0, 1], [1, 0], [2, 0]] as const) {
      refused(
        {
          signedPublicKey: sign1(
            header(1),
            change(publicPayload, [['algorithm', algorithm], ['contentFormat', contentFormat]]),
          ),
        },
        'public_key',
        `RSA key labelled ${algorithm}/${contentFormat}`,
      );
    }
  });

  it('refuses broken, cut off, padded or oversized input without another kind of error', () => {
    const state = base64ToBytes(GOOD.securityState as string);
    const trailing = new Uint8Array(state.length + 1);
    trailing.set(state);
    const bad: unknown[] = [
      '',
      'not base64!',
      42,
      {},
      bytesToBase64(trailing),
      bytesToBase64(state.slice(0, -1)),
      b64(new Map()),
      b64([1, 2, 3, 4]),
      'A'.repeat(200_000),
    ];
    for (const value of bad) {
      for (const field of ['securityState', 'signedPublicKey', 'verifyingKey'] as const) {
        refused({ [field]: value }, 'malformed', `${field}: ${String(value).slice(0, 20)}`);
      }
    }
    for (const next of [[2, KID.slice(1)], [4, [1]], [4, undefined], [-1, PUB.slice(1)]] as const) {
      refused(
        { verifyingKey: b64(new Map(change(keyEntries, [next as [CborValue, CborValue]]))) },
        'malformed',
        `verifying key field ${next[0]}`,
      );
    }
  });

  it('refuses anything in the header part that nobody signed', () => {
    for (const unsigned of [[[4, KID]], [[1, -48]], [['note', 'x']]] as Entries[]) {
      refused({ securityState: sign1(header(2), statePayload, SECRET, unsigned) }, 'malformed', 'state');
      refused({ signedPublicKey: sign1(header(1), publicPayload, SECRET, unsigned) }, 'malformed', 'public key');
    }
  });

  it('refuses a second Base64 text for the same bytes', () => {
    const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let tried = 0;
    for (const good of [GOOD.verifyingKey as string, b64(new Map([...keyEntries, [-9, 0]])), b64(new Map([...keyEntries, ['a', 0]]))]) {
      const pad = good.match(/=*$/)![0].length;
      if (pad === 0) continue;
      const at = good.length - pad - 1;
      const other = good.slice(0, at) + letters[letters.indexOf(good[at]!) + 1] + good.slice(at + 1);
      assert.deepEqual(base64ToBytes(other), base64ToBytes(good));
      refused({ verifyingKey: other }, 'malformed', 'unused bits');
      tried++;
    }
    assert.ok(tried > 0);
  });

  it('refuses an RSA key whose stated length is not its real length', () => {
    const cut = RSA_PUBLIC.slice(0, -1);
    const longer = new Uint8Array(295);
    longer.set(RSA_PUBLIC);
    const bad: Array<[string, Uint8Array]> = [
      ['one byte', Uint8Array.of(0x30)],
      ['cut off', cut],
      ['a byte too many', longer],
      ['length without its bytes', Uint8Array.of(0x30, 0x82, 0x01)],
      ['no end stated', Uint8Array.of(0x30, 0x80, 0, 0)],
      ['a longer form than needed', Uint8Array.of(0x30, 0x81, 0x02, 0x05, 0x00)],
      ['no sequence', Uint8Array.of(0x31, 0x02, 0x05, 0x00)],
    ];
    for (const [label, key] of bad) {
      const signedPublicKey = sign1(header(1), change(publicPayload, [['publicKey', key]]));
      refused({ publicKey: bytesToBase64(key), signedPublicKey }, 'public_key', label);
    }
  });

  it('names the algorithm, not the length, for a key of another kind', () => {
    const ed25519: Entries = change(keyEntries, [[1, 1], [3, -8], [-1, new Uint8Array(32)]]);
    refused({ verifyingKey: b64(new Map(ed25519)) }, 'algorithm', 'Ed25519');
  });

  it('refuses account keys that are no object, and two different private keys', async () => {
    const userKey = { version: 1 as const, rawKey: new Uint8Array(64) };
    const answer = (accountKeys: unknown, privateKey: unknown) => checkAccountKeys(accountKeys, privateKey, userKey);
    const v1 = '2.AAAA|AAAA|AAAA';
    const keys = (wrappedPrivateKey: unknown) => ({ publicKeyEncryptionKeyPair: { wrappedPrivateKey } });
    const is = (problem: AccountSignatureProblem) => (err: unknown) =>
      err instanceof AccountSignatureError && err.problem === problem;

    for (const bad of ['text', '', 0, 1, true, false, [], [keys(v1)]]) {
      await assert.rejects(answer(bad, v1), is('malformed'), JSON.stringify(bad));
      await assert.rejects(answer({ securityState: bad }, v1), is('malformed'), `inside: ${JSON.stringify(bad)}`);
    }
    for (const [inside, outside] of [[v1, '7.AAAA'], ['', '7.AAAA'], ['7.AAAA', v1], [v1, '2.BBBB|AAAA|AAAA']]) {
      await assert.rejects(answer(keys(inside), outside), is('mixed'), `${inside} and ${outside}`);
    }
    // As real servers answer: both the same, only one of them, or none
    for (const [accountKeys, privateKey] of [[keys(v1), v1], [keys(v1), null], [keys(null), v1], [null, v1], [undefined, v1], [null, null]]) {
      assert.equal(await answer(accountKeys, privateKey), null);
    }
  });

  it('never puts server data in the message', () => {
    try {
      verifyAccountKeys({ ...GOOD, verifyingKey: 'marker-value' });
      assert.fail('must be refused');
    } catch (err) {
      assert.ok(err instanceof AccountSignatureError);
      assert.ok(!err.message.includes('marker'));
    }
  });
});
