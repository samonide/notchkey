import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { argon2id } from '@noble/hashes/argon2.js';
import {
  deriveMasterKey,
  pbkdf2Sha256Raw,
  validateKdfParams,
  assertKdfNotWeakened,
  isWeakKdf,
  kdfParamsEqual,
  stretchMasterKey,
  hashMasterPassword,
} from '../src/crypto/kdf.js';
import {
  encryptV1,
  decryptV1,
  decryptV1String,
  parseEncString,
} from '../src/crypto/enc-v1.js';
import {
  cborEncode,
  cborDecode,
  xaesDerive,
  parseV2Key,
  isV2Key,
  v2KeyId,
  decryptV2,
  decryptV2LegacyKey,
  encryptV2Text,
  wrapV1KeyWithV2,
  openV2Item,
  sealV2Item,
  type CborValue,
} from '../src/crypto/cose.js';
import {
  unwrapUserKey,
  decryptVaultItems,
  type RawCipher,
} from '../src/crypto/vault.js';
import {
  hexToBytes,
  bytesToHex,
  bytesToBase64,
  utf8ToBytes,
  toArrayBuffer,
} from '../src/crypto/bytes.js';

describe('KDF known-answer vectors & bounds (H1, M4, R1, R4)', () => {
  it('R4: PBKDF2-SHA256 matches independent OpenSSL 4.1.1 known-answer vectors', async () => {
    // Source: OpenSSL 4.1.1 (1 Dec 2026):
    //   openssl kdf -keylen 32 -kdfopt pass:password -kdfopt salt:salt -kdfopt iter:<c> -kdfopt digest:SHA256 PBKDF2
    const k1 = await pbkdf2Sha256Raw(utf8ToBytes('password'), utf8ToBytes('salt'), 1);
    assert.equal(
      bytesToHex(k1),
      '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b',
    );

    const k2 = await pbkdf2Sha256Raw(utf8ToBytes('password'), utf8ToBytes('salt'), 2);
    assert.equal(
      bytesToHex(k2),
      'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43',
    );

    const k4096 = await pbkdf2Sha256Raw(utf8ToBytes('password'), utf8ToBytes('salt'), 4096);
    assert.equal(
      bytesToHex(k4096),
      'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
    );
  });

  it('normalizes email salt (trimmed lowercase) for PBKDF2', async () => {
    const a = await deriveMasterKey('secret', '  Alice@Example.Test ', {
      kdf: 0,
      iterations: 5000,
    });
    const b = await deriveMasterKey('secret', 'alice@example.test', {
      kdf: 0,
      iterations: 5000,
    });
    assert.deepEqual(a, b);
  });

  it('R1: Argon2id matches published RFC 9106 Section 5.3 and OpenSSL 4.1.1 Bitwarden KDF=1 vectors', async () => {
    // 1) Published RFC 9106 Section 5.3 Argon2id test vector:
    //    P=0x01*32, S=0x02*16, K=0x03*8, X=0x04*12, t=3, m=32 KiB, p=4, dkLen=32
    const rfc9106 = argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), {
      t: 3,
      m: 32,
      p: 4,
      dkLen: 32,
      key: new Uint8Array(8).fill(3),
      personalization: new Uint8Array(12).fill(4),
    });
    assert.equal(
      bytesToHex(rfc9106),
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    );

    // 2) Independent OpenSSL 4.1.1 (1 Dec 2026) vector for Bitwarden KDF=1:
    //    salt = SHA-256("user@example.test") = 5d948c5573e1d347ff925914610d481638347f79ef65a44a1ec29b05a24451c3
    //    openssl kdf -keylen 32 -kdfopt pass:test-master-pass \
    //      -kdfopt hexsalt:5d948c5573e1d347ff925914610d481638347f79ef65a44a1ec29b05a24451c3 \
    //      -kdfopt iter:2 -kdfopt memcost:16384 -kdfopt lanes:2 -kdfopt threads:1 ARGON2ID
    const expectedHex = 'b0b4e59e45441eb4502d915d96e9a17da8f738dbb01a21e8d7a1fea7796094f2';
    const derived = await deriveMasterKey('test-master-pass', 'user@example.test', {
      kdf: 1,
      iterations: 2,
      memory: 16,
      parallelism: 2,
    });
    assert.equal(bytesToHex(derived), expectedHex);

    const derivedUpper = await deriveMasterKey('test-master-pass', 'USER@EXAMPLE.TEST', {
      kdf: 1,
      iterations: 2,
      memory: 16,
      parallelism: 2,
    });
    assert.equal(bytesToHex(derivedUpper), expectedHex);
  });

  it('H1: rejects unknown KDF types, missing values, and out-of-range bounds', async () => {
    assert.throws(() => validateKdfParams({ kdf: 2, iterations: 600000 }), /unsupported kdf/i);
    assert.throws(() => validateKdfParams({ kdf: -1, iterations: 600000 }), /unsupported kdf/i);
    assert.throws(() => validateKdfParams({ iterations: 600000 }), /missing|invalid|kdf/i);
    assert.throws(() => validateKdfParams({ kdf: 0 }), /iterations/i);
    assert.throws(() => validateKdfParams({ kdf: 0, iterations: 4999 }), /5,000|5000|range/i);
    assert.throws(() => validateKdfParams({ kdf: 0, iterations: 2_000_001 }), /2,000,000|2000000|range/i);

    assert.throws(() => validateKdfParams({ kdf: 1, iterations: 2, memory: 16 }), /parallelism/i);
    assert.throws(
      () => validateKdfParams({ kdf: 1, iterations: 0, memory: 16, parallelism: 1 }),
      /iterations/i,
    );
    assert.throws(
      () => validateKdfParams({ kdf: 1, iterations: 21, memory: 16, parallelism: 1 }),
      /iterations/i,
    );
    assert.throws(
      () => validateKdfParams({ kdf: 1, iterations: 2, memory: 14, parallelism: 1 }),
      /memory/i,
    );
    assert.throws(
      () => validateKdfParams({ kdf: 1, iterations: 2, memory: 1025, parallelism: 1 }),
      /memory/i,
    );
    assert.throws(
      () => validateKdfParams({ kdf: 1, iterations: 2, memory: 16, parallelism: 17 }),
      /parallelism/i,
    );

    await assert.rejects(
      () => deriveMasterKey('pw', 'a@example.test', { kdf: 0, iterations: 100 }),
      /5,000|5000|range/i,
    );
  });

  it('H1: stops KDF downgrade against saved account settings', () => {
    assert.throws(
      () =>
        assertKdfNotWeakened(
          { kdf: 1, iterations: 3, memory: 64, parallelism: 4 },
          { kdf: 0, iterations: 600000 },
        ),
      /weaker/i,
    );
    assert.throws(
      () =>
        assertKdfNotWeakened({ kdf: 0, iterations: 600000 }, { kdf: 0, iterations: 100000 }),
      /weaker|fewer/i,
    );
    assert.throws(
      () =>
        assertKdfNotWeakened(
          { kdf: 1, iterations: 3, memory: 64, parallelism: 4 },
          { kdf: 1, iterations: 3, memory: 32, parallelism: 4 },
        ),
      /weaker/i,
    );
    // Equal or stronger settings are allowed
    assert.doesNotThrow(() =>
      assertKdfNotWeakened({ kdf: 0, iterations: 600000 }, { kdf: 0, iterations: 600000 }),
    );
    assert.doesNotThrow(() =>
      assertKdfNotWeakened(
        { kdf: 0, iterations: 600000 },
        { kdf: 1, iterations: 3, memory: 64, parallelism: 4 },
      ),
    );
  });

  it('R6: flags PBKDF2 below 600,000 and Argon2id weaker than 3 passes or 64 MiB', () => {
    // PBKDF2: below 600,000 is weak; 600,000+ is recommended
    assert.equal(isWeakKdf({ kdf: 0, iterations: 5000 }), true);
    assert.equal(isWeakKdf({ kdf: 0, iterations: 599999 }), true);
    assert.equal(isWeakKdf({ kdf: 0, iterations: 600000 }), false);
    assert.equal(isWeakKdf({ kdf: 0, iterations: 1000000 }), false);

    // Argon2id: passes < 3 or memory < 64 is weak; 3 passes / 64 MiB+ is recommended
    assert.equal(isWeakKdf({ kdf: 1, iterations: 2, memory: 64, parallelism: 4 }), true);
    assert.equal(isWeakKdf({ kdf: 1, iterations: 3, memory: 63, parallelism: 4 }), true);
    assert.equal(isWeakKdf({ kdf: 1, iterations: 2, memory: 16, parallelism: 1 }), true);
    assert.equal(isWeakKdf({ kdf: 1, iterations: 3, memory: 64, parallelism: 4 }), false);
    assert.equal(isWeakKdf({ kdf: 1, iterations: 3, memory: 64, parallelism: 1 }), false);
    assert.equal(isWeakKdf({ kdf: 1, iterations: 4, memory: 128, parallelism: 4 }), false);

    // Exact KDF equality
    assert.equal(
      kdfParamsEqual({ kdf: 0, iterations: 100000 }, { kdf: 0, iterations: 100000 }),
      true,
    );
    assert.equal(
      kdfParamsEqual({ kdf: 0, iterations: 100000 }, { kdf: 0, iterations: 200000 }),
      false,
    );
    assert.equal(
      kdfParamsEqual(
        { kdf: 1, iterations: 2, memory: 32, parallelism: 4 },
        { kdf: 1, iterations: 2, memory: 32, parallelism: 4 },
      ),
      true,
    );
    assert.equal(
      kdfParamsEqual(
        { kdf: 1, iterations: 2, memory: 32, parallelism: 4 },
        { kdf: 1, iterations: 2, memory: 32, parallelism: 2 },
      ),
      false,
    );
    assert.equal(
      kdfParamsEqual(
        { kdf: 0, iterations: 100000 },
        { kdf: 1, iterations: 2, memory: 32, parallelism: 4 },
      ),
      false,
    );
  });

  it('HKDF-Expand stretches 32-byte master key into 64-byte enc+mac key', async () => {
    const mk = hexToBytes('120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    const stretched = await stretchMasterKey(mk);
    assert.equal(stretched.length, 64);
    const expectedEnc = nodeCrypto
      .createHmac('sha256', mk)
      .update(Buffer.from([0x65, 0x6e, 0x63, 0x01]))
      .digest();
    const expectedMac = nodeCrypto
      .createHmac('sha256', mk)
      .update(Buffer.from([0x6d, 0x61, 0x63, 0x01]))
      .digest();
    assert.deepEqual(stretched.slice(0, 32), new Uint8Array(expectedEnc));
    assert.deepEqual(stretched.slice(32, 64), new Uint8Array(expectedMac));
  });

  it('M4: login password hash matches independent Node crypto PBKDF2 vector', async () => {
    // Source: independent OpenSSL PBKDF2-SHA256 via Node node:crypto
    const mk = hexToBytes('120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    const expected = nodeCrypto.pbkdf2Sync(mk, 'password', 1, 32, 'sha256').toString('base64');
    const actual = await hashMasterPassword(mk, 'password');
    assert.equal(actual, expected);
    assert.equal(actual.includes('password'), false);
  });
});

describe('V1 EncType 2 (AES-256-CBC + HMAC-SHA256) (M4)', () => {
  const key64 = new Uint8Array(64);
  for (let i = 0; i < 64; i++) key64[i] = i + 1;

  it('matches independent OpenSSL AES-256-CBC + HMAC-SHA256 known-answer vector', async () => {
    // Source: independent OpenSSL AES-256-CBC + HMAC-SHA256 via Node node:crypto
    const fixedIv = new Uint8Array(16).fill(0x42);
    const pt = utf8ToBytes('vector-check');
    const cipher = nodeCrypto.createCipheriv('aes-256-cbc', key64.subarray(0, 32), fixedIv);
    const expectedCt = Buffer.concat([cipher.update(pt), cipher.final()]);
    const expectedMac = nodeCrypto
      .createHmac('sha256', key64.subarray(32, 64))
      .update(Buffer.concat([Buffer.from(fixedIv), expectedCt]))
      .digest();
    const expectedEnc = `2.${Buffer.from(fixedIv).toString('base64')}|${expectedCt.toString('base64')}|${expectedMac.toString('base64')}`;

    const actualEnc = await encryptV1(pt, key64, fixedIv);
    assert.equal(actualEnc, expectedEnc);

    const parsed = parseEncString(actualEnc);
    assert.equal(parsed.type, 2);
    assert.equal(await decryptV1String(actualEnc, key64), 'vector-check');
  });

  it('verifies MAC integrity BEFORE decrypting and rejects any tampering', async () => {
    const enc = await encryptV1(utf8ToBytes('integrity-test'), key64);
    const parts = enc.slice(2).split('|');
    assert.equal(parts.length, 3);

    const ct = Uint8Array.from(atob(parts[1]!), (c) => c.charCodeAt(0));
    ct[0] = (ct[0]! ^ 0x01) & 0xff;
    await assert.rejects(
      () => decryptV1(`2.${parts[0]}|${bytesToBase64(ct)}|${parts[2]}`, key64),
      /MAC|integrity/i,
    );

    const iv = Uint8Array.from(atob(parts[0]!), (c) => c.charCodeAt(0));
    iv[0] = (iv[0]! ^ 0x80) & 0xff;
    await assert.rejects(
      () => decryptV1(`2.${bytesToBase64(iv)}|${parts[1]}|${parts[2]}`, key64),
      /MAC|integrity/i,
    );

    const mac = Uint8Array.from(atob(parts[2]!), (c) => c.charCodeAt(0));
    mac[31] = (mac[31]! ^ 0x01) & 0xff;
    await assert.rejects(
      () => decryptV1(`2.${parts[0]}|${parts[1]}|${bytesToBase64(mac)}`, key64),
      /MAC|integrity/i,
    );
  });

  it('rejects unsupported or malformed EncString', async () => {
    await assert.rejects(() => decryptV1('0.abc|def', key64), /unsupported/i);
    await assert.rejects(() => decryptV1('2.onlyonepart', key64), /malformed|invalid/i);
  });
});

describe('V2 CBOR / COSE / XAES-256-GCM (H5, M1, minors)', () => {
  it('matches official C2SP XAES-256-GCM known-answer vector', async () => {
    // Source: https://c2sp.org/XAES-256-GCM
    const key = new Uint8Array(32).fill(0x01);
    const nonce = utf8ToBytes('ABCDEFGHIJKLMNOPQRSTUVWX');
    const pt = utf8ToBytes('XAES-256-GCM');
    const [aesKey, iv] = await xaesDerive(key, nonce, 'encrypt');
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(iv) },
        aesKey,
        toArrayBuffer(pt),
      ),
    );
    assert.equal(
      bytesToHex(ct),
      'ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271',
    );
  });

  it('H5: rejects deeply nested CBOR (>32 levels) without stack overflow', () => {
    // 40 nested 1-element CBOR arrays: 0x81 repeated 40 times + 0x00
    const deep = new Uint8Array(41);
    deep.fill(0x81, 0, 40);
    deep[40] = 0x00;
    assert.throws(() => cborDecode(deep), /depth/i);
  });

  it('minor: rejects unsafe CBOR negative integers near -2^53 and invalid hex', () => {
    // Major type 1, 8-byte uint = 2^53 - 1 (0x001fffffffffffff) -> -1 - (2^53 - 1) = -2^53 (unsafe)
    const badNeg = new Uint8Array([0x3b, 0x00, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert.throws(() => cborDecode(badNeg), /unsafe|precision/i);

    assert.throws(() => hexToBytes('zzzz'), /hex/i);
    assert.throws(() => hexToBytes('0g12'), /hex/i);
  });

  it('M1: enforces key_ops and requires legacy-key content type + 64-byte length in decryptV2LegacyKey', async () => {
    const kid = new Uint8Array(16).fill(0x11);
    const rawKey = new Uint8Array(32).fill(0x22);
    const makeUserKey = (ops: number[]) => {
      const raw = cborEncode(
        new Map<CborValue, CborValue>([
          [1, 4],
          [2, kid],
          [3, -70010],
          [4, ops],
          [-1, rawKey],
        ]),
      );
      const padLen = 69 - raw.length;
      const out = new Uint8Array(69);
      out.set(raw);
      out.fill(padLen, raw.length);
      return out;
    };

    const fullKey = makeUserKey([3, 4]);
    const encryptOnlyKey = makeUserKey([3]); // no op 4 (decrypt)
    assert.equal(isV2Key(fullKey), true);
    assert.equal(v2KeyId(fullKey), '11'.repeat(16));
    assert.equal(parseV2Key(fullKey).alg, -70010);

    const v1Key = new Uint8Array(64).fill(0x55);
    const wrapped = await wrapV1KeyWithV2(v1Key, fullKey);
    assert.deepEqual(await decryptV2LegacyKey(wrapped, fullKey), v1Key);

    // key_ops without decrypt (4) must be rejected
    await assert.rejects(() => decryptV2(wrapped, encryptOnlyKey), /key_ops|decrypt/i);

    // Wrong length (32 bytes instead of 64) wrapped as legacy-key must fail decryptV2LegacyKey
    const shortWrapped = await wrapV1KeyWithV2(new Uint8Array(32).fill(0x99), fullKey);
    await assert.rejects(() => decryptV2LegacyKey(shortWrapped, fullKey), /64/);

    // R4: wrong content-type (utf8-padded instead of legacy-key) must fail decryptV2LegacyKey
    const wrongContentType = await encryptV2Text('a'.repeat(63), fullKey);
    await assert.rejects(() => decryptV2LegacyKey(wrongContentType, fullKey), /legacy-key/i);

    // Seal & open V2 item
    const content = new Map<CborValue, CborValue>([
      ['name', 'Example Bank'],
      [
        'typeData',
        new Map<CborValue, CborValue>([
          ['type', 'login'],
          ['username', 'alice@example.test'],
          ['password', 'sup3r-s3cr3t'],
        ]),
      ],
    ]);
    const { envelope, key: cek } = await sealV2Item(content);
    const opened = await openV2Item(envelope, cek);
    assert.equal(opened.get('name'), 'Example Bank');
  });
});

describe('Vault decryption & per-item corruption isolation', () => {
  it('decrypts V1 and V2 items and isolates a corrupted item without breaking the vault', async () => {
    const masterKey = await deriveMasterKey('master-pass', 'alice@example.test', {
      kdf: 0,
      iterations: 5000,
    });
    const stretched = await stretchMasterKey(masterKey);

    const kid = new Uint8Array(16).fill(0x7a);
    const rawKey = new Uint8Array(32).fill(0x3b);
    const rawCoseKey = cborEncode(
      new Map<CborValue, CborValue>([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, rawKey],
      ]),
    );
    const padLen = 69 - rawCoseKey.length;
    const v2UserKey = new Uint8Array(69);
    v2UserKey.set(rawCoseKey);
    v2UserKey.fill(padLen, rawCoseKey.length);

    const wrappedUserKey = await encryptV1(v2UserKey, stretched);
    const unwrapped = await unwrapUserKey(wrappedUserKey, stretched);
    assert.equal(unwrapped.version, 2);

    const cipherKey = new Uint8Array(64).fill(0x44);
    const wrappedCipherKey = '7.' + bytesToBase64(await wrapV1KeyWithV2(cipherKey, v2UserKey));
    const { envelope, key: cek } = await sealV2Item(
      new Map<CborValue, CborValue>([
        ['name', 'GitHub'],
        [
          'typeData',
          new Map<CborValue, CborValue>([
            ['type', 'login'],
            ['username', 'dev@example.test'],
            ['password', 'gh-pass'],
            ['uris', [new Map<CborValue, CborValue>([['uri', 'https://github.com']])]],
          ]),
        ],
      ]),
    );
    const wrappedCek = await encryptV1(cek, cipherKey);
    const v2Cipher: RawCipher = {
      id: 'c-v2',
      type: 1,
      key: wrappedCipherKey,
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope: bytesToBase64(envelope),
      }),
      deletedDate: null,
    };

    const badCipher: RawCipher = {
      id: 'c-bad',
      type: 1,
      key: wrappedCipherKey,
      name: '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      deletedDate: null,
    };

    const items = await decryptVaultItems([v2Cipher, badCipher], unwrapped, unwrapped.version);
    assert.equal(items.length, 2);
    const g = items.find((i) => i.id === 'c-v2');
    assert.ok(g && !g.error && g.name === 'GitHub');
    const b = items.find((i) => i.id === 'c-bad');
    assert.ok(b && b.error);
  });
});
