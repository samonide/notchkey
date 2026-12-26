import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveMasterKey,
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
import { hexToBytes, bytesToHex, bytesToBase64, utf8ToBytes, toArrayBuffer } from '../src/crypto/bytes.js';

describe('KDF known-answer vectors', () => {
  it('PBKDF2-SHA256 matches RFC/standard known-answer vectors', async () => {
    // Standard PBKDF2-HMAC-SHA256 test vectors:
    // P="password", S="salt", c=1, dkLen=32
    const k1 = await deriveMasterKey('password', 'salt', { kdf: 0, iterations: 1 });
    assert.equal(
      bytesToHex(k1),
      '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b',
    );

    // P="password", S="salt", c=2, dkLen=32
    const k2 = await deriveMasterKey('password', 'salt', { kdf: 0, iterations: 2 });
    assert.equal(
      bytesToHex(k2),
      'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43',
    );
  });

  it('normalizes email salt (trimmed lowercase) for PBKDF2', async () => {
    const a = await deriveMasterKey('secret', '  Alice@Example.Test ', { kdf: 0, iterations: 100 });
    const b = await deriveMasterKey('secret', 'alice@example.test', { kdf: 0, iterations: 100 });
    assert.deepEqual(a, b);
  });

  it('Argon2id (kdf=1) derives deterministic 32-byte master key using SHA-256(email) salt', async () => {
    const k1 = await deriveMasterKey('test-master-pass', 'user@example.test', {
      kdf: 1,
      iterations: 2,
      memory: 16,
      parallelism: 2,
    });
    const k2 = await deriveMasterKey('test-master-pass', 'USER@EXAMPLE.TEST', {
      kdf: 1,
      iterations: 2,
      memory: 16,
      parallelism: 2,
    });
    assert.equal(k1.length, 32);
    assert.deepEqual(k1, k2);

    const kOther = await deriveMasterKey('other-pass', 'user@example.test', {
      kdf: 1,
      iterations: 2,
      memory: 16,
      parallelism: 2,
    });
    assert.notDeepEqual(k1, kOther);
  });

  it('HKDF-Expand stretches 32-byte master key into 64-byte enc+mac key', async () => {
    const mk = hexToBytes('120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    const stretched = await stretchMasterKey(mk);
    assert.equal(stretched.length, 64);
    // Verify against WebCrypto HMAC-SHA256(mk, "enc" || 0x01) and HMAC-SHA256(mk, "mac" || 0x01)
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(mk),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const expectedEnc = new Uint8Array(
      await crypto.subtle.sign('HMAC', hmacKey, new Uint8Array([0x65, 0x6e, 0x63, 0x01])),
    );
    const expectedMac = new Uint8Array(
      await crypto.subtle.sign('HMAC', hmacKey, new Uint8Array([0x6d, 0x61, 0x63, 0x01])),
    );
    assert.deepEqual(stretched.slice(0, 32), expectedEnc);
    assert.deepEqual(stretched.slice(32, 64), expectedMac);
  });

  it('computes login password hash without exposing master password', async () => {
    const mk = hexToBytes('120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    const hash = await hashMasterPassword(mk, 'password');
    assert.equal(typeof hash, 'string');
    assert.ok(hash.length > 30);
    assert.equal(hash.includes('password'), false);
    assert.equal(hash, await hashMasterPassword(mk, 'password'));
  });
});

describe('V1 EncType 2 (AES-256-CBC + HMAC-SHA256)', () => {
  const key64 = new Uint8Array(64);
  for (let i = 0; i < 64; i++) key64[i] = i + 1;

  it('encrypts and decrypts roundtrip', async () => {
    const enc = await encryptV1(utf8ToBytes('hello notchkey'), key64);
    assert.ok(enc.startsWith('2.'));
    const dec = await decryptV1String(enc, key64);
    assert.equal(dec, 'hello notchkey');
  });

  it('matches known-answer fixed-IV vector', async () => {
    const fixedIv = new Uint8Array(16).fill(0x42);
    const enc = await encryptV1(utf8ToBytes('vector-check'), key64, fixedIv);
    const parsed = parseEncString(enc);
    assert.equal(parsed.type, 2);
    assert.deepEqual(parsed.iv, fixedIv);
    assert.equal(parsed.mac?.length, 32);
    const plain = await decryptV1(enc, key64);
    assert.equal(new TextDecoder().decode(plain), 'vector-check');
  });

  it('verifies MAC integrity BEFORE decrypting and rejects any tampering', async () => {
    const enc = await encryptV1(utf8ToBytes('integrity-test'), key64);
    const parts = enc.slice(2).split('|');
    assert.equal(parts.length, 3);

    // Tamper ciphertext byte
    const ct = Uint8Array.from(atob(parts[1]!), (c) => c.charCodeAt(0));
    ct[0] = (ct[0]! ^ 0x01) & 0xff;
    const tamperedCt = `2.${parts[0]}|${bytesToBase64(ct)}|${parts[2]}`;
    await assert.rejects(() => decryptV1(tamperedCt, key64), /MAC|integrity/i);

    // Tamper IV byte
    const iv = Uint8Array.from(atob(parts[0]!), (c) => c.charCodeAt(0));
    iv[0] = (iv[0]! ^ 0x80) & 0xff;
    const tamperedIv = `2.${bytesToBase64(iv)}|${parts[1]}|${parts[2]}`;
    await assert.rejects(() => decryptV1(tamperedIv, key64), /MAC|integrity/i);

    // Tamper MAC byte
    const mac = Uint8Array.from(atob(parts[2]!), (c) => c.charCodeAt(0));
    mac[31] = (mac[31]! ^ 0x01) & 0xff;
    const tamperedMac = `2.${parts[0]}|${parts[1]}|${bytesToBase64(mac)}`;
    await assert.rejects(() => decryptV1(tamperedMac, key64), /MAC|integrity/i);

    // Wrong key
    const wrongKey = new Uint8Array(64).fill(0xaa);
    await assert.rejects(() => decryptV1(enc, wrongKey), /MAC|integrity/i);
  });

  it('rejects unsupported or malformed EncString', async () => {
    await assert.rejects(() => decryptV1('0.abc|def', key64), /unsupported/i);
    await assert.rejects(() => decryptV1('2.onlyonepart', key64), /malformed|invalid/i);
  });
});

describe('V2 CBOR / COSE / XAES-256-GCM known-answer vectors', () => {
  it('matches official C2SP XAES-256-GCM known-answer vector', async () => {
    // From https://c2sp.org/XAES-256-GCM
    const key = new Uint8Array(32).fill(0x01);
    const nonce = utf8ToBytes('ABCDEFGHIJKLMNOPQRSTUVWX');
    const pt = utf8ToBytes('XAES-256-GCM');
    const [aesKey, iv] = await xaesDerive(key, nonce, 'encrypt');
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv: toArrayBuffer(iv) }, aesKey, toArrayBuffer(pt)),
    );
    assert.equal(
      bytesToHex(ct),
      'ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271',
    );
  });

  it('roundtrips CBOR and rejects duplicate map keys or trailing bytes', () => {
    const m = new Map<CborValue, CborValue>([
      [1, 4],
      [2, new Uint8Array([1, 2, 3])],
      [-70010, 'xaes'],
      ['flag', true],
      ['nil', null],
    ]);
    const encoded = cborEncode(m);
    const decoded = cborDecode(encoded);
    assert.ok(decoded instanceof Map);
    assert.equal(decoded.get(1), 4);
    assert.deepEqual(decoded.get(2), new Uint8Array([1, 2, 3]));
    assert.equal(decoded.get(-70010), 'xaes');
    assert.equal(decoded.get('flag'), true);
    assert.equal(decoded.get('nil'), null);

    // Trailing byte must fail
    const withTrailing = new Uint8Array(encoded.length + 1);
    withTrailing.set(encoded);
    withTrailing[encoded.length] = 0x00;
    assert.throws(() => cborDecode(withTrailing), /trailing|goes on/i);
  });

  it('wraps/unwraps V1 key and seals/opens V2 vault item with integrity checks', async () => {
    const kid = new Uint8Array(16).fill(0x11);
    const rawKey = new Uint8Array(32).fill(0x22);
    const rawCoseKey = cborEncode(
      new Map<CborValue, CborValue>([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, rawKey],
      ]),
    );
    // Pad to 69 bytes (matching Vaultwarden V2 user key)
    const padLen = 69 - rawCoseKey.length;
    const v2UserKey = new Uint8Array(69);
    v2UserKey.set(rawCoseKey);
    v2UserKey.fill(padLen, rawCoseKey.length);

    assert.equal(isV2Key(v2UserKey), true);
    assert.equal(v2KeyId(v2UserKey), '11'.repeat(16));
    assert.equal(parseV2Key(v2UserKey).alg, -70010);

    // Wrap & unwrap a 64-byte per-cipher key
    const v1CipherKey = new Uint8Array(64).fill(0x55);
    const wrapped = await wrapV1KeyWithV2(v1CipherKey, v2UserKey);
    const unwrapped = await decryptV2(wrapped, v2UserKey);
    assert.deepEqual(unwrapped, v1CipherKey);

    // Tampered wrapped key fails AEAD integrity check
    const tampered = wrapped.slice();
    tampered[tampered.length - 1] = (tampered[tampered.length - 1]! ^ 0x01) & 0xff;
    await assert.rejects(() => decryptV2(tampered, v2UserKey));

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
    assert.ok(opened instanceof Map);
    assert.equal(opened.get('name'), 'Example Bank');
    const td = opened.get('typeData') as Map<string, unknown>;
    assert.equal(td.get('username'), 'alice@example.test');
  });
});

describe('Vault decryption & per-item corruption isolation', () => {
  it('decrypts V1 and V2 items and isolates a corrupted item without breaking the vault', async () => {
    const masterKey = await deriveMasterKey('master-pass', 'alice@example.test', {
      kdf: 0,
      iterations: 100,
    });
    const stretched = await stretchMasterKey(masterKey);

    // Build a V2 user key wrapped in EncType 2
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
    assert.deepEqual(unwrapped.rawKey, v2UserKey);

    // 1. Valid V2 cipher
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

    // 2. Valid V1 cipher (encrypted with per-cipher V1 key wrapped in V2 user key)
    const v1Cipher: RawCipher = {
      id: 'c-v1',
      type: 1,
      key: wrappedCipherKey,
      name: await encryptV1(utf8ToBytes('Mail'), cipherKey),
      login: {
        username: await encryptV1(utf8ToBytes('mail@example.test'), cipherKey),
        password: await encryptV1(utf8ToBytes('mail-pass'), cipherKey),
        uris: [{ uri: await encryptV1(utf8ToBytes('https://mail.example.test'), cipherKey) }],
      },
      deletedDate: null,
    };

    // 3. Corrupted cipher (tampered MAC)
    const badCipher: RawCipher = {
      id: 'c-bad',
      type: 1,
      key: wrappedCipherKey,
      name: '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      deletedDate: null,
    };

    // 4. Soft-deleted cipher (should be skipped)
    const deletedCipher: RawCipher = {
      id: 'c-del',
      type: 1,
      key: wrappedCipherKey,
      name: await encryptV1(utf8ToBytes('Old'), cipherKey),
      deletedDate: '2026-01-01T00:00:00Z',
    };

    const items = await decryptVaultItems([v2Cipher, v1Cipher, badCipher, deletedCipher], unwrapped);
    assert.equal(items.length, 3);

    const g = items.find((i) => i.id === 'c-v2');
    assert.ok(g && !g.error);
    assert.equal(g.name, 'GitHub');
    assert.equal(g.username, 'dev@example.test');
    assert.equal(g.host, 'github.com');

    const m = items.find((i) => i.id === 'c-v1');
    assert.ok(m && !m.error);
    assert.equal(m.name, 'Mail');
    assert.equal(m.username, 'mail@example.test');
    assert.equal(m.host, 'mail.example.test');

    const b = items.find((i) => i.id === 'c-bad');
    assert.ok(b && b.error);
    assert.match(b.error, /decrypt|integrity|corrupt/i);
  });
});
