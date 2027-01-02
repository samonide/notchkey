import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { cborEncode, sealV2Item, wrapV1KeyWithV2, type CborValue } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { computeTotp, decodeBase32, generateHotp, parseTotpInput } from '../src/crypto/totp.js';
import type { RawCipher, UnwrappedUserKey } from '../src/crypto/vault.js';
import type { WebExtApi } from '../src/platform/ext.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_PREFS,
  LOCAL_SYNC_CACHE,
  LOCAL_SYNC_STAMP,
} from '../src/platform/storage-keys.js';
import {
  computeTotpRemaining,
  formatRevisionDate,
  formatTotpCode,
  passkeyDetailText,
  renderPasswordHtml,
} from '../src/popup/detail-helpers.js';
import type {
  BgItemDetailResponse,
  BgRevealSecretResponse,
  BgTotpResponse,
  BgVerifyRepromptResponse,
} from '../src/types/messages.js';

function makeFakeExt(): {
  ext: WebExtApi;
  localMap: Map<string, unknown>;
  sessionMap: Map<string, unknown>;
} {
  const localMap = new Map<string, unknown>();
  const sessionMap = new Map<string, unknown>();
  const makeArea = (m: Map<string, unknown>) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      const out: Record<string, unknown> = {};
      if (!keys) {
        for (const [k, v] of m) out[k] = structuredClone(v);
        return out;
      }
      const list = Array.isArray(keys) ? keys : typeof keys === 'string' ? [keys] : Object.keys(keys);
      for (const k of list) {
        if (m.has(k)) out[k] = structuredClone(m.get(k));
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) m.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) m.delete(k);
    },
    async clear() {
      m.clear();
    },
  });

  const ext: WebExtApi = {
    storage: {
      local: makeArea(localMap),
      session: {
        ...makeArea(sessionMap),
        async setAccessLevel() {},
      },
    },
    alarms: {
      async create() {},
      async clear() {
        return true;
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
      async request() {
        return true;
      },
    },
    runtime: {
      id: 'test-ext-id',
      getURL: (p: string) => `chrome-extension://test-ext-id/${p}`,
      async sendMessage<T = unknown>() {
        return undefined as T;
      },
      onMessage: { addListener() {} },
    },
  };
  return { ext, localMap, sessionMap };
}

async function seedUnlockedVault(opts: {
  v2?: boolean;
  ciphers: (enc: (s: string) => Promise<string>, userKey: UnwrappedUserKey) => Promise<RawCipher[]>;
  now?: () => number;
  repromptTtlMs?: number;
  repromptBackoffMs?: number[];
  lockAt?: number | null;
}) {
  const { ext, localMap, sessionMap } = makeFakeExt();
  const email = 'detail@example.test';
  const password = 'Master-Test-Password-99!';
  const kdf = { kdf: 0 as const, iterations: 5000 };
  const mk = await deriveMasterKey(password, email, kdf);
  const stretched = await stretchMasterKey(mk);

  let userKey: UnwrappedUserKey;
  if (opts.v2) {
    const kid = new Uint8Array(16).fill(0x22);
    const k = new Uint8Array(32).fill(0x33);
    const rawCose = cborEncode(
      new Map<CborValue, CborValue>([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, k],
      ]),
    );
    const padLen = 69 - rawCose.length;
    const rawKey = new Uint8Array(69);
    rawKey.set(rawCose);
    rawKey.fill(padLen, rawCose.length);
    userKey = { version: 2, rawKey };
  } else {
    userKey = { version: 1, rawKey: new Uint8Array(64).fill(0x44) };
  }

  const wrappedUserKey = await encryptV1(userKey.rawKey, stretched);
  const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);
  const builtCiphers = await opts.ciphers(enc, userKey);

  localMap.set(LOCAL_ACCOUNT, {
    serverUrl: 'https://vault.example.test',
    email,
    kdf,
    wrappedUserKey,
    deviceId: 'dev-detail-test',
    encryptedRefreshToken: null,
  });
  localMap.set(LOCAL_PREFS, { stayDuration: '12h', theme: 'light' });
  localMap.set(LOCAL_SYNC_CACHE, { syncedAt: 1_700_000_000_000, ciphers: builtCiphers });
  localMap.set(LOCAL_SYNC_STAMP, 'stamp-1');

  sessionMap.set('userKeyB64', bytesToBase64(userKey.rawKey));
  sessionMap.set('userKeyVersion', userKey.version);
  sessionMap.set('accessToken', 'tok');
  sessionMap.set('lockAt', opts.lockAt !== undefined ? opts.lockAt : null);
  sessionMap.set('stayDuration', 'browser');

  let fetchCalls = 0;
  const controller = createBackgroundController(
    ext,
    async () => {
      fetchCalls++;
      throw new Error('Unexpected network call');
    },
    {
      now: opts.now,
      repromptTtlMs: opts.repromptTtlMs,
      repromptBackoffMs: opts.repromptBackoffMs,
    },
  );

  return {
    controller,
    ext,
    localMap,
    sessionMap,
    password,
    userKey,
    getFetchCalls: () => fetchCalls,
  };
}

function base32Encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

const TEST_SEED_10 = base32Encode(utf8ToBytes('HelloWorld'));
const TEST_SEED_20 = base32Encode(utf8ToBytes('12345678901234567890'));
const TEST_SEED_32 = base32Encode(utf8ToBytes('12345678901234567890123456789012'));
const TEST_SEED_64 = base32Encode(
  utf8ToBytes('1234567890123456789012345678901234567890123456789012345678901234'),
);

describe('RFC 4226 and RFC 6238 TOTP/HOTP known-answer tests', () => {
  it('matches RFC 4226 Appendix D table (counters 0..9, SHA-1, 6 digits)', async () => {
    const secret = utf8ToBytes('12345678901234567890');
    const expected = [
      '755224',
      '287082',
      '359152',
      '969429',
      '338314',
      '254676',
      '287922',
      '162583',
      '399871',
      '520489',
    ];
    for (let c = 0; c < expected.length; c++) {
      const code = await generateHotp(secret, c, { algorithm: 'SHA-1', digits: 6 });
      assert.equal(code, expected[c], `HOTP counter ${c}`);
    }
  });

  it('matches RFC 6238 Appendix B table for SHA-1, SHA-256, and SHA-512', async () => {
    // Base32 encodings of the exact ASCII test seeds from RFC 6238 Appendix B:
    // SHA-1:   "12345678901234567890" (20 bytes)
    // SHA-256: "12345678901234567890123456789012" (32 bytes)
    // SHA-512: "1234567890123456789012345678901234567890123456789012345678901234" (64 bytes)
    const sha1B32 = TEST_SEED_20;
    const sha256B32 = TEST_SEED_32;
    const sha512B32 = TEST_SEED_64;

    const vectors: Array<[number, string, string, string]> = [
      [59, '94287082', '46119246', '90693936'],
      [1111111109, '07081804', '68084774', '25091201'],
      [1111111111, '14050471', '67062674', '99943326'],
      [1234567890, '89005924', '91819424', '93441116'],
      [2000000000, '69279037', '90698825', '38618901'],
      [20000000000, '65353130', '77737706', '47863826'],
    ];

    for (const [sec, exp1, exp256, exp512] of vectors) {
      const r1 = await computeTotp(
        `otpauth://totp/Example:a?secret=${sha1B32}&algorithm=SHA1&digits=8&period=30`,
        sec * 1000,
      );
      assert.equal(r1.ok, true);
      if (r1.ok) assert.equal(r1.code, exp1, `SHA-1 @ ${sec}`);

      const r256 = await computeTotp(
        `otpauth://totp/Example:a?secret=${sha256B32}&algorithm=SHA256&digits=8&period=30`,
        sec * 1000,
      );
      assert.equal(r256.ok, true);
      if (r256.ok) assert.equal(r256.code, exp256, `SHA-256 @ ${sec}`);

      const r512 = await computeTotp(
        `otpauth://totp/Example:a?secret=${sha512B32}&algorithm=SHA512&digits=8&period=30`,
        sec * 1000,
      );
      assert.equal(r512.ok, true);
      if (r512.ok) assert.equal(r512.code, exp512, `SHA-512 @ ${sec}`);
    }
  });

  it('accepts spaces, dashes, lower case, and missing padding in Base32', () => {
    const spaced = TEST_SEED_10.toLowerCase().replace(/(.{4})/g, '$1-').replace(/-$/, '').replace('-', ' ');
    const a = decodeBase32(spaced);
    const b = decodeBase32(TEST_SEED_10);
    assert.ok(a && b);
    assert.deepEqual(a, b);
  });

  it('rejects HOTP, Steam, bad Base32, unknown params, and out-of-range settings without leaking the key', async () => {
    const secretMarker = TEST_SEED_10;
    const badInputs = [
      `otpauth://hotp/Test?secret=${secretMarker}&counter=0`,
      `steam://${secretMarker}`,
      `otpauth://totp/Test?secret=${secretMarker}&encoder=steam`,
      `otpauth://totp/Test?secret=${secretMarker}&algorithm=MD5`,
      `otpauth://totp/Test?secret=${secretMarker}&digits=5`,
      `otpauth://totp/Test?secret=${secretMarker}&digits=9`,
      `otpauth://totp/Test?secret=${secretMarker}&period=0`,
      `otpauth://totp/Test?secret=${secretMarker}&period=301`,
      `otpauth://totp/Test?secret=${secretMarker}&mystery=1`,
      'NOT-VALID-BASE32-0189!',
      'GEZD=GNBV',
      '',
    ];
    for (const input of badInputs) {
      const parsed = parseTotpInput(input);
      assert.equal(parsed.ok, false, `must reject: ${input}`);
      if (!parsed.ok) {
        assert.equal(parsed.reason.includes(secretMarker), false, 'error must never contain key');
      }
      const res = await computeTotp(input, 59_000);
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.reason.includes(secretMarker), false);
      }
    }
    const badB32 = await computeTotp('NOT-VALID-BASE32-0189!', 59_000);
    assert.equal(badB32.ok, false);
    if (!badB32.ok) {
      assert.equal(
        badB32.reason,
        'The key looks incomplete or has characters that don’t belong in it.',
      );
    }
  });
});

describe('V1 and V2 login detail, secret isolation, reprompt, and viewPassword', () => {
  it('returns V1 detail metadata without password, hidden field values, or 2FA key, and reveals one secret at a time', async () => {
    const PW = 'Fake-V1-Password-77!';
    const HIDDEN_A = 'Hidden-Alpha-Secret-11';
    const HIDDEN_B = 'Hidden-Beta-Secret-22';
    const TOTP_KEY = TEST_SEED_10;

    const env = await seedUnlockedVault({
      v2: false,
      now: () => 59_000,
      ciphers: async (enc) => [
        {
          id: 'v1-login',
          type: 1,
          favorite: true,
          name: await enc('Example Bank'),
          notes: await enc('Line one\nLine two <script>alert(1)</script>'),
          fields: [
            { name: await enc('Account'), value: await enc('Checking'), type: 0 },
            { name: await enc('PIN'), value: await enc(HIDDEN_A), type: 1 },
            { name: await enc('Recovery'), value: await enc(HIDDEN_B), type: 1 },
            { name: await enc('Paperless'), value: await enc('true'), type: 2 },
          ],
          login: {
            username: await enc('mira@bank.example'),
            password: await enc(PW),
            totp: await enc(TOTP_KEY),
            passwordRevisionDate: '2025-11-11T12:00:00Z',
            fido2Credentials: [{ credentialId: 'pk-1' }],
            uris: [
              { uri: await enc('https://bank.example/signin'), match: null },
              { uri: await enc('http://legacy.bank.example/login'), match: null },
              { uri: await enc('bank.example'), match: null },
              { uri: await enc('androidapp://com.bank.example'), match: null },
            ],
          },
          deletedDate: null,
        },
      ],
    });

    // getState / VaultItemSummary never includes secrets
    const st = await env.controller.handleMessage({ type: 'getState' });
    assert.equal(st.ok, true);
    const stJson = JSON.stringify(st);
    assert.equal(stJson.includes(PW), false);
    assert.equal(stJson.includes(HIDDEN_A), false);
    assert.equal(stJson.includes(TOTP_KEY), false);

    // getItemDetail returns metadata only
    const det = (await env.controller.handleItemMessage({
      type: 'getItemDetail',
      itemId: 'v1-login',
    })) as BgItemDetailResponse;
    assert.equal(det.ok, true);
    const detJson = JSON.stringify(det);
    assert.equal(detJson.includes(PW), false, 'detail must not contain password');
    assert.equal(detJson.includes(HIDDEN_A), false, 'detail must not contain hidden field A');
    assert.equal(detJson.includes(HIDDEN_B), false, 'detail must not contain hidden field B');
    assert.equal(detJson.includes(TOTP_KEY), false, 'detail must not contain TOTP key');
    if (det.ok) {
      assert.equal(det.detail.hasPassword, true);
      assert.equal(det.detail.hasTotp, true);
      assert.equal(det.detail.hasPasskey, true);
      assert.equal(det.detail.uris.length, 4);
      assert.equal(det.detail.uris[0]?.missingHttps, false);
      assert.equal(det.detail.uris[1]?.missingHttps, true);
      assert.equal(det.detail.uris[2]?.missingHttps, false);
      assert.equal(det.detail.uris[3]?.missingHttps, false);
      assert.equal(det.detail.passwordRevisionDate, '2025-11-11T12:00:00Z');
      assert.equal(det.detail.fields.length, 4);
      assert.equal(det.detail.fields[1]?.type, 'hidden');
      assert.equal('value' in det.detail.fields[1]!, false);
    }

    // revealItemSecret returns ONLY the requested field
    const pwRes = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'v1-login',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.deepEqual(pwRes, { ok: true, value: PW });
    assert.equal(JSON.stringify(pwRes).includes(HIDDEN_A), false);

    const fieldRes = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'v1-login',
      target: { kind: 'field', index: 1 },
    })) as BgRevealSecretResponse;
    assert.deepEqual(fieldRes, { ok: true, value: HIDDEN_A });
    assert.equal(JSON.stringify(fieldRes).includes(PW), false);
    assert.equal(JSON.stringify(fieldRes).includes(HIDDEN_B), false);

    // getItemTotp returns ONLY code + metadata, never the key
    const totpRes = (await env.controller.handleItemMessage({
      type: 'getItemTotp',
      itemId: 'v1-login',
    })) as BgTotpResponse;
    assert.equal(totpRes.ok, true);
    assert.equal(JSON.stringify(totpRes).includes(TOTP_KEY), false);
    if (totpRes.ok) {
      assert.equal(totpRes.digits, 6);
      assert.equal(totpRes.period, 30);
      assert.equal(totpRes.validUntil, 60_000);
      assert.match(totpRes.code, /^\d{6}$/);
    }
  });

  it('decrypts V2 sealed login items with password, TOTP, notes, and hidden fields', async () => {
    const PW = 'Fake-V2-Password-88!';
    const HIDDEN = 'V2-Hidden-Code-55';
    const TOTP_KEY = TEST_SEED_20;

    const env = await seedUnlockedVault({
      v2: true,
      now: () => 59_000,
      ciphers: async (_enc, userKey) => {
        const cipherKey = new Uint8Array(64).fill(0x55);
        const wrappedKey = '7.' + bytesToBase64(await wrapV1KeyWithV2(cipherKey, userKey.rawKey));
        const { envelope, key: cek } = await sealV2Item(
          new Map<CborValue, CborValue>([
            ['name', 'V2 Login'],
            ['notes', 'V2 note body'],
            [
              'fields',
              [
                new Map<CborValue, CborValue>([
                  ['name', 'Secret PIN'],
                  ['value', HIDDEN],
                  ['type', 1],
                ]),
              ],
            ],
            [
              'typeData',
              new Map<CborValue, CborValue>([
                ['type', 'login'],
                ['username', 'v2@example.test'],
                ['password', PW],
                ['totp', `otpauth://totp/V2?secret=${TOTP_KEY}&digits=8&period=30`],
                ['uris', [new Map<CborValue, CborValue>([['uri', 'https://v2.example.test'], ['match', null]])]],
              ]),
            ],
          ]),
        );
        const wrappedCek = await encryptV1(cek, cipherKey);
        return [
          {
            id: 'v2-login',
            type: 1,
            key: wrappedKey,
            data: JSON.stringify({
              format_version: 1,
              wrapped_cek: wrappedCek,
              envelope: bytesToBase64(envelope),
            }),
            deletedDate: null,
          },
        ];
      },
    });

    const det = (await env.controller.handleItemMessage({
      type: 'getItemDetail',
      itemId: 'v2-login',
    })) as BgItemDetailResponse;
    assert.equal(det.ok, true);
    assert.equal(JSON.stringify(det).includes(PW), false);
    assert.equal(JSON.stringify(det).includes(HIDDEN), false);
    assert.equal(JSON.stringify(det).includes(TOTP_KEY), false);

    const pwRes = await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'v2-login',
      target: { kind: 'password' },
    });
    assert.deepEqual(pwRes, { ok: true, value: PW });

    const fieldRes = await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'v2-login',
      target: { kind: 'field', index: 0 },
    });
    assert.deepEqual(fieldRes, { ok: true, value: HIDDEN });

    const totpRes = (await env.controller.handleItemMessage({
      type: 'getItemTotp',
      itemId: 'v2-login',
    })) as BgTotpResponse;
    assert.equal(totpRes.ok, true);
    if (totpRes.ok) {
      assert.equal(totpRes.code, '94287082');
      assert.equal(totpRes.digits, 8);
    }
  });

  it('enforces reprompt in background: single item, local verify, backoff, 60s expiry, leave, and lock', async () => {
    let clock = 1_000_000;
    const lockAt = clock + 3_600_000;
    const env = await seedUnlockedVault({
      v2: false,
      now: () => clock,
      repromptTtlMs: 60_000,
      repromptBackoffMs: [500, 1000],
      lockAt,
      ciphers: async (enc) => [
        {
          id: 'rep-1',
          type: 1,
          reprompt: 1,
          name: await enc('Protected 1'),
          login: {
            username: await enc('u1'),
            password: await enc('Pass-Rep-1'),
            totp: await enc(TEST_SEED_10),
            uris: [],
          },
          deletedDate: null,
        },
        {
          id: 'rep-2',
          type: 1,
          reprompt: 1,
          name: await enc('Protected 2'),
          login: {
            username: await enc('u2'),
            password: await enc('Pass-Rep-2'),
            uris: [],
          },
          deletedDate: null,
        },
      ],
    });

    // Blocked before verify
    const blockedPw = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-1',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(blockedPw.ok, false);
    if (!blockedPw.ok) assert.equal(blockedPw.reason, 'reprompt_required');

    const blockedTotp = (await env.controller.handleItemMessage({
      type: 'getItemTotp',
      itemId: 'rep-1',
    })) as BgTotpResponse;
    assert.equal(blockedTotp.ok, false);
    if (!blockedTotp.ok) assert.equal(blockedTotp.reason, 'reprompt_required');

    // Wrong password triggers backoff
    const wrong = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-1',
      masterPassword: 'wrong-password',
    })) as BgVerifyRepromptResponse;
    assert.equal(wrong.ok, false);
    if (!wrong.ok) assert.equal(wrong.reason, 'wrong_password');

    const throttled = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-1',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(throttled.ok, false);
    if (!throttled.ok) assert.equal(throttled.reason, 'rate_limited');

    // After cooldown, correct password succeeds locally with zero network calls and unchanged lockAt
    clock += 600;
    const okVerify = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-1',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(okVerify.ok, true);
    assert.equal(env.getFetchCalls(), 0, 'reprompt verify must make zero network calls');
    assert.equal(env.sessionMap.get('lockAt'), lockAt, 'reprompt must not change lockAt');

    // Allowance works for rep-1
    const okPw = await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-1',
      target: { kind: 'password' },
    });
    assert.deepEqual(okPw, { ok: true, value: 'Pass-Rep-1' });

    // Allowance does NOT cover rep-2
    const otherBlocked = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-2',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(otherBlocked.ok, false);
    if (!otherBlocked.ok) assert.equal(otherBlocked.reason, 'reprompt_required');

    // Allowance expires after 60s (blocks both password and 2FA code)
    clock += 60_000;
    const expired = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-1',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(expired.ok, false);
    if (!expired.ok) assert.equal(expired.reason, 'reprompt_required');
    const expiredTotp = (await env.controller.handleItemMessage({
      type: 'getItemTotp',
      itemId: 'rep-1',
    })) as BgTotpResponse;
    assert.equal(expiredTotp.ok, false);
    if (!expiredTotp.ok) assert.equal(expiredTotp.reason, 'reprompt_required');

    // Verify again, then clearReprompt ends it
    const okVerify2 = await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-1',
      masterPassword: env.password,
    });
    assert.equal(okVerify2.ok, true);
    await env.controller.handleItemMessage({ type: 'clearReprompt', itemId: 'rep-1' });
    const afterLeave = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-1',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(afterLeave.ok, false);
    if (!afterLeave.ok) assert.equal(afterLeave.reason, 'reprompt_required');

    // Verify again, then lock ends it
    await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-1',
      masterPassword: env.password,
    });
    await env.controller.handleMessage({ type: 'lock' });
    const afterLock = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'rep-1',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(afterLock.ok, false);
    if (!afterLock.ok) assert.equal(afterLock.reason, 'locked');
  });

  it('enforces viewPassword: false and fails closed on unknown protection values', async () => {
    const env = await seedUnlockedVault({
      v2: false,
      ciphers: async (enc) => [
        {
          id: 'shared-hidden',
          type: 1,
          viewPassword: false,
          name: await enc('Shared App'),
          fields: [{ name: await enc('Secret PIN'), value: await enc('Hidden-Shared-Pin'), type: 1 }],
          login: {
            username: await enc('team@example.test'),
            password: await enc('Hidden-Shared-Pass'),
            totp: await enc(TEST_SEED_10),
            uris: [],
          },
          deletedDate: null,
        },
        {
          id: 'odd-reprompt',
          type: 1,
          reprompt: 99,
          name: await enc('Odd Reprompt'),
          login: {
            username: await enc('odd@example.test'),
            password: await enc('Odd-Pass'),
            uris: [],
          },
          deletedDate: null,
        },
      ],
    });

    const denied = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'shared-hidden',
      target: { kind: 'password' },
    })) as BgRevealSecretResponse;
    assert.equal(denied.ok, false);
    if (!denied.ok) assert.equal(denied.reason, 'view_password_denied');
    assert.equal(JSON.stringify(denied).includes('Hidden-Shared-Pass'), false);

    const deniedField = (await env.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 'shared-hidden',
      target: { kind: 'field', index: 0 },
    })) as BgRevealSecretResponse;
    assert.equal(deniedField.ok, false);
    if (!deniedField.ok) assert.equal(deniedField.reason, 'view_password_denied');
    assert.equal(JSON.stringify(deniedField).includes('Hidden-Shared-Pin'), false);

    // viewPassword: false still allows live 2FA codes because the key never leaves the background.
    const allowedTotp = (await env.controller.handleItemMessage({
      type: 'getItemTotp',
      itemId: 'shared-hidden',
    })) as BgTotpResponse;
    assert.equal(allowedTotp.ok, true);
    assert.equal(JSON.stringify(allowedTotp).includes(TEST_SEED_10), false);
    if (allowedTotp.ok) assert.match(allowedTotp.code, /^\d{6}$/);

    const odd = (await env.controller.handleItemMessage({
      type: 'getItemDetail',
      itemId: 'odd-reprompt',
    })) as BgItemDetailResponse;
    assert.equal(odd.ok, false);
    if (!odd.ok) assert.equal(odd.reason, 'invalid_protection');
  });

  it('drops answer with locked if lock happens while verifyReprompt KDF is running', async () => {
    const env = await seedUnlockedVault({
      v2: false,
      ciphers: async (enc) => [
        {
          id: 'race-1',
          type: 1,
          reprompt: 1,
          name: await enc('Race Login'),
          login: {
            username: await enc('race@example.test'),
            password: await enc('Race-Secret-Pass'),
            uris: [],
          },
          deletedDate: null,
        },
      ],
    });

    const verifyPromise = env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'race-1',
      masterPassword: env.password,
    });
    const lockPromise = env.controller.handleMessage({ type: 'lock' });
    const [verifyRes, lockRes] = await Promise.all([verifyPromise, lockPromise]);
    assert.equal(lockRes.ok, true);
    assert.equal(verifyRes.ok, false);
    if (!verifyRes.ok) assert.equal(verifyRes.reason, 'locked');
  });

  it('omits V1 URIs with a mismatched uriChecksum and reports omittedUriCount', async () => {
    const badUri = 'https://tampered.example/login';
    const goodUri = 'https://valid.example/login';
    const env = await seedUnlockedVault({
      v2: false,
      ciphers: async (enc) => [
        {
          id: 'bad-cs-1',
          type: 1,
          name: await enc('Checksum Item'),
          login: {
            username: await enc('cs@example.test'),
            password: await enc('Cs-Pass-1!'),
            uris: [
              { uri: await enc(goodUri), match: null },
              {
                uri: await enc(badUri),
                match: null,
                uriChecksum: await enc('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
              },
            ],
          },
          deletedDate: null,
        },
      ],
    });

    const det = (await env.controller.handleItemMessage({
      type: 'getItemDetail',
      itemId: 'bad-cs-1',
    })) as BgItemDetailResponse;
    assert.equal(det.ok, true);
    assert.equal(JSON.stringify(det).includes(badUri), false, 'bad checksum URI must be omitted');
    if (det.ok) {
      assert.equal(det.detail.uris.length, 1);
      assert.equal(det.detail.uris[0]?.uri, goodUri);
      assert.equal(det.detail.omittedUriCount, 1);
    }
  });

  it('allows only one verifyReprompt at a time, refuses parallel calls, and frees slot on delay/error/lock', async () => {
    let clock = 2_000_000;
    const env = await seedUnlockedVault({
      v2: false,
      now: () => clock,
      repromptBackoffMs: [500, 1000],
      ciphers: async (enc) => [
        {
          id: 'par-1',
          type: 1,
          reprompt: 1,
          name: await enc('Parallel Protected'),
          login: {
            username: await enc('u@par.example'),
            password: await enc('Par-Pass-1!'),
            uris: [],
          },
          deletedDate: null,
        },
      ],
    });

    const results = (await Promise.all([
      env.controller.handleItemMessage({ type: 'verifyReprompt', itemId: 'par-1', masterPassword: 'wrong-1' }),
      env.controller.handleItemMessage({ type: 'verifyReprompt', itemId: 'par-1', masterPassword: 'wrong-2' }),
      env.controller.handleItemMessage({ type: 'verifyReprompt', itemId: 'par-1', masterPassword: 'wrong-3' }),
    ])) as BgVerifyRepromptResponse[];

    const wrongCount = results.filter((r) => !r.ok && r.reason === 'wrong_password').length;
    const rateLimited = results.filter((r) => !r.ok && r.reason === 'rate_limited');
    assert.equal(wrongCount, 1, `expected 1 wrong_password, got ${JSON.stringify(results)}`);
    assert.equal(rateLimited.length, 2, `expected 2 rate_limited, got ${JSON.stringify(results)}`);
    for (const r of rateLimited) {
      if (!r.ok) {
        assert.equal(r.error, 'Already checking. Wait a moment and try again.');
        assert.ok(typeof r.retryAfterMs === 'number' && r.retryAfterMs > 0);
      }
    }

    // After backoff delay, correct password succeeds
    clock += 600;
    const ok = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'par-1',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(ok.ok, true);

    // Error (missing item) frees slot
    const missing = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'does-not-exist',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(missing.ok, false);
    const afterMissing = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'par-1',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(afterMissing.ok, true);

    // Lock during verify frees slot
    const [midLockVerify] = await Promise.all([
      env.controller.handleItemMessage({ type: 'verifyReprompt', itemId: 'par-1', masterPassword: env.password }),
      env.controller.handleMessage({ type: 'lock' }),
    ]);
    assert.equal(midLockVerify.ok, false);
    const afterLock = (await env.controller.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'par-1',
      masterPassword: env.password,
    })) as BgVerifyRepromptResponse;
    assert.equal(afterLock.ok, false);
    if (!afterLock.ok) assert.equal(afterLock.reason, 'locked', 'slot must be freed after lock');
  });
});

describe('Popup detail formatting helpers', () => {
  it('formats 6, 7, and 8 digit TOTP codes in groups', () => {
    assert.equal(formatTotpCode('123456'), '123 456');
    assert.equal(formatTotpCode('1234567'), '123 4567');
    assert.equal(formatTotpCode('12345678'), '1234 5678');
  });

  it('escapes HTML, distinguishes letters/digits/symbols (incl. Unicode letters), and marks leading/trailing spaces', () => {
    const html = renderPasswordHtml(' a1żóe\u0301_.,!<img src=x> ');
    assert.equal(html.includes('<img'), false);
    assert.equal(html.includes('&lt;'), true);
    assert.equal(html.includes('<b class="d">1</b>'), true);
    assert.equal(html.includes('<span class="s">ż</span>'), false);
    assert.equal(html.includes('<span class="s">ó</span>'), false);
    assert.equal(html.includes('<span class="s">\u0301</span>'), false);
    assert.equal(html.includes('<span class="s">_</span>'), true);
    assert.equal(html.includes('<span class="s">.</span>'), true);
    assert.equal(html.includes('<span class="s">,</span>'), true);
    assert.equal(html.includes('<span class="s">!</span>'), true);
    assert.equal(html.startsWith('<span class="pw-sp"> </span>'), true);
    assert.equal(html.endsWith('<span class="pw-sp"> </span>'), true);
  });

  it('formats valid revision dates and rejects missing/garbage dates', () => {
    assert.equal(formatRevisionDate('2025-11-11T00:00:00Z'), '11 November 2025');
    assert.equal(formatRevisionDate(null), null);
    assert.equal(formatRevisionDate('not-a-date'), null);
  });

  it('computes TOTP remaining seconds and clamped ratio', () => {
    const r = computeTotpRemaining(60_000, 30, 45_000);
    assert.equal(r.secondsLeft, 15);
    assert.equal(r.ratio, 0.5);
  });

  it('gates passkey detail copy on whether opt-in passkeys are enabled', () => {
    assert.equal(passkeyDetailText(true), 'Saved in vault. Passkey sign-in is on.');
    assert.equal(
      passkeyDetailText(false),
      'Saved in vault. Turn on Passkeys in Settings to use it.',
    );
  });
});
