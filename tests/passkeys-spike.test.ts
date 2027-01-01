import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { concatBytes, toArrayBuffer } from '../src/crypto/bytes.js';
import { cborDecode } from '../src/crypto/cose.js';
import {
  base64UrlToBytes,
  derToRawEcdsaSig,
  sha256,
  WEBAUTHN_FLAG_AT,
  WEBAUTHN_FLAG_UP,
} from '../spike/passkeys/cbor-webauthn.js';
import {
  createFallbackPasskeyBridge,
  DEFAULT_PASSKEY_BRIDGE_CONFIG,
  FallbackRequestedError,
  type NativeCredentialsTransport,
  type PasskeyBridgeConfig,
  type PasskeyVaultPort,
} from '../spike/passkeys/fallback-bridge.js';
import {
  createPasskeyAssertion,
  createPasskeyCredentialRecord,
  Fido2RecordError,
  parseFido2Credential,
  serializeFido2Credential,
  toPublicFido2Summary,
} from '../spike/passkeys/fido2-record.js';
import { isIpLiteral, validateRpId } from '../spike/passkeys/rp-id.js';

const testRegDomain = (host: string): string | null => {
  const lower = host.toLowerCase();
  if (lower === 'co.uk' || lower === 'github.io' || lower === 'com' || lower === 'example.test') {
    return null;
  }
  const parts = lower.split('.');
  if (parts.length <= 2) return lower;
  const tail2 = parts.slice(-2).join('.');
  if (tail2 === 'example.test' || tail2 === 'co.uk' || tail2 === 'github.io') {
    return parts.slice(-3).join('.');
  }
  return tail2;
};

describe('T2 #4 passkeys spike: RP ID & origin security', () => {
  it('accepts https exact/suffix RP IDs and http://localhost loopback', () => {
    assert.deepEqual(
      validateRpId('https://login.app.example.test/auth', 'app.example.test', testRegDomain),
      {
        ok: true,
        rpId: 'app.example.test',
        origin: 'https://login.app.example.test',
        originHost: 'login.app.example.test',
      },
    );
    assert.deepEqual(
      validateRpId('https://app.example.test:8443/', undefined, testRegDomain),
      {
        ok: true,
        rpId: 'app.example.test',
        origin: 'https://app.example.test:8443',
        originHost: 'app.example.test',
      },
    );
    assert.deepEqual(
      validateRpId('http://localhost:3000/login', 'localhost', testRegDomain),
      {
        ok: true,
        rpId: 'localhost',
        origin: 'http://localhost:3000',
        originHost: 'localhost',
      },
    );
  });

  it('rejects insecure origins, IP literal RP IDs, public suffixes, and cross-site mismatches', () => {
    assert.equal(isIpLiteral('127.0.0.1'), true);
    assert.equal(isIpLiteral('[::1]'), true);
    assert.equal(isIpLiteral('app.example.test'), false);

    assert.deepEqual(validateRpId('http://app.example.test/', 'app.example.test', testRegDomain), {
      ok: false,
      code: 'insecure_origin',
    });
    assert.deepEqual(validateRpId('http://127.0.0.1:8080/', '127.0.0.1', testRegDomain), {
      ok: false,
      code: 'ip_literal_rp_id',
    });
    assert.deepEqual(validateRpId('https://[::1]/', '[::1]', testRegDomain), {
      ok: false,
      code: 'ip_literal_rp_id',
    });
    assert.deepEqual(validateRpId('https://app.example.test/', 'example.test', testRegDomain), {
      ok: false,
      code: 'public_suffix_rp_id',
    });
    assert.deepEqual(validateRpId('https://shop.co.uk/', 'co.uk', testRegDomain), {
      ok: false,
      code: 'public_suffix_rp_id',
    });
    assert.deepEqual(validateRpId('https://app.example.test/', 'com', testRegDomain), {
      ok: false,
      code: 'public_suffix_rp_id',
    });
    assert.deepEqual(validateRpId('https://evil-app.example.test/', 'app.example.test', testRegDomain), {
      ok: false,
      code: 'rp_id_mismatch',
    });
    assert.deepEqual(validateRpId('javascript:alert(1)', 'example.test', testRegDomain), {
      ok: false,
      code: 'invalid_origin',
    });
  });
});

describe('T2 #4 passkeys spike: ES256 WebAuthn crypto & fido2Credentials schema', () => {
  it('completes create + get round-trip with WebCrypto-verifiable DER signature and valid attestationObject', async () => {
    const challenge = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const created = await createPasskeyCredentialRecord({
      rpId: 'app.example.test',
      rpName: 'Demo App',
      origin: 'https://login.app.example.test',
      challenge,
      userHandle: new Uint8Array([9, 10, 11]),
      userName: 'alex@example.test',
      userDisplayName: 'Alex Demo',
      fmt: 'none',
      now: new Date('2027-01-01T00:00:00.000Z'),
    });

    // Validate Bitwarden/Vaultwarden fido2Credentials schema round-trip.
    const serialized = serializeFido2Credential(created.record);
    const parsed = parseFido2Credential(JSON.parse(JSON.stringify(serialized)));
    assert.deepEqual(parsed, serialized);
    assert.equal(parsed.keyType, 'public-key');
    assert.equal(parsed.keyAlgorithm, 'ECDSA');
    assert.equal(parsed.keyCurve, 'P-256');
    assert.equal(parsed.counter, '0');
    assert.equal(parsed.discoverable, 'true');

    // Secret-free summary must never include keyValue or userHandle.
    const summary = toPublicFido2Summary(parsed);
    assert.equal('keyValue' in summary, false);
    assert.equal('userHandle' in summary, false);
    assert.equal(JSON.stringify(summary).includes(parsed.keyValue), false);

    // Inspect decoded CBOR attestationObject.
    const att = cborDecode(created.attestationObject) as Map<unknown, unknown>;
    assert.equal(att.get('fmt'), 'none');
    const attAuthData = att.get('authData') as Uint8Array;
    assert.ok(attAuthData instanceof Uint8Array);
    assert.equal((attAuthData[32]! & (WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_AT)), WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_AT);

    // Real WebAuthn assertion verified with WebCrypto public key.
    const assertChallenge = new Uint8Array([21, 22, 23, 24, 25]);
    const assertion = await createPasskeyAssertion({
      record: parsed,
      rpId: 'app.example.test',
      origin: 'https://login.app.example.test',
      challenge: assertChallenge,
    });
    assert.equal(assertion.nextCounter, '1');
    assert.equal(assertion.credentialId, parsed.credentialId);

    const verifyKey = await crypto.subtle.importKey(
      'jwk',
      created.publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const signedData = concatBytes(
      assertion.authenticatorData,
      await sha256(assertion.clientDataJson),
    );
    const rawSig = derToRawEcdsaSig(assertion.signature);
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      toArrayBuffer(rawSig),
      toArrayBuffer(signedData),
    );
    assert.equal(valid, true);
  });

  it('supports packed self-attestation and never echoes keyValue in schema/RP errors', async () => {
    const created = await createPasskeyCredentialRecord({
      rpId: 'app.example.test',
      origin: 'https://app.example.test',
      challenge: new Uint8Array([42, 43]),
      fmt: 'packed',
    });
    const att = cborDecode(created.attestationObject) as Map<unknown, unknown>;
    assert.equal(att.get('fmt'), 'packed');
    const attStmt = att.get('attStmt') as Map<unknown, unknown>;
    assert.equal(attStmt.get('alg'), -7);
    assert.ok(attStmt.get('sig') instanceof Uint8Array);

    assert.throws(
      () =>
        serializeFido2Credential({
          ...created.record,
          keyValue: 'not!valid!base64url!secret-key',
        }),
      (err: unknown) => {
        assert.ok(err instanceof Fido2RecordError && err.code === 'invalid_key_value');
        assert.equal(err.message.includes('secret-key'), false);
        return true;
      },
    );
    await assert.rejects(
      () =>
        createPasskeyAssertion({
          record: created.record,
          rpId: 'other.example.test',
          origin: 'https://other.example.test',
          challenge: new Uint8Array([1, 2]),
        }),
      (err: unknown) => {
        assert.ok(err instanceof Fido2RecordError && err.code === 'rp_id_mismatch');
        assert.equal(err.message.includes(created.record.keyValue), false);
        return true;
      },
    );
  });
});

describe('T2 #4 passkeys spike: fallback-safe interceptor contract', () => {
  it('delegates directly to native on every fallback condition and never swallows native errors', async () => {
    const { record } = await createPasskeyCredentialRecord({
      rpId: 'app.example.test',
      origin: 'https://app.example.test',
      challenge: new Uint8Array([7, 8, 9]),
    });
    const credIdBytes = base64UrlToBytes(record.credentialId);

    const nativeCalls: string[] = [];
    const trace: Array<{ op: string; path: string; reason?: string }> = [];
    let nextNativeError: Error | null = null;
    const native: NativeCredentialsTransport = {
      async create() {
        nativeCalls.push('create');
        if (nextNativeError) throw nextNativeError;
        return { kind: 'native-create' };
      },
      async get() {
        nativeCalls.push('get');
        if (nextNativeError) throw nextNativeError;
        return { kind: 'native-get' };
      },
    };

    let config: PasskeyBridgeConfig = { ...DEFAULT_PASSKEY_BRIDGE_CONFIG, registrableDomain: testRegDomain };
    let unlocked = true;
    let stored = [record];
    let vaultBehavior: 'ok' | 'user_chose_native' | 'user_cancelled' | 'throw_fallback' = 'ok';

    const vault: PasskeyVaultPort = {
      isUnlocked: () => unlocked,
      listForRpId: () => stored,
      async handleCreate() {
        if (vaultBehavior === 'throw_fallback') throw new FallbackRequestedError('user_chose_native');
        if (vaultBehavior !== 'ok') return { kind: 'fallback', reason: vaultBehavior };
        return { kind: 'credential', value: { kind: 'vault-create' } };
      },
      async handleGet() {
        if (vaultBehavior === 'throw_fallback') throw new FallbackRequestedError('user_chose_native');
        if (vaultBehavior !== 'ok') return { kind: 'fallback', reason: vaultBehavior };
        return { kind: 'credential', value: { kind: 'vault-get' } };
      },
    };

    const bridge = createFallbackPasskeyBridge({
      getConfig: () => config,
      native,
      vault,
      onTrace: (e) => trace.push(e),
    });

    const createOpts = { publicKey: { rp: { id: 'app.example.test' }, challenge: new Uint8Array([1]) } };
    const getOpts = { publicKey: { rpId: 'app.example.test', challenge: new Uint8Array([1]) } };

    // (a) Default OFF -> native.
    assert.deepEqual(await bridge.get('https://app.example.test', getOpts), { kind: 'native-get' });
    assert.equal(trace.at(-1)?.reason, 'disabled');

    // (b) Site excluded -> native.
    config = { enabled: true, excludedSites: ['app.example.test'], registrableDomain: testRegDomain };
    assert.deepEqual(await bridge.get('https://sub.app.example.test', getOpts), { kind: 'native-get' });
    assert.equal(trace.at(-1)?.reason, 'site_excluded');

    // (c) Locked -> native.
    config = { enabled: true, excludedSites: [], registrableDomain: testRegDomain };
    unlocked = false;
    assert.deepEqual(await bridge.create('https://app.example.test', createOpts), { kind: 'native-create' });
    assert.equal(trace.at(-1)?.reason, 'locked');
    unlocked = true;

    // (d) Conditional/no match -> native.
    stored = [];
    assert.deepEqual(
      await bridge.get('https://app.example.test', { ...getOpts, mediation: 'conditional' }),
      { kind: 'native-get' },
    );
    assert.equal(trace.at(-1)?.reason, 'no_match');
    stored = [record];

    // (e) allowCredentials mismatch -> native.
    assert.deepEqual(
      await bridge.get('https://app.example.test', {
        publicKey: { rpId: 'app.example.test', allowCredentials: [{ id: new Uint8Array([99, 98]) }] },
      }),
      { kind: 'native-get' },
    );
    assert.equal(trace.at(-1)?.reason, 'no_match');

    // (f) excludeCredentials matches stored credential -> native.
    assert.deepEqual(
      await bridge.create('https://app.example.test', {
        publicKey: { rp: { id: 'app.example.test' }, excludeCredentials: [{ id: credIdBytes }] },
      }),
      { kind: 'native-create' },
    );
    assert.equal(trace.at(-1)?.reason, 'exclude_matched');

    // (g) User chooses YubiKey / native fallback.
    vaultBehavior = 'user_chose_native';
    assert.deepEqual(await bridge.get('https://app.example.test', getOpts), { kind: 'native-get' });
    assert.equal(trace.at(-1)?.reason, 'user_chose_native');

    // (h) User cancels passkey sheet -> native fallback.
    vaultBehavior = 'user_cancelled';
    assert.deepEqual(await bridge.create('https://app.example.test', createOpts), { kind: 'native-create' });
    assert.equal(trace.at(-1)?.reason, 'user_cancelled');

    // (i) FallbackRequestedError -> passes straight through to native.
    vaultBehavior = 'throw_fallback';
    assert.deepEqual(await bridge.get('https://app.example.test', getOpts), { kind: 'native-get' });
    assert.equal(trace.at(-1)?.reason, 'user_chose_native');

    // (j) Native errors (e.g. hardware key NotAllowedError) propagate verbatim.
    const hwErr = new Error('NotAllowedError');
    nextNativeError = hwErr;
    await assert.rejects(() => bridge.get('https://app.example.test', getOpts), (e) => e === hwErr);
    nextNativeError = null;

    // (k) Happy path uses vault.
    vaultBehavior = 'ok';
    assert.deepEqual(await bridge.create('https://app.example.test', createOpts), { kind: 'vault-create' });
    assert.deepEqual(await bridge.get('https://app.example.test', getOpts), { kind: 'vault-get' });

    // Trace never leaks private key.
    assert.equal(JSON.stringify(trace).includes(record.keyValue), false);
    assert.ok(nativeCalls.length >= 9);
  });
});
