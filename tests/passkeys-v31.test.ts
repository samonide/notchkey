import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  createPasskeyService,
  filterActivePasskeys,
  LOCAL_PASSKEY_SETTINGS,
  parsePasskeyPortMessage,
  type StoredPasskeyItem,
} from '../src/background/passkeys.js';
import { concatBytes, toArrayBuffer } from '../src/crypto/bytes.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  derToRawEcdsaSig,
  sha256,
  supportsEs256Alg,
} from '../src/passkeys/cbor-webauthn.js';
import { createFallbackPasskeyBridge } from '../src/passkeys/fallback-bridge.js';
import {
  createPasskeyCredentialRecord,
  parseFido2Credential,
  serializeFido2Credential,
  toPublicFido2Summary,
  type Fido2CredentialRecord,
} from '../src/passkeys/fido2-record.js';
import { PASSKEY_PORT, PASSKEY_SCRIPT_ISOLATED_ID, PASSKEY_SCRIPT_MAIN_ID } from '../src/passkeys/protocol.js';
import { validateRpId } from '../src/passkeys/rp-id.js';

const testRegistrableDomain = (host: string): string | null => {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length < 2) return null;
  if (parts.length === 2 && (parts[0] === 'co' || parts[0] === 'com')) return null;
  return parts.slice(-2).join('.');
};

function makeFakeExt(initial: Record<string, unknown> = {}) {
  const storage: Record<string, unknown> = { ...initial };
  const registered = new Map<string, Record<string, unknown>>();
  const tabUrlById = new Map<number, string>([[3, 'https://app.example.test/signin']]);
  const ext = {
    runtime: { id: 'nk-test-ext' },
    storage: {
      local: {
        async get(keys: string | string[]) {
          const out: Record<string, unknown> = {};
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (k in storage) out[k] = storage[k];
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          Object.assign(storage, items);
        },
      },
    },
    tabs: {
      async get(tabId: number) {
        return { id: tabId, url: tabUrlById.get(tabId) };
      },
    },
    scripting: {
      async registerContentScripts(scripts: Array<{ id: string }>) {
        for (const s of scripts) registered.set(s.id, s as unknown as Record<string, unknown>);
      },
      async unregisterContentScripts(filter?: { ids?: string[] }) {
        for (const id of filter?.ids ?? [...registered.keys()]) registered.delete(id);
      },
      async getRegisteredContentScripts(filter?: { ids?: string[] }) {
        const list = [...registered.values()];
        if (!filter?.ids) return list;
        return list.filter((s) => filter.ids!.includes(String(s.id)));
      },
    },
  };
  return { ext, storage, registered };
}

describe('v3.1 passkeys ES256 crypto, Vaultwarden records, and RP-ID policy', () => {
  it('completes ES256 create + get round-trip with valid DER ECDSA signature and zero private key leak', async () => {
    const createChallenge = crypto.getRandomValues(new Uint8Array(32));
    const getChallenge = crypto.getRandomValues(new Uint8Array(32));
    const userHandle = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const created = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      rpName: 'Example App',
      origin: 'https://app.example.test',
      challenge: createChallenge,
      userHandle,
      userName: 'ada@example.test',
      userDisplayName: 'Ada',
      now: new Date('2027-01-01T00:00:00.000Z'),
    });

    // Vaultwarden fido2Credentials serialization round-trip.
    const serialized = serializeFido2Credential(created.record);
    const parsed = parseFido2Credential(JSON.parse(JSON.stringify(serialized)));
    assert.deepEqual(parsed, serialized);
    assert.equal(parsed.keyType, 'public-key');
    assert.equal(parsed.keyAlgorithm, 'ECDSA');
    assert.equal(parsed.keyCurve, 'P-256');
    assert.equal(parsed.discoverable, 'true');

    // Public summary never exposes private key.
    const summary = toPublicFido2Summary(parsed);
    assert.equal('keyValue' in summary, false);
    assert.equal(JSON.stringify(summary).includes(parsed.keyValue), false);

    // Run full background service create + get and verify real WebCrypto ECDSA signature.
    const store: StoredPasskeyItem[] = [];
    const counters: string[] = [];
    const fake = makeFakeExt({ [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] } });
    const service = createPasskeyService({
      ext: fake.ext as unknown as Parameters<typeof createPasskeyService>[0]['ext'],
      isUnlocked: async () => true,
      registrableDomain: testRegistrableDomain,
      listStoredCredentials: async () => store,
      saveCreatedCredential: async (input) => {
        store.push({ cipherId: 'c1', name: 'Example App', record: input.record });
        return { ok: true, cipherId: 'c1' };
      },
      updateCredentialCounter: async (input) => {
        counters.push(input.nextCounter);
      },
      promptUser: async (req) => {
        if (req.op === 'get') {
          // Ensure consent prompt never receives private key.
          assert.equal(JSON.stringify(req).includes(store[0]!.record.keyValue), false);
          return { action: 'approve', credentialId: req.candidates[0]!.summary.credentialId };
        }
        return { action: 'approve' };
      },
    });

    const createReply = await service.handleCreateRequest({
      origin: 'https://app.example.test',
      frameId: 0,
      options: {
        challenge: bytesToBase64Url(createChallenge),
        rp: { id: 'example.test', name: 'Example App' },
        user: { id: bytesToBase64Url(userHandle), name: 'ada@example.test', displayName: 'Ada' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    assert.equal(createReply.kind, 'credential');
    if (createReply.kind !== 'credential' || createReply.op !== 'create') return;
    assert.equal(createReply.value.response.publicKeyAlgorithm, -7);
    assert.equal(JSON.stringify(createReply).includes(store[0]!.record.keyValue), false);

    // Import generated SPKI/JWK public key by re-deriving from PKCS#8 is unnecessary; verify with record directly.
    const getReply = await service.handleGetRequest({
      origin: 'https://app.example.test',
      frameId: 0,
      options: {
        challenge: bytesToBase64Url(getChallenge),
        rpId: 'example.test',
        allowCredentials: [{ type: 'public-key', id: createReply.value.id }],
      },
    });
    assert.equal(getReply.kind, 'credential');
    if (getReply.kind !== 'credential' || getReply.op !== 'get') return;
    assert.equal(JSON.stringify(getReply).includes(store[0]!.record.keyValue), false);
    assert.deepEqual(counters, ['1']);

    // Verify clientDataJSON contents and authentic ES256 DER signature over authData || sha256(clientDataJSON).
    const clientDataBytes = base64UrlToBytes(getReply.value.response.clientDataJSON);
    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as {
      type: string;
      challenge: string;
      origin: string;
    };
    assert.equal(clientData.type, 'webauthn.get');
    assert.equal(clientData.challenge, bytesToBase64Url(getChallenge));
    assert.equal(clientData.origin, 'https://app.example.test');

    // Verify DER signature using WebCrypto public key extracted from authData/COSE or saved record JWK.
    const authData = base64UrlToBytes(getReply.value.response.authenticatorData);
    const clientDataHash = await sha256(clientDataBytes);
    const sigRaw = derToRawEcdsaSig(base64UrlToBytes(getReply.value.response.signature));
    const privKey = await crypto.subtle.importKey(
      'pkcs8',
      toArrayBuffer(base64UrlToBytes(store[0]!.record.keyValue)),
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign'],
    );
    const jwk = await crypto.subtle.exportKey('jwk', privKey);
    const pubKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const verified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      toArrayBuffer(sigRaw),
      toArrayBuffer(concatBytes(authData, clientDataHash)),
    );
    assert.equal(verified, true);
  });

  it('validates RP-ID strictly and rejects unsupported COSE algorithms with NotSupportedError', async () => {
    assert.equal(validateRpId('https://app.example.test', 'example.test', testRegistrableDomain).ok, true);
    assert.equal(validateRpId('https://app.example.test', 'evil.test', testRegistrableDomain).ok, false);
    assert.equal(validateRpId('https://127.0.0.1', '127.0.0.1', testRegistrableDomain).ok, false);
    assert.equal(validateRpId('http://example.test', 'example.test', testRegistrableDomain).ok, false);
    assert.equal(validateRpId('https://app.example.test', 'test', testRegistrableDomain).ok, false);

    assert.equal(supportsEs256Alg([{ type: 'public-key', alg: -50 }]), false);
    assert.equal(supportsEs256Alg([{ type: 'public-key', alg: -257 }]), false);
    assert.equal(supportsEs256Alg([{ type: 'public-key', alg: -257 }, { type: 'public-key', alg: -7 }]), true);

    const fake = makeFakeExt({ [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] } });
    const service = createPasskeyService({
      ext: fake.ext as unknown as Parameters<typeof createPasskeyService>[0]['ext'],
      isUnlocked: async () => true,
      registrableDomain: testRegistrableDomain,
      listStoredCredentials: async () => [],
      saveCreatedCredential: async () => ({ ok: true, cipherId: 'c1' }),
      promptUser: async () => ({ action: 'approve' }),
    });

    const badAlg = await service.handleCreateRequest({
      origin: 'https://app.example.test',
      frameId: 0,
      options: {
        challenge: bytesToBase64Url(new Uint8Array(16)),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array(8)), name: 'ada' },
        pubKeyCredParams: [{ type: 'public-key', alg: -50 }],
      },
    });
    assert.deepEqual(badAlg, {
      kind: 'error',
      name: 'NotSupportedError',
      message: 'Only ES256 (alg -7) passkeys are supported.',
    });

    const badFrame = await service.handleCreateRequest({
      origin: 'https://app.example.test',
      frameId: 2,
      options: {
        challenge: bytesToBase64Url(new Uint8Array(16)),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array(8)), name: 'ada' },
      },
    });
    assert.deepEqual(badFrame, { kind: 'fallback', reason: 'disallowed_frame' });

    const mismatch = await service.handleCreateRequest({
      origin: 'https://app.example.test',
      frameId: 0,
      options: {
        challenge: bytesToBase64Url(new Uint8Array(16)),
        rp: { id: 'other.test', name: 'Other' },
        user: { id: bytesToBase64Url(new Uint8Array(8)), name: 'ada' },
      },
    });
    assert.deepEqual(mismatch, { kind: 'fallback', reason: 'invalid_rp_id' });
  });
});

describe('v3.1 passkeys fallback guarantees, trashed filtering, and opt-in script registration', () => {
  it('filters out trashed and archived credentials and falls back instantly when disabled, locked, declined, or aborted', async () => {
    const sample = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      origin: 'https://app.example.test',
      challenge: new Uint8Array(16),
      userHandle: new Uint8Array(4),
    });
    const trashed: StoredPasskeyItem = {
      cipherId: 'trashed-1',
      name: 'Trashed',
      record: sample.record,
      deletedDate: '2027-01-01T00:00:00.000Z',
    };
    const archived: StoredPasskeyItem = {
      cipherId: 'arch-1',
      name: 'Archived',
      record: sample.record,
      archived: true,
    };
    assert.deepEqual(filterActivePasskeys([trashed, archived], 'example.test'), []);

    // Disabled by default -> instant fallback.
    const fakeOff = makeFakeExt();
    let unlocked = false;
    const svcOff = createPasskeyService({
      ext: fakeOff.ext as unknown as Parameters<typeof createPasskeyService>[0]['ext'],
      isUnlocked: async () => unlocked,
      registrableDomain: testRegistrableDomain,
      listStoredCredentials: async () => [trashed, archived],
      saveCreatedCredential: async () => ({ ok: true, cipherId: 'c1' }),
    });
    assert.deepEqual(
      await svcOff.handleGetRequest({
        origin: 'https://app.example.test',
        frameId: 0,
        options: { challenge: bytesToBase64Url(new Uint8Array(16)), rpId: 'example.test' },
      }),
      { kind: 'fallback', reason: 'disabled' },
    );

    // Enable -> locked fallback, then unlocked with only trashed/archived -> no_match fallback.
    const fakeOn = makeFakeExt({ [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] } });
    const svcOn = createPasskeyService({
      ext: fakeOn.ext as unknown as Parameters<typeof createPasskeyService>[0]['ext'],
      isUnlocked: async () => unlocked,
      registrableDomain: testRegistrableDomain,
      listStoredCredentials: async () => [trashed, archived],
      saveCreatedCredential: async () => ({ ok: true, cipherId: 'c1' }),
      promptUser: async () => ({ action: 'native' }),
    });
    assert.deepEqual(
      await svcOn.handleGetRequest({
        origin: 'https://app.example.test',
        frameId: 0,
        options: { challenge: bytesToBase64Url(new Uint8Array(16)), rpId: 'example.test' },
      }),
      { kind: 'fallback', reason: 'locked' },
    );
    unlocked = true;
    assert.deepEqual(
      await svcOn.handleGetRequest({
        origin: 'https://app.example.test',
        frameId: 0,
        options: { challenge: bytesToBase64Url(new Uint8Array(16)), rpId: 'example.test' },
      }),
      { kind: 'fallback', reason: 'no_match' },
    );

    // AbortSignal instant fallback with zero hang.
    const ac = new AbortController();
    ac.abort();
    assert.deepEqual(
      await svcOn.handleGetRequest({
        origin: 'https://app.example.test',
        frameId: 0,
        signal: ac.signal,
        options: { challenge: bytesToBase64Url(new Uint8Array(16)), rpId: 'example.test' },
      }),
      { kind: 'fallback', reason: 'aborted' },
    );

    // Native bridge fallback trace check for AbortSignal and user_chose_native.
    const traces: string[] = [];
    let nativeCalls = 0;
    const bridge = createFallbackPasskeyBridge({
      getConfig: () => ({ enabled: true, excludedSites: [], registrableDomain: testRegistrableDomain }),
      native: {
        create: async () => {
          nativeCalls++;
          return { native: true };
        },
        get: async () => {
          nativeCalls++;
          return { native: true };
        },
      },
      vault: {
        isUnlocked: () => true,
        listForRpId: () => [sample.record as Fido2CredentialRecord],
        handleCreate: async () => ({ kind: 'fallback', reason: 'user_chose_native' }),
        handleGet: async () => ({ kind: 'fallback', reason: 'user_chose_native' }),
      },
      onTrace: (e) => traces.push(`${e.op}:${e.path}:${e.reason ?? ''}`),
    });

    const declined = await bridge.get('https://app.example.test', {
      publicKey: { rpId: 'example.test', challenge: new Uint8Array(16) },
    });
    assert.deepEqual(declined, { native: true });
    const aborted = await bridge.create('https://app.example.test', {
      signal: ac.signal,
      publicKey: { rp: { id: 'example.test' }, challenge: new Uint8Array(16) },
    });
    assert.deepEqual(aborted, { native: true });
    assert.equal(nativeCalls, 2);
    assert.deepEqual(traces, ['get:native:user_chose_native', 'create:native:aborted']);
  });

  it('registers MAIN + ISOLATED scripts only when opted in and unregisters on disable/reset', async () => {
    const fake = makeFakeExt();
    const service = createPasskeyService({
      ext: fake.ext as unknown as Parameters<typeof createPasskeyService>[0]['ext'],
      isUnlocked: async () => false,
      registrableDomain: testRegistrableDomain,
      listStoredCredentials: async () => [],
      saveCreatedCredential: async () => ({ ok: true, cipherId: 'c1' }),
    });
    assert.equal(fake.registered.size, 0);

    const onRes = await service.handleMessage({ type: 'setPasskeySettings', enabled: true });
    assert.equal(onRes.ok, true);
    assert.equal(fake.registered.has(PASSKEY_SCRIPT_MAIN_ID), true);
    assert.equal(fake.registered.has(PASSKEY_SCRIPT_ISOLATED_ID), true);
    assert.equal(fake.registered.get(PASSKEY_SCRIPT_MAIN_ID)?.world, 'MAIN');
    assert.equal(fake.registered.get(PASSKEY_SCRIPT_ISOLATED_ID)?.world, 'ISOLATED');

    const offRes = await service.handleMessage({ type: 'setPasskeySettings', enabled: false });
    assert.equal(offRes.ok, true);
    assert.equal(fake.registered.size, 0);

    assert.equal(parsePasskeyPortMessage({ t: 'cancel', requestId: 'r1' })?.t, 'cancel');
    assert.equal(parsePasskeyPortMessage({ t: 'bogus', requestId: 'r1' }), null);
    assert.equal(PASSKEY_PORT, 'nk-passkeys');
  });

  it('keeps MAIN/ISOLATED bridges top-frame-only, nonce-checked, secret-free, and bundled without auto-registration', () => {
    const mainSrc = fs.readFileSync(path.join(process.cwd(), 'src/content/passkeys-main.ts'), 'utf8');
    const bridgeSrc = fs.readFileSync(path.join(process.cwd(), 'src/content/passkeys-bridge.ts'), 'utf8');
    const buildSrc = fs.readFileSync(path.join(process.cwd(), 'scripts/build.mjs'), 'utf8');

    assert.ok(mainSrc.includes('window.top !== window'));
    assert.ok(mainSrc.includes('pageNonce'));
    assert.ok(mainSrc.includes('nativeCreate'));
    assert.ok(mainSrc.includes('nativeGet'));
    assert.equal(mainSrc.includes('keyValue'), false);

    assert.ok(bridgeSrc.includes('window.top !== window'));
    assert.ok(bridgeSrc.includes('ev.source !== window || ev.origin !== window.location.origin'));
    assert.equal(bridgeSrc.includes('keyValue'), false);

    assert.ok(buildSrc.includes('content-passkeys-main.js'));
    assert.ok(buildSrc.includes('content-passkeys-bridge.js'));
  });
});
