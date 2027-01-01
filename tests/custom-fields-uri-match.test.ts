import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  areEquivalentDomains,
  matchUri,
  normalizeEquivalentDomainSets,
} from '../src/core/uri-match.js';
import { randomBytes } from '../src/crypto/bytes.js';
import {
  buildCipherCustomFieldsPatch,
  CustomFieldError,
  decryptCustomField,
  encryptCustomField,
  FIELD_TYPE_BOOLEAN,
  FIELD_TYPE_HIDDEN,
  FIELD_TYPE_LINKED,
  FIELD_TYPE_TEXT,
  normalizeBooleanFieldValue,
  type RawEncryptedCustomField,
} from '../src/crypto/custom-fields.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import { makeV2UserKey } from './v2-account-keys.js';

// Minimal test PSL resolver covering .example.test and multi-label .co.uk.
const testRegDomain = (host: string): string | null => {
  const parts = host.toLowerCase().split('.');
  if (parts.length <= 2) return host.toLowerCase();
  const tail2 = parts.slice(-2).join('.');
  if (tail2 === 'example.test' || tail2 === 'co.uk') {
    return parts.slice(-3).join('.');
  }
  return tail2;
};

describe('T1 #7 URI match modes & equivalent domains', () => {
  it('supports mode 0 (baseDomain) and default null/undefined fallback', () => {
    assert.deepEqual(
      matchUri('https://login.app.example.test/auth', 'https://portal.app.example.test/', 0, {
        registrableDomain: testRegDomain,
      }),
      { matched: true, mode: 0, reason: 'base_domain' },
    );
    assert.deepEqual(
      matchUri('https://a.shop.example.test/', 'https://b.bank.example.test/', null, {
        registrableDomain: testRegDomain,
      }),
      { matched: false, mode: 0, reason: 'no_match' },
    );
    // Respects defaultMatch when saved match is undefined.
    assert.deepEqual(
      matchUri('https://a.app.example.test/', 'https://b.app.example.test/', undefined, {
        defaultMatch: 1,
        registrableDomain: testRegDomain,
      }),
      { matched: false, mode: 1, reason: 'no_match' },
    );
  });

  it('supports mode 1 (host) with standard port normalization', () => {
    assert.deepEqual(
      matchUri('https://app.example.test:443/a', 'https://app.example.test/b', 1),
      { matched: true, mode: 1, reason: 'host' },
    );
    assert.deepEqual(
      matchUri('http://app.example.test:80/a', 'http://app.example.test/b', 1),
      { matched: true, mode: 1, reason: 'host' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test:8443/a', 'https://app.example.test:443/a', 1),
      { matched: false, mode: 1, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('https://sub.app.example.test/', 'https://app.example.test/', 1),
      { matched: false, mode: 1, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('http://app.example.test/', 'https://app.example.test/', 1),
      { matched: false, mode: 1, reason: 'no_match' },
    );
  });

  it('supports mode 2 (startsWith) with strict origin and path prefix boundary', () => {
    assert.deepEqual(
      matchUri('HTTPS://APP.EXAMPLE.TEST/app/settings', 'https://app.example.test/app', 2),
      { matched: true, mode: 2, reason: 'starts_with' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/app?tab=1', 'https://app.example.test/app', 2),
      { matched: true, mode: 2, reason: 'starts_with' },
    );
    // Must not match lookalike host or sibling path prefix.
    assert.deepEqual(
      matchUri('https://app.example.test.evil.test/app', 'https://app.example.test/app', 2),
      { matched: false, mode: 2, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/apple', 'https://app.example.test/app', 2),
      { matched: false, mode: 2, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('http://app.example.test/app', 'https://app.example.test/app', 2),
      { matched: false, mode: 2, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/login?tenant=a&step=2', 'https://app.example.test/login?tenant=a', 2),
      { matched: true, mode: 2, reason: 'starts_with' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/login?tenant=ab', 'https://app.example.test/login?tenant=a', 2),
      { matched: false, mode: 2, reason: 'no_match' },
    );
  });

  it('supports mode 3 (exact) stripping fragments and normalizing default ports', () => {
    assert.deepEqual(
      matchUri('https://app.example.test:443/login?next=1#top', 'https://app.example.test/login?next=1#other', 3),
      { matched: true, mode: 3, reason: 'exact' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/login?next=2', 'https://app.example.test/login?next=1', 3),
      { matched: false, mode: 3, reason: 'no_match' },
    );
    assert.deepEqual(
      matchUri('http://app.example.test/login', 'https://app.example.test/login', 3),
      { matched: false, mode: 3, reason: 'no_match' },
    );
  });

  it('fails closed on mode 4 (regex disabled), mode 5 (never), unknown modes, and non-http schemes', () => {
    assert.deepEqual(
      matchUri('https://app.example.test/', '.*example\\.test.*', 4),
      { matched: false, mode: 4, reason: 'regex_disabled' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/', 'https://app.example.test/', 5),
      { matched: false, mode: 5, reason: 'never' },
    );
    assert.deepEqual(
      matchUri('https://app.example.test/', 'https://app.example.test/', 99),
      { matched: false, mode: 255, reason: 'unsupported_mode' },
    );
    for (const bad of ['javascript:alert(1)', 'data:text/html,hi', 'file:///etc/passwd', 'about:blank']) {
      assert.deepEqual(
        matchUri(bad, 'https://app.example.test/', 0),
        { matched: false, mode: 0, reason: 'invalid_uri' },
      );
      assert.deepEqual(
        matchUri('https://app.example.test/', bad, 0),
        { matched: false, mode: 0, reason: 'invalid_uri' },
      );
    }
  });

  it('normalizes equivalent domains (respecting excluded: true) and matches in mode 0', () => {
    const sets = normalizeEquivalentDomainSets(
      {
        equivalentDomains: [['ALPHA.example.test', 'sub.beta.example.test']],
        globalEquivalentDomains: [
          { excluded: false, domains: ['one.example.test', 'two.example.test'] },
          { excluded: true, domains: ['blocked-a.example.test', 'blocked-b.example.test'] },
        ],
      },
      testRegDomain,
    );
    assert.equal(areEquivalentDomains('login.alpha.example.test', 'beta.example.test', sets, testRegDomain), true);
    assert.equal(areEquivalentDomains('one.example.test', 'two.example.test', sets, testRegDomain), true);
    assert.equal(areEquivalentDomains('blocked-a.example.test', 'blocked-b.example.test', sets, testRegDomain), false);
    assert.equal(areEquivalentDomains('alpha.example.test', 'other.example.test', sets, testRegDomain), false);

    assert.deepEqual(
      matchUri('https://login.alpha.example.test/', 'https://beta.example.test/', 0, {
        registrableDomain: testRegDomain,
        equivalentDomains: sets,
      }),
      { matched: true, mode: 0, reason: 'equivalent_domain' },
    );
  });
});

describe('T1 #7 custom fields encrypt/decrypt & additive patch', () => {
  it('round-trips types 0 (Text), 1 (Hidden), 2 (Boolean), and 3 (Linked) while preserving linkedId & extras', async () => {
    const key = randomBytes(64);
    const v1Key: UnwrappedUserKey = { version: 1, rawKey: key };

    const encText = await encryptCustomField(
      { name: 'Department', value: 'Security', type: FIELD_TYPE_TEXT, customExtra: 'keep-text' },
      key,
    );
    assert.deepEqual(await decryptCustomField(encText, v1Key), {
      type: FIELD_TYPE_TEXT,
      name: 'Department',
      value: 'Security',
      customExtra: 'keep-text',
    });

    const hiddenSecret = 'HiddenPin-987654!';
    const encHidden = await encryptCustomField(
      { name: 'PIN', value: hiddenSecret, type: FIELD_TYPE_HIDDEN },
      v1Key,
    );
    assert.equal(encHidden.value?.includes(hiddenSecret), false);
    assert.deepEqual(await decryptCustomField(encHidden, key), {
      type: FIELD_TYPE_HIDDEN,
      name: 'PIN',
      value: hiddenSecret,
    });

    const encBool = await encryptCustomField(
      { name: 'SSO Only', value: 'TRUE', type: FIELD_TYPE_BOOLEAN },
      key,
    );
    assert.deepEqual(await decryptCustomField(encBool, key), {
      type: FIELD_TYPE_BOOLEAN,
      name: 'SSO Only',
      value: 'true',
    });
    assert.equal(normalizeBooleanFieldValue(false), 'false');

    const encLinked = await encryptCustomField(
      { name: 'User field', value: null, type: FIELD_TYPE_LINKED, linkedId: 100 },
      key,
    );
    assert.deepEqual(await decryptCustomField(encLinked, key), {
      type: FIELD_TYPE_LINKED,
      name: 'User field',
      value: null,
      linkedId: 100,
    });

    // Preserves null-named existing field only when opted in.
    const encNull = await encryptCustomField(
      { name: null, value: 'legacy', type: FIELD_TYPE_TEXT },
      key,
      { allowNullName: true },
    );
    assert.equal(encNull.name, null);
    assert.equal((await decryptCustomField(encNull, key)).name, null);
  });

  it('rejects invalid types/booleans/linkedIds and never echoes hidden secrets in errors', async () => {
    const key = randomBytes(64);
    const otherKey = randomBytes(64);
    const secret = 'TopSecretHiddenValue-ABC';

    await assert.rejects(
      () => encryptCustomField({ name: 'bad', value: 'x', type: 9 as 0 }, key),
      (e: unknown) => e instanceof CustomFieldError && e.code === 'invalid_field_type',
    );
    await assert.rejects(
      () => encryptCustomField({ name: '  ', value: 'x', type: FIELD_TYPE_TEXT }, key),
      (e: unknown) => e instanceof CustomFieldError && e.code === 'empty_name',
    );
    await assert.rejects(
      () => encryptCustomField({ name: 'flag', value: 'maybe', type: FIELD_TYPE_BOOLEAN }, key),
      (e: unknown) => e instanceof CustomFieldError && e.code === 'invalid_boolean_value',
    );
    await assert.rejects(
      () => encryptCustomField({ name: 'link', value: null, type: FIELD_TYPE_LINKED, linkedId: -1 }, key),
      (e: unknown) => e instanceof CustomFieldError && e.code === 'invalid_linked_id',
    );

    const encHidden = await encryptCustomField({ name: 'secret', value: secret, type: FIELD_TYPE_HIDDEN }, key);
    await assert.rejects(() => decryptCustomField(encHidden, otherKey), (e: unknown) => {
      assert.ok(e instanceof CustomFieldError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      assert.equal(e.message.includes(encHidden.value ?? ''), false);
      return true;
    });

    const badV2Key: UnwrappedUserKey = { version: 2, rawKey: randomBytes(32) };
    await assert.rejects(
      () => encryptCustomField({ name: 'k', value: 'v', type: FIELD_TYPE_TEXT }, badV2Key),
      (e: unknown) => e instanceof CustomFieldError && e.code === 'unsupported_key_version',
    );
  });

  it('round-trips V2 (7.) custom fields and rejects wrong-key and V1/V2 cross-version mismatches without echo', async () => {
    const v1Key: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const v2Raw = makeV2UserKey();
    const v2Key: UnwrappedUserKey = { version: 2, rawKey: v2Raw };
    const otherV2Key: UnwrappedUserKey = { version: 2, rawKey: makeV2UserKey() };
    const secret = 'V2HiddenToken-445566!';

    const encV2 = await encryptCustomField(
      { name: 'API Token', value: secret, type: FIELD_TYPE_HIDDEN, linkedId: 101 },
      v2Key,
    );
    assert.ok(encV2.name?.startsWith('7.'));
    assert.ok(encV2.value?.startsWith('7.'));
    assert.equal(encV2.value?.includes(secret), false);
    assert.deepEqual(await decryptCustomField(encV2, v2Raw), {
      type: FIELD_TYPE_HIDDEN,
      name: 'API Token',
      value: secret,
      linkedId: 101,
    });

    await assert.rejects(() => decryptCustomField(encV2, otherV2Key), (e: unknown) => {
      assert.ok(e instanceof CustomFieldError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      assert.equal(e.message.includes(encV2.value ?? ''), false);
      return true;
    });

    const encV1 = await encryptCustomField({ name: 'k', value: secret, type: FIELD_TYPE_HIDDEN }, v1Key);
    await assert.rejects(() => decryptCustomField(encV2, v1Key), (e: unknown) => {
      assert.ok(e instanceof CustomFieldError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      return true;
    });
    await assert.rejects(() => decryptCustomField(encV1, v2Key), (e: unknown) => {
      assert.ok(e instanceof CustomFieldError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      return true;
    });
  });

  it('patches cipher fields non-mutatingly, preserving unknown fields/attachments/fido2Credentials and stripping pollution keys', () => {
    const raw = JSON.parse(
      '{"id":"c1","type":1,"__proto__":{"polluted":true},"unknownTop":{"keep":1},"attachments":[{"id":"a1"}],"login":{"username":"u","fido2Credentials":[{"credentialId":"pk1"}]},"fields":[]}',
    ) as Record<string, unknown>;
    const pollutedField = JSON.parse(
      '{"type":0,"name":"2.n|i|m","value":"2.v|i|m","__proto__":{"bad":1},"constructor":{"bad":2},"prototype":{"bad":3},"extra":"keep"}',
    ) as RawEncryptedCustomField;

    const patched = buildCipherCustomFieldsPatch(raw, [pollutedField]);
    assert.deepEqual(patched.unknownTop, { keep: 1 });
    assert.deepEqual(patched.attachments, [{ id: 'a1' }]);
    assert.deepEqual(patched.login, raw.login);
    assert.notEqual(patched.login, raw.login);
    assert.notEqual(patched.attachments, raw.attachments);
    assert.deepEqual(raw.fields, []);
    assert.equal(Object.prototype.hasOwnProperty.call(patched, '__proto__'), false);

    const outFields = patched.fields as RawEncryptedCustomField[];
    assert.equal(outFields.length, 1);
    assert.equal(outFields[0]!.extra, 'keep');
    assert.equal(Object.prototype.hasOwnProperty.call(outFields[0]!, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(outFields[0]!, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(outFields[0]!, 'prototype'), false);
    assert.equal(({} as { polluted?: boolean }).polluted, undefined);
  });
});
