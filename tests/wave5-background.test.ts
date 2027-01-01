import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AliasControllerError, createAliasController } from '../src/background/alias-controller.js';
import { createHealthController, HealthControllerError } from '../src/background/health-controller.js';
import { createImportExportController } from '../src/background/import-export.js';
import { hibpPrefixAndSuffix } from '../src/core/health.js';
import { ExportError } from '../src/crypto/export.js';
import { ImportError, type ImportedLoginDraft } from '../src/core/import-parsers.js';

const DEMO_PW = 'WeakPass123';
const DEMO_STRONG_PW = 'Str0ng!Example#Pass2027$Z';
const DEMO_API_KEY = 'sl_demo_key_not_real_987654';
const EXPORT_PW = 'ExportPassphrase!2027';

describe('Wave 5 background health controller', () => {
  it('runs local audit with zero plaintext passwords in output and requires opt-in for HIBP prefix-only lookup', async () => {
    const requestedUrls: string[] = [];
    const entries = [
      { id: 'i1', password: DEMO_PW, username: 'alice@example.test', uris: ['https://a.example.test'], hasTotp: false, passwordRevisionDate: '2020-01-01T00:00:00Z' },
      { id: 'i2', password: DEMO_PW, username: 'bob@example.test', uris: ['https://b.example.test'], hasTotp: true },
      { id: 'i3', password: DEMO_STRONG_PW, username: 'carol@example.test', uris: ['https://c.example.test'], hasTotp: true },
    ];
    const { prefix: weakPrefix, suffix: weakSuffix } = hibpPrefixAndSuffix(DEMO_PW);
    const { suffix: strongSuffix } = hibpPrefixAndSuffix(DEMO_STRONG_PW);

    const health = createHealthController({
      now: () => Date.parse('2027-01-01T00:00:00Z'),
      getEntries: async () => entries,
      fetch: async (input) => {
        const url = String(input);
        requestedUrls.push(url);
        if (url.endsWith(weakPrefix)) {
          return new Response(`${weakSuffix}:42\r\n${'0'.repeat(35)}:0\r\n`, { status: 200 });
        }
        return new Response(`${strongSuffix}:0\r\n`, { status: 200 });
      },
    });

    const local = await health.runLocalAudit();
    assert.equal(local.summary.scannedCount, 3);
    assert.equal(local.summary.reusedGroupCount, 1);
    assert.equal(local.summary.oldCount, 1);
    assert.equal(local.summary.noTotpCount, 1);
    assert.doesNotMatch(JSON.stringify(local), new RegExp(DEMO_PW));
    assert.doesNotMatch(JSON.stringify(local), new RegExp(DEMO_STRONG_PW));

    // HIBP hard-refuses without opt-in and sends zero requests.
    await assert.rejects(
      () => health.runHibpCheck({ confirmedNetworkOptIn: false }),
      (err: unknown) => err instanceof HealthControllerError && err.code === 'network_opt_in_required',
    );
    assert.equal(requestedUrls.length, 0);

    // Opted-in check sends ONLY 5-char uppercase SHA-1 prefix and caches it in memory.
    const hibp = await health.runHibpCheck({ confirmedNetworkOptIn: true });
    assert.equal(hibp.checkedCount, 3);
    assert.deepEqual(hibp.breachedItemIds, ['i1', 'i2']);
    assert.equal(hibp.breachedCounts.i1, 42);
    for (const url of requestedUrls) {
      const sent = url.slice(url.lastIndexOf('/') + 1);
      assert.equal(sent.length, 5, 'must send ONLY 5-char SHA-1 prefix');
      assert.match(sent, /^[0-9A-F]{5}$/);
    }
    assert.ok(health.getCachedPrefixCount() >= 1);

    // reset() wipes prefix cache.
    health.reset();
    assert.equal(health.getCachedPrefixCount(), 0);
  });
});

describe('Wave 5 background alias controller', () => {
  it('generates local aliases zero-network, enforces opt-in for providers, and never echoes API key', async () => {
    const sealed = new Map<string, string>();
    const fetchCalls: string[] = [];
    const alias = createAliasController({
      sealApiKey: async (p, key) => { sealed.set(p, `sealed:${key}`); },
      openApiKey: async (p) => sealed.get(p)?.replace(/^sealed:/, '') ?? null,
      deleteApiKey: async (p) => { sealed.delete(p); },
      fetch: async (input) => {
        fetchCalls.push(String(input));
        if (fetchCalls.length === 1) {
          return new Response(JSON.stringify({ alias: 'shop.abc12@alias.example.test' }), { status: 201 });
        }
        return new Response(`bad key ${DEMO_API_KEY}`, { status: 401 });
      },
    });

    assert.match(alias.generatePlus('ada@example.test', 'shop'), /^ada\+shop@example\.test$/);
    assert.match(alias.generateCatchAll('alias.example.test', 'news'), /^news\.[a-z0-9]+@alias\.example\.test$/);
    assert.match(alias.generateWords('alias.example.test', 2), /@alias\.example\.test$/);
    assert.equal(fetchCalls.length, 0);

    await alias.saveApiKey('simplelogin', DEMO_API_KEY);
    await assert.rejects(
      () => alias.createProviderAlias({ provider: 'simplelogin', confirmedNetworkOptIn: false }),
      (err: unknown) => err instanceof AliasControllerError && err.code === 'network_opt_in_required',
    );
    assert.equal(fetchCalls.length, 0);

    const created = await alias.createProviderAlias({
      provider: 'simplelogin',
      confirmedNetworkOptIn: true,
      note: 'demo',
    });
    assert.equal(created.alias, 'shop.abc12@alias.example.test');

    // Error must NEVER echo API key plaintext from upstream body.
    await assert.rejects(
      () => alias.createProviderAlias({ provider: 'simplelogin', confirmedNetworkOptIn: true }),
      (err: unknown) =>
        err instanceof AliasControllerError &&
        err.code === 'http' &&
        !err.message.includes(DEMO_API_KEY),
    );

    alias.reset();
    await alias.removeApiKey('simplelogin');
    assert.equal(sealed.size, 0);
  });
});

describe('Wave 5 background import/export controller', () => {
  it('round-trips encrypted JSON, refuses un-opted CSV, rejects encrypted BW JSON, and commits deduplicated imports', async () => {
    const ie = createImportExportController({
      now: () => 123456,
      createFolder: async (name) => ({ id: `fld-${name}` }),
      createItem: async (item) => {
        if (item.name === 'FailItem') throw new Error(`boom ${item.password}`);
        return { id: `created-${item.name}` };
      },
    });

    const exp = await ie.exportEncryptedJson({
      password: EXPORT_PW,
      payload: { items: [{ name: 'App', extraField: { kept: true } }] },
    });
    assert.equal(exp.metadata.exportedAt, 123456);
    assert.doesNotMatch(exp.serialized, /App/);
    const decrypted = await ie.decryptEncryptedJson(JSON.parse(exp.serialized), EXPORT_PW);
    assert.deepEqual(decrypted, { items: [{ name: 'App', extraField: { kept: true } }] });

    // Short passphrase rejected.
    await assert.rejects(
      () => ie.exportEncryptedJson({ password: 'short', payload: {} }),
      (err: unknown) => err instanceof ExportError && err.code === 'password_too_short',
    );

    // Plaintext CSV refuses without opt-in and flags formula risk when opted in.
    assert.throws(
      () => ie.exportPlaintextCsv({ rows: [{ name: '=HYPERLINK("x")', password: 'abc' }], allowPlaintextCsv: false }),
      (err: unknown) => err instanceof ExportError && err.code === 'plaintext_opt_in_required',
    );
    const csvRes = ie.exportPlaintextCsv({
      rows: [{ name: '=HYPERLINK("x")', password: 'abc' }],
      allowPlaintextCsv: true,
    });
    assert.equal(csvRes.formulaRiskCount, 1);

    // Encrypted Bitwarden JSON refused on preview.
    assert.throws(
      () => ie.previewImport({ format: 'bitwarden-json', raw: JSON.stringify({ encrypted: true, items: [] }) }),
      (err: unknown) => err instanceof ImportError && err.code === 'encrypted_import_unsupported',
    );

    const existing: ImportedLoginDraft[] = [
      {
        name: 'Dup Site',
        username: 'ada@example.test',
        password: DEMO_STRONG_PW,
        uris: ['https://dup.example.test/login'],
        notes: '',
        totp: null,
        folder: 'Work',
        favorite: false,
      },
    ];
    const bwJson = JSON.stringify({
      folders: [{ id: 'f1', name: 'Work' }],
      items: [
        {
          type: 1,
          folderId: 'f1',
          name: 'Dup Site',
          login: { username: 'ada@example.test', password: DEMO_STRONG_PW, uris: [{ uri: 'https://dup.example.test/login' }] },
        },
        {
          type: 1,
          folderId: 'f1',
          name: 'New Site',
          login: { username: 'ada@example.test', password: DEMO_STRONG_PW, uris: [{ uri: 'https://new.example.test/login' }] },
        },
        {
          type: 1,
          name: 'FailItem',
          login: { username: 'ada@example.test', password: 'SuperSecretFailPw!', uris: [{ uri: 'https://fail.example.test/' }] },
        },
      ],
    });

    const preview = ie.previewImport({ format: 'bitwarden-json', raw: bwJson, existingItems: existing });
    assert.equal(preview.totalParsed, 3);
    assert.equal(preview.duplicateCount, 1);
    assert.equal(preview.uniqueCount, 2);

    const committed = await ie.commitImport({ preview, concurrency: 2 });
    assert.equal(committed.createdCount, 1);
    assert.equal(committed.skippedDuplicateCount, 1);
    assert.equal(committed.failedCount, 1);
    assert.equal(committed.folderCreatedCount, 1);
    assert.deepEqual(committed.failures, [{ index: 1, reason: 'create_failed' }]);
    assert.doesNotMatch(JSON.stringify(committed), /SuperSecretFailPw!/);
  });
});
