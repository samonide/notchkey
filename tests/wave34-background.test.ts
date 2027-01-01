import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  createHygieneController,
  LOCAL_ARCHIVED_IDS_KEY,
  type ArchiveSealPort,
} from '../src/background/hygiene.js';
import { createCustomIconsController, LOCAL_CUSTOM_ICONS_KEY } from '../src/background/icons.js';
import { MAX_ICON_BYTES } from '../src/core/custom-icons.js';
import type { HygieneLoginCipher } from '../src/core/hygiene.js';

function makeMemoryStorage() {
  const data = new Map<string, unknown>();
  return {
    raw: data,
    async get(key: string): Promise<Record<string, unknown>> {
      return data.has(key) ? { [key]: data.get(key) } : {};
    },
    async set(items: Record<string, unknown>): Promise<void> {
      for (const [k, v] of Object.entries(items)) data.set(k, v);
    },
    async remove(key: string): Promise<void> {
      data.delete(key);
    },
  };
}

function makeMockSeal(): ArchiveSealPort {
  return {
    async seal(purpose, plaintext) {
      return `sealed:${purpose}:${Buffer.from(plaintext, 'utf8').toString('base64')}`;
    },
    async open(purpose, box) {
      const prefix = `sealed:${purpose}:`;
      if (!box.startsWith(prefix)) throw new Error('bad_box');
      return Buffer.from(box.slice(prefix.length), 'base64').toString('utf8');
    },
  };
}

// Minimal valid 1x1 PNG with intact IHDR + IEND framing.
function makeMinimalPng(width = 16, height = 16): Uint8Array {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const ihdr = new Uint8Array(25);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, 13, false);
  ihdr.set([0x49, 0x48, 0x44, 0x52], 4); // IHDR
  view.setUint32(8, width, false);
  view.setUint32(12, height, false);
  ihdr[16] = 8; // bit depth
  ihdr[17] = 6; // RGBA
  ihdr[18] = 0; // compression
  ihdr[19] = 0; // filter
  ihdr[20] = 0; // interlace
  const iend = new Uint8Array([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
  return new Uint8Array([...sig, ...ihdr, ...iend]);
}

// Minimal valid VP8X WebP container.
function makeMinimalWebp(width = 16, height = 16): Uint8Array {
  const out = new Uint8Array(30);
  const v = new DataView(out.buffer);
  out.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  v.setUint32(4, out.length - 8, true);
  out.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  out.set([0x56, 0x50, 0x38, 0x58], 12); // VP8X
  v.setUint32(16, 10, true);
  const wm1 = width - 1;
  const hm1 = height - 1;
  out[24] = wm1 & 0xff;
  out[25] = (wm1 >> 8) & 0xff;
  out[26] = (wm1 >> 16) & 0xff;
  out[27] = hm1 & 0xff;
  out[28] = (hm1 >> 8) & 0xff;
  out[29] = (hm1 >> 16) & 0xff;
  return out;
}

describe('Wave 3D background hygiene controller (F1/F2/F10)', () => {
  it('scans duplicates, excludes locally archived items, and classifies SSO/passkey/password logins', async () => {
    const storage = makeMemoryStorage();
    const ctrl = createHygieneController({
      storage,
      seal: makeMockSeal(),
      saveMergedCipher: async () => ({ ok: true }),
      trashCipher: async () => ({ ok: true }),
    });

    const items: HygieneLoginCipher[] = [
      { id: 'a', name: 'Bank', username: 'user@example.test', password: 'pw1', uris: [{ uri: 'https://bank.example.test/' }] },
      { id: 'b', name: 'Bank dup', username: 'USER@example.test', password: 'pw1', uris: [{ uri: 'https://bank.example.test/login' }] },
      { id: 'c', name: 'Sign in with Google', username: 'g@example.test', password: '', uris: [{ uri: 'https://app.example.test/' }] },
      { id: 'd', name: 'Passkey App', username: 'pk@example.test', password: '', fido2Credentials: [{ credentialId: 'pk-1' }] },
    ];

    assert.equal(ctrl.classifyLogin(items[0]!), 'password');
    assert.equal(ctrl.classifyLogin(items[2]!), 'sso');
    assert.equal(ctrl.classifyLogin(items[3]!), 'passkey');

    const beforeArchive = await ctrl.scanDuplicates(items);
    assert.equal(beforeArchive.length, 1);
    assert.deepEqual(beforeArchive[0]!.itemIds, ['a', 'b']);

    const archRes = await ctrl.setLocalArchived('b', true);
    assert.equal(archRes.ok, true);
    const storedBox = storage.raw.get(LOCAL_ARCHIVED_IDS_KEY);
    assert.equal(typeof storedBox, 'string');
    assert.equal(String(storedBox).includes('"b"'), false);

    assert.deepEqual(await ctrl.listLocalArchivedIds(), ['b']);
    assert.equal((await ctrl.scanDuplicates(items)).length, 0);

    // Corrupt box fails closed to empty list.
    storage.raw.set(LOCAL_ARCHIVED_IDS_KEY, 'corrupt-ciphertext');
    assert.deepEqual(await ctrl.listLocalArchivedIds(), []);

    await ctrl.reset();
    assert.equal(storage.raw.has(LOCAL_ARCHIVED_IDS_KEY), false);
  });

  it('requires confirmation, saves merged payload before trashing duplicates, and fails closed if save fails', async () => {
    const storage = makeMemoryStorage();
    const events: string[] = [];
    let saveShouldFail = false;
    let throwSecret: string | null = null;
    let savedPayload: HygieneLoginCipher | null = null;

    const ctrl = createHygieneController({
      storage,
      seal: makeMockSeal(),
      async saveMergedCipher(keepId, merged) {
        events.push(`save:${keepId}`);
        if (throwSecret) throw new Error(`db leak ${throwSecret}`);
        if (saveShouldFail) return { ok: false, error: 'server_error' };
        savedPayload = merged;
        return { ok: true };
      },
      async trashCipher(itemId) {
        events.push(`trash:${itemId}`);
        return { ok: true };
      },
    });

    const items: HygieneLoginCipher[] = [
      {
        id: 'keep',
        name: 'Portal',
        username: 'alex@example.test',
        password: 'Password-Alpha-1!',
        uris: [{ uri: 'https://portal.example.test/' }],
        unknownKeep: 'preserve-me',
        attachments: [{ id: 'att-1' }],
        fido2Credentials: [{ credentialId: 'cred-1' }],
      },
      {
        id: 'dup1',
        name: 'Portal old',
        username: 'alex@example.test',
        password: 'Password-Beta-2!',
        uris: [{ uri: 'https://portal.example.test/sso' }],
        unknownDup: 'keep-from-dup',
        attachments: [{ id: 'att-2' }],
        fido2Credentials: [{ credentialId: 'cred-2' }],
      },
    ];

    // Without explicit confirmation -> refused, zero writes or deletes.
    const unconfirmed = await ctrl.executeMerge({ confirmed: false, keepId: 'keep', removeIds: ['dup1'], items });
    assert.equal(unconfirmed.ok, false);
    if (!unconfirmed.ok) assert.equal(unconfirmed.reason, 'confirmation_required');
    assert.deepEqual(events, []);

    // Save returns failure -> trashCipher MUST NEVER be called.
    saveShouldFail = true;
    const failedSave = await ctrl.executeMerge({ confirmed: true, keepId: 'keep', removeIds: ['dup1'], items });
    assert.equal(failedSave.ok, false);
    assert.equal(failedSave.saved, false);
    assert.deepEqual(failedSave.trashedIds, []);
    assert.deepEqual(events, ['save:keep']);

    // Save throws with secret -> fail closed, no trash, no secret echo.
    events.length = 0;
    throwSecret = 'Password-Alpha-1!';
    const thrownSave = await ctrl.executeMerge({ confirmed: true, keepId: 'keep', removeIds: ['dup1'], items });
    assert.equal(thrownSave.ok, false);
    assert.equal(JSON.stringify(thrownSave).includes(throwSecret), false);
    assert.deepEqual(events, ['save:keep']);

    // Save succeeds -> saves FIRST, then soft-deletes duplicate; preserves unknown/attachments/fido2Credentials.
    events.length = 0;
    throwSecret = null;
    saveShouldFail = false;
    const mergedRes = await ctrl.executeMerge({ confirmed: true, keepId: 'keep', removeIds: ['dup1'], items });
    assert.equal(mergedRes.ok, true);
    assert.equal(mergedRes.saved, true);
    assert.deepEqual(mergedRes.trashedIds, ['dup1']);
    assert.deepEqual(events, ['save:keep', 'trash:dup1']);
    assert.equal(savedPayload!.unknownKeep, 'preserve-me');
    assert.equal(savedPayload!.unknownDup, 'keep-from-dup');
    assert.deepEqual(savedPayload!.attachments, [{ id: 'att-1' }, { id: 'att-2' }]);
    assert.deepEqual(savedPayload!.fido2Credentials, [{ credentialId: 'cred-1' }, { credentialId: 'cred-2' }]);
    assert.equal(JSON.stringify(mergedRes.conflicts).includes('Password-Alpha-1!'), false);
  });

  it('reports partial trash failures cleanly when save succeeded', async () => {
    const ctrl = createHygieneController({
      storage: makeMemoryStorage(),
      seal: makeMockSeal(),
      saveMergedCipher: async () => ({ ok: true }),
      trashCipher: async (id) => (id === 'dup1' ? { ok: true } : { ok: false }),
    });
    const items: HygieneLoginCipher[] = [
      { id: 'keep', username: 'u', password: 'p', uris: [{ uri: 'https://a.example.test/' }] },
      { id: 'dup1', username: 'u', password: 'p', uris: [{ uri: 'https://a.example.test/' }] },
      { id: 'dup2', username: 'u', password: 'p', uris: [{ uri: 'https://a.example.test/' }] },
    ];
    const res = await ctrl.executeMerge({ confirmed: true, keepId: 'keep', removeIds: ['dup1', 'dup2'], items });
    assert.equal(res.ok, false);
    assert.equal(res.saved, true);
    if (!res.ok) assert.equal(res.reason, 'partial_trash_failed');
    assert.deepEqual(res.trashedIds, ['dup1']);
    assert.deepEqual(res.failedTrashIds, ['dup2']);
  });
});

describe('Wave 4C background custom icons controller (F9)', () => {
  it('stores/reads/removes valid PNG and WebP icons, prunes orphans, and wipes on sign-out without network fetches', async () => {
    const storage = makeMemoryStorage();
    const origFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async () => {
      fetchCalls++;
      throw new Error('fetch forbidden');
    }) as typeof fetch;

    try {
      let tick = 1000;
      const ctrl = createCustomIconsController({ storage, now: () => ++tick });
      const png = makeMinimalPng(16, 16);
      const webp = makeMinimalWebp(24, 24);

      const s1 = await ctrl.setIcon('item-1', png, 'image/png');
      assert.equal(s1.ok, true);
      const s2 = await ctrl.setIcon('item-2', webp, 'image/webp');
      assert.equal(s2.ok, true);

      const got1 = await ctrl.getIcon('item-1');
      assert.ok(got1?.dataUrl.startsWith('data:image/png;base64,'));
      const got2 = await ctrl.getIcon('item-2');
      assert.ok(got2?.dataUrl.startsWith('data:image/webp;base64,'));

      const q1 = await ctrl.getQuotaStatus();
      assert.equal(q1.count, 2);
      assert.equal(q1.totalBytes, png.length + webp.length);

      const pruned = await ctrl.pruneOrphans(new Set(['item-1']));
      assert.deepEqual(pruned, { removedIds: ['item-2'], remainingCount: 1 });
      assert.equal(await ctrl.getIcon('item-2'), null);

      const rem = await ctrl.removeIcon('item-1');
      assert.deepEqual(rem, { ok: true, removed: true });
      assert.equal(storage.raw.has(LOCAL_CUSTOM_ICONS_KEY), false);

      await ctrl.setIcon('item-3', png, 'image/png');
      await ctrl.wipeAll();
      assert.equal(storage.raw.has(LOCAL_CUSTOM_ICONS_KEY), false);
      assert.equal(fetchCalls, 0);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('rejects SVG, HTML, GIF, oversized payloads, MIME mismatches, and enforces quotas', async () => {
    const png = makeMinimalPng(16, 16);
    const storage = makeMemoryStorage();
    const ctrl = createCustomIconsController({
      storage,
      maxBytes: png.length * 2,
      maxCount: 2,
      evictOldest: false,
    });

    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
    const html = new TextEncoder().encode('<!doctype html><script>alert(1)</script>');
    const gif = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 0, 1, 0, 0, 0, 0]);
    const oversized = new Uint8Array(MAX_ICON_BYTES + 1);

    assert.deepEqual(await ctrl.setIcon('i-svg', svg, 'image/svg+xml'), { ok: false, reason: 'unsupported_mime' });
    assert.deepEqual(await ctrl.setIcon('i-html', html), { ok: false, reason: 'unsupported_mime' });
    assert.deepEqual(await ctrl.setIcon('i-gif', gif, 'image/gif'), { ok: false, reason: 'unsupported_mime' });
    assert.deepEqual(await ctrl.setIcon('i-big', oversized, 'image/png'), { ok: false, reason: 'too_large' });
    assert.deepEqual(await ctrl.setIcon('i-spoof', png, 'image/webp'), { ok: false, reason: 'mime_mismatch' });
    assert.deepEqual(await ctrl.setIcon('i-url', png, 'https://evil.example.test/x.png'), {
      ok: false,
      reason: 'remote_url_forbidden',
    });

    // Enforce count quota.
    assert.equal((await ctrl.setIcon('a', png, 'image/png')).ok, true);
    assert.equal((await ctrl.setIcon('b', png, 'image/png')).ok, true);
    assert.deepEqual(await ctrl.setIcon('c', png, 'image/png'), { ok: false, reason: 'quota_count_exceeded' });
    // Replacing an existing icon still succeeds within quota.
    assert.equal((await ctrl.setIcon('a', png, 'image/png')).ok, true);
  });
});
