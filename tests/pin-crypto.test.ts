import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  randomBytes,
} from '../src/crypto/bytes.js';
import {
  computePinAccountBind,
  hashPinAccountBind,
  isValidPinWrapRecord,
  PIN_KDF,
  PIN_MAX_LENGTH,
  PIN_MIN_LENGTH,
  PIN_PBKDF2_ITERATIONS,
  PIN_WRAP_VERSION,
  PinWrapError,
  unwrapUserKeyWithPin,
  validatePin,
  wrapUserKeyWithPin,
  zeroBytes,
  type PinAccountBindingInput,
  type PinWrapRecord,
} from '../src/crypto/pin.js';
import {
  clearOpfsFilesChecked,
  clearPinWipeTombstone,
  isValidPinWipeTombstone,
  OPFS_BACKUP_FILE,
  OPFS_BACKUP_FILES,
  OPFS_CLEAN_FILE,
  OPFS_GEN_FILE,
  OPFS_PIN_WIPE_FILE,
  parsePinWipeTombstone,
  readPinWipeTombstone,
  writePinWipeTombstone,
  type PinWipeTombstone,
} from '../src/platform/opfs.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_PIN_META,
  LOCAL_PIN_WRAP,
  LOCAL_PREFS,
  LOCAL_STORAGE_GEN,
} from '../src/platform/storage-keys.js';
import { createStorageHealer } from '../src/background/storage-heal.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';

const BINDING: PinAccountBindingInput = {
  serverUrl: 'https://vault.example.test',
  email: 'alice@example.test',
  deviceId: 'device-001',
  wrappedUserKey: '2.fakewrappeduserkey==|fakecipher==|fakemac==',
};

const TEST_ACCOUNT = {
  serverUrl: 'https://vault.example.test',
  email: 'alice@example.test',
  wrappedUserKey: '2.fakewrappeduserkey==|fakecipher==|fakemac==',
  deviceId: 'device-001',
  kdf: { kdf: 0, iterations: 600_000 },
};

function makeUserKey(version: 1 | 2): UnwrappedUserKey {
  const len = version === 1 ? 64 : 32;
  const rawKey = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    rawKey[i] = (i * 37 + version * 13 + 7) & 0xff;
  }
  return { version, rawKey };
}

function flipOneByteBase64(b64: string, index = 0): string {
  const bytes = base64ToBytes(b64);
  bytes[index] = (bytes[index]! ^ 0xff) & 0xff;
  return bytesToBase64(bytes);
}

function createMockOpfs() {
  const files = new Map<string, string>();

  function notFound(name: string): Error {
    const err = new Error(`File not found: ${name}`);
    err.name = 'NotFoundError';
    return err;
  }

  function makeHandle(name: string): FileSystemFileHandle {
    let curName = name;
    return {
      kind: 'file' as const,
      get name() {
        return curName;
      },
      async getFile() {
        if (!files.has(curName)) throw notFound(curName);
        return new File([files.get(curName)!], curName);
      },
      async createWritable() {
        let buf = '';
        return {
          async write(chunk: unknown) {
            buf += typeof chunk === 'string' ? chunk : String(chunk);
          },
          async close() {
            files.set(curName, buf);
          },
          async abort() {},
        } as unknown as FileSystemWritableFileStream;
      },
      async move(newName: string) {
        if (!files.has(curName)) throw notFound(curName);
        files.set(newName, files.get(curName)!);
        files.delete(curName);
        curName = newName;
      },
      async isSameEntry(other: FileSystemHandle) {
        return other.name === curName;
      },
    } as unknown as FileSystemFileHandle;
  }

  const root = {
    kind: 'directory' as const,
    name: '',
    async getFileHandle(name: string, opts?: { create?: boolean }) {
      if (!files.has(name)) {
        if (opts?.create) files.set(name, '');
        else throw notFound(name);
      }
      return makeHandle(name);
    },
    async removeEntry(name: string) {
      if (!files.has(name)) throw notFound(name);
      files.delete(name);
    },
    async *keys() {
      yield* [...files.keys()];
    },
  } as unknown as FileSystemDirectoryHandle;

  return { files, root };
}

async function withMockChromeOpfs<T>(
  root: FileSystemDirectoryHandle,
  fn: () => Promise<T>,
): Promise<T> {
  const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const mockNav = {
    storage: {
      getDirectory: async () => root,
    },
  };
  Object.defineProperty(globalThis, 'navigator', {
    value: mockNav,
    configurable: true,
    writable: true,
  });
  try {
    return await fn();
  } finally {
    if (prevDescriptor) {
      Object.defineProperty(globalThis, 'navigator', prevDescriptor);
    } else {
      delete (globalThis as Record<string, unknown>).navigator;
    }
  }
}

function createMockChromeExt(initial: Record<string, unknown> = {}) {
  const store = new Map<string, unknown>(
    Object.entries(structuredClone(initial) as Record<string, unknown>),
  );

  const ext = {
    runtime: {
      getURL: (p: string) => `chrome-extension://abcdefghijklmnop/${p}`,
    },
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          if (keys == null) {
            return structuredClone(Object.fromEntries(store.entries())) as Record<string, unknown>;
          }
          const list = typeof keys === 'string' ? [keys] : keys;
          const out: Record<string, unknown> = {};
          for (const k of list) {
            if (store.has(k)) out[k] = structuredClone(store.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) {
            store.set(k, structuredClone(v));
          }
        },
        async remove(keys: string | string[]) {
          const list = typeof keys === 'string' ? [keys] : keys;
          for (const k of list) store.delete(k);
        },
        async clear() {
          store.clear();
        },
      },
    },
  } as unknown as WebExtApi;

  return { ext, store };
}

describe('PIN validation helpers', () => {
  it('rejects PINs shorter than 5, longer than 64, whitespace-only, or non-strings', () => {
    assert.deepEqual(validatePin(''), { ok: false, code: 'pin_too_short' });
    assert.deepEqual(validatePin('1234'), { ok: false, code: 'pin_too_short' });
    assert.equal(PIN_MIN_LENGTH, 5);
    assert.equal(PIN_MAX_LENGTH, 64);
    assert.deepEqual(validatePin('a'.repeat(65)), { ok: false, code: 'pin_too_long' });
    assert.deepEqual(validatePin('     '), { ok: false, code: 'pin_whitespace' });
    assert.deepEqual(validatePin('\t\n  \r\n'), { ok: false, code: 'pin_whitespace' });
    assert.deepEqual(validatePin(12345), { ok: false, code: 'pin_invalid' });
    assert.deepEqual(validatePin(null), { ok: false, code: 'pin_invalid' });
  });

  it('accepts valid 5..64 char PINs of digits, letters, symbols, and spaced text', () => {
    assert.deepEqual(validatePin('48291'), { ok: true, pin: '48291' });
    assert.deepEqual(validatePin('aB3$!'), { ok: true, pin: 'aB3$!' });
    assert.deepEqual(validatePin(' pin '), { ok: true, pin: ' pin ' });
    assert.deepEqual(validatePin('482910'), { ok: true, pin: '482910' });
    const maxPin = 'P'.repeat(64);
    assert.deepEqual(validatePin(maxPin), { ok: true, pin: maxPin });
  });

  it('zeroBytes wipes buffer contents in place', () => {
    const buf = randomBytes(16);
    assert.ok(buf.some((b) => b !== 0));
    zeroBytes(buf);
    assert.ok(buf.every((b) => b === 0));
  });
});

describe('PIN account binding and wrap crypto', () => {
  it('normalizes email and changes when any binding component changes', async () => {
    const base = await computePinAccountBind(BINDING);
    const sameNormalized = await computePinAccountBind({
      ...BINDING,
      email: '  ALICE@Example.Test  ',
    });
    assert.equal(base, sameNormalized);

    assert.notEqual(
      base,
      await computePinAccountBind({ ...BINDING, serverUrl: 'https://other.example.test' }),
    );
    assert.notEqual(
      base,
      await computePinAccountBind({ ...BINDING, email: 'bob@example.test' }),
    );
    assert.notEqual(
      base,
      await computePinAccountBind({ ...BINDING, deviceId: 'device-002' }),
    );
    assert.notEqual(
      base,
      await computePinAccountBind({ ...BINDING, wrappedUserKey: '2.other==' }),
    );

    const h = await hashPinAccountBind(base);
    assert.equal(base64ToBytes(h).length, 32);
    assert.notEqual(h, base);
    await assert.rejects(() => hashPinAccountBind('not-a-digest'), (err: unknown) => {
      return err instanceof PinWrapError && err.code === 'pin_binding_mismatch';
    });
  });

  it('round-trips V1 (64-byte) and V2 (32-byte) userKey in session and persistent modes', async () => {
    for (const version of [1, 2] as const) {
      for (const lockMode of ['session', 'persistent'] as const) {
        const userKey = makeUserKey(version);
        const pin = `73915${version}!`;
        const record = await wrapUserKeyWithPin({
          pin,
          userKey,
          binding: BINDING,
          lockMode,
          now: 1_767_225_600_000,
        });

        assert.equal(isValidPinWrapRecord(record), true);
        assert.equal(record.v, PIN_WRAP_VERSION);
        assert.equal(record.kdf, PIN_KDF);
        assert.equal(record.iterations, PIN_PBKDF2_ITERATIONS);
        assert.equal(record.keyVersion, version);
        assert.equal(record.lockMode, lockMode);
        assert.equal(record.failCount, 0);
        assert.equal(record.createdAt, 1_767_225_600_000);
        assert.equal(base64ToBytes(record.salt).length, 16);
        assert.equal(base64ToBytes(record.iv).length, 12);
        assert.equal(base64ToBytes(record.accountBind).length, 32);
        assert.equal(base64ToBytes(record.ct).length, userKey.rawKey.length + 16);

        // Confirm zero plaintext PIN or raw key bytes appear in serialized JSON.
        const serialized = JSON.stringify(record);
        assert.ok(!serialized.includes(pin));
        assert.ok(!serialized.includes(bytesToBase64(userKey.rawKey)));
        assert.ok(!serialized.includes(bytesToHex(userKey.rawKey)));
        assert.ok(!serialized.includes(bytesToBase64(userKey.rawKey.subarray(0, 12))));

        const unwrapped = await unwrapUserKeyWithPin({ pin, record, binding: BINDING });
        assert.equal(unwrapped.version, version);
        assert.deepEqual(unwrapped.rawKey, userKey.rawKey);
      }
    }
  });

  it('round-trips 5-character PINs (digits, letters, symbols)', async () => {
    const userKey = makeUserKey(2);
    for (const pin of ['48291', 'aBcDe', 'x!9@Z']) {
      const record = await wrapUserKeyWithPin({
        pin,
        userKey,
        binding: BINDING,
        lockMode: 'session',
      });
      assert.equal(isValidPinWrapRecord(record), true);
      const unwrapped = await unwrapUserKeyWithPin({ pin, record, binding: BINDING });
      assert.equal(unwrapped.version, 2);
      assert.deepEqual(unwrapped.rawKey, userKey.rawKey);
    }
  });

  it('uses fresh random salt and IV on repeated wraps', async () => {
    const userKey = makeUserKey(2);
    const a = await wrapUserKeyWithPin({
      pin: '482910',
      userKey,
      binding: BINDING,
      lockMode: 'session',
    });
    const b = await wrapUserKeyWithPin({
      pin: '482910',
      userKey,
      binding: BINDING,
      lockMode: 'session',
    });
    assert.notEqual(a.salt, b.salt);
    assert.notEqual(a.iv, b.iv);
    assert.notEqual(a.ct, b.ct);
  });

  it('rejects wrong PIN, tampered salt/iv/ct/keyVersion/lockMode/accountBind, and AAD mismatches', async () => {
    const userKey = makeUserKey(2);
    const pin = '864209';
    const record = await wrapUserKeyWithPin({
      pin,
      userKey,
      binding: BINDING,
      lockMode: 'persistent',
    });

    // Wrong PIN (both 5-char and 6-char)
    await assert.rejects(
      () => unwrapUserKeyWithPin({ pin: 'wrong', record, binding: BINDING }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );
    await assert.rejects(
      () => unwrapUserKeyWithPin({ pin: '111111', record, binding: BINDING }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );

    // Tampered salt, iv, ct
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, salt: flipOneByteBase64(record.salt) },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, iv: flipOneByteBase64(record.iv) },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, ct: flipOneByteBase64(record.ct) },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );

    // Tampered lockMode (AAD mismatch)
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, lockMode: 'session' },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_decrypt_failed',
    );

    // Tampered keyVersion (fails schema length check because V1 expects 64B + 16B tag)
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, keyVersion: 1 },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_record_invalid',
    );

    // Tampered accountBind and binding mismatch
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record: { ...record, accountBind: flipOneByteBase64(record.accountBind) },
          binding: BINDING,
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_binding_mismatch',
    );
    await assert.rejects(
      () =>
        unwrapUserKeyWithPin({
          pin,
          record,
          binding: { ...BINDING, deviceId: 'device-rotated' },
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_binding_mismatch',
    );
  });

  it('rejects invalid keyVersion/rawKey lengths on wrap and enforces strict record schema', async () => {
    await assert.rejects(
      () =>
        wrapUserKeyWithPin({
          pin: '123456',
          userKey: { version: 1, rawKey: randomBytes(32) },
          binding: BINDING,
          lockMode: 'session',
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_key_invalid',
    );
    await assert.rejects(
      () =>
        wrapUserKeyWithPin({
          pin: '123456',
          userKey: { version: 2, rawKey: randomBytes(64) },
          binding: BINDING,
          lockMode: 'session',
        }),
      (err: unknown) => err instanceof PinWrapError && err.code === 'pin_key_invalid',
    );

    const valid: PinWrapRecord = {
      v: 1,
      kdf: 'pbkdf2-sha256',
      iterations: 600_000,
      salt: bytesToBase64(randomBytes(16)),
      iv: bytesToBase64(randomBytes(12)),
      ct: bytesToBase64(randomBytes(48)),
      keyVersion: 2,
      accountBind: bytesToBase64(randomBytes(32)),
      createdAt: 1000,
      failCount: 0,
      lockMode: 'session',
    };
    assert.equal(isValidPinWrapRecord(valid), true);

    for (const fc of [0, 1, 2, 3, 4]) {
      assert.equal(isValidPinWrapRecord({ ...valid, failCount: fc }), true);
    }
    for (const badFc of [-1, 5, 6, 1.5, NaN, '0', null]) {
      assert.equal(isValidPinWrapRecord({ ...valid, failCount: badFc }), false);
    }

    assert.equal(isValidPinWrapRecord(null), false);
    assert.equal(isValidPinWrapRecord([]), false);
    assert.equal(isValidPinWrapRecord({ ...valid, pin: '123456' }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, v: 2 }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, kdf: 'argon2id' }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, iterations: 100_000 }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, lockMode: 'disk' }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, createdAt: -1 }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, createdAt: 1.5 }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, salt: bytesToBase64(randomBytes(15)) }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, iv: bytesToBase64(randomBytes(16)) }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, ct: bytesToBase64(randomBytes(47)) }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, accountBind: bytesToBase64(randomBytes(16)) }), false);
    assert.equal(isValidPinWrapRecord({ ...valid, keyVersion: 1 }), false);

    // Non-canonical base64 (whitespace) rejected
    assert.equal(isValidPinWrapRecord({ ...valid, salt: `${valid.salt}\n` }), false);
  });
});

describe('OPFS PIN wipe tombstone and storage-heal guard', () => {
  it('writes, reads, parses, validates, and clears nk-pin-wipe', async () => {
    const tombstone: PinWipeTombstone = {
      v: 1,
      accountBindHash: bytesToBase64(randomBytes(32)),
      wipedAt: 1_767_225_600_123,
      epoch: 3,
    };

    assert.equal(isValidPinWipeTombstone(tombstone), true);
    assert.equal(isValidPinWipeTombstone({ ...tombstone, extra: true }), false);
    assert.equal(isValidPinWipeTombstone({ ...tombstone, v: 2 }), false);
    assert.equal(isValidPinWipeTombstone({ ...tombstone, accountBindHash: '' }), false);
    assert.equal(isValidPinWipeTombstone({ ...tombstone, wipedAt: -1 }), false);
    assert.equal(isValidPinWipeTombstone({ ...tombstone, epoch: 1.5 }), false);
    assert.equal(parsePinWipeTombstone('{bad json'), null);

    const { files, root } = createMockOpfs();
    await withMockChromeOpfs(root, async () => {
      assert.deepEqual(await readPinWipeTombstone(), { status: 'absent' });
      assert.equal(await writePinWipeTombstone(tombstone, { skipOpfs: true }), false);
      assert.equal(await writePinWipeTombstone(tombstone), true);
      assert.ok(files.has(OPFS_PIN_WIPE_FILE));
      assert.deepEqual(await readPinWipeTombstone(), { status: 'present', tombstone });
      assert.equal(await clearPinWipeTombstone(), true);
      assert.ok(!files.has(OPFS_PIN_WIPE_FILE));
      assert.deepEqual(await readPinWipeTombstone(), { status: 'absent' });

      files.set(OPFS_PIN_WIPE_FILE, 'not-valid-json');
      assert.deepEqual(await readPinWipeTombstone(), { status: 'broken' });
    });
  });

  it('strips pinWrap and pinMeta when restoring backup with valid nk-pin-wipe tombstone', async () => {
    const fakeWrap = {
      v: 1,
      kdf: 'pbkdf2-sha256',
      iterations: 600_000,
      salt: bytesToBase64(randomBytes(16)),
      iv: bytesToBase64(randomBytes(12)),
      ct: bytesToBase64(randomBytes(48)),
      keyVersion: 2,
      accountBind: bytesToBase64(randomBytes(32)),
      createdAt: 1000,
      failCount: 2,
      lockMode: 'persistent',
    };
    const fakeMeta = { configured: true, lockMode: 'persistent', updatedAt: 1000 };
    const backupData = {
      [LOCAL_ACCOUNT]: TEST_ACCOUNT,
      [LOCAL_PREFS]: { stayDuration: '12h' },
      [LOCAL_EPOCH]: 2,
      [LOCAL_STORAGE_GEN]: 7,
      [LOCAL_PIN_WRAP]: fakeWrap,
      [LOCAL_PIN_META]: fakeMeta,
    };

    const { files, root } = createMockOpfs();
    files.set(
      OPFS_BACKUP_FILE,
      JSON.stringify({ v: 1, gen: 7, epoch: 2, deviceId: TEST_ACCOUNT.deviceId, data: backupData }),
    );
    files.set(
      OPFS_PIN_WIPE_FILE,
      JSON.stringify({
        v: 1,
        accountBindHash: bytesToBase64(randomBytes(32)),
        wipedAt: 1_767_225_700_000,
        epoch: 2,
      }),
    );

    const { ext, store } = createMockChromeExt();
    await withMockChromeOpfs(root, async () => {
      const healer = createStorageHealer(ext);
      const res = await healer.prepareRead();
      assert.equal(res, 'ok');
    });

    assert.deepEqual(store.get(LOCAL_ACCOUNT), TEST_ACCOUNT);
    assert.deepEqual(store.get(LOCAL_PREFS), { stayDuration: '12h' });
    assert.equal(store.get(LOCAL_EPOCH), 2);
    assert.equal(store.get(LOCAL_STORAGE_GEN), 7);
    assert.equal(store.has(LOCAL_PIN_WRAP), false);
    assert.equal(store.has(LOCAL_PIN_META), false);
    assert.equal(files.has(OPFS_BACKUP_FILE), false);
    assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
    assert.equal(files.has(OPFS_CLEAN_FILE), true);
    assert.equal(files.get(OPFS_GEN_FILE), '7');
  });

  it('preserves pinWrap and pinMeta on backup restore when tombstone is absent', async () => {
    const fakeWrap = { marker: 'encrypted-pin-wrap' };
    const fakeMeta = { configured: true, lockMode: 'persistent', updatedAt: 1000 };
    const backupData = {
      [LOCAL_ACCOUNT]: TEST_ACCOUNT,
      [LOCAL_EPOCH]: 2,
      [LOCAL_STORAGE_GEN]: 5,
      [LOCAL_PIN_WRAP]: fakeWrap,
      [LOCAL_PIN_META]: fakeMeta,
    };

    const { files, root } = createMockOpfs();
    files.set(
      OPFS_BACKUP_FILE,
      JSON.stringify({ v: 1, gen: 5, epoch: 2, deviceId: TEST_ACCOUNT.deviceId, data: backupData }),
    );

    const { ext, store } = createMockChromeExt();
    await withMockChromeOpfs(root, async () => {
      const healer = createStorageHealer(ext);
      assert.equal(await healer.prepareRead(), 'ok');
    });

    assert.deepEqual(store.get(LOCAL_PIN_WRAP), fakeWrap);
    assert.deepEqual(store.get(LOCAL_PIN_META), fakeMeta);
    assert.equal(files.has(OPFS_BACKUP_FILE), false);
  });

  it('strips pinWrap and pinMeta fail-closed and deletes nk-pin-wipe when tombstone is corrupt or unreadable', async () => {
    const fakeWrap = { marker: 'encrypted-pin-wrap' };
    const fakeMeta = { configured: true, lockMode: 'persistent', updatedAt: 1000 };
    const backupData = {
      [LOCAL_ACCOUNT]: TEST_ACCOUNT,
      [LOCAL_EPOCH]: 2,
      [LOCAL_STORAGE_GEN]: 5,
      [LOCAL_PIN_WRAP]: fakeWrap,
      [LOCAL_PIN_META]: fakeMeta,
    };

    // Corrupt / truncated tombstone
    {
      const { files, root } = createMockOpfs();
      files.set(
        OPFS_BACKUP_FILE,
        JSON.stringify({ v: 1, gen: 5, epoch: 2, deviceId: TEST_ACCOUNT.deviceId, data: backupData }),
      );
      files.set(OPFS_PIN_WIPE_FILE, '{corrupt');

      const { ext, store } = createMockChromeExt();
      await withMockChromeOpfs(root, async () => {
        const healer = createStorageHealer(ext);
        assert.equal(await healer.prepareRead(), 'ok');
      });

      assert.equal(store.has(LOCAL_PIN_WRAP), false);
      assert.equal(store.has(LOCAL_PIN_META), false);
      assert.deepEqual(store.get(LOCAL_ACCOUNT), TEST_ACCOUNT);
      assert.equal(files.has(OPFS_BACKUP_FILE), false);
      assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
    }

    // Present but unreadable tombstone (getFile fails with non-NotFoundError)
    {
      const { files, root } = createMockOpfs();
      files.set(
        OPFS_BACKUP_FILE,
        JSON.stringify({ v: 1, gen: 5, epoch: 2, deviceId: TEST_ACCOUNT.deviceId, data: backupData }),
      );
      files.set(OPFS_PIN_WIPE_FILE, 'present');
      const origGetFileHandle = root.getFileHandle.bind(root);
      (root as { getFileHandle: FileSystemDirectoryHandle['getFileHandle'] }).getFileHandle = async (
        name: string,
        opts?: { create?: boolean },
      ) => {
        const h = await origGetFileHandle(name, opts);
        if (name === OPFS_PIN_WIPE_FILE) {
          return {
            kind: h.kind,
            name: h.name,
            async getFile() {
              throw new Error('disk read failure');
            },
            isSameEntry: h.isSameEntry.bind(h),
          } as unknown as FileSystemFileHandle;
        }
        return h;
      };

      const { ext, store } = createMockChromeExt();
      await withMockChromeOpfs(root, async () => {
        const healer = createStorageHealer(ext);
        assert.equal(await healer.prepareRead(), 'ok');
      });

      assert.equal(store.has(LOCAL_PIN_WRAP), false);
      assert.equal(store.has(LOCAL_PIN_META), false);
      assert.deepEqual(store.get(LOCAL_ACCOUNT), TEST_ACCOUNT);
      assert.equal(files.has(OPFS_BACKUP_FILE), false);
      assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
    }
  });

  it('includes nk-pin-wipe in OPFS_BACKUP_FILES so sign-out/reset cleanup removes it', async () => {
    assert.ok(OPFS_BACKUP_FILES.includes(OPFS_PIN_WIPE_FILE));
    const { files, root } = createMockOpfs();
    files.set(OPFS_PIN_WIPE_FILE, JSON.stringify({ v: 1, accountBindHash: 'x', wipedAt: 1, epoch: 1 }));
    await withMockChromeOpfs(root, async () => {
      assert.equal(await clearOpfsFilesChecked(OPFS_BACKUP_FILES), 'ok');
    });
    assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
  });

  it('strips lingering pinWrap/pinMeta when tombstone is valid and no backup exists or same gen/epoch', async () => {
    // Case A: no backup file
    {
      const { files, root } = createMockOpfs();
      files.set(
        OPFS_PIN_WIPE_FILE,
        JSON.stringify({
          v: 1,
          accountBindHash: bytesToBase64(randomBytes(32)),
          wipedAt: 1_767_225_800_000,
          epoch: 2,
        }),
      );
      const { ext, store } = createMockChromeExt({
        [LOCAL_ACCOUNT]: TEST_ACCOUNT,
        [LOCAL_EPOCH]: 2,
        [LOCAL_STORAGE_GEN]: 4,
        [LOCAL_PIN_WRAP]: { stale: true },
        [LOCAL_PIN_META]: { configured: true },
      });
      await withMockChromeOpfs(root, async () => {
        const healer = createStorageHealer(ext);
        assert.equal(await healer.prepareRead(), 'ok');
      });
      assert.equal(store.has(LOCAL_PIN_WRAP), false);
      assert.equal(store.has(LOCAL_PIN_META), false);
      assert.deepEqual(store.get(LOCAL_ACCOUNT), TEST_ACCOUNT);
      assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
    }

    // Case B: same gen & epoch with pinWrap still in storage.local
    {
      const { files, root } = createMockOpfs();
      const backupData = {
        [LOCAL_ACCOUNT]: TEST_ACCOUNT,
        [LOCAL_EPOCH]: 2,
        [LOCAL_STORAGE_GEN]: 4,
        [LOCAL_PIN_WRAP]: { stale: true },
        [LOCAL_PIN_META]: { configured: true },
      };
      files.set(
        OPFS_BACKUP_FILE,
        JSON.stringify({ v: 1, gen: 4, epoch: 2, deviceId: TEST_ACCOUNT.deviceId, data: backupData }),
      );
      files.set(
        OPFS_PIN_WIPE_FILE,
        JSON.stringify({
          v: 1,
          accountBindHash: bytesToBase64(randomBytes(32)),
          wipedAt: 1_767_225_900_000,
          epoch: 2,
        }),
      );
      const { ext, store } = createMockChromeExt(backupData);
      await withMockChromeOpfs(root, async () => {
        const healer = createStorageHealer(ext);
        assert.equal(await healer.prepareRead(), 'ok');
      });
      assert.equal(store.has(LOCAL_PIN_WRAP), false);
      assert.equal(store.has(LOCAL_PIN_META), false);
      assert.deepEqual(store.get(LOCAL_ACCOUNT), TEST_ACCOUNT);
      assert.equal(files.has(OPFS_BACKUP_FILE), false);
      assert.equal(files.has(OPFS_PIN_WIPE_FILE), false);
    }
  });
});
