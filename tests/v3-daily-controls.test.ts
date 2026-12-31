import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  GEN_AMBIGUOUS_CHARS,
  GEN_CHARSET_SYMBOLS,
  GEN_MAX_LENGTH,
  GeneratorEngine,
  GeneratorError,
  generateRandomCustomWithBytes,
  normalizeRandomConfig,
} from '../src/core/generator.js';
import { GeneratorSession } from '../src/popup/generator-session.js';
import {
  applyLimitPreservingExact,
  normalizeSortMode,
  rankSiteMatches,
  sortVaultItems,
} from '../src/popup/home-helpers.js';
import {
  buildUsageMap,
  decryptRecentList,
  encryptRecentList,
  recordRecentEntry,
} from '../src/background/recent.js';
import { createFillHandler } from '../src/background/fill.js';
import { FillSession } from '../src/popup/fill-session.js';
import { fillMessageHtml } from '../src/popup/fill-view.js';
import { decryptVaultItems, type RawCipher, type UnwrappedUserKey } from '../src/crypto/vault.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import type { ExtPort, WebExtApi } from '../src/platform/ext.js';
import type {
  CoreMatchResultItem,
  FillRequest,
  FillResponse,
} from '../src/types/messages.js';
import type { VaultItemSummary } from '../src/types/vault.js';

const ROOT = process.cwd();
const WASM_PATH = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');
const WORDLIST_PATH = path.join(ROOT, 'out', 'core', 'wordlist.bin');

function makeUserKey(): UnwrappedUserKey {
  const raw = new Uint8Array(32);
  for (let i = 0; i < raw.length; i++) raw[i] = (i * 7 + 3) & 0xff;
  return { rawKey: raw, version: 1 };
}

function makeItem(overrides: Partial<VaultItemSummary> & { id: string }): VaultItemSummary {
  return {
    type: 1,
    name: overrides.id,
    username: 'user@example.com',
    host: 'example.com',
    ...overrides,
  };
}

describe('F4: Generator extended controls & 128-char cap', () => {
  it('lifts GEN_MAX_LENGTH to 128 while preserving default WASM path and validating symbol rules', () => {
    assert.equal(GEN_MAX_LENGTH, 128);

    const def = normalizeRandomConfig({ kind: 'random' });
    assert.equal(def.usesWasm, true);
    assert.equal(def.excludeAmbiguous, true);
    assert.equal(def.symbolSet, GEN_CHARSET_SYMBOLS);

    const extendedLen = normalizeRandomConfig({ kind: 'random', length: 128 });
    assert.equal(extendedLen.usesWasm, false);
    assert.equal(extendedLen.length, 128);

    const withLookAlikes = normalizeRandomConfig({ kind: 'random', excludeAmbiguous: false });
    assert.equal(withLookAlikes.usesWasm, false);
    assert.ok(withLookAlikes.lowerSet.includes('l'));
    assert.ok(withLookAlikes.upperSet.includes('I') && withLookAlikes.upperSet.includes('O'));
    assert.ok(withLookAlikes.digitSet.includes('0') && withLookAlikes.digitSet.includes('1'));
    assert.ok(withLookAlikes.symbolSet.includes('|'));

    const custom = normalizeRandomConfig({
      kind: 'random',
      symbols: '!@#$$%',
      excludeSymbols: '$%',
    });
    assert.equal(custom.symbolSet, '!@#');
    assert.equal(custom.usesWasm, false);

    // Reject empty remaining symbol set, alphanumerics, whitespace, and non-ASCII.
    for (const bad of [
      { kind: 'random' as const, symbols: '' },
      { kind: 'random' as const, symbols: 'abc' },
      { kind: 'random' as const, symbols: '! ?' },
      { kind: 'random' as const, symbols: '!@', excludeSymbols: '!@' },
      { kind: 'random' as const, length: 129 },
    ]) {
      assert.throws(
        () => normalizeRandomConfig(bad),
        (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
      );
    }
  });

  it('uses unbiased rejection sampling (skips bytes >= floor(256/N)*N) and generates 128-char passwords', async () => {
    const cfg = normalizeRandomConfig({
      kind: 'random',
      length: 8,
      caps: false,
      num: false,
      sym: false,
      excludeAmbiguous: false,
    });
    // alphaLen = 26 -> limit = Math.floor(256/26)*26 = 234. Bytes 234..255 MUST be skipped.
    const bytes = new Uint8Array([255, 250, 234, 0, 1, 2, 3, 4, 5, 6, 7]);
    assert.equal(generateRandomCustomWithBytes(cfg, bytes), 'abcdefgh');

    // Full engine test with real WASM + wordlist: 65 and 128 chars, custom symbols, look-alikes.
    const engine = await GeneratorEngine.create(
      fs.readFileSync(WASM_PATH),
      fs.readFileSync(WORDLIST_PATH),
    );
    const p128 = engine.generate({
      kind: 'random',
      length: 128,
      symbols: '!@',
    });
    assert.equal(p128.length, 128);
    assert.match(p128, /[a-z]/);
    assert.match(p128, /[A-Z]/);
    assert.match(p128, /[2-9]/);
    assert.match(p128, /[!@]/);
    for (const ch of p128) {
      assert.equal(GEN_AMBIGUOUS_CHARS.includes(ch), false, `unexpected look-alike ${ch}`);
    }
    const noSyms = engine.generate({
      kind: 'random',
      length: 65,
      symbols: '!#$',
      excludeSymbols: '!#',
    });
    assert.equal(noSyms.length, 65);
    assert.equal(noSyms.includes('!'), false);
    assert.equal(noSyms.includes('#'), false);
    assert.equal(noSyms.includes('$'), true);
    engine.wipe();
  });

  it('GeneratorSession sends default minimal options and includes F4 overrides only when changed', async () => {
    const sent: unknown[] = [];
    const session = new GeneratorSession({
      send: async (opts) => {
        sent.push(opts);
        return { ok: true, value: 'x'.repeat(opts.kind === 'random' ? (opts.length ?? 20) : 20) };
      },
      writeClipboard: async () => {},
      onChange: () => {},
    });
    await session.request();
    assert.deepEqual(sent[0], { kind: 'random', length: 20, caps: true, num: true, sym: true });

    await session.choose({
      length: 128,
      excludeAmbiguous: false,
      symbols: '!@#',
      excludeSymbols: '#',
    });
    assert.deepEqual(sent[1], {
      kind: 'random',
      length: 128,
      caps: true,
      num: true,
      sym: true,
      excludeAmbiguous: false,
      symbols: '!@#',
      excludeSymbols: '#',
    });
  });
});

describe('B9 + F7 + F12: Exact-host-first ranking, usage counts, and persistent sort', () => {
  it('tracks encrypted usage counts and keeps legacy v1 entries compatible', async () => {
    const userKey = makeUserKey();
    const binding = { serverUrl: 'https://vw.test', email: 'u@vw.test', deviceId: 'dev-1' };

    let list = recordRecentEntry([], 'a', 100);
    list = recordRecentEntry(list, 'b', 200);
    list = recordRecentEntry(list, 'a', 300);
    list = recordRecentEntry(list, 'a', 400);
    const enc = await encryptRecentList(list, userKey, binding);
    const dec = await decryptRecentList(enc, userKey, binding);
    assert.deepEqual(buildUsageMap(dec), {
      a: { at: 400, count: 3 },
      b: { at: 200, count: 1 },
    });

    // Legacy entry without `count` defaults to count=1.
    const legacyEnc = await encryptRecentList([{ id: 'old', at: 50 }], userKey, binding);
    const legacyDec = await decryptRecentList(legacyEnc, userKey, binding);
    assert.deepEqual(buildUsageMap(legacyDec), { old: { at: 50, count: 1 } });
  });

  it('always ranks exact-host matches first and never truncates them out', () => {
    const itemsById = new Map<string, VaultItemSummary>([
      ['base', makeItem({ id: 'base', name: 'A Base', host: 'example.com' })],
      ['host', makeItem({ id: 'host', name: 'B Host', host: 'app.example.com' })],
      ['exact1', makeItem({ id: 'exact1', name: 'Z Exact 1', host: 'app.example.com' })],
      ['exact2', makeItem({ id: 'exact2', name: 'Y Exact 2', host: 'app.example.com' })],
    ]);
    const matches: CoreMatchResultItem[] = [
      { id: 'base', siteStrength: 1, httpDowngrade: false, unsupportedRegex: false, searchScore: 100 },
      { id: 'host', siteStrength: 2, httpDowngrade: false, unsupportedRegex: false, searchScore: 50 },
      { id: 'exact1', siteStrength: 3, httpDowngrade: false, unsupportedRegex: false, searchScore: 10 },
      { id: 'exact2', siteStrength: 3, httpDowngrade: false, unsupportedRegex: false, searchScore: 10 },
    ];
    const usage = {
      base: { at: 999, count: 50 },
      exact1: { at: 100, count: 1 },
      exact2: { at: 500, count: 4 },
    };

    const rankedUsed = rankSiteMatches(matches, itemsById, usage, 'used');
    assert.deepEqual(
      rankedUsed.map((m) => m.id),
      ['exact2', 'exact1', 'host', 'base'],
    );

    const truncated = applyLimitPreservingExact(rankedUsed, 1);
    assert.deepEqual(
      truncated.map((m) => m.id),
      ['exact2', 'exact1'],
    );
  });

  it('sorts vault items persistently by name, site, recent, and most-used', () => {
    assert.equal(normalizeSortMode('invalid'), 'name');
    assert.equal(normalizeSortMode('used'), 'used');

    const items = [
      makeItem({ id: '1', name: 'Charlie', host: 'z.example' }),
      makeItem({ id: '2', name: 'Alpha', host: '' }),
      makeItem({ id: '3', name: 'Bravo', host: 'app.example' }),
    ];
    const usage = {
      '1': { at: 100, count: 5 },
      '3': { at: 500, count: 2 },
    };
    assert.deepEqual(sortVaultItems(items, 'name').map((i) => i.id), ['2', '3', '1']);
    assert.deepEqual(sortVaultItems(items, 'site', usage, 'app.example').map((i) => i.id), ['3', '1', '2']);
    assert.deepEqual(sortVaultItems(items, 'recent', usage).map((i) => i.id), ['3', '1', '2']);
    assert.deepEqual(sortVaultItems(items, 'used', usage).map((i) => i.id), ['1', '3', '2']);
  });
});

describe('F6: Explicit Fill anyway for non-matching / URL-less logins', () => {
  function makeMockPortPair() {
    const bgListeners: Array<(msg: unknown) => void> = [];
    const popupListeners: Array<(msg: unknown) => void> = [];
    const bgPort: ExtPort = {
      name: 'fill',
      postMessage: (m) => popupListeners.forEach((fn) => fn(m)),
      disconnect: () => {},
      onMessage: { addListener: (fn) => bgListeners.push(fn) },
      onDisconnect: { addListener: () => {} },
    };
    const popupPort: ExtPort = {
      name: 'fill',
      postMessage: (m) => bgListeners.forEach((fn) => fn(m)),
      disconnect: () => {},
      onMessage: { addListener: (fn) => popupListeners.push(fn) },
      onDisconnect: { addListener: () => {} },
    };
    return { bgPort, popupPort };
  }

  function makeFillHarness(pageUrl: string, destinations: string[]) {
    let nowMs = 1000;
    const filledCalls: Array<{ username: string; password: string | null }> = [];
    const ext = {
      tabs: {
        query: async () => [{ id: 7, url: pageUrl, active: true }],
        get: async () => ({ id: 7, url: pageUrl, active: true }),
      },
      scripting: {
        executeScript: async (inj: { args: [Record<string, unknown>] }) => {
          const mode = inj.args[0]?.mode;
          if (mode === 'open') return [{ result: { ok: true } }];
          if (mode === 'look') {
            return [{ result: { url: pageUrl, destinations, hasUser: true, hasPassword: true } }];
          }
          if (mode === 'fill') return [{ result: { ok: true } }];
          if (mode === 'kept') return [{ result: { kept: true } }];
          return [{ result: null }];
        },
      },
    } as unknown as WebExtApi;

    const handler = createFillHandler<{ id: string }>({
      ext,
      now: () => nowMs,
      loadItem: async (id) => ({
        ok: true,
        snap: { id },
        reprompt: false,
        fingerprint: 'fp-1',
      }),
      checkSnapshot: () => 'ok',
      openLogin: async () => ({
        ok: true,
        username: 'alice',
        password: 'pw',
        uris: [],
      }),
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: (h) => h.split('.').slice(-2).join('.'),
      verifyPassword: async () => ({ ok: true, expiresAt: nowMs + 60_000 }),
      onFilled: (info) => filledCalls.push({ username: info.username, password: info.password }),
    });

    const { bgPort, popupPort } = makeMockPortPair();
    handler.connect(bgPort);

    return {
      popupPort,
      filledCalls,
      advance: (ms: number) => {
        nowMs += ms;
      },
      send: (req: FillRequest) =>
        new Promise<FillResponse['result']>((resolve) => {
          const onMsg = (m: unknown) => {
            const r = m as FillResponse;
            if (r.id === req.id) resolve(r.result);
          };
          popupPort.onMessage.addListener(onMsg);
          popupPort.postMessage(req);
        }),
    };
  }

  it('requires explicit force + warning confirmation before filling an unmatched login', async () => {
    const h = makeFillHarness('https://intranet.internal/login', ['https://intranet.internal/login']);
    assert.deepEqual(await h.send({ id: 1, type: 'open' }), { kind: 'nologin' });

    // Without force, never fills.
    assert.deepEqual(await h.send({ id: 2, type: 'press', itemId: 'no-url', repeat: false }), {
      kind: 'stop',
      stop: 'changed',
    });

    // With force, first press warns with the exact destination origin.
    const warnRes = await h.send({ id: 3, type: 'press', itemId: 'no-url', repeat: false, force: true });
    assert.deepEqual(warnRes, {
      kind: 'warn',
      warn: [{ k: 'unmatched', to: 'https://intranet.internal' }],
      again: false,
      ask: false,
    });
    assert.equal(h.filledCalls.length, 0);

    // Warning HTML names the destination host.
    assert.equal(warnRes.kind, 'warn');
    const html = fillMessageHtml(warnRes, {
      host: 'intranet.internal',
      pageUrl: 'https://intranet.internal/login',
      canCopy: true,
    });
    assert.match(html, /isn’t saved for/);
    assert.match(html, /intranet\.internal/);

    // After MIN_READ_MS dwell, second explicit press fills.
    h.advance(700);
    assert.deepEqual(await h.send({ id: 4, type: 'press', itemId: 'no-url', repeat: false, force: true }), {
      kind: 'done',
      done: 'filled',
    });
    assert.equal(h.filledCalls.length, 1);
  });

  it('still refuses cross-site form action and http downgrade even with force=true', async () => {
    const cross = makeFillHarness('https://intranet.internal/login', ['https://evil.example/steal']);
    assert.deepEqual(await cross.send({ id: 1, type: 'press', itemId: 'x', repeat: false, force: true }), {
      kind: 'stop',
      stop: 'refused',
      to: 'https://evil.example/steal',
    });
    const down = makeFillHarness('https://intranet.internal/login', ['http://intranet.internal/login']);
    assert.deepEqual(await down.send({ id: 1, type: 'press', itemId: 'x', repeat: false, force: true }), {
      kind: 'stop',
      stop: 'tohttp',
      to: 'http://intranet.internal/login',
    });
  });

  it('FillSession preserves force on follow-up confirmation press and clears it on cancel', async () => {
    const sent: FillRequest[] = [];
    const session = new FillSession({
      connect: () => {
        const listeners: Array<(m: unknown) => void> = [];
        return {
          name: 'fill',
          postMessage: (m) => {
            const req = m as FillRequest;
            sent.push(req);
            const result =
              req.type === 'open'
                ? { kind: 'nologin' as const }
                : req.type === 'press' && req.force
                  ? { kind: 'warn' as const, warn: [{ k: 'unmatched' as const, to: 'https://a.test' }], again: false, ask: false }
                  : { kind: 'stop' as const, stop: 'changed' as const };
            queueMicrotask(() => listeners.forEach((fn) => fn({ id: req.id, result })));
          },
          disconnect: () => {},
          onMessage: { addListener: (fn) => listeners.push(fn) },
          onDisconnect: { addListener: () => {} },
        };
      },
      onChange: () => {},
    });
    await session.press('id-1', { force: true });
    await session.press('id-1');
    const presses = sent.filter((r) => r.type === 'press');
    assert.equal(presses.length, 2);
    assert.equal((presses[0] as Extract<FillRequest, { type: 'press' }>).force, true);
    assert.equal((presses[1] as Extract<FillRequest, { type: 'press' }>).force, true);
    session.cancel();
    assert.equal(session.force, false);
  });
});

describe('F11: Single-click row copy & viewPassword:false guard', () => {
  it('routes row copy through trusted background copy, omits password button when viewPassword=false, and keeps zero secrets in DOM attrs', () => {
    const popupSrc = fs.readFileSync(path.join(ROOT, 'src', 'popup', 'index.ts'), 'utf8');
    assert.match(popupSrc, /item\.viewPassword !== false && !item\.noPassword/);
    assert.match(popupSrc, /data-act="rowCopyUser" data-x="\$\{esc\(item\.id\)\}"/);
    assert.match(popupSrc, /data-act="rowCopyPass" data-x="\$\{esc\(item\.id\)\}"/);
    assert.match(popupSrc, /data-act="rowCopyTotp" data-x="\$\{esc\(item\.id\)\}"/);
    assert.match(popupSrc, /act === 'rowCopyPass' && \(item\.viewPassword === false \|\| item\.noPassword\)/);
  });

  it('decryptVaultItems preserves viewPassword:false (and fail-closes unexpected values) on personal ciphers', async () => {
    const rawKey = new Uint8Array(64).fill(0x33);
    const userKey: UnwrappedUserKey = { version: 1, rawKey };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), rawKey);
    const makeLogin = async (id: string, extra: Partial<RawCipher> = {}): Promise<RawCipher> => ({
      id,
      type: 1,
      name: await enc(`Item ${id}`),
      login: {
        username: await enc(`user-${id}`),
        password: await enc(`pass-${id}`),
        uris: [{ uri: await enc('https://billing.example/') }],
      },
      ...extra,
    });
    const ciphers: RawCipher[] = [
      await makeLogin('vp-false', { viewPassword: false }),
      await makeLogin('vp-weird', { viewPassword: 'nope' as unknown as boolean }),
      await makeLogin('vp-true', { viewPassword: true }),
      await makeLogin('vp-null', { viewPassword: null }),
      await makeLogin('vp-undef'),
    ];
    const summaries = await decryptVaultItems(ciphers, userKey, userKey.version);
    const byId = new Map(summaries.map((s) => [s.id, s]));
    assert.equal(byId.get('vp-false')?.viewPassword, false);
    assert.equal(byId.get('vp-weird')?.viewPassword, false);
    assert.equal('viewPassword' in (byId.get('vp-true') ?? {}), false);
    assert.equal('viewPassword' in (byId.get('vp-null') ?? {}), false);
    assert.equal('viewPassword' in (byId.get('vp-undef') ?? {}), false);
  });
});
