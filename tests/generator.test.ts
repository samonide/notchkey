import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { BackgroundGenerator } from '../src/background/generator.js';
import { CoreEngine } from '../src/core/engine.js';
import {
  GEN_CHARSET_DIGITS,
  GEN_CHARSET_LOWER,
  GEN_CHARSET_SYMBOLS,
  GEN_CHARSET_UPPER,
  GEN_ERR_INVALID_OPTIONS,
  GEN_ERR_INVALID_WORDLIST,
  GEN_ERR_MAX_ATTEMPTS,
  GEN_ERR_NEED_MORE_BYTES,
  GEN_ERR_OUTPUT_TOO_SMALL,
  GEN_FLAG_DIGITS,
  GEN_FLAG_LOWER,
  GEN_FLAG_SYMBOLS,
  GEN_FLAG_UPPER,
  GeneratorEngine,
  GeneratorError,
  normalizeRandomOptions,
  normalizeWordsOptions,
  WORD_FLAG_CAPS,
  WORD_FLAG_NUM,
} from '../src/core/generator.js';
import { loadReferenceWordlist, refGenRandom, refGenWords } from './generator-reference.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const WASM_PATH = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');
const PSL_BIN_PATH = path.join(ROOT, 'out', 'core', 'psl.bin');
const WORDLIST_TXT_PATH = path.join(ROOT, 'core', 'wordlist', 'eff_large_wordlist.txt');
const WORDLIST_BIN_PATH = path.join(ROOT, 'out', 'core', 'wordlist.bin');
const TOOLCHAIN_PATH = path.join(ROOT, 'core', 'toolchain.json');

const hasWasm = fs.existsSync(WASM_PATH) && fs.existsSync(WORDLIST_BIN_PATH);
const hasPsl = fs.existsSync(PSL_BIN_PATH);

function requireWasmIfCi(): boolean {
  if (hasWasm) return true;
  if (process.env.CI === 'true') {
    assert.fail(`Missing built WASM/wordlist artifacts in CI: ${WASM_PATH}, ${WORDLIST_BIN_PATH}`);
  }
  return false;
}

function makeEngine(): Promise<GeneratorEngine> {
  return GeneratorEngine.create(
    fs.readFileSync(WASM_PATH),
    new Uint8Array(fs.readFileSync(WORDLIST_BIN_PATH)),
  );
}

const LOOK_ALIKES = new Set(['0', 'O', '1', 'l', 'I', '|']);

describe('Word list integrity (EFF Large Wordlist)', () => {
  it('matches pinned checksum, has >= 7,776 unique lowercase ASCII words, and is strictly prefix-free', () => {
    const tc = JSON.parse(fs.readFileSync(TOOLCHAIN_PATH, 'utf8'));
    assert.ok(tc.wordlist, 'toolchain.json must pin wordlist metadata');
    const raw = fs.readFileSync(WORDLIST_TXT_PATH);
    const sha = crypto.createHash('sha256').update(raw).digest('hex');
    assert.equal(sha, tc.wordlist.sha256, 'wordlist sha256 mismatch');

    const words = loadReferenceWordlist(WORDLIST_TXT_PATH);
    assert.ok(words.length >= 7776, `expected >= 7776 words, got ${words.length}`);
    assert.equal(words.length, tc.wordlist.wordCount);

    const unique = new Set(words);
    assert.equal(unique.size, words.length, 'wordlist contains duplicates');

    for (const w of words) {
      assert.match(w, /^[a-z][a-z-]*$/, `unexpected characters in word: ${w}`);
    }

    const sorted = [...words].sort();
    for (let i = 0; i < sorted.length - 1; i++) {
      assert.equal(
        sorted[i + 1]!.startsWith(sorted[i]!),
        false,
        `prefix collision: ${sorted[i]} is a prefix of ${sorted[i + 1]}`,
      );
    }
  });
});

describe('Generator option validation (bad cases refused, never silently clamped)', () => {
  it('refuses out-of-range, non-integer, and invalid random options', () => {
    for (const badLen of [0, -1, 7, 129, 256, 20.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(
        () => normalizeRandomOptions({ kind: 'random', length: badLen }),
        (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
        `expected invalid_options for length=${badLen}`,
      );
    }

    // Every option off (lower: false) must be refused
    assert.throws(
      () => normalizeRandomOptions({ kind: 'random', lower: false, caps: false, num: false, sym: false }),
      (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
    );
    assert.throws(
      () => normalizeRandomOptions({ kind: 'random', lower: false, caps: true, num: true, sym: true }),
      (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
    );

    // Non-boolean flags must be refused
    assert.throws(
      () => normalizeRandomOptions({ kind: 'random', caps: 1 as unknown as boolean }),
      (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
    );

    // Shortest (8), longest (64), defaults (20, all on), and lower-only are accepted
    assert.deepEqual(normalizeRandomOptions({ kind: 'random' }), { length: 20, flags: 0x0f });
    assert.deepEqual(normalizeRandomOptions({ kind: 'random', length: 8 }), { length: 8, flags: 0x0f });
    assert.deepEqual(normalizeRandomOptions({ kind: 'random', length: 64 }), { length: 64, flags: 0x0f });
    assert.deepEqual(
      normalizeRandomOptions({ kind: 'random', length: 8, caps: false, num: false, sym: false }),
      { length: 8, flags: GEN_FLAG_LOWER },
    );
  });

  it('refuses out-of-range, non-integer, and invalid word phrase options', () => {
    for (const badWords of [0, -1, 2, 9, 100, 4.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(
        () => normalizeWordsOptions({ kind: 'words', words: badWords }),
        (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
        `expected invalid_options for words=${badWords}`,
      );
    }

    assert.throws(
      () => normalizeWordsOptions({ kind: 'words', num: 'yes' as unknown as boolean }),
      (err: unknown) => err instanceof GeneratorError && err.code === 'invalid_options',
    );

    assert.deepEqual(normalizeWordsOptions({ kind: 'words' }), {
      words: 5,
      flags: WORD_FLAG_CAPS | WORD_FLAG_NUM,
    });
    assert.deepEqual(normalizeWordsOptions({ kind: 'words', words: 3, caps: false, num: false }), {
      words: 3,
      flags: 0,
    });
    assert.deepEqual(normalizeWordsOptions({ kind: 'words', words: 8, caps: true, num: true }), {
      words: 8,
      flags: WORD_FLAG_CAPS | WORD_FLAG_NUM,
    });
  });
});

describe('Generator Blood WASM bad cases (repeated bytes, too few bytes, edge lengths, raw ABI)', () => {
  it('rejects all-zero and repeated bytes when multiple classes are required, never emitting a weaker password', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      // All-zero bytes always select index 0 ('a'), failing uppercase/digit/symbol check on every attempt
      const manyZeros = new Uint8Array(20 * 128);
      assert.throws(
        () => engine.generateRandomWithBytes({ kind: 'random', length: 20 }, manyZeros),
        (err: unknown) => err instanceof GeneratorError && err.code === 'max_attempts',
      );

      // All-0xFF bytes are always >= limit (207 for 69 chars) so every byte is rejected -> need_more_bytes
      const manyFF = new Uint8Array(512).fill(0xff);
      assert.throws(
        () => engine.generateRandomWithBytes({ kind: 'random', length: 20 }, manyFF),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );

      // With ONLY lowercase on, all-zero bytes legitimately produces 'a' repeated
      const lowerOnly = engine.generateRandomWithBytes(
        { kind: 'random', length: 8, caps: false, num: false, sym: false },
        new Uint8Array(8),
      );
      assert.equal(lowerOnly, 'aaaaaaaa');
    } finally {
      engine.wipe();
    }
  });

  it('rejects too few bytes for both random and words without reusing or stretching bytes', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      // Empty bytes
      assert.throws(
        () => engine.generateRandomWithBytes({ kind: 'random', length: 8 }, new Uint8Array(0)),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );
      assert.throws(
        () => engine.generateWordsWithBytes({ kind: 'words', words: 3 }, new Uint8Array(0)),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );

      // 7 bytes for length 8
      assert.throws(
        () =>
          engine.generateRandomWithBytes(
            { kind: 'random', length: 8, caps: false, num: false, sym: false },
            new Uint8Array(7),
          ),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );

      // 5 bytes for 3 words (needs at least 6 bytes)
      assert.throws(
        () =>
          engine.generateWordsWithBytes(
            { kind: 'words', words: 3, caps: false, num: false },
            new Uint8Array(5),
          ),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );

      // Exactly 6 bytes for 3 words succeeds without num, fails with num (missing 1 byte for -NN)
      const noNum = engine.generateWordsWithBytes(
        { kind: 'words', words: 3, caps: false, num: false },
        new Uint8Array(6),
      );
      assert.equal(noNum.split('-').length >= 3, true);
      assert.throws(
        () =>
          engine.generateWordsWithBytes(
            { kind: 'words', words: 3, caps: false, num: true },
            new Uint8Array(6),
          ),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );

      // Words byte rejection: 0xFFFF >= 62208 is rejected, so 6 bytes of 0xFF gives need_more_bytes
      assert.throws(
        () =>
          engine.generateWordsWithBytes(
            { kind: 'words', words: 3, caps: false, num: false },
            new Uint8Array(6).fill(0xff),
          ),
        (err: unknown) => err instanceof GeneratorError && err.code === 'need_more_bytes',
      );
    } finally {
      engine.wipe();
    }
  });

  it('handles shortest and longest lengths and only-one-kind-on cleanly', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      const rShort = engine.generate({ kind: 'random', length: 8 });
      const rLong = engine.generate({ kind: 'random', length: 64 });
      const rLower = engine.generate({
        kind: 'random',
        length: 20,
        caps: false,
        num: false,
        sym: false,
      });
      assert.equal(rShort.length, 8);
      assert.equal(rLong.length, 64);
      assert.equal(rLower.length, 20);
      for (const ch of rLower) {
        assert.ok(GEN_CHARSET_LOWER.includes(ch), `unexpected char in lower-only: ${ch}`);
      }
      for (const pw of [rShort, rLong, rLower]) {
        for (const ch of pw) {
          assert.equal(LOOK_ALIKES.has(ch), false, `look-alike char ${ch} must never appear`);
        }
      }

      const wShort = engine.generate({ kind: 'words', words: 3, caps: false, num: false });
      const wLong = engine.generate({ kind: 'words', words: 8, caps: true, num: true });
      assert.ok(wShort.length >= 3 * 3 + 2);
      assert.match(wLong, /-\d{2}$/);
    } finally {
      engine.wipe();
    }
  });

  it('refuses raw Blood ABI bad options, bad output lengths, and corrupt wordlists', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      const rand = crypto.randomBytes(256);
      assert.equal(engine.rawGenRandom(7, 0x0f, rand, 64).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenRandom(65, 0x0f, rand, 64).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenRandom(20, 0x00, rand, 64).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenRandom(20, 0x0e, rand, 64).rc, GEN_ERR_INVALID_OPTIONS); // lower off
      assert.equal(engine.rawGenRandom(20, 0x1f, rand, 64).rc, GEN_ERR_INVALID_OPTIONS); // unknown bit
      assert.equal(engine.rawGenRandom(20, 0x0f, rand, 19).rc, GEN_ERR_OUTPUT_TOO_SMALL);
      assert.equal(engine.rawGenRandom(20, 0x0f, new Uint8Array(0), 20).rc, GEN_ERR_NEED_MORE_BYTES);

      const validWl = new Uint8Array(fs.readFileSync(WORDLIST_BIN_PATH));
      assert.equal(engine.rawWordlistValidate(validWl), 0);
      assert.notEqual(engine.rawWordlistValidate(new Uint8Array(0)), 0);
      assert.notEqual(engine.rawWordlistValidate(new Uint8Array(12)), 0);
      const badMagic = new Uint8Array(validWl);
      badMagic[0] = (badMagic[0] ?? 0) ^ 0xff;
      assert.notEqual(engine.rawWordlistValidate(badMagic), 0);
      assert.equal(engine.rawGenWords(badMagic, 4, 3, rand, 128).rc, GEN_ERR_INVALID_WORDLIST);
      assert.equal(engine.rawGenWords(validWl, 2, 3, rand, 128).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenWords(validWl, 9, 3, rand, 128).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenWords(validWl, 4, 4, rand, 128).rc, GEN_ERR_INVALID_OPTIONS);
      assert.equal(engine.rawGenWords(validWl, 4, 3, rand, 4).rc, GEN_ERR_OUTPUT_TOO_SMALL);
    } finally {
      engine.wipe();
    }
  });
});

describe('Known-answer & differential equivalence (Blood WASM == TS reference)', () => {
  it('matches plain TypeScript reference identically on fixed bytes and 300 random inputs', async () => {
    if (!requireWasmIfCi()) return;
    const words = loadReferenceWordlist(WORDLIST_TXT_PATH);
    const engine = await makeEngine();
    try {
      // Fixed known-answer bytes -> fixed result
      const fixedBytes = Uint8Array.from([
        0, 25, 49, 57, 1, 26, 50, 58, 2, 27, 51, 59, 3, 28, 52, 60, 4, 29, 53, 61,
      ]);
      const fixedRandom = engine.generateRandomWithBytes({ kind: 'random', length: 20 }, fixedBytes);
      const expectedRandom = refGenRandom(20, 0x0f, fixedBytes);
      assert.equal(expectedRandom.ok, true);
      if (expectedRandom.ok) {
        assert.equal(fixedRandom, expectedRandom.value);
      }

      const fixedWordBytes = Uint8Array.from([0, 0, 1, 0, 2, 0, 3, 0, 42]);
      const fixedWords = engine.generateWordsWithBytes({ kind: 'words', words: 4 }, fixedWordBytes);
      const expectedWords = refGenWords(words, 4, WORD_FLAG_CAPS | WORD_FLAG_NUM, fixedWordBytes);
      assert.equal(expectedWords.ok, true);
      if (expectedWords.ok) {
        assert.equal(fixedWords, expectedWords.value);
      }

      // 200 random differential checks for random passwords across lengths & flag combinations
      const flagCombos = [
        { caps: false, num: false, sym: false, bits: GEN_FLAG_LOWER },
        { caps: true, num: false, sym: false, bits: GEN_FLAG_LOWER | GEN_FLAG_UPPER },
        { caps: false, num: true, sym: false, bits: GEN_FLAG_LOWER | GEN_FLAG_DIGITS },
        { caps: false, num: false, sym: true, bits: GEN_FLAG_LOWER | GEN_FLAG_SYMBOLS },
        { caps: true, num: true, sym: false, bits: GEN_FLAG_LOWER | GEN_FLAG_UPPER | GEN_FLAG_DIGITS },
        { caps: true, num: true, sym: true, bits: 0x0f },
      ];
      for (let i = 0; i < 200; i++) {
        const len = 8 + (i % 57);
        const fc = flagCombos[i % flagCombos.length]!;
        const rb = new Uint8Array(crypto.randomBytes(len * 4 + 32));
        const ref = refGenRandom(len, fc.bits, rb);
        if (ref.ok) {
          const got = engine.generateRandomWithBytes(
            { kind: 'random', length: len, caps: fc.caps, num: fc.num, sym: fc.sym },
            rb,
          );
          assert.equal(got, ref.value, `mismatch on random differential #${i}`);
        } else {
          assert.throws(() =>
            engine.generateRandomWithBytes(
              { kind: 'random', length: len, caps: fc.caps, num: fc.num, sym: fc.sym },
              rb,
            ),
          );
        }
      }

      // 100 random differential checks for word phrases
      for (let i = 0; i < 100; i++) {
        const wc = 3 + (i % 6);
        const caps = (i & 1) !== 0;
        const num = (i & 2) !== 0;
        const bits = (caps ? WORD_FLAG_CAPS : 0) | (num ? WORD_FLAG_NUM : 0);
        const rb = new Uint8Array(crypto.randomBytes(wc * 4 + 8));
        const ref = refGenWords(words, wc, bits, rb);
        assert.equal(ref.ok, true);
        if (ref.ok) {
          const got = engine.generateWordsWithBytes({ kind: 'words', words: wc, caps, num }, rb);
          assert.equal(got, ref.value, `mismatch on words differential #${i}`);
        }
      }
    } finally {
      engine.wipe();
    }
  });
});

describe('Memory wiping, core trap isolation, and concurrent requests', () => {
  it('wipes input random bytes and generated results from WASM linear memory after every call', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      // Use a distinctive 16-byte marker inside random bytes that is unlikely to collide with code/data
      const marker = Uint8Array.from([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x17, 0x28, 0x39,
      ]);
      const randBuf = new Uint8Array(128);
      randBuf.set(marker, 0);
      crypto.randomFillSync(randBuf.subarray(16));

      const pw = engine.generateRandomWithBytes({ kind: 'random', length: 24 }, randBuf);
      const mem = engine.getMemoryBufferForTest();
      assert.ok(mem);
      assert.equal(
        Buffer.from(mem).includes(Buffer.from(pw, 'utf8')),
        false,
        'generated random password must be wiped from WASM memory',
      );
      assert.equal(
        Buffer.from(mem).includes(Buffer.from(marker)),
        false,
        'input random bytes must be wiped from WASM memory',
      );

      // Same check for word phrase
      const phrase = engine.generateWordsWithBytes({ kind: 'words', words: 5 }, randBuf);
      const mem2 = engine.getMemoryBufferForTest();
      assert.ok(mem2);
      assert.equal(
        Buffer.from(mem2).includes(Buffer.from(phrase, 'utf8')),
        false,
        'generated word phrase must be wiped from WASM memory',
      );
      assert.equal(
        Buffer.from(mem2).includes(Buffer.from(marker)),
        false,
        'input random bytes for words must be wiped from WASM memory',
      );
    } finally {
      engine.wipe();
    }
  });

  it('isolates traps from search CoreEngine, wipes on trap, and recovers on next request', async () => {
    if (!requireWasmIfCi() || !hasPsl) return;
    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const wlBytes = new Uint8Array(fs.readFileSync(WORDLIST_BIN_PATH));

    const searchCore = await CoreEngine.create(wasmBytes, pslBytes);
    assert.equal(
      searchCore.buildIndex([
        { numericId: 1, name: 'GitHub', username: 'user', noSiteMatch: false, uris: [] },
      ]),
      true,
    );

    const bgGen = new BackgroundGenerator(async () => ({
      wasmBytes,
      wordlistBytes: wlBytes,
    }));

    try {
      const ok1 = await bgGen.generate({ kind: 'random', length: 20 });
      assert.equal(ok1.ok, true);

      // Force a real WASM out-of-bounds trap on the generator engine
      const genEng = bgGen.getEngineForTest() as GeneratorEngine;
      assert.ok(genEng);
      const memBeforeTrap = genEng.getMemoryBufferForTest();
      assert.ok(memBeforeTrap);

      assert.throws(() => genEng.rawTriggerOutOfBoundsForTest());
      assert.equal(genEng.isAlive(), false, 'trapped generator engine must be dropped');
      assert.equal(
        memBeforeTrap.every((b) => b === 0),
        true,
        'trapped generator WASM linear memory must be zeroed',
      );

      // Search core is completely unaffected!
      assert.equal(searchCore.isAlive(), true);
      const sq = searchCore.query(null, 'github');
      assert.ok(sq);
      assert.equal(sq.rows.length, 1);

      // Next generator request recovers cleanly with a fresh WASM instance
      const ok2 = await bgGen.generate({ kind: 'words', words: 4 });
      assert.equal(ok2.ok, true);
    } finally {
      bgGen.wipe();
      searchCore.wipe();
    }
  });

  it('handles two concurrent requests cleanly on cold start and warm start', async () => {
    if (!requireWasmIfCi()) return;
    const wasmBytes = fs.readFileSync(WASM_PATH);
    const wlBytes = new Uint8Array(fs.readFileSync(WORDLIST_BIN_PATH));
    let loads = 0;
    const bgGen = new BackgroundGenerator(async () => {
      loads++;
      await new Promise((r) => setTimeout(r, 15));
      return { wasmBytes, wordlistBytes: wlBytes };
    });

    try {
      const [a, b] = await Promise.all([
        bgGen.generate({ kind: 'random', length: 20 }),
        bgGen.generate({ kind: 'words', words: 4 }),
      ]);
      assert.equal(a.ok, true);
      assert.equal(b.ok, true);
      assert.equal(loads, 1, 'concurrent cold requests must share a single asset load');
      if (a.ok && b.ok) {
        assert.equal(a.value.length, 20);
        assert.notEqual(a.value, b.value);
      }

      // Concurrent warm requests (including an invalid one alongside a valid one)
      const [c, d] = await Promise.all([
        bgGen.generate({ kind: 'random', length: 7 }),
        bgGen.generate({ kind: 'random', length: 16 }),
      ]);
      assert.equal(c.ok, false);
      assert.equal(d.ok, true);
      if (d.ok) assert.equal(d.value.length, 16);
    } finally {
      bgGen.wipe();
    }
  });
});

describe('Generator start-up failure', () => {
  it('wipes memory and reports a plain error when the core traps while checking the word list', async (t) => {
    const memory = new WebAssembly.Memory({ initial: 1 });
    t.mock.method(WebAssembly, 'instantiate', async () => ({
      exports: {
        memory,
        blood_alloc: () => 64,
        nk_version: () => 1,
        nk_gen_random: () => 0,
        nk_gen_words: () => 0,
        nk_wordlist_validate: () => {
          throw new WebAssembly.RuntimeError('unreachable');
        },
      },
    }));
    const emptyModule = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
    await assert.rejects(
      GeneratorEngine.create(emptyModule, new Uint8Array([7, 7, 7])),
      (err: unknown) => err instanceof GeneratorError && err.code === 'core_failed',
    );
    assert.ok(new Uint8Array(memory.buffer).every((b) => b === 0));
  });
});

describe('Statistical uniformity (no character, position, or word bias)', () => {
  it('random password positions and characters are uniform over a large sample', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await makeEngine();
    try {
      const allChars =
        GEN_CHARSET_LOWER + GEN_CHARSET_UPPER + GEN_CHARSET_DIGITS + GEN_CHARSET_SYMBOLS;
      const charIdx = new Map<string, number>();
      for (let i = 0; i < allChars.length; i++) charIdx.set(allChars[i]!, i);

      const SAMPLES = 20_000;
      const LEN = 12;
      const posUpper = new Array<number>(LEN).fill(0);
      const posDigit = new Array<number>(LEN).fill(0);
      const posSym = new Array<number>(LEN).fill(0);
      const charCounts = new Array<number>(allChars.length).fill(0);

      for (let s = 0; s < SAMPLES; s++) {
        const pw = engine.generate({ kind: 'random', length: LEN });
        for (let p = 0; p < LEN; p++) {
          const ch = pw[p]!;
          const ci = charIdx.get(ch);
          assert.ok(ci !== undefined, `unexpected char ${ch}`);
          charCounts[ci]!++;
          if (GEN_CHARSET_UPPER.includes(ch)) posUpper[p]!++;
          else if (GEN_CHARSET_DIGITS.includes(ch)) posDigit[p]!++;
          else if (GEN_CHARSET_SYMBOLS.includes(ch)) posSym[p]!++;
        }
      }

      // Check positional uniformity for uppercase, digits, and symbols (df = 11; chi2 critical at p=1e-6 is ~48.3)
      const checkPositionUniform = (counts: number[], label: string, maxChi2: number) => {
        const total = counts.reduce((a, b) => a + b, 0);
        const exp = total / LEN;
        let chi2 = 0;
        for (let p = 0; p < LEN; p++) {
          const d = counts[p]! - exp;
          chi2 += (d * d) / exp;
        }
        assert.ok(
          chi2 < maxChi2,
          `positional bias detected for ${label}: chi2=${chi2.toFixed(2)} >= ${maxChi2}`,
        );
      };
      checkPositionUniform(posUpper, 'uppercase', 60);
      checkPositionUniform(posDigit, 'digits', 60);
      checkPositionUniform(posSym, 'symbols', 60);

      // Check within-class character uniformity for each of the 4 classes
      const checkUniform = (
        counts: number[],
        offset: number,
        count: number,
        label: string,
        maxChi2: number,
      ) => {
        let total = 0;
        for (let i = 0; i < count; i++) total += counts[offset + i]!;
        const exp = total / count;
        let chi2 = 0;
        for (let i = 0; i < count; i++) {
          const d = counts[offset + i]! - exp;
          chi2 += (d * d) / exp;
        }
        assert.ok(chi2 < maxChi2, `${label} uniformity chi2=${chi2.toFixed(2)} >= ${maxChi2}`);
      };
      // Very conservative thresholds (p < 1e-7) so real bias fails while random noise almost never flakes
      checkUniform(charCounts, 0, GEN_CHARSET_LOWER.length, 'lowercase', 80);
      checkUniform(charCounts, GEN_CHARSET_LOWER.length, GEN_CHARSET_UPPER.length, 'uppercase', 80);
      checkUniform(
        charCounts,
        GEN_CHARSET_LOWER.length + GEN_CHARSET_UPPER.length,
        GEN_CHARSET_DIGITS.length,
        'digits',
        45,
      );
      checkUniform(
        charCounts,
        GEN_CHARSET_LOWER.length + GEN_CHARSET_UPPER.length + GEN_CHARSET_DIGITS.length,
        GEN_CHARSET_SYMBOLS.length,
        'symbols',
        55,
      );

      // Cross-class uniformity across all 69 characters at length 64 (4,000 passwords = 256,000 draws).
      // At length 64 the "at least one of each kind" constraint shifts expected shares by <0.04%,
      // whereas modulo bias (e.g. b % 69 without rejection) scores in the thousands (df = 68).
      const LONG_SAMPLES = 4_000;
      const LONG_LEN = 64;
      const longCharCounts = new Array<number>(allChars.length).fill(0);
      for (let s = 0; s < LONG_SAMPLES; s++) {
        const pw = engine.generate({ kind: 'random', length: LONG_LEN });
        for (let p = 0; p < LONG_LEN; p++) {
          const ci = charIdx.get(pw[p]!);
          assert.ok(ci !== undefined, `unexpected char ${pw[p]}`);
          longCharCounts[ci]!++;
        }
      }
      checkUniform(longCharCounts, 0, allChars.length, 'all 69 chars (len 64)', 140);
    } finally {
      engine.wipe();
    }
  });

  it('word phrases choose words and 2-digit numbers uniformly over a large sample', async () => {
    if (!requireWasmIfCi()) return;
    const words = loadReferenceWordlist(WORDLIST_TXT_PATH);
    const wordToIdx = new Map<string, number>();
    for (let i = 0; i < words.length; i++) wordToIdx.set(words[i]!, i);

    const engine = await makeEngine();
    try {
      const BUCKETS = 36; // 7776 / 36 = 216 words per bucket
      const bucketCounts = new Array<number>(BUCKETS).fill(0);
      const numCounts = new Array<number>(90).fill(0);

      const SAMPLES = 15_000;
      for (let s = 0; s < SAMPLES; s++) {
        const phrase = engine.generate({ kind: 'words', words: 4, caps: false, num: true });
        const lastDash = phrase.lastIndexOf('-');
        const numVal = Number(phrase.slice(lastDash + 1));
        assert.ok(Number.isInteger(numVal) && numVal >= 10 && numVal <= 99);
        numCounts[numVal - 10]!++;

        // Split into 4 words (note: 4 EFF words contain an internal hyphen, so match greedily)
        let rem = phrase.slice(0, lastDash);
        for (let w = 0; w < 4; w++) {
          let matched = '';
          if (w === 3) {
            matched = rem;
          } else {
            // Since the wordlist is prefix-free, try first hyphen or second hyphen
            const h1 = rem.indexOf('-');
            const c1 = rem.slice(0, h1);
            if (wordToIdx.has(c1)) {
              matched = c1;
              rem = rem.slice(h1 + 1);
            } else {
              const h2 = rem.indexOf('-', h1 + 1);
              matched = rem.slice(0, h2);
              rem = rem.slice(h2 + 1);
            }
          }
          const idx = wordToIdx.get(matched);
          assert.ok(idx !== undefined, `unknown word in phrase: ${matched}`);
          bucketCounts[Math.floor(idx / 216)]!++;
        }
      }

      // Word bucket uniformity (df = 35, p=1e-7 critical ~95)
      const expBucket = (SAMPLES * 4) / BUCKETS;
      let chi2Words = 0;
      for (const c of bucketCounts) {
        const d = c - expBucket;
        chi2Words += (d * d) / expBucket;
      }
      assert.ok(chi2Words < 105, `word bucket bias: chi2=${chi2Words.toFixed(2)}`);

      // Number 10..99 uniformity (df = 89, p=1e-7 critical ~170)
      const expNum = SAMPLES / 90;
      let chi2Num = 0;
      for (const c of numCounts) {
        const d = c - expNum;
        chi2Num += (d * d) / expNum;
      }
      assert.ok(chi2Num < 185, `number 10..99 bias: chi2=${chi2Num.toFixed(2)}`);
    } finally {
      engine.wipe();
    }
  });
});
