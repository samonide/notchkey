export const GEN_MIN_LENGTH = 8;
export const GEN_MAX_LENGTH = 128;
export const GEN_WASM_MAX_LENGTH = 64;
export const GEN_DEFAULT_LENGTH = 20;

export const GEN_MIN_WORDS = 3;
export const GEN_MAX_WORDS = 8;
export const GEN_DEFAULT_WORDS = 5;

export const GEN_FLAG_LOWER = 1;
export const GEN_FLAG_UPPER = 2;
export const GEN_FLAG_DIGITS = 4;
export const GEN_FLAG_SYMBOLS = 8;

export const WORD_FLAG_CAPS = 1;
export const WORD_FLAG_NUM = 2;

export const GEN_CHARSET_LOWER = 'abcdefghijkmnopqrstuvwxyz';
export const GEN_CHARSET_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
export const GEN_CHARSET_DIGITS = '23456789';
export const GEN_CHARSET_SYMBOLS = '!#$%&*+-=?@_';

export const GEN_CHARSET_LOWER_ALL = 'abcdefghijklmnopqrstuvwxyz';
export const GEN_CHARSET_UPPER_ALL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const GEN_CHARSET_DIGITS_ALL = '0123456789';
export const GEN_CHARSET_SYMBOLS_EXTENDED = '!#$%&*+-=?@_|';
export const GEN_AMBIGUOUS_CHARS = '0O1lI|';
export const GEN_MAX_CUSTOM_SYMBOLS = 64;

export const GEN_ERR_INVALID_OPTIONS = 0x80000001;
export const GEN_ERR_OUTPUT_TOO_SMALL = 0x80000002;
export const GEN_ERR_NEED_MORE_BYTES = 0x80000003;
export const GEN_ERR_MAX_ATTEMPTS = 0x80000004;
export const GEN_ERR_INVALID_WORDLIST = 0x80000005;

const MAX_RANDOM_REFILL_ROUNDS = 4;
// Longest phrase the word list check allows: 64 bytes a word, a hyphen between words, and "-99".
const MAX_WORDS_OUTPUT_BYTES = GEN_MAX_WORDS * 64 + (GEN_MAX_WORDS - 1) + 3;

export type GeneratorErrorCode =
  | 'invalid_options'
  | 'output_too_small'
  | 'need_more_bytes'
  | 'max_attempts'
  | 'invalid_wordlist'
  | 'core_failed';

export class GeneratorError extends Error {
  readonly code: GeneratorErrorCode;
  constructor(code: GeneratorErrorCode, message: string) {
    super(message);
    this.name = 'GeneratorError';
    this.code = code;
  }
}

export interface RandomPasswordOptions {
  kind: 'random';
  length?: number;
  lower?: boolean;
  caps?: boolean;
  num?: boolean;
  sym?: boolean;
  /** Default true (excludes 0, O, 1, l, I, |). Set false to include look-alike characters. */
  excludeAmbiguous?: boolean;
  /** Optional custom allowed symbol set (ASCII punctuation/symbols only). */
  symbols?: string;
  /** Optional characters removed from the allowed symbol set. */
  excludeSymbols?: string;
}

export interface WordPhraseOptions {
  kind: 'words';
  words?: number;
  caps?: boolean;
  num?: boolean;
}

export type GeneratorOptions = RandomPasswordOptions | WordPhraseOptions;

export type RandomBytesProvider = (buf: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer>;

export interface NormalizedRandomOptions {
  length: number;
  flags: number;
}

export interface NormalizedRandomConfig extends NormalizedRandomOptions {
  excludeAmbiguous: boolean;
  lowerSet: string;
  upperSet: string;
  digitSet: string;
  symbolSet: string;
  usesWasm: boolean;
}

export interface NormalizedWordsOptions {
  words: number;
  flags: number;
}

interface GeneratorCoreExports {
  memory: WebAssembly.Memory;
  blood_alloc(size: number, align: number): number;
  blood_free(ptr: number, size: number): void;
  nk_version(): number;
  nk_wordlist_validate(wlPtr: number, wlLen: number): number;
  nk_gen_random(
    length: number,
    flags: number,
    randPtr: number,
    randLen: number,
    outPtr: number,
    outLen: number,
  ): number;
  nk_gen_words(
    wlPtr: number,
    wlLen: number,
    wordCount: number,
    flags: number,
    randPtr: number,
    randLen: number,
    outPtr: number,
    outLen: number,
  ): number;
  nk_wipe(ptr: number, len: number): number;
}

function defaultGetRandomValues(buf: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(buf);
}

function expectOptionalBool(val: unknown, defaultValue: boolean, name: string): boolean {
  if (val === undefined) return defaultValue;
  if (typeof val !== 'boolean') {
    throw new GeneratorError('invalid_options', `Invalid boolean option: ${name}`);
  }
  return val;
}

export function normalizeRandomOptions(opts: RandomPasswordOptions): NormalizedRandomOptions {
  if (!opts || typeof opts !== 'object' || opts.kind !== 'random') {
    throw new GeneratorError('invalid_options', 'Invalid generator kind');
  }
  const length = opts.length === undefined ? GEN_DEFAULT_LENGTH : opts.length;
  if (
    typeof length !== 'number' ||
    !Number.isInteger(length) ||
    length < GEN_MIN_LENGTH ||
    length > GEN_MAX_LENGTH
  ) {
    throw new GeneratorError(
      'invalid_options',
      `Password length must be an integer between ${GEN_MIN_LENGTH} and ${GEN_MAX_LENGTH}`,
    );
  }

  const lower = expectOptionalBool(opts.lower, true, 'lower');
  if (!lower) {
    throw new GeneratorError('invalid_options', 'Lowercase letters cannot be turned off');
  }
  const caps = expectOptionalBool(opts.caps, true, 'caps');
  const num = expectOptionalBool(opts.num, true, 'num');
  const sym = expectOptionalBool(opts.sym, true, 'sym');

  const flags =
    GEN_FLAG_LOWER |
    (caps ? GEN_FLAG_UPPER : 0) |
    (num ? GEN_FLAG_DIGITS : 0) |
    (sym ? GEN_FLAG_SYMBOLS : 0);

  return { length, flags };
}

function validateSymbolString(raw: string, name: string, allowEmpty: boolean): string {
  if (typeof raw !== 'string') {
    throw new GeneratorError('invalid_options', `Invalid symbol option: ${name}`);
  }
  if (raw.length > GEN_MAX_CUSTOM_SYMBOLS) {
    throw new GeneratorError(
      'invalid_options',
      `${name} cannot exceed ${GEN_MAX_CUSTOM_SYMBOLS} characters`,
    );
  }
  const seen = new Set<string>();
  let out = '';
  for (const ch of raw) {
    const code = ch.charCodeAt(0);
    if (ch.length !== 1 || code < 0x21 || code > 0x7e) {
      throw new GeneratorError('invalid_options', `${name} must use printable ASCII symbols`);
    }
    const isAlphaNum =
      (code >= 0x30 && code <= 0x39) ||
      (code >= 0x41 && code <= 0x5a) ||
      (code >= 0x61 && code <= 0x7a);
    if (isAlphaNum) {
      throw new GeneratorError('invalid_options', `${name} cannot include letters or digits`);
    }
    if (!seen.has(ch)) {
      seen.add(ch);
      out += ch;
    }
  }
  if (!allowEmpty && out.length === 0) {
    throw new GeneratorError('invalid_options', 'At least one symbol is required when symbols are enabled');
  }
  return out;
}

/**
 * Validates and resolves all random password options, including F4 controls
 * (excludeAmbiguous, custom symbols, excludeSymbols, and length up to 128).
 */
export function normalizeRandomConfig(opts: RandomPasswordOptions): NormalizedRandomConfig {
  const { length, flags } = normalizeRandomOptions(opts);
  const excludeAmbiguous = expectOptionalBool(opts.excludeAmbiguous, true, 'excludeAmbiguous');
  const hasCustomSymbols = opts.symbols !== undefined;
  const hasExcludeSymbols = opts.excludeSymbols !== undefined && opts.excludeSymbols !== '';

  if (opts.excludeSymbols !== undefined && typeof opts.excludeSymbols !== 'string') {
    throw new GeneratorError('invalid_options', 'Invalid symbol option: excludeSymbols');
  }

  const lowerSet = excludeAmbiguous ? GEN_CHARSET_LOWER : GEN_CHARSET_LOWER_ALL;
  const upperSet =
    (flags & GEN_FLAG_UPPER) !== 0
      ? excludeAmbiguous
        ? GEN_CHARSET_UPPER
        : GEN_CHARSET_UPPER_ALL
      : '';
  const digitSet =
    (flags & GEN_FLAG_DIGITS) !== 0
      ? excludeAmbiguous
        ? GEN_CHARSET_DIGITS
        : GEN_CHARSET_DIGITS_ALL
      : '';

  let symbolSet = '';
  if ((flags & GEN_FLAG_SYMBOLS) !== 0) {
    let base = hasCustomSymbols
      ? validateSymbolString(opts.symbols!, 'symbols', false)
      : excludeAmbiguous
        ? GEN_CHARSET_SYMBOLS
        : GEN_CHARSET_SYMBOLS_EXTENDED;
    if (excludeAmbiguous && hasCustomSymbols) {
      base = [...base].filter((c) => !GEN_AMBIGUOUS_CHARS.includes(c)).join('');
    }
    if (hasExcludeSymbols) {
      const excluded = new Set([...opts.excludeSymbols!]);
      base = [...base].filter((c) => !excluded.has(c)).join('');
    }
    if (base.length === 0) {
      throw new GeneratorError(
        'invalid_options',
        'At least one symbol is required when symbols are enabled',
      );
    }
    symbolSet = base;
  } else if (hasCustomSymbols) {
    // Still validate format when caller passed a custom string while sym is off.
    validateSymbolString(opts.symbols!, 'symbols', true);
  }

  const usesWasm =
    length <= GEN_WASM_MAX_LENGTH &&
    excludeAmbiguous &&
    !hasCustomSymbols &&
    !hasExcludeSymbols;

  return {
    length,
    flags,
    excludeAmbiguous,
    lowerSet,
    upperSet,
    digitSet,
    symbolSet,
    usesWasm,
  };
}

/**
 * Generates a uniform random password for extended F4 options (lengths 65..128,
 * ambiguous chars included, or custom/excluded symbols) using full-candidate
 * rejection sampling with zero modulo bias and buffer wiping.
 */
export function generateRandomCustomWithBytes(
  config: NormalizedRandomConfig,
  randomBytes: Uint8Array,
): string {
  if (!(randomBytes instanceof Uint8Array)) {
    throw new GeneratorError('invalid_options', 'Random bytes must be a Uint8Array');
  }
  if (randomBytes.length === 0) {
    throw new GeneratorError('need_more_bytes', 'Not enough random bytes');
  }
  const alphabet = config.lowerSet + config.upperSet + config.digitSet + config.symbolSet;
  const alphaLen = alphabet.length;
  if (alphaLen === 0 || alphaLen > 256) {
    throw new GeneratorError('invalid_options', 'Invalid generator alphabet');
  }
  const lowerEnd = config.lowerSet.length;
  const upperEnd = lowerEnd + config.upperSet.length;
  const digitsEnd = upperEnd + config.digitSet.length;
  const limit = Math.floor(256 / alphaLen) * alphaLen;

  const outBytes = new Uint8Array(config.length);
  let rpos = 0;
  try {
    for (let attempt = 0; attempt < 128; attempt++) {
      let pos = 0;
      let seen = 0;
      while (pos < config.length) {
        if (rpos >= randomBytes.length) {
          throw new GeneratorError('need_more_bytes', 'Not enough random bytes');
        }
        const b = randomBytes[rpos++]!;
        if (b >= limit) continue;
        const idx = b % alphaLen;
        outBytes[pos++] = alphabet.charCodeAt(idx);
        if (idx < lowerEnd) seen |= GEN_FLAG_LOWER;
        else if (idx < upperEnd) seen |= GEN_FLAG_UPPER;
        else if (idx < digitsEnd) seen |= GEN_FLAG_DIGITS;
        else seen |= GEN_FLAG_SYMBOLS;
      }
      if ((seen & config.flags) === config.flags) {
        return textDecoder.decode(outBytes);
      }
    }
    throw new GeneratorError(
      'max_attempts',
      'Could not satisfy all required character kinds within attempt limit',
    );
  } finally {
    outBytes.fill(0);
  }
}

export function normalizeWordsOptions(opts: WordPhraseOptions): NormalizedWordsOptions {
  if (!opts || typeof opts !== 'object' || opts.kind !== 'words') {
    throw new GeneratorError('invalid_options', 'Invalid generator kind');
  }
  const words = opts.words === undefined ? GEN_DEFAULT_WORDS : opts.words;
  if (
    typeof words !== 'number' ||
    !Number.isInteger(words) ||
    words < GEN_MIN_WORDS ||
    words > GEN_MAX_WORDS
  ) {
    throw new GeneratorError(
      'invalid_options',
      `Word count must be an integer between ${GEN_MIN_WORDS} and ${GEN_MAX_WORDS}`,
    );
  }

  const caps = expectOptionalBool(opts.caps, true, 'caps');
  const num = expectOptionalBool(opts.num, true, 'num');
  const flags = (caps ? WORD_FLAG_CAPS : 0) | (num ? WORD_FLAG_NUM : 0);

  return { words, flags };
}

function mapCoreError(rc: number): GeneratorError {
  switch (rc >>> 0) {
    case GEN_ERR_INVALID_OPTIONS:
      return new GeneratorError('invalid_options', 'Invalid generator options');
    case GEN_ERR_OUTPUT_TOO_SMALL:
      return new GeneratorError('output_too_small', 'Output buffer too small');
    case GEN_ERR_NEED_MORE_BYTES:
      return new GeneratorError('need_more_bytes', 'Not enough random bytes');
    case GEN_ERR_MAX_ATTEMPTS:
      return new GeneratorError(
        'max_attempts',
        'Could not satisfy all required character kinds within attempt limit',
      );
    case GEN_ERR_INVALID_WORDLIST:
      return new GeneratorError('invalid_wordlist', 'Invalid word list');
    default:
      return new GeneratorError('core_failed', 'Generator core returned an error');
  }
}

const textDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Isolated Blood WebAssembly instance dedicated solely to password and word-phrase
 * generation. Separate from the search/matching CoreEngine so a trap or failure here
 * can never touch search, and a vault lock can never interrupt generation.
 *
 * Security invariants:
 * - Zero host imports.
 * - Randomness comes strictly from caller-supplied bytes (`crypto.getRandomValues`).
 * - Input random bytes and output buffers are wiped from WASM linear memory after
 *   every single call (both on success and on failure).
 * - On any WASM trap, linear memory is overwritten with zeros and the instance is
 *   dropped immediately.
 */
export class GeneratorEngine {
  private exports: GeneratorCoreExports | null;
  private wlPtr = 0;
  private wlLen = 0;
  private trapped = false;

  private constructor(exports: GeneratorCoreExports, wordlistBytes: Uint8Array) {
    this.exports = exports;
    let ptr: number;
    let rc: number;
    try {
      ptr = this.allocAndCopy(wordlistBytes);
      rc = exports.nk_wordlist_validate(ptr, wordlistBytes.length) >>> 0;
    } catch (err) {
      this.handleTrap();
      if (err instanceof GeneratorError) throw err;
      throw new GeneratorError('core_failed', 'Generator core trapped');
    }
    if (rc !== 0) {
      this.wipe();
      throw new GeneratorError('invalid_wordlist', `Invalid word list binary (code ${rc})`);
    }
    this.wlPtr = ptr;
    this.wlLen = wordlistBytes.length;
  }

  static async create(
    wasmBytes: BufferSource,
    wordlistBytes: Uint8Array,
  ): Promise<GeneratorEngine> {
    const compiled = await WebAssembly.compile(wasmBytes);
    if (WebAssembly.Module.imports(compiled).length !== 0) {
      throw new GeneratorError('core_failed', 'Refusing to instantiate WASM core with host imports');
    }
    const instance = await WebAssembly.instantiate(compiled, {});
    const exports = instance.exports as unknown as GeneratorCoreExports;
    if (
      typeof exports.nk_version !== 'function' ||
      (exports.nk_version() >>> 0) !== 1 ||
      typeof exports.nk_gen_random !== 'function' ||
      typeof exports.nk_gen_words !== 'function' ||
      typeof exports.nk_wordlist_validate !== 'function'
    ) {
      throw new GeneratorError('core_failed', 'Unexpected WASM generator exports');
    }
    return new GeneratorEngine(exports, wordlistBytes);
  }

  isAlive(): boolean {
    return this.exports !== null && !this.trapped;
  }

  /** Exposed strictly for memory-wipe and trap tests. */
  getMemoryBufferForTest(): Uint8Array | null {
    if (!this.exports) return null;
    return new Uint8Array(this.exports.memory.buffer);
  }

  private alloc(size: number): number {
    if (!this.exports || this.trapped) {
      throw new GeneratorError('core_failed', 'Generator engine is closed');
    }
    const allocSize = Math.max(1, size);
    const ptr = this.exports.blood_alloc(allocSize, 4) >>> 0;
    if (ptr === 0) {
      throw new GeneratorError('core_failed', 'WASM allocation failed');
    }
    return ptr;
  }

  private free(ptr: number, size: number): void {
    if (!this.exports || ptr === 0) return;
    this.exports.blood_free(ptr, Math.max(1, size));
  }

  private allocAndCopy(bytes: Uint8Array): number {
    const ptr = this.alloc(bytes.length);
    if (bytes.length > 0 && this.exports) {
      new Uint8Array(this.exports.memory.buffer, ptr, bytes.length).set(bytes);
    }
    return ptr;
  }

  private handleTrap(): void {
    this.trapped = true;
    this.wipe();
  }

  /**
   * Generates a random password using the exact caller-provided random bytes
   * (no automatic refilling; used directly for known-answer and boundary tests).
   * Wipes only its own copy of the bytes: the caller must zero `randomBytes`, as `generate` does.
   */
  generateRandomWithBytes(opts: RandomPasswordOptions, randomBytes: Uint8Array): string {
    const { length, flags } = normalizeRandomOptions(opts);
    if (!(randomBytes instanceof Uint8Array)) {
      throw new GeneratorError('invalid_options', 'Random bytes must be a Uint8Array');
    }
    if (!this.exports || this.trapped) {
      throw new GeneratorError('core_failed', 'Generator engine is closed');
    }

    let randPtr = 0;
    let outPtr = 0;
    const outCopy = new Uint8Array(length);
    try {
      randPtr = this.allocAndCopy(randomBytes);
      outPtr = this.alloc(length);
      const rc =
        this.exports.nk_gen_random(
          length,
          flags,
          randPtr,
          randomBytes.length,
          outPtr,
          length,
        ) >>> 0;
      if ((rc & 0x80000000) !== 0) {
        throw mapCoreError(rc);
      }
      if (rc !== length) {
        throw new GeneratorError('core_failed', 'Unexpected output length from generator core');
      }
      outCopy.set(new Uint8Array(this.exports.memory.buffer, outPtr, rc));
      return textDecoder.decode(outCopy);
    } catch (err) {
      if (err instanceof GeneratorError) throw err;
      this.handleTrap();
      throw new GeneratorError('core_failed', 'Generator core trapped');
    } finally {
      outCopy.fill(0);
      if (this.exports) {
        try {
          if (randPtr !== 0) {
            this.exports.nk_wipe(randPtr, randomBytes.length);
            this.free(randPtr, randomBytes.length);
          }
          if (outPtr !== 0) {
            this.exports.nk_wipe(outPtr, length);
            this.free(outPtr, length);
          }
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /**
   * Generates a word phrase using the exact caller-provided random bytes
   * (no automatic refilling; used directly for known-answer and boundary tests).
   * Wipes only its own copy of the bytes: the caller must zero `randomBytes`, as `generate` does.
   */
  generateWordsWithBytes(opts: WordPhraseOptions, randomBytes: Uint8Array): string {
    const { words, flags } = normalizeWordsOptions(opts);
    if (!(randomBytes instanceof Uint8Array)) {
      throw new GeneratorError('invalid_options', 'Random bytes must be a Uint8Array');
    }
    if (!this.exports || this.trapped) {
      throw new GeneratorError('core_failed', 'Generator engine is closed');
    }

    let randPtr = 0;
    let outPtr = 0;
    const outCopy = new Uint8Array(MAX_WORDS_OUTPUT_BYTES);
    try {
      randPtr = this.allocAndCopy(randomBytes);
      outPtr = this.alloc(MAX_WORDS_OUTPUT_BYTES);
      const rc =
        this.exports.nk_gen_words(
          this.wlPtr,
          this.wlLen,
          words,
          flags,
          randPtr,
          randomBytes.length,
          outPtr,
          MAX_WORDS_OUTPUT_BYTES,
        ) >>> 0;
      if ((rc & 0x80000000) !== 0) {
        throw mapCoreError(rc);
      }
      if (rc === 0 || rc > MAX_WORDS_OUTPUT_BYTES) {
        throw new GeneratorError('core_failed', 'Unexpected output length from generator core');
      }
      outCopy.set(new Uint8Array(this.exports.memory.buffer, outPtr, rc));
      return textDecoder.decode(outCopy.subarray(0, rc));
    } catch (err) {
      if (err instanceof GeneratorError) throw err;
      this.handleTrap();
      throw new GeneratorError('core_failed', 'Generator core trapped');
    } finally {
      outCopy.fill(0);
      if (this.exports) {
        try {
          if (randPtr !== 0) {
            this.exports.nk_wipe(randPtr, randomBytes.length);
            this.free(randPtr, randomBytes.length);
          }
          if (outPtr !== 0) {
            this.exports.nk_wipe(outPtr, MAX_WORDS_OUTPUT_BYTES);
            this.free(outPtr, MAX_WORDS_OUTPUT_BYTES);
          }
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /**
   * Generates a random password or word phrase using fresh bytes from `crypto.getRandomValues`.
   * If Blood reports `need_more_bytes`, requests a larger fresh random batch and retries
   * (up to MAX_RANDOM_REFILL_ROUNDS) without ever reusing or stretching previous bytes.
   */
  generate(
    opts: GeneratorOptions,
    getRandomValues: RandomBytesProvider = defaultGetRandomValues,
  ): string {
    if (!opts || typeof opts !== 'object') {
      throw new GeneratorError('invalid_options', 'Invalid generator options');
    }

    if (opts.kind === 'random') {
      const config = normalizeRandomConfig(opts);
      let byteCount = Math.max(128, config.length * 8);
      for (let round = 0; round < MAX_RANDOM_REFILL_ROUNDS; round++) {
        const randBuf = new Uint8Array(byteCount);
        try {
          getRandomValues(randBuf);
          return config.usesWasm
            ? this.generateRandomWithBytes(opts, randBuf)
            : generateRandomCustomWithBytes(config, randBuf);
        } catch (err) {
          if (err instanceof GeneratorError && err.code === 'need_more_bytes') {
            byteCount *= 2;
            continue;
          }
          throw err;
        } finally {
          randBuf.fill(0);
        }
      }
      throw new GeneratorError('need_more_bytes', 'Not enough usable random bytes');
    }

    if (opts.kind === 'words') {
      const { words } = normalizeWordsOptions(opts);
      let byteCount = Math.max(64, words * 8);
      for (let round = 0; round < MAX_RANDOM_REFILL_ROUNDS; round++) {
        const randBuf = new Uint8Array(byteCount);
        try {
          getRandomValues(randBuf);
          return this.generateWordsWithBytes(opts, randBuf);
        } catch (err) {
          if (err instanceof GeneratorError && err.code === 'need_more_bytes') {
            byteCount *= 2;
            continue;
          }
          throw err;
        } finally {
          randBuf.fill(0);
        }
      }
      throw new GeneratorError('need_more_bytes', 'Not enough usable random bytes');
    }

    throw new GeneratorError('invalid_options', 'Invalid generator kind');
  }

  /** Raw ABI helpers for boundary tests. */
  rawGenRandom(
    length: number,
    flags: number,
    randBytes: Uint8Array,
    outLen: number,
  ): { rc: number; out: Uint8Array } {
    if (!this.exports || this.trapped) {
      return { rc: GEN_ERR_INVALID_OPTIONS, out: new Uint8Array(0) };
    }
    let randPtr = 0;
    let outPtr = 0;
    try {
      randPtr = this.allocAndCopy(randBytes);
      outPtr = this.alloc(outLen);
      const rc =
        this.exports.nk_gen_random(
          length,
          flags,
          randPtr,
          randBytes.length,
          outPtr,
          outLen,
        ) >>> 0;
      const out =
        (rc & 0x80000000) === 0 && rc <= outLen
          ? new Uint8Array(this.exports.memory.buffer, outPtr, rc).slice()
          : new Uint8Array(0);
      return { rc, out };
    } catch {
      this.handleTrap();
      throw new GeneratorError('core_failed', 'Generator core trapped');
    } finally {
      if (this.exports) {
        try {
          if (randPtr !== 0) {
            this.exports.nk_wipe(randPtr, randBytes.length);
            this.free(randPtr, randBytes.length);
          }
          if (outPtr !== 0) {
            this.exports.nk_wipe(outPtr, outLen);
            this.free(outPtr, outLen);
          }
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  rawGenWords(
    wlBytes: Uint8Array,
    wordCount: number,
    flags: number,
    randBytes: Uint8Array,
    outLen: number,
  ): { rc: number; out: Uint8Array } {
    if (!this.exports || this.trapped) {
      return { rc: GEN_ERR_INVALID_OPTIONS, out: new Uint8Array(0) };
    }
    let wlPtr = 0;
    let randPtr = 0;
    let outPtr = 0;
    try {
      wlPtr = this.allocAndCopy(wlBytes);
      randPtr = this.allocAndCopy(randBytes);
      outPtr = this.alloc(outLen);
      const rc =
        this.exports.nk_gen_words(
          wlPtr,
          wlBytes.length,
          wordCount,
          flags,
          randPtr,
          randBytes.length,
          outPtr,
          outLen,
        ) >>> 0;
      const out =
        (rc & 0x80000000) === 0 && rc <= outLen
          ? new Uint8Array(this.exports.memory.buffer, outPtr, rc).slice()
          : new Uint8Array(0);
      return { rc, out };
    } catch {
      this.handleTrap();
      throw new GeneratorError('core_failed', 'Generator core trapped');
    } finally {
      if (this.exports) {
        try {
          if (wlPtr !== 0) {
            this.exports.nk_wipe(wlPtr, wlBytes.length);
            this.free(wlPtr, wlBytes.length);
          }
          if (randPtr !== 0) {
            this.exports.nk_wipe(randPtr, randBytes.length);
            this.free(randPtr, randBytes.length);
          }
          if (outPtr !== 0) {
            this.exports.nk_wipe(outPtr, outLen);
            this.free(outPtr, outLen);
          }
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  rawWordlistValidate(wlBytes: Uint8Array): number {
    if (!this.exports || this.trapped) return 99;
    let ptr = 0;
    try {
      ptr = this.allocAndCopy(wlBytes);
      return this.exports.nk_wordlist_validate(ptr, wlBytes.length) >>> 0;
    } catch {
      this.handleTrap();
      return 99;
    } finally {
      if (ptr !== 0 && this.exports) {
        try {
          this.exports.nk_wipe(ptr, wlBytes.length);
          this.free(ptr, wlBytes.length);
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /** Exposed strictly for trap-isolation tests: passes an out-of-bounds pointer to WASM. */
  rawTriggerOutOfBoundsForTest(): number {
    if (!this.exports || this.trapped) {
      throw new GeneratorError('core_failed', 'Generator engine is closed');
    }
    const oobPtr = this.exports.memory.buffer.byteLength + 64;
    try {
      return this.exports.nk_gen_random(20, 0x0f, oobPtr, 64, oobPtr, 20) >>> 0;
    } catch {
      this.handleTrap();
      throw new GeneratorError('core_failed', 'Generator core trapped');
    }
  }

  /** Overwrites the entire WASM linear memory with zeros and drops the instance. */
  wipe(): void {
    const exp = this.exports;
    this.exports = null;
    this.wlPtr = 0;
    this.wlLen = 0;
    if (!exp) return;
    try {
      new Uint8Array(exp.memory.buffer).fill(0);
    } catch {
      // Best-effort wipe.
    }
  }
}
