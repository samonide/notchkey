import fs from 'node:fs';
import {
  GEN_CHARSET_DIGITS,
  GEN_CHARSET_LOWER,
  GEN_CHARSET_SYMBOLS,
  GEN_CHARSET_UPPER,
  GEN_ERR_INVALID_OPTIONS,
  GEN_ERR_MAX_ATTEMPTS,
  GEN_ERR_NEED_MORE_BYTES,
  GEN_FLAG_DIGITS,
  GEN_FLAG_LOWER,
  GEN_FLAG_SYMBOLS,
  GEN_FLAG_UPPER,
  GEN_MAX_LENGTH,
  GEN_MAX_WORDS,
  GEN_MIN_LENGTH,
  GEN_MIN_WORDS,
  WORD_FLAG_CAPS,
  WORD_FLAG_NUM,
} from '../src/core/generator.js';

export const REF_MAX_ATTEMPTS = 128;

export function loadReferenceWordlist(txtPath: string): string[] {
  const text = fs.readFileSync(txtPath, 'utf8');
  const words: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2 || !parts[1]) continue;
    words.push(parts[1]);
  }
  return words;
}

export type RefGenOutcome =
  | { ok: true; value: string }
  | { ok: false; code: number };

/**
 * Plain TypeScript reference for random password generation.
 * Must produce bit-for-bit identical output to Blood `nk_gen_random` for any input.
 */
export function refGenRandom(length: number, flags: number, randBytes: Uint8Array): RefGenOutcome {
  if (!Number.isInteger(length) || length < GEN_MIN_LENGTH || length > GEN_MAX_LENGTH) {
    return { ok: false, code: GEN_ERR_INVALID_OPTIONS };
  }
  if (!Number.isInteger(flags) || (flags & ~0x0f) !== 0 || (flags & GEN_FLAG_LOWER) === 0) {
    return { ok: false, code: GEN_ERR_INVALID_OPTIONS };
  }
  if (randBytes.length === 0) {
    return { ok: false, code: GEN_ERR_NEED_MORE_BYTES };
  }

  let alphabet = GEN_CHARSET_LOWER;
  const lowerEnd = alphabet.length;
  if ((flags & GEN_FLAG_UPPER) !== 0) alphabet += GEN_CHARSET_UPPER;
  const upperEnd = alphabet.length;
  if ((flags & GEN_FLAG_DIGITS) !== 0) alphabet += GEN_CHARSET_DIGITS;
  const digitsEnd = alphabet.length;
  if ((flags & GEN_FLAG_SYMBOLS) !== 0) alphabet += GEN_CHARSET_SYMBOLS;

  const alphaLen = alphabet.length;
  const limit = Math.floor(256 / alphaLen) * alphaLen;

  let rpos = 0;
  for (let attempt = 0; attempt < REF_MAX_ATTEMPTS; attempt++) {
    let out = '';
    let seen = 0;
    while (out.length < length) {
      if (rpos >= randBytes.length) {
        return { ok: false, code: GEN_ERR_NEED_MORE_BYTES };
      }
      const b = randBytes[rpos++]!;
      if (b >= limit) continue;
      const idx = b % alphaLen;
      out += alphabet[idx]!;
      if (idx < lowerEnd) seen |= GEN_FLAG_LOWER;
      else if (idx < upperEnd) seen |= GEN_FLAG_UPPER;
      else if (idx < digitsEnd) seen |= GEN_FLAG_DIGITS;
      else seen |= GEN_FLAG_SYMBOLS;
    }
    if (seen === flags) {
      return { ok: true, value: out };
    }
  }
  return { ok: false, code: GEN_ERR_MAX_ATTEMPTS };
}

/**
 * Plain TypeScript reference for word phrase generation.
 * Must produce bit-for-bit identical output to Blood `nk_gen_words` for any input.
 */
export function refGenWords(
  words: readonly string[],
  wordCount: number,
  flags: number,
  randBytes: Uint8Array,
): RefGenOutcome {
  if (!Number.isInteger(wordCount) || wordCount < GEN_MIN_WORDS || wordCount > GEN_MAX_WORDS) {
    return { ok: false, code: GEN_ERR_INVALID_OPTIONS };
  }
  if (!Number.isInteger(flags) || (flags & ~0x03) !== 0) {
    return { ok: false, code: GEN_ERR_INVALID_OPTIONS };
  }

  const nWords = words.length;
  const wordLimit = Math.floor(65536 / nWords) * nWords;
  let rpos = 0;
  const chosen: string[] = [];

  for (let w = 0; w < wordCount; w++) {
    let idx = -1;
    while (idx < 0) {
      if (rpos + 2 > randBytes.length) {
        return { ok: false, code: GEN_ERR_NEED_MORE_BYTES };
      }
      const v = randBytes[rpos]! | (randBytes[rpos + 1]! << 8);
      rpos += 2;
      if (v < wordLimit) {
        idx = v % nWords;
      }
    }
    let word = words[idx]!;
    if ((flags & WORD_FLAG_CAPS) !== 0 && word.length > 0) {
      word = word[0]!.toUpperCase() + word.slice(1);
    }
    chosen.push(word);
  }

  let out = chosen.join('-');
  if ((flags & WORD_FLAG_NUM) !== 0) {
    let num = -1;
    while (num < 0) {
      if (rpos >= randBytes.length) {
        return { ok: false, code: GEN_ERR_NEED_MORE_BYTES };
      }
      const b = randBytes[rpos++]!;
      if (b < 180) {
        num = 10 + (b % 90);
      }
    }
    out += `-${num}`;
  }

  return { ok: true, value: out };
}
