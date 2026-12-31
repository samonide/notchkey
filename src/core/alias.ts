// Pure, zero-network local email alias generators using CSPRNG with unbiased rejection sampling.
// Invariants:
// - Never uses Math.random().
// - Never leaks raw input strings in thrown error messages.
// - Enforces RFC-safe email and domain bounds (64-char local part, 253-char domain, 254-char total).

import type { RandomBytesProvider } from './generator.js';

export const ALIAS_DEFAULT_TOKEN_LEN = 10;
export const ALIAS_DEFAULT_WORDS = 2;
export const ALIAS_MIN_WORDS = 1;
export const ALIAS_MAX_WORDS = 4;
export const ALIAS_MAX_TAG_LEN = 32;
export const ALIAS_MAX_LOCAL_LEN = 64;
export const ALIAS_MAX_DOMAIN_LEN = 253;
export const ALIAS_MAX_EMAIL_LEN = 254;

const TOKEN_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
const LOCAL_SAFE_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

// Built-in compact pool of neutral lowercase ASCII words for offline word aliases.
const DEFAULT_ALIAS_WORDS: readonly string[] = [
  'amber', 'anchor', 'apricot', 'arch', 'aspen', 'atlas', 'autumn', 'badger',
  'bamboo', 'banner', 'basalt', 'beacon', 'birch', 'breeze', 'brook', 'canyon',
  'cedar', 'chalk', 'cinder', 'clover', 'cobalt', 'comet', 'copper', 'coral',
  'creek', 'crest', 'cyprus', 'daisy', 'delta', 'dune', 'ember', 'fable',
  'falcon', 'fennel', 'fern', 'field', 'finch', 'fjord', 'flint', 'flora',
  'forest', 'frost', 'gable', 'garden', 'glade', 'grain', 'granite', 'grove',
  'harbor', 'haven', 'hazel', 'heather', 'heron', 'hill', 'holly', 'horizon',
  'indigo', 'inlet', 'iris', 'island', 'ivory', 'jasper', 'juniper', 'kelp',
  'kestrel', 'lagoon', 'larch', 'linden', 'linen', 'lodge', 'lotus', 'maple',
  'marble', 'marsh', 'meadow', 'mesa', 'mist', 'moss', 'nectar', 'nettle',
  'north', 'oak', 'oasis', 'ochre', 'olive', 'onyx', 'orchid', 'osprey',
  'otter', 'pebble', 'perch', 'petal', 'pine', 'plume', 'pond', 'poplar',
  'prairie', 'quartz', 'quill', 'reed', 'ridge', 'river', 'robin', 'rowan',
  'saffron', 'sage', 'sand', 'sedge', 'shadow', 'shell', 'shore', 'sierra',
  'slate', 'sorrel', 'sparrow', 'spruce', 'stone', 'stream', 'summit', 'thistle',
  'timber', 'topaz', 'trail', 'tulip', 'valley', 'willow', 'wren', 'yarrow',
];

export type AliasErrorCode =
  | 'invalid_email'
  | 'invalid_domain'
  | 'invalid_label'
  | 'invalid_options';

export class AliasError extends Error {
  readonly code: AliasErrorCode;
  constructor(code: AliasErrorCode, message: string) {
    super(message);
    this.name = 'AliasError';
    this.code = code;
  }
}

const defaultRandomBytes: RandomBytesProvider = (buf) => crypto.getRandomValues(buf);

function createByteReader(getRandomBytes: RandomBytesProvider) {
  const buf = new Uint8Array(16) as Uint8Array<ArrayBuffer>;
  let pos = buf.length;
  return {
    nextByte(): number {
      if (pos >= buf.length) {
        getRandomBytes(buf);
        pos = 0;
      }
      return buf[pos++]!;
    },
    nextUint32(): number {
      const b0 = this.nextByte();
      const b1 = this.nextByte();
      const b2 = this.nextByte();
      const b3 = this.nextByte();
      return (((b0 << 24) >>> 0) + (b1 << 16) + (b2 << 8) + b3) >>> 0;
    },
  };
}

function sampleUnbiased(
  maxExclusive: number,
  reader: ReturnType<typeof createByteReader>,
): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x1_0000_0000) {
    throw new AliasError('invalid_options', 'Invalid random bound');
  }
  if (maxExclusive === 1) return 0;
  if (maxExclusive <= 256) {
    const limit = Math.floor(256 / maxExclusive) * maxExclusive;
    while (true) {
      const b = reader.nextByte();
      if (b < limit) return b % maxExclusive;
    }
  }
  const limit = Math.floor(0x1_0000_0000 / maxExclusive) * maxExclusive;
  while (true) {
    const n = reader.nextUint32();
    if (n < limit) return n % maxExclusive;
  }
}

export function isValidDomain(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  const d = raw.trim().toLowerCase();
  if (d.length === 0 || d.length > ALIAS_MAX_DOMAIN_LEN) return false;
  if (d.includes('..') || d.startsWith('.') || d.endsWith('.')) return false;
  const labels = d.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return false;
  }
  const tld = labels[labels.length - 1]!;
  return tld.length >= 2 && !/^\d+$/.test(tld);
}

export function isValidEmail(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  const email = raw.trim();
  if (email.length === 0 || email.length > ALIAS_MAX_EMAIL_LEN) return false;
  const at = email.indexOf('@');
  if (at <= 0 || at !== email.lastIndexOf('@')) return false;
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (local.length === 0 || local.length > ALIAS_MAX_LOCAL_LEN) return false;
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  if (!LOCAL_SAFE_RE.test(local)) return false;
  return isValidDomain(domain);
}

export function sanitizeAliasTag(raw: string): string {
  if (typeof raw !== 'string') {
    throw new AliasError('invalid_label', 'Alias label must be a string');
  }
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/-{2,}/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, ALIAS_MAX_TAG_LEN)
    .replace(/^[.-]+|[.-]+$/g, '');
  if (!cleaned) {
    throw new AliasError('invalid_label', 'Alias label contains no valid characters');
  }
  return cleaned;
}

export function randomAliasToken(
  length = ALIAS_DEFAULT_TOKEN_LEN,
  getRandomBytes: RandomBytesProvider = defaultRandomBytes,
): string {
  if (!Number.isInteger(length) || length < 4 || length > 32) {
    throw new AliasError('invalid_options', 'Alias token length out of range');
  }
  const reader = createByteReader(getRandomBytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += TOKEN_ALPHABET[sampleUnbiased(TOKEN_ALPHABET.length, reader)]!;
  }
  return out;
}

/**
 * Generates a plus-addressed alias (`base+tag@domain`).
 * Replaces any existing `+tag` on the base email and refuses invalid addresses.
 */
export function plusAddressed(
  baseEmail: string,
  labelOrRandom?: string,
  getRandomBytes: RandomBytesProvider = defaultRandomBytes,
): string {
  if (!isValidEmail(baseEmail)) {
    throw new AliasError('invalid_email', 'Base email address is invalid');
  }
  const trimmed = baseEmail.trim();
  const at = trimmed.indexOf('@');
  const rawLocal = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1).toLowerCase();
  const plusIdx = rawLocal.indexOf('+');
  const baseLocal = plusIdx === -1 ? rawLocal : rawLocal.slice(0, plusIdx);
  if (!baseLocal || baseLocal.endsWith('.')) {
    throw new AliasError('invalid_email', 'Base email local part is invalid');
  }
  const tag =
    typeof labelOrRandom === 'string' && labelOrRandom.trim().length > 0
      ? sanitizeAliasTag(labelOrRandom)
      : randomAliasToken(ALIAS_DEFAULT_TOKEN_LEN, getRandomBytes);
  const candidate = `${baseLocal}+${tag}@${domain}`;
  if (!isValidEmail(candidate)) {
    throw new AliasError('invalid_email', 'Generated alias exceeds email limits');
  }
  return candidate;
}

/**
 * Generates a catch-all alias (`token@domain` or `prefix.token@domain`) using CSPRNG.
 */
export function catchAll(
  domain: string,
  prefixOrRandom?: string,
  getRandomBytes: RandomBytesProvider = defaultRandomBytes,
): string {
  if (!isValidDomain(domain)) {
    throw new AliasError('invalid_domain', 'Alias domain is invalid');
  }
  const normDomain = domain.trim().toLowerCase();
  const local =
    typeof prefixOrRandom === 'string' && prefixOrRandom.trim().length > 0
      ? `${sanitizeAliasTag(prefixOrRandom)}.${randomAliasToken(6, getRandomBytes)}`
      : randomAliasToken(ALIAS_DEFAULT_TOKEN_LEN, getRandomBytes);
  const candidate = `${local}@${normDomain}`;
  if (!isValidEmail(candidate)) {
    throw new AliasError('invalid_email', 'Generated alias exceeds email limits');
  }
  return candidate;
}

/**
 * Generates a word-based catch-all alias using CSPRNG unbiased sampling.
 * Appends a short random suffix when using the built-in compact pool so 2-word aliases stay unpredictable.
 */
export function randomWordEmail(
  domain: string,
  words = ALIAS_DEFAULT_WORDS,
  wordlist?: readonly string[],
  getRandomBytes: RandomBytesProvider = defaultRandomBytes,
): string {
  if (!isValidDomain(domain)) {
    throw new AliasError('invalid_domain', 'Alias domain is invalid');
  }
  if (!Number.isInteger(words) || words < ALIAS_MIN_WORDS || words > ALIAS_MAX_WORDS) {
    throw new AliasError('invalid_options', 'Alias word count out of range');
  }
  const normDomain = domain.trim().toLowerCase();
  const pool =
    wordlist && wordlist.length > 0
      ? wordlist
          .map((w) => w.trim().toLowerCase().replace(/[^a-z0-9]/g, ''))
          .filter((w) => w.length > 0)
      : DEFAULT_ALIAS_WORDS;
  if (pool.length === 0) {
    throw new AliasError('invalid_options', 'Alias wordlist is empty');
  }
  const reader = createByteReader(getRandomBytes);
  const picked: string[] = [];
  for (let i = 0; i < words; i++) {
    picked.push(pool[sampleUnbiased(pool.length, reader)]!);
  }
  if (!wordlist || wordlist.length < 1024) {
    picked.push(randomAliasToken(4, getRandomBytes));
  }
  const candidate = `${picked.join('.')}@${normDomain}`;
  if (!isValidEmail(candidate)) {
    throw new AliasError('invalid_email', 'Generated alias exceeds email limits');
  }
  return candidate;
}
