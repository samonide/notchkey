import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const ROOT = path.resolve(import.meta.dirname, '..');
export const WORDLIST_TXT_PATH = path.join(ROOT, 'core', 'wordlist', 'eff_large_wordlist.txt');
export const DEFAULT_WORDLIST_BIN = path.join(ROOT, 'out', 'core', 'wordlist.bin');

const WORDLIST_MAGIC = 0x4e4b574c; // "NKWL"

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function loadToolchain() {
  return JSON.parse(fs.readFileSync(path.join(ROOT, 'core', 'toolchain.json'), 'utf8'));
}

/**
 * Compiles eff_large_wordlist.txt into a deterministic binary lookup table (NKWL)
 * for the Blood WASM generator core.
 *
 * Binary layout:
 *   [0..4)                  u32 LE magic 0x4E4B574C ("NKWL")
 *   [4..8)                  u32 LE word count N
 *   [8..12)                 u32 LE total byte length
 *   [12 .. 12 + (N+1) * 4)  u32 LE offsets[0..N] into file (word i = buf[off[i]..off[i+1]])
 *   [off[0] .. total)       concatenated ASCII lowercase words
 */
export function buildWordlistBinary({
  txtPath = WORDLIST_TXT_PATH,
  outPath = DEFAULT_WORDLIST_BIN,
  verifyChecksum = true,
} = {}) {
  const tc = loadToolchain();
  if (verifyChecksum) {
    const actual = sha256File(txtPath);
    if (actual !== tc.wordlist.sha256) {
      throw new Error(
        `Wordlist checksum mismatch for ${txtPath}: expected ${tc.wordlist.sha256}, got ${actual}`,
      );
    }
  }

  const text = fs.readFileSync(txtPath, 'utf8');
  const words = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length !== 2) {
      throw new Error(`Unexpected wordlist line format: ${line}`);
    }
    const word = parts[1];
    if (!/^[a-z][a-z-]*$/.test(word)) {
      throw new Error(`Invalid characters in word: ${word}`);
    }
    words.push(word);
  }

  if (words.length < 7776) {
    throw new Error(`Wordlist too small: ${words.length} < 7776`);
  }
  if (verifyChecksum && words.length !== tc.wordlist.wordCount) {
    throw new Error(`Wordlist count mismatch: expected ${tc.wordlist.wordCount}, got ${words.length}`);
  }

  const unique = new Set(words);
  if (unique.size !== words.length) {
    throw new Error('Wordlist contains duplicate entries');
  }

  const sorted = [...words].sort();
  for (let i = 0; i < sorted.length - 1; i++) {
    if (sorted[i + 1].startsWith(sorted[i])) {
      throw new Error(`Wordlist is not prefix-free: "${sorted[i]}" is a prefix of "${sorted[i + 1]}"`);
    }
  }

  const count = words.length;
  const headerSize = 12;
  const tableSize = (count + 1) * 4;
  let strBytes = 0;
  for (const w of words) strBytes += Buffer.byteLength(w, 'ascii');
  const totalSize = headerSize + tableSize + strBytes;

  const out = Buffer.alloc(totalSize);
  out.writeUInt32LE(WORDLIST_MAGIC, 0);
  out.writeUInt32LE(count, 4);
  out.writeUInt32LE(totalSize, 8);

  let strPos = headerSize + tableSize;
  for (let i = 0; i < count; i++) {
    out.writeUInt32LE(strPos, headerSize + i * 4);
    const wb = Buffer.from(words[i], 'ascii');
    wb.copy(out, strPos);
    strPos += wb.length;
  }
  out.writeUInt32LE(strPos, headerSize + count * 4);

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, out);

  const sha256 = crypto.createHash('sha256').update(out).digest('hex');
  return { count, bytes: out.length, sha256, outPath };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const info = buildWordlistBinary();
  console.log(
    `Built wordlist.bin: ${info.count} words, ${info.bytes} bytes, sha256 ${info.sha256}`,
  );
}
