import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { domainToASCII } from 'node:url';

export const ROOT = path.resolve(import.meta.dirname, '..');
export const PSL_DAT_PATH = path.join(ROOT, 'core', 'psl', 'public_suffix_list.dat');
export const PSL_TEST_PATH = path.join(ROOT, 'tests', 'fixtures', 'test_psl.txt');
export const DEFAULT_PSL_BIN = path.join(ROOT, 'out', 'core', 'psl.bin');

const PSL_MAGIC = 0x4e50534c; // "NPSL"
const FLAG_EXACT = 1;
const FLAG_WILDCARD = 2;
const FLAG_EXCEPTION = 4;

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function loadToolchain() {
  return JSON.parse(fs.readFileSync(path.join(ROOT, 'core', 'toolchain.json'), 'utf8'));
}

/**
 * Compiles public_suffix_list.dat (ICANN + PRIVATE sections) into a deterministic
 * sorted binary lookup table for the Blood WASM core.
 *
 * Binary layout:
 *   [0..4)   u32 LE magic 0x4E50534C ("NPSL")
 *   [4..8)   u32 LE entry count
 *   [8..12)  u32 LE total byte length
 *   [12 .. 12 + count * 8): sorted entries (lexicographical UTF-8/ASCII byte order):
 *     str_off (u32 LE), str_len (u16 LE), flags (u8), reserved (u8 = 0)
 *   [12 + count * 8 .. total): concatenated ASCII punycode rule strings
 */
export function buildPslBinary({
  datPath = PSL_DAT_PATH,
  outPath = DEFAULT_PSL_BIN,
  verifyChecksum = true,
} = {}) {
  const tc = loadToolchain();
  if (verifyChecksum) {
    const actualDat = sha256File(datPath);
    if (actualDat !== tc.psl.datSha256) {
      throw new Error(
        `PSL checksum mismatch for ${datPath}: expected ${tc.psl.datSha256}, got ${actualDat}`,
      );
    }
    if (fs.existsSync(PSL_TEST_PATH)) {
      const actualTest = sha256File(PSL_TEST_PATH);
      if (actualTest !== tc.psl.testSha256) {
        throw new Error(
          `PSL test vector checksum mismatch: expected ${tc.psl.testSha256}, got ${actualTest}`,
        );
      }
    }
  }

  const text = fs.readFileSync(datPath, 'utf8');
  const rules = new Map(); // asciiKey -> bitmask

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) continue;
    // PSL spec: only the first whitespace-separated token on a line is the rule
    const token = line.split(/\s+/)[0];
    if (!token) continue;

    let flag = FLAG_EXACT;
    let body = token;
    if (body.startsWith('!')) {
      flag = FLAG_EXCEPTION;
      body = body.slice(1);
    } else if (body.startsWith('*.')) {
      flag = FLAG_WILDCARD;
      body = body.slice(2);
    }

    if (body.includes('*')) {
      throw new Error(`Unsupported mid-rule wildcard in PSL: ${token}`);
    }

    const ascii = domainToASCII(body).toLowerCase();
    if (!ascii) {
      throw new Error(`Failed to convert PSL rule to ASCII punycode: ${token}`);
    }

    const prev = rules.get(ascii) ?? 0;
    rules.set(ascii, prev | flag);
  }

  // Sort strictly by unsigned byte order (same as memcmp in Blood)
  const keys = Array.from(rules.keys()).sort((a, b) => {
    const ba = Buffer.from(a, 'ascii');
    const bb = Buffer.from(b, 'ascii');
    return Buffer.compare(ba, bb);
  });

  const count = keys.length;
  const headerSize = 12;
  const tableSize = count * 8;
  let strBytesTotal = 0;
  for (const k of keys) strBytesTotal += Buffer.byteLength(k, 'ascii');
  const totalSize = headerSize + tableSize + strBytesTotal;

  const out = Buffer.alloc(totalSize);
  out.writeUInt32LE(PSL_MAGIC, 0);
  out.writeUInt32LE(count, 4);
  out.writeUInt32LE(totalSize, 8);

  let strPos = headerSize + tableSize;
  for (let i = 0; i < count; i++) {
    const key = keys[i];
    const keyBuf = Buffer.from(key, 'ascii');
    const entryOff = headerSize + i * 8;
    out.writeUInt32LE(strPos, entryOff);
    out.writeUInt16LE(keyBuf.length, entryOff + 4);
    out.writeUInt8(rules.get(key), entryOff + 6);
    out.writeUInt8(0, entryOff + 7);
    keyBuf.copy(out, strPos);
    strPos += keyBuf.length;
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, out);

  const sha256 = crypto.createHash('sha256').update(out).digest('hex');
  return { count, bytes: out.length, sha256, outPath };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const info = buildPslBinary();
  console.log(
    `Built psl.bin: ${info.count} rules, ${info.bytes} bytes, sha256 ${info.sha256}`,
  );
}
