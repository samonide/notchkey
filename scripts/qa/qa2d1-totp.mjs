// Independent RFC 4648 Base32 & RFC 6238 TOTP calculator using node:crypto only.
// Does NOT import anything from src/. Generates test secrets at runtime.
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function randomBase32Secret(byteLen = 20) {
  const buf = crypto.randomBytes(byteLen);
  let bits = 0;
  let val = 0;
  let out = '';
  for (const byte of buf) {
    val = (val << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += B32[(val << (5 - bits)) & 31];
  }
  return out;
}

export function randomPassword(prefix = 'pw') {
  return `${prefix}-${crypto.randomBytes(12).toString('base64url')}`;
}

export function randomToken(prefix = 'tok') {
  return `${prefix}_${crypto.randomBytes(9).toString('hex')}`;
}

export function decodeBase32Independent(input) {
  const s = String(input).replace(/[\s-]+/g, '').replace(/=+$/g, '').toUpperCase();
  let bits = 0;
  let val = 0;
  const bytes = [];
  for (const ch of s) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('Invalid Base32 char');
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/**
 * Independent RFC 6238 TOTP calculation.
 * @param {string} secretBase32
 * @param {{ algorithm?: 'sha1' | 'sha256' | 'sha512', digits?: number, period?: number, nowMs?: number }} opts
 */
export function calcTotpIndependent(secretBase32, opts = {}) {
  const alg = (opts.algorithm || 'sha1').toLowerCase().replace('-', '');
  const digits = opts.digits ?? 6;
  const period = opts.period ?? 30;
  const nowMs = opts.nowMs ?? Date.now();
  const key = decodeBase32Independent(secretBase32);
  const counter = BigInt(Math.floor(Math.floor(nowMs / 1000) / period));
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter);
  const mac = crypto.createHmac(alg, key).update(counterBuf).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  const code = String(bin % 10 ** digits).padStart(digits, '0');
  const validUntil = (Number(counter) + 1) * period * 1000;
  return { code, digits, period, validUntil };
}

/**
 * Wait until the current TOTP window has at least minRemainingMs left,
 * so assertions comparing UI code to calcTotpIndependent never race a boundary.
 */
export async function waitForSafeTotpWindow(period, minRemainingMs = 3500) {
  const periodMs = period * 1000;
  const rem = periodMs - (Date.now() % periodMs);
  if (rem < minRemainingMs) {
    await new Promise((r) => setTimeout(r, rem + 250));
  }
}

export function formatExpectedTotp(code) {
  const clean = String(code).replace(/\s+/g, '');
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 7) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
  return clean;
}
