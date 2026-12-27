// RFC 4226 (HOTP) and RFC 6238 (TOTP) using WebCrypto HMAC only.
// Never includes the secret key or otpauth URI in any error message or return value.

import { toArrayBuffer } from './bytes.js';

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

export interface ParsedTotpConfig {
  keyBytes: Uint8Array;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
}

export type ParseTotpResult =
  | { ok: true; config: ParsedTotpConfig }
  | { ok: false; reason: string };

export type ComputeTotpResult =
  | { ok: true; code: string; digits: number; period: number; validUntil: number }
  | { ok: false; reason: string };

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const INVALID_BASE32_MOD = new Set([1, 3, 6]);
const ALLOWED_OTPAUTH_PARAMS = new Set([
  'secret',
  'algorithm',
  'digits',
  'period',
  'issuer',
  'image',
  'label',
]);

/**
 * Decodes RFC 4648 Base32, accepting spaces, dashes, lower case, and missing padding.
 * Rejects any other character, mid-string padding, impossible lengths, or empty output.
 */
export function decodeBase32(input: string): Uint8Array | null {
  const compact = input.replace(/[\s-]+/g, '').toUpperCase();
  if (!compact) return null;

  // Padding '=' is only allowed at the very end.
  let end = compact.length;
  while (end > 0 && compact.charCodeAt(end - 1) === 61 /* '=' */) {
    end--;
  }
  const padCount = compact.length - end;
  const body = compact.slice(0, end);
  if (!body || body.includes('=')) return null;
  if (INVALID_BASE32_MOD.has(body.length % 8)) return null;
  if (padCount > 0 && (body.length + padCount) % 8 !== 0) return null;

  const out = new Uint8Array(Math.floor((body.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let idxOut = 0;
  for (let i = 0; i < body.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(body[i]!);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out[idxOut++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  if (out.length === 0) return null;
  return out;
}

function parseAlgorithm(raw: string | null): TotpAlgorithm | null {
  if (!raw) return 'SHA-1';
  switch (raw.trim().toUpperCase()) {
    case 'SHA1':
    case 'SHA-1':
      return 'SHA-1';
    case 'SHA256':
    case 'SHA-256':
      return 'SHA-256';
    case 'SHA512':
    case 'SHA-512':
      return 'SHA-512';
    default:
      return null;
  }
}

function parseStrictInt(raw: string): number | null {
  if (!/^\d+$/.test(raw.trim())) return null;
  const n = Number(raw.trim());
  return Number.isSafeInteger(n) ? n : null;
}

/**
 * Parses either a plain Base32 secret or an otpauth://totp/ URI.
 * Rejects HOTP, Steam, unknown schemes, unknown settings, or out-of-range parameters.
 */
export function parseTotpInput(raw: string): ParseTotpResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, reason: 'The key is empty.' };
  }

  if (/^steam:\/\//i.test(trimmed)) {
    return { ok: false, reason: 'Steam keys aren’t supported.' };
  }

  if (trimmed.includes('://')) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return { ok: false, reason: 'The 2FA address is not valid.' };
    }
    const scheme = url.protocol.toLowerCase();
    if (scheme !== 'otpauth:') {
      return { ok: false, reason: 'Only standard TOTP keys are supported.' };
    }
    const kind = url.hostname.toLowerCase();
    if (kind === 'hotp') {
      return { ok: false, reason: 'Counter-based (HOTP) keys aren’t supported.' };
    }
    if (kind !== 'totp') {
      return { ok: false, reason: 'Only time-based (TOTP) keys are supported.' };
    }

    // Fail closed on unknown settings (such as encoder=steam, counter, etc.).
    const seen = new Set<string>();
    for (const [k, v] of url.searchParams.entries()) {
      const lower = k.toLowerCase();
      if (lower === 'encoder') {
        if (v.trim().toLowerCase() === 'steam') {
          return { ok: false, reason: 'Steam keys aren’t supported.' };
        }
        return { ok: false, reason: 'Unsupported 2FA format.' };
      }
      if (!ALLOWED_OTPAUTH_PARAMS.has(lower)) {
        return { ok: false, reason: 'Unsupported 2FA setting.' };
      }
      if (seen.has(lower) && (lower === 'secret' || lower === 'algorithm' || lower === 'digits' || lower === 'period')) {
        return { ok: false, reason: 'Duplicate 2FA setting.' };
      }
      seen.add(lower);
    }

    const getParam = (name: string): string | null => {
      for (const [k, v] of url.searchParams.entries()) {
        if (k.toLowerCase() === name) return v;
      }
      return null;
    };

    const secretRaw = getParam('secret');
    if (!secretRaw) {
      return { ok: false, reason: 'The key is missing.' };
    }
    const keyBytes = decodeBase32(secretRaw);
    if (!keyBytes) {
      return { ok: false, reason: 'The key looks incomplete or has characters that don’t belong in it.' };
    }

    const algorithm = parseAlgorithm(getParam('algorithm'));
    if (!algorithm) {
      return { ok: false, reason: 'Unsupported hash algorithm.' };
    }

    const digitsRaw = getParam('digits');
    let digits = 6;
    if (digitsRaw !== null) {
      const parsed = parseStrictInt(digitsRaw);
      if (parsed === null || parsed < 6 || parsed > 8) {
        return { ok: false, reason: 'Only 6 to 8 digits are supported.' };
      }
      digits = parsed;
    }

    const periodRaw = getParam('period');
    let period = 30;
    if (periodRaw !== null) {
      const parsed = parseStrictInt(periodRaw);
      if (parsed === null || parsed < 1 || parsed > 300) {
        return { ok: false, reason: 'Period must be 1 to 300 seconds.' };
      }
      period = parsed;
    }

    return { ok: true, config: { keyBytes, algorithm, digits, period } };
  }

  // Plain Base32 secret
  const keyBytes = decodeBase32(trimmed);
  if (!keyBytes) {
    return { ok: false, reason: 'The key looks incomplete or has characters that don’t belong in it.' };
  }
  return {
    ok: true,
    config: { keyBytes, algorithm: 'SHA-1', digits: 6, period: 30 },
  };
}

/**
 * Generates an HOTP value per RFC 4226 using WebCrypto HMAC.
 */
export async function generateHotp(
  keyBytes: Uint8Array,
  counter: bigint | number,
  opts: { algorithm?: TotpAlgorithm; digits?: number } = {},
): Promise<string> {
  const algorithm = opts.algorithm ?? 'SHA-1';
  const digits = opts.digits ?? 6;
  const counterBig = typeof counter === 'bigint' ? counter : BigInt(Math.floor(counter));
  if (counterBig < 0n) {
    throw new Error('Counter must be non-negative');
  }

  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setBigUint64(0, counterBig, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
  const offset = sig[sig.length - 1]! & 0x0f;
  const binary =
    ((sig[offset]! & 0x7f) << 24) |
    ((sig[offset + 1]! & 0xff) << 16) |
    ((sig[offset + 2]! & 0xff) << 8) |
    (sig[offset + 3]! & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, '0');
}

/**
 * Computes the current TOTP code for a raw Base32 key or otpauth://totp/ URI.
 * Never returns or logs the secret key.
 */
export async function computeTotp(
  rawInput: string,
  nowMs: number = Date.now(),
): Promise<ComputeTotpResult> {
  const parsed = parseTotpInput(rawInput);
  if (!parsed.ok) return parsed;

  const { keyBytes, algorithm, digits, period } = parsed.config;
  const nowSec = Math.floor(nowMs / 1000);
  if (nowSec < 0) {
    return { ok: false, reason: 'Clock time is invalid.' };
  }
  const counter = BigInt(Math.floor(nowSec / period));
  const validUntil = (Number(counter) + 1) * period * 1000;
  try {
    const code = await generateHotp(keyBytes, counter, { algorithm, digits });
    return { ok: true, code, digits, period, validUntil };
  } catch {
    return { ok: false, reason: 'Could not generate a code.' };
  }
}
