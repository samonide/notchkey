// Password-protected encrypted JSON export (PBKDF2-SHA256 600k + AES-256-GCM) and
// strictly opt-in plaintext CSV export with formula-risk warning metadata.
// Invariants:
// - Never embeds passwords or decrypted payloads in error messages.
// - Encrypted JSON preserves unknown fields, attachments, and fido2Credentials verbatim.
// - Plaintext CSV export hard-refuses unless allowPlaintextCsv === true.
// - Formula-risk detection never silently mutates passwords or other exported fields.

import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './bytes.js';
import { pbkdf2Sha256Raw } from './kdf.js';
import { zeroBytes } from './pin.js';

export const EXPORT_FORMAT = 'notchkey-encrypted-export' as const;
export const EXPORT_VERSION = 1 as const;
export const EXPORT_KDF = 'pbkdf2-sha256' as const;
export const EXPORT_PBKDF2_ITERATIONS = 600_000 as const;
export const EXPORT_SALT_BYTES = 16;
export const EXPORT_IV_BYTES = 12;
export const EXPORT_GCM_TAG_BYTES = 16;
export const EXPORT_MIN_PASSWORD_LEN = 12;
export const EXPORT_MAX_PASSWORD_LEN = 256;

const CANONICAL_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ENVELOPE_KEYS = new Set(['format', 'v', 'kdf', 'iterations', 'salt', 'iv', 'ct']);
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export interface EncryptedExportEnvelope {
  format: typeof EXPORT_FORMAT;
  v: typeof EXPORT_VERSION;
  kdf: typeof EXPORT_KDF;
  iterations: typeof EXPORT_PBKDF2_ITERATIONS;
  salt: string;
  iv: string;
  ct: string;
}

export type ExportErrorCode =
  | 'password_invalid'
  | 'password_too_short'
  | 'password_too_long'
  | 'envelope_invalid'
  | 'decrypt_failed'
  | 'plaintext_opt_in_required';

export class ExportError extends Error {
  readonly code: ExportErrorCode;
  constructor(code: ExportErrorCode, message: string) {
    super(message);
    this.name = 'ExportError';
    this.code = code;
  }
}

export interface PlaintextCsvExportRow {
  folder?: string;
  favorite?: boolean;
  name: string;
  notes?: string;
  uris?: readonly string[];
  username?: string;
  password?: string;
  totp?: string;
}

function validateExportPassword(password: string): string {
  if (typeof password !== 'string') {
    throw new ExportError('password_invalid', 'Export password must be a string');
  }
  if (password.length < EXPORT_MIN_PASSWORD_LEN) {
    throw new ExportError(
      'password_too_short',
      `Export password must be at least ${EXPORT_MIN_PASSWORD_LEN} characters`,
    );
  }
  if (password.length > EXPORT_MAX_PASSWORD_LEN) {
    throw new ExportError('password_too_long', 'Export password is too long');
  }
  return password;
}

function buildExportAad(): Uint8Array {
  return utf8ToBytes(
    `notchkey:export:v${EXPORT_VERSION}:${EXPORT_FORMAT}:${EXPORT_KDF}:${EXPORT_PBKDF2_ITERATIONS}`,
  );
}

function decodeCanonicalBase64(value: unknown, minLen: number, exactLen?: number): Uint8Array | null {
  if (typeof value !== 'string' || value.length === 0 || !CANONICAL_BASE64_RE.test(value)) {
    return null;
  }
  try {
    const bytes = base64ToBytes(value);
    if (bytes.length < minLen) return null;
    if (exactLen !== undefined && bytes.length !== exactLen) return null;
    if (bytesToBase64(bytes) !== value) return null;
    return bytes;
  } catch {
    return null;
  }
}

function parseEnvelope(raw: unknown): { salt: Uint8Array; iv: Uint8Array; ct: Uint8Array } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ExportError('envelope_invalid', 'Export envelope must be an object');
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ENVELOPE_KEYS.has(key)) {
      throw new ExportError('envelope_invalid', 'Export envelope contains unexpected fields');
    }
  }
  if (
    obj.format !== EXPORT_FORMAT ||
    obj.v !== EXPORT_VERSION ||
    obj.kdf !== EXPORT_KDF ||
    obj.iterations !== EXPORT_PBKDF2_ITERATIONS
  ) {
    throw new ExportError('envelope_invalid', 'Unsupported export envelope format or version');
  }
  const salt = decodeCanonicalBase64(obj.salt, EXPORT_SALT_BYTES, EXPORT_SALT_BYTES);
  const iv = decodeCanonicalBase64(obj.iv, EXPORT_IV_BYTES, EXPORT_IV_BYTES);
  const ct = decodeCanonicalBase64(obj.ct, EXPORT_GCM_TAG_BYTES);
  if (!salt || !iv || !ct) {
    throw new ExportError('envelope_invalid', 'Invalid export envelope encoding');
  }
  return { salt, iv, ct };
}

function safeJsonReviver(key: string, value: unknown): unknown {
  if (DANGEROUS_KEYS.has(key)) return undefined;
  return value;
}

export async function encryptExportJson(
  payload: unknown,
  password: string,
): Promise<EncryptedExportEnvelope> {
  const validPw = validateExportPassword(password);
  const pwBytes = utf8ToBytes(validPw);
  const salt = randomBytes(EXPORT_SALT_BYTES);
  const iv = randomBytes(EXPORT_IV_BYTES);
  const plainBytes = utf8ToBytes(JSON.stringify(payload));
  let keyBytes: Uint8Array | null = null;

  try {
    keyBytes = await pbkdf2Sha256Raw(pwBytes, salt, EXPORT_PBKDF2_ITERATIONS);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['encrypt'],
    );
    const ctBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(buildExportAad()),
        tagLength: EXPORT_GCM_TAG_BYTES * 8,
      },
      cryptoKey,
      toArrayBuffer(plainBytes),
    );
    return {
      format: EXPORT_FORMAT,
      v: EXPORT_VERSION,
      kdf: EXPORT_KDF,
      iterations: EXPORT_PBKDF2_ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(ctBuf)),
    };
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(keyBytes);
    zeroBytes(plainBytes);
  }
}

export async function decryptExportJson(
  envelope: unknown,
  password: string,
): Promise<unknown> {
  const validPw = validateExportPassword(password);
  const { salt, iv, ct } = parseEnvelope(envelope);
  const pwBytes = utf8ToBytes(validPw);
  let keyBytes: Uint8Array | null = null;
  let plainBytes: Uint8Array | null = null;

  try {
    keyBytes = await pbkdf2Sha256Raw(pwBytes, salt, EXPORT_PBKDF2_ITERATIONS);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['decrypt'],
    );
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(buildExportAad()),
        tagLength: EXPORT_GCM_TAG_BYTES * 8,
      },
      cryptoKey,
      toArrayBuffer(ct),
    );
    plainBytes = new Uint8Array(plainBuf);
    const text = bytesToUtf8(plainBytes);
    return JSON.parse(text, safeJsonReviver);
  } catch (err) {
    if (err instanceof ExportError) throw err;
    throw new ExportError('decrypt_failed', 'Could not decrypt export with the provided password');
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(keyBytes);
    zeroBytes(plainBytes);
  }
}

function csvCell(raw: string): string {
  if (raw.includes('"') || raw.includes(',') || raw.includes('\n') || raw.includes('\r')) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

/**
 * Exports plaintext Bitwarden-compatible CSV strictly when allowPlaintextCsv === true.
 * Never mutates password values; returns formulaRiskCount so UI can warn about spreadsheet injection.
 */
export function exportPlaintextCsv(
  rows: readonly PlaintextCsvExportRow[],
  opts: { allowPlaintextCsv: boolean },
): { csv: string; formulaRiskCount: number } {
  if (opts?.allowPlaintextCsv !== true) {
    throw new ExportError(
      'plaintext_opt_in_required',
      'Explicit opt-in is required for plaintext CSV export',
    );
  }
  const header = [
    'folder',
    'favorite',
    'type',
    'name',
    'notes',
    'fields',
    'reprompt',
    'login_uri',
    'login_username',
    'login_password',
    'login_totp',
  ];
  let formulaRiskCount = 0;
  const lines: string[] = [header.join(',')];

  for (const row of rows) {
    const cells = [
      row.folder ?? '',
      row.favorite ? '1' : '',
      'login',
      row.name ?? '',
      row.notes ?? '',
      '',
      '0',
      row.uris?.[0] ?? '',
      row.username ?? '',
      row.password ?? '',
      row.totp ?? '',
    ];
    for (const c of cells) {
      if (c.length > 0 && FORMULA_PREFIX_RE.test(c)) {
        formulaRiskCount++;
      }
    }
    lines.push(cells.map(csvCell).join(','));
  }

  return { csv: lines.join('\r\n') + '\r\n', formulaRiskCount };
}
