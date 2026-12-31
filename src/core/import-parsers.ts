// Strict RFC 4180 CSV parser, prototype-pollution-safe JSON parser, and normalized import parsers
// for Bitwarden (JSON + CSV), LastPass (CSV), Chrome Passwords (CSV), and 1Password (CSV).
// Invariants:
// - Enforces byte-size, row, and field-per-row caps against DoS/memory bombs.
// - Never embeds plaintext secret values or raw field contents inside error messages.
// - Duplicate preview never silently deletes items and compares passwords via SHA-256 digests.

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '../crypto/bytes.js';

export const IMPORT_MAX_BYTES = 10 * 1024 * 1024;
export const IMPORT_MAX_ROWS = 25_000;
export const IMPORT_MAX_FIELDS_PER_ROW = 128;

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type ImportFormat =
  | 'bitwarden-json'
  | 'bitwarden-csv'
  | 'lastpass-csv'
  | 'chrome-csv'
  | '1password-csv';

export type ImportErrorCode =
  | 'size_limit_exceeded'
  | 'row_limit_exceeded'
  | 'field_limit_exceeded'
  | 'invalid_csv'
  | 'invalid_json'
  | 'encrypted_import_unsupported'
  | 'unsupported_format';

export class ImportError extends Error {
  readonly code: ImportErrorCode;
  constructor(code: ImportErrorCode, message: string) {
    super(message);
    this.name = 'ImportError';
    this.code = code;
  }
}

export interface ImportedLoginDraft {
  name: string;
  username: string;
  password: string;
  uris: string[];
  notes: string;
  totp: string | null;
  folder: string | null;
  favorite: boolean;
  extra?: Record<string, unknown>;
}

export interface ImportParseResult {
  format: ImportFormat;
  items: ImportedLoginDraft[];
  folders: string[];
  skippedCount: number;
  malformedCount: number;
}

export interface DuplicateMatch {
  index: number;
  source: 'existing' | 'batch';
  matchIndex: number;
  item: ImportedLoginDraft;
}

export interface DuplicatePreviewResult {
  unique: ImportedLoginDraft[];
  duplicates: DuplicateMatch[];
  duplicateCount: number;
}

function checkByteSize(raw: string, maxBytes: number): string {
  if (typeof raw !== 'string') {
    throw new ImportError('unsupported_format', 'Import input must be text');
  }
  const byteLen = utf8ToBytes(raw).byteLength;
  if (byteLen > maxBytes) {
    throw new ImportError('size_limit_exceeded', 'Import file exceeds size limit');
  }
  return raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
}

/** Parses JSON while stripping prototype-pollution keys (__proto__, constructor, prototype). */
export function safeParseJson(raw: string, maxBytes = IMPORT_MAX_BYTES): unknown {
  const clean = checkByteSize(raw, maxBytes);
  try {
    return JSON.parse(clean, (key, value) => (DANGEROUS_KEYS.has(key) ? undefined : value));
  } catch {
    throw new ImportError('invalid_json', 'Import file is not valid JSON');
  }
}

/** Strict RFC 4180 CSV parser supporting quoted commas, escaped quotes, CRLF/LF, and embedded newlines. */
export function parseCsv(
  raw: string,
  opts: { maxBytes?: number; maxRows?: number; maxFields?: number } = {},
): string[][] {
  const maxBytes = opts.maxBytes ?? IMPORT_MAX_BYTES;
  const maxRows = opts.maxRows ?? IMPORT_MAX_ROWS;
  const maxFields = opts.maxFields ?? IMPORT_MAX_FIELDS_PER_ROW;
  const input = checkByteSize(raw, maxBytes);

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldQuoted = false;
  let atFieldStart = true;

  const pushField = () => {
    if (row.length >= maxFields) {
      throw new ImportError('field_limit_exceeded', 'CSV row exceeds maximum column count');
    }
    row.push(field);
    field = '';
    fieldQuoted = false;
    atFieldStart = true;
  };

  const pushRow = () => {
    if (rows.length >= maxRows) {
      throw new ImportError('row_limit_exceeded', 'CSV file exceeds maximum row count');
    }
    rows.push(row);
    row = [];
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      if (!atFieldStart) {
        throw new ImportError('invalid_csv', 'Unexpected quote inside unquoted CSV field');
      }
      inQuotes = true;
      fieldQuoted = true;
      atFieldStart = false;
      continue;
    }
    if (ch === ',') {
      pushField();
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && input[i + 1] === '\n') i++;
      pushField();
      if (!(row.length === 1 && row[0] === '' && !fieldQuoted)) {
        pushRow();
      } else {
        row = [];
      }
      continue;
    }
    if (fieldQuoted) {
      throw new ImportError('invalid_csv', 'Unexpected character after closing CSV quote');
    }
    field += ch;
    atFieldStart = false;
  }

  if (inQuotes) {
    throw new ImportError('invalid_csv', 'Unclosed quote in CSV input');
  }
  if (!atFieldStart || row.length > 0 || fieldQuoted) {
    pushField();
    if (!(row.length === 1 && row[0] === '' && !fieldQuoted)) {
      pushRow();
    }
  }
  return rows;
}

function headerIndexMap(headerRow: readonly string[]): Map<string, number> {
  const map = new Map<string, number>();
  for (let i = 0; i < headerRow.length; i++) {
    const key = headerRow[i]!.trim().toLowerCase();
    if (key && !map.has(key)) map.set(key, i);
  }
  return map;
}

function getCol(row: readonly string[], headers: Map<string, number>, ...names: string[]): string {
  for (const name of names) {
    const idx = headers.get(name.toLowerCase());
    if (idx !== undefined && idx < row.length) {
      return row[idx] ?? '';
    }
  }
  return '';
}

function collectFolderList(items: readonly ImportedLoginDraft[], extra: readonly string[] = []): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const f of [...extra, ...items.map((i) => i.folder ?? '')]) {
    const name = f.trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function importBitwardenJson(raw: string): ImportParseResult {
  const parsed = safeParseJson(raw);
  if (!isPlainObject(parsed)) {
    throw new ImportError('invalid_json', 'Bitwarden JSON root must be an object');
  }
  if (parsed.encrypted === true) {
    throw new ImportError('encrypted_import_unsupported', 'Encrypted Bitwarden JSON cannot be imported directly');
  }

  const folderNames = new Map<string, string>();
  const rawFolders = Array.isArray(parsed.folders) ? parsed.folders : [];
  for (const f of rawFolders) {
    if (isPlainObject(f) && typeof f.id === 'string' && typeof f.name === 'string' && f.name.trim()) {
      folderNames.set(f.id, f.name.trim());
    }
  }

  const rawItems = parsed.items;
  if (!Array.isArray(rawItems)) {
    throw new ImportError('invalid_json', 'Bitwarden JSON must contain an items array');
  }
  if (rawItems.length > IMPORT_MAX_ROWS) {
    throw new ImportError('row_limit_exceeded', 'Bitwarden JSON exceeds maximum item count');
  }

  const items: ImportedLoginDraft[] = [];
  let skippedCount = 0;
  let malformedCount = 0;

  for (const entry of rawItems) {
    if (!isPlainObject(entry)) {
      malformedCount++;
      continue;
    }
    if (entry.type !== 1) {
      skippedCount++;
      continue;
    }
    const login = isPlainObject(entry.login) ? entry.login : null;
    if (!login) {
      malformedCount++;
      continue;
    }
    const uris: string[] = [];
    if (Array.isArray(login.uris)) {
      for (const u of login.uris) {
        if (isPlainObject(u) && typeof u.uri === 'string' && u.uri.trim()) {
          uris.push(u.uri.trim());
        }
      }
    }
    const folder = typeof entry.folderId === 'string' ? (folderNames.get(entry.folderId) ?? null) : null;
    const extra: Record<string, unknown> = {};
    if (Array.isArray(login.fido2Credentials) && login.fido2Credentials.length > 0) {
      extra.fido2Credentials = login.fido2Credentials;
    }
    if (Array.isArray(entry.fields) && entry.fields.length > 0) {
      extra.fields = entry.fields;
    }

    items.push({
      name: typeof entry.name === 'string' ? entry.name : '',
      username: typeof login.username === 'string' ? login.username : '',
      password: typeof login.password === 'string' ? login.password : '',
      uris,
      notes: typeof entry.notes === 'string' ? entry.notes : '',
      totp: typeof login.totp === 'string' && login.totp.trim() ? login.totp.trim() : null,
      folder,
      favorite: entry.favorite === true,
      ...(Object.keys(extra).length > 0 ? { extra } : {}),
    });
  }

  return {
    format: 'bitwarden-json',
    items,
    folders: collectFolderList(items, [...folderNames.values()]),
    skippedCount,
    malformedCount,
  };
}

export function importBitwardenCsv(raw: string): ImportParseResult {
  const rows = parseCsv(raw);
  if (rows.length === 0) {
    return { format: 'bitwarden-csv', items: [], folders: [], skippedCount: 0, malformedCount: 0 };
  }
  const headers = headerIndexMap(rows[0]!);
  if (!headers.has('login_password') && !headers.has('name')) {
    throw new ImportError('unsupported_format', 'Missing expected Bitwarden CSV columns');
  }
  const items: ImportedLoginDraft[] = [];
  let skippedCount = 0;

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i]!;
    const type = getCol(r, headers, 'type').trim().toLowerCase();
    if (type && type !== 'login') {
      skippedCount++;
      continue;
    }
    const uri = getCol(r, headers, 'login_uri').trim();
    const folder = getCol(r, headers, 'folder').trim();
    const totp = getCol(r, headers, 'login_totp').trim();
    const fav = getCol(r, headers, 'favorite').trim().toLowerCase();
    items.push({
      name: getCol(r, headers, 'name'),
      username: getCol(r, headers, 'login_username'),
      password: getCol(r, headers, 'login_password'),
      uris: uri ? [uri] : [],
      notes: getCol(r, headers, 'notes'),
      totp: totp || null,
      folder: folder || null,
      favorite: fav === '1' || fav === 'true',
    });
  }
  return {
    format: 'bitwarden-csv',
    items,
    folders: collectFolderList(items),
    skippedCount,
    malformedCount: 0,
  };
}

export function importLastPassCsv(raw: string): ImportParseResult {
  const rows = parseCsv(raw);
  if (rows.length === 0) {
    return { format: 'lastpass-csv', items: [], folders: [], skippedCount: 0, malformedCount: 0 };
  }
  const headers = headerIndexMap(rows[0]!);
  if (!headers.has('url') || !headers.has('password')) {
    throw new ImportError('unsupported_format', 'Missing expected LastPass CSV columns');
  }
  const items: ImportedLoginDraft[] = [];
  let skippedCount = 0;

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i]!;
    const url = getCol(r, headers, 'url').trim();
    if (url.toLowerCase() === 'http://sn') {
      skippedCount++;
      continue;
    }
    const folder = getCol(r, headers, 'grouping').trim();
    const totp = getCol(r, headers, 'totp').trim();
    const fav = getCol(r, headers, 'fav').trim();
    items.push({
      name: getCol(r, headers, 'name'),
      username: getCol(r, headers, 'username'),
      password: getCol(r, headers, 'password'),
      uris: url ? [url] : [],
      notes: getCol(r, headers, 'extra'),
      totp: totp || null,
      folder: folder || null,
      favorite: fav === '1',
    });
  }
  return {
    format: 'lastpass-csv',
    items,
    folders: collectFolderList(items),
    skippedCount,
    malformedCount: 0,
  };
}

export function importChromeCsv(raw: string): ImportParseResult {
  const rows = parseCsv(raw);
  if (rows.length === 0) {
    return { format: 'chrome-csv', items: [], folders: [], skippedCount: 0, malformedCount: 0 };
  }
  const headers = headerIndexMap(rows[0]!);
  if (!headers.has('url') || !headers.has('username') || !headers.has('password')) {
    throw new ImportError('unsupported_format', 'Missing expected Chrome CSV columns');
  }
  const items: ImportedLoginDraft[] = [];

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i]!;
    const url = getCol(r, headers, 'url').trim();
    items.push({
      name: getCol(r, headers, 'name'),
      username: getCol(r, headers, 'username'),
      password: getCol(r, headers, 'password'),
      uris: url ? [url] : [],
      notes: getCol(r, headers, 'note', 'notes'),
      totp: null,
      folder: null,
      favorite: false,
    });
  }
  return {
    format: 'chrome-csv',
    items,
    folders: [],
    skippedCount: 0,
    malformedCount: 0,
  };
}

export function import1PasswordCsv(raw: string): ImportParseResult {
  const rows = parseCsv(raw);
  if (rows.length === 0) {
    return { format: '1password-csv', items: [], folders: [], skippedCount: 0, malformedCount: 0 };
  }
  const headers = headerIndexMap(rows[0]!);
  if (!headers.has('title') && !headers.has('name')) {
    throw new ImportError('unsupported_format', 'Missing expected 1Password CSV columns');
  }
  const items: ImportedLoginDraft[] = [];
  let skippedCount = 0;

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i]!;
    const type = getCol(r, headers, 'type').trim().toLowerCase();
    if (type && type !== 'login') {
      skippedCount++;
      continue;
    }
    const url = getCol(r, headers, 'url', 'website').trim();
    const folder = getCol(r, headers, 'folder', 'vault').trim();
    const totp = getCol(r, headers, 'otpauth', 'one-time password', 'totp').trim();
    items.push({
      name: getCol(r, headers, 'title', 'name'),
      username: getCol(r, headers, 'username'),
      password: getCol(r, headers, 'password'),
      uris: url ? [url] : [],
      notes: getCol(r, headers, 'notes'),
      totp: totp || null,
      folder: folder || null,
      favorite: false,
    });
  }
  return {
    format: '1password-csv',
    items,
    folders: collectFolderList(items),
    skippedCount,
    malformedCount: 0,
  };
}

function draftDuplicateKey(item: ImportedLoginDraft): string {
  const url = (item.uris[0] ?? '').trim().toLowerCase();
  const user = item.username.trim().toLowerCase();
  return bytesToHex(sha256(utf8ToBytes(`${url}\0${user}\0${item.password}`)));
}

/**
 * Flags exact URL + username + password duplicates against existing items and within the incoming batch.
 * Never silently deletes items.
 */
export function previewImportDuplicates(
  incoming: readonly ImportedLoginDraft[],
  existing: readonly ImportedLoginDraft[] = [],
): DuplicatePreviewResult {
  const existingMap = new Map<string, number>();
  for (let i = 0; i < existing.length; i++) {
    const k = draftDuplicateKey(existing[i]!);
    if (!existingMap.has(k)) existingMap.set(k, i);
  }
  const batchMap = new Map<string, number>();
  const unique: ImportedLoginDraft[] = [];
  const duplicates: DuplicateMatch[] = [];

  for (let i = 0; i < incoming.length; i++) {
    const item = incoming[i]!;
    const k = draftDuplicateKey(item);
    const existingIdx = existingMap.get(k);
    if (existingIdx !== undefined) {
      duplicates.push({ index: i, source: 'existing', matchIndex: existingIdx, item });
      continue;
    }
    const batchIdx = batchMap.get(k);
    if (batchIdx !== undefined) {
      duplicates.push({ index: i, source: 'batch', matchIndex: batchIdx, item });
      continue;
    }
    batchMap.set(k, i);
    unique.push(item);
  }

  return { unique, duplicates, duplicateCount: duplicates.length };
}
