/**
 * Strictly local custom item icon validator & storage quota helper (F9).
 *
 * Accepts ONLY local PNG, JPEG, and WebP raster bytes verified by magic bytes
 * and header dimensions. Rejects SVG, XML, HTML, GIF, ICO, scripts, polyglots,
 * spoofed MIME types, remote URLs, and oversized images/stores.
 *
 * Zero DOM dependencies, zero network access, zero secret/input echo in errors.
 */

export const MAX_ICON_BYTES = 32 * 1024;
export const MAX_ICON_DIMENSION = 256;
export const MAX_TOTAL_ICON_BYTES = 2 * 1024 * 1024;
export const MAX_ICON_COUNT = 128;

export const ALLOWED_ICON_MIMES = ['image/png', 'image/jpeg', 'image/webp'] as const;
export type AllowedIconMime = (typeof ALLOWED_ICON_MIMES)[number];

export type IconValidationErrorReason =
  | 'empty'
  | 'too_large'
  | 'unsupported_mime'
  | 'mime_mismatch'
  | 'invalid_header'
  | 'invalid_dimensions'
  | 'quota_bytes_exceeded'
  | 'quota_count_exceeded'
  | 'remote_url_forbidden'
  | 'invalid_item_id';

export interface ValidatedIcon {
  ok: true;
  mime: AllowedIconMime;
  width: number;
  height: number;
  bytesLength: number;
  dataUrl: string;
}

export interface InvalidIcon {
  ok: false;
  reason: IconValidationErrorReason;
}

export type IconValidationResult = ValidatedIcon | InvalidIcon;

export interface LocalIconRecord {
  itemId: string;
  mime: AllowedIconMime;
  width: number;
  height: number;
  bytesLength: number;
  dataUrl: string;
  updatedAt: number;
}

export type LocalIconStore = Record<string, LocalIconRecord>;

const ALLOWED_MIME_SET: ReadonlySet<string> = new Set(ALLOWED_ICON_MIMES);
const CANONICAL_DATA_URL_RE = /^data:(image\/(?:png|jpeg|webp));base64,[A-Za-z0-9+/]+={0,2}$/;
const REMOTE_SCHEME_RE = /^(?:https?:|ftp:|file:|javascript:|vbscript:|data:|\/\/)/i;
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const ACTIVE_MARKUP_MARKERS = ['<svg', '<script', '<?xml', '<!doctype html', '<html'];
const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const MAX_ITEM_ID_LENGTH = 128;

function isAllowedMime(mime: string): mime is AllowedIconMime {
  return ALLOWED_MIME_SET.has(mime);
}

function readU16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
}

function readU16LE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] ?? 0) | ((bytes[offset + 1] ?? 0) << 8);
}

function readU24LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] ?? 0) |
    ((bytes[offset + 1] ?? 0) << 8) |
    ((bytes[offset + 2] ?? 0) << 16)
  );
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

function readU32LE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) |
      ((bytes[offset + 1] ?? 0) << 8) |
      ((bytes[offset + 2] ?? 0) << 16) |
      ((bytes[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

function matchesAscii(bytes: Uint8Array, offset: number, text: string): boolean {
  if (offset < 0 || offset + text.length > bytes.length) return false;
  for (let i = 0; i < text.length; i++) {
    if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

function containsActiveMarkup(bytes: Uint8Array): boolean {
  // Scan ASCII-lowercased view for classic SVG/HTML/XML/script polyglot payloads.
  const chars: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    chars.push(b >= 0x41 && b <= 0x5a ? String.fromCharCode(b + 32) : String.fromCharCode(b));
  }
  const text = chars.join('');
  return ACTIVE_MARKUP_MARKERS.some((marker) => text.includes(marker));
}

function toBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? (bytes[i + 1] ?? 0) : 0;
    const b2 = hasB2 ? (bytes[i + 2] ?? 0) : 0;
    const triplet = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_CHARS[(triplet >>> 18) & 0x3f] ?? '';
    out += BASE64_CHARS[(triplet >>> 12) & 0x3f] ?? '';
    out += hasB1 ? (BASE64_CHARS[(triplet >>> 6) & 0x3f] ?? '') : '=';
    out += hasB2 ? (BASE64_CHARS[triplet & 0x3f] ?? '') : '=';
  }
  return out;
}

function isValidItemId(itemId: string): boolean {
  if (typeof itemId !== 'string') return false;
  if (itemId.length === 0 || itemId.length > MAX_ITEM_ID_LENGTH) return false;
  if (itemId.trim() !== itemId) return false;
  for (let i = 0; i < itemId.length; i++) {
    const code = itemId.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

/**
 * Checks whether a string is a strictly canonical local raster icon data URL.
 * Rejects remote URLs, SVGs, HTML, javascript:, whitespace, or non-base64 data URLs.
 */
export function isSafeLocalIconDataUrl(value: string): boolean {
  if (typeof value !== 'string') return false;
  const match = CANONICAL_DATA_URL_RE.exec(value);
  if (!match) return false;
  const b64 = value.slice(value.indexOf(',') + 1);
  return b64.length > 0 && b64.length % 4 === 0;
}

/**
 * Sniffs raster icon MIME type strictly from container magic bytes.
 * Returns null for SVG, XML, HTML, GIF, ICO, scripts, truncated headers, or unknown formats.
 */
export function detectAllowedIconMime(bytes: Uint8Array): AllowedIconMime | null {
  if (!(bytes instanceof Uint8Array) || bytes.length < 12) return null;

  // PNG: exact 8-byte signature.
  if (PNG_SIGNATURE.every((b, i) => bytes[i] === b)) {
    return 'image/png';
  }

  // JPEG: SOI (FF D8) + marker prefix (FF).
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }

  // WebP: RIFF <size:u32le> WEBP, exact container length check rejects trailing garbage.
  if (matchesAscii(bytes, 0, 'RIFF') && matchesAscii(bytes, 8, 'WEBP')) {
    const riffSize = readU32LE(bytes, 4);
    if (riffSize < 12 || riffSize + 8 !== bytes.length) return null;
    return 'image/webp';
  }

  return null;
}

function parsePngDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 33) return null;
  const ihdrLen = readU32BE(bytes, 8);
  if (ihdrLen !== 13 || !matchesAscii(bytes, 12, 'IHDR')) return null;

  const width = readU32BE(bytes, 16);
  const height = readU32BE(bytes, 20);
  const bitDepth = bytes[24] ?? 0;
  const colorType = bytes[25] ?? 255;
  const compression = bytes[26] ?? 255;
  const filter = bytes[27] ?? 255;
  const interlace = bytes[28] ?? 255;

  if (width === 0 || height === 0) return null;
  if (![1, 2, 4, 8, 16].includes(bitDepth)) return null;
  if (![0, 2, 3, 4, 6].includes(colorType)) return null;
  if (compression !== 0 || filter !== 0 || (interlace !== 0 && interlace !== 1)) return null;

  // Walk PNG chunks to verify framing is intact and terminates with IEND.
  let offset = 8;
  let sawIend = false;
  while (offset + 12 <= bytes.length) {
    const chunkLen = readU32BE(bytes, offset);
    const next = offset + 12 + chunkLen;
    if (next > bytes.length) return null;
    if (matchesAscii(bytes, offset + 4, 'IEND')) {
      if (chunkLen !== 0 || next !== bytes.length) return null;
      sawIend = true;
      break;
    }
    offset = next;
  }

  return sawIend ? { width, height } : null;
}

function isJpegSofMarker(marker: number): boolean {
  return (
    marker >= 0xc0 &&
    marker <= 0xcf &&
    marker !== 0xc4 &&
    marker !== 0xc8 &&
    marker !== 0xcc
  );
}

function parseJpegDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 11) return null;
  let offset = 2;
  while (offset < bytes.length) {
    if (bytes[offset] !== 0xff) return null;
    while (offset < bytes.length && bytes[offset] === 0xff) offset++;
    if (offset >= bytes.length) return null;
    const marker = bytes[offset] ?? 0;
    offset++;

    if (marker === 0xd9 || marker === 0xda) return null; // EOI or SOS before SOF
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;

    if (offset + 2 > bytes.length) return null;
    const segLen = readU16BE(bytes, offset);
    if (segLen < 2 || offset + segLen > bytes.length) return null;

    if (isJpegSofMarker(marker)) {
      if (segLen < 7) return null;
      const height = readU16BE(bytes, offset + 3);
      const width = readU16BE(bytes, offset + 5);
      return width > 0 && height > 0 ? { width, height } : null;
    }

    offset += segLen;
  }
  return null;
}

function parseWebpDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 20) return null;
  const riffSize = readU32LE(bytes, 4);
  if (riffSize < 12 || riffSize + 8 !== bytes.length) return null;

  const chunkSize = readU32LE(bytes, 16);
  const paddedEnd = 20 + chunkSize + (chunkSize & 1);
  if (paddedEnd > bytes.length) return null;

  if (matchesAscii(bytes, 12, 'VP8X')) {
    if (chunkSize < 10 || bytes.length < 30) return null;
    const width = 1 + readU24LE(bytes, 24);
    const height = 1 + readU24LE(bytes, 27);
    return width > 0 && height > 0 ? { width, height } : null;
  }

  if (matchesAscii(bytes, 12, 'VP8L')) {
    if (chunkSize < 5 || bytes.length < 25) return null;
    if (bytes[20] !== 0x2f) return null;
    const bits = readU32LE(bytes, 21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >>> 14) & 0x3fff) + 1;
    return width > 0 && height > 0 ? { width, height } : null;
  }

  if (matchesAscii(bytes, 12, 'VP8 ')) {
    if (chunkSize < 10 || bytes.length < 30) return null;
    if (((bytes[20] ?? 1) & 1) !== 0) return null; // Must be keyframe.
    if (bytes[23] !== 0x9d || bytes[24] !== 0x01 || bytes[25] !== 0x2a) return null;
    const width = readU16LE(bytes, 26) & 0x3fff;
    const height = readU16LE(bytes, 28) & 0x3fff;
    return width > 0 && height > 0 ? { width, height } : null;
  }

  return null;
}

/**
 * Parses raster dimensions from header bytes for PNG, JPEG, or WebP.
 * Returns null if the header is truncated, malformed, or unsupported.
 */
export function parseIconDimensions(
  bytes: Uint8Array,
  mime: AllowedIconMime,
): { width: number; height: number } | null {
  if (!(bytes instanceof Uint8Array)) return null;
  switch (mime) {
    case 'image/png':
      return parsePngDimensions(bytes);
    case 'image/jpeg':
      return parseJpegDimensions(bytes);
    case 'image/webp':
      return parseWebpDimensions(bytes);
    default:
      return null;
  }
}

/**
 * Validates raw icon bytes against magic-byte MIME, declared MIME (when provided),
 * active-content polyglot markers, header dimensions, per-icon size, and vault quotas.
 * Returns a strictly canonical `data:image/(png|jpeg|webp);base64,...` URL on success.
 */
export function validateAndEncodeIcon(
  bytes: Uint8Array,
  declaredMime?: string,
  existingTotalBytes = 0,
  existingCount = 0,
): IconValidationResult {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    return { ok: false, reason: 'empty' };
  }
  if (bytes.length > MAX_ICON_BYTES) {
    return { ok: false, reason: 'too_large' };
  }

  let normalizedDeclared: AllowedIconMime | undefined;
  if (declaredMime !== undefined) {
    const trimmed = declaredMime.trim().toLowerCase();
    if (REMOTE_SCHEME_RE.test(trimmed)) {
      return { ok: false, reason: 'remote_url_forbidden' };
    }
    if (!isAllowedMime(trimmed)) {
      return { ok: false, reason: 'unsupported_mime' };
    }
    normalizedDeclared = trimmed;
  }

  const detected = detectAllowedIconMime(bytes);
  if (!detected) {
    return { ok: false, reason: 'unsupported_mime' };
  }
  if (normalizedDeclared !== undefined && normalizedDeclared !== detected) {
    return { ok: false, reason: 'mime_mismatch' };
  }
  if (containsActiveMarkup(bytes)) {
    return { ok: false, reason: 'unsupported_mime' };
  }

  const dims = parseIconDimensions(bytes, detected);
  if (!dims) {
    return { ok: false, reason: 'invalid_header' };
  }
  if (
    dims.width < 1 ||
    dims.height < 1 ||
    dims.width > MAX_ICON_DIMENSION ||
    dims.height > MAX_ICON_DIMENSION
  ) {
    return { ok: false, reason: 'invalid_dimensions' };
  }

  const safeCount = Number.isFinite(existingCount) && existingCount > 0 ? existingCount : 0;
  const safeTotalBytes =
    Number.isFinite(existingTotalBytes) && existingTotalBytes > 0 ? existingTotalBytes : 0;

  if (safeCount >= MAX_ICON_COUNT) {
    return { ok: false, reason: 'quota_count_exceeded' };
  }
  if (safeTotalBytes + bytes.length > MAX_TOTAL_ICON_BYTES) {
    return { ok: false, reason: 'quota_bytes_exceeded' };
  }

  return {
    ok: true,
    mime: detected,
    width: dims.width,
    height: dims.height,
    bytesLength: bytes.length,
    dataUrl: `data:${detected};base64,${toBase64(bytes)}`,
  };
}

/**
 * Validates an icon source string before storing or rendering.
 * Refuses remote URLs (http/https/protocol-relative), SVG/HTML data URLs, and arbitrary schemes.
 */
export function validateLocalIconSource(
  source: string,
): { ok: true; dataUrl: string; mime: AllowedIconMime } | InvalidIcon {
  if (typeof source !== 'string' || source.length === 0) {
    return { ok: false, reason: 'empty' };
  }
  const trimmed = source.trim();
  const match = CANONICAL_DATA_URL_RE.exec(trimmed);
  if (!match) {
    if (/^(?:https?:|ftp:|file:|\/\/)/i.test(trimmed)) {
      return { ok: false, reason: 'remote_url_forbidden' };
    }
    return { ok: false, reason: 'unsupported_mime' };
  }
  const mime = match[1];
  if (!mime || !isAllowedMime(mime) || !isSafeLocalIconDataUrl(trimmed)) {
    return { ok: false, reason: 'unsupported_mime' };
  }
  return { ok: true, dataUrl: trimmed, mime };
}

/**
 * Builds a validated local icon store record. Re-verifies MIME, canonical local dataUrl,
 * dimensions, byte cap, and itemId so remote URLs or SVGs can never be persisted.
 */
export function toSafeIconStoreRecord(
  itemId: string,
  validated: ValidatedIcon,
  now: number = Date.now(),
): { ok: true; record: LocalIconRecord } | InvalidIcon {
  if (!isValidItemId(itemId)) {
    return { ok: false, reason: 'invalid_item_id' };
  }
  if (!validated || validated.ok !== true) {
    return { ok: false, reason: 'unsupported_mime' };
  }
  const sourceCheck = validateLocalIconSource(validated.dataUrl);
  if (!sourceCheck.ok) {
    return sourceCheck;
  }
  if (!isAllowedMime(validated.mime) || sourceCheck.mime !== validated.mime) {
    return { ok: false, reason: 'mime_mismatch' };
  }
  if (
    !Number.isInteger(validated.bytesLength) ||
    validated.bytesLength <= 0 ||
    validated.bytesLength > MAX_ICON_BYTES
  ) {
    return { ok: false, reason: validated.bytesLength > MAX_ICON_BYTES ? 'too_large' : 'empty' };
  }
  if (
    !Number.isInteger(validated.width) ||
    !Number.isInteger(validated.height) ||
    validated.width < 1 ||
    validated.height < 1 ||
    validated.width > MAX_ICON_DIMENSION ||
    validated.height > MAX_ICON_DIMENSION
  ) {
    return { ok: false, reason: 'invalid_dimensions' };
  }

  return {
    ok: true,
    record: {
      itemId,
      mime: validated.mime,
      width: validated.width,
      height: validated.height,
      bytesLength: validated.bytesLength,
      dataUrl: sourceCheck.dataUrl,
      updatedAt: Number.isFinite(now) ? now : Date.now(),
    },
  };
}

/** Computes total stored byte size and icon count for quota checks. */
export function getIconStoreUsage(store: LocalIconStore): { totalBytes: number; count: number } {
  let totalBytes = 0;
  let count = 0;
  for (const record of Object.values(store)) {
    if (!record) continue;
    totalBytes += record.bytesLength;
    count++;
  }
  return { totalBytes, count };
}

/** Immutably removes an icon record by itemId. */
export function removeIconFromStore(store: LocalIconStore, itemId: string): LocalIconStore {
  if (!Object.prototype.hasOwnProperty.call(store, itemId)) return { ...store };
  const next: LocalIconStore = {};
  for (const [id, rec] of Object.entries(store)) {
    if (id !== itemId) next[id] = rec;
  }
  return next;
}

/** Removes icons whose itemIds are no longer present in the vault. */
export function pruneOrphanIcons(
  store: LocalIconStore,
  liveItemIds: ReadonlySet<string>,
): { store: LocalIconStore; removedIds: string[] } {
  const next: LocalIconStore = {};
  const removedIds: string[] = [];
  for (const [id, rec] of Object.entries(store)) {
    if (liveItemIds.has(id)) next[id] = rec;
    else removedIds.push(id);
  }
  return { store: next, removedIds };
}

/**
 * Inserts or replaces a validated local icon record under store quotas.
 * By default rejects when over quota; pass `{ evictOldest: true }` to evict
 * the least-recently-updated entries until both count and byte quotas fit.
 */
export function putIconWithQuota(
  store: LocalIconStore,
  record: LocalIconRecord,
  opts?: { maxBytes?: number; maxCount?: number; evictOldest?: boolean },
): { ok: true; store: LocalIconStore; evictedIds: string[] } | InvalidIcon {
  const rechecked = toSafeIconStoreRecord(
    record.itemId,
    {
      ok: true,
      mime: record.mime,
      width: record.width,
      height: record.height,
      bytesLength: record.bytesLength,
      dataUrl: record.dataUrl,
    },
    record.updatedAt,
  );
  if (!rechecked.ok) return rechecked;

  const maxBytes = opts?.maxBytes ?? MAX_TOTAL_ICON_BYTES;
  const maxCount = opts?.maxCount ?? MAX_ICON_COUNT;
  const evictOldest = opts?.evictOldest ?? false;

  const next = removeIconFromStore(store, rechecked.record.itemId);
  const evictedIds: string[] = [];

  if (rechecked.record.bytesLength > maxBytes) {
    return { ok: false, reason: 'quota_bytes_exceeded' };
  }
  if (maxCount < 1) {
    return { ok: false, reason: 'quota_count_exceeded' };
  }

  let usage = getIconStoreUsage(next);
  if (evictOldest && (usage.count >= maxCount || usage.totalBytes + rechecked.record.bytesLength > maxBytes)) {
    const oldestFirst = Object.values(next).sort((a, b) => a.updatedAt - b.updatedAt);
    for (const victim of oldestFirst) {
      if (usage.count < maxCount && usage.totalBytes + rechecked.record.bytesLength <= maxBytes) break;
      delete next[victim.itemId];
      evictedIds.push(victim.itemId);
      usage = { totalBytes: usage.totalBytes - victim.bytesLength, count: usage.count - 1 };
    }
  }

  if (usage.count >= maxCount) {
    return { ok: false, reason: 'quota_count_exceeded' };
  }
  if (usage.totalBytes + rechecked.record.bytesLength > maxBytes) {
    return { ok: false, reason: 'quota_bytes_exceeded' };
  }

  next[rechecked.record.itemId] = rechecked.record;
  return { ok: true, store: next, evictedIds };
}
