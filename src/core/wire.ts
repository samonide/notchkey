import {
  MATCH_EXACT,
  MATCH_STARTS_WITH,
  type MatchStrength,
  type ParsedUrlParts,
} from './url-parts.js';

export const ITEMS_MAGIC = 0x4e4b494e; // "NKIN"
export const QUERY_FLAG_PAGE_FIRST = 1;
export const QUERY_FLAG_PAGE_ONLY = 2;

export const RESULT_FLAG_HTTP_DOWNGRADE = 1;
export const RESULT_FLAG_UNSUPPORTED_REGEX = 2;

export const MAX_QUERY_BYTES = 256;
export const MAX_NAME_BYTES = 256;
export const MAX_USERNAME_BYTES = 256;
export const MAX_URL_PART_BYTES = 4096;
export const MAX_URIS_PER_ITEM = 256;
export const MAX_TOTAL_URL_PARTS_BYTES = 4 * 1024 * 1024;
export const MAX_ITEMS_BUFFER_BYTES = 10 * 1024 * 1024;

export const URI_FLAG_PQ_TRUNCATED = 0x10;
export const URI_FLAG_HASH_TRUNCATED = 0x20;
export const PAGE_FLAG_PQ_TRUNCATED = 0x01;
export const PAGE_FLAG_HASH_TRUNCATED = 0x02;

const encoder = new TextEncoder();

export interface CoreUriInput {
  /** Parsed URL parts, or null if the saved URI is unparseable / unsupported scheme. */
  parsed: ParsedUrlParts | null;
  /** Normalized Bitwarden match type (0..5, or 255 for unknown). */
  matchType: number;
}

export interface CoreItemInput {
  /** Stable numeric ID assigned by caller (never a secret). */
  numericId: number;
  /** Display name (lowercased UTF-8 by caller for full Unicode case folding). */
  name: string;
  /** Username (lowercased UTF-8 by caller). */
  username: string;
  /** True for items that failed to decrypt (must never match a site). */
  noSiteMatch: boolean;
  uris: CoreUriInput[];
}

export interface CoreQueryResultRow {
  numericId: number;
  siteStrength: MatchStrength;
  httpDowngrade: boolean;
  unsupportedRegex: boolean;
  searchScore: number;
}

export interface CoreQueryResult {
  totalMatched: number;
  rows: CoreQueryResultRow[];
}

/**
 * Normalizes text for case-insensitive Unicode search (NFC + toLowerCase)
 * and encodes to UTF-8, truncating cleanly at a UTF-8 codepoint boundary
 * if longer than `maxBytes`.
 */
export function encodeNormalizedUtf8(text: string, maxBytes: number): Uint8Array {
  const norm = text.normalize('NFC').toLowerCase();
  const full = encoder.encode(norm);
  if (full.length <= maxBytes) return full;
  // Back up to avoid splitting a multi-byte UTF-8 sequence (continuation bytes are 10xxxxxx)
  let end = maxBytes;
  while (end > 0 && ((full[end] ?? 0) & 0xc0) === 0x80) {
    end--;
  }
  return full.subarray(0, end);
}

function encodeRawUtf8Capped(
  text: string,
  maxBytes: number,
): { bytes: Uint8Array; truncated: boolean } {
  const full = encoder.encode(text);
  if (full.length <= maxBytes) return { bytes: full, truncated: false };
  let end = maxBytes;
  while (end > 0 && ((full[end] ?? 0) & 0xc0) === 0x80) {
    end--;
  }
  return { bytes: full.subarray(0, end), truncated: true };
}

/**
 * Encodes items into the NKIN binary format for `nk_index_size` / `nk_index_build`.
 * Never accepts passwords, notes, TOTP secrets, or keys.
 *
 * Per-item and total payload caps ensure one oversized item or a 10,000-item vault
 * with long fields never overflows u16 counts or the 32 MiB WASM memory limit.
 * Any saved path+query or hash exceeding MAX_URL_PART_BYTES (or the total URL-part
 * budget) is marked truncated so Exact and Starts-with fail closed instead of
 * false-matching, while Base Domain and Host continue to work.
 */
export function encodeItemsBuffer(items: CoreItemInput[]): Uint8Array {
  interface EncUri {
    schemeAndFlags: number;
    matchType: number;
    port: number;
    host: Uint8Array;
    pq: Uint8Array;
    hash: Uint8Array;
  }
  interface EncItem {
    numericId: number;
    flags: number;
    name: Uint8Array;
    user: Uint8Array;
    uris: EncUri[];
  }

  const EMPTY = new Uint8Array(0);
  const encodedItems: EncItem[] = [];
  let totalUris = 0;
  let totalUrlPartBytes = 0;
  let totalBytes = 16;

  for (const item of items) {
    const name = encodeNormalizedUtf8(item.name, MAX_NAME_BYTES);
    const user = encodeNormalizedUtf8(item.username, MAX_USERNAME_BYTES);
    const uris: EncUri[] = [];
    const uriLimit = Math.min(item.uris.length, MAX_URIS_PER_ITEM);

    // Reserve item header + name + user first
    totalBytes += 12 + name.length + user.length;

    for (let i = 0; i < uriLimit; i++) {
      const u = item.uris[i]!;
      const matchType = u.matchType & 0xff;
      const scheme = u.parsed ? u.parsed.scheme & 0x0f : 0;
      const host = u.parsed ? encodeRawUtf8Capped(u.parsed.host, 253).bytes : EMPTY;
      let truncFlags = 0;
      let pq: Uint8Array = EMPTY;
      let hash: Uint8Array = EMPTY;

      if (u.parsed && (matchType === MATCH_STARTS_WITH || matchType === MATCH_EXACT)) {
        const pqEnc = encodeRawUtf8Capped(u.parsed.pathQuery, MAX_URL_PART_BYTES);
        if (pqEnc.truncated || totalUrlPartBytes + pqEnc.bytes.length > MAX_TOTAL_URL_PARTS_BYTES) {
          truncFlags |= URI_FLAG_PQ_TRUNCATED;
        } else {
          pq = pqEnc.bytes;
          totalUrlPartBytes += pq.length;
        }

        const hashEnc = encodeRawUtf8Capped(u.parsed.hash, MAX_URL_PART_BYTES);
        if (hashEnc.truncated) {
          truncFlags |= URI_FLAG_HASH_TRUNCATED;
        } else if (matchType === MATCH_EXACT) {
          if (totalUrlPartBytes + hashEnc.bytes.length > MAX_TOTAL_URL_PARTS_BYTES) {
            truncFlags |= URI_FLAG_HASH_TRUNCATED;
          } else {
            hash = hashEnc.bytes;
            totalUrlPartBytes += hash.length;
          }
        }
      }

      const uriBytes = 10 + host.length + pq.length + hash.length;
      if (totalBytes + uriBytes > MAX_ITEMS_BUFFER_BYTES) {
        break;
      }

      uris.push({
        schemeAndFlags: scheme | truncFlags,
        matchType,
        port: u.parsed ? u.parsed.port & 0xffff : 0,
        host,
        pq,
        hash,
      });
      totalBytes += uriBytes;
    }

    totalUris += uris.length;
    encodedItems.push({
      numericId: item.numericId >>> 0,
      flags: item.noSiteMatch ? 1 : 0,
      name,
      user,
      uris,
    });
  }

  const buf = new Uint8Array(totalBytes);
  const view = new DataView(buf.buffer);
  view.setUint32(0, ITEMS_MAGIC, true);
  view.setUint32(4, 1, true);
  view.setUint32(8, encodedItems.length, true);
  view.setUint32(12, totalUris, true);

  let pos = 16;
  for (const it of encodedItems) {
    view.setUint32(pos, it.numericId, true);
    buf[pos + 4] = it.flags;
    view.setUint16(pos + 5, it.uris.length, true);
    buf[pos + 7] = 0;
    view.setUint16(pos + 8, it.name.length, true);
    view.setUint16(pos + 10, it.user.length, true);
    pos += 12;

    buf.set(it.name, pos);
    pos += it.name.length;
    buf.set(it.user, pos);
    pos += it.user.length;

    for (const u of it.uris) {
      buf[pos] = u.schemeAndFlags;
      buf[pos + 1] = u.matchType;
      view.setUint16(pos + 2, u.port, true);
      view.setUint16(pos + 4, u.host.length, true);
      view.setUint16(pos + 6, u.pq.length, true);
      view.setUint16(pos + 8, u.hash.length, true);
      pos += 10;

      buf.set(u.host, pos);
      pos += u.host.length;
      buf.set(u.pq, pos);
      pos += u.pq.length;
      buf.set(u.hash, pos);
      pos += u.hash.length;
    }
  }

  return buf;
}

export function encodePageBuffer(page: ParsedUrlParts | null): Uint8Array {
  if (!page) return new Uint8Array(0);
  const host = encodeRawUtf8Capped(page.host, 253).bytes;
  const pqEnc = encodeRawUtf8Capped(page.pathQuery, MAX_URL_PART_BYTES);
  const hashEnc = encodeRawUtf8Capped(page.hash, MAX_URL_PART_BYTES);
  const pageFlags =
    (pqEnc.truncated ? PAGE_FLAG_PQ_TRUNCATED : 0) |
    (hashEnc.truncated ? PAGE_FLAG_HASH_TRUNCATED : 0);
  const buf = new Uint8Array(10 + host.length + pqEnc.bytes.length + hashEnc.bytes.length);
  const view = new DataView(buf.buffer);
  buf[0] = page.scheme & 0x0f;
  buf[1] = pageFlags;
  view.setUint16(2, page.port, true);
  view.setUint16(4, host.length, true);
  view.setUint16(6, pqEnc.bytes.length, true);
  view.setUint16(8, hashEnc.bytes.length, true);
  let pos = 10;
  buf.set(host, pos);
  pos += host.length;
  buf.set(pqEnc.bytes, pos);
  pos += pqEnc.bytes.length;
  buf.set(hashEnc.bytes, pos);
  return buf;
}

export function decodeResultsBuffer(buf: Uint8Array): CoreQueryResult {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const totalMatched = view.getUint32(0, true);
  const written = view.getUint32(4, true);
  const rows: CoreQueryResultRow[] = [];
  for (let i = 0; i < written; i++) {
    const off = 8 + i * 12;
    const numericId = view.getUint32(off, true);
    const siteStrength = (buf[off + 4] ?? 0) as MatchStrength;
    const resultFlags = buf[off + 5] ?? 0;
    const searchScore = view.getUint32(off + 8, true);
    rows.push({
      numericId,
      siteStrength,
      httpDowngrade: (resultFlags & RESULT_FLAG_HTTP_DOWNGRADE) !== 0,
      unsupportedRegex: (resultFlags & RESULT_FLAG_UNSUPPORTED_REGEX) !== 0,
      searchScore,
    });
  }
  return { totalMatched, rows };
}
