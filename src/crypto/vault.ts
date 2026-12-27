import type { VaultItemSummary } from '../types/vault.js';
import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes } from './bytes.js';
import { decryptV2, decryptV2LegacyKey, isV2Key, openV2Item, type CborValue } from './cose.js';
import { decryptV1, decryptV1String, parseEncString } from './enc-v1.js';

export interface UnwrappedUserKey {
  version: 1 | 2;
  rawKey: Uint8Array;
}

/**
 * Decrypted address entry kept strictly inside the background for the Blood core index.
 * Never sent to the popup in VaultItemSummary.
 */
export interface DecryptedUriEntry {
  uri: string;
  match: number | null;
}

/**
 * Background-only decrypted record for building the Blood WASM index.
 * Contains ONLY id, type, name, username, and URI addresses with match settings.
 * Never contains passwords, notes, 2FA secrets, or keys.
 */
export interface VaultCoreItem {
  id: string;
  type: number;
  name: string;
  username: string;
  uris: DecryptedUriEntry[];
  favorite: boolean;
  failed: boolean;
}

export interface RawCipher {
  id: string;
  type: number;
  favorite?: boolean | null;
  key?: string | null;
  data?: string | null;
  name?: string | null;
  login?: {
    username?: string | null;
    password?: string | null;
    uris?: Array<{ uri?: string | null; match?: number | null; uriChecksum?: string | null }> | null;
  } | null;
  deletedDate?: string | null;
}

export async function unwrapUserKey(
  wrappedUserKey: string,
  stretchedMasterKey: Uint8Array,
): Promise<UnwrappedUserKey> {
  const rawKey = await decryptV1(wrappedUserKey, stretchedMasterKey);
  if (isV2Key(rawKey)) {
    return { version: 2, rawKey };
  }
  if (rawKey.length === 64) {
    return { version: 1, rawKey };
  }
  throw new Error('Unrecognized user key format');
}

function extractHost(uri: string | null | undefined): string {
  if (!uri) return '';
  const trimmed = uri.trim();
  if (!trimmed) return '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  }
}

async function unwrapCipherKey(
  encCipherKey: string,
  userKey: UnwrappedUserKey,
): Promise<Uint8Array> {
  const parsed = parseEncString(encCipherKey);
  if (parsed.type === 7 && parsed.raw) {
    if (userKey.version !== 2) throw new Error('V2 cipher key requires V2 user key');
    return decryptV2LegacyKey(parsed.raw, userKey.rawKey);
  }
  if (parsed.type === 2) {
    if (userKey.version !== 1) throw new Error('V1 wrapped cipher key requires V1 user key');
    const out = await decryptV1(encCipherKey, userKey.rawKey);
    if (out.length !== 64) throw new Error('Expected 64-byte V1 cipher key');
    return out;
  }
  throw new Error(`Unsupported cipher key type: ${parsed.type}`);
}

async function decryptEncText(enc: string | null | undefined, key: Uint8Array): Promise<string> {
  if (!enc) return '';
  const parsed = parseEncString(enc);
  if (parsed.type === 7 && parsed.raw) {
    return bytesToUtf8(await decryptV2(parsed.raw, key));
  }
  return decryptV1String(enc, key);
}

function getMapString(map: Map<CborValue, CborValue> | undefined, key: string): string {
  const val = map?.get(key);
  return typeof val === 'string' ? val : '';
}

function parseRawMatch(val: unknown): number | null {
  if (val === undefined || val === null) return null;
  if (typeof val === 'number' && Number.isInteger(val) && val >= 0 && val <= 5) {
    return val;
  }
  return 255;
}

function getMapMatch(map: Map<CborValue, CborValue> | undefined): number | null {
  return parseRawMatch(map?.get('match'));
}

async function verifyV1UriChecksum(
  uri: string,
  encChecksum: unknown,
  itemKey: Uint8Array,
): Promise<boolean> {
  if (encChecksum === undefined || encChecksum === null || encChecksum === '') {
    return true;
  }
  if (typeof encChecksum !== 'string') return false;
  try {
    const decrypted = await decryptEncText(encChecksum, itemKey);
    const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(utf8ToBytes(uri)));
    const expected = bytesToBase64(new Uint8Array(digest));
    return decrypted === expected;
  } catch {
    return false;
  }
}

async function decryptSingleCipherForCore(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
): Promise<VaultCoreItem> {
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;

  // V2 sealed item: data is a JSON string with format_version, wrapped_cek, envelope
  if (typeof cipher.data === 'string' && cipher.data.trim().startsWith('{')) {
    const envelopeObj = JSON.parse(cipher.data) as {
      format_version?: number;
      wrapped_cek?: string;
      envelope?: string;
    };
    if (
      envelopeObj.format_version === 1 &&
      typeof envelopeObj.wrapped_cek === 'string' &&
      typeof envelopeObj.envelope === 'string'
    ) {
      const cek = await decryptV1(envelopeObj.wrapped_cek, itemKey);
      const content = await openV2Item(base64ToBytes(envelopeObj.envelope), cek);
      const name = getMapString(content, 'name') || '(Unnamed)';
      const typeData = content.get('typeData');
      let username = '';
      const uris: DecryptedUriEntry[] = [];
      if (typeData instanceof Map) {
        username = getMapString(typeData, 'username');
        const rawUris = typeData.get('uris');
        if (Array.isArray(rawUris)) {
          for (const u of rawUris) {
            if (u instanceof Map) {
              const uri = getMapString(u, 'uri');
              const match = getMapMatch(u);
              if (uri) uris.push({ uri, match });
            }
          }
        }
      }
      return {
        id: cipher.id,
        type: cipher.type,
        name,
        username,
        uris,
        favorite: Boolean(cipher.favorite),
        failed: false,
      };
    }
  }

  // V1 item: individual encrypted fields (never decrypts password, notes, or totp)
  const name = (await decryptEncText(cipher.name, itemKey)) || '(Unnamed)';
  let username = '';
  const uris: DecryptedUriEntry[] = [];
  if (cipher.login) {
    username = await decryptEncText(cipher.login.username, itemKey);
    if (Array.isArray(cipher.login.uris)) {
      for (const u of cipher.login.uris) {
        const uri = await decryptEncText(u.uri, itemKey);
        if (!uri) continue;
        const checksumOk = await verifyV1UriChecksum(uri, u.uriChecksum, itemKey);
        if (!checksumOk) continue;
        const match = parseRawMatch(u.match);
        uris.push({ uri, match });
      }
    }
  }
  return {
    id: cipher.id,
    type: cipher.type,
    name,
    username,
    uris,
    favorite: Boolean(cipher.favorite),
    failed: false,
  };
}

/**
 * Decrypts vault items for the background Blood WASM index (excluding items in the bin).
 * Extracts only id, type, name, username, and URIs with their match setting.
 * Failed-decrypt items are marked `failed: true` so they never match any site.
 */
export async function decryptVaultForCore(
  ciphers: RawCipher[],
  userKey: UnwrappedUserKey,
): Promise<VaultCoreItem[]> {
  const results: VaultCoreItem[] = [];
  for (const cipher of ciphers) {
    if (!cipher || typeof cipher !== 'object' || !cipher.id) continue;
    if (cipher.deletedDate) continue;
    try {
      results.push(await decryptSingleCipherForCore(cipher, userKey));
    } catch {
      results.push({
        id: cipher.id,
        type: cipher.type ?? 1,
        name: 'Can’t read this item',
        username: 'It may be damaged. Nothing was changed.',
        uris: [],
        favorite: Boolean(cipher.favorite),
        failed: true,
      });
    }
  }
  return results;
}

export async function decryptVaultItems(
  ciphers: RawCipher[],
  userKey: UnwrappedUserKey,
): Promise<VaultItemSummary[]> {
  const coreItems = await decryptVaultForCore(ciphers, userKey);
  const results: VaultItemSummary[] = coreItems.map((it) => {
    if (it.failed) {
      return {
        id: it.id,
        type: it.type,
        name: it.name,
        username: it.username,
        host: '',
        favorite: it.favorite,
        error: 'Can’t read this item',
      };
    }
    let host = '';
    for (const u of it.uris) {
      const h = extractHost(u.uri);
      if (h) {
        host = h;
        break;
      }
    }
    return {
      id: it.id,
      type: it.type,
      name: it.name,
      username: it.username,
      host,
      favorite: it.favorite,
    };
  });
  results.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  return results;
}
