import type { VaultItemSummary } from '../types/vault.js';
import { base64ToBytes, bytesToUtf8 } from './bytes.js';
import { decryptV2, decryptV2LegacyKey, isV2Key, openV2Item, type CborValue } from './cose.js';
import { decryptV1, decryptV1String, parseEncString } from './enc-v1.js';

export interface UnwrappedUserKey {
  version: 1 | 2;
  rawKey: Uint8Array;
}

export interface RawCipher {
  id: string;
  type: number;
  key?: string | null;
  data?: string | null;
  name?: string | null;
  login?: {
    username?: string | null;
    password?: string | null;
    uris?: Array<{ uri?: string | null; match?: number | null }> | null;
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

async function decryptSingleCipher(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
): Promise<VaultItemSummary> {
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
      let host = '';
      if (typeData instanceof Map) {
        username = getMapString(typeData, 'username');
        const uris = typeData.get('uris');
        if (Array.isArray(uris)) {
          for (const u of uris) {
            if (u instanceof Map) {
              const h = extractHost(getMapString(u, 'uri'));
              if (h) {
                host = h;
                break;
              }
            }
          }
        }
      }
      return { id: cipher.id, type: cipher.type, name, username, host };
    }
  }

  // V1 item: individual encrypted fields
  const name = (await decryptEncText(cipher.name, itemKey)) || '(Unnamed)';
  let username = '';
  let host = '';
  if (cipher.login) {
    username = await decryptEncText(cipher.login.username, itemKey);
    if (Array.isArray(cipher.login.uris)) {
      for (const u of cipher.login.uris) {
        const uri = await decryptEncText(u.uri, itemKey);
        const h = extractHost(uri);
        if (h) {
          host = h;
          break;
        }
      }
    }
  }
  return { id: cipher.id, type: cipher.type, name, username, host };
}

export async function decryptVaultItems(
  ciphers: RawCipher[],
  userKey: UnwrappedUserKey,
): Promise<VaultItemSummary[]> {
  const results: VaultItemSummary[] = [];
  for (const cipher of ciphers) {
    if (!cipher || typeof cipher !== 'object' || !cipher.id) continue;
    if (cipher.deletedDate) continue;
    try {
      results.push(await decryptSingleCipher(cipher, userKey));
    } catch {
      // Integrity or decryption failure on one item never breaks the vault.
      results.push({
        id: cipher.id,
        type: cipher.type ?? 1,
        name: 'Could not decrypt item',
        username: 'Integrity check failed. Item left untouched.',
        host: '',
        error: 'Could not decrypt item (integrity check failed)',
      });
    }
  }
  results.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  return results;
}
