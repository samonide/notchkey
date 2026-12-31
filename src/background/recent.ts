// Device-local Recent logins list, encrypted with the vault key via HKDF + AES-256-GCM.
// Stores only { id, at } pairs; never sent to the server; unreadable list starts empty.

import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../crypto/bytes.js';
import type { TokenBinding } from '../crypto/token.js';
import type { UnwrappedUserKey } from '../crypto/vault.js';

export const MAX_RECENT_ITEMS = 20;

const PURPOSE = 'notchkey:recent-used:v1';

export interface RecentEntry {
  id: string;
  at: number;
  count?: number;
}

function buildAad(binding: TokenBinding): Uint8Array {
  return utf8ToBytes(
    `${PURPOSE}|${binding.serverUrl}|${binding.email.trim().toLowerCase()}|${binding.deviceId}`,
  );
}

async function deriveRecentKey(
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(userKey.rawKey),
    'HKDF',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(utf8ToBytes(binding.deviceId)),
      info: toArrayBuffer(utf8ToBytes(PURPOSE)),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

function sanitizeEntries(raw: unknown): RecentEntry[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const valid: RecentEntry[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as { id?: unknown; at?: unknown; count?: unknown };
    if (typeof rec.id !== 'string' || !rec.id) continue;
    if (typeof rec.at !== 'number' || !Number.isFinite(rec.at)) continue;
    if (seen.has(rec.id)) continue;
    seen.add(rec.id);
    const count =
      typeof rec.count === 'number' && Number.isInteger(rec.count) && rec.count >= 1
        ? rec.count
        : 1;
    valid.push(rec.count === undefined ? { id: rec.id, at: rec.at } : { id: rec.id, at: rec.at, count });
  }
  valid.sort((a, b) => b.at - a.at);
  return valid.slice(0, MAX_RECENT_ITEMS);
}

export function recordRecentEntry(
  list: RecentEntry[],
  itemId: string,
  at: number,
): RecentEntry[] {
  if (!itemId || !Number.isFinite(at)) return sanitizeEntries(list);
  const existing = list.find((e) => e.id === itemId);
  const nextCount = (existing?.count && Number.isInteger(existing.count) && existing.count >= 1 ? existing.count : existing ? 1 : 0) + 1;
  const filtered = list.filter((e) => e.id !== itemId);
  return sanitizeEntries([{ id: itemId, at, count: nextCount }, ...filtered]);
}

export function buildUsageMap(
  list: readonly RecentEntry[],
): Record<string, { at: number; count: number }> {
  const out: Record<string, { at: number; count: number }> = {};
  for (const e of list) {
    const count = typeof e.count === 'number' && Number.isInteger(e.count) && e.count >= 1 ? e.count : 1;
    out[e.id] = { at: e.at, count };
  }
  return out;
}

export function pruneRecentEntries(
  list: RecentEntry[],
  validLoginIds: ReadonlySet<string>,
): RecentEntry[] {
  return sanitizeEntries(list.filter((e) => validLoginIds.has(e.id)));
}

export async function encryptRecentList(
  entries: RecentEntry[],
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
): Promise<string> {
  const clean = sanitizeEntries(entries);
  const key = await deriveRecentKey(userKey, binding, 'encrypt');
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(buildAad(binding)) },
      key,
      toArrayBuffer(utf8ToBytes(JSON.stringify(clean))),
    ),
  );
  return `v1.${bytesToBase64(iv)}.${bytesToBase64(ct)}`;
}

/**
 * Decrypts the device-local Recent list.
 * Any error (wrong key, tampered data, corrupt JSON, wrong type) returns [] with no error.
 */
export async function decryptRecentList(
  encrypted: unknown,
  userKey: UnwrappedUserKey,
  binding: TokenBinding,
): Promise<RecentEntry[]> {
  if (typeof encrypted !== 'string' || !encrypted) return [];
  try {
    const parts = encrypted.split('.');
    if (parts.length !== 3 || parts[0] !== 'v1') return [];
    const iv = base64ToBytes(parts[1]!);
    const ct = base64ToBytes(parts[2]!);
    if (iv.length !== 12 || ct.length < 16) return [];
    const key = await deriveRecentKey(userKey, binding, 'decrypt');
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(buildAad(binding)) },
      key,
      toArrayBuffer(ct),
    );
    const parsed: unknown = JSON.parse(bytesToUtf8(new Uint8Array(plain)));
    return sanitizeEntries(parsed);
  } catch {
    return [];
  }
}
