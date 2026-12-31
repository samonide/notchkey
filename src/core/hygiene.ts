// Pure Vault Hygiene engine: F1 duplicate finder & safe merge preview,
// F2 archive/exclude helper with local fallback, and F10 SSO/passkey detection.
// Invariants:
// - Never mutates input ciphers.
// - Prototype-pollution safe: strips __proto__, constructor, and prototype keys recursively.
// - Never embeds plaintext passwords in group labels, conflict metadata, or error messages.
// - Merge preview preserves URIs, TOTP, custom fields, fido2Credentials, attachments, and unknown fields.

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '../crypto/bytes.js';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const KNOWN_CIPHER_KEYS = new Set([
  'id',
  'name',
  'username',
  'password',
  'uris',
  'totp',
  'notes',
  'fields',
  'fido2Credentials',
  'attachments',
  'archivedDate',
  'deletedDate',
]);
const SSO_RE =
  /(?:sign\s*in|log\s*in|continue)\s+with\s+(?:google|apple|github|microsoft)|\b(?:google|apple|github|microsoft)\s+(?:sso|oauth|login|sign-?in)\b|\bsso\s*[:=-]?\s*(?:google|apple|github|microsoft)\b/i;
const SSO_PROVIDERS = new Set(['google', 'apple', 'github', 'microsoft']);

export interface HygieneUriEntry {
  uri: string;
  match?: number | null;
  [k: string]: unknown;
}

export interface HygieneFieldEntry {
  name: string;
  value: string;
  type?: number;
  [k: string]: unknown;
}

export interface HygieneLoginCipher {
  id: string;
  name?: string;
  username?: string | null;
  password?: string | null;
  uris?: readonly HygieneUriEntry[];
  totp?: string | null;
  notes?: string | null;
  fields?: readonly HygieneFieldEntry[];
  fido2Credentials?: readonly Record<string, unknown>[];
  attachments?: readonly Record<string, unknown>[];
  archivedDate?: string | null;
  deletedDate?: string | null;
  [k: string]: unknown;
}

export type DuplicateKind = 'exact' | 'same-account';

export interface DuplicateLoginGroup {
  kind: DuplicateKind;
  host: string;
  username: string;
  itemIds: string[];
  keyDigest: string;
}

export interface MergeConflict {
  field: 'password' | 'totp' | 'notes' | 'customField';
  name?: string;
  itemIds: string[];
}

export interface MergePreviewResult {
  merged: HygieneLoginCipher;
  conflicts: MergeConflict[];
  droppedDuplicateIds: string[];
  unknownFieldsPreserved: string[];
}

export type LoginAuthKind = 'password' | 'sso' | 'passkey' | 'empty';

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function safeClone<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => safeClone(item)) as unknown as T;
  }
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (DANGEROUS_KEYS.has(key)) continue;
      out[key] = safeClone(value[key]);
    }
    return out as T;
  }
  return value;
}

function sha256Hex(text: string): string {
  return bytesToHex(sha256(utf8ToBytes(text)));
}

function normalizedHostOf(item: HygieneLoginCipher): string {
  const raw = item.uris?.[0]?.uri;
  if (typeof raw !== 'string' || !raw.trim()) return '';
  try {
    const u = new URL(raw.includes('://') ? raw : `https://${raw}`);
    return u.hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * F2: True when a cipher is archived either on the server (`archivedDate`)
 * or via the local encrypted fallback ID set.
 */
export function isItemArchived(
  item: Pick<HygieneLoginCipher, 'id' | 'archivedDate'>,
  localArchivedIds?: ReadonlySet<string>,
): boolean {
  if (typeof item.archivedDate === 'string' && item.archivedDate.trim().length > 0) {
    return true;
  }
  return localArchivedIds ? localArchivedIds.has(item.id) : false;
}

/**
 * F2: Excludes soft-deleted and archived items from search/autofill ranking.
 */
export function filterActiveItems<T extends Pick<HygieneLoginCipher, 'id' | 'archivedDate' | 'deletedDate'>>(
  items: readonly T[],
  localArchivedIds?: ReadonlySet<string>,
): T[] {
  return items.filter((item) => {
    if (typeof item.deletedDate === 'string' && item.deletedDate.trim().length > 0) {
      return false;
    }
    return !isItemArchived(item, localArchivedIds);
  });
}

/**
 * F10: Classifies login authentication type without inventing fake passwords.
 */
export function classifyLoginAuthKind(item: HygieneLoginCipher): LoginAuthKind {
  if (typeof item.password === 'string' && item.password.length > 0) {
    return 'password';
  }
  if (Array.isArray(item.fido2Credentials) && item.fido2Credentials.length > 0) {
    return 'passkey';
  }
  const texts: string[] = [];
  if (typeof item.name === 'string') texts.push(item.name);
  if (typeof item.notes === 'string') texts.push(item.notes);
  if (Array.isArray(item.uris)) {
    for (const u of item.uris) {
      if (typeof u?.uri === 'string') texts.push(u.uri);
    }
  }
  if (Array.isArray(item.fields)) {
    for (const f of item.fields) {
      const fn = (f?.name ?? '').trim().toLowerCase();
      const fv = (f?.value ?? '').trim().toLowerCase();
      if ((fn === 'sso' || fn === 'idp' || fn === 'auth' || fn === 'provider') && SSO_PROVIDERS.has(fv)) {
        return 'sso';
      }
      texts.push(`${f?.name ?? ''} ${f?.value ?? ''}`);
    }
  }
  if (texts.some((t) => SSO_RE.test(t))) {
    return 'sso';
  }
  return 'empty';
}

/**
 * F1: Groups duplicate active logins sharing normalized (host, lowercase username).
 * Tagged 'exact' when all passwords match (compared by SHA-256 digest), else 'same-account'.
 * Zero plaintext passwords are stored or returned.
 */
export function findDuplicateLogins(
  items: readonly HygieneLoginCipher[],
  localArchivedIds?: ReadonlySet<string>,
): DuplicateLoginGroup[] {
  const active = filterActiveItems(items, localArchivedIds);
  const buckets = new Map<string, { host: string; username: string; items: HygieneLoginCipher[] }>();

  for (const item of active) {
    const host = normalizedHostOf(item);
    const username = (item.username ?? '').trim().toLowerCase();
    if (!host || !username) continue;
    const key = `${host}\0${username}`;
    const existing = buckets.get(key);
    if (existing) existing.items.push(item);
    else buckets.set(key, { host, username, items: [item] });
  }

  const groups: DuplicateLoginGroup[] = [];
  for (const bucket of buckets.values()) {
    if (bucket.items.length < 2) continue;
    const pwDigests = new Set(bucket.items.map((it) => sha256Hex(it.password ?? '')));
    const kind: DuplicateKind = pwDigests.size === 1 ? 'exact' : 'same-account';
    groups.push({
      kind,
      host: bucket.host,
      username: bucket.username,
      itemIds: bucket.items.map((it) => it.id),
      keyDigest: sha256Hex(`${kind}\0${bucket.host}\0${bucket.username}`),
    });
  }

  groups.sort(
    (a, b) =>
      (a.kind === b.kind ? 0 : a.kind === 'exact' ? -1 : 1) ||
      a.host.localeCompare(b.host) ||
      a.username.localeCompare(b.username),
  );
  return groups;
}

function dedupeRecordArray(
  sources: ReadonlyArray<readonly Record<string, unknown>[] | undefined>,
  idField: string,
): Record<string, unknown>[] {
  const seen = new Set<string>();
  const out: Record<string, unknown>[] = [];
  for (const arr of sources) {
    if (!Array.isArray(arr)) continue;
    for (const raw of arr) {
      if (!isPlainObject(raw)) continue;
      const cloned = safeClone(raw);
      const idVal = cloned[idField];
      const key =
        typeof idVal === 'string' && idVal.trim().length > 0
          ? `id:${idVal.trim()}`
          : `json:${JSON.stringify(cloned)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(cloned);
    }
  }
  return out;
}

/**
 * F1: Non-destructive merge preview preserving URIs, TOTP, custom fields, fido2Credentials,
 * attachments, and all unknown top-level/nested properties (prototype-pollution safe).
 */
export function buildMergePreview(
  primary: HygieneLoginCipher,
  duplicates: readonly HygieneLoginCipher[],
): MergePreviewResult {
  const allItems = [primary, ...duplicates.filter((d) => d.id !== primary.id)];
  const droppedDuplicateIds = allItems.slice(1).map((d) => d.id);
  const merged: HygieneLoginCipher = safeClone(primary);
  const conflicts: MergeConflict[] = [];
  const unknownSet = new Set<string>();

  // Record & merge unknown top-level fields without overwriting primary values.
  for (const key of Object.keys(merged)) {
    if (!KNOWN_CIPHER_KEYS.has(key)) unknownSet.add(key);
  }
  for (const dup of allItems.slice(1)) {
    for (const key of Object.keys(dup)) {
      if (DANGEROUS_KEYS.has(key) || KNOWN_CIPHER_KEYS.has(key)) continue;
      unknownSet.add(key);
      if (!(key in merged) || merged[key] === undefined) {
        merged[key] = safeClone(dup[key]);
      }
    }
  }

  // Union URIs (deduped by trimmed lowercase URI).
  const seenUris = new Set<string>();
  const uris: HygieneUriEntry[] = [];
  for (const item of allItems) {
    if (!Array.isArray(item.uris)) continue;
    for (const entry of item.uris) {
      if (!entry || typeof entry.uri !== 'string' || !entry.uri.trim()) continue;
      const key = entry.uri.trim().toLowerCase();
      if (seenUris.has(key)) continue;
      seenUris.add(key);
      uris.push(safeClone(entry));
    }
  }
  merged.uris = uris;

  // Password: adopt non-empty if primary empty; flag conflict (without leaking plaintext) when distinct.
  const pwDigests = new Map<string, string[]>();
  let adoptedPw: string | null = typeof merged.password === 'string' && merged.password.length > 0 ? merged.password : null;
  for (const item of allItems) {
    if (typeof item.password !== 'string' || item.password.length === 0) continue;
    if (adoptedPw === null) adoptedPw = item.password;
    const d = sha256Hex(item.password);
    const list = pwDigests.get(d);
    if (list) list.push(item.id);
    else pwDigests.set(d, [item.id]);
  }
  merged.password = adoptedPw;
  if (pwDigests.size > 1) {
    conflicts.push({ field: 'password', itemIds: [...pwDigests.values()].flat() });
  }

  // TOTP: never drop a non-empty TOTP; flag conflict when distinct non-empty TOTPs exist.
  const totpMap = new Map<string, string[]>();
  let adoptedTotp: string | null = typeof merged.totp === 'string' && merged.totp.trim().length > 0 ? merged.totp.trim() : null;
  for (const item of allItems) {
    const t = typeof item.totp === 'string' ? item.totp.trim() : '';
    if (!t) continue;
    if (adoptedTotp === null) adoptedTotp = t;
    const d = sha256Hex(t);
    const list = totpMap.get(d);
    if (list) list.push(item.id);
    else totpMap.set(d, [item.id]);
  }
  merged.totp = adoptedTotp;
  if (totpMap.size > 1) {
    conflicts.push({ field: 'totp', itemIds: [...totpMap.values()].flat() });
  }

  // Notes: preserve all distinct non-empty notes without dropping text.
  const seenNotes = new Set<string>();
  const noteParts: string[] = [];
  const noteIds: string[] = [];
  for (const item of allItems) {
    const n = typeof item.notes === 'string' ? item.notes.trim() : '';
    if (!n) continue;
    if (!seenNotes.has(n)) {
      seenNotes.add(n);
      noteParts.push(n);
    }
    noteIds.push(item.id);
  }
  merged.notes = noteParts.length > 0 ? noteParts.join('\n---\n') : '';
  if (noteParts.length > 1) {
    conflicts.push({ field: 'notes', itemIds: noteIds });
  }

  // Custom fields: preserve distinct (name, type); flag conflict when values differ.
  const fieldMap = new Map<string, { entry: HygieneFieldEntry; valueDigests: Set<string>; itemIds: string[] }>();
  const fields: HygieneFieldEntry[] = [];
  for (const item of allItems) {
    if (!Array.isArray(item.fields)) continue;
    for (const rawField of item.fields) {
      if (!rawField || typeof rawField.name !== 'string') continue;
      const cloned = safeClone(rawField);
      const fk = `${cloned.name}\0${cloned.type ?? 0}`;
      const vd = sha256Hex(String(cloned.value ?? ''));
      const existing = fieldMap.get(fk);
      if (!existing) {
        fieldMap.set(fk, { entry: cloned, valueDigests: new Set([vd]), itemIds: [item.id] });
        fields.push(cloned);
      } else {
        existing.valueDigests.add(vd);
        if (!existing.itemIds.includes(item.id)) existing.itemIds.push(item.id);
      }
    }
  }
  merged.fields = fields;
  for (const meta of fieldMap.values()) {
    if (meta.valueDigests.size > 1) {
      conflicts.push({ field: 'customField', name: meta.entry.name, itemIds: meta.itemIds });
    }
  }

  // Preserve ALL fido2Credentials and attachments (deduped).
  const fido2 = dedupeRecordArray(
    allItems.map((it) => it.fido2Credentials),
    'credentialId',
  );
  if (fido2.length > 0 || Array.isArray(primary.fido2Credentials)) {
    merged.fido2Credentials = fido2;
  }
  const attachments = dedupeRecordArray(
    allItems.map((it) => it.attachments),
    'id',
  );
  if (attachments.length > 0 || Array.isArray(primary.attachments)) {
    merged.attachments = attachments;
  }

  return {
    merged,
    conflicts,
    droppedDuplicateIds,
    unknownFieldsPreserved: [...unknownSet].sort(),
  };
}
