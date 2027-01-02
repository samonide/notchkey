import { base64ToBytes, toArrayBuffer } from './bytes.js';
import { cborDecode, decryptV2 } from './cose.js';
import { decryptV1 } from './enc-v1.js';
import {
  checkCipherProtection,
  decryptLoginCopyValue,
  decryptLoginDetailMeta,
  decryptLoginSecret,
  decryptLoginTotpKey,
  decryptVaultForCore,
  isSharedCipher,
  normalizeFolderId,
  type AccountVersion,
  type CopyValueTarget,
  type LoginItemDetail,
  type RawCipher,
  type UnwrappedUserKey,
  type VaultCoreItem,
} from './vault.js';

export { isSharedCipher };

export type SharedProblem =
  | 'account-key'
  | 'organisation-unavailable'
  | 'organisation-key'
  | 'unknown-organisation'
  | 'unknown-protection'
  | 'not-allowed'
  | 'not-a-login'
  | 'unreadable'
  | 'closed';

/** Carries a fixed reason only. The original error is dropped so no vault data can travel with it. */
export class SharedLoginError extends Error {
  constructor(readonly problem: SharedProblem) {
    super(`Shared login refused: ${problem}`);
    this.name = 'SharedLoginError';
  }
}

type Organisation = { name: string } & (
  | { key: UnwrappedUserKey; problem: null }
  | { key: null; problem: SharedProblem }
);

/** Plain message for an organisation whose shared logins cannot be opened. */
export function closedOrganisationMessage(name: string): string {
  const trimmed = name.trim();
  return trimmed
    ? `Can't open shared logins from ${trimmed}. Try syncing.`
    : "Can't open shared logins. Try syncing.";
}

/** vault.ts leaves out items with an organisation. Here the right key is already chosen. */
function withoutOrganisation(cipher: RawCipher): RawCipher {
  return { ...cipher, organizationId: null };
}

const CONTENT_TYPE_HEADER = 3;
/** CoAP number for `application/pkcs8`, as in the `7.` private key saved by the official apps. */
const CONTENT_TYPE_PKCS8 = 284;

/** Reads the header before decrypting. `decryptV2` then proves that it was not changed. */
function isPkcs8Message(raw: Uint8Array): boolean {
  const message = cborDecode(raw);
  const rawHeader = Array.isArray(message) ? message[0] : null;
  const header = rawHeader instanceof Uint8Array ? cborDecode(rawHeader) : null;
  return header instanceof Map && header.get(CONTENT_TYPE_HEADER) === CONTENT_TYPE_PKCS8;
}

async function openPrivateKey(wrapped: unknown, userKey: UnwrappedUserKey): Promise<CryptoKey> {
  if (typeof wrapped !== 'string') throw new SharedLoginError('account-key');
  let pkcs8: Uint8Array;
  if (wrapped.startsWith('2.')) {
    pkcs8 = await decryptV1(wrapped, userKey.rawKey);
  } else if (wrapped.startsWith('7.')) {
    const raw = base64ToBytes(wrapped.slice(2));
    if (!isPkcs8Message(raw)) throw new SharedLoginError('account-key');
    pkcs8 = await decryptV2(raw, userKey.rawKey);
  } else {
    throw new SharedLoginError('account-key');
  }
  const copy = toArrayBuffer(pkcs8);
  try {
    const key = await crypto.subtle.importKey(
      'pkcs8',
      copy,
      { name: 'RSA-OAEP', hash: 'SHA-1' },
      false,
      ['decrypt'],
    );
    if ((key.algorithm as RsaHashedKeyAlgorithm).modulusLength !== 2048) {
      throw new SharedLoginError('account-key');
    }
    return key;
  } finally {
    pkcs8.fill(0);
    new Uint8Array(copy).fill(0);
  }
}

async function openOrganisationKey(
  wrapped: unknown,
  privateKey: CryptoKey,
): Promise<UnwrappedUserKey> {
  // Type 4 is RSA-2048 OAEP with SHA-1: always 256 bytes. It is the only type seen from official apps.
  if (typeof wrapped !== 'string' || !/^4\.[A-Za-z0-9+/]{342}==$/.test(wrapped)) {
    throw new SharedLoginError('organisation-key');
  }
  const rawKey = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      toArrayBuffer(base64ToBytes(wrapped.slice(2))),
    ),
  );
  if (rawKey.length !== 64) {
    rawKey.fill(0);
    throw new SharedLoginError('organisation-key');
  }
  return { version: 1, rawKey };
}

/**
 * Opens logins shared through organisations. Background only.
 * Keys sit in private fields, so they can't be printed, serialised or sent in a message.
 * The key is chosen by the item's organisation id alone, and the personal key is never kept here.
 */
export class SharedLogins {
  #organisations = new Map<string, Organisation>();
  #accountVersion: AccountVersion;
  #closed = false;
  #detachAbort: (() => void) | null = null;

  private constructor(accountVersion: AccountVersion) {
    this.#accountVersion = accountVersion;
  }

  /**
   * Never throws for bad server data: what can't be opened is listed with its problem.
   * Aborting `lock` closes and wipes at any time. While opening, the answer is then `closed`.
   */
  static async open(
    profile: unknown,
    userKey: UnwrappedUserKey,
    lock: AbortSignal,
  ): Promise<SharedLogins> {
    if (lock.aborted) throw new SharedLoginError('closed');
    const shared = new SharedLogins(userKey.version);
    const onAbort = () => shared.close();
    lock.addEventListener('abort', onAbort, { once: true });
    shared.#detachAbort = () => lock.removeEventListener('abort', onAbort);
    const raw = profile as { privateKey?: unknown; organizations?: unknown } | null | undefined;
    if (!Array.isArray(raw?.organizations)) return shared;
    const privateKey = await openPrivateKey(raw.privateKey, userKey).catch(() => null);
    if (shared.#closed) throw new SharedLoginError('closed');

    for (const entry of raw.organizations as Array<Record<string, unknown> | null | undefined>) {
      const id = entry?.id;
      if (!entry || typeof id !== 'string' || !id) continue;
      // A repeated id never replaces one that already opened.
      if (shared.#organisations.get(id)?.key) continue;
      const name = typeof entry.name === 'string' ? entry.name : '';
      let key: UnwrappedUserKey | null = null;
      let problem: SharedProblem = 'organisation-key';
      if (entry.status !== 2 || entry.enabled !== true) {
        problem = 'organisation-unavailable';
      } else if (!privateKey) {
        problem = 'account-key';
      } else {
        key = await openOrganisationKey(entry.key, privateKey).catch(() => null);
        if (shared.#closed) {
          key?.rawKey.fill(0);
          throw new SharedLoginError('closed');
        }
      }
      shared.#organisations.set(id, key ? { name, key, problem: null } : { name, key, problem });
    }
    return shared;
  }

  organisations(): Array<{ id: string; name: string; problem: SharedProblem | null }> {
    return [...this.#organisations].map(([id, { name, problem }]) => ({ id, name, problem }));
  }

  /** Organisation name and state for a cipher, without exposing any key. */
  organisationFor(cipher: RawCipher): { name: string; problem: SharedProblem | null } | null {
    if (typeof cipher.organizationId !== 'string') return null;
    const org = this.#organisations.get(cipher.organizationId);
    return org ? { name: org.name, problem: org.problem } : null;
  }

  /** Shared items for the list, search and site matching. Personal items are left out. */
  async listForCore(ciphers: RawCipher[]): Promise<VaultCoreItem[]> {
    const rows: VaultCoreItem[] = [];
    for (const cipher of ciphers) {
      if (this.#closed) break;
      if (!cipher?.id || cipher.deletedDate || !isSharedCipher(cipher)) continue;
      const org =
        typeof cipher.organizationId === 'string'
          ? this.#organisations.get(cipher.organizationId)
          : undefined;
      const key = org?.key;
      if (key) {
        const opened = await decryptVaultForCore(
          [withoutOrganisation(cipher)],
          key,
          this.#accountVersion,
        );
        rows.push(...opened.map((row) => ({ ...row, shared: true })));
      } else {
        const folderId = normalizeFolderId(cipher.folderId);
        rows.push({
          id: cipher.id,
          type: cipher.type ?? 1,
          name: 'Shared item',
          username: '',
          uris: [],
          ...(folderId ? { folderId } : {}),
          favorite: Boolean(cipher.favorite),
          shared: true,
          failed: true,
        });
      }
    }
    if (this.#closed) throw new SharedLoginError('closed');
    return rows;
  }

  /** Never includes the password, hidden values or 2FA key. */
  detail(cipher: RawCipher): Promise<LoginItemDetail & { organisation: string }> {
    return this.#use(cipher, async (item, org, protection) => ({
      ...(await decryptLoginDetailMeta(item, org.key, protection, this.#accountVersion)),
      organisation: org.name,
    }));
  }

  /** One value for showing or copying. When `detail` says `reprompt`, the caller must ask first. */
  value(cipher: RawCipher, target: CopyValueTarget): Promise<string | null> {
    return this.#use(cipher, async (item, org, protection) => {
      if (!protection.viewPassword && (target.kind === 'password' || target.kind === 'field')) {
        throw new SharedLoginError('not-allowed');
      }
      return decryptLoginCopyValue(item, org.key, target, this.#accountVersion);
    });
  }

  /** Only for writing into the page after a press on Fill. Allowed when the password may not be shown. */
  passwordForFill(cipher: RawCipher): Promise<string | null> {
    return this.#use(cipher, (item, org) => decryptLoginSecret(item, org.key, { kind: 'password' }));
  }

  /** For making codes in the background, also when the password may not be shown. Same reprompt rule. */
  totpKey(cipher: RawCipher): Promise<string | null> {
    return this.#use(cipher, (item, org) => decryptLoginTotpKey(item, org.key));
  }

  /** On lock, sign-out, reset or account change. Work still running gives no answer. */
  close(): void {
    this.#closed = true;
    const detach = this.#detachAbort;
    this.#detachAbort = null;
    detach?.();
    for (const { key } of this.#organisations.values()) key?.rawKey.fill(0);
    this.#organisations.clear();
  }

  async #use<T>(
    cipher: RawCipher,
    run: (
      item: RawCipher,
      org: { name: string; key: UnwrappedUserKey },
      protection: { reprompt: boolean; viewPassword: boolean },
    ) => Promise<T>,
  ): Promise<T> {
    if (this.#closed) throw new SharedLoginError('closed');
    const org =
      typeof cipher.organizationId === 'string'
        ? this.#organisations.get(cipher.organizationId)
        : undefined;
    if (!org) throw new SharedLoginError('unknown-organisation');
    if (!org.key) throw new SharedLoginError(org.problem);
    if (cipher.type !== 1) throw new SharedLoginError('not-a-login');
    // Personal items allow the password when the right is missing. Shared ones need a clear yes.
    // Odd values (like strings or numbers) fail checkCipherProtection as unknown-protection.
    const protection = checkCipherProtection({
      ...cipher,
      viewPassword:
        cipher.viewPassword === undefined || cipher.viewPassword === null
          ? false
          : cipher.viewPassword,
    });
    if (!protection.ok) throw new SharedLoginError('unknown-protection');

    try {
      const result = await run(withoutOrganisation(cipher), org, protection);
      if (!this.#closed) return result;
    } catch (err) {
      if (!this.#closed) {
        throw err instanceof SharedLoginError ? err : new SharedLoginError('unreadable');
      }
    }
    throw new SharedLoginError('closed');
  }
}
