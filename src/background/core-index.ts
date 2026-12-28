import { CoreEngine, type CoreQueryOptions } from '../core/engine.js';
import {
  normalizeMatchType,
  parseSavedUri,
  type MatchStrength,
} from '../core/url-parts.js';
import type { CoreItemInput } from '../core/wire.js';
import { isSharedCipher, SharedLoginError, type SharedLogins } from '../crypto/org-keys.js';
import {
  decryptVaultForCore,
  type RawCipher,
  type UnwrappedUserKey,
  type VaultCoreItem,
} from '../crypto/vault.js';
import type { WebExtApi } from '../platform/ext.js';
import type { CoreUnavailableReason } from '../types/messages.js';

export interface CoreAssets {
  wasmBytes: BufferSource;
  pslBytes: Uint8Array;
}

export type CoreAssetLoader = () => Promise<CoreAssets>;

export interface CoreMatchEntry {
  id: string;
  siteStrength: MatchStrength;
  httpDowngrade: boolean;
  unsupportedRegex: boolean;
  searchScore: number;
}

export interface CoreQueryOutput {
  coreAvailable: boolean;
  reason?: CoreUnavailableReason;
  totalMatched: number;
  matches: CoreMatchEntry[];
}

type BuildStatus = 'ready' | CoreUnavailableReason;

interface InFlightBuild {
  sessionGen: number;
  syncKey: string;
  lockWipeGen: number;
  syncGen: number;
  promise: Promise<BuildStatus>;
}

export function createExtensionAssetLoader(ext: WebExtApi): CoreAssetLoader {
  return async () => {
    const [wasmRes, pslRes] = await Promise.all([
      fetch(ext.runtime.getURL('notchkey_core.wasm')),
      fetch(ext.runtime.getURL('psl.bin')),
    ]);
    if (!wasmRes.ok) throw new Error(`Failed to fetch notchkey_core.wasm (${wasmRes.status})`);
    if (!pslRes.ok) throw new Error(`Failed to fetch psl.bin (${pslRes.status})`);
    const [wasmBuf, pslBuf] = await Promise.all([wasmRes.arrayBuffer(), pslRes.arrayBuffer()]);
    return {
      wasmBytes: wasmBuf,
      pslBytes: new Uint8Array(pslBuf),
    };
  };
}

/**
 * Background-only manager for the Blood WebAssembly index.
 *
 * - Built lazily on first query (zero cost on unlock or lock).
 * - Deduplicates concurrent cold builds per (sessionGen, syncKey).
 * - Lives strictly in memory; never written to any browser storage.
 * - Guarded by session generation, lock-wipe generation, and sync generation so
 *   a late build can never resurrect an index after a lock/sign-out/reset, and
 *   a sync landing mid-build is reported as `stale` (retryable while unlocked)
 *   rather than `failed`.
 * - On any load error or WASM trap, drops the instance and returns empty matches
 *   with `coreAvailable: false, reason: 'failed'` (never falls back to a second matcher).
 */
export class BackgroundCoreIndex {
  private readonly loadAssets: CoreAssetLoader;
  private engine: CoreEngine | null = null;
  private idTable: string[] = [];
  private builtSessionGen = -1;
  private builtSyncKey = '';
  private lockWipeGen = 0;
  private clearingCount = 0;
  private clearFailed = false;
  private syncGen = 0;
  private inFlightBuild: InFlightBuild | null = null;

  constructor(loadAssets: CoreAssetLoader) {
    this.loadAssets = loadAssets;
  }

  private dropEngine(): void {
    this.builtSessionGen = -1;
    this.builtSyncKey = '';
    this.idTable = [];
    this.inFlightBuild = null;
    const eng = this.engine;
    this.engine = null;
    if (eng) {
      try {
        eng.wipe();
      } catch {
        // Never delay or break lock.
      }
    }
  }

  /**
   * Synchronously overwrites WASM linear memory with zeros and drops the instance.
   * Called on lock, sign-out, account switch, reset, or WASM trap.
   * Never throws: a core failure can never stop or delay a lock.
   */
  wipeAndInvalidate(): void {
    this.lockWipeGen++;
    this.dropEngine();
  }

  /**
   * Marks the current index stale after a vault sync and wipes it so the
   * next query (or retry) builds a fresh replacement index as a whole.
   */
  invalidateIndex(): void {
    this.syncGen++;
    this.dropEngine();
  }

  /**
   * Synchronously marks a session clear in progress and wipes the core before any async storage call.
   * Pairs with endSessionClear() in a finally block so the counter can never get stuck.
   */
  beginSessionClear(): void {
    this.clearingCount++;
    this.wipeAndInvalidate();
  }

  /**
   * Re-wipes after the session key clear attempt finishes (including on error),
   * records clear failure persistently until the next successful unlock/sign-in,
   * and lowers the in-flight counter.
   */
  endSessionClear(cleared: boolean): void {
    this.wipeAndInvalidate();
    if (!cleared) {
      this.clearFailed = true;
    }
    if (this.clearingCount > 0) {
      this.clearingCount--;
    }
  }

  /** Clears a sticky failed-clear refusal only after a successful unlock or sign-in wrote a fresh session. */
  markSessionUnlocked(): void {
    this.clearFailed = false;
  }

  /** True while any clearSessionRaw() is running or after a clear failed to confirm key removal. */
  isClearBlocked(): boolean {
    return this.clearingCount > 0 || this.clearFailed;
  }

  /** Current lock-wipe generation counter (captured inside enqueueWrite before reading session). */
  getLockWipeGen(): number {
    return this.lockWipeGen;
  }

  /** True if the in-memory index is alive and built for this exact session & sync snapshot. */
  isCurrentFor(sessionGen: number, syncKey: string): boolean {
    return (
      this.engine !== null &&
      this.engine.isAlive() &&
      this.engine.hasIndex() &&
      this.builtSessionGen === sessionGen &&
      this.builtSyncKey === syncKey
    );
  }

  /** Undefined without a live index, null when only the exact host counts as the same site. */
  registrableDomain(host: string): string | null | undefined {
    return this.engine?.isAlive() ? this.engine.registrableDomain(host) : undefined;
  }

  /** Exposed strictly for tests to verify lazy build & wipe behavior. */
  hasActiveInstance(): boolean {
    return this.engine !== null && this.engine.isAlive();
  }

  /** Exposed strictly for tests to inspect raw WASM linear memory before/after wipe. */
  getEngineForTest(): CoreEngine | null {
    return this.engine;
  }

  private startBuild(params: {
    sessionGen: number;
    expectedLockWipeGen: number;
    syncKey: string;
    loadCiphers: () => Promise<RawCipher[] | null>;
    getSharedLogins?: () => Promise<SharedLogins | 'stale' | null>;
    userKey: UnwrappedUserKey;
    isSessionValid: () => boolean;
  }): Promise<BuildStatus> {
    const startLockWipeGen = params.expectedLockWipeGen;
    const startSyncGen = this.syncGen;

    const checkValid = (): 'ok' | 'locked' | 'stale' => {
      if (this.isClearBlocked() || !params.isSessionValid() || this.lockWipeGen !== startLockWipeGen) {
        return 'locked';
      }
      if (this.syncGen !== startSyncGen) return 'stale';
      return 'ok';
    };

    let entry!: InFlightBuild;
    const promise = (async (): Promise<BuildStatus> => {
      let freshEngine: CoreEngine | null = null;
      try {
        const [assets, ciphers] = await Promise.all([
          this.loadAssets(),
          params.loadCiphers(),
        ]);
        const v1 = checkValid();
        if (v1 !== 'ok') return v1;
        if (!ciphers) return 'stale';

        const personalCiphers = ciphers.filter((c) => c && typeof c === 'object' && !isSharedCipher(c));
        const sharedCiphers = ciphers.filter((c) => c && typeof c === 'object' && isSharedCipher(c));
        const personalItems = await decryptVaultForCore(
          personalCiphers,
          params.userKey,
          params.userKey.version,
        );
        const v2a = checkValid();
        if (v2a !== 'ok') return v2a;

        let sharedItems: VaultCoreItem[] = [];
        if (sharedCiphers.length > 0) {
          const shared = params.getSharedLogins ? await params.getSharedLogins() : null;
          const v2b = checkValid();
          if (v2b !== 'ok') return v2b;
          if (shared === 'stale') return 'stale';
          if (shared) {
            try {
              const rawById = new Map<string, RawCipher>();
              for (const c of sharedCiphers) {
                if (c?.id) rawById.set(c.id, c);
              }
              const listed = await shared.listForCore(sharedCiphers);
              sharedItems = listed.filter((row) => {
                if (!row.failed) return true;
                const raw = rawById.get(row.id);
                const orgInfo = raw ? shared.organisationFor(raw) : null;
                return orgInfo !== null && orgInfo.problem === null;
              });
            } catch (err) {
              const v = checkValid();
              if (v !== 'ok') return v;
              if (err instanceof SharedLoginError && err.problem === 'closed') return 'stale';
              sharedItems = [];
            }
          } else {
            sharedItems = [];
          }
        }
        const coreItems = [...personalItems, ...sharedItems];
        const v2 = checkValid();
        if (v2 !== 'ok') return v2;

        freshEngine = await CoreEngine.create(assets.wasmBytes, assets.pslBytes);
        const v3 = checkValid();
        if (v3 !== 'ok') {
          freshEngine.wipe();
          return v3;
        }

        // Assign deterministic numeric IDs in UUID order so Blood tie-breaking by numericId
        // matches lexicographical UUID order, and Blood only ever sees numeric IDs.
        coreItems.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
        const idTable = new Array<string>(coreItems.length);
        const inputs: CoreItemInput[] = new Array(coreItems.length);
        for (let i = 0; i < coreItems.length; i++) {
          const item = coreItems[i]!;
          idTable[i] = item.id;
          inputs[i] = {
            numericId: i,
            name: item.name,
            username: item.username,
            noSiteMatch: item.failed,
            uris: item.uris.map((u) => ({
              parsed: parseSavedUri(u.uri),
              matchType: normalizeMatchType(u.match),
            })),
          };
        }

        const built = freshEngine.buildIndex(inputs);
        const v4 = checkValid();
        if (v4 !== 'ok') {
          freshEngine.wipe();
          return v4;
        }
        if (!built) {
          freshEngine.wipe();
          return 'failed';
        }

        // Replace whole index atomically (wiping any previous instance)
        const prev = this.engine;
        this.engine = freshEngine;
        this.idTable = idTable;
        this.builtSessionGen = params.sessionGen;
        this.builtSyncKey = params.syncKey;
        freshEngine = null;
        if (prev && prev !== this.engine) {
          try {
            prev.wipe();
          } catch {}
        }
        return 'ready';
      } catch {
        if (freshEngine) {
          try {
            freshEngine.wipe();
          } catch {}
        }
        const v = checkValid();
        return v === 'ok' ? 'failed' : v;
      } finally {
        if (this.inFlightBuild === entry) {
          this.inFlightBuild = null;
        }
      }
    })();

    entry = {
      sessionGen: params.sessionGen,
      syncKey: params.syncKey,
      lockWipeGen: startLockWipeGen,
      syncGen: startSyncGen,
      promise,
    };

    this.inFlightBuild = entry;
    return promise;
  }

  async query(params: {
    sessionGen: number;
    expectedLockWipeGen: number;
    syncKey: string;
    loadCiphers: () => Promise<RawCipher[] | null>;
    getSharedLogins?: () => Promise<SharedLogins | 'stale' | null>;
    userKey: UnwrappedUserKey;
    isSessionValid: () => boolean;
    pageUrl: string | null;
    searchQuery: string;
    options?: CoreQueryOptions;
  }): Promise<CoreQueryOutput> {
    const startLockWipeGen = params.expectedLockWipeGen;
    const startSyncGen = this.syncGen;

    const checkValid = (): 'ok' | 'locked' | 'stale' => {
      if (this.isClearBlocked() || !params.isSessionValid() || this.lockWipeGen !== startLockWipeGen) {
        return 'locked';
      }
      if (this.syncGen !== startSyncGen) return 'stale';
      return 'ok';
    };

    const vStart = checkValid();
    if (vStart !== 'ok') {
      return { coreAvailable: false, reason: vStart, totalMatched: 0, matches: [] };
    }

    if (!this.isCurrentFor(params.sessionGen, params.syncKey)) {
      let buildPromise: Promise<BuildStatus>;
      if (
        this.inFlightBuild &&
        this.inFlightBuild.sessionGen === params.sessionGen &&
        this.inFlightBuild.syncKey === params.syncKey &&
        this.inFlightBuild.lockWipeGen === startLockWipeGen &&
        this.inFlightBuild.syncGen === startSyncGen
      ) {
        buildPromise = this.inFlightBuild.promise;
      } else {
        buildPromise = this.startBuild({
          sessionGen: params.sessionGen,
          expectedLockWipeGen: startLockWipeGen,
          syncKey: params.syncKey,
          loadCiphers: params.loadCiphers,
          getSharedLogins: params.getSharedLogins,
          userKey: params.userKey,
          isSessionValid: params.isSessionValid,
        });
      }

      const status = await buildPromise;
      if (status !== 'ready') {
        return { coreAvailable: false, reason: status, totalMatched: 0, matches: [] };
      }
    }

    const vBefore = checkValid();
    if (vBefore !== 'ok') {
      return { coreAvailable: false, reason: vBefore, totalMatched: 0, matches: [] };
    }

    const eng = this.engine;
    if (!eng || !eng.isAlive()) {
      return { coreAvailable: false, reason: 'failed', totalMatched: 0, matches: [] };
    }

    const res = eng.query(params.pageUrl, params.searchQuery, params.options);
    if (!res) {
      if (!eng.isAlive()) {
        // Drop and wipe the trapped instance without bumping lockWipeGen so a trap
        // is reported as 'failed' rather than 'locked'.
        this.dropEngine();
      }
      const vTrap = checkValid();
      return {
        coreAvailable: false,
        reason: vTrap === 'ok' ? 'failed' : vTrap,
        totalMatched: 0,
        matches: [],
      };
    }

    const vAfter = checkValid();
    if (vAfter !== 'ok') {
      return { coreAvailable: false, reason: vAfter, totalMatched: 0, matches: [] };
    }

    const matches: CoreMatchEntry[] = [];
    for (const row of res.rows) {
      const id = this.idTable[row.numericId];
      if (id !== undefined) {
        matches.push({
          id,
          siteStrength: row.siteStrength,
          httpDowngrade: row.httpDowngrade,
          unsupportedRegex: row.unsupportedRegex,
          searchScore: row.searchScore,
        });
      }
    }

    return {
      coreAvailable: true,
      totalMatched: res.totalMatched,
      matches,
    };
  }
}
