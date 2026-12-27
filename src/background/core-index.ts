import { CoreEngine, type CoreQueryOptions } from '../core/engine.js';
import {
  normalizeMatchType,
  parseSavedUri,
  type MatchStrength,
} from '../core/url-parts.js';
import type { CoreItemInput } from '../core/wire.js';
import {
  decryptVaultForCore,
  type RawCipher,
  type UnwrappedUserKey,
} from '../crypto/vault.js';
import type { WebExtApi } from '../platform/ext.js';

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
  totalMatched: number;
  matches: CoreMatchEntry[];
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
 * - Lives strictly in memory; never written to any browser storage.
 * - Guarded by session generation + wipe generation so a late build can never
 *   resurrect an index after a lock, sign-out, account switch, or reset.
 * - On any load error or WASM trap, drops the instance and returns empty matches
 *   with `coreAvailable: false` (never falls back to a second matcher).
 */
export class BackgroundCoreIndex {
  private readonly loadAssets: CoreAssetLoader;
  private engine: CoreEngine | null = null;
  private idTable: string[] = [];
  private builtSessionGen = -1;
  private builtSyncedAt = -1;
  private wipeGen = 0;

  constructor(loadAssets: CoreAssetLoader) {
    this.loadAssets = loadAssets;
  }

  /**
   * Synchronously overwrites WASM linear memory with zeros and drops the instance.
   * Never throws: a core failure can never stop or delay a lock.
   */
  wipeAndInvalidate(): void {
    this.wipeGen++;
    this.builtSessionGen = -1;
    this.builtSyncedAt = -1;
    this.idTable = [];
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
   * Marks the current index stale (e.g. after a vault sync) and wipes it so the
   * next query builds a fresh replacement index as a whole.
   */
  invalidateIndex(): void {
    this.wipeAndInvalidate();
  }

  /** Exposed strictly for tests to verify lazy build & wipe behavior. */
  hasActiveInstance(): boolean {
    return this.engine !== null && this.engine.isAlive();
  }

  /** Exposed strictly for tests to inspect raw WASM linear memory before/after wipe. */
  getEngineForTest(): CoreEngine | null {
    return this.engine;
  }

  async query(params: {
    sessionGen: number;
    syncedAt: number;
    ciphers: RawCipher[];
    userKey: UnwrappedUserKey;
    isStillValid: () => boolean;
    pageUrl: string | null;
    searchQuery: string;
    options?: CoreQueryOptions;
  }): Promise<CoreQueryOutput> {
    const startWipeGen = this.wipeGen;
    const stillValid = () => this.wipeGen === startWipeGen && params.isStillValid();

    // Reuse existing index if alive and built for this exact session & sync snapshot
    let eng = this.engine;
    const needsRebuild =
      !eng ||
      !eng.isAlive() ||
      !eng.hasIndex() ||
      this.builtSessionGen !== params.sessionGen ||
      this.builtSyncedAt !== params.syncedAt;

    if (needsRebuild) {
      let freshEngine: CoreEngine | null = null;
      try {
        const [assets, coreItems] = await Promise.all([
          this.loadAssets(),
          decryptVaultForCore(params.ciphers, params.userKey),
        ]);
        if (!stillValid()) {
          return { coreAvailable: false, totalMatched: 0, matches: [] };
        }

        freshEngine = await CoreEngine.create(assets.wasmBytes, assets.pslBytes);
        if (!stillValid()) {
          freshEngine.wipe();
          return { coreAvailable: false, totalMatched: 0, matches: [] };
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
        if (!built || !stillValid()) {
          freshEngine.wipe();
          return { coreAvailable: false, totalMatched: 0, matches: [] };
        }

        // Replace whole index atomically (wiping any previous instance)
        const prev = this.engine;
        this.engine = freshEngine;
        this.idTable = idTable;
        this.builtSessionGen = params.sessionGen;
        this.builtSyncedAt = params.syncedAt;
        freshEngine = null;
        if (prev && prev !== this.engine) {
          try {
            prev.wipe();
          } catch {}
        }
        eng = this.engine;
      } catch {
        if (freshEngine) {
          try {
            freshEngine.wipe();
          } catch {}
        }
        return { coreAvailable: false, totalMatched: 0, matches: [] };
      }
    }

    if (!eng || !eng.isAlive() || !stillValid()) {
      return { coreAvailable: false, totalMatched: 0, matches: [] };
    }

    const res = eng.query(params.pageUrl, params.searchQuery, params.options);
    if (!res) {
      // Trap or error: drop instance, no fallback matcher
      if (!eng.isAlive()) {
        this.wipeAndInvalidate();
      }
      return { coreAvailable: false, totalMatched: 0, matches: [] };
    }

    if (!stillValid()) {
      return { coreAvailable: false, totalMatched: 0, matches: [] };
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
