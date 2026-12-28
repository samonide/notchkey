import {
  GeneratorEngine,
  GeneratorError,
  type GeneratorErrorCode,
  type GeneratorOptions,
  type RandomBytesProvider,
} from '../core/generator.js';
import type { WebExtApi } from '../platform/ext.js';

export interface GeneratorAssets {
  wasmBytes: BufferSource;
  wordlistBytes: Uint8Array;
}

export type GeneratorAssetLoader = () => Promise<GeneratorAssets>;

export type GeneratorResult =
  | { ok: true; value: string }
  | { ok: false; reason: GeneratorErrorCode; error: string };

export function createGeneratorAssetLoader(ext: WebExtApi): GeneratorAssetLoader {
  return async () => {
    const [wasmRes, wlRes] = await Promise.all([
      fetch(ext.runtime.getURL('notchkey_core.wasm')),
      fetch(ext.runtime.getURL('wordlist.bin')),
    ]);
    if (!wasmRes.ok) throw new Error(`Failed to fetch notchkey_core.wasm (${wasmRes.status})`);
    if (!wlRes.ok) throw new Error(`Failed to fetch wordlist.bin (${wlRes.status})`);
    const [wasmBuf, wlBuf] = await Promise.all([wasmRes.arrayBuffer(), wlRes.arrayBuffer()]);
    return {
      wasmBytes: wasmBuf,
      wordlistBytes: new Uint8Array(wlBuf),
    };
  };
}

/**
 * Background-only manager for the isolated Blood generator instance.
 *
 * - Owns its own GeneratorEngine WASM instance, completely separate from the
 *   search/matching BackgroundCoreIndex.
 * - A vault lock never touches or interrupts this instance, and a trap here
 *   never touches the search index.
 * - Serializes concurrent requests so cold initialization happens once and
 *   requests never interleave inside the same WASM linear memory.
 * - On any trap, drops and wipes the trapped instance and creates a fresh one
 *   on the next request.
 */
export class BackgroundGenerator {
  private readonly loadAssets: GeneratorAssetLoader;
  private readonly getRandomValues?: RandomBytesProvider;
  private engine: GeneratorEngine | null = null;
  private queue: Promise<void> = Promise.resolve();

  constructor(loadAssets: GeneratorAssetLoader, getRandomValues?: RandomBytesProvider) {
    this.loadAssets = loadAssets;
    this.getRandomValues = getRandomValues;
  }

  private async ensureEngine(): Promise<GeneratorEngine> {
    if (this.engine && this.engine.isAlive()) {
      return this.engine;
    }
    this.dropEngine();
    const assets = await this.loadAssets();
    const fresh = await GeneratorEngine.create(assets.wasmBytes, assets.wordlistBytes);
    this.engine = fresh;
    return fresh;
  }

  private dropEngine(): void {
    const eng = this.engine;
    this.engine = null;
    if (eng) {
      try {
        eng.wipe();
      } catch {
        // Best-effort wipe.
      }
    }
  }

  hasActiveInstance(): boolean {
    return this.engine !== null && this.engine.isAlive();
  }

  /** Exposed strictly for trap and wipe tests. */
  getEngineForTest(): GeneratorEngine | null {
    return this.engine;
  }

  async generate(opts: GeneratorOptions): Promise<GeneratorResult> {
    const run = async (): Promise<GeneratorResult> => {
      try {
        const eng = await this.ensureEngine();
        const value = eng.generate(opts, this.getRandomValues);
        return { ok: true, value };
      } catch (err) {
        if (this.engine && !this.engine.isAlive()) {
          this.dropEngine();
        }
        if (err instanceof GeneratorError) {
          return { ok: false, reason: err.code, error: err.message };
        }
        return { ok: false, reason: 'core_failed', error: 'Generator failed' };
      }
    };

    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  wipe(): void {
    this.dropEngine();
  }
}
