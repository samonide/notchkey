import { parsePageUrl, type ParsedUrlParts } from './url-parts.js';
import {
  decodeResultsBuffer,
  encodeItemsBuffer,
  encodeNormalizedUtf8,
  encodePageBuffer,
  MAX_QUERY_BYTES,
  QUERY_FLAG_PAGE_FIRST,
  QUERY_FLAG_PAGE_ONLY,
  type CoreItemInput,
  type CoreQueryResult,
} from './wire.js';

interface CoreExports {
  memory: WebAssembly.Memory;
  blood_alloc(size: number, align: number): number;
  blood_free(ptr: number, size: number): void;
  nk_version(): number;
  nk_psl_validate(pslPtr: number, pslLen: number): number;
  nk_psl_registrable_start(pslPtr: number, pslLen: number, hostPtr: number, hostLen: number): number;
  nk_index_size(itemsPtr: number, itemsLen: number): number;
  nk_index_build(
    pslPtr: number,
    pslLen: number,
    itemsPtr: number,
    itemsLen: number,
    outPtr: number,
    outLen: number,
  ): number;
  nk_query(
    pslPtr: number,
    pslLen: number,
    idxPtr: number,
    idxLen: number,
    pagePtr: number,
    pageLen: number,
    queryPtr: number,
    queryLen: number,
    flags: number,
    outPtr: number,
    outLen: number,
  ): number;
  nk_wipe(ptr: number, len: number): number;
}

export interface CoreQueryOptions {
  pageFirst?: boolean;
  pageOnly?: boolean;
  limit?: number;
}

/**
 * Isolated wrapper around the Blood WebAssembly core instance.
 *
 * Security invariants:
 * - Zero host imports.
 * - Index lives strictly in WASM linear memory, never in any browser storage.
 * - On wipe() or on any WASM trap, linear memory is overwritten with zeros and
 *   the instance reference is dropped immediately.
 * - Never falls back to a second matcher on failure.
 */
export class CoreEngine {
  private exports: CoreExports | null;
  private pslPtr = 0;
  private pslLen = 0;
  private idxPtr = 0;
  private idxLen = 0;
  private itemCount = 0;
  private trapped = false;

  private constructor(exports: CoreExports, pslBytes: Uint8Array) {
    this.exports = exports;
    const ptr = this.allocAndCopy(pslBytes);
    const rc = exports.nk_psl_validate(ptr, pslBytes.length) >>> 0;
    if (rc !== 0) {
      this.wipe();
      throw new Error(`Invalid PSL table (code ${rc})`);
    }
    this.pslPtr = ptr;
    this.pslLen = pslBytes.length;
  }

  static async create(wasmBytes: BufferSource, pslBytes: Uint8Array): Promise<CoreEngine> {
    const compiled = await WebAssembly.compile(wasmBytes);
    if (WebAssembly.Module.imports(compiled).length !== 0) {
      throw new Error('Refusing to instantiate WASM core with host imports');
    }
    const instance = await WebAssembly.instantiate(compiled, {});
    const exports = instance.exports as unknown as CoreExports;
    if (typeof exports.nk_version !== 'function' || (exports.nk_version() >>> 0) !== 1) {
      throw new Error('Unexpected WASM core version');
    }
    return new CoreEngine(exports, pslBytes);
  }

  isAlive(): boolean {
    return this.exports !== null && !this.trapped;
  }

  hasIndex(): boolean {
    return this.isAlive() && this.idxPtr !== 0 && this.idxLen >= 24;
  }

  /** Exposed strictly for memory-wipe tests to inspect raw WASM linear memory. */
  getMemoryBufferForTest(): Uint8Array | null {
    if (!this.exports) return null;
    return new Uint8Array(this.exports.memory.buffer);
  }

  private alloc(size: number): number {
    if (!this.exports) throw new Error('CoreEngine is closed');
    const allocSize = Math.max(1, size);
    const ptr = this.exports.blood_alloc(allocSize, 4) >>> 0;
    if (ptr === 0) throw new Error(`WASM blood_alloc(${allocSize}, 4) returned null`);
    return ptr;
  }

  private free(ptr: number, size: number): void {
    if (!this.exports || ptr === 0) return;
    this.exports.blood_free(ptr, Math.max(1, size));
  }

  private allocAndCopy(bytes: Uint8Array): number {
    const ptr = this.alloc(bytes.length);
    if (bytes.length > 0 && this.exports) {
      new Uint8Array(this.exports.memory.buffer, ptr, bytes.length).set(bytes);
    }
    return ptr;
  }

  private handleTrap(): void {
    this.trapped = true;
    this.wipe();
  }

  /**
   * Computes the registrable domain (eTLD+1) for a normalized ASCII host using the
   * bundled PSL inside Blood WASM, or null if exact-host-only / invalid.
   */
  registrableDomain(host: string): string | null {
    if (!this.exports || this.trapped) return null;
    const hostBytes = new TextEncoder().encode(host);
    let hostPtr = 0;
    try {
      hostPtr = this.allocAndCopy(hostBytes);
      const start =
        this.exports.nk_psl_registrable_start(
          this.pslPtr,
          this.pslLen,
          hostPtr,
          hostBytes.length,
        ) >>> 0;
      if (start === 0xffffffff || start >= hostBytes.length) return null;
      const end = host.endsWith('.') ? host.length - 1 : host.length;
      return host.slice(start, end).toLowerCase();
    } catch {
      this.handleTrap();
      return null;
    } finally {
      if (hostPtr !== 0) {
        try {
          this.exports?.nk_wipe(hostPtr, hostBytes.length);
          this.free(hostPtr, hostBytes.length);
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /**
   * Replaces the in-memory index as a whole.
   */
  buildIndex(items: CoreItemInput[]): boolean {
    if (!this.exports || this.trapped) return false;
    const itemsBuf = encodeItemsBuffer(items);
    let itemsPtr = 0;
    let newIdxPtr = 0;
    let newIdxLen = 0;
    try {
      itemsPtr = this.allocAndCopy(itemsBuf);
      const needed = this.exports.nk_index_size(itemsPtr, itemsBuf.length) >>> 0;
      if (needed === 0) return false;

      newIdxPtr = this.alloc(needed);
      newIdxLen = needed;
      const written =
        this.exports.nk_index_build(
          this.pslPtr,
          this.pslLen,
          itemsPtr,
          itemsBuf.length,
          newIdxPtr,
          needed,
        ) >>> 0;
      if (written === 0) {
        this.exports.nk_wipe(newIdxPtr, needed);
        this.free(newIdxPtr, needed);
        return false;
      }

      // Swap index atomically and wipe/free previous index
      const oldPtr = this.idxPtr;
      const oldLen = this.idxLen;
      this.idxPtr = newIdxPtr;
      this.idxLen = written;
      this.itemCount = items.length;
      newIdxPtr = 0;

      if (oldPtr !== 0) {
        this.exports.nk_wipe(oldPtr, oldLen);
        this.free(oldPtr, oldLen);
      }
      return true;
    } catch {
      this.handleTrap();
      return false;
    } finally {
      if (itemsPtr !== 0 && this.exports) {
        try {
          this.exports.nk_wipe(itemsPtr, itemsBuf.length);
          this.free(itemsPtr, itemsBuf.length);
        } catch {
          this.handleTrap();
        }
      }
      if (newIdxPtr !== 0 && this.exports) {
        try {
          this.exports.nk_wipe(newIdxPtr, newIdxLen);
          this.free(newIdxPtr, newIdxLen);
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /**
   * Queries the built index for a page URL and/or search query.
   */
  query(
    pageUrl: string | ParsedUrlParts | null,
    searchQuery = '',
    opts: CoreQueryOptions = {},
  ): CoreQueryResult | null {
    if (!this.exports || this.trapped || !this.hasIndex()) return null;

    const parsedPage = typeof pageUrl === 'string' ? parsePageUrl(pageUrl) : pageUrl;
    const pageBuf = encodePageBuffer(parsedPage);
    const queryBuf = encodeNormalizedUtf8(searchQuery, MAX_QUERY_BYTES);

    const flags =
      (opts.pageFirst ? QUERY_FLAG_PAGE_FIRST : 0) |
      (opts.pageOnly ? QUERY_FLAG_PAGE_ONLY : 0);
    const limit = Math.max(0, Math.min(opts.limit ?? this.itemCount, Math.max(this.itemCount, 1)));
    const outBytes = 8 + limit * 12;

    let pagePtr = 0;
    let queryPtr = 0;
    let outPtr = 0;
    try {
      pagePtr = this.allocAndCopy(pageBuf);
      queryPtr = this.allocAndCopy(queryBuf);
      outPtr = this.alloc(outBytes);

      const rc =
        this.exports.nk_query(
          this.pslPtr,
          this.pslLen,
          this.idxPtr,
          this.idxLen,
          pagePtr,
          pageBuf.length,
          queryPtr,
          queryBuf.length,
          flags,
          outPtr,
          outBytes,
        ) >>> 0;
      if (rc !== 0) return null;

      const copy = new Uint8Array(outBytes);
      copy.set(new Uint8Array(this.exports.memory.buffer, outPtr, outBytes));
      return decodeResultsBuffer(copy);
    } catch {
      this.handleTrap();
      return null;
    } finally {
      if (this.exports) {
        try {
          if (pagePtr !== 0) {
            this.exports.nk_wipe(pagePtr, pageBuf.length);
            this.free(pagePtr, pageBuf.length);
          }
          if (queryPtr !== 0) {
            this.exports.nk_wipe(queryPtr, queryBuf.length);
            this.free(queryPtr, queryBuf.length);
          }
          if (outPtr !== 0) {
            this.exports.nk_wipe(outPtr, outBytes);
            this.free(outPtr, outBytes);
          }
        } catch {
          this.handleTrap();
        }
      }
    }
  }

  /**
   * Raw boundary call helpers for security/fuzz tests.
   */
  rawIndexSize(buf: Uint8Array): number {
    if (!this.exports || this.trapped) return 0;
    let ptr = 0;
    try {
      ptr = this.allocAndCopy(buf);
      return this.exports.nk_index_size(ptr, buf.length) >>> 0;
    } finally {
      if (ptr !== 0) this.free(ptr, buf.length);
    }
  }

  rawIndexBuild(pslBuf: Uint8Array, itemsBuf: Uint8Array, outLen: number): number {
    if (!this.exports || this.trapped) return 0;
    let pPtr = 0;
    let iPtr = 0;
    let oPtr = 0;
    try {
      pPtr = this.allocAndCopy(pslBuf);
      iPtr = this.allocAndCopy(itemsBuf);
      oPtr = this.alloc(outLen);
      return (
        this.exports.nk_index_build(pPtr, pslBuf.length, iPtr, itemsBuf.length, oPtr, outLen) >>> 0
      );
    } finally {
      if (pPtr !== 0) this.free(pPtr, pslBuf.length);
      if (iPtr !== 0) this.free(iPtr, itemsBuf.length);
      if (oPtr !== 0) this.free(oPtr, outLen);
    }
  }

  rawQuery(
    pslBuf: Uint8Array,
    idxBuf: Uint8Array,
    pageBuf: Uint8Array,
    queryBuf: Uint8Array,
    flags: number,
    outLen: number,
  ): number {
    if (!this.exports || this.trapped) return 99;
    let pPtr = 0;
    let xPtr = 0;
    let gPtr = 0;
    let qPtr = 0;
    let oPtr = 0;
    try {
      pPtr = this.allocAndCopy(pslBuf);
      xPtr = this.allocAndCopy(idxBuf);
      gPtr = this.allocAndCopy(pageBuf);
      qPtr = this.allocAndCopy(queryBuf);
      oPtr = this.alloc(outLen);
      return (
        this.exports.nk_query(
          pPtr,
          pslBuf.length,
          xPtr,
          idxBuf.length,
          gPtr,
          pageBuf.length,
          qPtr,
          queryBuf.length,
          flags,
          oPtr,
          outLen,
        ) >>> 0
      );
    } finally {
      if (pPtr !== 0) this.free(pPtr, pslBuf.length);
      if (xPtr !== 0) this.free(xPtr, idxBuf.length);
      if (gPtr !== 0) this.free(gPtr, pageBuf.length);
      if (qPtr !== 0) this.free(qPtr, queryBuf.length);
      if (oPtr !== 0) this.free(oPtr, outLen);
    }
  }

  /**
   * Overwrites the entire WASM linear memory with zeros and drops the instance.
   * Never throws: a core failure must never stop or delay a lock.
   */
  wipe(): void {
    const exp = this.exports;
    this.exports = null;
    this.pslPtr = 0;
    this.pslLen = 0;
    this.idxPtr = 0;
    this.idxLen = 0;
    this.itemCount = 0;
    if (!exp) return;
    try {
      new Uint8Array(exp.memory.buffer).fill(0);
    } catch {
      // Best-effort wipe; never delay or fail lock.
    }
  }
}
