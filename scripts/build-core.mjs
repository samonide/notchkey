import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const ROOT = path.resolve(import.meta.dirname, '..');
export const CORE_DIR = path.join(ROOT, 'core');
export const DEFAULT_WASM_OUT = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');

export function loadToolchain() {
  return JSON.parse(fs.readFileSync(path.join(CORE_DIR, 'toolchain.json'), 'utf8'));
}

function readUleb128(buf, state) {
  let result = 0;
  let shift = 0;
  while (state.pos < buf.length) {
    const byte = buf[state.pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return result >>> 0;
    shift += 7;
    if (shift > 35) throw new Error('Invalid LEB128 in WebAssembly binary');
  }
  throw new Error('Unexpected EOF reading LEB128');
}

function encodeUleb128(value) {
  const out = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return Buffer.from(out);
}

/**
 * Parses the WebAssembly memory section (id 5) and returns its limits.
 */
export function inspectWasmMemory(buf) {
  if (buf.length < 8 || buf.subarray(0, 4).toString('binary') !== '\0asm') {
    throw new Error('Not a valid WebAssembly binary');
  }
  const state = { pos: 8 };
  const memories = [];
  while (state.pos < buf.length) {
    const id = buf[state.pos++];
    const payloadLen = readUleb128(buf, state);
    const payloadEnd = state.pos + payloadLen;
    if (id === 5) {
      const count = readUleb128(buf, state);
      for (let i = 0; i < count; i++) {
        const flags = readUleb128(buf, state);
        const initial = readUleb128(buf, state);
        const maximum = (flags & 1) !== 0 ? readUleb128(buf, state) : null;
        memories.push({ flags, initial, maximum });
      }
    }
    state.pos = payloadEnd;
  }
  return memories;
}

/**
 * Ensures the WebAssembly binary's memory section declares a maximum page count.
 * Deterministic and lossless: rewrites only section 5 if no maximum is set.
 */
export function enforceMemoryMax(buf, maxPages) {
  if (buf.length < 8 || buf.subarray(0, 4).toString('binary') !== '\0asm') {
    throw new Error('Not a valid WebAssembly binary');
  }
  const state = { pos: 8 };
  const chunks = [buf.subarray(0, 8)];
  let sawMemory = false;

  while (state.pos < buf.length) {
    const sectionStart = state.pos;
    const id = buf[state.pos++];
    const payloadLen = readUleb128(buf, state);
    const payloadStart = state.pos;
    const payloadEnd = payloadStart + payloadLen;

    if (id === 5) {
      sawMemory = true;
      const mState = { pos: payloadStart };
      const count = readUleb128(buf, mState);
      if (count !== 1) {
        throw new Error(`Expected exactly 1 WASM memory, got ${count}`);
      }
      const flags = readUleb128(buf, mState);
      const initial = readUleb128(buf, mState);
      const existingMax = (flags & 1) !== 0 ? readUleb128(buf, mState) : null;
      if (initial > maxPages) {
        throw new Error(`WASM initial memory (${initial} pages) exceeds max (${maxPages} pages)`);
      }
      const finalMax = existingMax === null ? maxPages : Math.min(existingMax, maxPages);
      const newFlags = flags | 1;
      const newPayload = Buffer.concat([
        encodeUleb128(1),
        encodeUleb128(newFlags),
        encodeUleb128(initial),
        encodeUleb128(finalMax),
      ]);
      chunks.push(Buffer.from([5]), encodeUleb128(newPayload.length), newPayload);
    } else {
      chunks.push(buf.subarray(sectionStart, payloadEnd));
    }
    state.pos = payloadEnd;
  }

  if (!sawMemory) {
    throw new Error('WASM binary has no memory section');
  }
  return Buffer.concat(chunks);
}

export function validateWasmBinary(buf, toolchain = loadToolchain()) {
  const mod = new WebAssembly.Module(buf);

  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`WASM must have 0 imports, found: ${JSON.stringify(imports)}`);
  }

  const actualExports = WebAssembly.Module.exports(mod)
    .map((e) => e.name)
    .sort();
  const expectedExports = [...toolchain.wasm.exports].sort();
  if (
    actualExports.length !== expectedExports.length ||
    actualExports.some((name, i) => name !== expectedExports[i])
  ) {
    throw new Error(
      `WASM exports mismatch.\nExpected: ${expectedExports.join(', ')}\nActual:   ${actualExports.join(', ')}`,
    );
  }

  if (buf.length > toolchain.wasm.maxBytes) {
    throw new Error(
      `WASM size ${buf.length} bytes exceeds limit of ${toolchain.wasm.maxBytes} bytes`,
    );
  }

  const memories = inspectWasmMemory(buf);
  if (memories.length !== 1) {
    throw new Error(`Expected 1 WASM memory, found ${memories.length}`);
  }
  const mem = memories[0];
  if (mem.maximum === null || mem.maximum > toolchain.wasm.maxMemoryPages) {
    throw new Error(
      `WASM memory maximum invalid: ${JSON.stringify(mem)} (limit ${toolchain.wasm.maxMemoryPages} pages)`,
    );
  }

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  return {
    bytes: buf.length,
    sha256,
    exports: actualExports,
    memory: mem,
  };
}

export function findBloodBinary(toolchain = loadToolchain()) {
  const bin = process.env.BLOOD_BIN || 'blood';
  const check = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 15_000 });
  if (check.error || check.status !== 0) {
    const b = toolchain.blood;
    throw new Error(
      [
        `Blood ${b.version} is required to build the WebAssembly core, but "${bin}" was not found.`,
        `Download: ${b.url}`,
        `Expected sha256: ${b.sha256}`,
        `Unpack it onto your PATH (or set BLOOD_BIN=/path/to/blood) and re-run npm run build.`,
      ].join('\n'),
    );
  }
  const verLine = `${check.stdout || ''} ${check.stderr || ''}`.trim();
  if (!verLine.includes(toolchain.blood.version)) {
    throw new Error(
      `Expected Blood ${toolchain.blood.version}, but "${bin} --version" reported: ${verLine}`,
    );
  }
  return bin;
}

export function buildCore({ srcDir = CORE_DIR, outPath = DEFAULT_WASM_OUT } = {}) {
  const toolchain = loadToolchain();
  const bloodBin = findBloodBinary(toolchain);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  const res = spawnSync(
    bloodBin,
    [
      'build',
      'notchkey.core.root',
      '--release',
      '--cdylib',
      '--target',
      'wasm32-unknown-unknown',
      '-o',
      outPath,
    ],
    {
      cwd: srcDir,
      encoding: 'utf8',
      timeout: 120_000,
    },
  );

  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `blood build failed (exit ${res.status}):\n${res.stdout || ''}\n${res.stderr || ''}`,
    );
  }

  const raw = fs.readFileSync(outPath);
  const patched = enforceMemoryMax(raw, toolchain.wasm.maxMemoryPages);
  fs.writeFileSync(outPath, patched);

  return validateWasmBinary(patched, toolchain);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const info = buildCore();
    console.log(
      `Built notchkey_core.wasm: ${info.bytes} bytes, memory ${info.memory.initial}..${info.memory.maximum} pages, sha256 ${info.sha256}`,
    );
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
