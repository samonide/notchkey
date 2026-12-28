import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildCore, CORE_DIR, loadToolchain } from './build-core.mjs';
import { buildPslBinary } from './build-psl.mjs';
import { buildWordlistBinary } from './build-wordlist.mjs';

function copyBloodSources(destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const name of fs.readdirSync(CORE_DIR)) {
    if (name.endsWith('.blood')) {
      fs.copyFileSync(path.join(CORE_DIR, name), path.join(destDir, name));
    }
  }
}

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-core-repro-'));
try {
  const dirA = path.join(tmpBase, 'build-a');
  const dirB = path.join(tmpBase, 'build-b');
  copyBloodSources(dirA);
  copyBloodSources(dirB);

  const outA = path.join(tmpBase, 'out-a', 'notchkey_core.wasm');
  const outB = path.join(tmpBase, 'out-b', 'notchkey_core.wasm');

  const infoA = buildCore({ srcDir: dirA, outPath: outA });
  const infoB = buildCore({ srcDir: dirB, outPath: outB });

  const bufA = fs.readFileSync(outA);
  const bufB = fs.readFileSync(outB);

  if (Buffer.compare(bufA, bufB) !== 0) {
    console.error(`Reproducibility check FAILED!`);
    console.error(`Build A: ${infoA.bytes} bytes, sha256 ${infoA.sha256}`);
    console.error(`Build B: ${infoB.bytes} bytes, sha256 ${infoB.sha256}`);
    process.exit(1);
  }

  const tc = loadToolchain();
  const pslOutA = path.join(tmpBase, 'out-a', 'psl.bin');
  const pslOutB = path.join(tmpBase, 'out-b', 'psl.bin');
  const pslA = buildPslBinary({ outPath: pslOutA });
  const pslB = buildPslBinary({ outPath: pslOutB });
  if (Buffer.compare(fs.readFileSync(pslOutA), fs.readFileSync(pslOutB)) !== 0) {
    console.error('PSL binary build is not reproducible!');
    process.exit(1);
  }
  const wlOutA = path.join(tmpBase, 'out-a', 'wordlist.bin');
  const wlOutB = path.join(tmpBase, 'out-b', 'wordlist.bin');
  const wlA = buildWordlistBinary({ outPath: wlOutA });
  const wlB = buildWordlistBinary({ outPath: wlOutB });
  if (Buffer.compare(fs.readFileSync(wlOutA), fs.readFileSync(wlOutB)) !== 0) {
    console.error('Wordlist binary build is not reproducible!');
    process.exit(1);
  }
  console.log(
    `[ok] Reproducible Blood ${tc.blood.version} WASM build verified: ${infoA.bytes} bytes (limit ${tc.wasm.maxBytes}), 0 imports, ${infoA.exports.length} exact exports, memory ${infoA.memory.initial}..${infoA.memory.maximum} pages, sha256 ${infoA.sha256}`,
  );
  console.log(
    `[ok] Reproducible PSL binary verified: ${pslA.count} rules, ${pslA.bytes} bytes, sha256 ${pslA.sha256}`,
  );
  console.log(
    `[ok] Reproducible wordlist binary verified: ${wlA.count} words, ${wlA.bytes} bytes, sha256 ${wlA.sha256}`,
  );
} finally {
  fs.rmSync(tmpBase, { recursive: true, force: true });
}
