import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildCore, DEFAULT_WASM_OUT } from './build-core.mjs';
import { buildPslBinary, DEFAULT_PSL_BIN } from './build-psl.mjs';
import { buildWordlistBinary, DEFAULT_WORDLIST_BIN } from './build-wordlist.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const DESIGN = path.join(ROOT, 'design');
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
if (typeof PKG_VERSION !== 'string' || !PKG_VERSION) {
  throw new Error('Missing version in package.json');
}

// Minimal deterministic PNG generator for the Ink key mark (#1E1D19)
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function makeIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const rim = Math.max(1, size / 32); // light rim, in output pixels
  const k = 32 / (size - 2 * rim); // output pixels -> key units
  const inKey = (x, y) => {
    if (x < 0 || x > 32 || y < 0 || y > 32) return false;
    if (x < 8 && y < 8 && (x - 8) ** 2 + (y - 8) ** 2 > 64) return false;
    if (x < 8 && y > 24 && (x - 8) ** 2 + (y - 24) ** 2 > 64) return false;
    if (x > 26 && y < 6 && (x - 26) ** 2 + (y - 6) ** 2 > 36) return false;
    if (x > 26 && y > 26 && (x - 26) ** 2 + (y - 26) ** 2 > 36) return false;
    for (const [cy, d] of [
      [8, 5.25],
      [16, 1.75],
      [24, 3.5],
    ]) {
      const dy = Math.abs(y - cy);
      if (x > 32 - d * Math.min(1, Math.max(0, 1 - (dy - 0.8) / (d * 0.55)))) return false;
    }
    return true;
  };
  const N = 8;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let ink = 0;
      let light = 0;
      for (let a = 0; a < N; a++) {
        for (let b = 0; b < N; b++) {
          const u = (x + (a + 0.5) / N - rim) * k;
          const v = (y + (b + 0.5) / N - rim) * k;
          if (inKey(u, v)) {
            if ((u - 12.5) ** 2 + (v - 16) ** 2 < 25) light++;
            else ink++;
          } else {
            for (let t = 0; t < 16; t++) {
              if (
                inKey(
                  u + Math.cos((t * Math.PI) / 8) * rim * k,
                  v + Math.sin((t * Math.PI) / 8) * rim * k,
                )
              ) {
                light++;
                break;
              }
            }
          }
        }
      }
      const n = ink + light;
      const p = y * (size * 4 + 1) + 1 + x * 4;
      if (n) {
        [
          [0x1e, 0xec],
          [0x1d, 0xeb],
          [0x19, 0xe7],
        ].forEach(([d, l], c) => {
          raw[p + c] = Math.round((d * ink + l * light) / n);
        });
        raw[p + 3] = Math.round((255 * n) / (N * N));
      }
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildManifest(target) {
  const base = {
    manifest_version: 3,
    name: 'notchkey',
    version: PKG_VERSION,
    description: 'Fast, calm password manager for self-hosted Vaultwarden.',
    icons: {
      '16': 'icons/icon-16.png',
      '32': 'icons/icon-32.png',
      '48': 'icons/icon-48.png',
      '128': 'icons/icon-128.png',
    },
    action: {
      default_popup: 'popup.html',
      default_title: 'notchkey',
      default_icon: {
        '16': 'icons/icon-16.png',
        '32': 'icons/icon-32.png',
      },
    },
    // unlimitedStorage: Chrome stops an extension at 10 MB without it. No warning at install.
    // activeTab: reads the current tab address only while the user opens the popup from the toolbar. No warning at install.
    // scripting: fills the current tab after a press in the popup. Only together with activeTab. No warning at install.
    // offscreen (Chrome only): minimal hidden doc to write/clear clipboard without keeping a page open. No warning at install.
    permissions:
      target === 'chrome'
        ? ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting', 'offscreen']
        : ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting'],
    // Opt-in permissions: requested only when the user enables the matching feature in Settings.
    optional_permissions: ['idle', 'contextMenus', 'clipboardWrite'],
    commands: {
      'autofill-login': {
        suggested_key: { default: 'Ctrl+Shift+L', mac: 'Command+Shift+L' },
        description: 'Autofill matching login on the current tab',
      },
      'lock-vault': {
        suggested_key: { default: 'Alt+Shift+K', mac: 'Alt+Shift+K' },
        description: 'Lock the vault',
      },
      'copy-totp': {
        suggested_key: { default: 'Alt+Shift+T', mac: 'Alt+Shift+T' },
        description: 'Copy 2FA code for the current tab',
      },
      'generate-password': {
        suggested_key: { default: 'Alt+Shift+G', mac: 'Alt+Shift+G' },
        description: 'Generate a strong password and copy it',
      },
    },
    // Install-time host permissions avoid a separate connect-time permission popup;
    // plain non-localhost HTTP still stops behind an explicit warning gate.
    host_permissions: ['https://*/*', 'http://*/*'],
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none';",
    },
  };

  if (target === 'chrome') {
    return {
      ...base,
      minimum_chrome_version: '121',
      background: {
        service_worker: 'background.js',
        type: 'module',
      },
    };
  }

  return {
    ...base,
    background: {
      scripts: ['background.js'],
      type: 'module',
    },
    browser_specific_settings: {
      gecko: {
        id: 'notchkey@notchkey.example',
        strict_min_version: '121.0',
        data_collection_permissions: {
          required: ['none'],
        },
      },
    },
  };
}

function copyDesignAssets(outDir) {
  const cssDir = path.join(outDir, 'css');
  const fontsDir = path.join(outDir, 'fonts');
  const iconsDir = path.join(outDir, 'icons');
  fs.mkdirSync(cssDir, { recursive: true });
  fs.mkdirSync(fontsDir, { recursive: true });
  fs.mkdirSync(iconsDir, { recursive: true });

  for (const file of ['tokens.css', 'components.css', 'popup.css', 'tab-dashboard.css', 'custom-select.css']) {
    fs.copyFileSync(path.join(DESIGN, 'css', file), path.join(cssDir, file));
  }
  fs.copyFileSync(path.join(ROOT, 'src', 'popup', 'home.css'), path.join(cssDir, 'home.css'));
  fs.copyFileSync(path.join(ROOT, 'src', 'popup', 'save.css'), path.join(cssDir, 'save.css'));
  for (const file of ['next.woff2', 'mono.woff2']) {
    fs.copyFileSync(path.join(DESIGN, 'fonts', file), path.join(fontsDir, file));
  }
  for (const size of [16, 32, 48, 128]) {
    fs.writeFileSync(path.join(iconsDir, `icon-${size}.png`), makeIconPng(size));
  }
  fs.copyFileSync(path.join(ROOT, 'src', 'popup', 'index.html'), path.join(outDir, 'popup.html'));
  fs.copyFileSync(path.join(ROOT, 'src', 'tab', 'index.html'), path.join(outDir, 'tab.html'));
}

async function bundleTarget(target) {
  const outDir = path.join(DIST, target);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const common = {
    bundle: true,
    format: 'esm',
    minify: true,
    legalComments: 'none',
    target: target === 'chrome' ? 'chrome121' : 'firefox121',
    define: {
      __TARGET__: JSON.stringify(target),
    },
  };

  await esbuild.build({
    ...common,
    entryPoints: [path.join(ROOT, 'src', 'background', 'index.ts')],
    outfile: path.join(outDir, 'background.js'),
  });

  await esbuild.build({
    ...common,
    entryPoints: [path.join(ROOT, 'src', 'popup', 'index.ts')],
    outfile: path.join(outDir, 'popup.js'),
  });

  await esbuild.build({
    ...common,
    entryPoints: [path.join(ROOT, 'src', 'tab', 'index.ts')],
    outfile: path.join(outDir, 'tab.js'),
  });

  await esbuild.build({
    ...common,
    format: 'iife',
    entryPoints: [path.join(ROOT, 'src', 'content', 'inline.ts')],
    outfile: path.join(outDir, 'content-inline.js'),
  });

  await esbuild.build({
    ...common,
    format: 'iife',
    entryPoints: [path.join(ROOT, 'src', 'content', 'autosave.ts')],
    outfile: path.join(outDir, 'content-autosave.js'),
  });

  await esbuild.build({
    ...common,
    format: 'iife',
    entryPoints: [path.join(ROOT, 'src', 'content', 'card-identity-inject.ts')],
    outfile: path.join(outDir, 'content-card-fill.js'),
  });

  await esbuild.build({
    ...common,
    format: 'iife',
    entryPoints: [path.join(ROOT, 'src', 'content', 'passkeys-main.ts')],
    outfile: path.join(outDir, 'content-passkeys-main.js'),
  });

  await esbuild.build({
    ...common,
    format: 'iife',
    entryPoints: [path.join(ROOT, 'src', 'content', 'passkeys-bridge.ts')],
    outfile: path.join(outDir, 'content-passkeys-bridge.js'),
  });

  if (target === 'chrome') {
    await esbuild.build({
      ...common,
      entryPoints: [path.join(ROOT, 'src', 'offscreen', 'clipboard.ts')],
      outfile: path.join(outDir, 'offscreen.js'),
    });
    fs.copyFileSync(
      path.join(ROOT, 'src', 'offscreen', 'clipboard.html'),
      path.join(outDir, 'offscreen.html'),
    );
  }

  copyDesignAssets(outDir);
  fs.copyFileSync(DEFAULT_WASM_OUT, path.join(outDir, 'notchkey_core.wasm'));
  fs.copyFileSync(DEFAULT_PSL_BIN, path.join(outDir, 'psl.bin'));
  fs.copyFileSync(DEFAULT_WORDLIST_BIN, path.join(outDir, 'wordlist.bin'));
  for (const [src, dest] of [
    [path.join(ROOT, 'LICENSE'), 'LICENSE'],
    [path.join(ROOT, 'NOTICE'), 'NOTICE'],
    [path.join(DESIGN, 'fonts', 'OFL-next.txt'), 'OFL-next.txt'],
    [path.join(DESIGN, 'fonts', 'OFL-mono.txt'), 'OFL-mono.txt'],
    [path.join(DESIGN, 'LICENSE-tabler.txt'), 'LICENSE-tabler.txt'],
  ]) {
    fs.copyFileSync(src, path.join(outDir, dest));
  }
  fs.writeFileSync(
    path.join(outDir, 'manifest.json'),
    JSON.stringify(buildManifest(target), null, 2) + '\n',
  );

  const bgSize = fs.statSync(path.join(outDir, 'background.js')).size;
  const popSize = fs.statSync(path.join(outDir, 'popup.js')).size;
  const tabSize = fs.statSync(path.join(outDir, 'tab.js')).size;
  const inlineSize = fs.statSync(path.join(outDir, 'content-inline.js')).size;
  const autoSaveSize = fs.statSync(path.join(outDir, 'content-autosave.js')).size;
  const cardFillSize = fs.statSync(path.join(outDir, 'content-card-fill.js')).size;
  const pkMainSize = fs.statSync(path.join(outDir, 'content-passkeys-main.js')).size;
  const pkBridgeSize = fs.statSync(path.join(outDir, 'content-passkeys-bridge.js')).size;
  const wasmSize = fs.statSync(path.join(outDir, 'notchkey_core.wasm')).size;
  const pslSize = fs.statSync(path.join(outDir, 'psl.bin')).size;
  const wlSize = fs.statSync(path.join(outDir, 'wordlist.bin')).size;
  console.log(
    `Built ${target}: background.js ${(bgSize / 1024).toFixed(1)} KB, popup.js ${(popSize / 1024).toFixed(1)} KB, tab.js ${(tabSize / 1024).toFixed(1)} KB, content-inline.js ${(inlineSize / 1024).toFixed(1)} KB, content-autosave.js ${(autoSaveSize / 1024).toFixed(1)} KB, content-card-fill.js ${(cardFillSize / 1024).toFixed(1)} KB, content-passkeys-main.js ${(pkMainSize / 1024).toFixed(1)} KB, content-passkeys-bridge.js ${(pkBridgeSize / 1024).toFixed(1)} KB, notchkey_core.wasm ${(wasmSize / 1024).toFixed(1)} KB, psl.bin ${(pslSize / 1024).toFixed(1)} KB, wordlist.bin ${(wlSize / 1024).toFixed(1)} KB`,
  );
}

try {
  const coreInfo = buildCore();
  const pslInfo = buildPslBinary();
  const wlInfo = buildWordlistBinary();
  console.log(
    `Built core WASM: ${coreInfo.bytes} bytes, memory ${coreInfo.memory.initial}..${coreInfo.memory.maximum} pages, sha256 ${coreInfo.sha256}`,
  );
  console.log(
    `Built PSL binary: ${pslInfo.count} rules, ${pslInfo.bytes} bytes, sha256 ${pslInfo.sha256}`,
  );
  console.log(
    `Built wordlist binary: ${wlInfo.count} words, ${wlInfo.bytes} bytes, sha256 ${wlInfo.sha256}`,
  );
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}

await bundleTarget('chrome');
await bundleTarget('firefox');
