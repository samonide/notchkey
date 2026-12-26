import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const DESIGN = path.join(ROOT, 'design');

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
  const s = size / 32;
  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0;
    const ny = (y + 0.5) / s;
    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / s;
      // Rounded key silhouette with right-side notches (Ink: #1E1D19) and circular key hole
      const inBounds = nx >= 1 && nx <= 31 && ny >= 1 && ny <= 31;
      let inside = inBounds;
      if (inside) {
        // Rounded left corners (r=7) and right corners (r=5)
        if (nx < 8 && ny < 8 && (nx - 8) ** 2 + (ny - 8) ** 2 > 49) inside = false;
        if (nx < 8 && ny > 24 && (nx - 8) ** 2 + (ny - 24) ** 2 > 49) inside = false;
        if (nx > 26 && ny < 6 && (nx - 26) ** 2 + (ny - 6) ** 2 > 25) inside = false;
        if (nx > 26 && ny > 26 && (nx - 26) ** 2 + (ny - 26) ** 2 > 25) inside = false;
        // Three right-side key notches matching design/js/keycut.js own=[3,1,2]
        const notches = [
          [8, 5.25],
          [16, 1.75],
          [24, 3.5],
        ];
        for (const [cy, depth] of notches) {
          const dy = Math.abs(ny - cy);
          const half = depth * 0.55 + 0.8;
          if (dy < half) {
            const cutX = 32 - depth * Math.max(0, 1 - Math.max(0, dy - 0.8) / (depth * 0.55));
            if (nx > cutX) inside = false;
          }
        }
        // Key hole circle at (12.5, 16), r=4.6
        if ((nx - 12.5) ** 2 + (ny - 16) ** 2 < 21.16) inside = false;
      }
      const p = rowOff + 1 + x * 4;
      if (inside) {
        raw[p] = 0x1e;
        raw[p + 1] = 0x1d;
        raw[p + 2] = 0x19;
        raw[p + 3] = 0xff;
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
    version: '0.1.0',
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
    permissions: ['storage', 'alarms'],
    content_security_policy: {
      extension_pages: "script-src 'self'; object-src 'self';",
    },
  };

  if (target === 'chrome') {
    return {
      ...base,
      optional_host_permissions: [
        'https://*/*',
        'http://localhost/*',
        'http://127.0.0.1/*',
        'http://[::1]/*',
      ],
      background: {
        service_worker: 'background.js',
        type: 'module',
      },
    };
  }

  return {
    ...base,
    optional_permissions: [
      'https://*/*',
      'http://localhost/*',
      'http://127.0.0.1/*',
      'http://[::1]/*',
    ],
    background: {
      scripts: ['background.js'],
      type: 'module',
    },
    browser_specific_settings: {
      gecko: {
        id: 'notchkey@notchkey.example',
        strict_min_version: '121.0',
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

  for (const file of ['tokens.css', 'components.css', 'popup.css']) {
    fs.copyFileSync(path.join(DESIGN, 'css', file), path.join(cssDir, file));
  }
  for (const file of ['next.woff2', 'mono.woff2']) {
    fs.copyFileSync(path.join(DESIGN, 'fonts', file), path.join(fontsDir, file));
  }
  for (const size of [16, 32, 48, 128]) {
    fs.writeFileSync(path.join(iconsDir, `icon-${size}.png`), makeIconPng(size));
  }
  fs.copyFileSync(path.join(ROOT, 'src', 'popup', 'index.html'), path.join(outDir, 'popup.html'));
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

  copyDesignAssets(outDir);
  fs.writeFileSync(
    path.join(outDir, 'manifest.json'),
    JSON.stringify(buildManifest(target), null, 2) + '\n',
  );

  const bgSize = fs.statSync(path.join(outDir, 'background.js')).size;
  const popSize = fs.statSync(path.join(outDir, 'popup.js')).size;
  console.log(`Built ${target}: background.js ${(bgSize / 1024).toFixed(1)} KB, popup.js ${(popSize / 1024).toFixed(1)} KB`);
}

await bundleTarget('chrome');
await bundleTarget('firefox');
