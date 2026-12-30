import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const RELEASE_DIR = path.join(DIST, 'release');

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const version = pkg.version;
if (typeof version !== 'string' || !version) {
  throw new Error('Missing version in package.json');
}

function listFilesSorted(dir, prefix = '') {
  const out = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesSorted(full, rel));
    } else if (entry.isFile()) {
      out.push(rel);
    } else {
      throw new Error(`Refusing to package non-regular file: ${full}`);
    }
  }
  return out;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

// Deterministic pure-Node ZIP writer fallback (fixed DOS timestamp 1980-01-01 00:00:00).
function writeZipFallback(srcDir, files, zipPath) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const rel of files) {
    const nameBuf = Buffer.from(rel, 'utf8');
    const raw = fs.readFileSync(path.join(srcDir, rel));
    const deflated = zlib.deflateRawSync(raw, { level: 9 });
    const useDeflate = deflated.length < raw.length;
    const payload = useDeflate ? deflated : raw;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10); // mod time
    local.writeUInt16LE(0x0021, 12); // mod date (1980-01-01)
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, payload);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x0021, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  fs.writeFileSync(zipPath, Buffer.concat([...localParts, centralBuf, eocd]));
}

function readZipEntries(zipPath) {
  const buf = fs.readFileSync(zipPath);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) throw new Error(`Invalid ZIP (no EOCD): ${zipPath}`);
  const count = buf.readUInt16LE(eocdOffset + 10);
  let pos = buf.readUInt32LE(eocdOffset + 16);
  const names = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) throw new Error(`Invalid central directory entry in ${zipPath}`);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    names.push(buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8'));
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

function hasZipCli() {
  const res = spawnSync('zip', ['-v'], { stdio: 'ignore' });
  return res.status === 0;
}

function packageTarget(target) {
  const srcDir = path.join(DIST, target);
  const manifestPath = path.join(srcDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing ${manifestPath}. Run "npm run build" first.`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.version !== version) {
    throw new Error(`${target} manifest version (${manifest.version}) does not match package.json (${version})`);
  }
  const files = listFilesSorted(srcDir);
  if (!files.includes('manifest.json')) {
    throw new Error(`manifest.json missing from ${srcDir}`);
  }

  const zipName = `notchkey-${version}-${target}.zip`;
  const zipPath = path.join(RELEASE_DIR, zipName);
  fs.rmSync(zipPath, { force: true });

  if (hasZipCli()) {
    const res = spawnSync('zip', ['-X', '-q', zipPath, ...files], {
      cwd: srcDir,
      stdio: 'inherit',
    });
    if (res.status !== 0) {
      throw new Error(`zip failed for ${target} with exit code ${res.status}`);
    }
  } else {
    writeZipFallback(srcDir, files, zipPath);
  }

  const entries = readZipEntries(zipPath);
  if (!entries.includes('manifest.json')) {
    throw new Error(`${zipName}: manifest.json is not at ZIP root`);
  }
  if (entries.some((e) => e.startsWith('dist/') || e.startsWith(`${target}/`))) {
    throw new Error(`${zipName}: unexpected nested root directory`);
  }

  const data = fs.readFileSync(zipPath);
  const sha256 = crypto.createHash('sha256').update(data).digest('hex');
  console.log(`Packaged ${zipName} (${(data.length / 1024).toFixed(1)} KB, ${entries.length} files, sha256:${sha256.slice(0, 12)}...)`);
  return { zipName, sha256 };
}

fs.rmSync(RELEASE_DIR, { recursive: true, force: true });
fs.mkdirSync(RELEASE_DIR, { recursive: true });

const artifacts = ['chrome', 'firefox'].map(packageTarget).sort((a, b) => a.zipName.localeCompare(b.zipName));
const sums = artifacts.map((a) => `${a.sha256}  ${a.zipName}`).join('\n') + '\n';
fs.writeFileSync(path.join(RELEASE_DIR, 'SHA256SUMS.txt'), sums);
console.log(`Wrote ${path.relative(ROOT, path.join(RELEASE_DIR, 'SHA256SUMS.txt'))}`);
