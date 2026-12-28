// Proves the full decryption chain from captured /api/sync JSON files:
// masterPassword -> stretchedKey -> userKey -> profile.privateKey -> profile.organizations[0].key -> (optional cipher.key) -> cipher.name
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/org-sync');

const bundlePath = path.join(ROOT, 'out', 'org-sync-crypto.mjs');
if (!fs.existsSync(bundlePath)) {
  fs.mkdirSync(path.dirname(bundlePath), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
      `,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: bundlePath,
  });
}
const app = await import(bundlePath);

function assert(cond, msg) {
  if (!cond) throw new Error(`Proof failed: ${msg}`);
}

async function decryptOrgKey(encOrgKey, privPkcs8) {
  const dot = encOrgKey.indexOf('.');
  assert(dot > 0, `unexpected org key prefix: ${encOrgKey.slice(0, 12)}`);
  const encType = Number(encOrgKey.slice(0, dot));
  const ct = app.base64ToBytes(encOrgKey.slice(dot + 1));
  const hash = encType === 4 ? 'SHA-1' : encType === 3 ? 'SHA-256' : null;
  assert(hash, `unsupported RSA EncType: ${encType}`);
  const privKey = await crypto.subtle.importKey(
    'pkcs8',
    privPkcs8,
    { name: 'RSA-OAEP', hash },
    false,
    ['decrypt'],
  );
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privKey, ct));
}

async function proveAccount(label) {
  const creds = JSON.parse(fs.readFileSync(path.join(OUT_DIR, 'test-creds.json'), 'utf8'))[label];
  const sync = JSON.parse(fs.readFileSync(path.join(OUT_DIR, `sync-${label}-owner.json`), 'utf8'));

  // 1. master password -> userKey
  const mk = await app.deriveMasterKey(creds.password, creds.email, creds.kdf);
  const stretched = await app.stretchMasterKey(mk);
  const userKey = await app.decryptV1(sync.profile.key, stretched);

  // 2. userKey -> privateKey
  const encPriv = sync.profile.privateKey;
  let privPkcs8;
  if (encPriv.startsWith('7.')) {
    const raw = app.base64ToBytes(encPriv.slice(2));
    privPkcs8 = await app.decryptV2LegacyKey(raw, userKey);
  } else {
    privPkcs8 = await app.decryptV1(encPriv, userKey);
  }
  assert(privPkcs8.length > 100, `${label} privateKey too short`);

  // 3. privateKey -> orgKey
  assert(sync.profile.organizations.length >= 1, `${label} missing organizations`);
  const orgEntry = sync.profile.organizations[0];
  const orgKey = await decryptOrgKey(orgEntry.key, privPkcs8);
  assert(orgKey.length === 64, `${label} orgKey length ${orgKey.length} != 64`);

  // 4. orgKey -> (optional cipher.key) -> cipher.name
  const results = [];
  for (const c of sync.ciphers) {
    if (!c.organizationId) continue;
    const itemKey = c.key ? await app.decryptV1(c.key, orgKey) : orgKey;
    const name = app.bytesToUtf8(await app.decryptV1(c.name, itemKey));
    results.push({ name, hasItemKey: Boolean(c.key), viewPassword: c.viewPassword, edit: c.edit });
  }
  assert(results.length >= 4, `${label} expected >= 4 org ciphers, got ${results.length}`);
  return {
    label,
    privateKeyPrefix: encPriv.slice(0, 2),
    orgKeyPrefix: orgEntry.key.slice(0, 2),
    decryptedCount: results.length,
    items: results,
  };
}

const proof = {
  v1: await proveAccount('v1'),
  v2: await proveAccount('v2'),
};
fs.writeFileSync(path.join(OUT_DIR, 'proof.json'), JSON.stringify(proof, null, 2) + '\n');
console.log(JSON.stringify(proof, null, 2));
