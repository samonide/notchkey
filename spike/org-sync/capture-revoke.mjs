// Captures PUT /api/organizations/<orgId>/users/<memberId>/revoke on Vaultwarden 1.38.0
// using made-up @example.test accounts (server-side state check).
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_URL = (process.env.VW_HTTP_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/org-sync-official');
fs.mkdirSync(OUT_DIR, { recursive: true });

const bundlePath = path.join(ROOT, 'out', 'org-sync-crypto.mjs');
await esbuild.build({
  stdin: {
    contents: `
      export * from './src/crypto/bytes.ts';
      export * from './src/crypto/kdf.ts';
      export * from './src/crypto/enc-v1.ts';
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
const app = await import(bundlePath);

async function registerV1(email, password) {
  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);
  const rawUserKey = app.randomBytes(64);
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await (await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: email.split('@')[0], receiveMarketingEmails: false }),
  })).text();
  const res = await fetch(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: email.split('@')[0],
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken: ver.replace(/^"|"$/g, ''),
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  if (!res.ok) throw new Error(`register failed: ${res.status}`);
  return { email, masterPasswordHash, pubSpki, privPkcs8 };
}

async function login(u) {
  const form = new URLSearchParams({
    scope: 'api offline_access', client_id: 'browser', deviceType: '9',
    deviceIdentifier: crypto.randomUUID(), deviceName: 'revoke-test',
    grant_type: 'password', username: u.email, password: u.masterPasswordHash,
  });
  const res = await fetch(`${VW_URL}/identity/connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Bitwarden-Client-Name': 'browser', 'Bitwarden-Client-Version': '2026.11.2' },
    body: form.toString(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`login failed: ${res.status} ${JSON.stringify(data)}`);
  return data.access_token;
}

async function api(tok, method, p, body) {
  const res = await fetch(`${VW_URL}${p}`, {
    method,
    headers: { Authorization: `Bearer ${tok}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${p} -> ${res.status}: ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}

const pw = crypto.randomBytes(16).toString('base64url') + 'Aa1!';
const owner = await registerV1('rev-owner@example.test', pw);
const member = await registerV1('rev-member@example.test', pw);
const ownerTok = await login(owner);
const memberTok = await login(member);
const orgKey = app.randomBytes(64);
const wrapRsa = async (pub) => {
  const k = await crypto.subtle.importKey('spki', pub, { name: 'RSA-OAEP', hash: 'SHA-1' }, false, ['encrypt']);
  return '4.' + app.bytesToBase64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, k, orgKey)));
};
const org = await api(ownerTok, 'POST', '/api/organizations', {
  name: 'Revoke Test Org',
  collectionName: await app.encryptV1(app.utf8ToBytes('Default'), orgKey),
  billingEmail: owner.email,
  planType: 0,
  key: await wrapRsa(owner.pubSpki),
  keys: { publicKey: app.bytesToBase64(owner.pubSpki), encryptedPrivateKey: await app.encryptV1(owner.privPkcs8, orgKey) },
});
await api(ownerTok, 'POST', `/api/organizations/${org.id}/users/invite`, {
  emails: [member.email], type: 2, collections: [], permissions: {},
});
const list = await api(ownerTok, 'GET', `/api/organizations/${org.id}/users`);
const memId = list.data.find((u) => u.email === member.email).id;
await api(ownerTok, 'POST', `/api/organizations/${org.id}/users/${memId}/confirm`, { key: await wrapRsa(member.pubSpki) });
const syncConfirmed = await api(memberTok, 'GET', '/api/sync');
await api(ownerTok, 'PUT', `/api/organizations/${org.id}/users/${memId}/revoke`);
const syncRevoked = await api(memberTok, 'GET', '/api/sync');
fs.writeFileSync(path.join(OUT_DIR, 'sync-member-revoked.json'), JSON.stringify(syncRevoked, null, 2) + '\n');
console.log(JSON.stringify({
  confirmedOrgs: syncConfirmed.profile.organizations.length,
  revokedOrgs: syncRevoked.profile.organizations.length,
  revokedOrgEntry: syncRevoked.profile.organizations,
  revokedCollections: syncRevoked.collections.length,
  revokedCiphers: syncRevoked.ciphers.length,
}, null, 2));
