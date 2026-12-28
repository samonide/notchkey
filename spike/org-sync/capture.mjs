// Throwaway capture script for spike/org-sync against Vaultwarden 1.38.0.
// Uses only made-up @example.test accounts and a volatile test server.
import * as esbuild from 'esbuild';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/org-sync');
fs.mkdirSync(OUT_DIR, { recursive: true });

// Bundle notchkey crypto helpers (pure TS, no Bitwarden code)
const bundlePath = path.join(ROOT, 'out', 'org-sync-crypto.mjs');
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
const app = await import(bundlePath);

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

async function waitForServer() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${VW_URL}/alive`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('Vaultwarden did not become ready');
}

function saveJson(name, obj) {
  fs.writeFileSync(path.join(OUT_DIR, name), JSON.stringify(obj, null, 2) + '\n');
}

function saveMeta(name, text) {
  fs.writeFileSync(path.join(OUT_DIR, name), text + '\n');
}

function describeEncFormat(val) {
  if (typeof val !== 'string') return { type: typeof val };
  const dot = val.indexOf('.');
  const prefix = dot > 0 ? val.slice(0, dot) : 'none';
  const parts = dot > 0 ? val.slice(dot + 1).split('|') : [];
  return { encType: prefix, partCount: parts.length, partLengths: parts.map((p) => p.length), totalLen: val.length };
}

async function rsaEncryptOrgKey(orgKeyBytes, pubSpkiBytes, hash = 'SHA-1') {
  const pubKey = await crypto.subtle.importKey(
    'spki',
    pubSpkiBytes,
    { name: 'RSA-OAEP', hash },
    false,
    ['encrypt'],
  );
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, orgKeyBytes));
  const prefix = hash === 'SHA-1' ? '4.' : '3.';
  return prefix + app.bytesToBase64(ct);
}

async function registerUser({ email, password, v2 }) {
  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);

  let rawUserKey;
  if (v2) {
    const kid = app.randomBytes(16);
    const k = app.randomBytes(32);
    const rawCose = app.cborEncode(
      new Map([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, k],
      ]),
    );
    const padLen = 69 - rawCose.length;
    rawUserKey = new Uint8Array(69);
    rawUserKey.set(rawCose);
    rawUserKey.fill(padLen, rawCose.length);
  } else {
    rawUserKey = app.randomBytes(64);
  }
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);

  const rsaPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));

  const encryptedPrivateKey = v2
    ? '7.' + app.bytesToBase64(await app.wrapV1KeyWithV2(privPkcs8, rawUserKey))
    : await app.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: email.split('@')[0], receiveMarketingEmails: false }),
  });
  assert(verRes.ok, `send-verification-email failed for ${email}: ${verRes.status}`);
  const emailVerificationToken = (await verRes.text()).replace(/^"|"$/g, '');

  const finishRes = await fetch(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: email.split('@')[0],
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: {
        publicKey: app.bytesToBase64(pubSpki),
        encryptedPrivateKey,
      },
      ...(v2 && {
        accountKeys: {
          userKeyEncryptedAccountPrivateKey: encryptedPrivateKey,
          accountPublicKey: app.bytesToBase64(pubSpki),
          publicKeyEncryptionKeyPair: {
            wrappedPrivateKey: encryptedPrivateKey,
            publicKey: app.bytesToBase64(pubSpki),
            signedPublicKey: crypto.randomBytes(16).toString('base64'),
          },
          signatureKeyPair: {
            signatureAlgorithm: 'ed25519',
            wrappedSigningKey: '7.' + crypto.randomBytes(16).toString('base64'),
            verifyingKey: crypto.randomBytes(16).toString('base64'),
          },
          securityState: { securityState: crypto.randomBytes(16).toString('base64'), securityVersion: 2 },
        },
      }),
    }),
  });
  assert(finishRes.ok, `register/finish failed for ${email}: ${finishRes.status}`);
  return { email, password, kdf, rawUserKey, masterPasswordHash, pubSpki, privPkcs8, v2 };
}

async function login(user) {
  const form = new URLSearchParams({
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: '9',
    deviceIdentifier: crypto.randomUUID(),
    deviceName: 'capture',
    grant_type: 'password',
    username: user.email,
    password: user.masterPasswordHash,
  });
  const res = await fetch(`${VW_URL}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Bitwarden-Client-Name': 'browser',
      'Bitwarden-Client-Version': '2026.11.2',
    },
    body: form.toString(),
  });
  if (!res.ok) throw new Error(`login failed for ${user.email}: ${res.status} ${await res.text()}`);
  const tok = await res.json();
  return tok.access_token;
}

async function api(token, method, p, body = undefined) {
  const res = await fetch(`${VW_URL}${p}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`${method} ${p} -> ${res.status}: ${text.slice(0, 400)}`);
  }
  return text ? JSON.parse(text) : null;
}

function runBw(args, env = {}) {
  return execFileSync('bw', args, {
    encoding: 'utf8',
    env: { ...process.env, ...env },
    timeout: 60000,
  });
}

async function setupOrgScenario({ label, v2 }) {
  const password = crypto.randomBytes(16).toString('base64url') + '!';
  const owner = await registerUser({ email: `${label}-owner@example.test`, password, v2 });
  const member = await registerUser({ email: `${label}-member@example.test`, password, v2 });
  const ownerTok = await login(owner);
  const memberTok = await login(member);

  // Create org with a real 64-byte symmetric org key (EncType 2 compatible)
  const orgKey = app.randomBytes(64);
  const ownerWrappedOrgKey = await rsaEncryptOrgKey(orgKey, owner.pubSpki, 'SHA-1');
  const org = await api(ownerTok, 'POST', '/api/organizations', {
    name: `${label.toUpperCase()} Test Org`,
    collectionName: await app.encryptV1(app.utf8ToBytes('Default Collection'), orgKey),
    billingEmail: owner.email,
    planType: 0,
    key: ownerWrappedOrgKey,
    keys: {
      publicKey: app.bytesToBase64(owner.pubSpki),
      encryptedPrivateKey: await app.encryptV1(owner.privPkcs8, orgKey),
    },
  });
  const orgId = org.id;

  // Create collections
  const colVisible = await api(ownerTok, 'POST', `/api/organizations/${orgId}/collections`, {
    name: await app.encryptV1(app.utf8ToBytes('Col Visible'), orgKey),
    users: [],
    groups: [],
  });
  const colHidden = await api(ownerTok, 'POST', `/api/organizations/${orgId}/collections`, {
    name: await app.encryptV1(app.utf8ToBytes('Col Hidden'), orgKey),
    users: [],
    groups: [],
  });
  const colRank1ViewVisible = await api(ownerTok, 'POST', `/api/organizations/${orgId}/collections`, {
    name: await app.encryptV1(app.utf8ToBytes('Col Rank1 ViewVisible'), orgKey),
    users: [],
    groups: [],
  });
  const colRank2EditHidden = await api(ownerTok, 'POST', `/api/organizations/${orgId}/collections`, {
    name: await app.encryptV1(app.utf8ToBytes('Col Rank2 EditHidden'), orgKey),
    users: [],
    groups: [],
  });

  // Create shared logins in the org: with and without per-item key, and across collection combinations
  async function createOrgLogin({ name, username, pass, uri, collectionIds, withItemKey }) {
    const encKey = withItemKey ? app.randomBytes(64) : orgKey;
    const itemKeyField = withItemKey ? await app.encryptV1(encKey, orgKey) : null;
    return api(ownerTok, 'POST', '/api/ciphers/create', {
      cipher: {
        type: 1,
        organizationId: orgId,
        ...(itemKeyField ? { key: itemKeyField } : {}),
        name: await app.encryptV1(app.utf8ToBytes(name), encKey),
        login: {
          username: await app.encryptV1(app.utf8ToBytes(username), encKey),
          password: await app.encryptV1(app.utf8ToBytes(pass), encKey),
          uris: [{ uri: await app.encryptV1(app.utf8ToBytes(uri), encKey), match: null }],
        },
      },
      collectionIds,
    });
  }

  await createOrgLogin({
    name: `${label} WithItemKey`,
    username: 'user-with-key',
    pass: crypto.randomBytes(12).toString('hex'),
    uri: 'https://with-key.example.test',
    collectionIds: [colVisible.id],
    withItemKey: true,
  });
  await createOrgLogin({
    name: `${label} WithoutItemKey`,
    username: 'user-no-key',
    pass: crypto.randomBytes(12).toString('hex'),
    uri: 'https://no-key.example.test',
    collectionIds: [colVisible.id],
    withItemKey: false,
  });
  await createOrgLogin({
    name: `${label} HiddenOnly`,
    username: 'user-hidden',
    pass: crypto.randomBytes(12).toString('hex'),
    uri: 'https://hidden.example.test',
    collectionIds: [colHidden.id],
    withItemKey: true,
  });
  await createOrgLogin({
    name: `${label} BothCollectionsRankTest`,
    username: 'user-rank',
    pass: crypto.randomBytes(12).toString('hex'),
    uri: 'https://rank.example.test',
    collectionIds: [colRank1ViewVisible.id, colRank2EditHidden.id],
    withItemKey: true,
  });

  // Invite member with explicit collection permissions
  await api(ownerTok, 'POST', `/api/organizations/${orgId}/users/invite`, {
    emails: [member.email],
    type: 2, // User
    accessAll: false,
    collections: [
      { id: colVisible.id, readOnly: false, hidePasswords: false, manage: false },
      { id: colHidden.id, readOnly: true, hidePasswords: true, manage: false },
      { id: colRank1ViewVisible.id, readOnly: true, hidePasswords: false, manage: false },
      { id: colRank2EditHidden.id, readOnly: false, hidePasswords: true, manage: false },
    ],
    permissions: {
      accessBusinessPortal: false,
      accessEventLogs: false,
      accessImportExport: false,
      accessReports: false,
      createNewCollections: false,
      editAnyCollection: false,
      deleteAnyCollection: false,
      manageGroups: false,
      managePolicies: false,
      manageResetPassword: false,
      manageSso: false,
      manageUsers: false,
    },
  });

  // Find orgUserId for member and accept invite (Vaultwarden auto-confirms or exposes accept endpoint)
  const orgUsers = await api(ownerTok, 'GET', `/api/organizations/${orgId}/users`);
  const invited = orgUsers.data.find((u) => u.email === member.email);
  assert(invited, `invited member not found in ${label}`);
  const orgUserId = invited.id;

  // Admin lookup to get invite token or confirm directly via Vaultwarden admin API
  // In Vaultwarden, member needs to accept via /api/organizations/<orgId>/users/<orgUserId>/accept
  // Since SIGNUPS_VERIFY=false and no SMTP is running, check if admin exposes status or accept token.
  // Also check member sync right after invite.
  let accepted = false;
  try {
    const memberProfile = await api(memberTok, 'GET', '/api/sync');
    saveJson(`sync-${label}-member-invited.json`, memberProfile);
    // Try confirm directly first (some Vaultwarden versions allow skipping accept only after accepted)
  } catch {}

  // Use admin API to grab invite details or use Vaultwarden's direct invite acceptance if token isn't emailed
  const memberAdminRes = await fetch(`${VW_URL}/admin/users/by-mail/${encodeURIComponent(member.email)}`);
  const memberAdmin = await memberAdminRes.json();
  // Create a synthetic confirmed state via admin? Check org user status first.
  saveJson(`org-users-after-invite-${label}.json`, { status: invited.status, type: invited.type });

  // Attempt confirmation using RSA-OAEP-SHA1 wrapped org key
  const memberWrappedOrgKey = await rsaEncryptOrgKey(orgKey, member.pubSpki, 'SHA-1');
  try {
    await api(ownerTok, 'POST', `/api/organizations/${orgId}/users/${orgUserId}/confirm`, {
      key: memberWrappedOrgKey,
    });
    accepted = true;
  } catch (err) {
    saveMeta(`confirm-note-${label}.txt`, String(err.message));
  }

  // Capture owner sync
  const ownerSync = await api(ownerTok, 'GET', '/api/sync');
  saveJson(`sync-${label}-owner.json`, ownerSync);

  // Capture member sync
  const memberSync = await api(memberTok, 'GET', '/api/sync');
  saveJson(`sync-${label}-member-confirmed.json`, memberSync);

  // Summary of key formats
  const summary = {
    label,
    v2,
    ownerPrivateKeyFormat: describeEncFormat(ownerSync.profile.privateKey),
    ownerOrgKeyFormat: describeEncFormat(ownerSync.profile.organizations?.[0]?.key),
    ownerOrgStatus: ownerSync.profile.organizations?.[0]?.status,
    ownerOrgEnabled: ownerSync.profile.organizations?.[0]?.enabled,
    memberOrgCount: memberSync.profile.organizations?.length || 0,
    memberConfirmedViaApi: accepted,
    ciphersSummary: ownerSync.ciphers.map((c) => ({
      hasOrgId: Boolean(c.organizationId),
      hasItemKey: Boolean(c.key),
      itemKeyFormat: c.key ? describeEncFormat(c.key) : null,
      nameFormat: describeEncFormat(c.name),
      collectionCount: c.collectionIds?.length || 0,
      edit: c.edit,
      viewPassword: c.viewPassword,
      permissions: c.permissions,
    })),
    collectionsSummary: ownerSync.collections.map((col) => ({
      nameFormat: describeEncFormat(col.name),
      readOnly: col.readOnly,
      hidePasswords: col.hidePasswords,
      manage: col.manage,
    })),
  };

  // Capture member revoked & removed (owner can revoke/delete)
  if (accepted) {
    try {
      await api(ownerTok, 'POST', `/api/organizations/${orgId}/users/${orgUserId}/revoke`);
      saveJson(`sync-${label}-member-revoked.json`, await api(memberTok, 'GET', '/api/sync'));
    } catch (e) {
      saveMeta(`revoke-note-${label}.txt`, String(e.message));
    }
    try {
      await api(ownerTok, 'DELETE', `/api/organizations/${orgId}/users/${orgUserId}`);
      saveJson(`sync-${label}-member-removed.json`, await api(memberTok, 'GET', '/api/sync'));
    } catch (e) {
      saveMeta(`remove-note-${label}.txt`, String(e.message));
    }
  }

  // Test official Bitwarden CLI against owner account
  let cliItems = null;
  try {
    const cliHome = path.join(OUT_DIR, `bw-home-${label}`);
    fs.mkdirSync(cliHome, { recursive: true });
    const bwEnv = { BITWARDENCLI_APPDATA_DIR: cliHome, BW_NOINTERACTION: 'true' };
    runBw(['config', 'server', VW_URL], bwEnv);
    const session = runBw(['login', owner.email, password, '--raw'], bwEnv).trim();
    runBw(['sync', '--session', session], bwEnv);
    const rawItems = runBw(['list', 'items', '--session', session], bwEnv);
    cliItems = JSON.parse(rawItems).map((it) => ({
      name: it.name,
      hasOrgId: Boolean(it.organizationId),
      viewPassword: it.viewPassword,
      edit: it.edit,
      hasUsername: Boolean(it.login?.username),
      hasPassword: Boolean(it.login?.password),
      collectionCount: it.collectionIds?.length || 0,
    }));
    runBw(['logout'], bwEnv);
    fs.rmSync(cliHome, { recursive: true, force: true });
  } catch (e) {
    cliItems = { error: String(e.message).slice(0, 400) };
  }

  return { summary, cliItems, ownerMeta: { email: owner.email, password, kdf: owner.kdf, v2 } };
}

await waitForServer();

// Save server version & config
const configRes = await fetch(`${VW_URL}/api/config`);
const serverConfig = await configRes.json();
saveJson('server-config.json', serverConfig);

// Also test official CLI check
saveMeta('bw-cli-version.txt', runBw(['--version']).trim());

const v1Result = await setupOrgScenario({ label: 'v1', v2: false });
const v2Result = await setupOrgScenario({ label: 'v2', v2: true });

saveJson('summary.json', {
  v1: v1Result.summary,
  v2: v2Result.summary,
  cliV1Owner: v1Result.cliItems,
  cliV2Owner: v2Result.cliItems,
});

// Save synthetic test credentials for prove.mjs (made-up test server only)
saveJson('test-creds.json', {
  v1: v1Result.ownerMeta,
  v2: v2Result.ownerMeta,
});

console.log(JSON.stringify({ v1: v1Result.summary, v2: v2Result.summary }, null, 2));
