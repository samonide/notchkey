// Seeds made-up accounts, two organisations (open + closed), collections, and personal/shared
// logins directly against a real throwaway Vaultwarden 1.38.0 container (+ Mailpit v1.35.1).
// Never prints secrets or tokens.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const MAIL_URL = (process.env.MAILPIT_URL || 'http://127.0.0.1:8025').replace(/\/+$/, '');
const HTTPS_PORT = Number(process.env.HTTPS_PORT || '18443');
const HTTP_PORT = Number(process.env.HTTP_PORT || '18080');
const OUT_DIR = path.resolve(process.env.OUT_DIR || path.join(ROOT, 'out', 'qa-pr33'));
fs.mkdirSync(OUT_DIR, { recursive: true });

const helperOut = path.join(ROOT, 'out', 'qa-pr33-crypto-helper.mjs');
fs.mkdirSync(path.dirname(helperOut), { recursive: true });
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
  outfile: helperOut,
});
const c = await import(helperOut);

const KDF = { kdf: 0, iterations: 600000 };
const randPass = (tag) => `${tag}-${crypto.randomBytes(8).toString('base64url')}!aA9`;

const APP_HTTPS = `https://app.qa.test:${HTTPS_PORT}`;
const APP_HTTP = `http://app.qa.test:${HTTP_PORT}`;
const PORTAL_HTTPS = `https://portal.qa.test:${HTTPS_PORT}`;
const WWW_HTTPS = `https://www.qa.test:${HTTPS_PORT}`;

async function waitForAlive(url, label) {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${label} did not become ready at ${url}`);
}

async function reqJson(url, opts = {}) {
  const headers = {
    'Bitwarden-Client-Version': '2026.11.2',
    'Bitwarden-Client-Name': 'web',
    ...(opts.headers || {}),
  };
  const res = await fetch(url, { ...opts, headers });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`${opts.method || 'GET'} ${new URL(url).pathname} failed (${res.status}): ${text.slice(0, 300)}`);
  }
  return text ? JSON.parse(text) : null;
}

async function makeUser(email, password, name) {
  const mk = await c.deriveMasterKey(password, email, KDF);
  const stretched = await c.stretchMasterKey(mk);
  const masterPasswordHash = await c.hashMasterPassword(mk, password);
  const rawUserKey = c.randomBytes(64);
  const userSymmetricKey = await c.encryptV1(rawUserKey, stretched);

  const rsaPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));
  const encryptedPrivateKey = await c.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name, receiveMarketingEmails: false }),
  });
  if (!verRes.ok) throw new Error(`send-verification-email failed: ${verRes.status}`);
  const emailVerificationToken = (await verRes.text()).replace(/^"|"$/g, '');

  await reqJson(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name,
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: KDF.kdf,
      kdfIterations: KDF.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: {
        publicKey: c.bytesToBase64(pubSpki),
        encryptedPrivateKey,
      },
    }),
  });

  const form = new URLSearchParams({
    grant_type: 'password',
    username: email,
    password: masterPasswordHash,
    scope: 'api offline_access',
    client_id: 'web',
    deviceType: '10',
    deviceIdentifier: crypto.randomUUID(),
    deviceName: 'notchkey-qa-pr33-setup',
  });
  const tokenRes = await reqJson(`${VW_URL}/identity/connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });

  return {
    email,
    password,
    name,
    token: tokenRes.access_token,
    rawUserKey,
    pubSpki,
    publicKey: rsaPair.publicKey,
    privateKey: rsaPair.privateKey,
  };
}

async function wrapRsa(bytes, pubKey) {
  const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, bytes);
  return `4.${c.bytesToBase64(new Uint8Array(ct))}`;
}

async function getInviteToken(toEmail, orgId) {
  for (let i = 0; i < 40; i++) {
    const msgs = await reqJson(`${MAIL_URL}/api/v1/messages`);
    for (const m of msgs?.messages || []) {
      const toList = (m.To || []).map((t) => (t.Address || '').toLowerCase());
      if (!toList.includes(toEmail.toLowerCase())) continue;
      const full = await reqJson(`${MAIL_URL}/api/v1/message/${m.ID}`);
      const body = `${full.Text || ''}\n${full.HTML || ''}`;
      if (!body.includes(orgId)) continue;
      const tokMatch = body.match(/token=([A-Za-z0-9._-]+)/);
      if (tokMatch) return decodeURIComponent(tokMatch[1]);
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`No invite email with token found in Mailpit for ${toEmail} (org ${orgId})`);
}

async function createOrgWithMember(owner, member, orgName, collections) {
  const rawOrgKey = c.randomBytes(64);
  const orgKeyForOwner = await wrapRsa(rawOrgKey, owner.publicKey);
  const defColName = await c.encryptV1(new TextEncoder().encode('Default'), rawOrgKey);
  const org = await reqJson(`${VW_URL}/api/organizations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      name: orgName,
      billingEmail: owner.email,
      collectionName: defColName,
      key: orgKeyForOwner,
      planType: 0,
      keys: {
        publicKey: c.bytesToBase64(owner.pubSpki),
        encryptedPrivateKey: await c.encryptV1(c.randomBytes(32), rawOrgKey),
      },
    }),
  });
  const orgId = org.id;

  const colIds = {};
  for (const col of collections) {
    const created = await reqJson(`${VW_URL}/api/organizations/${orgId}/collections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
      body: JSON.stringify({
        name: await c.encryptV1(new TextEncoder().encode(col.name), rawOrgKey),
        externalId: null,
        groups: [],
        users: [],
      }),
    });
    colIds[col.key] = created.id;
  }

  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/invite`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      emails: [member.email],
      type: 2,
      accessAll: false,
      collections: collections.map((col) => ({
        id: colIds[col.key],
        readOnly: Boolean(col.readOnly),
        hidePasswords: Boolean(col.hidePasswords),
        manage: false,
      })),
    }),
  });

  const usersRes = await reqJson(`${VW_URL}/api/organizations/${orgId}/users`, {
    headers: { Authorization: `Bearer ${owner.token}` },
  });
  const memberOrgUser = (usersRes?.data || []).find((u) => u.email?.toLowerCase() === member.email.toLowerCase());
  if (!memberOrgUser) throw new Error(`Invited member not found in org ${orgName}`);

  const inviteToken = await getInviteToken(member.email, orgId);
  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/${memberOrgUser.id}/accept`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${member.token}` },
    body: JSON.stringify({ token: inviteToken }),
  });

  const pubKeyRes = await reqJson(`${VW_URL}/api/users/${memberOrgUser.userId}/public-key`, {
    headers: { Authorization: `Bearer ${owner.token}` },
  });
  const memberPubSpki = c.base64ToBytes(pubKeyRes.publicKey);
  const memberPubKey = await crypto.subtle.importKey(
    'spki',
    memberPubSpki,
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    false,
    ['encrypt'],
  );
  const orgKeyForMember = await wrapRsa(rawOrgKey, memberPubKey);

  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/${memberOrgUser.id}/confirm`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ key: orgKeyForMember }),
  });

  return { id: orgId, name: orgName, rawOrgKey, colIds, memberOrgUserId: memberOrgUser.id };
}

async function encStr(val, key) {
  return c.encryptV1(new TextEncoder().encode(val), key);
}

async function makeUri(uri, key) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(uri)));
  return {
    uri: await encStr(uri, key),
    uriChecksum: await encStr(c.bytesToBase64(digest), key),
    match: null,
  };
}

async function createSharedLogin(owner, org, colKey, spec) {
  const k = org.rawOrgKey;
  const cipher = {
    organizationId: org.id,
    collectionIds: [org.colIds[colKey]],
    type: 1,
    name: await encStr(spec.name, k),
    notes: spec.notes ? await encStr(spec.notes, k) : null,
    favorite: false,
    reprompt: spec.reprompt ?? 0,
    login: {
      username: spec.username ? await encStr(spec.username, k) : null,
      password: spec.password ? await encStr(spec.password, k) : null,
      totp: spec.totp ? await encStr(spec.totp, k) : null,
      uris: spec.uri ? [await makeUri(spec.uri, k)] : [],
    },
  };
  const created = await reqJson(`${VW_URL}/api/ciphers/create`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ cipher, collectionIds: [org.colIds[colKey]] }),
  });
  return { id: created.id, ...spec };
}

async function createPersonalLogin(user, spec) {
  const k = user.rawUserKey;
  const cipher = {
    type: 1,
    name: await encStr(spec.name, k),
    notes: null,
    favorite: false,
    reprompt: spec.reprompt ?? 0,
    login: {
      username: spec.username ? await encStr(spec.username, k) : null,
      password: spec.password ? await encStr(spec.password, k) : null,
      totp: null,
      uris: spec.uri ? [await makeUri(spec.uri, k)] : [],
    },
  };
  const created = await reqJson(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${user.token}` },
    body: JSON.stringify(cipher),
  });
  return { id: created.id, ...spec };
}

async function main() {
  await waitForAlive(`${VW_URL}/alive`, 'Vaultwarden');
  await waitForAlive(`${MAIL_URL}/api/v1/messages`, 'Mailpit');

  const suffix = crypto.randomBytes(4).toString('hex');
  const owner = await makeUser(`owner-${suffix}@qa.test`, randPass('Owner'), 'QA Owner');
  const member = await makeUser(`member-${suffix}@qa.test`, randPass('Member'), 'QA Member');
  console.log('[setup-vw] created owner and member accounts');

  const openOrg = await createOrgWithMember(owner, member, 'QA Open Collective', [
    { key: 'view', name: 'Open View', readOnly: true, hidePasswords: false },
    { key: 'hidden', name: 'Open Hidden', readOnly: true, hidePasswords: true },
  ]);
  const closedOrg = await createOrgWithMember(owner, member, 'QA Closed Org', [
    { key: 'closed', name: 'Closed Col', readOnly: true, hidePasswords: false },
  ]);

  const personal = await createPersonalLogin(member, {
    name: 'Personal QA App',
    username: 'akane+qa@example.test',
    password: randPass('Personal'),
    uri: `${APP_HTTPS}/login`,
  });

  const personalHttp = await createPersonalLogin(member, {
    name: 'HTTP QA App',
    username: 'http-user@example.test',
    password: randPass('HttpOnly'),
    uri: `${APP_HTTP}/login`,
  });

  const personalNeighbour = await createPersonalLogin(member, {
    name: 'Portal QA App',
    username: 'portal-user@example.test',
    password: randPass('Portal'),
    uri: `${PORTAL_HTTPS}/login`,
  });

  const personalWww = await createPersonalLogin(member, {
    name: 'WWW QA App',
    username: 'www-user@example.test',
    password: randPass('WwwPass'),
    uri: `${WWW_HTTPS}/login`,
  });

  const personalReprompt = await createPersonalLogin(member, {
    name: 'Reprompt QA App',
    username: 'reprompt-user@example.test',
    password: randPass('Reprompt'),
    uri: `${APP_HTTPS}/login`,
    reprompt: 1,
  });

  const personalSyncEdit = await createPersonalLogin(member, {
    name: 'SyncEdit QA App',
    username: 'sync-user@example.test',
    password: randPass('SyncOld'),
    uri: `${APP_HTTPS}/login`,
  });

  const sharedOpen = await createSharedLogin(owner, openOrg, 'view', {
    name: 'Open Shared App',
    username: 'shared-open@example.test',
    password: randPass('SharedOpen'),
    uri: `${APP_HTTPS}/login`,
  });

  const sharedHidden = await createSharedLogin(owner, openOrg, 'hidden', {
    name: 'Hidden Shared App',
    username: 'shared-hidden@example.test',
    password: randPass('SharedHidden'),
    uri: `${APP_HTTPS}/login`,
    totp: 'JBSWY3DPEHPK3PXP',
  });

  const sharedClosed = await createSharedLogin(owner, closedOrg, 'closed', {
    name: 'Closed Org App',
    username: 'shared-closed@example.test',
    password: randPass('SharedClosed'),
    uri: `${APP_HTTPS}/login`,
  });

  // Verify Vaultwarden itself returns viewPassword: false for sharedHidden
  const sync = await reqJson(`${VW_URL}/api/sync`, {
    headers: { Authorization: `Bearer ${member.token}` },
  });
  const hiddenCipher = (sync?.ciphers || []).find((x) => x.id === sharedHidden.id);
  if (!hiddenCipher || hiddenCipher.viewPassword !== false) {
    throw new Error(`Expected Vaultwarden viewPassword=false for sharedHidden, got ${hiddenCipher?.viewPassword}`);
  }
  console.log('[setup-vw] verified member sync: 6 personal, 3 shared, viewPassword=false confirmed');

  const fixture = {
    vwUrl: VW_URL,
    httpsPort: HTTPS_PORT,
    httpPort: HTTP_PORT,
    member: {
      email: member.email,
      password: member.password,
      token: member.token,
      rawUserKeyB64: c.bytesToBase64(member.rawUserKey),
    },
    openOrg: { id: openOrg.id, name: openOrg.name },
    closedOrg: { id: closedOrg.id, name: closedOrg.name },
    items: {
      personal,
      personalHttp,
      personalNeighbour,
      personalWww,
      personalReprompt,
      personalSyncEdit,
      sharedOpen,
      sharedHidden,
      sharedClosed,
    },
  };
  fs.writeFileSync(path.join(OUT_DIR, 'qa-fixture.json'), JSON.stringify(fixture, null, 2) + '\n');
  console.log('[setup-vw] wrote qa-fixture.json');
}

main().catch((err) => {
  console.error('[setup-vw] FAILED:', err);
  process.exit(1);
});
