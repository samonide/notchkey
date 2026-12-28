// Sets up made-up accounts, two organisations, collections, and shared/personal logins
// directly against a real throwaway Vaultwarden 1.38.0 container (+ Mailpit for invite acceptance).
// Never prints secrets or tokens.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const MAIL_URL = (process.env.MAILPIT_URL || 'http://127.0.0.1:8025').replace(/\/+$/, '');
const OUT_DIR = path.resolve(process.env.OUT_DIR || path.join(ROOT, 'out', 'qa-pr32'));
fs.mkdirSync(OUT_DIR, { recursive: true });

const helperOut = path.join(ROOT, 'out', 'qa-pr32-crypto-helper.mjs');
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
const HOST = 'github.com';
const ORG_1_NAME = 'Northwind Homelab';
const ORG_2_NAME = 'Förderverein der Freunde & Ehemaligen <Musikschule> Langenhagen e. V.';

const randPass = (tag) => `${tag}-${crypto.randomBytes(9).toString('base64url')}Aa1!`;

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
    deviceName: 'notchkey-qa-setup',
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
  const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, c.toArrayBuffer(bytes));
  return `4.${c.bytesToBase64(new Uint8Array(ct))}`;
}

async function encText(text, key) {
  return c.encryptV1(c.utf8ToBytes(text), key);
}

async function makeUri(uri, key) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.toArrayBuffer(c.utf8ToBytes(uri))));
  return {
    uri: await encText(uri, key),
    uriChecksum: await encText(c.bytesToBase64(digest), key),
    match: 1,
  };
}

async function getInviteTokenFromMailpit(recipientEmail, orgId) {
  for (let i = 0; i < 40; i++) {
    const list = await reqJson(`${MAIL_URL}/api/v1/messages`);
    for (const msg of list?.messages || []) {
      const toList = (msg.To || []).map((t) => (t.Address || '').toLowerCase());
      if (!toList.includes(recipientEmail.toLowerCase())) continue;
      const full = await reqJson(`${MAIL_URL}/api/v1/message/${msg.ID}`);
      const body = `${full.HTML || ''}\n${full.Text || ''}`;
      if (!body.includes(orgId)) continue;
      const m = body.match(/token=([A-Za-z0-9._-]+)/);
      if (m) return decodeURIComponent(m[1]);
      // Fallback: extract URL fragment token
      const m2 = body.match(/accept-organization[^\s"'<>]*?organizationUserId=([0-9a-f-]+)[^\s"'<>]*?token=([^&"'\s<>]+)/i);
      if (m2) return decodeURIComponent(m2[2]);
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`No invite email found in Mailpit for ${recipientEmail} (org ${orgId})`);
}

async function createOrgWithMember(owner, member, orgName, collectionsSpec) {
  const orgKey = c.randomBytes(64);
  const orgKeyForOwner = await wrapRsa(orgKey, owner.publicKey);
  const defaultColName = await encText('Default collection', orgKey);

  const org = await reqJson(`${VW_URL}/api/organizations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      name: orgName,
      billingEmail: owner.email,
      key: orgKeyForOwner,
      keys: null,
      collectionName: defaultColName,
      planType: 0,
    }),
  });
  const orgId = org.id;

  // Create collections
  const cols = {};
  for (const colSpec of collectionsSpec) {
    const col = await reqJson(`${VW_URL}/api/organizations/${orgId}/collections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
      body: JSON.stringify({
        name: await encText(colSpec.name, orgKey),
        externalId: null,
        groups: [],
        users: [],
      }),
    });
    cols[colSpec.key] = { id: col.id, ...colSpec };
  }

  // Invite member (User=2, accessAll=false)
  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/invite`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      emails: [member.email],
      type: 2,
      accessAll: false,
      collections: Object.values(cols).map((col) => ({
        id: col.id,
        readOnly: col.readOnly,
        hidePasswords: col.hidePasswords,
        manage: false,
      })),
    }),
  });

  // Lookup orgUserId from owner's member list
  const usersRes = await reqJson(`${VW_URL}/api/organizations/${orgId}/users`, {
    headers: { Authorization: `Bearer ${owner.token}` },
  });
  const orgUser = (usersRes?.data || []).find((u) => (u.email || '').toLowerCase() === member.email.toLowerCase());
  if (!orgUser) throw new Error(`Invited member ${member.email} not found in org ${orgId}`);

  // Member accepts using Mailpit invite token
  const inviteToken = await getInviteTokenFromMailpit(member.email, orgId);
  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/${orgUser.id}/accept`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${member.token}` },
    body: JSON.stringify({ token: inviteToken }),
  });

  // Owner fetches member public key and confirms
  const pubRes = await reqJson(`${VW_URL}/api/users/${orgUser.userId}/public-key`, {
    headers: { Authorization: `Bearer ${owner.token}` },
  });
  const memberPubBytes = c.base64ToBytes(pubRes.publicKey);
  const memberPubKey = await crypto.subtle.importKey(
    'spki',
    c.toArrayBuffer(memberPubBytes),
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    false,
    ['encrypt'],
  );
  const orgKeyForMember = await wrapRsa(orgKey, memberPubKey);

  await reqJson(`${VW_URL}/api/organizations/${orgId}/users/${orgUser.id}/confirm`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ key: orgKeyForMember }),
  });

  return { id: orgId, name: orgName, orgKey, cols, memberOrgUserId: orgUser.id };
}

async function createSharedLogin(owner, org, colKey, spec) {
  const itemKey = c.randomBytes(64);
  const fields = [];
  for (const f of spec.fields || []) {
    fields.push({
      type: f.type,
      name: await encText(f.name, itemKey),
      value: await encText(f.value, itemKey),
    });
  }
  const cipher = {
    type: 1,
    organizationId: org.id,
    folderId: null,
    favorite: false,
    reprompt: spec.reprompt ?? 0,
    key: await c.encryptV1(itemKey, org.orgKey),
    name: await encText(spec.name, itemKey),
    notes: spec.notes ? await encText(spec.notes, itemKey) : null,
    fields: fields.length ? fields : null,
    login: {
      username: await encText(spec.username, itemKey),
      password: await encText(spec.password, itemKey),
      totp: spec.totp ? await encText(spec.totp, itemKey) : null,
      uris: spec.uri ? [await makeUri(spec.uri, itemKey)] : [],
    },
  };
  const created = await reqJson(`${VW_URL}/api/ciphers/create`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      cipher,
      collectionIds: [org.cols[colKey].id],
    }),
  });
  return { id: created.id, orgId: org.id, orgName: org.name, ...spec };
}

async function createPersonalLogin(user, spec) {
  const cipher = {
    type: 1,
    organizationId: null,
    folderId: null,
    favorite: false,
    reprompt: spec.reprompt ?? 0,
    name: await encText(spec.name, user.rawUserKey),
    notes: null,
    fields: null,
    login: {
      username: await encText(spec.username, user.rawUserKey),
      password: await encText(spec.password, user.rawUserKey),
      totp: spec.totp ? await encText(spec.totp, user.rawUserKey) : null,
      uris: spec.uri ? [await makeUri(spec.uri, user.rawUserKey)] : [],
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
  const owner = await makeUser(`owner-${suffix}@example.test`, randPass('Owner'), 'QA Owner');
  const member = await makeUser(`member-${suffix}@example.test`, randPass('Member'), 'QA Member');
  console.log('[setup-vw] created owner and member accounts');

  const org1 = await createOrgWithMember(owner, member, ORG_1_NAME, [
    { key: 'view', name: 'Col View', readOnly: true, hidePasswords: false },
    { key: 'hidden', name: 'Col Hidden', readOnly: true, hidePasswords: true },
  ]);
  console.log(`[setup-vw] created org1 (${org1.name})`);

  const org2 = await createOrgWithMember(owner, member, ORG_2_NAME, [
    { key: 'long', name: 'Col Long', readOnly: true, hidePasswords: false },
  ]);
  console.log(`[setup-vw] created org2 (long name, len=${org2.name.length})`);

  const personal = await createPersonalLogin(member, {
    name: 'Personal GitHub',
    username: 'mira.personal@example.test',
    password: randPass('Personal'),
    uri: `https://${HOST}/login`,
    totp: 'JBSWY3DPEHPK3PXP',
  });

  const sharedView = await createSharedLogin(owner, org1, 'view', {
    name: 'Northwind Deploys',
    username: 'nw-deploy-bot',
    password: randPass('NwDeploy'),
    uri: `https://${HOST}/login`,
    totp: 'JBSWY3DPEHPK3PXP',
  });

  const sharedHidden = await createSharedLogin(owner, org1, 'hidden', {
    name: 'Northwind Billing',
    username: 'nw-billing-ro',
    password: randPass('NwHidden'),
    uri: `https://${HOST}/login`,
    totp: 'KRSXG5CTMVRXEZLU',
    notes: 'Invoices arrive on the 3rd.',
    fields: [{ type: 1, name: 'Recovery word', value: randPass('NwRecovery') }],
  });

  const sharedReprompt1 = await createSharedLogin(owner, org1, 'view', {
    name: 'Northwind Vault Ops 1',
    username: 'ops1@northwind.example',
    password: randPass('NwOps1'),
    uri: 'https://ops1.northwind.example/login',
    reprompt: 1,
  });

  const sharedReprompt2 = await createSharedLogin(owner, org1, 'view', {
    name: 'Northwind Vault Ops 2',
    username: 'ops2@northwind.example',
    password: randPass('NwOps2'),
    uri: 'https://ops2.northwind.example/login',
    reprompt: 1,
  });

  const sharedLongList = await createSharedLogin(owner, org2, 'long', {
    name: 'Instrumentenverleih und Notenarchiv',
    username: 'ausleihe@musikschule.example',
    password: randPass('LongList'),
    uri: 'https://verleih.musikschule.example/login',
    totp: 'MFRGGZDFMZTWQ2LK',
  });

  const sharedLongSite = await createSharedLogin(owner, org2, 'long', {
    name: 'Mitgliederverwaltung und Raumbuchung',
    username: 'vorstand-kassenfuehrung+raumbuchung@musikschule.example',
    password: randPass('LongSite'),
    uri: `https://${HOST}/login`,
  });

  // Verify member sees all 6 shared items + 1 personal item in Vaultwarden's real /api/sync
  const sync = await reqJson(`${VW_URL}/api/sync`, {
    headers: { Authorization: `Bearer ${member.token}` },
  });
  const sharedCiphers = (sync?.ciphers || []).filter((x) => x.organizationId);
  const hiddenCipher = sharedCiphers.find((x) => x.id === sharedHidden.id);
  if (sharedCiphers.length !== 6) {
    throw new Error(`Expected 6 shared ciphers in member sync, got ${sharedCiphers.length}`);
  }
  if (!hiddenCipher || hiddenCipher.viewPassword !== false) {
    throw new Error(`Expected Vaultwarden to return viewPassword: false for ${sharedHidden.id}, got ${hiddenCipher?.viewPassword}`);
  }
  console.log('[setup-vw] verified member sync: 6 shared ciphers, viewPassword=false confirmed by Vaultwarden 1.38.0');

  const fixture = {
    host: HOST,
    vwUrl: VW_URL,
    member: { email: member.email, password: member.password },
    ownerToken: owner.token,
    org1: { id: org1.id, name: org1.name, memberOrgUserId: org1.memberOrgUserId },
    org2: { id: org2.id, name: org2.name, memberOrgUserId: org2.memberOrgUserId },
    items: {
      personal,
      sharedView,
      sharedHidden,
      sharedReprompt1,
      sharedReprompt2,
      sharedLongList,
      sharedLongSite,
    },
  };
  fs.writeFileSync(path.join(OUT_DIR, 'qa-fixture.json'), JSON.stringify(fixture, null, 2) + '\n');
  console.log('[setup-vw] wrote qa-fixture.json');
}

main().catch((err) => {
  console.error('[setup-vw] FAILED:', err);
  process.exit(1);
});
