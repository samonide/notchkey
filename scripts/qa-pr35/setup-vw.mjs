// Seeds made-up accounts, orgs, and personal/shared logins against real Vaultwarden 1.38.0 for PR #35 Delta QA.
// Never prints secrets or tokens.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const MAIL_URL = (process.env.MAILPIT_URL || 'http://127.0.0.1:8025').replace(/\/+$/, '');
const OUT_DIR = path.resolve(process.env.OUT_DIR || path.join(ROOT, 'out', 'qa-pr35'));
fs.mkdirSync(OUT_DIR, { recursive: true });

const helperOut = path.join(ROOT, 'out', 'qa-pr35-crypto-helper.mjs');
fs.mkdirSync(path.dirname(helperOut), { recursive: true });
await esbuild.build({
  stdin: {
    contents: `export * from './src/crypto/bytes.ts'; export * from './src/crypto/kdf.ts'; export * from './src/crypto/enc-v1.ts';`,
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

async function waitForAlive(url, label) {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(url); if (r.ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${label} did not become ready at ${url}`);
}
async function reqJson(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { 'Bitwarden-Client-Version': '2026.11.2', 'Bitwarden-Client-Name': 'web', ...(opts.headers || {}) },
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${opts.method || 'GET'} ${new URL(url).pathname} failed (${res.status}): ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}
async function makeUser(email, password, name) {
  const mk = await c.deriveMasterKey(password, email, KDF);
  const stretched = await c.stretchMasterKey(mk);
  const masterPasswordHash = await c.hashMasterPassword(mk, password);
  const rawUserKey = c.randomBytes(64);
  const userSymmetricKey = await c.encryptV1(rawUserKey, stretched);
  const rsaPair = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));
  const encryptedPrivateKey = await c.encryptV1(privPkcs8, rawUserKey);
  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name, receiveMarketingEmails: false }),
  });
  if (!verRes.ok) throw new Error(`send-verification-email failed: ${verRes.status}`);
  const emailVerificationToken = (await verRes.text()).replace(/^"|"$/g, '');
  await reqJson(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email, name, masterPasswordHash, masterPasswordHint: null, emailVerificationToken,
      kdf: KDF.kdf, kdfIterations: KDF.iterations, kdfMemory: null, kdfParallelism: null,
      userSymmetricKey, userAsymmetricKeys: { publicKey: c.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  const form = new URLSearchParams({
    grant_type: 'password', username: email, password: masterPasswordHash,
    scope: 'api offline_access', client_id: 'web', deviceType: '9',
    deviceIdentifier: crypto.randomUUID(), deviceName: 'qa-pr35-delta',
  });
  const tok = await reqJson(`${VW_URL}/identity/connect/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString(),
  });
  return { email, password, rawUserKey, pubKey: rsaPair.publicKey, token: tok.access_token };
}
const encStr = (text, key) => c.encryptV1(c.utf8ToBytes(text), key);
const rsaWrap = async (raw, pubKey) => `4.${c.bytesToBase64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, raw)))}`;
async function makeUri(uri, key) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.utf8ToBytes(uri)));
  return { uri: await encStr(uri, key), uriChecksum: await encStr(c.bytesToBase64(digest), key), match: null };
}
async function waitForInviteEmail(recipient) {
  for (let i = 0; i < 60; i++) {
    const data = await reqJson(`${MAIL_URL}/api/v1/messages?limit=50`);
    const msgs = (data?.messages || []).filter((m) => (m.To || []).some((t) => String(t.Address).toLowerCase() === recipient.toLowerCase()));
    if (msgs.length > 0) {
      const full = await reqJson(`${MAIL_URL}/api/v1/message/${msgs[0].ID}`);
      const body = `${full.Text || ''}\n${full.HTML || ''}`;
      const orgUserId = body.match(/organizationUserId=([0-9a-f-]{36})/i)?.[1];
      const token = body.match(/token=([A-Za-z0-9._~%-]+)/i)?.[1];
      if (orgUserId && token) return { orgUserId, token: decodeURIComponent(token) };
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`No invite email arrived for ${recipient}`);
}
async function createOrgWithMember(owner, member, orgName, collections) {
  const rawOrgKey = c.randomBytes(64);
  const ownerOrgKey = await rsaWrap(rawOrgKey, owner.pubKey);
  const orgRsa = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const orgPub = new Uint8Array(await crypto.subtle.exportKey('spki', orgRsa.publicKey));
  const orgPriv = new Uint8Array(await crypto.subtle.exportKey('pkcs8', orgRsa.privateKey));
  const org = await reqJson(`${VW_URL}/api/organizations`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      name: orgName, billingEmail: owner.email, collectionName: await encStr('Default', rawOrgKey),
      key: ownerOrgKey, keys: { publicKey: c.bytesToBase64(orgPub), encryptedPrivateKey: await c.encryptV1(orgPriv, rawOrgKey) }, planType: 0,
    }),
  });
  const colIds = {};
  for (const col of collections) {
    const created = await reqJson(`${VW_URL}/api/organizations/${org.id}/collections`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
      body: JSON.stringify({ name: await encStr(col.name, rawOrgKey), externalId: null, groups: [], users: [] }),
    });
    colIds[col.key] = created.id;
  }
  await reqJson(`${VW_URL}/api/organizations/${org.id}/users/invite`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({
      emails: [member.email], type: 2, accessSecretsManager: false,
      permissions: { accessBusinessPortal: false, accessEventLogs: false, accessImportExport: false, accessReports: false, createNewCollections: false, editAnyCollection: false, deleteAnyCollection: false, manageGroups: false, managePolicies: false, manageSso: false, manageUsers: false, manageResetPassword: false, manageScim: false },
      collections: collections.map((col) => ({ id: colIds[col.key], readOnly: col.readOnly ?? true, hidePasswords: col.hidePasswords ?? false, manage: false })),
    }),
  });
  const invite = await waitForInviteEmail(member.email);
  await reqJson(`${VW_URL}/api/organizations/${org.id}/users/${invite.orgUserId}/accept`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${member.token}` },
    body: JSON.stringify({ token: invite.token }),
  });
  await reqJson(`${VW_URL}/api/organizations/${org.id}/users/${invite.orgUserId}/confirm`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ key: await rsaWrap(rawOrgKey, member.pubKey) }),
  });
  return { id: org.id, name: orgName, rawOrgKey, colIds };
}
async function createSharedLogin(owner, org, colKey, spec) {
  const k = org.rawOrgKey;
  const cipher = {
    type: 1, organizationId: org.id, name: await encStr(spec.name, k), notes: null, favorite: false, reprompt: spec.reprompt ?? 0,
    login: { username: spec.username ? await encStr(spec.username, k) : null, password: spec.password ? await encStr(spec.password, k) : null, totp: spec.totp ? await encStr(spec.totp, k) : null, uris: spec.uri ? [await makeUri(spec.uri, k)] : [] },
  };
  const created = await reqJson(`${VW_URL}/api/ciphers/create`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ cipher, collectionIds: [org.colIds[colKey]] }),
  });
  return { id: created.id, ...spec };
}
async function createPersonalLogin(user, spec) {
  const k = user.rawUserKey;
  const cipher = {
    type: 1, name: await encStr(spec.name, k), notes: null, favorite: false, reprompt: spec.reprompt ?? 0,
    login: { username: spec.username ? await encStr(spec.username, k) : null, password: spec.password ? await encStr(spec.password, k) : null, totp: spec.totp ? await encStr(spec.totp, k) : null, uris: spec.uri ? [await makeUri(spec.uri, k)] : [] },
  };
  const created = await reqJson(`${VW_URL}/api/ciphers`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${user.token}` },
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
  const openOrg = await createOrgWithMember(owner, member, 'QA Open Collective', [
    { key: 'view', name: 'Open View', readOnly: true, hidePasswords: false },
    { key: 'hidden', name: 'Open Hidden', readOnly: true, hidePasswords: true },
    { key: 'unshare', name: 'Owner Only', readOnly: true, hidePasswords: false },
  ]);
  // Note: member is added to 'view' and 'hidden' initially; wait—above invite gave member access to all cols.
  // For unsharing in Point 3, owner deletes the shared cipher OR moves it to a non-member collection (we'll create a separate owner-only collection!).
  const ownerOnlyCol = await reqJson(`${VW_URL}/api/organizations/${openOrg.id}/collections`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` },
    body: JSON.stringify({ name: await encStr('Private Admin', openOrg.rawOrgKey), externalId: null, groups: [], users: [] }),
  });

  const personal = await createPersonalLogin(member, { name: 'Personal Code', username: 'akane+qa@code.test', password: randPass('Personal'), uri: 'https://code.test', totp: 'JBSWY3DPEHPK3PXP' });
  const httpItem = await createPersonalLogin(member, { name: 'HTTP Plain App', username: 'http-user@http.test', password: randPass('HttpOnly'), uri: 'http://http.test' });
  const httpAsk = await createPersonalLogin(member, { name: 'HTTP Ask App', username: 'httpask-user@askhttp.test', password: randPass('HttpAsk'), uri: 'http://askhttp.test', reprompt: 1 });
  const neighbour = await createPersonalLogin(member, { name: 'Rowing Club Shop', username: 'member@qa-club.co.uk', password: randPass('Neighbour'), uri: 'https://shop.qa-club.co.uk' });
  const askItem = await createPersonalLogin(member, { name: 'Master Ask App', username: 'ask-user@ask.test', password: randPass('AskPass'), uri: 'https://ask.test', reprompt: 1 });
  const many1 = await createPersonalLogin(member, { name: 'Alpha Many', username: 'alpha@many.test', password: randPass('ManyAlpha'), uri: 'https://many.test' });
  const many2 = await createPersonalLogin(member, { name: 'Beta Many', username: 'beta@many.test', password: randPass('ManyBeta'), uri: 'https://many.test' });
  const sharedOpen = await createSharedLogin(owner, openOrg, 'view', { name: 'Open Shared Code', username: 'shared-open@code.test', password: randPass('SharedOpen'), uri: 'https://code.test', totp: 'JBSWY3DPEHPK3PXP' });
  const sharedHidden = await createSharedLogin(owner, openOrg, 'hidden', { name: 'Hidden Shared Code', username: 'shared-hidden@code.test', password: randPass('SharedHidden'), uri: 'https://code.test', totp: 'JBSWY3DPEHPK3PXP' });
  const other = await createPersonalLogin(member, { name: 'Other App', username: 'other@other.test', password: randPass('Other'), uri: 'https://other.test' });

  const fixture = {
    vwUrl: VW_URL,
    member: { email: member.email, password: member.password, token: member.token, rawUserKeyB64: c.bytesToBase64(member.rawUserKey) },
    owner: { email: owner.email, token: owner.token },
    openOrg: { id: openOrg.id, name: openOrg.name, rawOrgKeyB64: c.bytesToBase64(openOrg.rawOrgKey), viewColId: openOrg.colIds.view, privateColId: ownerOnlyCol.id },
    items: { personal, httpItem, httpAsk, neighbour, askItem, many1, many2, sharedOpen, sharedHidden, other },
  };
  fs.writeFileSync(path.join(OUT_DIR, 'qa-fixture.json'), JSON.stringify(fixture, null, 2) + '\n');
  console.log('[setup-vw] wrote delta qa-fixture.json');
}
main().catch((e) => { console.error(e); process.exit(1); });
