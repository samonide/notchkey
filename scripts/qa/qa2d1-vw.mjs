// Vaultwarden 1.38.0 provisioning helper for independent Step 2d1 QA.
// Uses esbuild to bundle ONLY src/crypto/* encoders to produce valid server ciphertexts.
// Made-up accounts and runtime-generated secrets only.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');

let cachedCrypto = null;

export async function loadVaultCrypto() {
  if (cachedCrypto) return cachedCrypto;
  const outfile = path.join(ROOT, 'out', 'qa2d1-crypto-bundle.mjs');
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
        export * from './src/crypto/vault.ts';
        export * from './src/api/client.ts';
      `,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile,
  });
  cachedCrypto = await import(outfile);
  return cachedCrypto;
}

function must(cond, msg) {
  if (!cond) throw new Error('VW helper failed: ' + msg);
}

export async function waitForVaultwarden(baseUrl, timeoutMs = 60000) {
  const base = baseUrl.replace(/\/+$/, '');
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const r = await fetch(`${base}/alive`, { signal: AbortSignal.timeout(3000) });
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error('Vaultwarden did not become ready');
}

export async function registerVwAccount(baseUrl, { email, password, v2 = false, kdf = { kdf: 0, iterations: 600000 } }) {
  const c = await loadVaultCrypto();
  const base = baseUrl.replace(/\/+$/, '');
  const mk = await c.deriveMasterKey(password, email, kdf);
  const stretched = await c.stretchMasterKey(mk);
  const masterPasswordHash = await c.hashMasterPassword(mk, password);

  let rawUserKey;
  if (v2) {
    const kid = c.randomBytes(16);
    const k = c.randomBytes(32);
    const rawCose = c.cborEncode(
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
    rawUserKey = c.randomBytes(64);
  }

  const userSymmetricKey = await c.encryptV1(rawUserKey, stretched);
  const rsaPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));
  const encryptedPrivateKey = v2
    ? '7.' + c.bytesToBase64(await c.wrapV1KeyWithV2(privPkcs8, rawUserKey))
    : await c.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetch(`${base}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA Account', receiveMarketingEmails: false }),
  });
  must(verRes.ok, `send-verification-email HTTP ${verRes.status}`);
  const emailVerificationToken = (await verRes.text()).replace(/^"|"$/g, '');

  const finishRes = await fetch(`${base}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA Account',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.kdf === 1 ? kdf.memory : null,
      kdfParallelism: kdf.kdf === 1 ? kdf.parallelism : null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: c.bytesToBase64(pubSpki), encryptedPrivateKey },
      ...(v2 && {
        accountKeys: {
          userKeyEncryptedAccountPrivateKey: encryptedPrivateKey,
          accountPublicKey: c.bytesToBase64(pubSpki),
          publicKeyEncryptionKeyPair: {
            wrappedPrivateKey: encryptedPrivateKey,
            publicKey: c.bytesToBase64(pubSpki),
            signedPublicKey: 'filler',
          },
          signatureKeyPair: {
            signatureAlgorithm: 'ed25519',
            wrappedSigningKey: '7.filler',
            verifyingKey: 'filler',
          },
          securityState: { securityState: 'filler', securityVersion: 2 },
        },
      }),
    }),
  });
  must(finishRes.ok, `register/finish HTTP ${finishRes.status}`);

  const tok = await c.requestPasswordToken({
    serverUrl: base,
    email,
    passwordHash: masterPasswordHash,
    deviceId: crypto.randomUUID(),
  });
  return {
    email,
    password,
    v2,
    kdf,
    rawUserKey,
    userKey: { version: v2 ? 2 : 1, rawKey: rawUserKey },
    accessToken: tok.accessToken,
    pubSpki,
    privPkcs8,
  };
}

export async function buildCipherBody(acct, spec) {
  const c = await loadVaultCrypto();
  const type = spec.type ?? 1;
  const name = spec.name ?? 'Unnamed Item';
  const username = spec.username ?? '';
  const password = spec.password ?? '';
  const totp = spec.totp ?? '';
  const notes = spec.notes ?? '';
  const uris = Array.isArray(spec.uris) ? spec.uris : [];
  const fields = Array.isArray(spec.fields) ? spec.fields : [];
  const reprompt = spec.reprompt ?? 0;
  const favorite = Boolean(spec.favorite);
  const passwordRevisionDate = spec.passwordRevisionDate ?? null;
  const fido2Credentials = spec.fido2Credentials ?? null;
  const forceV1 = Boolean(spec.forceV1);

  if (acct.v2 && !forceV1) {
    const cipherKey = c.randomBytes(64);
    const wrappedKey = '7.' + c.bytesToBase64(await c.wrapV1KeyWithV2(cipherKey, acct.rawUserKey));
    const mapEntries = [['name', name]];
    if (notes) mapEntries.push(['notes', notes]);
    if (fields.length > 0) {
      mapEntries.push([
        'fields',
        fields.map((f) => {
          const fe = [
            ['name', f.name ?? ''],
            ['type', f.type ?? 0],
          ];
          if (f.value !== undefined && f.value !== null) fe.push(['value', f.value]);
          if (f.linkedId !== undefined && f.linkedId !== null) fe.push(['linkedId', f.linkedId]);
          return new Map(fe);
        }),
      ]);
    }
    const td = [['type', type === 1 ? 'login' : 'note']];
    if (type === 1) {
      if (username) td.push(['username', username]);
      if (password) td.push(['password', password]);
      if (totp) td.push(['totp', totp]);
      if (passwordRevisionDate) td.push(['passwordRevisionDate', passwordRevisionDate]);
      if (fido2Credentials) {
        td.push([
          'fido2Credentials',
          fido2Credentials.map((cred) =>
            cred instanceof Map ? cred : new Map(Object.entries(cred)),
          ),
        ]);
      }
      if (uris.length > 0) {
        td.push([
          'uris',
          uris.map((u) => {
            const raw = typeof u === 'string' ? { uri: u, match: null } : u;
            return new Map([
              ['uri', raw.uri],
              ['match', raw.match ?? null],
            ]);
          }),
        ]);
      }
      mapEntries.push(['typeData', new Map(td)]);
    }
    const { envelope, key: cek } = await c.sealV2Item(new Map(mapEntries));
    const wrappedCek = await c.encryptV1(cek, cipherKey);
    const enc = (s) => c.encryptV1(c.utf8ToBytes(s), cipherKey);
    const body = {
      type,
      reprompt,
      favorite,
      key: wrappedKey,
      name: await enc(name),
      ...(notes ? { notes: await enc(notes) } : {}),
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope: c.bytesToBase64(envelope),
      }),
      ...(type === 1
        ? {
            login: {
              ...(username ? { username: await enc(username) } : {}),
              ...(password ? { password: await enc(password) } : {}),
              ...(totp ? { totp: await enc(totp) } : {}),
              ...(passwordRevisionDate ? { passwordRevisionDate } : {}),
              ...(fido2Credentials ? { fido2Credentials } : {}),
              uris: await Promise.all(
                uris.map(async (u) => {
                  const raw = typeof u === 'string' ? { uri: u, match: null } : u;
                  return { uri: await enc(raw.uri), match: raw.match ?? null };
                }),
              ),
            },
          }
        : {}),
      ...(spec.id ? { id: spec.id } : {}),
      ...(spec.organizationId !== undefined ? { organizationId: spec.organizationId } : {}),
      ...(spec.viewPassword !== undefined ? { viewPassword: spec.viewPassword } : {}),
      ...(spec.deletedDate ? { deletedDate: spec.deletedDate } : {}),
    };
    return body;
  }

  // V1 item
  const enc = (s) => c.encryptV1(c.utf8ToBytes(s), acct.rawUserKey);
  const encFields = [];
  for (const f of fields) {
    encFields.push({
      name: await enc(f.name ?? ''),
      type: f.type ?? 0,
      ...(f.value !== undefined && f.value !== null ? { value: await enc(String(f.value)) } : {}),
      ...(f.linkedId !== undefined && f.linkedId !== null ? { linkedId: f.linkedId } : {}),
    });
  }
  const encUris = [];
  for (const u of uris) {
    const raw = typeof u === 'string' ? { uri: u, match: null } : u;
    const entry = { uri: await enc(raw.uri), match: raw.match ?? null };
    if (raw.uriChecksum) entry.uriChecksum = await enc(raw.uriChecksum);
    encUris.push(entry);
  }
  return {
    type,
    reprompt,
    favorite,
    name: await enc(name),
    ...(notes ? { notes: await enc(notes) } : {}),
    ...(encFields.length > 0 ? { fields: encFields } : {}),
    ...(type === 1
      ? {
          login: {
            ...(username ? { username: await enc(username) } : {}),
            ...(password ? { password: await enc(password) } : {}),
            ...(totp ? { totp: await enc(totp) } : {}),
            ...(passwordRevisionDate ? { passwordRevisionDate } : {}),
            ...(fido2Credentials ? { fido2Credentials } : {}),
            uris: encUris,
          },
        }
      : type === 2
        ? { secureNote: { type: 0 } }
        : {}),
    ...(spec.id ? { id: spec.id } : {}),
    ...(spec.organizationId !== undefined ? { organizationId: spec.organizationId } : {}),
    ...(spec.viewPassword !== undefined ? { viewPassword: spec.viewPassword } : {}),
    ...(spec.deletedDate ? { deletedDate: spec.deletedDate } : {}),
  };
}

export async function createVwCipher(baseUrl, acct, spec) {
  const base = baseUrl.replace(/\/+$/, '');
  const body = await buildCipherBody(acct, spec);
  const res = await fetch(`${base}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${acct.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`VW helper failed: POST /api/ciphers HTTP ${res.status}: ${await res.text().catch(() => '')}`);
  }
  return res.json();
}

export async function updateVwCipher(baseUrl, acct, cipherId, spec) {
  const base = baseUrl.replace(/\/+$/, '');
  const body = await buildCipherBody(acct, spec);
  const res = await fetch(`${base}/api/ciphers/${encodeURIComponent(cipherId)}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${acct.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`VW helper failed: PUT /api/ciphers/${cipherId} HTTP ${res.status}: ${await res.text().catch(() => '')}`);
  }
  return res.json();
}

export async function deleteVwCipher(baseUrl, acct, cipherId) {
  const base = baseUrl.replace(/\/+$/, '');
  const res = await fetch(`${base}/api/ciphers/${encodeURIComponent(cipherId)}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${acct.accessToken}` },
  });
  must(res.ok, `DELETE /api/ciphers/${cipherId} HTTP ${res.status}`);
}

/**
 * Attempts to create a real Vaultwarden org + collection + shared login with hidePasswords=true.
 * Returns { ok: true, orgId, cipherId } or { ok: false, reason }.
 */
export async function tryCreateRealSharedHiddenCipher(baseUrl, acct, spec) {
  const c = await loadVaultCrypto();
  const base = baseUrl.replace(/\/+$/, '');
  const orgSymKey = c.randomBytes(64);
  const pubKey = await crypto.subtle.importKey(
    'spki',
    acct.pubSpki,
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    false,
    ['encrypt'],
  );
  const wrappedOrgKeyBuf = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, orgSymKey);
  const wrappedOrgKey = '4.' + c.bytesToBase64(new Uint8Array(wrappedOrgKeyBuf));
  const orgKeyB64 = wrappedOrgKey;

  const orgRes = await fetch(`${base}/api/organizations`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${acct.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'QA Org',
      billingEmail: acct.email,
      key: orgKeyB64,
      collectionName: await c.encryptV1(c.utf8ToBytes('QA Shared'), orgSymKey),
      planType: 0,
    }),
  });
  if (!orgRes.ok) {
    return { ok: false, reason: `POST /api/organizations HTTP ${orgRes.status}` };
  }
  const org = await orgRes.json();
  const orgId = org.id || org.Id;

  const colRes = await fetch(`${base}/api/organizations/${encodeURIComponent(orgId)}/collections`, {
    headers: { Authorization: `Bearer ${acct.accessToken}` },
  });
  if (!colRes.ok) {
    return { ok: false, reason: `GET org collections HTTP ${colRes.status}` };
  }
  const colBody = await colRes.json();
  const colId = (colBody.data || colBody.Data || [])[0]?.id;
  if (!colId) {
    return { ok: false, reason: 'No default collection returned for org' };
  }

  const encOrg = (s) => c.encryptV1(c.utf8ToBytes(s), orgSymKey);
  const cipherRes = await fetch(`${base}/api/ciphers/create`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${acct.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      cipher: {
        type: 1,
        organizationId: orgId,
        name: await encOrg(spec.name),
        login: {
          username: await encOrg(spec.username),
          password: await encOrg(spec.password),
          totp: spec.totp ? await encOrg(spec.totp) : null,
          uris: [{ uri: await encOrg(spec.uri || 'https://shared-real.example.test/'), match: null }],
        },
        fields: spec.hiddenVal
          ? [{ name: await encOrg('Shared Secret'), value: await encOrg(spec.hiddenVal), type: 1 }]
          : [],
      },
      collectionIds: [colId],
    }),
  });
  if (!cipherRes.ok) {
    return { ok: false, reason: `POST /api/ciphers/create HTTP ${cipherRes.status}` };
  }
  const created = await cipherRes.json();
  return { ok: true, orgId, cipherId: created.id || created.Id, colId };
}
