// QA fixture seeding against a real Vaultwarden 1.38.0 container.
// Uses only made-up accounts and test data. Never logs secrets or tokens.
import crypto from 'node:crypto';

export const KDF = {
  pbkdf2: { kdf: 0, iterations: 600000 },
  argonStrong: { kdf: 1, iterations: 3, memory: 64, parallelism: 4 },
  argonWeak: { kdf: 1, iterations: 2, memory: 16, parallelism: 2 },
};

export function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

function fetchT(url, init = {}) {
  return fetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(20000) });
}

export function normalizeBase(url) {
  return String(url).replace(/\/+$/, '');
}

export async function waitForServer(url, timeoutMs = 60000) {
  const base = normalizeBase(url);
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetchT(base + '/alive', { signal: AbortSignal.timeout(3000) });
      if (res.ok) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error('Vaultwarden did not become ready');
}

export function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotp(secretBase32, nowMs = Date.now()) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(nowMs / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

async function registerAccount(app, vwUrl, { email, password, kdf, v2 }) {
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
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));
  const encryptedPrivateKey = v2
    ? '7.' + app.bytesToBase64(await app.wrapV1KeyWithV2(privPkcs8, rawUserKey))
    : await app.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetchT(vwUrl + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA Test', receiveMarketingEmails: false }),
  });
  assert(verRes.ok, 'send-verification-email failed with status ' + verRes.status);
  const verBody = await verRes.text();
  let emailVerificationToken = verBody.replace(/^"|"$/g, '');
  try {
    const parsed = JSON.parse(verBody);
    if (typeof parsed === 'string') emailVerificationToken = parsed;
    else if (parsed && typeof parsed.token === 'string') emailVerificationToken = parsed.token;
  } catch {}

  const finishRes = await fetchT(vwUrl + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA Test',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.kdf === 1 ? kdf.memory : null,
      kdfParallelism: kdf.kdf === 1 ? kdf.parallelism : null,
      userSymmetricKey,
      userAsymmetricKeys: {
        publicKey: app.bytesToBase64(pubSpki),
        encryptedPrivateKey,
      },
      // The web vault sends accountKeys too. Vaultwarden 1.38.0 only marks the account V2 and
      // enforces the client version when these are present.
      ...(v2 && {
        accountKeys: {
          userKeyEncryptedAccountPrivateKey: encryptedPrivateKey,
          accountPublicKey: app.bytesToBase64(pubSpki),
          publicKeyEncryptionKeyPair: {
            wrappedPrivateKey: encryptedPrivateKey,
            publicKey: app.bytesToBase64(pubSpki),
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
  assert(finishRes.ok, 'register/finish failed with status ' + finishRes.status);

  const prelogin = await app.fetchPrelogin(vwUrl, email);
  const mk2 = await app.deriveMasterKey(password, email, prelogin);
  const stretched2 = await app.stretchMasterKey(mk2);
  const loginHash = await app.hashMasterPassword(mk2, password);
  const tok = await app.requestPasswordToken({
    serverUrl: vwUrl,
    email,
    passwordHash: loginHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, stretched2);
  assert(userKey.version === (v2 ? 2 : 1), 'unexpected user key version');
  const profileRes = await fetchT(vwUrl + '/api/accounts/profile', {
    headers: { Authorization: 'Bearer ' + tok.accessToken },
  });
  assert(profileRes.ok, 'GET /api/accounts/profile failed with status ' + profileRes.status);
  const profile = await profileRes.json();
  const serverSecurityVersion = profile?.accountKeys?.securityState?.securityVersion ?? null;
  const serverPrivateKeyV2 = typeof profile?.privateKey === 'string' && profile.privateKey.startsWith('7.');
  if (v2) {
    assert(serverSecurityVersion === 2, 'server did not mark V2 account: securityVersion=' + serverSecurityVersion);
    assert(serverPrivateKeyV2, 'server did not mark V2 account: privateKey is not a type 7 key');
  }
  return { email, password, kdf, loginHash, accessToken: tok.accessToken, userKey, v2, serverSecurityVersion, serverPrivateKeyV2 };
}

async function createCipher(app, vwUrl, token, userKey, item, v2, brokenKey = null) {
  const key = brokenKey ?? userKey.rawKey;
  let body;
  if (v2 && !brokenKey) {
    const cipherKey = app.randomBytes(64);
    const wrappedKey = '7.' + app.bytesToBase64(await app.wrapV1KeyWithV2(cipherKey, userKey.rawKey));
    const { envelope, key: cek } = await app.sealV2Item(
      new Map([
        ['name', item.name],
        [
          'typeData',
          new Map([
            ['type', 'login'],
            ['username', item.username],
            ['password', item.password],
            ['uris', [new Map([['uri', item.uri], ['match', null]])]],
          ]),
        ],
      ]),
    );
    const wrappedCek = await app.encryptV1(cek, cipherKey);
    body = {
      type: 1,
      key: wrappedKey,
      name: await app.encryptV1(app.utf8ToBytes(item.name), cipherKey),
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope: app.bytesToBase64(envelope),
      }),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(item.username), cipherKey),
        password: await app.encryptV1(app.utf8ToBytes(item.password), cipherKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), cipherKey), match: null }],
      },
    };
  } else {
    body = {
      type: 1,
      name: await app.encryptV1(app.utf8ToBytes(item.name), key),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(item.username), key),
        password: await app.encryptV1(app.utf8ToBytes(item.password), key),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), key), match: null }],
      },
    };
  }
  const res = await fetchT(vwUrl + '/api/ciphers', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  assert(res.ok, 'POST /api/ciphers failed with status ' + res.status);
  const json = await res.json();
  assert(typeof json.id === 'string' && json.id.length > 0, 'cipher response missing id');
  return json.id;
}

async function trashCipher(vwUrl, token, id) {
  const res = await fetchT(vwUrl + '/api/ciphers/' + encodeURIComponent(id), {
    method: 'DELETE',
    headers: { Authorization: 'Bearer ' + token },
  });
  assert(res.ok, 'DELETE /api/ciphers failed with status ' + res.status);
}

async function enableAuthenticator(app, vwUrl, acct) {
  const authRes = await fetchT(vwUrl + '/api/two-factor/get-authenticator', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + acct.accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({ masterPasswordHash: acct.loginHash }),
  });
  assert(authRes.ok, 'get-authenticator failed with status ' + authRes.status);
  const authJson = await authRes.json();
  const inner = authJson.authenticator ?? authJson.Authenticator ?? authJson;
  const secret = inner?.key ?? inner?.Key ?? inner?.secret ?? inner?.Secret;
  assert(typeof secret === 'string' && secret.length >= 16, 'missing TOTP setup key');
  const setupCode = generateTotp(secret, Date.now() - 30_000);
  const body = { masterPasswordHash: acct.loginHash, key: secret, token: setupCode };
  if (authJson.userVerificationToken) body.userVerificationToken = authJson.userVerificationToken;
  const enableRes = await fetchT(vwUrl + '/api/two-factor/authenticator', {
    method: 'PUT',
    headers: { Authorization: 'Bearer ' + acct.accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  assert(enableRes.ok, 'enable authenticator failed with status ' + enableRes.status);
  return secret;
}

async function seedAccount(app, vwUrl, spec) {
  const acct = await registerAccount(app, vwUrl, spec);
  const items = [];
  const wrongKey = spec.items.some((i) => i.kind === 'broken') ? app.randomBytes(64) : null;
  for (const item of spec.items) {
    const id = await createCipher(
      app,
      vwUrl,
      acct.accessToken,
      acct.userKey,
      item,
      acct.v2,
      item.kind === 'broken' ? wrongKey : null,
    );
    items.push({ ...item, id });
  }
  let trashedId = null;
  if (spec.trashItem) {
    trashedId = await createCipher(app, vwUrl, acct.accessToken, acct.userKey, spec.trashItem, acct.v2);
    await trashCipher(vwUrl, acct.accessToken, trashedId);
  }
  let totpSecret = null;
  if (spec.totp) {
    totpSecret = await enableAuthenticator(app, vwUrl, acct);
  }
  return {
    email: acct.email,
    password: acct.password,
    kdf: acct.kdf,
    v2: acct.v2,
    kdfName: acct.kdf.kdf === 0 ? 'PBKDF2' : 'Argon2id',
    serverSecurityVersion: acct.serverSecurityVersion,
    serverPrivateKeyV2: acct.serverPrivateKeyV2,
    totpSecret,
    items,
    trashedId,
  };
}

export async function changeMasterPassword(app, vwUrl, acct, newPassword) {
  const base = normalizeBase(vwUrl);
  const prelogin = await app.fetchPrelogin(base, acct.email);
  assert(
    prelogin.kdf === acct.kdf.kdf &&
      prelogin.iterations === acct.kdf.iterations &&
      (acct.kdf.kdf === 0 ||
        (prelogin.memory === acct.kdf.memory && prelogin.parallelism === acct.kdf.parallelism)),
    'KDF changed unexpectedly for password-change account',
  );
  const oldMk = await app.deriveMasterKey(acct.password, acct.email, prelogin);
  const oldStretched = await app.stretchMasterKey(oldMk);
  const oldLoginHash = await app.hashMasterPassword(oldMk, acct.password);
  const tok = await app.requestPasswordToken({
    serverUrl: base,
    email: acct.email,
    passwordHash: oldLoginHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, oldStretched);
  const newMk = await app.deriveMasterKey(newPassword, acct.email, prelogin);
  const newStretched = await app.stretchMasterKey(newMk);
  const newLoginHash = await app.hashMasterPassword(newMk, newPassword);
  const newWrappedKey = await app.encryptV1(userKey.rawKey, newStretched);
  const res = await fetchT(base + '/api/accounts/password', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + tok.accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      masterPasswordHash: oldLoginHash,
      newMasterPasswordHash: newLoginHash,
      key: newWrappedKey,
    }),
  });
  assert(res.ok, 'POST /api/accounts/password failed with status ' + res.status);
  return newPassword;
}

export async function verifyV2ServerMarking(app, vwUrl, acct) {
  const base = normalizeBase(vwUrl);
  const prelogin = await app.fetchPrelogin(base, acct.email);
  const mk = await app.deriveMasterKey(acct.password, acct.email, prelogin);
  const passwordHash = await app.hashMasterPassword(mk, acct.password);
  const form = new URLSearchParams({
    grant_type: 'password',
    username: acct.email.toLowerCase(),
    password: passwordHash,
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: '2',
    deviceIdentifier: crypto.randomUUID(),
    deviceName: 'notchkey-qa-version-probe',
  });
  const res = await fetchT(base + '/identity/connect/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Bitwarden-Client-Version': '2026.10.0',
    },
    body: form.toString(),
  });
  let body = {};
  try { body = await res.json(); } catch {}
  return { status: res.status, error: body.error || '', description: body.error_description || '' };
}

export async function adminUser(vwUrl, email, action = null) {
  const base = normalizeBase(vwUrl);
  const res = await fetchT(base + '/admin/users/by-mail/' + encodeURIComponent(email));
  assert(res.ok, 'admin get user failed with status ' + res.status);
  const user = await res.json();
  const id = user.id ?? user.Id;
  assert(id, 'admin user response missing id');
  if (!action) return user;
  const act = await fetchT(base + '/admin/users/' + encodeURIComponent(id) + '/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  assert(act.ok, 'admin ' + action + ' failed with status ' + act.status);
  return true;
}

export async function adminConfig(vwUrl, config) {
  const base = normalizeBase(vwUrl);
  if (config === null) {
    const res = await fetchT(base + '/admin/config/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    });
    assert(res.ok, 'admin config delete failed with status ' + res.status);
    return true;
  }
  const res = await fetchT(base + '/admin/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(config),
  });
  assert(res.ok, 'admin config update failed with status ' + res.status);
  return true;
}

export async function seedAll(app, vwUrl) {
  const base = normalizeBase(vwUrl);
  const specs = {
    main: {
      email: 'qa.main@example.test',
      password: 'QaMain-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: true,
      totp: true,
      items: [
        { name: 'Totp Primary', username: 'totp.primary@example.test', password: 'Totp-Primary-42!', uri: 'https://totp-primary.example.test/login' },
        { name: 'Totp Secondary', username: 'totp.secondary@example.test', password: 'Totp-Secondary-77!', uri: 'https://totp-secondary.example.test' },
      ],
    },
    totp2: {
      email: 'qa.totp2@example.test',
      password: 'QaTotp2-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: true,
      totp: true,
      items: [
        { name: 'Keyboard Vault', username: 'keyboard@example.test', password: 'Keyboard-Secret-66!', uri: 'https://keyboard.example.test' },
      ],
    },
    daily: {
      email: 'qa.daily@example.test',
      password: 'QaDaily-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: true,
      items: [
        { name: 'Daily Cloud', username: 'daily.cloud@example.test', password: 'Daily-Secret-42!', uri: 'https://daily-cloud.example.test/login' },
        { name: 'Daily Ledger', username: 'daily.ledger@example.test', password: 'Daily-Secret-77!', uri: 'https://daily-ledger.example.test' },
        { name: 'Daily Notes', username: 'daily.notes@example.test', password: 'Daily-Secret-19!', uri: 'https://daily-notes.example.test' },
      ],
      trashItem: { name: 'Trashed Daily Item', username: 'trash@example.test', password: 'Trash-Secret-00!', uri: 'https://trash.example.test' },
    },
    v1: {
      email: 'qa.v1argon@example.test',
      password: 'QaV1-Argon-Master-2026!',
      kdf: KDF.argonStrong,
      v2: false,
      items: [
        { name: 'Copper Mail', username: 'copper@example.test', password: 'Copper-Secret-11!', uri: 'https://mail.example.test' },
        { name: 'Quiet Ledger', username: 'quiet@example.test', password: 'Quiet-Secret-22!', uri: 'https://quiet.example.test' },
      ],
    },
    v1pbkdf2: {
      email: 'qa.v1pbkdf2@example.test',
      password: 'QaV1-Pbkdf2-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: false,
      items: [
        { name: 'Proxy Race Login', username: 'proxy.race@example.test', password: 'Proxy-Secret-31!', uri: 'https://proxy.example.test' },
      ],
    },
    v2argon: {
      email: 'qa.v2argon@example.test',
      password: 'QaV2-Argon-Master-2026!',
      kdf: KDF.argonStrong,
      v2: true,
      items: [
        { name: 'Argon Cloud', username: 'argon.cloud@example.test', password: 'Argon-Secret-55!', uri: 'https://argon.example.test' },
      ],
    },
    weak: {
      email: 'qa.weak@example.test',
      password: 'QaWeak-Master-2026!',
      kdf: KDF.argonWeak,
      v2: false,
      items: [
        { name: 'Legacy Bank', username: 'legacy.bank@example.test', password: 'Legacy-Secret-88!', uri: 'https://legacy-bank.example.test' },
      ],
    },
    pwchange: {
      email: 'qa.pwchange@example.test',
      password: 'QaPwChange-Old-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: false,
      items: [
        { name: 'Changed Mail', username: 'changed.mail@example.test', password: 'Changed-Secret-51!', uri: 'https://changed-mail.example.test' },
        { name: 'Changed Ledger', username: 'changed.ledger@example.test', password: 'Changed-Secret-52!', uri: 'https://changed-ledger.example.test' },
      ],
    },
    unsupported: {
      email: 'qa.unsupported@example.test',
      password: 'QaUnsupported-Master-2026!',
      kdf: KDF.pbkdf2,
      v2: false,
      items: [],
    },
  };

  const bulkItems = [];
  for (let i = 0; i < 996; i++) {
    const n = String(i).padStart(4, '0');
    bulkItems.push({
      name: 'Bulk Login ' + n,
      username: 'bulk.user.' + n + '@example.test',
      password: 'Bulk-Secret-' + n + '!',
      uri: 'https://bulk-' + n + '.example.test',
    });
  }
  bulkItems.push({
    name: 'Long ' + 'W'.repeat(280) + ' Tail',
    username: 'long.' + 'u'.repeat(100) + '@example.test',
    password: 'Long-Secret-1!',
    uri: 'https://long.example.test',
    kind: 'long',
  });
  bulkItems.push({
    name: '🔐 Café 🚀 家族 🗝️',
    username: 'emoji.user@example.test',
    password: 'Emoji-Secret-2026!',
    uri: 'https://emoji.example.test',
    kind: 'emoji',
  });
  bulkItems.push({
    name: 'تسجيل الدخول الآمن — כניסה מאובטחת',
    username: 'rtl.user@example.test',
    password: 'Rtl-Secret-9!',
    uri: 'https://rtl.example.test',
    kind: 'rtl',
  });
  bulkItems.push({
    name: 'Broken Cipher Item',
    username: 'broken.user@example.test',
    password: 'Broken-Secret-0!',
    uri: 'https://broken.example.test',
    kind: 'broken',
  });
  specs.totpNet = {
    email: 'qa.totp.net@example.test',
    password: 'QaTotpNet-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [{ name: 'Network 2FA Login', username: 'login.net@example.test', password: 'TotpNet-Secret-81!', uri: 'https://totp-net.example.test' }],
  };
  specs.totpLateBack = {
    email: 'qa.totp.lateback@example.test',
    password: 'QaTotpLateBack-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [{ name: 'Late Back Login', username: 'login.lateback@example.test', password: 'TotpLateBack-Secret-82!', uri: 'https://totp-lateback.example.test' }],
  };
  specs.totpBack = {
    email: 'qa.totp.back@example.test',
    password: 'QaTotpBack-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [{ name: 'Back 2FA Login', username: 'login.back@example.test', password: 'TotpBack-Secret-83!', uri: 'https://totp-back.example.test' }],
  };
  specs.totpEscape = {
    email: 'qa.totp.escape@example.test',
    password: 'QaTotpEscape-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [{ name: 'Escape 2FA Login', username: 'login.escape@example.test', password: 'TotpEscape-Secret-84!', uri: 'https://totp-escape.example.test' }],
  };
  specs.empty = {
    email: 'qa.empty@example.test',
    password: 'QaEmpty-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [],
  };
  specs.refuseSso = {
    email: 'qa.refuse.sso@example.test',
    password: 'QaRefuseSso-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'SSO Cached Login', username: 'sso.cached@example.test', password: 'Sso-Secret-71!', uri: 'https://sso.example.test' }],
  };
  specs.refuseUnverified = {
    email: 'qa.refuse.unverified@example.test',
    password: 'QaRefuseUnverified-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'Unverified Cached Login', username: 'unverified.cached@example.test', password: 'Unverified-Secret-72!', uri: 'https://unverified.example.test' }],
  };
  specs.refuseVersion = {
    email: 'qa.refuse.version@example.test',
    password: 'QaRefuseVersion-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    items: [{ name: 'Version Cached Login', username: 'version.cached@example.test', password: 'Version-Secret-73!', uri: 'https://version.example.test' }],
  };
  specs.refuseUnknown = {
    email: 'qa.refuse.unknown@example.test',
    password: 'QaRefuseUnknown-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'Unknown Cached Login', username: 'unknown.cached@example.test', password: 'Unknown-Secret-74!', uri: 'https://unknown.example.test' }],
  };
  specs.refuseDisabled = {
    email: 'qa.refuse.disabled@example.test',
    password: 'QaRefuseDisabled-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'Disabled Cached Login', username: 'disabled.cached@example.test', password: 'Disabled-Secret-75!', uri: 'https://disabled.example.test' }],
  };
  specs.wrongpw = {
    email: 'qa.wrongpw@example.test',
    password: 'QaWrongPw-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'Wrong Password Login', username: 'wrongpw.cached@example.test', password: 'WrongPw-Secret-76!', uri: 'https://wrongpw.example.test' }],
  };
  specs.firstsync = {
    email: 'qa.firstsync@example.test',
    password: 'QaFirstSync-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'First Sync Login', username: 'firstsync.cached@example.test', password: 'FirstSync-Secret-77!', uri: 'https://firstsync.example.test' }],
  };
  specs.ended = {
    email: 'qa.ended@example.test',
    password: 'QaEnded-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [{ name: 'Ended Session Login', username: 'ended.cached@example.test', password: 'Ended-Secret-78!', uri: 'https://ended.example.test' }],
  };
  specs.bulk = {
    email: 'qa.bulk@example.test',
    password: 'QaBulk-Master-2026!',
    kdf: KDF.argonStrong,
    v2: false,
    items: bulkItems,
    trashItem: { name: 'Trashed Bulk Item', username: 'bulk.trash@example.test', password: 'Trash-Bulk-0!', uri: 'https://bulk-trash.example.test' },
  };

  const accounts = {};
  for (const [key, spec] of Object.entries(specs)) {
    accounts[key] = await seedAccount(app, base, spec);
  }
  return accounts;
}

