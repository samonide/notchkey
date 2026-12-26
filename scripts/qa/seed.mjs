import crypto from 'node:crypto';

// QA fixture seeding against a real Vaultwarden 1.38.0 container.
// Uses only made-up accounts and test data. Never logs secrets or tokens.

export const KDF = {
  pbkdf2: { kdf: 0, iterations: 600000 },
  argon: { kdf: 1, iterations: 2, memory: 16, parallelism: 2 },
};

export function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

export function normalizeBase(url) {
  return String(url).replace(/\/+$/, '');
}

export async function waitForServer(url, timeoutMs = 60000) {
  const base = normalizeBase(url);
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(base + '/alive');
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

  const verRes = await fetch(vwUrl + '/identity/accounts/register/send-verification-email', {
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

  const finishRes = await fetch(vwUrl + '/identity/accounts/register/finish', {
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
  return { email, password, kdf, loginHash, accessToken: tok.accessToken, userKey, v2 };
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
  const res = await fetch(vwUrl + '/api/ciphers', {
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
  const res = await fetch(vwUrl + '/api/ciphers/' + encodeURIComponent(id), {
    method: 'DELETE',
    headers: { Authorization: 'Bearer ' + token },
  });
  assert(res.ok, 'DELETE /api/ciphers failed with status ' + res.status);
}

async function enableAuthenticator(app, vwUrl, acct) {
  const authRes = await fetch(vwUrl + '/api/two-factor/get-authenticator', {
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
  const enableRes = await fetch(vwUrl + '/api/two-factor/authenticator', {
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
  for (const item of spec.items) {
    const id = await createCipher(app, vwUrl, acct.accessToken, acct.userKey, item, acct.v2);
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
    totpSecret,
    items,
    trashedId,
  };
}

export async function seedAll(app, vwUrl) {
  const base = normalizeBase(vwUrl);
  const accountSpecs = {};

  accountSpecs.main = {
    email: 'qa.main@example.test',
    password: 'QaMain-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [
      { name: 'Aurora Cloud', username: 'aurora.user@example.test', password: 'Aurora-Secret-42!', uri: 'https://aurora.example.test/login' },
      { name: 'Bakery Ledger', username: 'baker@example.test', password: 'Bakery-Secret-77!', uri: 'https://bakery.example.test' },
      { name: 'Cedar Notes', username: 'cedar@example.test', password: 'Cedar-Secret-19!', uri: 'https://cedar.example.test' },
    ],
    trashItem: { name: 'Trashed Main Item', username: 'trash@example.test', password: 'Trash-Secret-00!', uri: 'https://trash.example.test' },
  };

  accountSpecs.v1 = {
    email: 'qa.v1argon@example.test',
    password: 'QaV1-Argon-Master-2026!',
    kdf: KDF.argon,
    v2: false,
    items: [
      { name: 'Copper Mail', username: 'copper@example.test', password: 'Copper-Secret-11!', uri: 'https://mail.example.test' },
      { name: 'Quiet Ledger', username: 'quiet@example.test', password: 'Quiet-Secret-22!', uri: 'https://quiet.example.test' },
    ],
  };

  accountSpecs.v1pbkdf2 = {
    email: 'qa.v1pbkdf2@example.test',
    password: 'QaV1-Pbkdf2-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [
      { name: 'Proxy Race Login', username: 'proxy.race@example.test', password: 'Proxy-Secret-31!', uri: 'https://proxy.example.test' },
    ],
  };

  accountSpecs.v2argon = {
    email: 'qa.v2argon@example.test',
    password: 'QaV2-Argon-Master-2026!',
    kdf: KDF.argon,
    v2: true,
    items: [
      { name: 'Argon Cloud', username: 'argon.cloud@example.test', password: 'Argon-Secret-55!', uri: 'https://argon.example.test' },
    ],
  };

  accountSpecs.totp2 = {
    email: 'qa.totp2@example.test',
    password: 'QaTotp2-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: true,
    totp: true,
    items: [
      { name: 'Keyboard Vault', username: 'keyboard@example.test', password: 'Keyboard-Secret-66!', uri: 'https://keyboard.example.test' },
    ],
  };

  accountSpecs.unsupported = {
    email: 'qa.unsupported@example.test',
    password: 'QaUnsupported-Master-2026!',
    kdf: KDF.pbkdf2,
    v2: false,
    items: [],
  };

  // Bulk account: 1,000 non-trashed items: 996 normal + long + emoji + RTL + 1 broken item.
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
  accountSpecs.bulk = {
    email: 'qa.bulk@example.test',
    password: 'QaBulk-Master-2026!',
    kdf: KDF.argon,
    v2: false,
    items: bulkItems,
    trashItem: { name: 'Trashed Bulk Item', username: 'bulk.trash@example.test', password: 'Trash-Bulk-0!', uri: 'https://bulk-trash.example.test' },
    onProgress: null,
  };

  const accounts = {};
  for (const [key, spec] of Object.entries(accountSpecs)) {
    if (key === 'bulk') {
      // Create the bulk account with a custom loop so the broken item uses a wrong key
      const acct = await registerAccount(app, base, spec);
      const wrongKey = app.randomBytes(64);
      const items = [];
      for (let i = 0; i < spec.items.length; i++) {
        const item = spec.items[i];
        const id = await createCipher(
          app,
          base,
          acct.accessToken,
          acct.userKey,
          item,
          acct.v2,
          item.kind === 'broken' ? wrongKey : null,
        );
        items.push({ ...item, id });
      }
      const trashedId = await createCipher(app, base, acct.accessToken, acct.userKey, spec.trashItem, acct.v2);
      await trashCipher(base, acct.accessToken, trashedId);
      accounts.bulk = {
        email: acct.email,
        password: acct.password,
        kdf: acct.kdf,
        v2: acct.v2,
        kdfName: acct.kdf.kdf === 0 ? 'PBKDF2' : 'Argon2id',
        totpSecret: null,
        items,
        trashedId,
      };
      continue;
    }
    accounts[key] = await seedAccount(app, base, spec);
  }
  return accounts;
}
