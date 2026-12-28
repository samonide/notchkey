// End-to-end protocol & crypto test against a real pinned Vaultwarden 1.38.0 container.
// Designed to run in GitHub Actions (services.vaultwarden). Prints no secrets, tokens, or local paths.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');

// Bundle our real src/ modules so we test the exact production code against Vaultwarden 1.38.0
const bundlePath = path.join(ROOT, 'out', 'test-vw-bundle.mjs');
fs.mkdirSync(path.dirname(bundlePath), { recursive: true });
await esbuild.build({
  stdin: {
    contents: `
      export * from './src/crypto/bytes.ts';
      export * from './src/crypto/kdf.ts';
      export * from './src/crypto/enc-v1.ts';
      export * from './src/crypto/cose.ts';
      export * from './src/crypto/vault.ts';
      export * from './src/api/client.ts';
      export * from './src/background/controller.ts';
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
      const res = await fetch(`${VW_URL}/alive`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('Vaultwarden server did not become ready');
}

// Minimal RFC 6238 TOTP generator for testing Vaultwarden's real authenticator 2FA
function base32Decode(str) {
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

function generateTotp(secretBase32, nowMs = Date.now()) {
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

async function registerAccount({ email, password, kdf, v2 }) {
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);

  // Build user key (V2 COSE_Key or V1 64-byte symmetric key)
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

  // Dummy RSA keypair bytes (valid SPKI/PKCS8 not needed for basic cipher sync, generate real RSA pair)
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

  // Step 1: request registration token (Vaultwarden returns it directly when email verification is off)
  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'Test User', receiveMarketingEmails: false }),
  });
  assert(verRes.ok, `send-verification-email failed: ${verRes.status}`);
  const verBody = await verRes.text();
  const emailVerificationToken = verBody.replace(/^"|"$/g, '');

  // Step 2: finish registration
  const finishRes = await fetch(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'Test User',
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
      // What the web vault sends too. The server then marks the account as V2 and checks the
      // client version. It stores the signature parts without reading them, so fillers will do.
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
  assert(finishRes.ok, `register/finish failed: ${finishRes.status}`);
  return { rawUserKey, masterPasswordHash };
}

async function createCipher(accessToken, userKey, { name, username, password, uri, v2 }) {
  let body;
  if (v2) {
    const cipherKey = app.randomBytes(64);
    const wrappedKey = '7.' + app.bytesToBase64(await app.wrapV1KeyWithV2(cipherKey, userKey.rawKey));
    const { envelope, key: cek } = await app.sealV2Item(
      new Map([
        ['name', name],
        [
          'typeData',
          new Map([
            ['type', 'login'],
            ['username', username],
            ['password', password],
            ['uris', [new Map([['uri', uri], ['match', null]])]],
          ]),
        ],
      ]),
    );
    const wrappedCek = await app.encryptV1(cek, cipherKey);
    body = {
      type: 1,
      key: wrappedKey,
      name: await app.encryptV1(app.utf8ToBytes(name), cipherKey),
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope: app.bytesToBase64(envelope),
      }),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(username), cipherKey),
        password: await app.encryptV1(app.utf8ToBytes(password), cipherKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(uri), cipherKey), match: null }],
      },
    };
  } else {
    body = {
      type: 1,
      name: await app.encryptV1(app.utf8ToBytes(name), userKey.rawKey),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(username), userKey.rawKey),
        password: await app.encryptV1(app.utf8ToBytes(password), userKey.rawKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(uri), userKey.rawKey), match: null }],
      },
    };
  }

  const res = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  assert(res.ok, `POST /api/ciphers failed: ${res.status}`);
}

// In-memory extension storage, so the real background controller can run here
function makeFakeExt() {
  const localMap = new Map();
  const sessionMap = new Map();
  const makeArea = (m) => ({
    async get(keys) {
      const out = {};
      if (!keys) {
        for (const [k, v] of m) out[k] = structuredClone(v);
        return out;
      }
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        if (m.has(k)) out[k] = structuredClone(m.get(k));
      }
      return out;
    },
    async set(itemsObj) {
      for (const [k, v] of Object.entries(itemsObj)) m.set(k, structuredClone(v));
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) m.delete(k);
    },
    async clear() {
      m.clear();
    },
    async setAccessLevel() {},
  });
  const fakeExt = {
    storage: { local: makeArea(localMap), session: makeArea(sessionMap) },
    alarms: { async create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return true; }, async request() { return true; } },
    runtime: { id: 'vw-test', getURL: (p) => `chrome-extension://vw-test/${p}`, sendMessage: async () => {}, onMessage: { addListener() {} } },
  };
  return { fakeExt, localMap, sessionMap };
}

await waitForServer();
console.log('Vaultwarden server is ready.');

const suffix = Date.now();

// 1. V2 account + PBKDF2 + TOTP 2FA
{
  const email = `v2-pbkdf2-${suffix}@example.test`;
  const password = `V2Pass-${suffix}!`;
  const kdf = { kdf: 0, iterations: 600000 };
  await registerAccount({ email, password, kdf, v2: true });

  const prelogin = await app.fetchPrelogin(VW_URL, email);
  assert(prelogin.kdf === 0 && prelogin.iterations === 600000, 'V2 prelogin KDF mismatch');

  const mk = await app.deriveMasterKey(password, email, prelogin);
  const stretched = await app.stretchMasterKey(mk);
  const loginHash = await app.hashMasterPassword(mk, password);
  const deviceId = crypto.randomUUID();

  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: loginHash,
    deviceId,
  });
  const profile = await (
    await fetch(`${VW_URL}/api/accounts/profile`, {
      headers: { Authorization: `Bearer ${tok.accessToken}` },
    })
  ).json();
  assert(
    profile.accountKeys?.securityState?.securityVersion === 2 && profile.privateKey?.startsWith('7.'),
    'the server did not mark this account as V2',
  );
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, stretched);
  assert(userKey.version === 2, 'Expected unwrapped V2 user key');

  await createCipher(tok.accessToken, userKey, {
    name: 'V2 Cloud App',
    username: 'v2alice@example.test',
    password: 'SecretValue123!',
    uri: 'https://cloud.example.test',
    v2: true,
  });

  const sync = await app.fetchSync(VW_URL, tok.accessToken);
  const items = await app.decryptVaultItems(sync.ciphers, userKey, userKey.version);
  assert(items.length === 1 && items[0].name === 'V2 Cloud App', 'V2 sync/decrypt mismatch');
  assert(items[0].username === 'v2alice@example.test', 'V2 username mismatch');
  console.log('  [ok] Vaultwarden 1.38.0: V2 + PBKDF2 login, sync, and decrypt');

  // Enable real Authenticator TOTP 2FA on this account and verify our 2FA flow
  const getAuthRes = await fetch(`${VW_URL}/api/two-factor/get-authenticator`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${tok.accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ masterPasswordHash: loginHash }),
  });
  assert(getAuthRes.ok, `get-authenticator failed: ${getAuthRes.status}`);
  const authJson = await getAuthRes.json();
  const inner = authJson.authenticator ?? authJson.Authenticator ?? authJson;
  const totpSecret = inner?.key ?? inner?.Key ?? inner?.secret ?? inner?.Secret;
  assert(
    typeof totpSecret === 'string' && totpSecret.length >= 16,
    `Missing TOTP setup key (keys: ${Object.keys(authJson).join(',')})`,
  );

  // Use the T-30s step for setup (accepted by Vaultwarden's +/-1 drift window) so the
  // current T step can be used immediately for login without hitting TOTP replay protection.
  const setupCode = generateTotp(totpSecret, Date.now() - 30_000);
  const enableBody = {
    masterPasswordHash: loginHash,
    key: totpSecret,
    token: setupCode,
  };
  if (authJson.userVerificationToken) {
    enableBody.userVerificationToken = authJson.userVerificationToken;
  }
  const enableRes = await fetch(`${VW_URL}/api/two-factor/authenticator`, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${tok.accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(enableBody),
  });
  assert(enableRes.ok, `enable authenticator failed: ${enableRes.status}`);

  // Login without 2FA code must throw TwoFactorRequiredError with supportsAuthenticator=true
  let saw2fa = false;
  try {
    await app.requestPasswordToken({
      serverUrl: VW_URL,
      email,
      passwordHash: loginHash,
      deviceId: crypto.randomUUID(),
    });
  } catch (err) {
    if (err instanceof app.TwoFactorRequiredError && err.supportsAuthenticator) {
      saw2fa = true;
    } else {
      throw err;
    }
  }
  assert(saw2fa, 'Expected TwoFactorRequiredError with authenticator support');

  // Login WITH valid TOTP code succeeds
  const tok2fa = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: loginHash,
    deviceId: crypto.randomUUID(),
    twoFactorCode: generateTotp(totpSecret),
  });
  assert(Boolean(tok2fa.accessToken), '2FA login did not return access token');
  console.log('  [ok] Vaultwarden 1.38.0: real authenticator TOTP 2FA challenge and sign-in');

  // R10: wrong password on real Vaultwarden 1.38.0 must throw AuthError with plain message
  let wrongPwErr = null;
  try {
    await app.requestPasswordToken({
      serverUrl: VW_URL,
      email,
      passwordHash: app.bytesToBase64(new Uint8Array(32)),
      deviceId: crypto.randomUUID(),
    });
  } catch (err) {
    wrongPwErr = err;
  }
  assert(
    wrongPwErr instanceof app.AuthError &&
      wrongPwErr.message === 'Email or master password is wrong.',
    `R10 wrong password expected AuthError("Email or master password is wrong."), got ${wrongPwErr?.constructor?.name}: ${wrongPwErr?.message}`,
  );
  console.log('  [ok] Vaultwarden 1.38.0: R10 wrong password throws plain AuthError');

  // R10: wrong TOTP code on real Vaultwarden 1.38.0 must throw AuthError with plain code message
  let wrong2faErr = null;
  try {
    await app.requestPasswordToken({
      serverUrl: VW_URL,
      email,
      passwordHash: loginHash,
      deviceId: crypto.randomUUID(),
      twoFactorCode: '000000',
    });
  } catch (err) {
    wrong2faErr = err;
  }
  assert(
    wrong2faErr instanceof app.AuthError &&
      wrong2faErr.message === 'That code did not work. Try the current 6-digit code.',
    `R10 wrong 2FA code expected AuthError("That code did not work. Try the current 6-digit code."), got ${wrong2faErr?.constructor?.name}: ${wrong2faErr?.message}`,
  );
  console.log('  [ok] Vaultwarden 1.38.0: R10 wrong 2FA code throws plain AuthError');

  // The whole path through the real background controller, for the same V2 account
  {
    const { fakeExt, sessionMap } = makeFakeExt();
    let online = true;
    let refreshes = 0;
    const ctrl = app.createBackgroundController(fakeExt, async (input, init) => {
      if (!online) throw new TypeError('Failed to fetch');
      if (String(init?.body ?? '').includes('grant_type=refresh_token')) refreshes++;
      return fetch(input, init);
    });
    const showsItem = (res) =>
      res.ok &&
      res.state.screen === 'unlocked' &&
      res.state.items.length === 1 &&
      res.state.items[0].name === 'V2 Cloud App' &&
      res.state.items[0].username === 'v2alice@example.test';
    // Never print a reply: it can hold vault items
    const brief = (res) => (res.ok ? `screen ${res.state.screen}` : res.error);
    const connect = { type: 'connect', serverUrl: VW_URL, email, masterPassword: password, stayDuration: '12h' };
    const unlock = { type: 'unlock', masterPassword: password, stayDuration: '12h' };

    let res = await ctrl.handleMessage(connect);
    assert(!res.ok && res.errorCode === '2fa_required', `V2 setup should ask for a code: ${brief(res)}`);
    // The next step (+30 s) is inside the server's window and was not used yet
    res = await ctrl.handleMessage({
      ...connect,
      twoFactorCode: generateTotp(totpSecret, Date.now() + 30_000),
    });
    assert(res.ok, `V2 setup with code failed: ${brief(res)}`);
    res = await ctrl.handleMessage({ type: 'sync' });
    assert(showsItem(res), `V2 first sync failed: ${brief(res)}`);
    assert(sessionMap.get('userKeyVersion') === 2, 'expected a V2 user key in the session');

    sessionMap.set('accessToken', 'expired');
    res = await ctrl.handleMessage({ type: 'sync' });
    assert(showsItem(res) && !res.state.offline && refreshes === 1, `V2 token refresh failed: ${brief(res)}`);

    res = await ctrl.handleMessage({ type: 'lock' });
    assert(res.ok && res.state.screen === 'locked' && sessionMap.size === 0, 'V2 lock failed');
    res = await ctrl.handleMessage(unlock);
    assert(showsItem(res) && !res.state.offline && refreshes === 2, `V2 online unlock failed: ${brief(res)}`);

    await ctrl.handleMessage({ type: 'lock' });
    online = false;
    res = await ctrl.handleMessage(unlock);
    assert(showsItem(res) && res.state.offline, `V2 offline unlock failed: ${brief(res)}`);
    console.log(
      '  [ok] Vaultwarden 1.38.0: marked V2 account: setup, code, sync, decrypt, token refresh, lock, unlock online and offline',
    );
  }
}

// 2. V1 account + Argon2id
{
  const email = `v1-argon2-${suffix}@example.test`;
  const password = `V1Argon-${suffix}!`;
  const kdf = { kdf: 1, iterations: 2, memory: 16, parallelism: 2 };
  await registerAccount({ email, password, kdf, v2: false });

  const prelogin = await app.fetchPrelogin(VW_URL, email);
  assert(
    prelogin.kdf === 1 && prelogin.memory === 16 && prelogin.parallelism === 2,
    'Argon2id prelogin mismatch',
  );

  const mk = await app.deriveMasterKey(password, email, prelogin);
  const stretched = await app.stretchMasterKey(mk);
  const loginHash = await app.hashMasterPassword(mk, password);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: loginHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, stretched);
  assert(userKey.version === 1, 'Expected unwrapped V1 user key');

  await createCipher(tok.accessToken, userKey, {
    name: 'V1 Argon Login',
    username: 'argonuser@example.test',
    password: 'ArgonSecret456!',
    uri: 'https://argon.example.test',
    v2: false,
  });

  const sync = await app.fetchSync(VW_URL, tok.accessToken);
  const items = await app.decryptVaultItems(sync.ciphers, userKey, userKey.version);
  assert(items.length === 1 && items[0].name === 'V1 Argon Login', 'V1 Argon2id decrypt mismatch');
  console.log('  [ok] Vaultwarden 1.38.0: V1 + Argon2id login, sync, and decrypt');

  // 3. D12: Master password changed elsewhere on real Vaultwarden 1.38.0
  {
    const { fakeExt } = makeFakeExt();

    // R6: weak older Argon2id (2 passes, 16 MiB) pauses before sending password hash
    let tokenCalls = 0;
    const countingFetch = async (input, init) => {
      if (String(input).includes('/connect/token')) tokenCalls++;
      return fetch(input, init);
    };
    const ctrl = app.createBackgroundController(fakeExt, countingFetch);
    const firstConn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email,
      masterPassword: password,
      stayDuration: '12h',
    });
    assert(!firstConn.ok && firstConn.errorCode === 'weak_kdf', `R6 expected weak_kdf for Argon2id 2/16, got: ${JSON.stringify(firstConn)}`);
    assert(tokenCalls === 0, 'R6 must not call /connect/token before confirmation');

    // Mismatched acceptedWeakKdf must stop again without calling /connect/token
    const mismatchConn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email,
      masterPassword: password,
      stayDuration: '12h',
      acceptedWeakKdf: { kdf: 1, iterations: 2, memory: 32, parallelism: 2 },
    });
    assert(!mismatchConn.ok && mismatchConn.errorCode === 'weak_kdf', 'R6 expected stop on KDF mismatch');
    assert(tokenCalls === 0, 'R6 must not call /connect/token on KDF mismatch');

    // Exact confirmed weak KDF proceeds and connects
    const conn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email,
      masterPassword: password,
      stayDuration: '12h',
      acceptedWeakKdf: firstConn.weakKdf,
    });
    assert(conn.ok, `D12/R6 connect failed: ${JSON.stringify(conn)}`);
    assert(tokenCalls === 1, 'Expected exactly one token request after weak KDF confirmation');
    console.log('  [ok] Vaultwarden 1.38.0: R6 weak older Argon2id stops before token request and connects on exact confirmation');
    await ctrl.handleMessage({ type: 'lock' });

    // Change master password on real Vaultwarden 1.38.0
    const newPassword = `V1ArgonNew-${suffix}!`;
    const newMk = await app.deriveMasterKey(newPassword, email, kdf);
    const newStretched = await app.stretchMasterKey(newMk);
    const newLoginHash = await app.hashMasterPassword(newMk, newPassword);
    const newWrappedKey = await app.encryptV1(userKey.rawKey, newStretched);

    const changeRes = await fetch(`${VW_URL}/api/accounts/password`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tok.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        masterPasswordHash: loginHash,
        newMasterPasswordHash: newLoginHash,
        key: newWrappedKey,
      }),
    });
    assert(changeRes.ok, `POST /api/accounts/password failed: ${changeRes.status}`);

    // Unlock with NEW password must succeed via server fallback and update local wrapped key
    const unlockNew = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: newPassword,
      stayDuration: '12h',
    });
    assert(unlockNew.ok, `D12 unlock with new password failed: ${JSON.stringify(unlockNew)}`);

    // Lock again -> OLD password must now be rejected with plain wrong-password text (never offline)!
    await ctrl.handleMessage({ type: 'lock' });
    const unlockOld = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: password,
      stayDuration: '12h',
    });
    assert(
      !unlockOld.ok &&
        unlockOld.errorCode === 'auth' &&
        unlockOld.error === 'That password didn’t open the vault.',
      `R10/D12 unlock typo while online expected auth/"That password didn’t open the vault.", got: ${JSON.stringify(unlockOld)}`,
    );
    console.log('  [ok] Vaultwarden 1.38.0: D12/R10 unlock typo while online returns plain wrong-password message');

    // R10: wrong password at setup returns plain setup message (never "Sign-in failed (400)")
    // On a fresh install: setup never signs in over an account that is already there
    const fresh = app.createBackgroundController(makeFakeExt().fakeExt);
    const badSetup = await fresh.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email,
      masterPassword: 'Wrong-Password-Here!',
      stayDuration: '12h',
      acceptedWeakKdf: firstConn.weakKdf,
    });
    assert(
      !badSetup.ok &&
        badSetup.errorCode === 'auth' &&
        badSetup.error === 'Email or master password is wrong.',
      `R10 wrong password at setup expected auth/"Email or master password is wrong.", got: ${JSON.stringify(badSetup)}`,
    );
    console.log('  [ok] Vaultwarden 1.38.0: R10 wrong password at setup returns plain auth message');
  }
}

// 4. Refusals that are not about the password, each triggered on the real server.
// The throwaway container runs with its admin page open, so settings can change mid-run.
{
  const failures = [];
  const admin = async (method, route, body) => {
    const res = await fetch(`${VW_URL}/admin${route}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    assert(res.ok, `admin ${method} ${route} failed: ${res.status}`);
    return res;
  };
  const kdf = { kdf: 0, iterations: 600000 };
  const password = `Refusal-${suffix}!`;
  const register = async (name, opts = { v2: false }) => {
    const email = `${name}-${suffix}@example.test`;
    const { masterPasswordHash } = await registerAccount({ email, password, kdf, ...opts });
    return { email, passwordHash: masterPasswordHash };
  };
  const expectRefusal = async (name, account, type, message, fetchImpl = fetch) => {
    let serverText = '';
    const spy = async (input, init) => {
      const res = await fetchImpl(input, init);
      const data = await res.clone().json().catch(() => ({}));
      serverText = data.message || data.error_description || data.error || '';
      return res;
    };
    let err = null;
    try {
      await app.requestPasswordToken(
        { serverUrl: VW_URL, ...account, deviceId: crypto.randomUUID() },
        spy,
      );
    } catch (e) {
      err = e;
    }
    if (err instanceof app[type] && err.message === message) {
      console.log(`  [ok] Vaultwarden 1.38.0: ${name} ("${serverText}")`);
    } else {
      failures.push(name);
      console.log(
        `  [FAIL] ${name}: server said "${serverText}", expected ${type}("${message}"), got ${err?.name}("${err?.message}")`,
      );
    }
  };

  const disabled = await register('disabled');
  const v2 = await register('fullv2', { v2: true });
  const plain = await register('plain');

  const adminUser = async (account, action) => {
    const user = await (await admin('GET', `/users/by-mail/${account.email}`)).json();
    await admin('POST', `/users/${user.id ?? user.Id}/${action}`);
  };

  // Accounts already set up in the extension, whose session the server then ends. The right password
  // still opens the cached vault, and the note must give the server's reason.
  const setUp = async (account) => {
    const ctrl = app.createBackgroundController(makeFakeExt().fakeExt);
    const res = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email: account.email,
      masterPassword: password,
      stayDuration: '12h',
    });
    assert(res.ok, `setup before the refusal failed: ${res.error}`);
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert(synced.ok, `sync before the refusal failed: ${synced.error}`);
    return ctrl;
  };
  const unlock = { type: 'unlock', masterPassword: password, stayDuration: '12h' };
  const expectNote = async (name, ctrl, message) => {
    const unlocked = await ctrl.handleMessage(unlock);
    const synced = await ctrl.handleMessage({ type: 'sync' });
    const good = [unlocked, synced].every(
      ({ state }) =>
        state?.screen === 'unlocked' &&
        !state.offline &&
        state.serverNote?.kind === 'refused' &&
        state.serverNote.message === message,
    );
    if (good) {
      console.log(`  [ok] Vaultwarden 1.38.0: cached vault opens and says why: ${name}`);
    } else {
      failures.push(`note for ${name}`);
      console.log(
        `  [FAIL] note for ${name}: screen ${unlocked.state?.screen}, offline ${unlocked.state?.offline}, note ${JSON.stringify(unlocked.state?.serverNote)}`,
      );
    }
  };
  const cached = await setUp(plain);
  const cachedDisabled = await setUp(disabled);

  await adminUser(disabled, 'disable');
  {
    // As before: a disabled account does not open, and the message says why
    await cachedDisabled.handleMessage({ type: 'sync' });
    const res = await cachedDisabled.handleMessage(unlock);
    const good = !res.ok && res.error === 'This account is disabled. Contact whoever runs your server.';
    if (!good) failures.push('unlock of a disabled account');
    console.log(`  ${good ? '[ok]' : '[FAIL]'} Vaultwarden 1.38.0: unlock of a disabled account says so`);
  }
  await expectRefusal(
    'disabled account',
    disabled,
    'AuthError',
    'This account is disabled. Contact whoever runs your server.',
  );

  await expectRefusal(
    'client version too old for a V2 account',
    v2,
    'ServerError',
    'This server needs a newer version of notchkey. Update notchkey, then try again.',
    (input, init) =>
      fetch(input, {
        ...init,
        headers: { ...init.headers, 'Bitwarden-Client-Version': '2026.10.0' },
      }),
  );

  try {
    await admin('POST', '/config', {
      sso_enabled: true,
      sso_only: true,
      sso_client_id: 'none',
      sso_client_secret: 'none',
      sso_authority: 'http://127.0.0.1:1',
    });
    await expectRefusal(
      'SSO only',
      plain,
      'ServerError',
      'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.',
    );
    await adminUser(plain, 'deauth');
    const ended = await cached.handleMessage({ type: 'sync' });
    assert(ended.state?.screen === 'locked', 'expected the server to end the session');
    await expectNote(
      'SSO only',
      cached,
      'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.',
    );

    // Mail goes to a closed port, so nothing is ever sent.
    await admin('POST', '/config', {
      signups_verify: true,
      smtp_host: '127.0.0.1',
      smtp_port: 1,
      smtp_security: 'off',
      smtp_from: 'server@example.test',
    });
    await expectRefusal(
      'unverified email',
      plain,
      'ServerError',
      'Verify your email address with your server first, then try again.',
    );
    await cached.handleMessage({ type: 'lock' });
    await expectNote(
      'unverified email',
      cached,
      'Verify your email address with your server first, then try again.',
    );
  } finally {
    await admin('POST', '/config/delete');
  }

  await cached.handleMessage({ type: 'lock' });
  const again = await cached.handleMessage(unlock);
  if (again.ok && !again.state.offline && !again.state.serverNote) {
    console.log('  [ok] Vaultwarden 1.38.0: the note goes away once the server accepts the sign-in');
  } else {
    failures.push('note cleared after sign-in');
  }

  // Real Vaultwarden 1.38.0 disabled account: fast unlock, >3s held unlock, offline stays shut, re-enable works
  {
    const { fakeExt, sessionMap } = makeFakeExt();
    let holdMs = 0;
    let offlineNow = false;
    const recorded = [];
    const tapFetch = async (input, init) => {
      if (offlineNow) throw new TypeError('Failed to fetch');
      const url = typeof input === 'string' ? input : input.toString();
      const body = typeof init?.body === 'string' ? init.body : '';
      if (holdMs > 0 && url.includes('/connect/token')) {
        await new Promise((r) => setTimeout(r, holdMs));
      }
      const res = await fetch(input, init);
      if (url.includes('/connect/token')) {
        const clone = res.clone();
        const text = await clone.text();
        const kind = body.includes('refresh_token') ? 'refresh' : 'password';
        recorded.push(`${kind}:${res.status}:${text}`);
      }
      return res;
    };
    const ctrl = app.createBackgroundController(fakeExt, tapFetch, { fastCheckMs: 100 });
    const conn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: VW_URL,
      email: plain.email,
      masterPassword: unlock.masterPassword,
      stayDuration: '4h',
    });
    assert(conn.ok, `connect failed: ${JSON.stringify(conn)}`);
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    recorded.length = 0;

    await adminUser(plain, 'disable');
    try {
      // (b) Held server (> fastCheckMs): opens saved vault early, then late invalid_grant locks it
      holdMs = 500;
      const heldRes = await ctrl.handleMessage(unlock);
      assert(heldRes.ok && heldRes.state?.screen === 'unlocked', `expected early open in (b), got: ${JSON.stringify(heldRes)}`);
      await new Promise((r) => setTimeout(r, 800));
      const afterHeld = await ctrl.handleMessage({ type: 'getState' });
      assert(
        afterHeld.ok && afterHeld.state?.screen === 'locked' && afterHeld.state?.lockReason?.kind === 'session_ended',
        `expected session_ended after late reply in (b), got: ${JSON.stringify(afterHeld)}`,
      );
      assert(afterHeld.state?.offline === false, 'late lock must not claim offline');
      holdMs = 0;

      // (a) Next unlock with server reachable: password sign-in reports disabled and stays shut
      const fastRes = await ctrl.handleMessage(unlock);
      console.log(`  [info] Vaultwarden 1.38.0 disabled replies: ${recorded.join(' | ')}`);
      assert(
        !fastRes.ok && /disabled/i.test(fastRes.error),
        `expected disabled error in (a), got: ${JSON.stringify(fastRes)}`,
      );
      assert(!sessionMap.has('userKeyB64'), 'vault opened in (a)');

      // Offline after disabled must stay shut, also after simulated restart
      offlineNow = true;
      sessionMap.clear();
      const offRes = await ctrl.handleMessage(unlock);
      assert(!offRes.ok && !sessionMap.has('userKeyB64'), 'disabled vault opened offline after restart');
      offlineNow = false;

      // Re-enable: unlock works again
      await adminUser(plain, 'enable');
      const reEnabled = await ctrl.handleMessage(unlock);
      assert(
        reEnabled.ok && reEnabled.state?.screen === 'unlocked',
        `re-enable unlock failed: ${JSON.stringify(reEnabled)}`,
      );
      console.log(
        '  [ok] Vaultwarden 1.38.0: disabled account (held + fast + offline/restart) and unlocks after re-enable',
      );
    } finally {
      await adminUser(plain, 'enable').catch(() => {});
    }
  }
  assert(failures.length === 0, `wrong message for: ${failures.join(', ')}`);
}

// 9. Observe V1 uriChecksum round-trip on Vaultwarden 1.38.0
{
  const email = `urichecksum-${Date.now()}@example.test`;
  const password = 'UriChecksum-Password-1!';
  const kdf = { kdf: 0, iterations: 600000 };
  const { rawUserKey } = await registerAccount({ email, password, kdf, v2: false });
  const mk = await app.deriveMasterKey(password, email, kdf);
  const hash = await app.hashMasterPassword(mk, password);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: hash,
    deviceId: crypto.randomUUID(),
  });
  const enc = (s) => app.encryptV1(app.utf8ToBytes(s), rawUserKey);
  const sha256B64 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');

  const goodUri = 'https://good-checksum.example/login';
  const badUri = 'https://swapped-checksum.example/login';
  const missingUri = 'https://missing-checksum.example/login';
  const postRes = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1,
      name: await enc('Checksum Roundtrip'),
      login: {
        username: await enc('cs@example.test'),
        password: await enc('Secret-123'),
        uris: [
          { uri: await enc(goodUri), match: null, uriChecksum: await enc(sha256B64(goodUri)) },
          { uri: await enc(badUri), match: null, uriChecksum: await enc(sha256B64('https://real.example/')) },
          { uri: await enc(missingUri), match: null },
        ],
      },
    }),
  });
  assert(postRes.ok, `POST /api/ciphers (uriChecksum) failed: ${postRes.status}`);

  const sync = await app.fetchSync(VW_URL, tok.accessToken);
  const rawCiphers = Array.isArray(sync.ciphers) ? sync.ciphers : [];
  assert(rawCiphers.length === 1, `Expected 1 synced cipher, got ${rawCiphers.length}`);
  const syncedUris = rawCiphers[0].login?.uris ?? [];
  assert(
    typeof syncedUris[0]?.uriChecksum === 'string' && syncedUris[0].uriChecksum.startsWith('2.'),
    `Vaultwarden 1.38.0 did not preserve uriChecksum: ${JSON.stringify(syncedUris)}`,
  );
  const [coreItem] = await app.decryptVaultForCore(rawCiphers, { version: 1, rawKey: rawUserKey }, 1);
  assert(coreItem && !coreItem.failed, 'Item with one bad uriChecksum must still decrypt and show');
  const keptUris = coreItem.uris.map((u) => u.uri);
  assert(keptUris.includes(goodUri), 'Valid uriChecksum must be kept');
  assert(keptUris.includes(missingUri), 'Missing uriChecksum must be kept for an old login');
  assert(!keptUris.includes(badUri), 'Mismatched uriChecksum must be excluded from matching');
  console.log('  [ok] Vaultwarden 1.38.0: V1 uriChecksum preserved on sync; valid/missing kept, wrong rejected');
}

// 10. Step 2d1: V1 and V2 accounts with password, 2FA key, notes, custom fields, and reprompt
for (const v2 of [false, true]) {
  const label = v2 ? 'V2' : 'V1';
  const email = `detail2d1-${label.toLowerCase()}-${Date.now()}@example.test`;
  const password = `Detail-2d1-${label}-Master!`;
  const kdf = { kdf: 0, iterations: 600000 };
  const { rawUserKey } = await registerAccount({ email, password, kdf, v2 });
  const mk = await app.deriveMasterKey(password, email, kdf);
  const hash = await app.hashMasterPassword(mk, password);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: hash,
    deviceId: crypto.randomUUID(),
  });

  const itemPassword = `Fake-${label}-Login-Pass-42!`;
  const itemHidden = `Fake-${label}-Hidden-Pin-99`;
  const itemNotes = `Fake ${label} note line 1\nLine 2`;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const toB32 = (bytes) => {
    let bits = 0, val = 0, out = '';
    for (const b of bytes) {
      val = (val << 8) | b;
      bits += 8;
      while (bits >= 5) { out += alphabet[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += alphabet[(val << (5 - bits)) & 31];
    return out;
  };
  const itemTotpKey = toB32(Buffer.from('HelloWorld'));
  const itemTotpUri = `otpauth://totp/Example:${label}?secret=${itemTotpKey}&digits=6&period=30`;

  let body;
  if (v2) {
    const cipherKey = app.randomBytes(64);
    const wrappedKey = '7.' + app.bytesToBase64(await app.wrapV1KeyWithV2(cipherKey, rawUserKey));
    const { envelope, key: cek } = await app.sealV2Item(
      new Map([
        ['name', `${label} Protected Login`],
        ['notes', itemNotes],
        [
          'fields',
          [
            new Map([['name', 'Account ID'], ['value', 'ACCT-200'], ['type', 0]]),
            new Map([['name', 'Recovery PIN'], ['value', itemHidden], ['type', 1]]),
          ],
        ],
        [
          'typeData',
          new Map([
            ['type', 'login'],
            ['username', `user-${label.toLowerCase()}@example.test`],
            ['password', itemPassword],
            ['totp', itemTotpUri],
            ['uris', [new Map([['uri', 'https://detail.example.test/login'], ['match', null]])]],
          ]),
        ],
      ]),
    );
    const wrappedCek = await app.encryptV1(cek, cipherKey);
    body = {
      type: 1,
      reprompt: 1,
      key: wrappedKey,
      name: await app.encryptV1(app.utf8ToBytes(`${label} Protected Login`), cipherKey),
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: wrappedCek,
        envelope: app.bytesToBase64(envelope),
      }),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(`user-${label.toLowerCase()}@example.test`), cipherKey),
        password: await app.encryptV1(app.utf8ToBytes(itemPassword), cipherKey),
        totp: await app.encryptV1(app.utf8ToBytes(itemTotpUri), cipherKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes('https://detail.example.test/login'), cipherKey), match: null }],
      },
    };
  } else {
    const enc = (s) => app.encryptV1(app.utf8ToBytes(s), rawUserKey);
    body = {
      type: 1,
      reprompt: 1,
      name: await enc(`${label} Protected Login`),
      notes: await enc(itemNotes),
      fields: [
        { name: await enc('Account ID'), value: await enc('ACCT-100'), type: 0 },
        { name: await enc('Recovery PIN'), value: await enc(itemHidden), type: 1 },
      ],
      login: {
        username: await enc(`user-${label.toLowerCase()}@example.test`),
        password: await enc(itemPassword),
        totp: await enc(itemTotpKey),
        uris: [{ uri: await enc('https://detail.example.test/login'), match: null }],
      },
    };
  }

  const postRes = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  assert(postRes.ok, `POST /api/ciphers (${label} 2d1) failed: ${postRes.status}`);

  const { fakeExt } = makeFakeExt();
  let netCalls = 0;
  const ctrl = app.createBackgroundController(fakeExt, async (...a) => {
    netCalls++;
    return fetch(...a);
  });
  let conn = await ctrl.handleMessage({
    type: 'connect',
    serverUrl: VW_URL,
    email,
    masterPassword: password,
    stayDuration: '12h',
  });
  if (conn.ok && conn.state.screen === 'syncing') {
    conn = await ctrl.handleMessage({ type: 'sync' });
  }
  assert(conn.ok && conn.state.screen === 'unlocked', `${label} connect failed: ${JSON.stringify(conn)}`);
  assert(conn.state.items.length === 1, `${label} expected 1 item`);
  const itemId = conn.state.items[0].id;

  const det = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId });
  assert(det.ok, `${label} getItemDetail failed: ${JSON.stringify(det)}`);
  const detJson = JSON.stringify(det);
  assert(!detJson.includes(itemPassword), `${label} detail leaked password`);
  assert(!detJson.includes(itemHidden), `${label} detail leaked hidden field`);
  assert(!detJson.includes(itemTotpKey), `${label} detail leaked TOTP key`);
  assert(det.detail.reprompt === true, `${label} expected reprompt=true`);
  assert(det.detail.notes === itemNotes, `${label} notes mismatch`);
  assert(det.detail.hasPassword && det.detail.hasTotp, `${label} missing password/totp flags`);

  const prePw = await ctrl.handleItemMessage({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'password' },
  });
  assert(!prePw.ok && prePw.reason === 'reprompt_required', `${label} password must require reprompt`);

  const preTotp = await ctrl.handleItemMessage({ type: 'getItemTotp', itemId });
  assert(!preTotp.ok && preTotp.reason === 'reprompt_required', `${label} totp must require reprompt`);

  const netBeforeVerify = netCalls;
  const ver = await ctrl.handleItemMessage({
    type: 'verifyReprompt',
    itemId,
    masterPassword: password,
  });
  assert(ver.ok, `${label} verifyReprompt failed: ${JSON.stringify(ver)}`);
  assert(netCalls === netBeforeVerify, `${label} verifyReprompt must not call server`);

  const pwRes = await ctrl.handleItemMessage({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'password' },
  });
  assert(pwRes.ok && pwRes.value === itemPassword, `${label} revealed password mismatch`);

  const fldRes = await ctrl.handleItemMessage({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'field', index: 1 },
  });
  assert(fldRes.ok && fldRes.value === itemHidden, `${label} revealed hidden field mismatch`);

  const totpRes = await ctrl.handleItemMessage({ type: 'getItemTotp', itemId });
  assert(totpRes.ok && /^\d{6}$/.test(totpRes.code), `${label} TOTP failed: ${JSON.stringify(totpRes)}`);
  assert(!JSON.stringify(totpRes).includes(itemTotpKey), `${label} TOTP response leaked key`);
  const expectedNow = generateTotp(itemTotpKey, Date.now());
  const expectedPrev = generateTotp(itemTotpKey, Date.now() - 30_000);
  const expectedNext = generateTotp(itemTotpKey, Date.now() + 30_000);
  assert(
    totpRes.code === expectedNow || totpRes.code === expectedPrev || totpRes.code === expectedNext,
    `${label} TOTP code did not match RFC 6238`,
  );

  await ctrl.handleItemMessage({ type: 'clearReprompt', itemId });
  const afterLeave = await ctrl.handleItemMessage({
    type: 'revealItemSecret',
    itemId,
    target: { kind: 'password' },
  });
  assert(!afterLeave.ok && afterLeave.reason === 'reprompt_required', `${label} clearReprompt failed`);

  await ctrl.handleMessage({ type: 'lock' });
  const afterLock = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId });
  assert(!afterLock.ok && afterLock.reason === 'locked', `${label} lock did not block detail`);
  console.log(`  [ok] Vaultwarden 1.38.0: Step 2d1 ${label} login detail, TOTP, custom fields, and reprompt`);
}

console.log('\nALL VAULTWARDEN 1.38.0 PROTOCOL TESTS PASSED');
