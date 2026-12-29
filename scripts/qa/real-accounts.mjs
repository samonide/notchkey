// Accounts on a real Vaultwarden, an extension storage in memory, and the official Bitwarden CLI, for tests.
import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

/** Makes an account on a real server, with every part the official apps send. */
export async function registerRealAccount(app, url, { email, password, kdf, v2 }) {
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

  const keys =
    v2 &&
    (await app.signedAccountKeys({ userKey: rawUserKey, wrappedPrivateKey: encryptedPrivateKey, publicKey: pubSpki }));

  // Step 1: request registration token (Vaultwarden returns it directly when email verification is off)
  const verRes = await fetch(`${url}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'Test User', receiveMarketingEmails: false }),
  });
  assert(verRes.ok, `send-verification-email failed: ${verRes.status}`);
  const verBody = await verRes.text();
  const emailVerificationToken = verBody.replace(/^"|"$/g, '');

  // Step 2: finish registration
  const finishRes = await fetch(`${url}/identity/accounts/register/finish`, {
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
      // client version. It stores the signature parts without reading them.
      ...(v2 && {
        accountKeys: {
          userKeyEncryptedAccountPrivateKey: encryptedPrivateKey,
          accountPublicKey: app.bytesToBase64(pubSpki),
          publicKeyEncryptionKeyPair: keys.publicKeyEncryptionKeyPair,
          signatureKeyPair: { signatureAlgorithm: 'mldsa44', ...keys.signatureKeyPair },
          securityState: keys.securityState,
        },
      }),
    }),
  });
  assert(finishRes.ok, `register/finish failed: ${finishRes.status}`);
  return { rawUserKey, masterPasswordHash };
}

// In-memory extension storage, so the real background controller can run here
export function makeFakeExt() {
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


/** The official apps want HTTPS: a throwaway certificate in front of the server. `onCall` sees every item request. */
export async function startTls(target, port, onCall = () => {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-tls-'));
  const [key, cert] = ['key.pem', 'cert.pem'].map((name) => path.join(dir, name));
  execFileSync(
    'openssl',
    ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert],
    { stdio: 'ignore' },
  );
  const { hostname, port: targetPort } = new URL(target);
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const to = http.request(
      { hostname, port: targetPort, path: req.url, method: req.method, headers: { ...req.headers, 'x-forwarded-proto': 'https' } },
      (from) => {
        if (req.url.startsWith('/api/ciphers')) onCall({ method: req.method, path: req.url, status: from.statusCode, body: body.toString() });
        res.writeHead(from.statusCode, from.headers);
        from.pipe(res);
      },
    );
    to.on('error', () => res.writeHead(502).end());
    to.end(body);
  });
  await new Promise((r) => server.listen(port, '127.0.0.1', r));
  return {
    url: `https://localhost:${port}`,
    cert,
    close() {
      server.closeAllConnections();
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** The official CLI (`bw` on the PATH), signed in to its own folder. Not blocking: `startTls` runs in this process. */
export async function officialCli(tls, { email, password }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-bw-'));
  const env = { ...process.env, NODE_EXTRA_CA_CERTS: tls.cert, BW_NOINTERACTION: 'true', BITWARDENCLI_APPDATA_DIR: dir };
  const run = async (...args) => (await promisify(execFile)('bw', args, { env, timeout: 60_000 })).stdout.trim();
  const pack = (value) => Buffer.from(JSON.stringify(value)).toString('base64');
  await run('config', 'server', tls.url);
  env.BW_SESSION = await run('login', email, password, '--raw');
  return {
    run,
    async item(id) {
      await run('sync');
      return JSON.parse(await run('get', 'item', id));
    },
    create: async (item) => JSON.parse(await run('create', 'item', pack(item))),
    edit: async (item) => JSON.parse(await run('edit', 'item', item.id, pack(item))),
    close: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

/** A passkey as the official apps keep it, with a key made here. `verify` checks a stored copy by signing with it. */
export async function makePasskey(rpId) {
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
  const pair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const credential = {
    credentialId: crypto.randomUUID(),
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: pkcs8.toString('base64url'),
    rpId,
    userHandle: Buffer.from('made-up-user').toString('base64url'),
    userName: 'alice@example.test',
    counter: '0',
    rpName: 'Made-up site',
    userDisplayName: 'Alice',
    discoverable: 'true',
    creationDate: '2026-12-01T10:00:00.000Z',
  };
  return {
    credential,
    async verify(stored) {
      const key = await crypto.subtle.importKey('pkcs8', Buffer.from(stored.keyValue, 'base64url'), algorithm, false, ['sign']);
      const challenge = crypto.randomBytes(32);
      const hash = { name: 'ECDSA', hash: 'SHA-256' };
      return crypto.subtle.verify(hash, pair.publicKey, await crypto.subtle.sign(hash, key, challenge), challenge);
    },
  };
}
