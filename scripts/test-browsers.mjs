import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');

const args = process.argv.slice(2);
const ssIdx = args.indexOf('--screenshots');
const SCREENSHOT_DIR = ssIdx >= 0 ? path.resolve(args[ssIdx + 1]) : null;
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
const browserIdx = args.indexOf('--browser');
const TARGET_BROWSER = browserIdx >= 0 ? args[browserIdx + 1] : 'all';

const IS_MAIN = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
let cryptoHelper = null;

async function loadCryptoHelper() {
  // Bundle our crypto helpers for the local mock Vaultwarden server
  const helperOut = path.join(ROOT, 'out', 'test-crypto-helper.mjs');
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
        export * from './tests/v2-account-keys.ts';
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
  cryptoHelper = await import(helperOut);
}

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function findBrowser(candidates, envVar) {
  if (process.env[envVar] && fs.existsSync(process.env[envVar])) return process.env[envVar];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export const CHROME_BIN = findBrowser(
  ['/usr/bin/chromium', '/usr/bin/google-chrome', '/usr/bin/chromium-browser'],
  'CHROME_BIN',
);
export const FIREFOX_BIN = findBrowser(['/usr/bin/firefox', '/usr/bin/firefox-esr'], 'FIREFOX_BIN');

// 1. Verify shipped manifests use install-time HTTPS/HTTP host permissions (no <all_urls> or unwanted permissions)
function checkShippedManifests() {
  const cm = JSON.parse(fs.readFileSync(path.join(DIST_CHROME, 'manifest.json'), 'utf8'));
  const fm = JSON.parse(fs.readFileSync(path.join(DIST_FIREFOX, 'manifest.json'), 'utf8'));
  const expectedHosts = JSON.stringify(['https://*/*', 'http://*/*']);
  assert(JSON.stringify(cm.host_permissions) === expectedHosts, `Unexpected Chrome host_permissions: ${JSON.stringify(cm.host_permissions)}`);
  assert(JSON.stringify(fm.host_permissions) === expectedHosts, `Unexpected Firefox host_permissions: ${JSON.stringify(fm.host_permissions)}`);
  assert(!cm.host_permissions.includes('<all_urls>'), 'Chrome manifest must not include <all_urls>');
  assert(!fm.host_permissions.includes('<all_urls>'), 'Firefox manifest must not include <all_urls>');
  assert(!cm.optional_host_permissions, 'Chrome manifest should not duplicate optional_host_permissions');
  const expectedOptional = JSON.stringify(['idle', 'contextMenus', 'clipboardWrite']);
  assert(
    JSON.stringify(cm.optional_permissions) === expectedOptional,
    `Unexpected Chrome optional_permissions: ${JSON.stringify(cm.optional_permissions)}`,
  );
  assert(
    JSON.stringify(fm.optional_permissions) === expectedOptional,
    `Unexpected Firefox optional_permissions: ${JSON.stringify(fm.optional_permissions)}`,
  );
  for (const [label, m] of [['Chrome', cm], ['Firefox', fm]]) {
    assert(!m.permissions.includes('contextMenus'), `${label} must not declare contextMenus in install-time permissions`);
    assert(!m.permissions.includes('clipboardWrite'), `${label} must not declare clipboardWrite in install-time permissions`);
    assert(!m.permissions.includes('clipboardRead'), `${label} must not declare clipboardRead`);
    assert(!m.optional_permissions.includes('clipboardRead'), `${label} must not declare clipboardRead in optional_permissions`);
    const cmdEntries = Object.values(m.commands || {});
    const suggestedCount = cmdEntries.filter((c) => c && c.suggested_key).length;
    assert(suggestedCount <= 4, `${label} manifest must have <= 4 suggested_key commands, got ${suggestedCount}`);
  }
  assert(!cm.content_scripts, 'Chrome manifest must not declare persistent content_scripts');
  assert(!fm.content_scripts, 'Firefox manifest must not declare persistent content_scripts');
  const expectedVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  assert(cm.version === expectedVersion, `Unexpected Chrome version: ${cm.version}`);
  assert(fm.version === expectedVersion, `Unexpected Firefox version: ${fm.version}`);
  const expectedCsp = "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none';";
  assert(cm.content_security_policy?.extension_pages === expectedCsp, `Unexpected Chrome CSP: ${cm.content_security_policy?.extension_pages}`);
  assert(fm.content_security_policy?.extension_pages === expectedCsp, `Unexpected Firefox CSP: ${fm.content_security_policy?.extension_pages}`);
  assert(cm.minimum_chrome_version === '121', `Unexpected minimum_chrome_version: ${cm.minimum_chrome_version}`);
  assert(
    JSON.stringify(fm.browser_specific_settings?.gecko?.data_collection_permissions) === JSON.stringify({ required: ['none'] }),
    `Unexpected data_collection_permissions: ${JSON.stringify(fm.browser_specific_settings?.gecko?.data_collection_permissions)}`,
  );
  for (const dir of [DIST_CHROME, DIST_FIREFOX]) {
    for (const file of ['LICENSE', 'NOTICE', 'OFL-next.txt', 'OFL-mono.txt', 'LICENSE-tabler.txt']) {
      assert(fs.existsSync(path.join(dir, file)), `Missing notice file in ${dir}: ${file}`);
    }
  }
  assert(!cm.web_accessible_resources, 'Chrome manifest must not expose WASM via web_accessible_resources');
  assert(!fm.web_accessible_resources, 'Firefox manifest must not expose WASM via web_accessible_resources');
  assert(
    JSON.stringify(cm.permissions) === JSON.stringify(['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting', 'offscreen']),
    `Unexpected Chrome permissions: ${JSON.stringify(cm.permissions)}`,
  );
  assert(
    JSON.stringify(fm.permissions) === JSON.stringify(['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting']),
    `Unexpected Firefox permissions: ${JSON.stringify(fm.permissions)}`,
  );
  assert(!cm.permissions.includes('http://*/*'), 'Chrome must not declare http://*/* in permissions');
  assert(!fm.permissions.includes('http://*/*'), 'Firefox must not declare http://*/* in permissions');
  console.log('  [ok] Shipped manifests use install-time https/http host permissions (no <all_urls>), wasm-unsafe-eval CSP only, and no web_accessible_resources');
}

// Create a disposable test copy of dist/<target> with http://127.0.0.1/* pre-granted
// so headless browsers do not block on an unclickable native OS permission dialog.
function makeHeadlessExtCopy(srcDir, target) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-ext-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox') {
    // Firefox WebDriver BiDi blocks navigating a web tab to moz-extension://,
    // so open popup.html from the temp test copy's background script on load.
    const bgPath = path.join(tmpDir, 'background.js');
    const opener = `\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n`;
    fs.appendFileSync(bgPath, opener);
  }
  return tmpDir;
}

const BIG_ITEMS = 4500;

// 2. Build realistic mock Vaultwarden server (V2 PBKDF2 + 2FA, V1 Argon2id, unsupported 2FA)
async function startMockServer() {
  const accounts = new Map();

  // Account A: V2 + PBKDF2 + TOTP 2FA ("123456") + 2 valid items + 1 corrupted item
  {
    const email = 'v2user@example.test';
    const password = 'Correct-V2-Password!';
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const loginHash = await cryptoHelper.hashMasterPassword(mk, password);

    const kid = new Uint8Array(16).fill(0x2a);
    const rawKey = new Uint8Array(32).fill(0x7c);
    const rawCoseKey = cryptoHelper.cborEncode(
      new Map([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, rawKey],
      ]),
    );
    const padLen = 69 - rawCoseKey.length;
    const v2UserKey = new Uint8Array(69);
    v2UserKey.set(rawCoseKey);
    v2UserKey.fill(padLen, rawCoseKey.length);
    const wrappedUserKey = await cryptoHelper.encryptV1(v2UserKey, stretched);

    const cipherKey = new Uint8Array(64).fill(0x33);
    const wrappedCipherKey =
      '7.' + cryptoHelper.bytesToBase64(await cryptoHelper.wrapV1KeyWithV2(cipherKey, v2UserKey));

    const { envelope, key: cek } = await cryptoHelper.sealV2Item(
      new Map([
        ['name', 'Acme Cloud'],
        [
          'typeData',
          new Map([
            ['type', 'login'],
            ['username', 'alice@acme.example'],
            ['password', 'Acme-Secret-99'],
            ['uris', [new Map([['uri', 'https://acme.example/login']])]],
          ]),
        ],
      ]),
    );
    const wrappedCek = await cryptoHelper.encryptV1(cek, cipherKey);

    const ciphers = [
      {
        id: 'item-v2-1',
        type: 1,
        key: wrappedCipherKey,
        data: JSON.stringify({
          format_version: 1,
          wrapped_cek: wrappedCek,
          envelope: cryptoHelper.bytesToBase64(envelope),
        }),
        deletedDate: null,
      },
      {
        id: 'item-v1-compat',
        type: 1,
        key: wrappedCipherKey,
        name: await cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes('Code Forge'), cipherKey),
        login: {
          username: await cryptoHelper.encryptV1(
            cryptoHelper.utf8ToBytes('dev@forge.example'),
            cipherKey,
          ),
          password: await cryptoHelper.encryptV1(
            cryptoHelper.utf8ToBytes('Forge-Secret-77'),
            cipherKey,
          ),
          uris: [
            {
              uri: await cryptoHelper.encryptV1(
                cryptoHelper.utf8ToBytes('https://forge.example'),
                cipherKey,
              ),
            },
          ],
        },
        deletedDate: null,
      },
      {
        id: 'item-corrupt',
        type: 1,
        key: wrappedCipherKey,
        name: '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        deletedDate: null,
      },
    ];

    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash,
      wrappedUserKey,
      ciphers,
      twoFactorProviders: ['0'],
      validTotp: '123456',
      v2: true,
      accountKeys: await cryptoHelper.signedAccountKeys({ userKey: v2UserKey }),
    });
  }

  // Account B: V1 + Argon2id (no 2FA)
  {
    const email = 'v1argon@example.test';
    const password = 'Argon-V1-Password!';
    const kdf = { kdf: 1, iterations: 3, memory: 64, parallelism: 4 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const loginHash = await cryptoHelper.hashMasterPassword(mk, password);

    const v1UserKey = new Uint8Array(64).fill(0x61);
    const wrappedUserKey = await cryptoHelper.encryptV1(v1UserKey, stretched);
    const ciphers = [
      {
        id: 'argon-item-1',
        type: 1,
        name: await cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes('Argon Mail'), v1UserKey),
        login: {
          username: await cryptoHelper.encryptV1(
            cryptoHelper.utf8ToBytes('argon@mail.example'),
            v1UserKey,
          ),
          uris: [
            {
              uri: await cryptoHelper.encryptV1(
                cryptoHelper.utf8ToBytes('https://mail.example'),
                v1UserKey,
              ),
            },
          ],
        },
        deletedDate: null,
      },
    ];
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash,
      wrappedUserKey,
      ciphers,
      twoFactorProviders: [],
      v2: false,
    });
  }

  // Account C: Unsupported 2FA (Email provider "1" only)
  {
    const email = 'email2fa@example.test';
    const password = 'Email2FA-Password!';
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const loginHash = await cryptoHelper.hashMasterPassword(mk, password);
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash,
      wrappedUserKey: '',
      ciphers: [],
      twoFactorProviders: ['1'],
      v2: false,
    });
  }

  // Account D: Older weak PBKDF2 account (100,000 iterations) for R6 browser test
  {
    const email = 'oldweak@example.test';
    const password = 'OldWeak-Password!';
    const kdf = { kdf: 0, iterations: 100000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const loginHash = await cryptoHelper.hashMasterPassword(mk, password);
    const v1UserKey = new Uint8Array(64).fill(0x71);
    const wrappedUserKey = await cryptoHelper.encryptV1(v1UserKey, stretched);
    const ciphers = [
      {
        id: 'weak-item-1',
        type: 1,
        name: await cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes('Legacy Bank'), v1UserKey),
        login: {
          username: await cryptoHelper.encryptV1(
            cryptoHelper.utf8ToBytes('legacy@bank.example'),
            v1UserKey,
          ),
          uris: [
            {
              uri: await cryptoHelper.encryptV1(
                cryptoHelper.utf8ToBytes('https://bank.example'),
                v1UserKey,
              ),
            },
          ],
        },
        deletedDate: null,
      },
    ];
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash,
      wrappedUserKey,
      ciphers,
      twoFactorProviders: [],
      v2: false,
    });
  }

  // Account with a vault of about 12 MB: over the 10 MB Chrome gives an extension by default
  {
    const email = 'big@example.test';
    const password = 'Big-Vault-Password!';
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const key = new Uint8Array(64).fill(0x42);
    const enc = (text) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(text), key);
    const ciphers = await Promise.all(
      Array.from({ length: BIG_ITEMS }, async (_, i) => ({
        id: `big-item-${i}`,
        type: 1,
        name: await enc(`Site ${i}`),
        notes: await enc(`Note ${i} `.padEnd(1500, 'x')),
        login: {
          username: await enc(`user${i}@mail.example`),
          password: await enc(`Made-Up-Password-${i}`),
          uris: [{ uri: await enc(`https://site${i}.example`) }],
        },
        deletedDate: null,
      })),
    );
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash: await cryptoHelper.hashMasterPassword(mk, password),
      wrappedUserKey: await cryptoHelper.encryptV1(key, await cryptoHelper.stretchMasterKey(mk)),
      ciphers,
      twoFactorProviders: [],
      v2: false,
    });
  }

  // Performance benchmark accounts: 1,000 items and 10,000 items (V1)
  for (const [email, password, count] of [
    ['perf1k@example.test', 'Perf-1K-Password!', 1000],
    ['perf10k@example.test', 'Perf-10K-Password!', 10000],
  ]) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const key = new Uint8Array(64).fill(count === 1000 ? 0x51 : 0x52);
    const enc = (text) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(text), key);
    const ciphers = await Promise.all(
      Array.from({ length: count }, async (_, i) => ({
        id: `perf-${count}-${i}`,
        type: 1,
        name: await enc(`Service ${i}`),
        login: {
          username: await enc(`user${i}@perf.example`),
          password: await enc(`Pass-${i}`),
          uris: [{ uri: await enc(`https://svc${i}.example/login`) }],
        },
        deletedDate: null,
      })),
    );
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash: await cryptoHelper.hashMasterPassword(mk, password),
      wrappedUserKey: await cryptoHelper.encryptV1(key, await cryptoHelper.stretchMasterKey(mk)),
      ciphers,
      twoFactorProviders: [],
      v2: false,
    });
  }

  const state = {
    offline: false,
    revokeSession: false,
    disabled: false,
    syncDelayMs: 0,
    tokens: new Map(),
    tokenCalls: 0,
    overridePreloginKdf: null,
    hang: null, // URL part whose requests are accepted and never answered
    delayTokenMs: 0,
    hung: [],
    hold: null, // URL part whose requests wait until the test lets them go
    held: [],
    redirect: null, // { path, status, to } answers matching requests with a redirect
    redirectHits: 0, // requests that followed one
    syncStatus: 0, // answer sync with this HTTP error
    refuse: null, // server text that refuses a correct password
    dripSyncMs: 0, // send the sync reply in 10 pieces over this time
  };

  // Match real Vaultwarden 1.38.0 error JSON format (src/error.rs): empty error/error_description, message in message & errorModel.message
  const vwError = (msg) => ({
    message: msg,
    validationErrors: { '': [msg] },
    errorModel: { message: msg, object: 'error' },
    error: '',
    error_description: '',
    exceptionMessage: null,
    exceptionStackTrace: null,
    innerExceptionMessage: null,
    object: 'error',
  });

  const server = http.createServer(async (req, res) => {
    if (state.offline) {
      req.socket.destroy();
      return;
    }

    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');

    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };

    if (req.url.startsWith('/elsewhere')) {
      state.redirectHits++;
      return json(200, {});
    }
    if (state.redirect && req.url.includes(state.redirect.path)) {
      res.writeHead(state.redirect.status, { Location: state.redirect.to });
      return res.end();
    }
    if (state.hold && req.url.includes(state.hold)) {
      await new Promise((go) => state.held.push(go));
    }
    if (state.delayTokenMs > 0 && req.url.includes('/connect/token')) {
      await sleep(state.delayTokenMs);
    }
    if (state.hang && req.url.includes(state.hang)) {
      state.hung.push(req.socket);
      return;
    }

    if (req.url === '/identity/accounts/prelogin/password' && req.method === 'POST') {
      const { email } = JSON.parse(bodyText);
      const acct = accounts.get(String(email).toLowerCase());
      const kdf = state.overridePreloginKdf ?? acct?.kdf ?? { kdf: 0, iterations: 600000 };
      return json(200, {
        kdf: kdf.kdf,
        kdfIterations: kdf.iterations,
        kdfMemory: kdf.memory ?? null,
        kdfParallelism: kdf.parallelism ?? null,
        kdfSettings: {
          iterations: kdf.iterations,
          kdfType: kdf.kdf,
          memory: kdf.memory ?? null,
          parallelism: kdf.parallelism ?? null,
        },
        salt: null,
      });
    }

    if (req.url === '/identity/connect/token' && req.method === 'POST') {
      state.tokenCalls++;
      if (!req.headers['bitwarden-client-version']) {
        return json(400, { error: 'version_header_missing' });
      }
      const params = new URLSearchParams(bodyText);
      const grant = params.get('grant_type');

      if (grant === 'refresh_token') {
        if (state.revokeSession) {
          return json(400, { error: 'invalid_grant' });
        }
        if (state.disabled) return json(400, vwError('This user has been disabled'));
        const rt = params.get('refresh_token');
        const email = state.tokens.get(rt);
        if (!email) return json(400, { error: 'invalid_grant' });
        const newAccess = `acc-${Date.now()}-${Math.random()}`;
        state.tokens.set(newAccess, email);
        return json(200, { access_token: newAccess, refresh_token: rt, token_type: 'Bearer' });
      }

      const email = String(params.get('username') || '').toLowerCase();
      const pwHash = params.get('password');
      const acct = accounts.get(email);
      if (!acct || acct.loginHash !== pwHash) {
        return json(400, vwError('Username or password is incorrect. Try again'));
      }
      if (state.disabled) return json(400, vwError('This user has been disabled'));
      if (state.refuse) return json(400, vwError(state.refuse));
      // Like the real server: V2 accounts need a client of at least 2026.10.1
      const [year, month, patch] = req.headers['bitwarden-client-version'].split('.').map(Number);
      if (acct.v2 && year * 10000 + month * 100 + patch < 20261001) {
        const description = 'Please update your app to continue using Bitwarden';
        return json(400, {
          error: 'invalid_client_version',
          error_description: description,
          ErrorModel: { Message: description, Object: 'error' },
        });
      }

      if (acct.twoFactorProviders.length > 0) {
        const code = params.get('twoFactorToken');
        const provider = params.get('twoFactorProvider');
        if (!code) {
          const providers2 = Object.fromEntries(acct.twoFactorProviders.map((p) => [p, null]));
          return json(400, {
            MasterPasswordPolicy: { Object: 'masterPasswordPolicy' },
            TwoFactorProviders: acct.twoFactorProviders,
            TwoFactorProviders2: providers2,
            error: 'invalid_grant',
            error_description: 'Two factor required.',
          });
        }
        if (provider !== '0' || code !== acct.validTotp) {
          return json(
            400,
            vwError('Invalid TOTP code! Server time: 2026-12-26 12:00:00 UTC IP: 127.0.0.1'),
          );
        }
      }

      const accessToken = `acc-${email}-${Date.now()}`;
      const refreshToken = `ref-${email}-${Date.now()}`;
      state.tokens.set(accessToken, email);
      state.tokens.set(refreshToken, email);

      const resp = {
        access_token: accessToken,
        refresh_token: refreshToken,
        token_type: 'Bearer',
        Kdf: acct.kdf.kdf,
        KdfIterations: acct.kdf.iterations,
        KdfMemory: acct.kdf.memory ?? null,
        KdfParallelism: acct.kdf.parallelism ?? null,
      };
      if (acct.v2) {
        resp.PrivateKey = acct.accountKeys.publicKeyEncryptionKeyPair.wrappedPrivateKey;
        resp.AccountKeys = acct.accountKeys;
        resp.UserDecryptionOptions = {
          masterPasswordUnlock: { masterKeyWrappedUserKey: acct.wrappedUserKey },
        };
      } else {
        resp.Key = acct.wrappedUserKey;
      }
      return json(200, resp);
    }

    if (req.url === '/api/sync' && req.method === 'GET') {
      if (state.syncStatus) return json(state.syncStatus, {});
      if (state.syncDelayMs > 0) await sleep(state.syncDelayMs);
      if (state.revokeSession || state.disabled) {
        return json(401, vwError('Unauthorized'));
      }
      const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      const email = state.tokens.get(auth);
      const acct = email ? accounts.get(email) : null;
      if (!acct) return json(401, vwError('Unauthorized'));
      const reply = {
        profile: {
          email: acct.email,
          key: acct.wrappedUserKey,
          ...(acct.v2 && { accountKeys: acct.accountKeys }),
        },
        ciphers: acct.ciphers,
        object: 'sync',
      };
      if (state.dripSyncMs > 0) {
        const text = JSON.stringify(reply);
        const size = Math.ceil(text.length / 10);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        for (let i = 0; i < text.length; i += size) {
          res.write(text.slice(i, i + size));
          await sleep(state.dripSyncMs / 10);
        }
        return res.end();
      }
      return json(200, reply);
    }

    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  // Another origin, only there to be redirected to
  const other = http.createServer((_req, res) => {
    state.redirectHits++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((r) => other.listen(0, '127.0.0.1', r));
  const otherUrl = `http://127.0.0.1:${other.address().port}`;
  return { server, other, url: `http://127.0.0.1:${port}`, otherUrl, state };
}

// --- Chromium CDP harness ---
export class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.eventWaiters = [];
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result);
      } else if (m.method) {
        for (let i = this.eventWaiters.length - 1; i >= 0; i--) {
          const w = this.eventWaiters[i];
          if (w.method === m.method && (!w.sessionId || w.sessionId === m.sessionId)) {
            this.eventWaiters.splice(i, 1);
            w.resolve(m.params);
          }
        }
      }
    });
  }
  async open() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((res, rej) => {
      this.ws.addEventListener('open', res, { once: true });
      this.ws.addEventListener('error', rej, { once: true });
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    const msg = sessionId ? { id, method, params, sessionId } : { id, method, params };
    this.ws.send(JSON.stringify(msg));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  waitForEvent(method, sessionId, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      const entry = { method, sessionId, resolve: null };
      const timer = setTimeout(() => {
        const idx = this.eventWaiters.indexOf(entry);
        if (idx >= 0) this.eventWaiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for CDP event ${method}`));
      }, timeoutMs);
      entry.resolve = (params) => {
        clearTimeout(timer);
        resolve(params);
      };
      this.eventWaiters.push(entry);
    });
  }
  close() {
    this.ws.close();
  }
}

async function launchChrome(extDir, userDataDir, opts = {}) {
  if (opts.devMode) {
    fs.mkdirSync(path.join(userDataDir, 'Default'), { recursive: true });
    fs.writeFileSync(
      path.join(userDataDir, 'Default', 'Preferences'),
      JSON.stringify({ extensions: { ui: { developer_mode: true } } }),
    );
  }
  const proc = spawn(
    CHROME_BIN,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      '--enable-unsafe-extension-debugging',
      '--window-size=400,600',
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  let wsUrl = '';
  const deadline = Date.now() + 45000; // cloud runners can be slow to start it
  let stderrBuf = '';
  proc.stderr.on('data', (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Chromium did not start: ${stderrBuf}`);
  }

  const cdp = new CDP(wsUrl);
  await cdp.open();

  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  let swTargetId = null;
  for (let i = 0; i < 60 && !swTargetId; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) =>
        t.type === 'service_worker' &&
        t.url === `chrome-extension://${extId}/background.js`,
    );
    if (sw) {
      swTargetId = sw.targetId;
      break;
    }
    await sleep(100);
  }
  assert(swTargetId, `Chrome extension service worker did not register for ${extId}`);
  try {
    const { targetInfos } = await cdp.send('Target.getTargets');
    for (const t of targetInfos) {
      if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
        await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
      }
    }
  } catch {}

  async function openPopup() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      {
        width: 400,
        height: 600,
        deviceScaleFactor: 2,
        mobile: false,
      },
      sessionId,
    );
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 10000);
    try {
      const { targetInfos } = await cdp.send('Target.getTargets');
      for (const t of targetInfos) {
        if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
          await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
        }
      }
    } catch {}
    await cdp.send(
      'Page.navigate',
      { url: `chrome-extension://${extId}/popup.html` },
      sessionId,
    );
    await cdp.send('Target.activateTarget', { targetId }).catch(() => {});
    await loaded;

    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(`Eval error: ${r.exceptionDetails.text || JSON.stringify(r.exceptionDetails)}`);
      }
      return r.result?.value;
    };
    cdp.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.sessionId === sessionId && m.method === 'Runtime.exceptionThrown') {
        console.error('  [chrome page exception]', m.params?.exceptionDetails?.text, m.params?.exceptionDetails?.exception?.description);
      }
    });
    const screenshot = async (name) => {
      if (!SCREENSHOT_DIR) return;
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, 'base64'));
    };
    const close = async () => {
      await cdp.send('Target.closeTarget', { targetId });
    };
    for (let i = 0; i < 60; i++) {
      const len = await evalJs('document.getElementById("app")?.innerHTML.length || 0');
      if (len > 20) break;
      await sleep(50);
    }
    // A real key press, so it only works if the right button has focus
    const pressEnter = async () => {
      await cdp.send('Page.bringToFront', {}, sessionId);
      const key = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 };
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', ...key }, sessionId);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key }, sessionId);
    };
    return { targetId, sessionId, evalJs, screenshot, close, pressEnter };
  }

  async function stopServiceWorker() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extId}/`),
    );
    if (sw) {
      await cdp.send('Target.closeTarget', { targetId: sw.targetId });
      await sleep(300);
    }
    const after = await cdp.send('Target.getTargets');
    const stillRunning = after.targetInfos.some(
      (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extId}/`),
    );
    return !stillRunning;
  }

  async function stop() {
    cdp.close();
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  // What Chrome itself would warn about for these permissions, asked through a small helper extension
  async function permissionWarnings(permissions) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-warn-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: 'helper', version: '1', permissions: ['management'] }),
      );
      fs.writeFileSync(path.join(dir, 'page.html'), '<!doctype html>');
      const { id } = await cdp.send('Extensions.loadUnpacked', { path: dir });
      const { targetId } = await cdp.send('Target.createTarget', { url: `chrome-extension://${id}/page.html` });
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      await sleep(500);
      const manifest = JSON.stringify({ manifest_version: 3, name: 'x', version: '1', permissions });
      const r = await cdp.send(
        'Runtime.evaluate',
        {
          expression: `chrome.management.getPermissionWarningsByManifest(${JSON.stringify(manifest)})`,
          awaitPromise: true,
          returnByValue: true,
        },
        sessionId,
      );
      if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  return { extId, swTargetId, openPopup, openTab: openPopup, permissionWarnings, stopServiceWorker, stop };
}

// --- Firefox WebDriver BiDi harness ---
export class BiDi {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.eventHandlers = new Set();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.type === 'error') reject(new Error(`${m.error}: ${m.message}`));
        else resolve(m.result);
      } else if (m.method) {
        for (const fn of this.eventHandlers) fn(m);
      }
    });
  }
  onEvent(fn) {
    this.eventHandlers.add(fn);
    return () => this.eventHandlers.delete(fn);
  }
  async open() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((res, rej) => {
      this.ws.addEventListener('open', res, { once: true });
      this.ws.addEventListener('error', rej, { once: true });
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  close() {
    this.ws.close();
  }
}

// Short enough to test stopping, long enough for the key calculation of a sign-in on a slow machine:
// Firefox counts that as idle, and with 1 s it could stop the background in the middle of it.
const FIREFOX_IDLE_MS = 3000;

async function launchFirefox(extDir, profileDir, { idleMs = FIREFOX_IDLE_MS } = {}) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';

  // Pre-seed user.js so extension UUID is deterministic across restarts
  // and MV3 event page suspends after idleMs so we can verify stop/wake.
  const userJs = path.join(profileDir, 'user.js');
  if (!fs.existsSync(userJs)) {
    fs.writeFileSync(
      userJs,
      [
        `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID }))});`,
        `user_pref("extensions.background.idle.timeout", ${idleMs});`,
        `user_pref("extensions.eventPages.enabled", true);`,
        `user_pref("xpinstall.signatures.required", false);`,
      ].join('\n') + '\n',
    );
  }

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
    },
  );

  let wsUrl = '';
  let stderrBuf = '';
  proc.stderr.on('data', (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 45000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Firefox BiDi did not start: ${stderrBuf}`);
  }

  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', {
    extensionData: { type: 'path', path: extDir },
  });

  let popupContext = null;

  async function findPopupContext() {
    for (let i = 0; i < 60; i++) {
      const { contexts } = await bidi.send('browsingContext.getTree', {});
      const found = contexts.find(
        (c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'),
      );
      if (found) return found.context;
      await sleep(100);
    }
    const { contexts } = await bidi.send('browsingContext.getTree', {});
    throw new Error('Firefox popup context not found: ' + JSON.stringify(contexts.map((c) => c.url)));
  }

  async function openPopup() {
    if (popupContext) {
      try {
        await bidi.send('browsingContext.reload', { context: popupContext, wait: 'complete' });
      } catch {
        popupContext = null;
      }
    }
    if (!popupContext) {
      popupContext = await findPopupContext();
    }
    try {
      const { contexts } = await bidi.send('browsingContext.getTree', {});
      for (const c of contexts) {
        if (c.url && c.url.endsWith('/popup.html?onboarding=1')) {
          await bidi.send('browsingContext.close', { context: c.context }).catch(() => {});
        }
      }
      await bidi.send('browsingContext.activate', { context: popupContext }).catch(() => {});
    } catch {}
    return pageIn(popupContext);
  }

  // A second notchkey tab next to the first
  async function openTab() {
    const list = async () => (await bidi.send('browsingContext.getTree', {})).contexts.map((c) => c.context);
    const before = await list();
    const first = await pageIn(popupContext);
    await first.evalJs(`browser.tabs.create({ url: browser.runtime.getURL('popup.html') }).then(() => true)`);
    for (let i = 0; i < 60; i++) {
      const added = (await list()).find((c) => !before.includes(c));
      if (added) {
        const page = await pageIn(added);
        const close = () =>
          page.evalJs(`browser.tabs.getCurrent().then((t) => { setTimeout(() => browser.tabs.remove(t.id), 50); return true; })`);
        return { ...page, close };
      }
      await sleep(100);
    }
    throw new Error('second Firefox tab did not open');
  }

  // The texts Firefox itself would show for these permissions at install or update
  async function permissionWarnings(permissions) {
    const { contexts } = await bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
    const main = contexts.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
    const r = await bidi.send('script.evaluate', {
      expression: `(() => {
        const { ExtensionData } = ChromeUtils.importESModule('resource://gre/modules/Extension.sys.mjs');
        const permissions = { permissions: ${JSON.stringify(permissions)}, origins: [], data_collection: [] };
        return ExtensionData.formatPermissionStrings({ permissions, type: 'update' }).msgs;
      })()`,
      target: { context: main.context },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') throw new Error(`Firefox permission texts: ${r.exceptionDetails?.text}`);
    return unwrapBiDiValue(r.result);
  }

  async function pageIn(context) {
    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error(`Firefox eval error: ${r.exceptionDetails?.text}`);
      }
      return unwrapBiDiValue(r.result);
    };
    const close = async () => {
      // Keep the moz-extension tab handle so reopen() can reload it after event-page suspend.
    };
    for (let i = 0; i < 60; i++) {
      const len = await evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    // BiDi refuses input on extension pages, so the key goes through the browser window itself.
    // It lands on whatever has focus in the popup page, like a real one.
    const pressEnter = async () => {
      const { contexts } = await bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
      const main = contexts.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
      assert(main, 'Firefox main window not found');
      const r = await bidi.send('script.evaluate', {
        expression: `(async () => {
          const tab = gBrowser.tabs.find((t) => t.linkedBrowser.currentURI.spec.endsWith('/popup.html'));
          gBrowser.selectedTab = tab;
          window.focus();
          tab.linkedBrowser.focus();
          await new Promise((r) => setTimeout(r, 300));
          const tip = Cc['@mozilla.org/text-input-processor;1'].createInstance(Ci.nsITextInputProcessor);
          if (!tip.beginInputTransactionForTests(window)) throw new Error('no input transaction');
          const enter = new KeyboardEvent('', { key: 'Enter', code: 'Enter', keyCode: 13 });
          tip.keydown(enter);
          tip.keyup(enter);
        })()`,
        target: { context: main.context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') throw new Error(`Firefox key press: ${r.exceptionDetails?.text}`);
    };
    return { context, evalJs, screenshot: async () => {}, close, pressEnter };
  }

  async function readBackgroundState() {
    const { contexts } = await bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
    const main = contexts.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
    assert(main, 'Firefox main window not found');
    const r = await bidi.send('script.evaluate', {
      // Read the parent-process Extension object directly so we never wake or keep the event page alive.
      expression: `(() => WebExtensionPolicy.getByID(${JSON.stringify(EXT_ID)})?.extension?.backgroundState)()`,
      target: { context: main.context },
      awaitPromise: false,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') throw new Error(`Firefox backgroundState: ${r.exceptionDetails?.text}`);
    return unwrapBiDiValue(r.result);
  }

  async function stopServiceWorker() {
    // Poll past extensions.background.idle.timeout and fail honestly if Firefox keeps the background alive.
    return waitForFirefoxBackgroundStop(readBackgroundState, { timeoutMs: idleMs + 5000 });
  }

  async function stop() {
    try {
      await bidi.send('session.end', {});
    } catch {}
    bidi.close();
    proc.kill('SIGTERM');
    await sleep(400);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return { openPopup, openTab, permissionWarnings, stopServiceWorker, stop };
}

export async function waitForFirefoxBackgroundStop(readState, { timeoutMs = 8000, pollMs = 200 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const state = await readState();
    if (state === 'stopped') return true;
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(`Firefox did not stop the background (state: ${String(state)})`);
    }
    await sleep(Math.min(pollMs, remaining));
  }
}

export function unwrapBiDiValue(v) {
  if (!v) return undefined;
  if (v.type === 'undefined') return undefined;
  if (v.type === 'null') return null;
  if (['string', 'number', 'boolean'].includes(v.type)) return v.value;
  if (v.type === 'array') return (v.value || []).map(unwrapBiDiValue);
  if (v.type === 'object') {
    const out = {};
    for (const [k, val] of v.value || []) out[k] = unwrapBiDiValue(val);
    return out;
  }
  return v.value;
}

// --- Shared end-to-end test scenario for both Chrome and Firefox ---
async function waitForSelector(evalJs, selector, timeoutMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const found = await evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`);
    if (found) return;
    await sleep(60);
  }
  const diag = await evalJs('({ href: location.href, text: (document.getElementById("app")?.textContent || "").slice(0, 300), body: (document.body?.innerHTML || "").slice(0, 300) })');
  throw new Error(`Timed out waiting for ${selector}. Diag: ${JSON.stringify(diag)}`);
}

async function runBrowserSuite(browserName, launchFn, extCopy, mock) {
  console.log(`\nRunning ${browserName} MV3 suite...`);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-prof-${browserName}-`));
  const takeShots = browserName === 'chrome' && Boolean(SCREENSHOT_DIR);

  async function setThemeAndShot(popup, name) {
    if (!takeShots) return;
    await popup.evalJs('document.documentElement.dataset.theme = "light"');
    await sleep(250);
    await popup.screenshot(`${name}-light`);
    await popup.evalJs('document.documentElement.dataset.theme = "dark"');
    await sleep(250);
    await popup.screenshot(`${name}-dark`);
    await popup.evalJs('document.documentElement.dataset.theme = "light"');
  }

  let inst = null;
  try {
    inst = await launchFn(extCopy, profileDir);
    let popup = await inst.openPopup();

    // 1. Setup screen: HTTPS-only check + screenshot
    await waitForSelector(popup.evalJs, '#sf');
    assert(
      await popup.evalJs(`!document.getElementById('stay') && !document.getElementById('untl')`),
      `${browserName}: setup screen must not show Stay unlocked selector`,
    );
    await setThemeAndShot(popup, '01-setup');

    mock.state.tokenCalls = 0;
    await popup.evalJs(`
      document.getElementById('srv').value = 'http://vault.example.test';
      document.getElementById('em').value = 'v2user@example.test';
      document.getElementById('mp').value = 'Correct-V2-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#ht');
    const httpGate = JSON.parse(await popup.evalJs(`JSON.stringify({
      title: document.getElementById('ht')?.textContent || '',
      subtitle: document.querySelector('.gate p.soft')?.textContent || '',
      body: document.getElementById('hd')?.textContent || '',
      focus: document.activeElement?.dataset?.act || '',
    })`));
    assert(httpGate.title === 'Unencrypted connection', `Expected HTTP warning title, got: ${JSON.stringify(httpGate)}`);
    assert(
      httpGate.subtitle.includes('Stopped before signing in. No password was sent.'),
      `Expected HTTP warning subtitle, got: ${JSON.stringify(httpGate)}`,
    );
    assert(httpGate.body.includes('vault.example.test'), `Expected host in HTTP warning body, got: ${JSON.stringify(httpGate)}`);
    assert(httpGate.focus === 'httpback', `Expected focus on Go back, got: ${httpGate.focus}`);
    assert(mock.state.tokenCalls === 0, 'HTTP warning gate must not call /connect/token');
    const hasHttpPerm = await popup.evalJs(`(async () => {
      const api = typeof browser !== 'undefined' ? browser : chrome;
      return api.permissions.contains({ origins: ['http://vault.example.test/*'] });
    })()`);
    assert(hasHttpPerm === false, 'HTTP warning gate must not grant permission before Continue anyway');
    await popup.evalJs('document.querySelector("[data-act=httpback]").click()');
    await waitForSelector(popup.evalJs, '#sf');
    const httpBackFields = JSON.parse(await popup.evalJs(`JSON.stringify({
      srv: document.getElementById('srv').value,
      em: document.getElementById('em').value,
      mp: document.getElementById('mp').value,
    })`));
    assert(httpBackFields.srv === 'http://vault.example.test', `HTTP Go back lost serverUrl: ${JSON.stringify(httpBackFields)}`);
    assert(httpBackFields.em === 'v2user@example.test', `HTTP Go back lost email: ${JSON.stringify(httpBackFields)}`);
    assert(httpBackFields.mp === 'Correct-V2-Password!', 'D4: HTTP Go back cleared master password field');
    const hasHttpPermAfter = await popup.evalJs(`(async () => {
      const api = typeof browser !== 'undefined' ? browser : chrome;
      return api.permissions.contains({ origins: ['http://vault.example.test/*'] });
    })()`);
    assert(hasHttpPermAfter === false, 'HTTP Go back must not grant host permission');
    assert(mock.state.tokenCalls === 0, 'HTTP Go back must not send requests');
    console.log(`  [ok] ${browserName}: plain HTTP non-localhost gated behind Unencrypted connection warning (no perm/request, D4 password kept)`);

    // 1b. R6: Weak older PBKDF2 account stops before sending password hash, ignores held Enter,
    // preserves fields on Go back, and connects on Continue anyway.
    mock.state.tokenCalls = 0;
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'oldweak@example.test';
      document.getElementById('mp').value = 'OldWeak-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#wt');
    assert(mock.state.tokenCalls === 0, 'R6: must not call /connect/token before confirmation');
    const weakFocus = await popup.evalJs('document.activeElement?.dataset?.act || ""');
    assert(weakFocus === 'weakback', `R6: expected focus on Go back, got: ${weakFocus}`);
    await setThemeAndShot(popup, '01b-weak-protection');

    // Held Enter must not activate Go back
    await popup.evalJs(`
      const btn = document.querySelector('[data-act=weakback]');
      btn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', repeat: true, bubbles: true, cancelable: true }));
    `);
    await sleep(80);
    const stillWeak = await popup.evalJs('Boolean(document.getElementById("wt"))');
    assert(stillWeak, 'R6: held Enter must not leave the weak protection screen');

    // Go back preserves server, email, and master password
    await popup.evalJs('document.querySelector("[data-act=weakback]").click()');
    await waitForSelector(popup.evalJs, '#sf');
    const backFields = await popup.evalJs(`JSON.stringify({
      srv: document.getElementById('srv').value,
      em: document.getElementById('em').value,
      mp: document.getElementById('mp').value,
    })`);
    const parsedBack = JSON.parse(backFields);
    assert(parsedBack.srv === mock.url, `R6: Go back lost serverUrl: ${backFields}`);
    assert(parsedBack.em === 'oldweak@example.test', `R6: Go back lost email: ${backFields}`);
    assert(parsedBack.mp === 'OldWeak-Password!', `R6: Go back lost password: ${backFields}`);

    // Submit again -> Continue anyway -> connects and decrypts
    await popup.evalJs('document.getElementById("sf").requestSubmit()');
    await waitForSelector(popup.evalJs, '#wt');
    await popup.evalJs('document.querySelector("[data-act=weakgo]").click()');
    await waitForSelector(popup.evalJs, '[data-item-id="weak-item-1"]');
    assert(mock.state.tokenCalls === 1, `R6: expected 1 token call after Continue anyway, got ${mock.state.tokenCalls}`);
    const weakList = await popup.evalJs('document.getElementById("list").textContent');
    assert(weakList.includes('Legacy Bank'), `R6: missing decrypted weak-account item: ${weakList}`);

    // Sign out to proceed with the remaining setup tests
    await popup.evalJs('document.querySelector("[data-act=settings]").click()');
    await waitForSelector(popup.evalJs, '[data-act=signOut]');
    await popup.evalJs('document.querySelector("[data-act=signOut]").click()');
    await waitForSelector(popup.evalJs, '[data-act=out]');
    await popup.evalJs('document.querySelector("[data-act=out]").click()');
    await waitForSelector(popup.evalJs, '#sf');
    console.log(`  [ok] ${browserName}: R6 weak protection screen (no token sent, held Enter ignored, Go back keeps fields, Continue anyway works)`);

    // 2. Unsupported 2FA method returns clear "not supported yet" message
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'email2fa@example.test';
      document.getElementById('mp').value = 'Email2FA-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    {
      const start = Date.now();
      let unsupErr = '';
      while (Date.now() - start < 8000) {
        unsupErr =
          (await popup.evalJs('document.querySelector("[role=alert]")?.textContent || ""')) || '';
        if (/not supported yet/i.test(unsupErr)) break;
        await sleep(60);
      }
      assert(/not supported yet/i.test(unsupErr), `Expected unsupported 2FA message, got: ${unsupErr}`);
    }
    console.log(`  [ok] ${browserName}: unsupported 2FA method shows clear message`);

    // 3. Connect V2 + PBKDF2 + TOTP 2FA, capture first-sync skeleton screen
    mock.state.syncDelayMs = takeShots ? 600 : 120;
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'v2user@example.test';
      document.getElementById('mp').value = 'Correct-V2-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#tf');
    await setThemeAndShot(popup, '02-2fa');

    // Wrong TOTP code rejected with plain message (no raw IP/timestamp leaked)
    await popup.evalJs(`
      document.getElementById('totp').value = '000000';
      document.getElementById('tf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#tpe');
    const totpErr = await popup.evalJs('document.getElementById("tpe").textContent');
    assert(
      totpErr.includes('That code did not work. Try the current 6-digit code.') &&
        !totpErr.includes('127.0.0.1') &&
        !totpErr.includes('UTC'),
      `R10 wrong 2FA text mismatch: ${totpErr}`,
    );

    // R8: if server protection weakens during 2FA, popup switches to the weaker protection screen
    mock.state.overridePreloginKdf = { kdf: 0, iterations: 100000 };
    await popup.evalJs(`
      document.getElementById('totp').value = '123456';
      document.getElementById('tf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#wt');
    mock.state.overridePreloginKdf = null;
    await popup.evalJs('document.querySelector("[data-act=weakgo]").click()');
    await waitForSelector(popup.evalJs, '#tf');

    // Correct TOTP code -> first sync -> unlocked list
    await popup.evalJs(`
      document.getElementById('totp').value = '123456';
      document.getElementById('tf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '.sk');
    await setThemeAndShot(popup, '03-first-sync');
    mock.state.syncDelayMs = 0;

    await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
    const listText = await popup.evalJs('document.getElementById("list").textContent');
    assert(listText.includes('Acme Cloud'), `Missing decrypted V2 item Acme Cloud; got: ${listText}`);
    assert(listText.includes('alice@acme.example'), `Missing decrypted V2 username; got: ${listText}`);
    assert(listText.includes('Code Forge'), `Missing decrypted V1 compat item; got: ${listText}`);
    assert(listText.includes('Can’t read this item'), `Missing isolated error row for corrupt item; got: ${listText}`);
    // Step 2c: focus after unlock must land on the search input #q
    const activeId = await popup.evalJs('document.activeElement?.id || ""');
    assert(activeId === 'q', `Expected focus on #q after unlock, got: ${activeId}`);
    await setThemeAndShot(popup, '04-unlocked');
    console.log(`  [ok] ${browserName}: V2 + TOTP 2FA + first sync + D1 focus + D10 damaged item`);

    // 4. Verify storage security boundary (zero plaintext vault data or master password on disk)
    const storageCheck = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      const local = await api.storage.local.get(null);
      const sess = await api.storage.session.get(null);
      const localStr = JSON.stringify(local);
      const sessStr = JSON.stringify(sess);
      return {
        localHasPlainName: localStr.includes('Acme Cloud'),
        localHasPlainSecret: localStr.includes('Acme-Secret-99'),
        localHasMasterPw: localStr.includes('Correct-V2-Password!'),
        localHasAccessToken: Boolean(local.account && 'accessToken' in local.account),
        localHasPlainRefresh: Boolean(local.account && 'refreshToken' in local.account),
        localHasEncRefresh: typeof local.account?.encryptedRefreshToken === 'string',
        sessHasMasterPw: sessStr.includes('Correct-V2-Password!'),
        sessHasKey: typeof sess.userKeyB64 === 'string' && sess.userKeyB64.length > 40,
      };
    })()`);
    assert(!storageCheck.localHasPlainName, 'Plaintext item name leaked to storage.local');
    assert(!storageCheck.localHasPlainSecret, 'Plaintext secret leaked to storage.local');
    assert(!storageCheck.localHasMasterPw, 'Master password leaked to storage.local');
    assert(!storageCheck.localHasAccessToken, 'accessToken must not be stored in storage.local (M2)');
    assert(!storageCheck.localHasPlainRefresh, 'plaintext refreshToken must not be stored in storage.local (R3)');
    assert(storageCheck.localHasEncRefresh, 'encryptedRefreshToken missing from storage.local (R3)');
    assert(!storageCheck.sessHasMasterPw, 'Master password leaked to storage.session');
    assert(storageCheck.sessHasKey, 'Session key missing from storage.session');
    console.log(`  [ok] ${browserName}: storage.local has zero plaintext; key only in storage.session`);

    // 5. Settings & keyboard Escape back
    await popup.evalJs('document.querySelector("[data-act=settings]").click()');
    await waitForSelector(popup.evalJs, '#theme');
    await setThemeAndShot(popup, '08-settings');
    const stayValue = await popup.evalJs('document.getElementById("stay")?.value || ""');
    assert(stayValue === '12h', `${browserName}: expected Settings #stay default 12h, got ${stayValue}`);
    await popup.evalJs(`{ const el = document.getElementById('stay'); el.value = '4h'; el.dispatchEvent(new Event('change', { bubbles: true })); }`);
    let staySaved = false;
    for (let i = 0; i < 60; i++) {
      staySaved = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const [{ prefs }, sess] = await Promise.all([api.storage.local.get('prefs'), api.storage.session.get('stayDuration')]);
        return prefs?.stayDuration === '4h' && sess?.stayDuration === '4h';
      })()`);
      if (staySaved) break;
      await sleep(50);
    }
    assert(staySaved, `${browserName}: Settings #stay change to 4h did not persist`);
    await popup.evalJs('window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))');
    await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
    console.log(`  [ok] ${browserName}: Settings and Escape keyboard navigation`);

    // 6. Stop background SW (Chrome) / close & reopen popup -> stays unlocked!
    await popup.close();
    if (inst.stopServiceWorker) {
      const stopped = await inst.stopServiceWorker();
      assert(stopped, 'Chrome service worker did not stop');
    }
    popup = await inst.openPopup();
    await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
    console.log(`  [ok] ${browserName}: stays unlocked after background stop & wake`);

    // 7. Manual Lock -> Wrong Password -> Offline Unlock
    await popup.evalJs('document.querySelector("[data-act=lock]").click()');
    await waitForSelector(popup.evalJs, '#uf');
    assert(
      await popup.evalJs(`!document.getElementById('stay') && !document.getElementById('untl')`),
      `${browserName}: locked screen must not show Stay unlocked selector`,
    );
    const manualReason = await popup.evalJs('document.getElementById("lock-reason").textContent');
    assert(/You locked the vault/i.test(manualReason), `Unexpected lock reason: ${manualReason}`);
    await setThemeAndShot(popup, '05-locked');

    // Wrong password
    await popup.evalJs(`
      document.getElementById('mp').value = 'Wrong-Password!';
      document.getElementById('uf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#mpe');
    const badPwText = await popup.evalJs('document.getElementById("mpe").textContent');
    assert(/didn’t open/i.test(badPwText), `Unexpected wrong-pw text: ${badPwText}`);
    await setThemeAndShot(popup, '06-wrong-password');
    console.log(`  [ok] ${browserName}: manual lock + wrong password rejected`);

    // Server down -> offline unlock opens cached encrypted vault!
    mock.state.offline = true;
    await popup.evalJs(`
      document.getElementById('mp').value = 'Correct-V2-Password!';
      document.getElementById('uf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
    await waitForSelector(popup.evalJs, '.note');
    const unlockedStay = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.session.get('stayDuration').then((r) => r.stayDuration)`);
    assert(unlockedStay === '4h', `${browserName}: unlock did not preserve saved stayDuration 4h (got ${unlockedStay})`);
    const offlineBanner = await popup.evalJs('document.querySelector(".note").textContent');
    assert(/Can’t reach/i.test(offlineBanner), `Expected offline banner, got: ${offlineBanner}`);
    await setThemeAndShot(popup, '07-offline');
    mock.state.offline = false;
    console.log(`  [ok] ${browserName}: encrypted vault opens with server down`);

    // 8. Timeout / computer sleep past lockAt
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 60000 });
    })()`);
    await popup.close();
    popup = await inst.openPopup();
    await waitForSelector(popup.evalJs, '#uf');
    const timeoutReason = await popup.evalJs('document.getElementById("lock-reason").textContent');
    assert(/ran out/i.test(timeoutReason), `Expected timeout reason, got: ${timeoutReason}`);
    console.log(`  [ok] ${browserName}: locks on timeout / computer sleep past lockAt`);

    // 9. Unlock again, then test Server Ended Session on sync
    await popup.evalJs(`
      document.getElementById('mp').value = 'Correct-V2-Password!';
      document.getElementById('uf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
    mock.state.revokeSession = true;
    await popup.evalJs('document.querySelector("[data-act=sync]").click()');
    await waitForSelector(popup.evalJs, '#uf');
    const endedReason = await popup.evalJs('document.getElementById("lock-reason").textContent');
    assert(/server ended the session/i.test(endedReason), `Expected session_ended reason, got: ${endedReason}`);
    mock.state.revokeSession = false;
    console.log(`  [ok] ${browserName}: locks with clear message when server ends session`);

    // 10. Sign in with V1 + Argon2id account
    await popup.evalJs('document.querySelector("[data-act=switchAccount]").click()');
    await waitForSelector(popup.evalJs, '[data-act=out]');
    await popup.evalJs('document.querySelector("[data-act=out]").click()');
    await waitForSelector(popup.evalJs, '#sf');
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'v1argon@example.test';
      document.getElementById('mp').value = 'Argon-V1-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '[data-item-id="argon-item-1"]');
    const argonText = await popup.evalJs('document.getElementById("list").textContent');
    assert(argonText.includes('Argon Mail'), `Missing decrypted V1 Argon2id item; got: ${argonText}`);
    console.log(`  [ok] ${browserName}: V1 + Argon2id account connects, syncs, and decrypts`);

    // 10b. Blood WebAssembly core loads and answers in real packed extension
    const coreCheck = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      const siteOk = await api.runtime.sendMessage({
        type: 'queryCore',
        pageUrl: 'https://app.mail.example/inbox',
        pageOnly: true,
      });
      const hostile = await api.runtime.sendMessage({
        type: 'queryCore',
        pageUrl: 'https://mail.example.evil.test/',
        pageOnly: true,
      });
      const search = await api.runtime.sendMessage({
        type: 'queryCore',
        query: 'argon',
      });
      return { siteOk, hostile, search };
    })()`);
    assert(coreCheck?.siteOk?.coreAvailable === true, `${browserName}: Blood WASM core unavailable: ${JSON.stringify(coreCheck)}`);
    assert(coreCheck.siteOk.matches?.length === 1 && coreCheck.siteOk.matches[0].id === 'argon-item-1', `${browserName}: unexpected site match: ${JSON.stringify(coreCheck.siteOk)}`);
    assert(coreCheck.hostile?.coreAvailable === true && coreCheck.hostile.matches?.length === 0, `${browserName}: hostile URL matched: ${JSON.stringify(coreCheck.hostile)}`);
    assert(coreCheck.search?.coreAvailable === true && coreCheck.search.matches?.[0]?.id === 'argon-item-1', `${browserName}: unexpected search match: ${JSON.stringify(coreCheck.search)}`);
    console.log(`  [ok] ${browserName}: Blood WebAssembly core loads and answers site match + search`);

    // 10c. Blood WebAssembly generator core works in real packed extension (isolated from search)
    const genCheck = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      const [r1, r2, w1, bad] = await Promise.all([
        api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random' } }),
        api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20 } }),
        api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words' } }),
        api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 7 } }),
      ]);
      const searchAfter = await api.runtime.sendMessage({ type: 'queryCore', query: 'argon' });
      return { r1, r2, w1, bad, searchAfter };
    })()`);
    assert(genCheck?.r1?.ok === true && genCheck.r1.value.length === 20, `${browserName}: default random generation failed`);
    assert(genCheck?.r2?.ok === true && genCheck.r2.value.length === 20 && genCheck.r2.value !== genCheck.r1.value, `${browserName}: concurrent random generation failed`);
    assert(!/[0O1lI|]/.test(genCheck.r1.value), `${browserName}: look-alike character appeared in generated password`);
    assert(genCheck?.w1?.ok === true && /-\d{2}$/.test(genCheck.w1.value), `${browserName}: default word phrase generation failed`);
    assert(genCheck?.bad?.ok === false && genCheck.bad.reason === 'invalid_options', `${browserName}: invalid generator options were not refused`);
    assert(genCheck?.searchAfter?.coreAvailable === true && genCheck.searchAfter.matches?.[0]?.id === 'argon-item-1', `${browserName}: search core affected by generator`);
    console.log(`  [ok] ${browserName}: Blood WebAssembly generator core answers random + words + rejects bad options`);

    // 11. H3 race test: slow sync + signOut mid-sync + background stop/wake must not restore account/vault
    mock.state.syncDelayMs = 900;
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      api.runtime.sendMessage({ type: 'sync' }).catch(() => {});
      await new Promise((r) => setTimeout(r, 80));
      await api.runtime.sendMessage({ type: 'signOut' });
    })()`);
    await sleep(1100);
    mock.state.syncDelayMs = 0;
    if (inst.stopServiceWorker) {
      await inst.stopServiceWorker();
    }
    const afterRace = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      const local = await api.storage.local.get(['account', 'syncCache']);
      return { hasAccount: Boolean(local.account), hasSyncCache: Boolean(local.syncCache) };
    })()`);
    assert(!afterRace.hasAccount, 'H3: stale sync restored account after signOut');
    assert(!afterRace.hasSyncCache, 'H3: stale sync wrote syncCache after signOut');
    console.log(`  [ok] ${browserName}: H3 stale sync after signOut + bg stop does not write back`);

    // Reconnect V1 + Argon2id briefly so we can test browser restart clears session
    await popup.close();
    popup = await inst.openPopup();
    await waitForSelector(popup.evalJs, '#sf');
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'v1argon@example.test';
      document.getElementById('mp').value = 'Argon-V1-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '[data-item-id="argon-item-1"]');

    // 12. Browser restart clears storage.session and shows restart lock reason
    await popup.close();
    await inst.stop();
    inst = await launchFn(extCopy, profileDir);
    popup = await inst.openPopup();
    await waitForSelector(popup.evalJs, '#uf');
    const restartReason = await popup.evalJs('document.getElementById("lock-reason").textContent');
    assert(/browser restarted/i.test(restartReason), `Expected restart reason, got: ${restartReason}`);
    console.log(`  [ok] ${browserName}: locks on browser restart with clear reason`);

    await popup.close();
    await inst.stop();
    inst = null;
  } finally {
    if (inst) {
      try {
        await inst.stop();
      } catch {}
    }
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {}
  }
}

// Interrupted and unanswered requests. Every check runs, so one run shows all failures.
async function runInterruptionSuite(browserName, launchFn, extCopy, mock) {
  console.log(`\nRunning ${browserName} interruption and time limit checks...`);
  const failures = [];
  const email = 'v1argon@example.test';
  const password = 'Argon-V1-Password!';
  const item = '[data-item-id="argon-item-1"]';
  let inst = null;
  let popup = null;

  const release = () => {
    mock.state.hang = null;
    mock.state.hold = null;
    for (const go of mock.state.held.splice(0)) go();
    mock.state.redirect = null;
    mock.state.redirectHits = 0;
    mock.state.refuse = null;
    mock.state.syncStatus = 0;
    mock.state.revokeSession = false;
    mock.state.offline = false;
    mock.state.dripSyncMs = 0;
    for (const s of mock.state.hung.splice(0)) s.destroy();
  };
  const submitSetup = () =>
    popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = '${email}';
      document.getElementById('mp').value = '${password}';
      document.getElementById('sf').requestSubmit();
    `);
  const submitUnlock = (pw) =>
    popup.evalJs(`
      document.getElementById('mp').value = ${JSON.stringify(pw)};
      document.getElementById('uf').requestSubmit();
    `);
  const connectAndLock = async () => {
    await submitSetup();
    await waitForSelector(popup.evalJs, item);
    await popup.evalJs('document.querySelector("[data-act=lock]").click()');
    await waitForSelector(popup.evalJs, '#uf');
  };
  const waitHung = async () => {
    for (let i = 0; i < 100 && mock.state.hung.length === 0; i++) await sleep(50);
    assert(mock.state.hung.length > 0, 'the request never reached the server');
  };
  const text = (sel) => popup.evalJs(`document.querySelector(${JSON.stringify(sel)})?.textContent || ''`);
  const shot = async (name) => {
    for (const theme of ['light', 'dark']) {
      await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
      await sleep(250);
      await popup.screenshot(`${name}-${theme}`);
    }
  };
  // What the form shows after a failed try. `red` means the field itself is marked as wrong.
  const formState = async (field) =>
    JSON.parse(
      await popup.evalJs(`JSON.stringify({
        busy: document.querySelector('form [type=submit]')?.disabled,
        alert: document.querySelector('form [role=alert]')?.textContent || '',
        red: Boolean(document.querySelector('form .box.bad, form .hint.bad, form [aria-invalid]')),
        value: document.getElementById('${field}')?.value,
      })`),
    );
  const waitAlert = (pattern) =>
    waitUntil(async () => pattern.test(await text('form [role=alert]')), `alert ${pattern}`);
  const waitUntil = async (fn, what, timeoutMs = 8000) => {
    for (const end = Date.now() + timeoutMs; Date.now() < end; ) {
      if (await fn()) return;
      await sleep(60);
    }
    throw new Error(`timed out waiting for ${what}`);
  };
  // The server ends the session, and the extension finds out while unlocking
  const endSession = async () => {
    mock.state.revokeSession = true;
    await submitUnlock(password);
    await waitUntil(async () => /server ended/i.test(await text('#lock-reason')), 'session end');
    mock.state.revokeSession = false;
  };
  const failedFirstSync = async (heading, body) => {
    await waitForSelector(popup.evalJs, '.empty', 30000);
    const h = await text('.empty h2');
    const p = await text('.empty p');
    assert(h === heading && body.test(p), `wrong text: ${h} / ${p}`);
    const focused = await popup.evalJs(`document.activeElement?.matches('.empty [data-act=sync]') || false`);
    assert(focused, 'Try again does not have focus');
  };
  const check = async (name, fn) => {
    try {
      release();
      popup = await inst.openPopup();
      await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        await api.storage.session.clear();
        await api.storage.local.clear();
      })()`);
      await popup.close();
      popup = await inst.openPopup();
      await waitForSelector(popup.evalJs, '#sf');
      await fn();
      console.log(`  [ok] ${browserName}: ${name}`);
    } catch (err) {
      failures.push(name);
      console.log(`  [FAIL] ${browserName}: ${name}: ${err.message}`);
    } finally {
      release();
      await popup?.close().catch(() => {});
    }
  };
  const withBrowser = async (opts, fn) => {
    const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-int-${browserName}-`));
    try {
      inst = await launchFn(extCopy, profileDir, opts);
      await fn();
    } finally {
      await inst?.stop().catch(() => {});
      inst = null;
      fs.rmSync(profileDir, { recursive: true, force: true });
    }
  };

  // Firefox stops an idle background after a few seconds here. In Chrome the test stops it.
  await withBrowser({}, async () => {
    await check('background stops while checking a password: popup recovers, still locked', async () => {
      await connectAndLock();
      mock.state.hang = '/prelogin';
      // Record how the browser itself ends the unanswered message
      await popup.evalJs(`{
        const api = globalThis.browser ?? globalThis.chrome;
        globalThis.__raw = 'pending';
        api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Changed-Elsewhere!', stayDuration: '12h' })
          .then((r) => { globalThis.__raw = 'resolved: ' + (r ? r.error || r.state?.screen : String(r)); }, (e) => { globalThis.__raw = 'rejected: ' + e.message; });
      }`);
      await submitUnlock('Changed-Elsewhere!');
      await waitHung();
      await inst.stopServiceWorker();
      await sleep(1500);
      console.log(`  [info] ${browserName}: message to a stopped background ${await popup.evalJs('globalThis.__raw')}`);
      const ui = await formState('mp');
      assert(Boolean(await text('#lock-reason')) && ui.busy === false, `popup stuck: ${JSON.stringify(ui)}`);
      assert(ui.alert === 'Unlocking was interrupted. Try again.', `wrong text: ${ui.alert}`);
      assert(!ui.red, 'the password field is blamed for an interruption');
      assert(ui.value === 'Changed-Elsewhere!', 'the password was not kept in the field');
      const stored = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const state = await api.runtime.sendMessage({ type: 'getState' });
        return JSON.stringify([await api.storage.local.get(null), await api.storage.session.get(null), state]);
      })()`);
      assert(!stored.includes('Changed-Elsewhere!'), 'the kept password left the input field');
      await shot('09-interrupted');
      release();
      await popup.evalJs(`document.getElementById('uf').requestSubmit()`);
      await waitForSelector(popup.evalJs, '#mpe');
      const wrong = await formState('mp');
      assert(wrong.red && wrong.value === '', `a wrong password must be red and cleared: red ${wrong.red}`);
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, item);
      await popup.evalJs('document.querySelector("[data-act=lock]").click()');
      await waitForSelector(popup.evalJs, '#uf');
      assert((await formState('mp')).value === '', 'the password is still there after unlock and lock');
    });

    await check('a kept password is gone after closing the popup and after switching account', async () => {
      await connectAndLock();
      const interrupt = async () => {
        mock.state.hang = '/prelogin';
        await submitUnlock('Changed-Elsewhere!');
        await waitHung();
        await inst.stopServiceWorker();
        await waitAlert(/interrupted/);
        assert((await formState('mp')).value === 'Changed-Elsewhere!', 'the password was not kept');
        release();
      };
      await interrupt();
      await popup.close();
      popup = await inst.openPopup();
      await waitForSelector(popup.evalJs, '#uf');
      assert((await formState('mp')).value === '', 'the password survived closing the popup');
      await interrupt();
      await popup.evalJs('document.querySelector("[data-act=switchAccount]").click()');
      await waitForSelector(popup.evalJs, '[data-act=out]');
      await popup.evalJs('document.querySelector("[data-act=out]").click()');
      await waitForSelector(popup.evalJs, '#sf');
      assert((await formState('mp')).value === '', 'the password survived switching account');
    });

    await check('background stops during the first sync: says interrupted, Enter tries again', async () => {
      mock.state.hang = '/api/sync';
      await submitSetup();
      await waitHung();
      await inst.stopServiceWorker();
      await failedFirstSync('Download interrupted', /^Your vault didn’t finish downloading from 127\.0\.0\.1:\d+\.$/);
      await shot('11c-first-sync-interrupted');
      release();
      await popup.pressEnter();
      await waitForSelector(popup.evalJs, item);
    });

    await check('server fault during the first sync: says so, Enter tries again', async () => {
      mock.state.syncStatus = 503;
      await submitSetup();
      await failedFirstSync('Couldn’t get your vault', /^The server had a problem\. Try again in a moment\.$/);
      await shot('11b-first-sync-problem');
      mock.state.syncStatus = 0;
      await popup.pressEnter();
      await waitForSelector(popup.evalJs, item);
      mock.state.syncStatus = 503;
      await popup.evalJs('document.querySelector(".foot [data-act=sync]").click()');
      await waitForSelector(popup.evalJs, '.note');
      assert(/^The server had a problem.*Your logins still work/.test(await text('.note')), 'wrong note for a server fault');
      assert(!(await text('.foot')).includes('Up to date'), 'footer says up to date after a failed sync');
      await shot('16-server-problem');
    });

    await check('two-step screen: only a wrong code is red', async () => {
      await popup.evalJs(`
        document.getElementById('srv').value = ${JSON.stringify(mock.url)};
        document.getElementById('em').value = 'v2user@example.test';
        document.getElementById('mp').value = 'Correct-V2-Password!';
        document.getElementById('sf').requestSubmit();
      `);
      await waitForSelector(popup.evalJs, '#tf');
      const submitCode = (code) =>
        popup.evalJs(`document.getElementById('totp').value = '${code}'; document.getElementById('tf').requestSubmit();`);
      mock.state.offline = true;
      await submitCode('123456');
      await waitAlert(/No answer/);
      assert(!(await formState('totp')).red, 'the code is blamed for a network error');
      await shot('15-two-step-no-answer');
      mock.state.offline = false;
      await submitCode('000000');
      await waitAlert(/That code did not work/);
      assert((await formState('totp')).red, 'a wrong code must be red');
    });

    await check('background stops after the vault opened: popup shows the open vault', async () => {
      await connectAndLock();
      mock.state.hang = '/api/sync';
      await submitUnlock(password);
      await waitHung();
      await inst.stopServiceWorker();
      await waitForSelector(popup.evalJs, item);
    });

    await check('background stops during the first sign-in: popup recovers on setup', async () => {
      mock.state.hang = '/prelogin';
      await submitSetup();
      await waitHung();
      await inst.stopServiceWorker();
      await sleep(1500);
      const ui = await popup.evalJs(`JSON.stringify({
        busy: document.querySelector('#sf [type=submit]')?.disabled,
        kept: document.getElementById('mp')?.value === '${password}',
        error: document.querySelector('[role=alert]')?.textContent || '',
      })`);
      const { busy, kept, error } = JSON.parse(ui);
      assert(busy === false && kept, `popup stuck: ${ui}`);
      assert(error.includes('That was interrupted before it finished. Try again.'), `wrong text: ${ui}`);
    });

    await check('a slow sync finishes while data still arrives', async () => {
      mock.state.dripSyncMs = 5000;
      await submitSetup();
      await waitForSelector(popup.evalJs, item, 12000);
    });

    // The note must survive Sync now, and a popup reopened after the background stopped
    const noteStays = async (pattern) => {
      const has = async (when) => {
        await waitForSelector(popup.evalJs, item);
        await waitForSelector(popup.evalJs, '.note');
        const msg = await text('.note');
        assert(pattern.test(msg), `${when}: wrong note: ${msg}`);
      };
      await has('after unlock');
      // After a refusal the button is hidden, so ask the background directly
      await popup.evalJs(`(async () => {
        const button = document.querySelector('.foot [data-act=sync]');
        if (button) return button.click();
        await (globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'sync' });
      })()`);
      await sleep(400);
      await has('after Sync now');
      await popup.close();
      await inst.stopServiceWorker();
      popup = await inst.openPopup();
      await has('after reopening');
    };

    await check('server refuses the sign-in: cached vault opens and the note says why', async () => {
      await connectAndLock();
      await endSession();
      mock.state.refuse = 'SSO sign-in is required';
      await submitUnlock(password);
      await noteStays(/^The server refused the sign-in.*only allows single sign-on.*Your logins still work/);
      await shot('12-refused');
      assert(!(await popup.evalJs('Boolean(document.querySelector(".foot [data-act=sync]"))')), 'a sync button that cannot work is shown');
      // A refusal can last for days, so an old sync shows its date
      await popup.evalJs(`(async () => {
        const { local } = (globalThis.browser ?? globalThis.chrome).storage;
        const { syncCache } = await local.get('syncCache');
        await local.set({ syncCache: { ...syncCache, syncedAt: new Date(2026, 11, 3, 9, 42).getTime() } });
      })()`);
      await popup.close();
      popup = await inst.openPopup();
      await waitForSelector(popup.evalJs, '.note');
      assert(/Last synced 3 Dec, 09:42\./.test(await text('.note')), `no date: ${await text('.note')}`);
      await shot('12b-refused-with-date');
      release();
      await popup.evalJs('document.querySelector(".note [data-act=lock]").click()');
      await waitForSelector(popup.evalJs, '#uf');
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, item);
      const left = await text('.note');
      assert(left === '', `note stayed after a good sign-in: ${left}`);
    });

    await check('ended session and server down: Sign in again, and the cached vault keeps opening', async () => {
      await connectAndLock();
      await endSession();
      mock.state.offline = true;
      const opensWithSignIn = async () => {
        await submitUnlock(password);
        await waitForSelector(popup.evalJs, '.note [data-act=lock]');
        await waitForSelector(popup.evalJs, item);
        assert(/^Can’t reach.*Sign in again$/.test(await text('.note')), `wrong note: ${await text('.note')}`);
        assert(!(await popup.evalJs('Boolean(document.querySelector("[data-act=sync]"))')), 'a sync button that cannot work is shown');
      };
      await opensWithSignIn();
      await shot('13-ended-session-offline');
      await popup.evalJs('document.querySelector(".note [data-act=lock]").click()');
      await waitForSelector(popup.evalJs, '#uf');
      await opensWithSignIn();
      mock.state.offline = false;
      await popup.evalJs('document.querySelector(".note [data-act=lock]").click()');
      await waitForSelector(popup.evalJs, '#uf');
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, '.foot [data-act=sync]');
      assert((await text('.note')) === '', 'note stayed after signing in again');
    });

    await check('disabled account: stays locked with a plain message', async () => {
      await connectAndLock();
      await endSession();
      mock.state.refuse = 'This user has been disabled';
      await submitUnlock(password);
      await waitAlert(/^This account is disabled\. Contact whoever runs your server\.$/);
      const ui = await formState('mp');
      assert(!ui.red, 'the password field is blamed for a disabled account');
      await shot('14-disabled');
    });

    await check('server unreachable: the note says so and stays', async () => {
      await connectAndLock();
      mock.state.offline = true;
      await submitUnlock(password);
      await noteStays(/^Can’t reach/);
    });
  });

  // The normal 30 s idle limit, so the time limits are what ends these.
  await withBrowser({ idleMs: 30000 }, async () => {
    await check('server never answers the sign-in: clear message', async () => {
      mock.state.hang = '/prelogin';
      await submitSetup();
      await waitForSelector(popup.evalJs, '#srve', 20000);
      const msg = await text('#srve');
      assert(msg === 'No answer in time. Check the address, or your VPN.', `wrong text: ${msg}`);
      await shot('10-no-answer');
    });

    // Leaving a screen while its request is still running. The late reply must change nothing.
    const click = (act) => popup.evalJs(`document.querySelector('[data-act=${act}]').click()`);
    const waitHeld = () => waitUntil(async () => mock.state.held.length > 0, 'the held request');
    const background = () =>
      popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const res = await api.runtime.sendMessage({ type: 'getState' });
        return res.state.screen;
      })()`);
    const lateReply = async () => {
      mock.state.hold = null;
      for (const go of mock.state.held.splice(0)) go();
      await sleep(1500);
    };
    const submitCode = () =>
      popup.evalJs(`document.getElementById('totp').value = '123456'; document.getElementById('tf').requestSubmit();`);
    const setupAs = (em, pw) =>
      popup.evalJs(`
        document.getElementById('srv').value = ${JSON.stringify(mock.url)};
        document.getElementById('em').value = '${em}';
        document.getElementById('mp').value = '${pw}';
        document.getElementById('sf').requestSubmit();
      `);
    // Type into the new screen, let the old reply arrive, and expect everything as it was
    const expectUntouched = async (form, screen) => {
      await waitForSelector(popup.evalJs, `#${form}`);
      await popup.evalJs(`document.getElementById('mp').value = 'typed-since'`);
      await lateReply();
      const now = await popup.evalJs(`JSON.stringify({
        form: document.querySelector('form')?.id || 'none',
        mp: document.getElementById('mp')?.value ?? null,
        alert: document.querySelector('[role=alert]')?.textContent || '',
      })`);
      const bg = await background();
      const { form: shown, mp, alert } = JSON.parse(now);
      assert(
        shown === form && mp === 'typed-since' && alert === '' && bg === screen,
        `late reply changed something: ${now}, background is ${bg}`,
      );
    };

    await check('switching account during an unlock: a late refusal is ignored', async () => {
      await connectAndLock();
      await endSession();
      mock.state.refuse = 'SSO sign-in is required';
      mock.state.hold = '/connect/token';
      await submitUnlock('Changed-Elsewhere!');
      await waitHeld();
      await click('switchAccount');
      await waitForSelector(popup.evalJs, '[data-act=out]');
      await click('out');
      await expectUntouched('sf', 'setup');
    });

    const connectTwoStep = async () => {
      await setupAs('v2user@example.test', 'Correct-V2-Password!');
      await waitForSelector(popup.evalJs, '#tf');
    };
    // Locked, session ended, so the next unlock asks for a code
    const twoStepLocked = async () => {
      await connectTwoStep();
      await submitCode();
      await waitForSelector(popup.evalJs, '[data-item-id="item-v2-1"]');
      mock.state.revokeSession = true;
      await click('sync');
      await waitForSelector(popup.evalJs, '#uf');
      mock.state.revokeSession = false;
    };

    await check('switching account during an unlock: no late jump to the two-step screen', async () => {
      await twoStepLocked();
      mock.state.hold = '/connect/token';
      await submitUnlock('Correct-V2-Password!');
      await waitHeld();
      await click('switchAccount');
      await waitForSelector(popup.evalJs, '[data-act=out]');
      await click('out');
      await expectUntouched('sf', 'setup');
    });

    await check('Back during a two-step sign-in: stays signed out, also in the background', async () => {
      await connectTwoStep();
      mock.state.hold = '/connect/token';
      await submitCode();
      await waitHeld();
      await click('cancel2fa');
      await expectUntouched('sf', 'setup');
    });

    await check('Back during a two-step unlock: stays locked, also in the background', async () => {
      await twoStepLocked();
      await submitUnlock('Correct-V2-Password!');
      await waitForSelector(popup.evalJs, '#tf');
      mock.state.hold = '/connect/token';
      await submitCode();
      await waitHeld();
      await click('cancel2fa');
      await expectUntouched('uf', 'locked');
      assert(/server ended/i.test(await text('#lock-reason')), 'the lock reason changed');
    });

    await check('Escape from weak protection during a sign-in: stays signed out', async () => {
      await setupAs('oldweak@example.test', 'OldWeak-Password!');
      await waitForSelector(popup.evalJs, '#wt');
      mock.state.hold = '/connect/token';
      await click('weakgo');
      await waitHeld();
      await popup.evalJs('window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))');
      await expectUntouched('sf', 'setup');
    });

    // Two notchkey tabs. Going back in the first must not touch what the second one opened.
    let second = null;
    const openSecond = async () => {
      second = await inst.openTab();
    };
    const closeSecond = async () => {
      await second?.close().catch(() => {});
      second = null;
    };
    const stored = () =>
      popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get(['account', 'syncCache'])
        .then((r) => (r.account?.email || 'no account') + (r.syncCache ? ', saved vault' : ', no saved vault'))`);
    const expectOpen = async (what) => {
      const now = `${await background()}, ${await stored()}`;
      assert(now === `unlocked, ${what}, saved vault`, `the other tab's vault was changed: ${now}`);
    };

    await check('two tabs: Back during a sign-in leaves the vault the other tab opened', async () => {
      try {
        await openSecond();
        await connectTwoStep();
        mock.state.hold = '/connect/token';
        await submitCode();
        await waitHeld();
        mock.state.hold = null;
        await second.evalJs(`
          document.getElementById('srv').value = ${JSON.stringify(mock.url)};
          document.getElementById('em').value = '${email}';
          document.getElementById('mp').value = '${password}';
          document.getElementById('sf').requestSubmit();
        `);
        await waitForSelector(second.evalJs, item);
        await click('cancel2fa');
        await sleep(300);
        await expectOpen(email);
        await lateReply();
        await expectOpen(email);
      } finally {
        await closeSecond();
      }
    });

    await check('two tabs: Back during an unlock leaves the vault the other tab unlocked', async () => {
      try {
        await twoStepLocked();
        await openSecond();
        await submitUnlock('Correct-V2-Password!');
        await waitForSelector(popup.evalJs, '#tf');
        mock.state.hold = '/connect/token';
        await submitCode();
        await waitHeld();
        mock.state.hold = null;
        await second.evalJs(`
          document.getElementById('mp').value = 'Correct-V2-Password!';
          document.getElementById('uf').requestSubmit();
        `);
        await waitForSelector(second.evalJs, '#tf');
        await second.evalJs(`document.getElementById('totp').value = '123456'; document.getElementById('tf').requestSubmit();`);
        await waitForSelector(second.evalJs, '[data-item-id="item-v2-1"]');
        await click('cancel2fa');
        await sleep(300);
        await expectOpen('v2user@example.test');
        await lateReply();
        await expectOpen('v2user@example.test');
      } finally {
        await closeSecond();
      }
    });

    await check('two tabs: an old setup form shows the vault already here instead of replacing it', async () => {
      try {
        await openSecond();
        await submitSetup();
        await waitForSelector(popup.evalJs, item);
        await second.evalJs(`
          document.getElementById('srv').value = ${JSON.stringify(mock.url)};
          document.getElementById('em').value = 'oldweak@example.test';
          document.getElementById('mp').value = 'OldWeak-Password!';
          document.getElementById('sf').requestSubmit();
        `);
        await waitForSelector(second.evalJs, item);
        await expectOpen(email);
      } finally {
        await closeSecond();
      }
    });

    // Settings replies held back in the page itself, then let go after the user moved on
    const holdReplies = (type) =>
      popup.evalJs(`{
        const { runtime } = globalThis.browser ?? globalThis.chrome;
        const original = runtime.sendMessage.bind(runtime);
        globalThis.__letGo = [];
        runtime.sendMessage = async (msg) => {
          const reply = await original(msg);
          if (msg.type === '${type}') await new Promise((go) => globalThis.__letGo.push(go));
          return reply;
        };
      }`);
    const letGo = () =>
      popup.evalJs(`(async () => {
        const waiting = globalThis.__letGo.length;
        for (const go of globalThis.__letGo) go();
        await new Promise((r) => setTimeout(r, 300));
        return waiting;
      })()`);
    const choose = (id, value) =>
      popup.evalJs(`{
        const el = document.getElementById('${id}');
        el.value = '${value}';
        el.dispatchEvent(new Event('change', { bubbles: true }));
      }`);

    await check('late "Stay unlocked" reply after leaving Settings: new time shown, list left alone', async () => {
      await submitSetup();
      await waitForSelector(popup.evalJs, item);
      const before = await text('.foot [data-act=lock]');
      await holdReplies('setStayDuration');
      await click('settings');
      await waitForSelector(popup.evalJs, '#theme');
      await choose('stay', '7d');
      await click('back');
      await waitForSelector(popup.evalJs, item);
      await popup.evalJs(`globalThis.__row = document.querySelector('${item}'); true`);
      await waitUntil(async () => popup.evalJs('globalThis.__letGo.length > 0'), 'the held reply');
      assert((await letGo()) === 1, 'no reply was held');
      assert(await popup.evalJs('globalThis.__row.isConnected'), 'the late reply drew the screen again');
      const label = await text('.foot [data-act=lock]');
      assert(label !== before, `Home still says ${label}`);
      await click('lock');
      await waitForSelector(popup.evalJs, '#uf');
    });

    await check('late theme reply after locking: the Locked screen keeps its reason', async () => {
      await submitSetup();
      await waitForSelector(popup.evalJs, item);
      await holdReplies('setTheme');
      await click('settings');
      await waitForSelector(popup.evalJs, '#theme');
      await choose('theme', 'dark');
      await waitUntil(async () => popup.evalJs('globalThis.__letGo.length > 0'), 'the held reply');
      await click('back');
      await click('lock');
      await waitForSelector(popup.evalJs, '#uf');
      const reason = await text('#lock-reason');
      await letGo();
      await click('reveal'); // Draws the screen again from what the popup believes
      assert((await text('#lock-reason')) === reason && reason, `reason was "${reason}", now "${await text('#lock-reason')}"`);
    });

    await check('locking during a sync: the late reply does not clear a typed password', async () => {
      await submitSetup();
      await waitForSelector(popup.evalJs, item);
      mock.state.hold = '/api/sync';
      await popup.evalJs('document.querySelector(".foot [data-act=sync]").click()');
      await waitHeld();
      await click('lock');
      await expectUntouched('uf', 'locked');
    });

    await check('refused with no saved vault: no pointless sync, Sign in again has focus', async () => {
      await connectAndLock();
      await endSession();
      await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.remove('syncCache')`);
      mock.state.refuse = 'SSO sign-in is required';
      await popup.evalJs(`
        globalThis.__skeleton = false;
        new MutationObserver(() => {
          if (document.querySelector('.sk')) globalThis.__skeleton = true;
        }).observe(document.getElementById('app'), { childList: true });
      `);
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, '.empty [data-act=lock]');
      await sleep(300);
      assert((await text('.empty h2')) === 'The server refused the sign-in', `wrong heading: ${await text('.empty h2')}`);
      assert(await popup.evalJs(`document.activeElement?.matches('.empty [data-act=lock]') || false`), 'no focus on Sign in again');
      assert(!(await popup.evalJs('globalThis.__skeleton')), 'a sync that cannot work was started');
      await shot('17-first-sync-refused');
    });

    const REDIRECTS = /^That address redirects somewhere else\. Enter your server’s final address\.$/;
    await check('sign-in redirected to another server: stopped, nothing is sent there', async () => {
      mock.state.redirect = { path: '/connect/token', status: 307, to: `${mock.otherUrl}/elsewhere` };
      await submitSetup();
      await waitAlert(REDIRECTS);
      assert(mock.state.redirectHits === 0, 'the login hash was sent to the redirect target');
      await shot('18-redirect');
    });

    await check('sync redirected on the same server: stopped, and not called unreachable', async () => {
      await submitSetup();
      await waitForSelector(popup.evalJs, item);
      mock.state.redirect = { path: '/api/sync', status: 308, to: `${mock.url}/elsewhere` };
      await popup.evalJs('document.querySelector(".foot [data-act=sync]").click()');
      await waitForSelector(popup.evalJs, '.note');
      assert(/^That address redirects somewhere else/.test(await text('.note')), `wrong note: ${await text('.note')}`);
      assert(mock.state.redirectHits === 0, 'the redirect was followed');
      await waitForSelector(popup.evalJs, item);
      // Chrome remembers a permanent redirect unless told not to
      mock.state.redirect = null;
      await popup.evalJs('document.querySelector(".note [data-act=sync]").click()');
      await waitUntil(async () => (await text('.note')) === '', 'sync to work once the redirect is gone');
    });

    await check('server never answers the first sync: clear message, then Enter tries again', async () => {
      mock.state.hang = '/api/sync';
      await submitSetup();
      await failedFirstSync(
        'Can’t reach your server',
        /^You’re signed in, but 127\.0\.0\.1:\d+ stopped answering before your vault arrived\. Check your connection, or your VPN\.$/,
      );
      await shot('11-first-sync-failed');
      release();
      await popup.pressEnter();
      await waitForSelector(popup.evalJs, item);
    });

    await check('server never answers: cached vault still opens', async () => {
      await connectAndLock();
      const tFast = Date.now();
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, item);
      console.log(`  [info] ${browserName}: fast server unlock: ${Date.now() - tFast} ms`);
      await click('lock');
      await waitForSelector(popup.evalJs, '#uf');
      mock.state.hang = '/';
      const tSilent = Date.now();
      await submitUnlock(password);
      await waitForSelector(popup.evalJs, item, 10000);
      const silentMs = Date.now() - tSilent;
      console.log(`  [info] ${browserName}: silent server unlock: ${silentMs} ms`);
      assert(silentMs < 8000, `silent server unlock took too long: ${silentMs} ms`);
      const msg = await text('.note');
      assert(/Can’t reach/.test(msg), `expected offline note, got: ${msg}`);

      // Open popup must follow the late answer without reopening:
      // delay refresh past 3 s, then answer with ended session -> popup switches to Locked with 0 items
      mock.state.hang = null;
      for (const s of mock.state.hung.splice(0)) s.destroy();
      await click('lock');
      await waitForSelector(popup.evalJs, '#uf');
      mock.state.delayTokenMs = 3800;
      mock.state.revokeSession = true;
      try {
        await submitUnlock(password);
        await waitForSelector(popup.evalJs, item, 8000);
        // Now wait for the late 400 to arrive and lock the already-open popup
        await waitForSelector(popup.evalJs, '#uf', 6000);
        assert((await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0, 'items left on screen after late lock');
        const lockReason = await text('#lock-reason');
        assert(/ended the session/i.test(lockReason), `expected ended-session reason, got: ${lockReason}`);
        assert(
          !(await popup.evalJs(`document.getElementById('app').innerText.includes('Server unreachable')`)),
          'locked screen must not show Server unreachable after server answered',
        );
        if (browserName === 'chrome') {
          for (const theme of ['light', 'dark']) {
            await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
            await sleep(60);
            await popup.screenshot(`26-late-lock-${theme}`);
          }
          await popup.evalJs(`document.documentElement.dataset.theme = 'light'`);
        }
      } finally {
        mock.state.delayTokenMs = 0;
        mock.state.revokeSession = false;
      }
    });
  });

  assert(failures.length === 0, `${browserName}: ${failures.length} failed: ${failures.join(' | ')}`);
}

// A vault over 10 MB: saved, still there after a browser restart, readable offline, and quick enough.
async function runLargeVaultSuite(browserName, launchFn, extCopy, mock) {
  console.log(`\nRunning ${browserName} large vault checks...`);
  const failures = [];
  const password = 'Big-Vault-Password!';
  const last = `[data-item-id="big-item-0"]`;
  // A small disk, made by the workflow, so the browser can really run out of room
  const smallDisk = process.env.SMALL_DISK;
  const say = (text) => console.log(`  [info] ${browserName}: ${text}`);
  const check = async (name, fn) => {
    try {
      await fn();
      console.log(`  [ok] ${browserName}: ${name}`);
    } catch (err) {
      failures.push(name);
      console.log(`  [FAIL] ${browserName}: ${name}: ${err.message}`);
    }
  };

  const text = (popup, sel) =>
    popup.evalJs(`(document.querySelector(${JSON.stringify(sel)})?.textContent || '').replace(/\\s+/g, ' ').trim()`);
  const connect = async (popup) => {
    await waitForSelector(popup.evalJs, '#sf');
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'big@example.test';
      document.getElementById('mp').value = '${password}';
      document.getElementById('sf').requestSubmit();
    `);
  };
  const unlock = (popup) =>
    popup.evalJs(`
      document.getElementById('mp').value = '${password}';
      document.getElementById('uf').requestSubmit();
    `);
  const until = async (popup, condition, what, timeoutMs = 60000) => {
    for (const end = Date.now() + timeoutMs; Date.now() < end; await sleep(50)) {
      if (await popup.evalJs(`Boolean(${condition})`)) return;
    }
    throw new Error(`timed out waiting for ${what}: ${(await text(popup, '#app')).slice(0, 200)}`);
  };
  const saved = async (popup) =>
    JSON.parse(
      await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache').then((r) =>
        JSON.stringify({
          bytes: r.syncCache ? JSON.stringify(r.syncCache.ciphers).length : 0,
          items: r.syncCache?.ciphers.length ?? 0,
          syncedAt: r.syncCache?.syncedAt ?? 0,
        }))`),
    );
  // Runs an action and gives its time and the longest moment the popup could not react
  const timed = async (popup, action, done) => {
    await popup.evalJs(`{
      let prev = performance.now();
      globalThis.__gap = 0;
      clearInterval(globalThis.__tick);
      globalThis.__tick = setInterval(() => {
        const now = performance.now();
        globalThis.__gap = Math.max(globalThis.__gap, now - prev);
        prev = now;
      }, 5);
    }`);
    const start = Date.now();
    await action();
    await until(popup, done, 'the big vault');
    const total = Date.now() - start;
    await sleep(100);
    return { total, stuck: Math.round(await popup.evalJs('globalThis.__gap')) };
  };
  const list = `document.querySelector('${last}')`;

  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-big-${browserName}-`));
  let inst = null;
  try {
    inst = await launchFn(extCopy, profileDir, { idleMs: 30000 });
    await check('no permission warning at install or update', async () => {
      const dist = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
      const { permissions } = JSON.parse(fs.readFileSync(path.join(dist, 'manifest.json'), 'utf8'));
      const warnings = await inst.permissionWarnings(permissions);
      say(`${permissions.join(', ')} gives ${warnings.length} warnings`);
      assert(permissions.includes('unlimitedStorage'), 'unlimitedStorage is not requested');
      assert(permissions.includes('activeTab'), 'activeTab is not requested');
      assert(warnings.length === 0, `warnings: ${warnings.join(' | ')}`);
      // Proves that this check can see a warning at all
      const known = await inst.permissionWarnings([...permissions, 'tabs']);
      assert(known.length === 1, `expected one warning for tabs, got ${known.length}`);
    });

    let popup = await inst.openPopup();
    let syncedAt = 0;
    await check('a vault over 10 MB syncs and is saved', async () => {
      await connect(popup);
      await until(popup, `${list} || document.querySelector('.empty h2')`, 'the vault or a message');
      const now = await saved(popup);
      assert(now.bytes > 10 * 1024 * 1024, `saved ${now.bytes} bytes, the popup says: ${await text(popup, '.empty')}`);
      assert(now.items === BIG_ITEMS, `saved ${now.items} items`);
      syncedAt = now.syncedAt;
      say(`saved ${(now.bytes / 1024 / 1024).toFixed(1)} MiB, ${now.items} items`);
    });
    if (syncedAt) {
      await check('the popup stays usable with it', async () => {
        await popup.close();
        popup = await inst.openPopup();
        let opened = 0;
        for (const end = Date.now() + 60000; !opened && Date.now() < end; await sleep(20)) {
          opened = await popup.evalJs(`${list} ? performance.now() : 0`);
        }
        say(`open popup to full list ${Math.round(opened)} ms`);
        await popup.close();
        popup = await inst.openPopup();
        await until(popup, list, 'the big vault');
        const settings = await timed(popup, () => popup.evalJs(`document.querySelector('[data-act=settings]').click()`), `document.querySelector('#theme')`);
        const back = await timed(popup, () => popup.evalJs(`document.querySelector('[data-act=back]').click()`), list);
        const lock = await timed(popup, () => popup.evalJs(`document.querySelector('[data-act=lock]').click()`), `document.querySelector('#uf')`);
        const open = await timed(popup, () => unlock(popup), list);
        for (const [name, t] of Object.entries({ settings, back, lock, 'unlock with sync': open })) {
          say(`${name}: ${t.total} ms, popup stuck for at most ${t.stuck} ms`);
        }
        assert(opened > 0 && opened < 5000, `opening took ${opened} ms`);
        const worst = Math.max(settings.stuck, back.stuck, lock.stuck, open.stuck);
        assert(worst < 1000, `the popup was stuck for ${worst} ms`);
      });
      await check('after a browser restart it opens offline, complete', async () => {
        await inst.stop();
        await sleep(500);
        inst = await launchFn(extCopy, profileDir, { idleMs: 30000 });
        mock.state.offline = true;
        popup = await inst.openPopup();
        await waitForSelector(popup.evalJs, '#uf');
        await unlock(popup);
        await until(popup, list, 'the big vault');
        const count = await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`);
        assert(count > 0 && count < 100, `expected virtualized window (<100 rows), got ${count}`);
        const totalText = await popup.evalJs(`document.getElementById('q')?.placeholder || ''`);
        assert(totalText.includes('4,500'), `expected search placeholder with 4,500 items, got: ${totalText}`);
        assert(/Can’t reach/.test(await text(popup, '.note')), 'no offline note');
        assert((await saved(popup)).items === BIG_ITEMS, 'the saved vault changed');
      });
    }
  } finally {
    mock.state.offline = false;
    await inst?.stop().catch(() => {});
    fs.rmSync(profileDir, { recursive: true, force: true });
  }

  if (smallDisk) {
    const dir = fs.mkdtempSync(path.join(smallDisk, `${browserName}-`));
    const filler = path.join(smallDisk, 'filler');
    try {
      inst = await launchFn(extCopy, dir, { idleMs: 30000 });
      const popup = await inst.openPopup();
      await check('disk full: says so, and the old copy and its sync date stay', async () => {
        await connect(popup);
        await until(popup, list, 'the big vault');
        const before = await saved(popup);
        fillDisk(filler);
        await popup.evalJs(`document.querySelector('.foot [data-act=sync]').click()`);
        await until(popup, `document.querySelector('.note')`, 'a note');
        const note = await text(popup, '.note');
        assert(/^notchkey couldn’t save to this computer\. Free up some disk space, then try again\. If that doesn’t help, restart your browser\./.test(note), `the note says: ${note}`);
        assert(await popup.evalJs(`Boolean(${list})`), 'the vault is gone from the screen');
        const after = await saved(popup);
        assert(after.syncedAt === before.syncedAt && after.items === before.items, `the saved copy changed: ${JSON.stringify(after)}`);
        for (const theme of ['light', 'dark']) {
          await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
          await sleep(250);
          await popup.screenshot(`19-disk-full-${theme}`);
        }
        await popup.evalJs(`document.documentElement.dataset.theme = 'light'`);
      });
      await check('disk full, then room again: the saved vault opens after a restart', async () => {
        fs.rmSync(filler, { force: true });
        await inst.stop();
        await sleep(500);
        inst = await launchFn(extCopy, dir, { idleMs: 30000 });
        const again = await inst.openPopup();
        await waitForSelector(again.evalJs, '#uf');
        await unlock(again);
        await until(again, list, 'the big vault');
        assert((await text(again, '.note')) === '', `note: ${await text(again, '.note')}`);
      });
    } finally {
      await inst?.stop().catch(() => {});
      fs.rmSync(filler, { force: true });
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } else {
    say('disk full not tested, SMALL_DISK is not set');
  }

  assert(failures.length === 0, `${browserName}: ${failures.length} failed: ${failures.join(' | ')}`);
}

// Everything that must stay safe when the browser cannot write at all, each in a fresh browser
// on a disk that is really full. It is filled again before each step.
async function runFullDiskSuite(browserName, launchFn, extCopy, mock) {
  const smallDisk = process.env.SMALL_DISK;
  if (!smallDisk) return console.log(`  [info] ${browserName}: full disk not tested, SMALL_DISK is not set`);
  console.log(`\nRunning ${browserName} full disk checks...`);
  const failures = [];
  const item = '[data-item-id="argon-item-1"]';
  const password = 'Argon-V1-Password!';
  const NO_ROOM = 'notchkey couldn’t save to this computer. Free up some disk space, then try again. If that doesn’t help, restart your browser.';
  const STILL_HERE = 'Signing out didn’t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';
  const say = (text) => console.log(`  [info] ${browserName}: ${text}`);
  let fillers = 0;
  let keepFull = null;
  const topUp = () => {
    if (fs.statfsSync(smallDisk).bfree > 0) fillDisk(path.join(smallDisk, `filler-${fillers++}`));
  };
  // Browsers keep a little spare room in their own files, so use that up too, until the browser
  // itself refuses a small write twice in a row. Firefox gives some back when it tidies its files,
  // so from then on the disk is topped up all the time.
  const fillFor = async (js) => {
    keepFull ??= setInterval(topUp, 10);
    for (let i = 0, refused = 0; i < 400; i++) {
      topUp();
      const ok = await js(`(globalThis.browser ?? globalThis.chrome).storage.local
        .set({ ['pad' + Date.now()]: 'x'.repeat(700) }).then(() => true, () => false)`);
      refused = ok ? 0 : refused + 1;
      if (refused === 2) return;
    }
    throw new Error('the browser never ran out of room');
  };
  const free = () => {
    clearInterval(keepFull);
    keepFull = null;
    for (const f of fs.readdirSync(smallDisk)) if (f.startsWith('filler-')) fs.rmSync(path.join(smallDisk, f));
  };

  // Firefox tidies its files now and then, which can let one more write through. Nothing was
  // refused then, so there is nothing to check, and the whole step is done again.
  class HadRoom extends Error {}

  const check = async (name, fn, tries = 5) => {
    let again = false;
    const dir = fs.mkdtempSync(path.join(smallDisk, `${browserName}-`));
    const t = { inst: null, popup: null };
    const start = async () => {
      t.inst = await launchFn(extCopy, dir, { idleMs: 30000 });
      t.popup = await t.inst.openPopup();
    };
    const js = (code) => t.popup.evalJs(code);
    Object.assign(t, {
      js,
      fill: () => fillFor(js),
      text: (sel) => js(`(document.querySelector(${JSON.stringify(sel)})?.textContent || '').replace(/\\s+/g, ' ').trim()`),
      click: (act) => js(`document.querySelector('[data-act=${act}]').click()`),
      see: (sel) => waitForSelector(js, sel, 15000),
      choose: (id, value) =>
        js(`{ const el = document.getElementById('${id}'); el.value = '${value}'; el.dispatchEvent(new Event('change', { bubbles: true })); }`),
      connect: () =>
        js(`
          document.getElementById('srv').value = ${JSON.stringify(mock.url)};
          document.getElementById('em').value = 'v1argon@example.test';
          document.getElementById('mp').value = '${password}';
          document.getElementById('sf').requestSubmit();
        `),
      unlock: () => js(`document.getElementById('mp').value = '${password}'; document.getElementById('uf').requestSubmit();`),
      open: async () => {
        await t.connect();
        await t.see(item);
        await sleep(300);
        await t.fill();
      },
      // Waits for the message, or finds out that the change was saved after all
      refused: async (sel, saved) => {
        for (const end = Date.now() + 15000; Date.now() < end; await sleep(60)) {
          if (await js(`Boolean(document.querySelector('${sel}'))`)) return;
          if (await js(`(async () => { const l = (globalThis.browser ?? globalThis.chrome).storage.local; return Boolean(${saved}); })()`)) {
            await sleep(300);
            if (!(await js(`Boolean(document.querySelector('${sel}'))`))) throw new HadRoom();
          }
        }
        throw new Error(`no message: ${await t.text('#app')}`);
      },
      reopen: async () => {
        await t.popup.close();
        t.popup = await t.inst.openPopup();
      },
      restart: async () => {
        await t.inst.stop();
        await sleep(500);
        await start();
      },
      memory: () =>
        js(`(globalThis.browser ?? globalThis.chrome).storage.session.get(null).then((r) =>
          JSON.stringify({ key: Boolean(r.userKeyB64), token: Boolean(r.accessToken), lockAt: r.lockAt ?? null }))`).then(JSON.parse),
      disk: () =>
        js(`(globalThis.browser ?? globalThis.chrome).storage.local.get(['account', 'syncCache']).then((r) =>
          Object.keys(r).sort().join())`),
      locked: async (reason) => {
        await t.see('#uf');
        assert(reason.test(await t.text('#lock-reason')), `reason: ${await t.text('#lock-reason')}`);
        const { key, token } = await t.memory();
        assert(!key && !token, 'the key or token is still in memory');
        await t.fill();
        await t.reopen();
        await t.see('#uf');
        assert(reason.test(await t.text('#lock-reason')), `reason after reopening: ${await t.text('#lock-reason')}`);
      },
      shot: async (name) => {
        for (const theme of ['light', 'dark']) {
          await js(`document.documentElement.dataset.theme = '${theme}'`);
          await sleep(250);
          await t.popup.screenshot(`${name}-${theme}`);
        }
      },
    });
    try {
      await start();
      await t.see('#sf');
      await fn(t);
      console.log(`  [ok] ${browserName}: ${name}`);
    } catch (err) {
      again = err instanceof HadRoom && tries > 1;
      if (again) say(`one write still fitted, doing "${name}" again`);
      else failures.push(name);
      if (!again) console.log(`  [FAIL] ${browserName}: ${name}: ${err.message || 'the disk never stayed full'}`);
    } finally {
      mock.state.revokeSession = false;
      mock.state.disabled = false;
      await t.inst?.stop().catch(() => {});
      free();
      fs.rmSync(dir, { recursive: true, force: true });
    }
    if (again) await check(name, fn, tries - 1);
  };

  const signoutRepeats = Math.max(1, Number(process.env.FULL_DISK_SIGNOUT_REPEATS || '1') || 1);
  const onlySignout = process.env.ONLY_FULL_DISK_SIGNOUT === '1';

  if (!onlySignout) {
  await check('full disk: Lock', async (t) => {
    await t.open();
    await t.click('lock');
    await t.locked(/^You locked the vault/);
  });
  await check('full disk: time ran out', async (t) => {
    await t.open();
    await t.js(`(globalThis.browser ?? globalThis.chrome).storage.session.set({ lockAt: Date.now() - 1000 })`);
    await t.reopen();
    await t.locked(/ran out at/);
  });
  for (const [name, flag] of [['server ended the session', 'revokeSession'], ['account disabled', 'disabled']]) {
    await check(`full disk: ${name}`, async (t) => {
      await t.open();
      mock.state[flag] = true;
      await t.click('sync');
      await t.locked(flag === 'disabled' ? /^This account is disabled/ : /^Your server ended the session/);
      await t.fill();
      await t.unlock();
      await sleep(2500);
      assert(!(await t.memory()).key, 'the vault opened again');
    });
  }
  }

  for (let rep = 1; rep <= signoutRepeats; rep++) {
  const repLabel = signoutRepeats > 1 ? ` (${rep}/${signoutRepeats})` : '';
  await check(`full disk: sign-out removes the data, or says that it is still here${repLabel}`, async (t) => {
    await t.open();
    await t.click('settings');
    await t.see('#theme');
    await t.click('signOut');
    await t.see('[data-act=out]');
    await t.click('out');
    await sleep(1500);
    let left = '';
    let readFailed = false;
    try {
      left = await t.disk();
    } catch (err) {
      readFailed = true;
      say(`sign-out on a full disk: disk read failed (${err?.message ?? err})`);
    }
    assert(!(await t.memory()).key, 'the key is still in memory');
    if (readFailed) {
      free();
      await t.restart();
      // Old account must never come back unlocked or usable after freeing disk and restarting.
      assert(
        !(await t.js(`Boolean(document.getElementById('q'))`)),
        'OLD ACCOUNT CAME BACK UNLOCKED after full-disk sign-out and restart',
      );
      for (let i = 1; i <= 3 && (await t.disk()); i++) {
        if (await t.js(`Boolean(document.querySelector('[data-act=switchAccount]'))`)) {
          await t.click('switchAccount');
          await sleep(1000);
          say(`sign out again with room after unreadable disk, try ${i}: ${(await t.disk()) || 'nothing left'}`);
        } else {
          break;
        }
      }
      await t.see('#sf');
      assert((await t.disk()) === '', 'data is still on the disk after freeing space and restarting');
      return;
    }
    say(`sign-out on a full disk leaves: ${left || 'nothing'}`);
    if (left) {
      await t.see('[data-act=switchAccount]');
      assert((await t.text('[role=alert]')) === STILL_HERE, `alert: ${await t.text('[role=alert]')}`);
      free();
      for (let i = 1; i <= 3 && (await t.disk()); i++) {
        await t.click('switchAccount');
        await sleep(1000);
        say(`sign out again with room, try ${i}: ${(await t.disk()) || 'nothing left'}`);
      }
    }
    await t.see('#sf');
    assert((await t.disk()) === '', 'data is still on the disk');
    free();
    await t.restart();
    await t.see('#sf');
    assert((await t.disk()) === '', 'data came back after a restart');
  });
  }

  if (onlySignout) {
    assert(failures.length === 0, `${browserName} full-disk sign-out failed: ${failures.join(', ')}`);
    return;
  }

  // Chrome manages to wipe everything on a full disk, so here it is told that it could not
  await check('sign-out that could not finish: the Locked screen says so', async (t) => {
    await t.connect();
    await t.see(item);
    await t.click('settings');
    await t.see('#theme');
    await t.js(`{
      const { runtime } = globalThis.browser ?? globalThis.chrome;
      const original = runtime.sendMessage.bind(runtime);
      runtime.sendMessage = async (msg) => {
        if (msg.type !== 'signOut') return original(msg);
        const { state } = await original({ type: 'lock' });
        const note = ${JSON.stringify(STILL_HERE)};
        return { ok: false, error: note, state: { ...state, signOutNote: note } };
      };
    }`);
    await t.click('signOut');
    await t.see('[data-act=out]');
    await t.click('out');
    await t.see('[data-act=switchAccount]');
    assert((await t.js(`Boolean(document.getElementById('mp'))`)) === false, 'password field still shown');
    assert((await t.js(`Boolean(document.getElementById('uf'))`)) === false, 'unlock form still shown');
    assert((await t.text('[role=alert]')) === STILL_HERE, `alert: ${await t.text('[role=alert]')}`);
    assert((await t.text('[data-act=switchAccount]')) === 'Sign out again', 'no way to sign out again');
    await t.shot('24-sign-out-unfinished');
  });

  await check('full disk: sign-in says why and keeps nothing', async (t) => {
    await t.fill();
    await t.connect();
    await t.refused('form [role=alert]', `document.querySelector('${item}')`);
    assert((await t.text('form [role=alert]')) === NO_ROOM, `alert: ${await t.text('form [role=alert]')}`);
    assert((await t.disk()) === '' && !(await t.memory()).key, 'something was kept');
    await t.shot('20-disk-full-sign-in');
  });

  await check('full disk: unlock opens from memory with disk note', async (t) => {
    await t.open();
    await t.click('lock');
    await t.see('#uf');
    const beforeEpoch = await t.js(`(globalThis.browser ?? globalThis.chrome).storage.local.get('stateEpoch').then((r) => r.stateEpoch ?? 0)`);
    await t.fill();
    await t.unlock();
    await t.see(item);
    await t.refused('.note', `(await l.get('stateEpoch')).stateEpoch > ${beforeEpoch}`);
    assert((await t.text('.note b')) === NO_ROOM, `note: ${await t.text('.note')}`);
    await t.shot('21-disk-full-unlock');
    free();
  });

  await check('full disk: a shorter time counts at once, a longer one does not, and the screen says so', async (t) => {
    const HOUR = 3600 * 1000;
    await t.open();
    const before = (await t.memory()).lockAt;
    await t.click('settings');
    await t.see('#theme');
    await t.choose('stay', '4h');
    await t.refused('.note', `(await l.get('prefs')).prefs?.stayDuration === '4h'`);
    assert((await t.text('.note b')) === `${NO_ROOM} This unlock will still lock sooner; your saved setting didn’t change.`, `note: ${await t.text('.note')}`);
    assert((await t.memory()).lockAt <= Date.now() + 4 * HOUR, '4 hours is not in force');
    assert((await t.js(`document.getElementById('stay').value`)) === '12h', 'Settings did not keep saved 12h');
    await t.shot('22-disk-full-setting');

    // Longer, and leaving Settings before the answer
    const inForce = (await t.memory()).lockAt;
    await t.fill();
    await t.choose('stay', '7d');
    await t.click('back');
    await t.refused('.note', `(await l.get('prefs')).prefs?.stayDuration === '7d'`);
    assert((await t.memory()).lockAt === inForce && inForce < before, 'a time that was not saved is in force');
    const clock = await t.js(`new Date(${inForce}).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })`);
    assert((await t.text('.foot [data-act=lock]')).endsWith(clock), `Home says ${await t.text('.foot [data-act=lock]')}, not ${clock}`);
    assert((await t.text('.note')).includes(clock), `note: ${await t.text('.note')}`);
    await t.shot('23-disk-full-setting-home');

    await t.click('settings');
    await t.see('#theme');
    await t.fill();
    await t.choose('theme', 'dark');
    await t.refused('.note', `(await l.get('prefs')).prefs?.theme === 'dark'`);
    assert((await t.js('document.documentElement.dataset.theme')) === 'light', 'the unsaved look stayed');
    assert((await t.js(`document.getElementById('theme').value`)) === 'light', 'Settings shows the unsaved look');
  });

  await check('unreadable saved data: popup is never blank and probes broken profile recovery', async (t) => {
    await t.open();
    await t.fill();
    await t.restart();
    const probeBeforeFree = await t.js(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      let getErr = '';
      try { await api.storage.local.get(null); } catch (e) { getErr = String(e?.message || e); }
      return { getErr, text: document.getElementById('app')?.innerText?.trim() || '' };
    })()`);
    free();
    const probeAfterFree = await t.js(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      let getErr = '';
      try { await api.storage.local.get(null); } catch (e) { getErr = String(e?.message || e); }
      let clearErr = '';
      if (getErr) {
        try { await api.storage.local.clear(); } catch (e) { clearErr = String(e?.message || e); }
      }
      return { getErr, clearErr, text: document.getElementById('app')?.innerText?.trim() || '' };
    })()`);
    say(
      `restart-at-0-bytes probe: beforeFree.getErr=${JSON.stringify(probeBeforeFree.getErr)} afterFree.getErr=${JSON.stringify(probeAfterFree.getErr)} clearErr=${JSON.stringify(probeAfterFree.clearErr)} appLen=${probeBeforeFree.text.length}`,
    );
    assert(probeBeforeFree.text.length > 0, 'popup was blank after restart at 0 bytes');
    if (probeBeforeFree.getErr) {
      assert(
        probeBeforeFree.text.includes('notchkey can’t read its saved data'),
        `wrong unreadable text: ${probeBeforeFree.text}`,
      );
      await t.shot('24-unreadable');
      await t.click('retryInit');
    }
  });

  assert(failures.length === 0, `${browserName}: ${failures.length} failed: ${failures.join(' | ')}`);
}

function fillDisk(file) {
  const fd = fs.openSync(file, 'w');
  try {
    for (let size = 1 << 20; size >= 512; size >>= 1) {
      const block = Buffer.alloc(size);
      try {
        while (fs.writeSync(fd, block) === size);
      } catch (err) {
        if (err.code !== 'ENOSPC') throw err;
      }
    }
  } finally {
    fs.closeSync(fd);
  }
}

// Test the unreadable-data recovery and two-step reset screen in a test copy of the extension.
async function runRecoveryScreenSuite(browserName, launchFn, extCopy) {
  console.log(`\nRunning ${browserName} recovery screen checks...`);
  const brokenCopy = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-broken-${browserName}-`));
  fs.cpSync(extCopy, brokenCopy, { recursive: true });
  const popupJsPath = path.join(brokenCopy, 'popup.js');
  const patch =
    `(() => { const a = globalThis.browser ?? globalThis.chrome; const o = a.runtime.sendMessage.bind(a.runtime); let n = 4; a.runtime.sendMessage = (m) => (m?.type === 'getState' && n-- > 0 ? Promise.resolve(undefined) : o(m)); })();\n`;
  fs.writeFileSync(popupJsPath, patch + fs.readFileSync(popupJsPath, 'utf8'));

  const inst = await launchFn(brokenCopy);
  try {
    const popup = await inst.openPopup();
    const click = (act) => popup.evalJs(`document.querySelector('[data-act="${act}"]')?.click()`);
    const shot = async (name) => {
      if (browserName !== 'chrome') return;
      for (const theme of ['light', 'dark']) {
        await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
        await sleep(60);
        await popup.screenshot(`${name}-${theme}`);
      }
      await popup.evalJs(`document.documentElement.dataset.theme = 'light'`);
    };

    await waitForSelector(popup.evalJs, '[data-act="retryInit"]');
    const firstText = await popup.evalJs(`document.getElementById('app').innerText`);
    assert(firstText.includes('notchkey can’t read its saved data'), `missing heading: ${firstText}`);
    assert(firstText.includes('Free up some disk space, then restart your browser.'), `missing hint: ${firstText}`);
    await shot('24-unreadable');

    await click('retryInit');
    await waitForSelector(popup.evalJs, '[data-act="armReset"]');
    await click('armReset');
    await waitForSelector(popup.evalJs, '[data-act="confirmReset"]');
    const focusedAct = await popup.evalJs(`document.activeElement?.dataset?.act || ''`);
    assert(focusedAct === 'cancelReset', `expected focus on cancelReset, got: ${focusedAct}`);
    await popup.evalJs(
      `window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', repeat: true, bubbles: true, cancelable: true }))`,
    );
    await sleep(60);
    assert(
      await popup.evalJs(`Boolean(document.querySelector('[data-act="confirmReset"]'))`),
      'held Enter must not confirm reset',
    );
    await shot('25-unreadable-reset');

    await click('confirmReset');
    await waitForSelector(popup.evalJs, '#sf');
    console.log(`  [ok] ${browserName}: recovery screen -> Try again -> Reset -> confirm -> Setup`);
  } finally {
    await inst.stop().catch(() => {});
    fs.rmSync(brokenCopy, { recursive: true, force: true });
  }
}

async function runSessionClearFailureSuite(browserName, launchFn, extCopy, mock) {
  const MSG = 'Could not lock the open session. Close the browser to clear it.';
  const profile1 = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-sc1-${browserName}-`));
  const inst = await launchFn(extCopy, profile1);
  try {
    const popup = await inst.openPopup();
    const click = (act) => popup.evalJs(`document.querySelector('[data-act="${act}"]')?.click()`);
    const shot = async (name) => {
      if (browserName !== 'chrome') return;
      for (const theme of ['light', 'dark']) {
        await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
        await sleep(60);
        await popup.screenshot(`${name}-${theme}`);
      }
      await popup.evalJs(`document.documentElement.dataset.theme = 'light'`);
    };
    const injectFailOnce = (type) =>
      popup.evalJs(`(() => {
        const api = globalThis.browser || globalThis.chrome;
        if (!window.__origSend) window.__origSend = api.runtime.sendMessage.bind(api.runtime);
        let armed = true;
        api.runtime.sendMessage = (msg, ...rest) => {
          if (armed && msg && msg.type === ${JSON.stringify(type)}) {
            armed = false;
            return Promise.resolve({ ok: false, error: ${JSON.stringify(MSG)} });
          }
          return window.__origSend(msg, ...rest);
        };
      })()`);

    await waitForSelector(popup.evalJs, '#sf');
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'v1argon@example.test';
      document.getElementById('mp').value = 'Argon-V1-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#list');

    // 1. Failed lock shows alert on unlocked screen, keeps lock clickable, and clears on retry.
    await injectFailOnce('lock');
    await click('lock');
    await waitForSelector(popup.evalJs, '.note[role="alert"]');
    const lockErr = await popup.evalJs(`document.querySelector('.note[role="alert"]')?.innerText || ''`);
    assert(lockErr.includes(MSG), `${browserName}: missing lock failure message: ${lockErr}`);
    assert(
      await popup.evalJs(`Boolean(document.querySelector('#list'))`),
      `${browserName}: must stay on unlocked screen after failed lock`,
    );
    await shot('27-lock-failed');
    await click('lock');
    await waitForSelector(popup.evalJs, '#uf');
    assert(
      !(await popup.evalJs(`document.body.innerText`)).includes(MSG),
      `${browserName}: lock error must clear after successful retry`,
    );

    // 2. Failed signOut from Settings shows alert, keeps Sign out clickable, and clears on retry.
    await popup.evalJs(`
      document.getElementById('mp').value = 'Argon-V1-Password!';
      document.getElementById('uf').requestSubmit();
    `);
    await waitForSelector(popup.evalJs, '#list');
    await click('settings');
    await waitForSelector(popup.evalJs, '[data-act="signOut"]');
    await injectFailOnce('signOut');
    await click('signOut');
    await waitForSelector(popup.evalJs, '[data-act="out"]');
    await click('out');
    await waitForSelector(popup.evalJs, '.note[role="alert"]');
    const soErr = await popup.evalJs(`document.querySelector('.note[role="alert"]')?.innerText || ''`);
    assert(soErr.includes(MSG), `${browserName}: missing signOut failure message: ${soErr}`);
    await click('signOut');
    await waitForSelector(popup.evalJs, '[data-act="out"]');
    await click('out');
    await waitForSelector(popup.evalJs, '#sf');
    assert(
      !(await popup.evalJs(`document.body.innerText`)).includes(MSG),
      `${browserName}: signOut error must clear after successful retry`,
    );
    console.log(`  [ok] ${browserName}: failed lock & signOut show alert and clear on second click`);
  } finally {
    await inst.stop().catch(() => {});
    fs.rmSync(profile1, { recursive: true, force: true });
  }

  // 3. Failed resetLocal on unreadable screen shows alert with exact message.
  const brokenCopy = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-resetfail-${browserName}-`));
  fs.cpSync(extCopy, brokenCopy, { recursive: true });
  const popupJsPath = path.join(brokenCopy, 'popup.js');
  const patch = `(() => {
    const a = globalThis.browser ?? globalThis.chrome;
    const o = a.runtime.sendMessage.bind(a.runtime);
    let getN = 4;
    let failReset = true;
    a.runtime.sendMessage = (m) => {
      if (m?.type === 'getState' && getN-- > 0) return Promise.resolve(undefined);
      if (m?.type === 'resetLocal' && failReset) {
        failReset = false;
        return Promise.resolve({ ok: false, error: ${JSON.stringify(MSG)} });
      }
      return o(m);
    };
  })();\n`;
  fs.writeFileSync(popupJsPath, patch + fs.readFileSync(popupJsPath, 'utf8'));
  const profile2 = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-sc2-${browserName}-`));
  const inst2 = await launchFn(brokenCopy, profile2);
  try {
    const p2 = await inst2.openPopup();
    await waitForSelector(p2.evalJs, '[data-act="retryInit"]');
    await p2.evalJs(`document.querySelector('[data-act="retryInit"]').click()`);
    await waitForSelector(p2.evalJs, '[data-act="armReset"]');
    await p2.evalJs(`document.querySelector('[data-act="armReset"]').click()`);
    await waitForSelector(p2.evalJs, '[data-act="confirmReset"]');
    await p2.evalJs(`document.querySelector('[data-act="confirmReset"]').click()`);
    await waitForSelector(p2.evalJs, '.fine[role="alert"]');
    const rErr = await p2.evalJs(`document.querySelector('.fine[role="alert"]')?.innerText || ''`);
    assert(rErr.includes(MSG), `${browserName}: missing reset failure message: ${rErr}`);
    console.log(`  [ok] ${browserName}: failed resetLocal shows exact alert`);
  } finally {
    await inst2.stop().catch(() => {});
    fs.rmSync(brokenCopy, { recursive: true, force: true });
    fs.rmSync(profile2, { recursive: true, force: true });
  }

  // 4. Real runtime.reload() clears a stuck session key in both Chrome (dev mode on) and Firefox.
  const reloadCopy = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-reload-${browserName}-`));
  fs.cpSync(extCopy, reloadCopy, { recursive: true });
  const bgPath = path.join(reloadCopy, 'background.js');
  const bgShim = `(() => {
    const a = globalThis.browser ?? globalThis.chrome;
    const origClear = a.storage.session.clear.bind(a.storage.session);
    const origRemove = a.storage.session.remove.bind(a.storage.session);
    const origSet = a.storage.session.set.bind(a.storage.session);
    const shouldFail = async () => Boolean((await a.storage.local.get('__testFailClear')).__testFailClear);
    a.storage.session.clear = async () => { if (await shouldFail()) throw new Error('clear stuck'); return origClear(); };
    a.storage.session.remove = async (k) => { if (await shouldFail()) throw new Error('remove stuck'); return origRemove(k); };
    a.storage.session.set = async (v) => {
      if (v && ('userKeyB64' in v || 'userKeyVersion' in v || 'accessToken' in v) && (await shouldFail())) {
        throw new Error('set stuck');
      }
      return origSet(v);
    };
  })();\n`;
  fs.writeFileSync(bgPath, bgShim + fs.readFileSync(bgPath, 'utf8'));
  const profile3 = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-sc3-${browserName}-`));
  const inst3 =
    browserName === 'chrome'
      ? await launchFn(reloadCopy, profile3, { devMode: true })
      : await launchFn(reloadCopy, profile3);
  try {
    const p3 = await inst3.openPopup();
    await waitForSelector(p3.evalJs, '#sf');
    await p3.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(mock.url)};
      document.getElementById('em').value = 'v1argon@example.test';
      document.getElementById('mp').value = 'Argon-V1-Password!';
      document.getElementById('sf').requestSubmit();
    `);
    await waitForSelector(p3.evalJs, '#list');
    await p3.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ __testFailClear: true })`);
    await p3.evalJs(`document.querySelector('[data-act="lock"]')?.click()`).catch(() => {});
    await sleep(1800);
    let pAfter = null;
    for (let i = 0; i < 15 && !pAfter; i++) {
      try {
        pAfter = await inst3.openPopup();
      } catch {
        await sleep(300);
      }
    }
    assert(pAfter, `${browserName}: could not reopen popup after runtime.reload()`);
    await waitForSelector(pAfter.evalJs, '#uf');
    const bodyText = await pAfter.evalJs(`document.body.innerText`);
    assert(
      bodyText.includes('You locked the vault at'),
      `${browserName}: expected manual lock reason after reload, got: ${bodyText}`,
    );
    const sessionAfter = await pAfter.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.session.get(['userKeyB64', 'userKeyVersion'])`);
    assert(!sessionAfter?.userKeyB64 && !sessionAfter?.userKeyVersion, `${browserName}: session key must be gone after runtime.reload()`);
    const markAfter = await pAfter.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get('reloadAttempted')`);
    assert(markAfter?.reloadAttempted === true, `${browserName}: reloadAttempted mark must survive reload`);
    console.log(`  [ok] ${browserName}: stuck session clear triggers runtime.reload(), clears key, keeps manual reason`);
  } finally {
    await inst3.stop().catch(() => {});
    fs.rmSync(reloadCopy, { recursive: true, force: true });
    fs.rmSync(profile3, { recursive: true, force: true });
  }
}

async function runCorePerfSuite(browserName, launchFn, extCopy, mock) {
  console.log(`\nRunning ${browserName} core query timing benchmark (cold vs warm)...`);
  const cases = [
    {
      label: '1,000 items',
      email: 'perf1k@example.test',
      password: 'Perf-1K-Password!',
      pageUrl: 'https://svc999.example/login',
      expectedId: 'perf-1000-999',
      query: 'service 999',
    },
    {
      label: '10,000 items',
      email: 'perf10k@example.test',
      password: 'Perf-10K-Password!',
      pageUrl: 'https://svc9999.example/login',
      expectedId: 'perf-10000-9999',
      query: 'service 9999',
    },
    {
      label: '>10 MB cache (4,500 items)',
      email: 'big@example.test',
      password: 'Big-Vault-Password!',
      pageUrl: `https://site${BIG_ITEMS - 1}.example/`,
      expectedId: `big-item-${BIG_ITEMS - 1}`,
      query: `site ${BIG_ITEMS - 1}`,
    },
  ];

  for (const c of cases) {
    const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-perf-${browserName}-`));
    let phase = 'launch';
    const caseT0 = Date.now();
    // Use Firefox's default 30 s idle timeout in the perf suite so a 10,000-item connect/sync
    // on a slow runner does not trip the shortened 3 s test timeout (stopServiceWorker waits idleMs + 600).
    const inst =
      browserName === 'firefox'
        ? await launchFn(extCopy, profileDir, { idleMs: 30_000 })
        : await launchFn(extCopy, profileDir);
    try {
      const popup = await inst.openPopup();
      await waitForSelector(popup.evalJs, '#sf');
      // Connect directly via runtime message so we measure true sign-in + sync completion
      // without drawing Step 1's unvirtualized 10,000-row DOM list or racing stopServiceWorker()
      // against an in-flight handleConnect snapshot build.
      phase = 'connect/sync';
      const setupT0 = Date.now();
      const connRes = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        let phase = 'connect';
        try {
          let r = await api.runtime.sendMessage({
            type: 'connect',
            serverUrl: ${JSON.stringify(mock.url)},
            email: ${JSON.stringify(c.email)},
            masterPassword: ${JSON.stringify(c.password)},
            stayDuration: '4h',
          });
          if (r?.ok && r.state?.screen === 'syncing') {
            phase = 'sync';
            r = await api.runtime.sendMessage({ type: 'sync' });
          }
          return { ok: Boolean(r?.ok), screen: r?.state?.screen ?? null, error: r?.error ?? null, phase };
        } catch (err) {
          return { ok: false, screen: null, error: String(err), phase, threw: true };
        }
      })()`);
      const setupMs = Date.now() - setupT0;
      assert(
        connRes?.ok && connRes.screen === 'unlocked',
        `${browserName} perf (${c.label}) [phase=${connRes?.phase ?? phase}, setup=${setupMs}ms, total=${Date.now() - caseT0}ms]: connect/sync failed: ${JSON.stringify(connRes)}`,
      );
      phase = 'read-syncCache';
      const cacheInfo = JSON.parse(
        await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache').then((r) =>
          JSON.stringify({
            items: r.syncCache?.ciphers?.length ?? 0,
            bytes: r.syncCache ? JSON.stringify(r.syncCache).length : 0,
          }))`),
      );
      assert(cacheInfo.items > 0, `${browserName} perf (${c.label}): syncCache empty after connect`);
      await sleep(300);

      // Stop background worker so the next queryCore is truly cold (wake + storage read + decrypt + WASM build)
      phase = 'stopServiceWorker';
      if (inst.stopServiceWorker) {
        let stopped = false;
        for (let attempt = 0; attempt < 4 && !stopped; attempt++) {
          stopped = await inst.stopServiceWorker();
          if (!stopped) await sleep(500);
        }
        assert(stopped, `${browserName} perf (${c.label}): could not stop background worker`);
      }
      await sleep(300);

      phase = 'query';
      const timings = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        let qPhase = 'cold';
        let coldTries = 0;
        try {
          const sendCold = async () => {
            const t0 = performance.now();
            let coldRes;
            for (let tries = 0; tries < 10; tries++) {
              coldTries = tries + 1;
              try {
                coldRes = await api.runtime.sendMessage({
                  type: 'queryCore',
                  pageUrl: ${JSON.stringify(c.pageUrl)},
                  pageOnly: true,
                });
                break;
              } catch (err) {
                if (tries === 9 || !String(err).includes('Receiving end does not exist')) throw err;
                await new Promise((r) => setTimeout(r, 100));
              }
            }
            return { coldRes, coldMs: performance.now() - t0 };
          };
          const { coldRes, coldMs } = await sendCold();

          qPhase = 'warm_site';
          const warmSiteSamples = [];
          for (let i = 0; i < 5; i++) {
            const s0 = performance.now();
            const r = await api.runtime.sendMessage({
              type: 'queryCore',
              pageUrl: ${JSON.stringify(c.pageUrl)},
              pageOnly: true,
            });
            warmSiteSamples.push(performance.now() - s0);
            if (!r?.coreAvailable || r.matches?.[0]?.id !== ${JSON.stringify(c.expectedId)}) {
              return { error: 'warm site mismatch: ' + JSON.stringify(r), qPhase, coldTries };
            }
          }

          qPhase = 'warm_search';
          const warmSearchSamples = [];
          for (let i = 0; i < 5; i++) {
            const s0 = performance.now();
            const r = await api.runtime.sendMessage({
              type: 'queryCore',
              query: ${JSON.stringify(c.query)},
              limit: 50,
            });
            warmSearchSamples.push(performance.now() - s0);
            if (!r?.coreAvailable || r.matches?.[0]?.id !== ${JSON.stringify(c.expectedId)}) {
              return { error: 'warm search mismatch: ' + JSON.stringify(r), qPhase, coldTries };
            }
          }

          warmSiteSamples.sort((a, b) => a - b);
          warmSearchSamples.sort((a, b) => a - b);
          return {
            coldOk: coldRes?.coreAvailable === true && coldRes.matches?.[0]?.id === ${JSON.stringify(c.expectedId)},
            coldMs: Math.round(coldMs * 10) / 10,
            coldTries,
            warmSiteMedianMs: Math.round(warmSiteSamples[2] * 10) / 10,
            warmSearchMedianMs: Math.round(warmSearchSamples[2] * 10) / 10,
          };
        } catch (err) {
          return { error: String(err), qPhase, coldTries };
        }
      })()`);

      assert(
        !timings?.error,
        `${browserName} perf (${c.label}) [phase=${timings?.qPhase ?? phase}, coldTries=${timings?.coldTries}, total=${Date.now() - caseT0}ms]: ${timings?.error}`,
      );
      assert(timings?.coldOk === true, `${browserName} perf (${c.label}): cold query failed`);
      const mb = (cacheInfo.bytes / (1024 * 1024)).toFixed(2);
      console.log(
        `  [perf] ${browserName} | ${c.label} (${cacheInfo.items} items, ${mb} MiB cache, setup=${setupMs}ms, coldTries=${timings.coldTries}): cold=${timings.coldMs}ms, warm_site=${timings.warmSiteMedianMs}ms, warm_search=${timings.warmSearchMedianMs}ms`,
      );
      await popup.close();
    } catch (err) {
      throw new Error(`${browserName} perf (${c.label}) failed at phase=${phase} after ${Date.now() - caseT0}ms: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      await inst.stop().catch(() => {});
      fs.rmSync(profileDir, { recursive: true, force: true });
    }
  }
}

// Every suite runs, so one run shows all failures
async function runSuites(...suites) {
  const errors = [];
  for (const run of suites) await run().catch((err) => errors.push(err.message));
  assert(errors.length === 0, errors.join('\n'));
}

// Main
if (IS_MAIN) {
const partIdx = args.indexOf('--part');
const TARGET_PART = partIdx >= 0 ? args[partIdx + 1] : 'all';
if (!['all', 'main', 'extra'].includes(TARGET_PART)) {
  throw new Error(`Invalid --part ${TARGET_PART} (expected all, main, or extra)`);
}
await loadCryptoHelper();
checkShippedManifests();
const mock = await startMockServer();
const chromeExtCopy = makeHeadlessExtCopy(DIST_CHROME, 'chrome');
const firefoxExtCopy = makeHeadlessExtCopy(DIST_FIREFOX, 'firefox');

try {
  if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'chrome') {
    assert(CHROME_BIN, 'Chromium/Chrome binary not found');
    const run = ['chrome', launchChrome, chromeExtCopy, mock];
    if (process.env.ONLY_FULL_DISK_SIGNOUT === '1') {
      await runSuites(() => runFullDiskSuite(...run));
    } else if (TARGET_PART === 'main') {
      await runSuites(
        () => runBrowserSuite(...run),
        () => runInterruptionSuite(...run),
      );
    } else if (TARGET_PART === 'extra') {
      await runSuites(
        () => runLargeVaultSuite(...run),
        () => runFullDiskSuite(...run),
        () => runRecoveryScreenSuite('chrome', launchChrome, chromeExtCopy),
        () => runSessionClearFailureSuite(...run),
        () => runCorePerfSuite(...run),
      );
    } else {
      await runSuites(
        () => runBrowserSuite(...run),
        () => runInterruptionSuite(...run),
        () => runLargeVaultSuite(...run),
        () => runFullDiskSuite(...run),
        () => runRecoveryScreenSuite('chrome', launchChrome, chromeExtCopy),
        () => runSessionClearFailureSuite(...run),
        () => runCorePerfSuite(...run),
      );
    }
  }
  if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'firefox') {
    assert(FIREFOX_BIN, 'Firefox binary not found');
    const run = ['firefox', launchFirefox, firefoxExtCopy, mock];
    if (process.env.ONLY_FULL_DISK_SIGNOUT === '1') {
      await runSuites(() => runFullDiskSuite(...run));
    } else if (TARGET_PART === 'main') {
      await runSuites(
        () => runBrowserSuite(...run),
        () => runInterruptionSuite(...run),
      );
    } else if (TARGET_PART === 'extra') {
      await runSuites(
        () => runLargeVaultSuite(...run),
        () => runFullDiskSuite(...run),
        () => runSessionClearFailureSuite(...run),
        () => runCorePerfSuite(...run),
      );
    } else {
      await runSuites(
        () => runBrowserSuite(...run),
        () => runInterruptionSuite(...run),
        () => runLargeVaultSuite(...run),
        () => runFullDiskSuite(...run),
        () => runSessionClearFailureSuite(...run),
        () => runCorePerfSuite(...run),
      );
    }
  }
  console.log(`\nBROWSER TESTS PASSED (${TARGET_BROWSER}, ${TARGET_PART})`);
} finally {
  mock.server.close();
  mock.other.close();
  fs.rmSync(chromeExtCopy, { recursive: true, force: true });
  fs.rmSync(firefoxExtCopy, { recursive: true, force: true });
}
}
