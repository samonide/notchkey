// Independent QA for notchkey PR 36 (V2 account keys and downgrade refusal).
// Runs against real Vaultwarden 1.38.0 with accounts created via the official web vaults
// (current VW web vault for V2, v2026.10.1 for V1), plus a dishonest MITM proxy.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { CDP, CHROME_BIN, sleep } from '../test-browsers.mjs';
import {
  assert,
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  makeTestExtCopy,
  waitFor,
} from '../test-popup-2d2.mjs';

const opt = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1]; };
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const OUT = path.resolve(opt('out', `out/qa-pr36-${LABEL}`));
const SHOTS = path.join(OUT, `screenshots-${LABEL}`);
fs.mkdirSync(SHOTS, { recursive: true });

const ROOT = path.resolve(import.meta.dirname, '../..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const WEB_VAULT = 'https://localhost:8443';
const OLD_WEB_VAULT = process.env.OLD_WEB_VAULT;
const TS = Date.now();
const V2_EMAIL = `qa36-v2-${TS}@example.test`;
const V1_EMAIL = `qa36-v1-${TS}@example.test`;
const V2_ROTATE_EMAIL = `qa36-rot-${TS}@example.test`;
const PASSWORD = `${crypto.randomBytes(14).toString('base64url')}Aa1!`;
const NEW_PASSWORD = `${crypto.randomBytes(14).toString('base64url')}Bb2@`;
const ITEM_NAME = 'QA36 Saved Login';
const ITEM_USER = 'akane-qa36@example.test';
const ITEM_PASS = 'SavedPass-PR36!';

const STOPPED = 'Sync stopped for your safety';
const NO_MATCH = 'Your account’s keys on the server have changed.';
const NOT_VALID = 'didn’t pass a safety check, so they weren’t used.';
const DISK_MSG = 'couldn’t save to this computer';

const results = [];
function record(id, status, expected, actual, extra = {}) {
  results.push({ id, status, expected, actual, ...extra });
  console.log(`[${status}] ${LABEL} | ${id} | expected=${expected} | actual=${actual}${extra.note ? ` | ${extra.note}` : ''}`);
}

async function bundle(contents, format) {
  const out = await esbuild.build({
    stdin: { contents, resolveDir: ROOT, loader: 'ts' },
    bundle: true,
    write: false,
    format,
    globalName: format === 'iife' ? 'nk' : undefined,
    platform: format === 'iife' ? 'browser' : 'node',
    target: 'es2022',
    packages: format === 'iife' ? undefined : 'external',
  });
  return out.outputFiles[0].text;
}

async function loadApp() {
  const file = path.join(ROOT, 'out', 'qa-pr36-app.mjs');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const modules = ['crypto/bytes', 'crypto/kdf', 'crypto/enc-v1', 'crypto/cose', 'crypto/vault', 'api/client'];
  const lines = modules.map((m) => `export * from './src/${m}.ts';`);
  fs.writeFileSync(file, await bundle([...lines, `export * from './tests/v2-account-keys.ts';`].join('\n'), 'esm'));
  return import(file);
}

async function startHttps(forward) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36-tls-'));
  const [key, cert] = ['key', 'cert'].map((name) => path.join(dir, name));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.wasm': 'application/wasm' };
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
    const { pathname } = new URL(req.url, WEB_VAULT);
    if (pathname === '/qa-login') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<!doctype html><title>QA36 Login</title><form onsubmit="return false"><input id="user" name="username" autocomplete="username"><input id="pass" name="password" type="password" autocomplete="current-password"></form>`);
      return;
    }
    const file = server.pages && path.join(server.pages, pathname === '/' ? 'index.html' : path.normalize(pathname));
    if (!file || !fs.statSync(file, { throwIfNoEntry: false })?.isFile()) return forward(req, res);
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] ?? 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
  });
  fs.rmSync(dir, { recursive: true, force: true });
  const { port } = new URL(WEB_VAULT);
  await new Promise((r) => server.listen(Number(port), '127.0.0.1', r));
  return server;
}

async function withWebVaultChrome(fn) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36-wv-'));
  const proc = spawn(
    CHROME_BIN,
    ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
      '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--window-size=1280,900', 'about:blank'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  proc.stderr.on('data', (d) => (stderr += d));
  let cdp;
  try {
    await waitFor(() => stderr.match(/DevTools listening on (ws:\/\/\S+)/)?.[1], 'Chrome for web vault', 45000);
    cdp = new CDP(stderr.match(/DevTools listening on (ws:\/\/\S+)/)[1]);
    await cdp.open();
    const { targetId } = await cdp.send('Target.createTarget', { url: `${WEB_VAULT}/#/login` });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const evalJs = async (expression) => {
      const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(`web vault: ${r.exceptionDetails.text}`);
      return r.result?.value;
    };
    const nav = async (url) => {
      await cdp.send('Page.navigate', { url }, sessionId);
      await sleep(800);
    };
    const type = async (selector, index, text) => {
      await evalJs(`(() => {
        const el = document.querySelectorAll(${JSON.stringify(selector)})[${index}];
        el.focus();
        el.select();
      })()`);
      await cdp.send('Input.insertText', { text }, sessionId);
    };
    const press = (words) =>
      evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => ${words}.test((x.textContent || '').trim()) && x.offsetParent);
        b?.click();
        return Boolean(b);
      })()`);
    await fn({ evalJs, nav, type, press });
  } finally {
    cdp?.close();
    proc.kill('SIGKILL');
    try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  }
}

async function registerInWebVault(email) {
  await withWebVaultChrome(async ({ evalJs, nav, type, press }) => {
    await nav(`${WEB_VAULT}/#/register`);
    await waitFor(() => evalJs(`Boolean(document.querySelector('input[type=email]'))`), 'register email input', 45000);
    const atPasswords = () => evalJs(`document.querySelectorAll('input[type=password]').length >= 2`);
    await waitFor(async () => {
      if (await atPasswords()) return true;
      await type('input[type=email]', 0, email);
      await sleep(300);
      await press('/^continue$/i');
      await sleep(2500);
      return atPasswords();
    }, 'register password step', 45000);
    await type('input[type=password]', 0, PASSWORD);
    await type('input[type=password]', 1, PASSWORD);
    await sleep(300);
    assert(await press('/^create account$/i'), 'no Create account button');
    await waitFor(async () => (await fetch(`${VW_URL}/admin/users/by-mail/${encodeURIComponent(email)}`)).ok, 'account created', 45000);
  });
}

async function loginAndChangeMasterPasswordInWebVault(email, oldPw, newPw) {
  await withWebVaultChrome(async ({ evalJs, nav, type, press }) => {
    await nav(`${WEB_VAULT}/#/login`);
    await waitFor(() => evalJs(`Boolean(document.querySelector('input[type=email]'))`), 'login email', 45000);
    await waitFor(async () => {
      if (await evalJs(`document.querySelectorAll('input[type=password]').length >= 1`)) return true;
      await type('input[type=email]', 0, email);
      await sleep(200);
      await press('/^continue$/i');
      await sleep(2000);
      return evalJs(`document.querySelectorAll('input[type=password]').length >= 1`);
    }, 'login password step', 30000);
    await type('input[type=password]', 0, oldPw);
    await sleep(300);
    const clickedLogin = await press('/^log in with master password$/i') || await press('/^log in$/i');
    assert(clickedLogin, 'no Log in with master password button');
    try {
      await waitFor(() => evalJs(`location.hash.includes('/vault')`), 'vault loaded after login', 30000);
    } catch (e) {
      const seen = await evalJs(`location.href + ' | ' + document.body.innerText.slice(0, 300)`).catch(() => '');
      throw new Error(`${e.message} (seen: ${seen})`);
    }
    await nav(`${WEB_VAULT}/#/settings/security/password`);
    await waitFor(() => evalJs(`document.querySelectorAll('input[type=password]').length >= 3`), 'change password form', 30000);
    await type('input[type=password]', 0, oldPw);
    await type('input[type=password]', 1, newPw);
    await type('input[type=password]', 2, newPw);
    await sleep(200);
    assert(await press('/change master password/i'), 'no Change master password button');
    await waitFor(() => evalJs(`location.hash.includes('/login') || document.body.innerText.includes('Log in')`), 'logged out after pw change', 30000);
  });
}

async function addLogin(app, email, password, version) {
  const kdf = await app.fetchPrelogin(VW_URL, email);
  const masterKey = await app.deriveMasterKey(password, email, kdf);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: await app.hashMasterPassword(masterKey, password),
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, await app.stretchMasterKey(masterKey));
  assert(userKey.version === version, `expected V${version}, got V${userKey.version}`);
  const enc = async (text) =>
    version === 1
      ? app.encryptV1(app.utf8ToBytes(text), userKey.rawKey)
      : `7.${app.bytesToBase64(await app.encryptV2Text(text, userKey.rawKey))}`;
  const res = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1,
      name: await enc(ITEM_NAME),
      login: {
        username: await enc(ITEM_USER),
        password: await enc(ITEM_PASS),
        uris: [{ uri: await enc(`${WEB_VAULT}/qa-login`), match: 1 }],
      },
    }),
  });
  assert(res.ok, `add login failed: ${res.status}`);
  const { profile } = await app.fetchSync(VW_URL, tok.accessToken);
  return { accountKeys: profile.accountKeys, userKey: userKey.rawKey, tok, profile };
}

function startProxy(app) {
  const state = { mode: 'good', userKey: null, forceAuthFailOnce: false, hits: [] };
  const signed = (k, userKey) =>
    app.signedAccountKeys({
      seed: 9,
      userKey,
      wrappedPrivateKey: k.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      publicKey: app.base64ToBytes(k.publicKeyEncryptionKeyPair.publicKey),
    });
  const change = {
    'v1': (k) => ({
      ...k,
      publicKeyEncryptionKeyPair: { ...k.publicKeyEncryptionKeyPair, wrappedPrivateKey: '2.AAAA|AAAA|AAAA', signedPublicKey: null },
      signatureKeyPair: null,
      securityState: null,
    }),
    'server-keys': (k) => signed(k, app.makeV2UserKey()),
    'one-byte-changed': (k) => {
      const bytes = app.base64ToBytes(k.securityState.securityState);
      bytes[bytes.length - 100] ^= 1;
      return { ...k, securityState: { ...k.securityState, securityState: app.bytesToBase64(bytes) } };
    },
    'lower-version': (k) => ({
      ...k,
      securityState: {
        ...k.securityState,
        securityVersion: Math.max(0, (k.securityState.securityVersion ?? 1) - 1),
      },
    }),
    'missing-signature-pair': (k) => ({ ...k, signatureKeyPair: null }),
    'missing-security-state': (k) => ({ ...k, securityState: null }),
    'missing-signed-pubkey': (k) => ({
      ...k,
      publicKeyEncryptionKeyPair: { ...k.publicKeyEncryptionKeyPair, signedPublicKey: null },
    }),
    'another-key': (k) => signed(k, state.userKey),
  };

  const forward = async (req, res) => {
    state.hits.push({ method: req.method, url: req.url, mode: state.mode });
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const headers = { ...req.headers };
    for (const h of ['host', 'connection', 'content-length', 'accept-encoding']) delete headers[h];
    if (state.forceAuthFailOnce && /api\/sync/.test(req.url)) {
      state.forceAuthFailOnce = false;
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_token' }));
      return;
    }
    try {
      const real = await fetch(VW_URL + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined });
      let body = Buffer.from(await real.arrayBuffer());
      const alter = change[state.mode];
      if (alter && real.ok && /connect\/token|api\/sync/.test(req.url)) {
        const data = JSON.parse(body);
        const holder = data.profile ?? data;
        const name = data.profile ? 'accountKeys' : 'AccountKeys';
        if (holder[name]) {
          holder[name] = await alter(holder[name]);
          holder[data.profile ? 'privateKey' : 'PrivateKey'] = holder[name].publicKeyEncryptionKeyPair.wrappedPrivateKey;
        }
        body = Buffer.from(JSON.stringify(data));
      }
      res.writeHead(real.status, { 'Content-Type': real.headers.get('content-type') ?? 'text/plain' });
      res.end(body);
    } catch {
      res.writeHead(502).end();
    }
  };
  const server = http.createServer(forward);
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ state, server, forward, url: `http://127.0.0.1:${server.address().port}` })));
}

async function shot(popup, name) {
  try {
    if (popup.screenshot) {
      const buf = await popup.screenshot();
      if (buf) fs.writeFileSync(path.join(SHOTS, `${name}.png`), buf);
    }
  } catch {}
}

async function runSuite(app, v2, proxy) {
  const chrome = BROWSER === 'chrome';
  const extDir = makeTestExtCopy(chrome ? DIST_CHROME : DIST_FIREFOX, `${WEB_VAULT}/qa-login`);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa36-${LABEL}-`));
  const start = () => (chrome ? launchChrome : launchFirefox)(extDir, profDir, `${proxy.url}/alive`);
  let browser = null;
  let popup = null;

  const text = (part) => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(part)})`);
  const disk = async () => {
    const all = JSON.parse(await popup.evalJs(`(globalThis.browser ?? chrome).storage.local.get(null).then((x) => JSON.stringify(x))`));
    return { all, v2: all.account?.v2, account: all.account, vault: JSON.stringify([all.syncCache, all.syncStamp]) };
  };
  const synced = () => waitFor(() => popup.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), 'sync finished');
  const press = (sel) => waitFor(() => popup.evalJs(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); el?.click(); return Boolean(el); })()`), `press ${sel}`);
  const unlockWith = (pw) => popup.evalJs(`(() => { document.getElementById('mp').value = ${JSON.stringify(pw)}; document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); })()`);
  const opfsFiles = () => popup.evalJs(`(async () => { const files = []; try { for await (const n of (await navigator.storage.getDirectory()).keys()) files.push(n); } catch (e) { return { err: String(e) }; } return { files }; })()`);

  try {
    // === 1. Honest V1 ===
    browser = await start();
    popup = await browser.openPopup();
    await connectInPopup(popup, proxy.url, V1_EMAIL, PASSWORD);
    await waitFor(() => text(ITEM_NAME), 'V1 login visible');
    await synced();
    await press('[data-act=lock]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'V1 locked');
    await unlockWith(PASSWORD);
    await waitFor(() => text(ITEM_NAME), 'V1 unlocked');
    await browser.close(); await sleep(800);
    browser = await start(); popup = await browser.openPopup();
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'V1 locked after restart');
    await unlockWith(PASSWORD);
    await waitFor(() => text(ITEM_NAME), 'V1 unlocked after restart');
    const v1State = await disk();
    await popup.evalJs(`(globalThis.browser ?? chrome).runtime.sendMessage({ type: 'signOut' })`);
    await sleep(300);
    const v1AfterOut = await disk();
    const v1Ok = !('v2' in (v1State.account || {})) && !v1AfterOut.account;
    record('1-honest-v1', v1Ok ? 'PASS' : 'FAIL', 'V1 sign-in/sync/lock/unlock/restart/sign-out, no v2 note', `hasV2=${'v2' in (v1State.account || {})}, afterSignOutHasAccount=${Boolean(v1AfterOut.account)}`);
    await browser.close(); browser = null;

    // === 2a. Dishonest at FIRST SIGN-IN ===
    browser = await start();
    popup = await browser.openPopup();
    const signInModes = ['server-keys', 'one-byte-changed', 'v1', 'lower-version', 'missing-signature-pair', 'missing-security-state', 'missing-signed-pubkey'];
    for (const mode of signInModes) {
      proxy.state.mode = mode;
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("srv"))'), 'setup screen');
      await popup.evalJs(`(() => {
        document.getElementById('srv').value = ${JSON.stringify(proxy.url)};
        document.getElementById('em').value = ${JSON.stringify(V2_EMAIL)};
        document.getElementById('mp').value = ${JSON.stringify(PASSWORD)};
        document.getElementById('sf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      })()`);
      const stopped = await waitFor(() => text('Sign-in stopped.'), `sign-in refused ${mode}`, 15000).then(() => true).catch(() => false);
      const saved = await disk();
      record(`2-signin-${mode}`, stopped && !saved.account ? 'PASS' : 'FAIL', 'Sign-in stopped, nothing saved', `stopped=${stopped}, savedAccount=${Boolean(saved.account)}`);
      await popup.close();
      popup = await browser.openPopup();
    }

    // === 1b. Honest V2 ===
    proxy.state.mode = 'good';
    await connectInPopup(popup, proxy.url, V2_EMAIL, PASSWORD);
    await waitFor(() => text(ITEM_NAME), 'V2 login visible');
    await synced();
    const v2Saved = await disk();
    const v2Ok = v2Saved.v2?.verifyingKey === v2.accountKeys.signatureKeyPair.verifyingKey;
    record('1-honest-v2-signin-sync', v2Ok ? 'PASS' : 'FAIL', 'V2 account signed in, verifyingKey saved', `hasV2=${Boolean(v2Saved.v2)}, match=${v2Ok}`);

    // === 2b. Dishonest at SYNC ===
    const syncCases = [
      ['server-keys', NOT_VALID],
      ['one-byte-changed', NOT_VALID],
      ['v1', NO_MATCH],
      ['lower-version', NOT_VALID],
      ['missing-signature-pair', NOT_VALID],
      ['missing-security-state', NOT_VALID],
      ['missing-signed-pubkey', NOT_VALID],
    ];
    for (const [mode, wantReason] of syncCases) {
      proxy.state.mode = mode;
      await synced();
      await press('.foot [data-act=sync]');
      const gotReason = await waitFor(() => text(wantReason), `sync reason ${mode}`, 12000).then(() => true).catch(() => false);
      const gotStopped = await text(STOPPED);
      const readable = await text(ITEM_NAME);
      const now = await disk();
      const unchanged = now.vault === v2Saved.vault && JSON.stringify(now.v2) === JSON.stringify(v2Saved.v2);
      record(`2-sync-${mode}`, gotStopped && gotReason && readable && unchanged ? 'PASS' : 'FAIL',
        'stopped, expected reason, login readable, disk unchanged',
        `stopped=${gotStopped}, reasonOk=${gotReason}, readable=${readable}, unchanged=${unchanged}`);
    }
    await shot(popup, `${LABEL}-sync-stopped`);

    // Next honest sync clears the note
    proxy.state.mode = 'good';
    await synced();
    await press('.foot [data-act=sync]');
    const cleared = await waitFor(async () => !(await text(STOPPED)), 'note cleared on good sync', 15000).then(() => true).catch(() => false);
    record('2-honest-sync-clears-note', cleared ? 'PASS' : 'FAIL', 'stopped note cleared', `cleared=${cleared}`);

    // === 2c. Dishonest at an UNLOCK THAT SIGNS IN AGAIN ===
    proxy.state.mode = 'v1';
    proxy.state.forceAuthFailOnce = true;
    await press('[data-act=lock]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'locked for re-login unlock');
    await unlockWith(PASSWORD);
    const unlockStopped = await waitFor(() => text(STOPPED), 'unlock stopped on v1', 12000).then(() => true).catch(() => false);
    const unlockReadable = await text(ITEM_NAME);
    const afterUnlock = await disk();
    record('2-unlock-relogin-v1', unlockStopped && unlockReadable && JSON.stringify(afterUnlock.v2) === JSON.stringify(v2Saved.v2) ? 'PASS' : 'FAIL',
      'stopped, readable, note unchanged',
      `stopped=${unlockStopped}, readable=${unlockReadable}, noteUnchanged=${JSON.stringify(afterUnlock.v2) === JSON.stringify(v2Saved.v2)}`);

    proxy.state.mode = 'good';
    await synced();
    await press('.foot [data-act=sync]');
    await waitFor(async () => !(await text(STOPPED)), 'cleared after unlock check', 12000);

    // === 4. Account saved by today's main version (no v2 note) ===
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? chrome;
      const { account } = await api.storage.local.get('account');
      delete account.v2;
      await api.storage.local.set({ account });
      if (navigator.storage?.getDirectory) {
        const root = await navigator.storage.getDirectory();
        await root.removeEntry('nk-v2').catch(() => {});
      }
    })()`);
    await synced();
    await press('.foot [data-act=sync]');
    const upgraded = await waitFor(async () => Boolean((await disk()).v2), 'v2 note added on next sync', 12000).then(() => true).catch(() => false);
    const stillReadable = await text(ITEM_NAME);
    record('4-main-upgrade-checked', upgraded && stillReadable ? 'PASS' : 'FAIL', 'v2 note recorded, logins kept', `upgraded=${upgraded}, readable=${stillReadable}`);

    // === 3a. Real master password change in official web vault while notchkey is open ===
    let activePw = PASSWORD;
    try {
      await loginAndChangeMasterPasswordInWebVault(V2_EMAIL, PASSWORD, NEW_PASSWORD);
      activePw = NEW_PASSWORD;
      await synced();
      await press('.foot [data-act=sync]');
      const syncStillOk = await waitFor(async () => !(await text(STOPPED)) && (await text(ITEM_NAME)), 'sync continues after pw change', 12000).then(() => true).catch(() => false);
      await press('[data-act=lock]');
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'locked after pw change');
      await unlockWith(NEW_PASSWORD);
      const unlockedNew = await waitFor(() => text(ITEM_NAME), 'unlocked with new master password', 15000).then(() => true).catch(() => false);
      record('3-real-pw-change', syncStillOk && unlockedNew ? 'PASS' : 'FAIL', 'sync continues, unlock works with new pw', `syncOk=${syncStillOk}, unlockedNew=${unlockedNew}`);
    } catch (e) {
      record('3-real-pw-change', 'FAIL', 'real web vault master password change', String(e.message || e));
    }

    // === 6. Sign-out leaves nothing behind, also not in OPFS ===
    await popup.evalJs(`(globalThis.browser ?? chrome).runtime.sendMessage({ type: 'signOut' })`);
    await sleep(400);
    const leftover = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? chrome;
      const local = await api.storage.local.get(null);
      const session = await api.storage.session?.get(null).catch(() => ({}));
      const files = [];
      try { for await (const n of (await navigator.storage.getDirectory()).keys()) files.push(n); } catch {}
      return { localKeys: Object.keys(local), sessionKeys: Object.keys(session || {}), files };
    })()`);
    const cleanLocal = leftover.localKeys.every((k) => !['account', 'syncCache', 'syncStamp'].includes(k));
    const cleanOpfs = !leftover.files.some((f) => f.startsWith('nk-v2'));
    record('6-signout-clean', cleanLocal && cleanOpfs ? 'PASS' : 'FAIL', 'no account data in storage or OPFS', JSON.stringify(leftover));

    // === 5. Chrome only: blocked OPFS & full disk message ===
    if (chrome) {
      await browser.close(); browser = null;
      // 5a. Blocked OPFS: sign in, sync, lock, unlock, sync again
      const noOpfsExt = makeTestExtCopy(DIST_CHROME, `${WEB_VAULT}/qa-login`);
      const bgPath = path.join(noOpfsExt, 'background.js');
      if (fs.existsSync(bgPath)) {
        const bg = fs.readFileSync(bgPath, 'utf8');
        fs.writeFileSync(bgPath, `Object.defineProperty(StorageManager.prototype, 'getDirectory', { value: () => Promise.reject(new DOMException('OPFS blocked by QA', 'SecurityError')) });\n${bg}`);
      }
      const noOpfsProf = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36-noopfs-'));
      const b2 = await launchChrome(noOpfsExt, noOpfsProf, `${proxy.url}/alive`);
      try {
        const p2 = await b2.openPopup();
        proxy.state.mode = 'good';
        await connectInPopup(p2, proxy.url, V2_EMAIL, activePw);
        const signedInNoOpfs = await waitFor(() => p2.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)})`), 'signed in without OPFS', 15000).then(() => true).catch(() => false);
        const waitSynced2 = () => waitFor(() => p2.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), 'sync finished no-OPFS', 12000).then(() => true).catch(() => false);
        const sync1 = signedInNoOpfs && await waitSynced2();
        await p2.evalJs(`document.querySelector('[data-act=lock]')?.click()`);
        const lockedNoOpfs = await waitFor(() => p2.evalJs('Boolean(document.getElementById("mp"))'), 'locked without OPFS', 8000).then(() => true).catch(() => false);
        await p2.evalJs(`(() => { document.getElementById('mp').value = ${JSON.stringify(activePw)}; document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); })()`);
        const unlockedNoOpfs = await waitFor(() => p2.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)})`), 'unlocked without OPFS', 12000).then(() => true).catch(() => false);
        const sync2 = unlockedNoOpfs && await waitSynced2();
        const okNoOpfs = signedInNoOpfs && sync1 && lockedNoOpfs && unlockedNoOpfs && sync2;
        record('5-chrome-blocked-opfs', okNoOpfs ? 'PASS' : 'FAIL', 'sign in, sync, lock, unlock, sync again without OPFS', `signedIn=${signedInNoOpfs}, sync1=${sync1}, locked=${lockedNoOpfs}, unlocked=${unlockedNoOpfs}, sync2=${sync2}`);
      } finally {
        await b2.close();
        fs.rmSync(noOpfsProf, { recursive: true, force: true });
        fs.rmSync(noOpfsExt, { recursive: true, force: true });
      }

      // 5b. Full disk (QuotaExceededError on storage.local.set) -> disk message
      const fullExt = makeTestExtCopy(DIST_CHROME, `${WEB_VAULT}/qa-login`);
      const fbgPath = path.join(fullExt, 'background.js');
      if (fs.existsSync(fbgPath)) {
        const bg = fs.readFileSync(fbgPath, 'utf8');
        fs.writeFileSync(fbgPath, `(() => {
          const orig = chrome.storage.local.set.bind(chrome.storage.local);
          chrome.storage.local.set = (items) => {
            if (globalThis.__qaBlockWrites && items && ('account' in items || 'syncCache' in items)) return Promise.reject(new Error('QuotaExceededError: disk full (QA)'));
            if (items && 'account' in items && !globalThis.__qaAllowSetup) return Promise.reject(new Error('QuotaExceededError: disk full (QA)'));
            return orig(items);
          };
          globalThis.__qaAllowSetup = false;
          globalThis.__qaBlockWrites = false;
        })();\n${bg}`);
      }
      const fullProf = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36-full-'));
      const b3 = await launchChrome(fullExt, fullProf, `${proxy.url}/alive`);
      try {
        const p3 = await b3.openPopup();
        await waitFor(() => p3.evalJs('Boolean(document.getElementById("srv"))'), 'setup screen for full disk');
        await p3.evalJs(`(() => {
          document.getElementById('srv').value = ${JSON.stringify(proxy.url)};
          document.getElementById('em').value = ${JSON.stringify(V2_EMAIL)};
          document.getElementById('mp').value = ${JSON.stringify(activePw)};
          document.getElementById('sf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
        })()`);
        const gotDiskMsg = await waitFor(() => p3.evalJs(`document.body.textContent.includes(${JSON.stringify(DISK_MSG)})`), 'disk full message', 15000).then(() => true).catch(() => false);
        record('5-chrome-full-disk-msg', gotDiskMsg ? 'PASS' : 'FAIL', `shows "${DISK_MSG}"`, `gotDiskMsg=${gotDiskMsg}`);
      } finally {
        await b3.close();
        fs.rmSync(fullProf, { recursive: true, force: true });
        fs.rmSync(fullExt, { recursive: true, force: true });
      }

      // 5c. Full disk + refused keys + sync stopped stays
      const comboExt = makeTestExtCopy(DIST_CHROME, `${WEB_VAULT}/qa-login`);
      const cbgPath = path.join(comboExt, 'background.js');
      if (fs.existsSync(cbgPath)) {
        const bg = fs.readFileSync(cbgPath, 'utf8');
        fs.writeFileSync(cbgPath, `(() => {
          const orig = chrome.storage.local.set.bind(chrome.storage.local);
          chrome.storage.local.set = (items) => {
            if (globalThis.__qaFullDisk && items && ('account' in items || 'syncCache' in items || 'syncStamp' in items)) {
              return Promise.reject(new Error('QuotaExceededError: disk full (QA)'));
            }
            return orig(items);
          };
          chrome.runtime.onMessage.addListener((m) => { if (m && m.type === '__qaSetFullDisk') globalThis.__qaFullDisk = Boolean(m.on); });
        })();\n${bg}`);
      }
      const comboProf = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36-combo-'));
      const b4 = await launchChrome(comboExt, comboProf, `${proxy.url}/alive`);
      try {
        const p4 = await b4.openPopup();
        proxy.state.mode = 'good';
        await connectInPopup(p4, proxy.url, V2_EMAIL, activePw);
        await waitFor(() => p4.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)})`), 'combo signed in', 15000);
        await p4.evalJs(`chrome.runtime.sendMessage({ type: '__qaSetFullDisk', on: true })`);
        proxy.state.mode = 'server-keys';
        await waitFor(() => p4.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), 'combo sync ready');
        await p4.evalJs(`document.querySelector('.foot [data-act=sync]').click()`);
        const comboStopped = await waitFor(() => p4.evalJs(`document.body.textContent.includes(${JSON.stringify(STOPPED)})`), 'combo sync stopped stays', 12000).then(() => true).catch(() => false);
        const comboReadable = await p4.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)})`);
        record('5-chrome-full-disk-plus-refused-keys', comboStopped && comboReadable ? 'PASS' : 'FAIL', 'Sync stopped for your safety stays, login readable (simulated QuotaExceededError in storage.local.set)', `stopped=${comboStopped}, readable=${comboReadable}`);
      } finally {
        await b4.close();
        fs.rmSync(comboProf, { recursive: true, force: true });
        fs.rmSync(comboExt, { recursive: true, force: true });
      }
    } else {
      record('5-chrome-only-skipped', 'SKIP', 'Chrome only', 'not run on Firefox');
    }
  } catch (e) {
    record('fatal', 'FAIL', 'no fatal error', e.stack || String(e));
  } finally {
    await browser?.close().catch(() => {});
    for (const dir of [profDir, extDir]) {
      try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    }
  }
}

const app = await loadApp();
await waitFor(async () => (await fetch(`${VW_URL}/alive`).catch(() => null))?.ok, 'Vaultwarden alive', 30000);
const proxy = await startProxy(app);
const webVault = await startHttps(proxy.forward);
try {
  assert(OLD_WEB_VAULT, 'OLD_WEB_VAULT is required');
  webVault.pages = OLD_WEB_VAULT;
  await registerInWebVault(V1_EMAIL);
  webVault.pages = null;
  await addLogin(app, V1_EMAIL, PASSWORD, 1);

  await registerInWebVault(V2_EMAIL);
  const v2 = await addLogin(app, V2_EMAIL, PASSWORD, 2);
  proxy.state.userKey = v2.userKey;

  await runSuite(app, v2, proxy);
} finally {
  for (const s of [proxy.server, webVault]) {
    s.closeAllConnections();
    s.close();
  }
}

const summary = {
  label: LABEL,
  browser: BROWSER,
  passed: results.filter((r) => r.status === 'PASS').length,
  failed: results.filter((r) => r.status === 'FAIL').length,
  skipped: results.filter((r) => r.status === 'SKIP').length,
  results,
};
fs.writeFileSync(path.join(OUT, `qa-pr36-${LABEL}.json`), JSON.stringify(summary, null, 2));
console.log(`\nSUMMARY ${LABEL}: ${summary.passed} PASS, ${summary.failed} FAIL, ${summary.skipped} SKIP`);
process.exit(summary.failed > 0 ? 1 : 0);
