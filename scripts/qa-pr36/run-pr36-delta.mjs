// Focused PR 36 Delta QA for cases a, b, c, d, e against real Vaultwarden 1.38.0.
// Run with: node scripts/qa-pr36/run-pr36-delta.mjs --browser chrome|firefox --case a|b|c|d|e --out dir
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
const CASE = opt('case', 'a');
const OUT = path.resolve(opt('out', `out/qa-pr36-delta-${BROWSER}-${CASE}`));
const SHOTS = path.join(OUT, `shots-${BROWSER}-${CASE}`);
fs.mkdirSync(SHOTS, { recursive: true });

const ROOT = path.resolve(import.meta.dirname, '../..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const WEB_VAULT = 'https://localhost:8443';
const OLD_WEB_VAULT = process.env.OLD_WEB_VAULT;
const TS = Date.now();
const EMAIL = `qa36d-${CASE}-${BROWSER}-${TS}@example.test`;
const PASSWORD = `${crypto.randomBytes(12).toString('base64url')}Aa1!`;
const NEW_PASSWORD = `${crypto.randomBytes(12).toString('base64url')}Bb2@`;
const ITEM_NAME = 'QA36 Delta Login';
const POST_ITEM_NAME = 'QA36 Post-Rotation Login';
const ITEM_USER = 'akane-delta@example.test';
const ITEM_PASS = 'DeltaFill-Pass-36!';
const STOPPED = 'Sync stopped for your safety';
const DISK_MSG = 'couldn’t save to this computer';

const sameOrDiff = (a, b) => (a === b ? 'same' : 'different');

async function fetchKeySnapshot(app, email, password) {
  const kdf = await app.fetchPrelogin(VW_URL, email);
  const masterKey = await app.deriveMasterKey(password, email, kdf);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: await app.hashMasterPassword(masterKey, password),
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, await app.stretchMasterKey(masterKey));
  const { profile } = await app.fetchSync(VW_URL, tok.accessToken);
  const ak = profile.accountKeys;
  return {
    accessToken: tok.accessToken,
    userKeyVersion: userKey.version,
    userKeyHex: app.bytesToBase64(userKey.rawKey),
    verifyingKey: ak?.signatureKeyPair?.verifyingKey ?? null,
    securityVersion: ak?.securityState?.securityVersion ?? null,
    wrappedPrivateKey: ak?.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? profile.privateKey ?? null,
    rawUserKey: userKey.rawKey,
  };
}

async function addCipherWithToken(app, accessToken, rawUserKey, version, name, user, pass, uri) {
  const enc = async (text) =>
    version === 1
      ? app.encryptV1(app.utf8ToBytes(text), rawUserKey)
      : `7.${app.bytesToBase64(await app.encryptV2Text(text, rawUserKey))}`;
  const res = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1,
      name: await enc(name),
      login: {
        username: await enc(user),
        password: await enc(pass),
        uris: uri ? [{ uri: await enc(uri), match: 1 }] : [],
      },
    }),
  });
  assert(res.ok, `add cipher failed: ${res.status}`);
}

const results = [];
function record(id, status, detail) {
  results.push({ id, status, detail });
  console.log(`[${status}] ${BROWSER}/${CASE} | ${id} | ${detail}`);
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
  const file = path.join(ROOT, 'out', `qa-pr36-delta-app-${CASE}.mjs`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const modules = ['crypto/bytes', 'crypto/kdf', 'crypto/enc-v1', 'crypto/cose', 'crypto/vault', 'api/client'];
  const lines = modules.map((m) => `export * from './src/${m}.ts';`);
  fs.writeFileSync(file, await bundle([...lines, `export * from './tests/v2-account-keys.ts';`].join('\n'), 'esm'));
  return import(file);
}

// Local HTTP login page (for case e Fill)
const loginEvents = [];
const loginServer = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    try { loginEvents.push(JSON.parse(body)); } catch {}
    return res.end('ok');
  }
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(`<!doctype html><title>QA36 Delta Fill</title>
<form id="f" onsubmit="return false">
  <input id="user" name="username" type="text" autocomplete="username">
  <input id="pass" name="password" type="password" autocomplete="current-password">
  <button type="submit">Log in</button>
</form>
<script>
for (const el of [document.getElementById('user'), document.getElementById('pass')]) {
  el.addEventListener('input', () => {
    fetch('/', { method: 'POST', body: JSON.stringify({ id: el.id, value: el.value }) }).catch(() => {});
  });
}
</script>`);
});
await new Promise((r) => loginServer.listen(0, '127.0.0.1', r));
const LOGIN_URL = `http://127.0.0.1:${loginServer.address().port}/login`;

async function startHttps(forward) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36d-tls-'));
  const [key, cert] = ['key', 'cert'].map((n) => path.join(dir, n));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.wasm': 'application/wasm' };
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
    const { pathname } = new URL(req.url, WEB_VAULT);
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

function startProxy(app) {
  const state = { mode: 'good', forceAuthFailOnce: false, tokenCalls: 0 };
  const signed = (k, userKey) =>
    app.signedAccountKeys({
      seed: 9,
      userKey,
      wrappedPrivateKey: k.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      publicKey: app.base64ToBytes(k.publicKeyEncryptionKeyPair.publicKey),
    });
  const forward = async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const headers = { ...req.headers };
    for (const h of ['host', 'connection', 'content-length', 'accept-encoding']) delete headers[h];
    if (/connect\/token/.test(req.url)) {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (state.forceAuthFailOnce && bodyStr.includes('grant_type=refresh_token')) {
        state.tokenCalls++;
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_grant' }));
        return;
      }
      state.tokenCalls++;
    }
    if (state.forceAuthFailOnce && /api\/sync/.test(req.url)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_token' }));
      return;
    }
    try {
      const real = await fetch(VW_URL + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined });
      let body = Buffer.from(await real.arrayBuffer());
      if (state.mode === 'server-keys' && real.ok && /connect\/token|api\/sync/.test(req.url)) {
        const data = JSON.parse(body);
        const holder = data.profile ?? data;
        const name = data.profile ? 'accountKeys' : 'AccountKeys';
        if (holder[name]) {
          holder[name] = await signed(holder[name], app.makeV2UserKey());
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

async function openWebVaultSession() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa36d-wv-'));
  const proc = spawn(
    CHROME_BIN,
    ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
      '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--window-size=1280,1000', 'about:blank'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  proc.stderr.on('data', (d) => (stderr += d));
  await waitFor(() => stderr.match(/DevTools listening on (ws:\/\/\S+)/)?.[1], 'Chrome for web vault', 45000);
  const cdp = new CDP(stderr.match(/DevTools listening on (ws:\/\/\S+)/)[1]);
  await cdp.open();
  const { targetId } = await cdp.send('Target.createTarget', { url: `${WEB_VAULT}/#/register` });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const evalJs = async (expression) => {
    const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(`wv: ${r.exceptionDetails.text}`);
    return r.result?.value;
  };
  const shot = async (name) => {
    try {
      const r = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.data, 'base64'));
    } catch {}
  };
  const dumpUi = async (label) => {
    await shot(label);
    const info = await evalJs(`({
      href: location.href,
      headings: [...document.querySelectorAll('h1,h2,h3')].filter((e) => e.offsetParent).map((e) => e.textContent.trim()).slice(0, 15),
      buttons: [...document.querySelectorAll('button,a[role=button]')].filter((e) => e.offsetParent).map((e) => (e.textContent || '').trim()).filter(Boolean).slice(0, 25),
      labels: [...document.querySelectorAll('label')].filter((e) => e.offsetParent).map((e) => (e.textContent || '').trim().replace(/\\s+/g, ' ')).filter(Boolean).slice(0, 25),
      body: document.body.innerText.slice(0, 800)
    })`);
    console.log(`WV_DUMP[${label}]: ${JSON.stringify(info)}`);
    return info;
  };
  const nav = async (url) => { await cdp.send('Page.navigate', { url }, sessionId); await sleep(1200); };
  const type = async (sel, idx, text) => {
    await evalJs(`(() => { const el = document.querySelectorAll(${JSON.stringify(sel)})[${idx}]; el.focus(); el.select?.(); })()`);
    await cdp.send('Input.insertText', { text }, sessionId);
  };
  const pressEnter = async () => {
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, sessionId);
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }, sessionId);
  };
  const press = (reSrc) => evalJs(`(() => {
    const re = new RegExp(${JSON.stringify(reSrc)}, 'i');
    const b = [...document.querySelectorAll('button')].find((x) => re.test((x.textContent || '').trim()) && x.offsetParent);
    b?.click();
    return b ? b.textContent.trim() : null;
  })()`);
  const close = () => {
    cdp?.close();
    proc.kill('SIGKILL');
    try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); } catch {}
  };
  return { cdp, sessionId, evalJs, shot, dumpUi, nav, type, pressEnter, press, close };
}

async function registerAndStaySignedIn(wv, email) {
  await waitFor(() => wv.evalJs(`Boolean(document.querySelector('input[type=email]'))`), 'register email', 45000);
  const atPw = () => wv.evalJs(`document.querySelectorAll('input[type=password]').length >= 2`);
  await waitFor(async () => {
    if (await atPw()) return true;
    await wv.type('input[type=email]', 0, email);
    await sleep(300);
    await wv.press('^continue$');
    await sleep(2500);
    return atPw();
  }, 'register pw step', 45000);
  await wv.type('input[type=password]', 0, PASSWORD);
  await wv.type('input[type=password]', 1, PASSWORD);
  await sleep(300);
  const btn = await wv.press('^create account$');
  assert(btn, 'no Create account button');
  await waitFor(async () => (await fetch(`${VW_URL}/admin/users/by-mail/${encodeURIComponent(email)}`)).ok, 'account created', 45000);
  await sleep(2500);
  const href = await wv.evalJs('location.href');
  console.log(`AFTER_REGISTER href=${href}`);
  // If web vault did not auto-login, try logging in with real Enter / requestSubmit()
  if (/login|register/.test(href)) {
    await wv.nav(`${WEB_VAULT}/#/login`);
    await waitFor(() => wv.evalJs(`Boolean(document.querySelector('input[type=email], input[type=password]'))`), 'login form', 30000);
    if (await wv.evalJs(`document.querySelectorAll('input[type=password]').length === 0`)) {
      await wv.type('input[type=email]', 0, email);
      await wv.pressEnter();
      await waitFor(() => wv.evalJs(`document.querySelectorAll('input[type=password]').length >= 1`), 'login pw input', 20000);
    }
    await wv.type('input[type=password]', 0, PASSWORD);
    await sleep(200);
    await wv.pressEnter();
    await sleep(2500);
    const href2 = await wv.evalJs('location.href');
    if (/login/.test(href2)) {
      await wv.evalJs(`(() => {
        const pw = document.querySelector('input[type=password]');
        const form = pw?.closest('form');
        if (form?.requestSubmit) form.requestSubmit();
        else form?.submit?.();
      })()`);
      await sleep(2500);
    }
    const href3 = await wv.evalJs('location.href');
    if (/login/.test(href3)) {
      await wv.dumpUi('login-stuck');
      throw new Error(`Web vault stuck on login after Enter and requestSubmit: ${href3}`);
    }
  }
  await wv.dumpUi('after-register-or-login');
}

async function addLogin(app, email, version) {
  const kdf = await app.fetchPrelogin(VW_URL, email);
  const masterKey = await app.deriveMasterKey(PASSWORD, email, kdf);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: await app.hashMasterPassword(masterKey, PASSWORD),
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
        uris: [{ uri: await enc(LOGIN_URL), match: 1 }],
      },
    }),
  });
  assert(res.ok, `add login failed: ${res.status}`);
  const { profile } = await app.fetchSync(VW_URL, tok.accessToken);
  return { userKey: userKey.rawKey, accountKeys: profile.accountKeys };
}

async function popupShot(popup, name) {
  try {
    if (popup.screenshot) {
      const buf = await popup.screenshot();
      if (buf) fs.writeFileSync(path.join(SHOTS, `${name}.png`), buf);
    }
  } catch {}
}

async function getBannerTexts(popup) {
  return popup.evalJs(`({
    note: document.querySelector('.note')?.textContent?.replace(/\\s+/g, ' ').trim() ?? null,
    status: document.querySelector('.foot .msg')?.textContent?.replace(/\\s+/g, ' ').trim() ?? null,
    alert: [...document.querySelectorAll('[role=alert], .bad, .err, .warn')].map((e) => e.textContent.replace(/\\s+/g, ' ').trim()).filter(Boolean),
    hasItem: document.body.textContent.includes(${JSON.stringify(ITEM_NAME)}),
    view: document.getElementById('srv') ? 'setup' : document.getElementById('mp') ? 'locked' : document.getElementById('q') ? 'home' : 'other',
    snippet: document.body.innerText.replace(/\\s+/g, ' ').trim().slice(0, 400)
  })`);
}

async function runCase() {
  const app = await loadApp();
  await waitFor(async () => (await fetch(`${VW_URL}/alive`).catch(() => null))?.ok, 'Vaultwarden alive', 30000);
  const proxy = await startProxy(app);
  const webVault = await startHttps(proxy.forward);
  const chrome = BROWSER === 'chrome';
  const extDir = makeTestExtCopy(chrome ? DIST_CHROME : DIST_FIREFOX, LOGIN_URL);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa36d-prof-${CASE}-`));

  // For case d, inject a toggleable QuotaExceededError in background.js (works in Chrome & Firefox!)
  if (CASE === 'd') {
    const bgPath = path.join(extDir, 'background.js');
    const bg = fs.readFileSync(bgPath, 'utf8');
    fs.writeFileSync(bgPath, `(() => {
      const api = globalThis.browser || globalThis.chrome;
      const orig = api.storage.local.set.bind(api.storage.local);
      api.storage.local.set = (items) => {
        if (globalThis.__qaFullDisk && items && ('account' in items || 'syncCache' in items || 'syncStamp' in items)) {
          return Promise.reject(new Error('QuotaExceededError: disk full (QA)'));
        }
        return orig(items);
      };
      api.runtime.onMessage.addListener((m) => { if (m && m.type === '__qaSetFullDisk') globalThis.__qaFullDisk = Boolean(m.on); });
    })();\n${bg}`);
  }

  let browser = null;
  let wv = null;
  try {
    const needOld = CASE === 'c';
    const wantVer = needOld ? 1 : 2;
    if (CASE === 'a' || CASE === 'b' || CASE === 'c') {
      wv = await openWebVaultSession();
      if (needOld) {
        assert(OLD_WEB_VAULT, 'OLD_WEB_VAULT missing');
        webVault.pages = OLD_WEB_VAULT;
      }
      await registerAndStaySignedIn(wv, EMAIL);
      webVault.pages = null;
      await addLogin(app, EMAIL, wantVer);
    } else {
      await addLogin(app, EMAIL, 2).catch(async () => {
        // Register fresh V2 account for d/e
        wv = await openWebVaultSession();
        await registerAndStaySignedIn(wv, EMAIL);
        wv.close(); wv = null;
        await addLogin(app, EMAIL, 2);
      });
    }

    const startBrowser = () => (chrome ? launchChrome : launchFirefox)(extDir, profDir, LOGIN_URL);
    browser = await startBrowser();
    const popup = await browser.openPopup();
    await connectInPopup(popup, proxy.url, EMAIL, PASSWORD);
    await waitFor(() => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)})`), 'connected and login visible', 20000);
    const waitSynced = () => waitFor(() => popup.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), 'sync finished', 15000);
    await waitSynced();

    if (CASE === 'd') {
      await popup.evalJs(`(globalThis.browser ?? chrome).runtime.sendMessage({ type: '__qaSetFullDisk', on: true })`);
      proxy.state.mode = 'server-keys';
      proxy.state.forceAuthFailOnce = true;
      await popup.evalJs(`document.querySelector('[data-act=lock]').click()`);
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'locked for case d');
      const tokenCallsBefore = proxy.state.tokenCalls;
      await popup.evalJs(`(() => { document.getElementById('mp').value = ${JSON.stringify(PASSWORD)}; document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); })()`);
      await sleep(2000);
      const tokenCallsAfter = proxy.state.tokenCalls;
      const b = await getBannerTexts(popup);
      await popupShot(popup, 'case-d-after-unlock');
      const hasStopped = b.snippet.includes(STOPPED);
      const hasDisk = b.snippet.includes(DISK_MSG);
      record('d-unlock-refused-full-disk', hasStopped && !hasDisk ? 'PASS' : 'FAIL', `tokenCallsDelta=${tokenCallsAfter - tokenCallsBefore}, hasStopped=${hasStopped}, hasDisk=${hasDisk}, banner=${JSON.stringify(b)}`);
    } else if (CASE === 'e') {
      // Ensure Fill button is visible while sync is still honest
      const honestHasFill = await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="fill"]'))`), 'fill button on honest sync', 8000).then(() => true).catch(() => false);
      const honestSnippet = (await getBannerTexts(popup)).snippet;
      console.log(`CASE_E_HONEST honestHasFill=${honestHasFill} snippet=${JSON.stringify(honestSnippet)}`);
      if (!honestHasFill) {
        await popupShot(popup, 'case-e-no-fill-honest');
        record('e-fill-while-stopped', 'FAIL', `Fill button absent even on honest sync (harness active-tab matching): snippet=${JSON.stringify(honestSnippet)}`);
        return;
      }
      proxy.state.mode = 'server-keys';
      await popup.evalJs(`document.querySelector('.foot [data-act=sync]').click()`);
      await waitFor(() => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(STOPPED)})`), 'sync stopped for case e', 15000);
      await popupShot(popup, 'case-e-stopped-before-fill');
      await popup.evalJs(`document.querySelector('[data-act="fill"]')?.click()`);
      const askedHttp = await waitFor(() => popup.evalJs(`document.body.textContent.includes('Fill anyway')`), 'HTTP confirm button', 5000).then(() => true).catch(() => false);
      if (askedHttp) {
        // Second press within 600 ms is ignored on purpose
        await sleep(800);
        await popup.evalJs(`document.querySelector('[data-act="fill"]')?.click()`);
      }
      const filled = await waitFor(() => {
        const u = loginEvents.find((e) => e.id === 'user')?.value;
        const p = loginEvents.find((e) => e.id === 'pass')?.value;
        return u === ITEM_USER && p === ITEM_PASS;
      }, 'login form filled', 8000).then(() => true).catch(() => false);
      const afterE = await getBannerTexts(popup);
      await popupShot(popup, 'case-e-after-fill');
      record('e-fill-while-stopped', filled ? 'PASS' : 'FAIL', `honestHasFill=${honestHasFill}, askedHttp=${askedHttp}, filled=${filled}, events=${JSON.stringify(loginEvents)}, snippet=${JSON.stringify(afterE.snippet)}`);
    } else {
      // Snapshot keys BEFORE rotation (never log raw values!)
      const beforeSnap = await fetchKeySnapshot(app, EMAIL, PASSWORD);
      console.log(`BEFORE_SNAP_${CASE} version=V${beforeSnap.userKeyVersion} hasVerifyingKey=${Boolean(beforeSnap.verifyingKey)} hasSecurityVersion=${beforeSnap.securityVersion !== null}`);

      // Cases a, b, c: change password (and optionally rotate key) in the ALREADY-SIGNED-IN web vault
      await wv.nav(`${WEB_VAULT}/#/settings/security/password`);
      await waitFor(() => wv.evalJs(`document.querySelectorAll('input[type=password]').length >= 3`), 'password change form', 30000).catch(async (e) => {
        await wv.dumpUi('pw-form-missing');
        throw e;
      });
      const ui = await wv.dumpUi('pw-form');
      const rotateInfo = await wv.evalJs(`(() => {
        const cbs = [...document.querySelectorAll('input[type=checkbox]')].map((el, i) => ({
          i,
          id: el.id,
          name: el.name,
          checked: el.checked,
          disabled: el.disabled,
          label: (el.closest('label')?.textContent || document.querySelector('label[for="' + el.id + '"]')?.textContent || el.parentElement?.textContent || '').replace(/\\s+/g, ' ').trim()
        }));
        return cbs;
      })()`);
      console.log(`ROTATE_CHECKBOXES=${JSON.stringify(rotateInfo)}`);

      if (CASE === 'b' || CASE === 'c') {
        const rot = rotateInfo.find((c) => /rotate|encryption key/i.test(c.label));
        if (!rot) {
          record(`${CASE}-rotate-option`, 'NOT_OFFERED', `Web vault did not show a rotate encryption key option. Checkboxes=${JSON.stringify(rotateInfo)}, headings=${JSON.stringify(ui.headings)}`);
          return;
        }
        await wv.evalJs(`(() => {
          const el = document.querySelectorAll('input[type=checkbox]')[${rot.i}];
          if (!el.checked) el.click();
        })()`);
        await sleep(600);
        await wv.dumpUi('pw-form-rotate-modal');
        // Click "Yes" on the "Rotate encryption key" confirmation dialog BEFORE filling the form
        const yesClicked = await wv.press('^yes$');
        console.log(`ROTATE_MODAL_YES=${yesClicked}`);
        await sleep(500);
        const nowChecked = await wv.evalJs(`document.querySelectorAll('input[type=checkbox]')[${rot.i}]?.checked`);
        console.log(`ROTATE_CHECKBOX_AFTER_YES=${nowChecked}`);
        await wv.dumpUi('pw-form-rotate-checked');
      } else {
        // Ensure rotate checkbox is unchecked for case a
        const rot = rotateInfo.find((c) => /rotate|encryption key/i.test(c.label));
        if (rot?.checked) {
          await wv.evalJs(`document.querySelectorAll('input[type=checkbox]')[${rot.i}].click()`);
        }
      }

      await wv.type('input[type=password]', 0, PASSWORD);
      await wv.type('input[type=password]', 1, NEW_PASSWORD);
      await wv.type('input[type=password]', 2, NEW_PASSWORD);
      await sleep(300);
      const clickedSubmit = await wv.press('change master password');
      if (!clickedSubmit) {
        await wv.dumpUi('no-change-pw-btn');
        throw new Error('no Change master password button');
      }
      await sleep(2500);
      // Confirm modal if rotating key shows a confirmation dialog
      const confirmed = await wv.press('^yes$|^continue$|^rotate|^confirm$');
      if (confirmed) {
        console.log(`CONFIRMED_MODAL=${confirmed}`);
        await sleep(2500);
      }
      await wv.dumpUi('after-pw-change');

      // Now check notchkey while open and unlocked:
      await waitSynced();
      await popup.evalJs(`document.querySelector('.foot [data-act=sync]')?.click()`);
      await sleep(2000);
      const atSync = await getBannerTexts(popup);
      await popupShot(popup, `case-${CASE}-after-sync`);
      console.log(`AFTER_SYNC_${CASE}: ${JSON.stringify(atSync)}`);

      if (CASE === 'a') {
        const hasKeysChanged = atSync.snippet.includes('keys have changed') || atSync.snippet.includes('vault key changed');
        const sessionEnded = atSync.view === 'locked' || atSync.snippet.includes('sign in again') || atSync.snippet.includes('expired');
        // Lock and unlock with NEW password
        if (atSync.view === 'home') {
          await popup.evalJs(`document.querySelector('[data-act=lock]')?.click()`);
          await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'locked after case a sync');
        }
        await popup.evalJs(`(() => { const mp = document.getElementById('mp'); if (mp) { mp.value = ${JSON.stringify(NEW_PASSWORD)}; document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); } })()`);
        await sleep(2000);
        const atUnlock = await getBannerTexts(popup);
        await popupShot(popup, 'case-a-after-unlock-new-pw');
        const unlockedOk = atUnlock.view === 'home' && atUnlock.hasItem;
        record('a-master-pw-only', !hasKeysChanged && unlockedOk && atSync.hasItem ? 'PASS' : 'FAIL',
          `sessionEnded=${sessionEnded}, hasKeysChanged=${hasKeysChanged}, syncReadable=${atSync.hasItem}, unlockedOk=${unlockedOk}, atSync=${JSON.stringify(atSync.note || atSync.status)}, atUnlock=${JSON.stringify(atUnlock.note || atUnlock.status)}`);
      } else {
        // Case b or c: unlock with NEW_PASSWORD first and snapshot server keys
        if (atSync.view === 'home') {
          await popup.evalJs(`document.querySelector('[data-act=lock]')?.click()`);
          await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), `locked after case ${CASE} sync`);
        }
        await popup.evalJs(`(() => { const mp = document.getElementById('mp'); if (mp) { mp.value = ${JSON.stringify(NEW_PASSWORD)}; document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); } })()`);
        await sleep(2000);
        const atUnlock = await getBannerTexts(popup);
        await popupShot(popup, `case-${CASE}-after-unlock-new-pw`);

        // Measure actual server key changes (log ONLY same or different!)
        const afterSnap = await fetchKeySnapshot(app, EMAIL, NEW_PASSWORD);
        const cmp = {
          userKey: sameOrDiff(beforeSnap.userKeyHex, afterSnap.userKeyHex),
          verifyingKey: sameOrDiff(beforeSnap.verifyingKey, afterSnap.verifyingKey),
          securityVersion: sameOrDiff(beforeSnap.securityVersion, afterSnap.securityVersion),
          wrappedPrivateKey: sameOrDiff(beforeSnap.wrappedPrivateKey, afterSnap.wrappedPrivateKey),
        };
        console.log(`KEY_DIFF_${CASE}: ${JSON.stringify(cmp)}`);

        // Verify old password no longer works on server
        let oldPwRejected = false;
        try {
          await fetchKeySnapshot(app, EMAIL, PASSWORD);
        } catch {
          oldPwRejected = true;
        }

        // Add a post-rotation login via the API
        await addCipherWithToken(app, afterSnap.accessToken, afterSnap.rawUserKey, afterSnap.userKeyVersion, POST_ITEM_NAME, 'post-rot@example.test', 'PostRot-Pass-36!', '');

        if (cmp.userKey === 'same') {
          record(`${CASE}-key-rotated`, 'FAIL', `userKey=same (rotation did NOT happen on server!), cmp=${JSON.stringify(cmp)}, oldPwRejected=${oldPwRejected}`);
          return;
        }

        const expectedRefusal = CASE === 'b' && cmp.verifyingKey === 'different';
        if (expectedRefusal) {
          const refused = atUnlock.snippet.includes('keys have changed') || atUnlock.view === 'locked';
          record(`${CASE}-key-rotated`, refused ? 'PASS' : 'FAIL', `verifyingKey changed -> expected refusal! cmp=${JSON.stringify(cmp)}, refused=${refused}, oldPwRejected=${oldPwRejected}, atUnlock=${JSON.stringify(atUnlock.snippet)}`);
          return;
        }

        // userKey different and (verifyingKey same or V1): quiet unlock + sync + both old & post-rotation logins readable + old pw rejected + reconnect works
        const noSafetyNote = !atUnlock.snippet.includes('keys have changed') && !atUnlock.snippet.includes(STOPPED);
        await waitSynced();
        await popup.evalJs(`document.querySelector('.foot [data-act=sync]')?.click()`);
        await waitFor(() => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(POST_ITEM_NAME)})`), 'post-rotation login visible after sync', 15000).catch(() => {});
        const afterSync2 = await getBannerTexts(popup);
        const bothReadable = afterSync2.hasItem && afterSync2.snippet.includes(POST_ITEM_NAME);
        await popupShot(popup, `case-${CASE}-both-logins`);

        // Sign out and connect again with NEW_PASSWORD
        await popup.evalJs(`(globalThis.browser ?? chrome).runtime.sendMessage({ type: 'signOut' })`);
        await sleep(400);
        await popup.close();
        const p2 = await browser.openPopup();
        await connectInPopup(p2, proxy.url, EMAIL, NEW_PASSWORD);
        const reconnected = await waitFor(() => p2.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM_NAME)}) && document.body.textContent.includes(${JSON.stringify(POST_ITEM_NAME)})`), 'reconnected with both logins', 20000).then(() => true).catch(() => false);
        await popupShot(p2, `case-${CASE}-after-reconnect`);
        const ok = noSafetyNote && bothReadable && oldPwRejected && reconnected;
        record(`${CASE}-key-rotated`, ok ? 'PASS' : 'FAIL',
          `cmp=${JSON.stringify(cmp)}, noSafetyNote=${noSafetyNote}, bothReadable=${bothReadable}, oldPwRejected=${oldPwRejected}, reconnected=${reconnected}, atSync=${JSON.stringify(atSync.snippet)}, atUnlock=${JSON.stringify(atUnlock.note || atUnlock.status || atUnlock.snippet)}`);
      }
    }
  } catch (e) {
    record(`${CASE}-fatal`, 'FAIL', e.stack || String(e));
    if (wv) await wv.dumpUi('fatal-wv').catch(() => {});
  } finally {
    await browser?.close().catch(() => {});
    wv?.close();
    for (const s of [proxy.server, webVault, loginServer]) {
      s.closeAllConnections();
      s.close();
    }
    for (const dir of [profDir, extDir]) {
      try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); } catch {}
    }
  }
}

await runCase();
fs.writeFileSync(path.join(OUT, `qa-pr36-delta-${BROWSER}-${CASE}.json`), JSON.stringify({ browser: BROWSER, case: CASE, results }, null, 2));
const failed = results.filter((r) => r.status === 'FAIL').length;
console.log(`DELTA SUMMARY ${BROWSER}/${CASE}: ${results.length - failed} OK/NOT_OFFERED, ${failed} FAIL`);
process.exit(failed > 0 ? 1 : 0);
