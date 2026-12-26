#!/usr/bin/env node
/**
 * Independent QA checks (rest of step 2a2) against real Vaultwarden 1.38.0
 * in real Chrome and Firefox.
 *
 * Groups:
 *   disk-lock      Checks 1, 2, 3 (session ended, disabled account, real lock alarm)
 *   disk-stay      Check 4 (7d->4h immediate + leaving Settings, 4h->7d refused)
 *   disk-auth      Checks 5, 6 (first sign-in & unlock on full disk; FF sign-out restart)
 *   two-tabs       Check 7 (two real popup.html tabs with real 2FA and delayed replies)
 *   large-vault    Check 8 (11-12 MB real Vaultwarden vault, restart, offline open)
 *   settings-leave Check 9 (leaving Settings before real delayed reply: 4h/12h/7d/browser)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { launchBrowserSession, unwrapBiDiValue } from './qa/browser.mjs';
import { KDF, adminUser, generateTotp, waitForServer } from './qa/seed.mjs';

const ROOT = process.cwd();
const args = process.argv.slice(2);
function argValue(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const BROWSER = argValue('--browser', 'chrome');
const GROUP = argValue('--group', 'all');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const PROXY_PORT = Number(process.env.QA_PROXY_PORT || '19081');
const SHOTS_DIR = path.resolve(argValue('--screenshots', `qa-evidence/screenshots/${BROWSER}-${GROUP}`));
const REPORT_PATH = path.resolve(argValue('--report', `qa-evidence/report-${BROWSER}-${GROUP}.json`));
const SMALL_DISK = process.env.SMALL_DISK || '';
const TEST_LABEL = process.env.QA_LABEL || 'target';

fs.mkdirSync(SHOTS_DIR, { recursive: true });
fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });

const NO_ROOM =
  'notchkey couldn\u2019t save to this computer. Free up some disk space, then try again. If that doesn\u2019t help, restart your browser.';
const STILL_HERE =
  'Signing out didn\u2019t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
const ALARM_NAME = 'notchkey-autolock';

const report = {
  browser: BROWSER,
  group: GROUP,
  label: TEST_LABEL,
  testedCommit: (() => {
    try {
      return execSync('git rev-parse --short HEAD').toString().trim();
    } catch {
      return 'unknown';
    }
  })(),
  startedAt: new Date().toISOString(),
  checks: [],
  screenshots: [],
  errors: [],
};

function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}


async function probeFirefoxRaw(extDir, profileDir) {
  const { spawn } = await import('node:child_process');
  const { FIREFOX_BIN } = await import('./qa/browser.mjs');
  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
  );
  let wsUrl = '';
  let stderr = '';
  proc.stderr.on('data', (d) => {
    stderr += d.toString();
    const m = stderr.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 15000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) {
    try { proc.kill('SIGKILL'); } catch {}
    return { started: false, stderr: stderr.slice(-400) };
  }
  const ws = new WebSocket(wsUrl + '/session');
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let nextId = 1;
  const pending = new Map();
  const logs = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    if (m.id && pending.has(m.id)) {
      const { res, rej } = pending.get(m.id); pending.delete(m.id);
      if (m.type === 'error') rej(new Error(m.message || m.error)); else res(m.result);
    } else if (m.method === 'log.entryAdded') {
      logs.push({ level: m.params?.level, type: m.params?.type, text: String(m.params?.text || '').slice(0, 200) });
    }
  };
  const send = (method, params) => new Promise((res, rej) => {
    const id = nextId++; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params }));
  });
  try {
    await send('session.new', { capabilities: {} });
    await send('session.subscribe', { events: ['log.entryAdded'] }).catch(() => {});
    await send('webExtension.install', { extensionData: { type: 'path', path: extDir } }).catch((e) => logs.push({ level: 'install-err', text: String(e) }));
    await sleep(2500);
    const { contexts } = await send('browsingContext.getTree', {});
    const ctx = (contexts || []).find((c) => c.url && c.url.endsWith('/popup.html'));
    let storageInfo = 'no-popup-ctx';
    if (ctx) {
      const ev = await send('script.evaluate', {
        expression: `(async()=>{try{const r=await Promise.race([browser.storage.local.get(null),new Promise((_,rej)=>setTimeout(()=>rej(new Error('storage.local.get timeout 3s')),3000))]);return {appLen:(document.getElementById('app')?.innerHTML||'').length,keys:Object.keys(r)};}catch(e){return {err:String(e)};}})()`,
        target: { context: ctx.context },
        awaitPromise: true,
        resultOwnership: 'none',
      }).catch((e) => ({ evalErr: String(e) }));
      storageInfo = JSON.stringify(ev);
    }
    return { started: true, contexts: (contexts || []).map((c) => c.url), storageInfo, logs: logs.slice(-10), stderr: stderr.slice(-300) };
  } finally {
    try { await send('session.end', {}); } catch {}
    try { ws.close(); } catch {}
    try { proc.kill('SIGKILL'); } catch {}
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) return true;
    await sleep(stepMs);
  }
  return false;
}

async function withTimeout(name, ms, fn) {
  let timer;
  try {
    return await Promise.race([
      fn(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Watchdog timeout after ${ms}ms in ${name}`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function fetchT(url, opts = {}, timeoutMs = 30000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: ac.signal });
  } finally {
    clearTimeout(t);
  }
}

// ---------------------------------------------------------------------------
// Small disk management (/mnt/small tmpfs only - never touch runner root disk)
// ---------------------------------------------------------------------------
let fillerIdx = 0;
let keepFullTimer = null;

function fillDiskChunk(filePath) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  try {
    fd = fs.openSync(filePath, 'w');
    while (true) {
      try {
        fs.writeSync(fd, chunk);
      } catch {
        break;
      }
    }
    const small = Buffer.alloc(4096, 0x59);
    for (let i = 0; i < 512; i++) {
      try {
        fs.writeSync(fd, small);
      } catch {
        break;
      }
    }
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

function topUpSmallDisk() {
  if (!SMALL_DISK) return;
  try {
    if (fs.statfsSync(SMALL_DISK).bfree > 0) {
      fillDiskChunk(path.join(SMALL_DISK, `qa-filler-${fillerIdx++}`));
    }
  } catch {}
}

function startKeepFull() {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK is not set; mount tmpfs at /mnt/small');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  topUpSmallDisk();
}

function freeSmallDisk() {
  if (keepFullTimer) {
    clearInterval(keepFullTimer);
    keepFullTimer = null;
  }
  if (!SMALL_DISK) return;
  try {
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('qa-filler-')) {
        try {
          fs.rmSync(path.join(SMALL_DISK, f), { force: true });
        } catch {}
      }
    }
  } catch {}
}

async function fillUntilBrowserRefuses(popup) {
  startKeepFull();
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await popup
      .eval(
        `(globalThis.browser ?? globalThis.chrome).storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
      )
      .catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return;
    await sleep(25);
  }
  throw new Error('Browser storage.local.set never refused while filling SMALL_DISK');
}

// ---------------------------------------------------------------------------
// Disposable extension copy with read-only qa-probe.html (no controller calls)
// ---------------------------------------------------------------------------
function makeTestExtCopy() {
  const src = path.join(ROOT, 'dist', BROWSER);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa2a3-${BROWSER}-`));
  fs.cpSync(src, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));

  // Read-only probe page so alarm test can inspect storage.session with all popup.html tabs closed.
  fs.writeFileSync(
    path.join(tmp, 'qa-probe.html'),
    '<!doctype html><html><head><meta charset="utf-8"><title>probe</title></head><body><div id="p">ok</div><script src="qa-probe.js"></script></body></html>',
  );
  fs.writeFileSync(path.join(tmp, 'qa-probe.js'), 'window.__qaProbeReady = true;\n');

  // For Firefox reset-safety only (BiDi forbids preload scripts on moz-extension://),
  // add a hash-gated script in the disposable extCopy/popup.html that activates ONLY on #unreadable.
  // Regular popup.html tabs (and all other groups) run completely unmodified.
  if (BROWSER === 'firefox' && (GROUP === 'reset-safety' || GROUP === 'late-races' || GROUP === 'unfinished-signout' || GROUP === 'all')) {
    fs.writeFileSync(
      path.join(tmp, 'qa-fail-init.js'),
      `(() => {
  if (location.hash !== '#unreadable') return;
  const api = globalThis.browser ?? globalThis.chrome;
  if (!api || !api.runtime) return;
  const orig = api.runtime.sendMessage.bind(api.runtime);
  let fails = 2;
  api.runtime.sendMessage = function (msg) {
    if (msg && msg.type === 'getState' && fails > 0) {
      fails--;
      return Promise.resolve({ ok: false, error: 'Simulated read failure' });
    }
    return orig(msg);
  };
})();\n`,
    );
    const popupHtml = fs.readFileSync(path.join(tmp, 'popup.html'), 'utf8');
    fs.writeFileSync(
      path.join(tmp, 'popup.html'),
      popupHtml.replace('<script type="module"', '<script src="qa-fail-init.js"></script><script type="module"'),
    );
  }

  if (BROWSER === 'firefox') {
    const bgPath = path.join(tmp, 'background.js');
    const extra =
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n";
    fs.appendFileSync(bgPath, extra);
  }
  return tmp;
}

// ---------------------------------------------------------------------------
// Multi-tab / probe wrappers for Chrome (CDP) and Firefox (WebDriver BiDi)
// ---------------------------------------------------------------------------
async function openExtraChromePage(session, relPath) {
  const cdp = session.cdp;
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  await cdp.send(
    'Emulation.setDeviceMetricsOverride',
    { width: 400, height: 600, deviceScaleFactor: 1, mobile: false },
    sessionId,
  );
  const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
  await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/${relPath}` }, sessionId);
  await loaded;
  const page = session.makeChromePage({ targetId, sessionId });
  page.targetId = targetId;
  return page;
}

function wrapFirefoxContext(session, contextId, tabId = null) {
  const bidi = session.bidi;
  const evalJs = async (expr) => {
    const r = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context: contextId },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') {
      throw new Error(
        (r.exceptionDetails?.exception?.description || r.exceptionDetails?.text || 'Evaluation error').slice(0, 400),
      );
    }
    return unwrapBiDiValue(r.result);
  };
  const getRect = async (selector) => {
    const rect = await evalJs(
      '(function(){var el=document.querySelector(' +
        JSON.stringify(selector) +
        ');if(!el)return null;el.scrollIntoView({block:"center",inline:"center"});var r=el.getBoundingClientRect();return {x:Math.round(r.left+r.width/2),y:Math.round(r.top+r.height/2),w:r.width,h:r.height};})()',
    );
    if (!rect || rect.w <= 0 || rect.h <= 0) throw new Error('Element not clickable: ' + selector);
    return rect;
  };
  const page = {
    context: contextId,
    tabId,
    eval: evalJs,
    async wait(expr, timeoutMs = 10000) {
      const start = Date.now();
      let lastErr = '';
      while (Date.now() < start + timeoutMs) {
        try {
          if (await evalJs(expr)) return true;
        } catch (e) {
          lastErr = e.message;
        }
        await sleep(70);
      }
      throw new Error(`Timeout waiting for ${String(expr).slice(0, 120)}${lastErr ? ' err=' + lastErr : ''}`);
    },
    async waitForSelector(sel, timeoutMs = 10000) {
      await page.wait(`Boolean(document.querySelector(${JSON.stringify(sel)}))`, timeoutMs);
    },
    async click(sel) {
      const rect = await getRect(sel);
      await bidi.send('input.performActions', {
        context: contextId,
        actions: [
          {
            type: 'pointer',
            id: 'qa-mouse',
            parameters: { pointerType: 'mouse' },
            actions: [
              { type: 'pointerMove', x: rect.x, y: rect.y, origin: 'viewport' },
              { type: 'pointerDown', button: 0 },
              { type: 'pointerUp', button: 0 },
            ],
          },
        ],
      });
      await sleep(80);
    },
    async fill(sel, text) {
      await page.click(sel);
      const val = await evalJs(
        `(function(){var el=document.querySelector(${JSON.stringify(sel)});return el?String(el.value||""):"";})()`,
      );
      if (val) {
        await bidi.send('input.performActions', {
          context: contextId,
          actions: [
            {
              type: 'key',
              id: 'qa-kb',
              actions: [
                { type: 'keyDown', value: '\uE009' },
                { type: 'keyDown', value: 'a' },
                { type: 'keyUp', value: 'a' },
                { type: 'keyUp', value: '\uE009' },
                { type: 'keyDown', value: '\uE003' },
                { type: 'keyUp', value: '\uE003' },
              ],
            },
          ],
        });
      }
      const actions = [];
      for (const ch of Array.from(text)) {
        actions.push({ type: 'keyDown', value: ch }, { type: 'keyUp', value: ch });
      }
      if (actions.length) {
        await bidi.send('input.performActions', {
          context: contextId,
          actions: [{ type: 'key', id: 'qa-kb', actions }],
        });
      }
      await sleep(60);
    },
    async selectOption(sel, value) {
      await evalJs(`(function(){
        var el=document.querySelector(${JSON.stringify(sel)});
        if(!el) throw new Error('Select missing: ' + ${JSON.stringify(sel)});
        el.value=${JSON.stringify(value)};
        el.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await sleep(60);
    },
    async screenshot(name) {
      const r = await bidi.send('browsingContext.captureScreenshot', { context: contextId, origin: 'viewport' });
      let data = r.data || '';
      if (data.startsWith('data:')) data = data.split(',')[1] || '';
      fs.writeFileSync(path.join(SHOTS_DIR, `${name}.png`), Buffer.from(data, 'base64'));
      report.screenshots.push(`${name}.png`);
      return `${name}.png`;
    },
  };
  return page;
}

async function openExtraExtensionPage(session, ownerPage, relPath) {
  const basePath = relPath.split(/[?#]/, 1)[0];
  const isPopupLike = basePath === 'popup.html';
  if (BROWSER === 'chrome') {
    const p = await openExtraChromePage(session, relPath);
    if (isPopupLike) {
      await p.waitForSelector('#app');
      await p.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    } else {
      await p.wait('window.__qaProbeReady === true', 15000);
    }
    return p;
  }
  const existing = await session.bidi.send('browsingContext.getTree', {});
  const known = new Set((existing.contexts || []).map((c) => c.context));
  const tabId = await ownerPage.eval(
    `browser.tabs.create({ url: browser.runtime.getURL(${JSON.stringify(relPath)}), active: true }).then(t => t.id)`,
  );
  let found = null;
  for (let i = 0; i < 80 && !found; i++) {
    const { contexts } = await session.bidi.send('browsingContext.getTree', {});
    found = (contexts || []).find(
      (c) => !known.has(c.context) && c.url && c.url.endsWith('/' + relPath),
    );
    if (!found) await sleep(100);
  }
  expect(Boolean(found), `Firefox extra page not found: ${relPath}`);
  try {
    await session.bidi.send('browsingContext.setViewport', {
      context: found.context,
      viewport: { width: 400, height: 600 },
    });
  } catch {}
  const page = wrapFirefoxContext(session, found.context, tabId);
  if (isPopupLike) {
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
  } else {
    await page.wait('window.__qaProbeReady === true', 15000);
  }
  return page;
}

async function selectStay(page, value) {
  await page.eval(`(function(){
    var el=document.querySelector('#stay');
    if(!el) throw new Error('#stay missing');
    var opts=Array.from(el.options).map(o=>o.value);
    if(!opts.includes(${JSON.stringify(value)})) throw new Error('Option not in #stay: ' + ${JSON.stringify(value)} + ' available=' + opts.join(','));
    el.value=${JSON.stringify(value)};
    el.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await sleep(60);
}

async function shot(page, name) {
  try {
    await page.screenshot(name);
    if (!report.screenshots.includes(`${name}.png`)) report.screenshots.push(`${name}.png`);
  } catch {}
}

// ---------------------------------------------------------------------------
// Account seeding helpers (minimal per-group accounts, PBKDF2 for CI speed)
// ---------------------------------------------------------------------------
async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa2a3-crypto-${BROWSER}-${GROUP}.mjs`);
  await esbuild.build({
    stdin: {
      contents: `export * from './src/crypto/bytes.ts';
export * from './src/crypto/kdf.ts';
export * from './src/crypto/enc-v1.ts';
export * from './src/crypto/cose.ts';
export * from './src/crypto/vault.ts';
export * from './src/api/client.ts';`,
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
  return await import(pathToFileURL(bundlePath).href);
}

async function createOneAccount(app, { email, password, v2 = false, totp = false, items = [] }) {
  const kdf = KDF.pbkdf2;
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

  const verRes = await fetchT(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA Test', receiveMarketingEmails: false }),
  });
  expect(verRes.ok, `send-verification-email failed: ${verRes.status}`);
  const verBody = await verRes.text();
  let emailVerificationToken = verBody.replace(/^"|"$/g, '');
  try {
    const parsed = JSON.parse(verBody);
    if (typeof parsed === 'string') emailVerificationToken = parsed;
    else if (parsed && typeof parsed.token === 'string') emailVerificationToken = parsed.token;
  } catch {}

  const finishRes = await fetchT(`${VW_URL}/identity/accounts/register/finish`, {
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
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: {
        publicKey: app.bytesToBase64(pubSpki),
        encryptedPrivateKey,
      },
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
  expect(finishRes.ok, `register/finish failed: ${finishRes.status}`);

  const prelogin = await app.fetchPrelogin(VW_URL, email);
  const mk2 = await app.deriveMasterKey(password, email, prelogin);
  const stretched2 = await app.stretchMasterKey(mk2);
  const loginHash = await app.hashMasterPassword(mk2, password);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: loginHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, stretched2);

  for (const item of items) {
    await postCipher(app, tok.accessToken, userKey, item, v2);
  }

  let totpSecret = null;
  if (totp) {
    const authRes = await fetchT(`${VW_URL}/api/two-factor/get-authenticator`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ masterPasswordHash: loginHash }),
    });
    expect(authRes.ok, `get-authenticator failed: ${authRes.status}`);
    const authJson = await authRes.json();
    const inner = authJson.authenticator ?? authJson.Authenticator ?? authJson;
    totpSecret = inner?.key ?? inner?.Key ?? inner?.secret ?? inner?.Secret;
    expect(typeof totpSecret === 'string' && totpSecret.length >= 16, 'missing TOTP setup key');
    const setupCode = generateTotp(totpSecret, Date.now() - 30_000);
    const body = { masterPasswordHash: loginHash, key: totpSecret, token: setupCode };
    if (authJson.userVerificationToken) body.userVerificationToken = authJson.userVerificationToken;
    const enableRes = await fetchT(`${VW_URL}/api/two-factor/authenticator`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    expect(enableRes.ok, `enable authenticator failed: ${enableRes.status}`);
  }

  return { email, password, v2, totpSecret, accessToken: tok.accessToken, userKey, items, lastTotpStep: -1 };
}

async function postCipher(app, token, userKey, item, v2) {
  let body;
  if (v2) {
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
      name: await app.encryptV1(app.utf8ToBytes(item.name), userKey.rawKey),
      ...(item.notes ? { notes: await app.encryptV1(app.utf8ToBytes(item.notes), userKey.rawKey) } : {}),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(item.username), userKey.rawKey),
        password: await app.encryptV1(app.utf8ToBytes(item.password), userKey.rawKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), userKey.rawKey), match: null }],
      },
    };
  }
  const res = await fetchT(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`POST /api/ciphers failed: ${res.status} ${errText.slice(0, 200)}`);
  }
  return (await res.json()).id;
}

async function getFreshTotp(acct) {
  let step = Math.floor(Date.now() / 30000);
  if (step === acct.lastTotpStep) {
    const waitMs = (step + 1) * 30000 - Date.now() + 800;
    await sleep(Math.max(500, waitMs));
    step = Math.floor(Date.now() / 30000);
  }
  acct.lastTotpStep = step;
  return generateTotp(acct.totpSecret, step * 30000 + 5000);
}

// ---------------------------------------------------------------------------
// Popup UI helpers (real clicks and inputs)
// ---------------------------------------------------------------------------
async function getState(page) {
  return await page.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
}

async function getSession(page, keys) {
  return await page.eval(`(globalThis.browser ?? globalThis.chrome).storage.session.get(${JSON.stringify(keys)})`);
}

async function getLocal(page, keys = null) {
  return await page.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(${JSON.stringify(keys)})`);
}

async function connectViaUi(page, serverUrl, acct, stay = '12h') {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  if (stay !== '12h') await selectStay(page, stay);
  await page.click('#sf button[type=submit]');

  if (acct.totpSecret) {
    await page.waitForSelector('#tf', 25000);
    const code = await getFreshTotp(acct);
    await page.fill('#totp', code);
    await page.click('#tf button[type=submit]');
  }

  const ok = await waitUntil(async () => {
    const s = await getState(page);
    return s && s.ok && s.state && s.state.screen === 'unlocked';
  }, 45000, 200);
  expect(ok, `Account ${acct.email} did not reach unlocked state`);
  await page.waitForSelector('#list', 15000);
}

async function lockViaUi(page) {
  await page.click('.foot [data-act=lock]');
  await page.waitForSelector('#uf', 15000);
}

async function bodyText(page) {
  return await page.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);
}

async function run() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const extCopy = makeTestExtCopy();
  const secrets = [];

  const withFreshBrowser = async (fn, { useSmallDisk = true, idleMs = 30000 } = {}) => {
    const baseDir = useSmallDisk && SMALL_DISK ? SMALL_DISK : os.tmpdir();
    const profileDir = fs.mkdtempSync(path.join(baseDir, `nk-2a3-${BROWSER}-`));
    let session = null;
    try {
      const launched = await launchBrowserSession(BROWSER, {
        extDir: extCopy,
        profileDir,
        screenshotDir: SHOTS_DIR,
        secrets,
        idleMs,
      });
      session = launched.session;
      return await fn({ session, popup: launched.popup, profileDir });
    } finally {
      freeSmallDisk();
      if (session) {
        try {
          await session.stop();
        } catch {}
      }
      try {
        fs.rmSync(profileDir, { recursive: true, force: true });
      } catch {}
    }
  };

  async function check(id, title, fn, timeoutMs = 150000) {
    const started = Date.now();
    process.stdout.write(`[START] ${BROWSER} (${TEST_LABEL}) ${id}: ${title}\n`);
    try {
      const detail = await withTimeout(id, timeoutMs, fn);
      const ms = Date.now() - started;
      report.checks.push({ id, title, status: 'PASS', ms, detail: detail || '' });
      process.stdout.write(`[PASS]  ${BROWSER} (${TEST_LABEL}) ${id} (${ms}ms) ${detail || ''}\n`);
    } catch (err) {
      const ms = Date.now() - started;
      const message = err && err.message ? err.message : String(err);
      report.checks.push({ id, title, status: 'FAIL', ms, detail: message });
      process.stdout.write(`[FAIL]  ${BROWSER} (${TEST_LABEL}) ${id} (${ms}ms): ${message}\n`);
    } finally {
      proxy.reset();
      freeSmallDisk();
    }
  }

  const shouldRun = (g) => GROUP === 'all' || GROUP === g;

  try {
    const app = await buildCryptoBundle();
    const tag = `${BROWSER}.${Date.now().toString(36)}`;
    const basicItems = (prefix) => [
      { name: `${prefix} One`, username: `${prefix.toLowerCase()}.one@example.test`, password: `Pw-${prefix}-1!`, uri: `https://${prefix.toLowerCase()}-1.example.test` },
      { name: `${prefix} Two`, username: `${prefix.toLowerCase()}.two@example.test`, password: `Pw-${prefix}-2!`, uri: `https://${prefix.toLowerCase()}-2.example.test` },
    ];


    const SERVER_UNREACHABLE = 'Server unreachable. You can still unlock.';
    const SESSION_ENDED_TEXT = 'Your server ended the session';

    const openUnreadableTab = async (session, ownerPage) => {
      if (BROWSER === 'chrome') {
        const cdp = session.cdp;
        const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
        const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
        await cdp.send('Page.enable', {}, sessionId);
        await cdp.send('Runtime.enable', {}, sessionId);
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: 400, height: 600, deviceScaleFactor: 1, mobile: false }, sessionId);
        await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
          source: `(() => {
            const api = globalThis.browser ?? globalThis.chrome;
            if (!api || !api.runtime) return;
            const orig = api.runtime.sendMessage.bind(api.runtime);
            let fails = 2;
            api.runtime.sendMessage = function(msg) {
              if (msg && msg.type === 'getState' && fails > 0) {
                fails--;
                return Promise.resolve({ ok: false, error: 'Simulated read failure' });
              }
              return orig(msg);
            };
          })()`,
        }, sessionId);
        const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
        await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/popup.html` }, sessionId);
        await loaded;
        const p = session.makeChromePage({ targetId, sessionId });
        await p.waitForSelector('[data-act=retryInit]', 10000);
        return p;
      }
      const p = await openExtraExtensionPage(session, ownerPage, 'popup.html#unreadable');
      await p.waitForSelector('[data-act=retryInit]', 10000);
      return p;
    };

    const unlockAndMeasure = async (popup, password, { expectRows = 2, waitMs = 30000 } = {}) => {
      await popup.eval(`(() => {
        window.__qaU = { t0: 0, uiListMs: null, keySetMs: null };
        const checkList = () => {
          if (window.__qaU.t0 > 0 && window.__qaU.uiListMs === null) {
            if (document.querySelector('#list') && document.querySelectorAll('#list .row').length >= ${expectRows}) {
              window.__qaU.uiListMs = Math.round(performance.now() - window.__qaU.t0);
            }
          }
        };
        const obs = new MutationObserver(checkList);
        obs.observe(document.body, { childList: true, subtree: true });
        window.__qaUTimer = setInterval(checkList, 20);
        window.__qaUObs = obs;
        const api = globalThis.browser ?? globalThis.chrome;
        api.storage.onChanged.addListener((c, a) => {
          if (a === 'session' && c.userKeyB64 && c.userKeyB64.newValue && window.__qaU.t0 > 0 && window.__qaU.keySetMs === null) {
            window.__qaU.keySetMs = Math.round(performance.now() - window.__qaU.t0);
          }
        });
      })()`);
      await popup.fill('#mp', password);
      const t0 = Date.now();
      await popup.eval('window.__qaU.t0 = performance.now()');
      await popup.click('#uf button[type=submit]');

      let bgOpenMs = null;
      const ok = await waitUntil(async () => {
        if (bgOpenMs === null) {
          const st = await getState(popup);
          if (st?.state?.screen === 'unlocked') bgOpenMs = Date.now() - t0;
        }
        const m = await popup.eval('window.__qaU');
        return bgOpenMs !== null && m && m.uiListMs !== null;
      }, waitMs, 80);
      const metrics = await popup.eval(`(() => {
        clearInterval(window.__qaUTimer);
        try { window.__qaUObs.disconnect(); } catch {}
        return window.__qaU;
      })()`);
      const st = await getState(popup);
      const text = await bodyText(popup);
      return { ok, bgOpenMs, uiListMs: metrics?.uiListMs ?? null, keySetMs: metrics?.keySetMs ?? null, state: st?.state || null, text };
    };

    const getServerCipherIds = async (acct) => {
      const res = await fetchT(`${VW_URL}/api/sync`, { headers: { Authorization: `Bearer ${acct.accessToken}` } });
      expect(res.ok, `GET /api/sync failed: ${res.status}`);
      const json = await res.json();
      return (json.ciphers || []).map((c) => c.id).sort();
    };

    const untested = (id, title, reason) => {
      report.checks.push({ id, title, status: 'UNTESTED', ms: 0, detail: reason });
      process.stdout.write(`[UNTESTED] ${BROWSER} (${TEST_LABEL}) ${id}: ${reason}\n`);
    };

    // -----------------------------------------------------------------------
    // Group: disk-full (Check 1)
    // -----------------------------------------------------------------------
    if (shouldRun('disk-full')) {
      const s1Acct = await createOneAccount(app, {
        email: `qa.s1.${tag}@example.test`,
        password: 'QaS1-Master-Password-2026!',
        items: basicItems('S1'),
      });

      await check('s1-full-disk-unlock-sync-lifecycle', 'Full disk: unlock opens vault with disk note, note persists after sync, shorter stay/lock/sign-out work, free+restart opens cleanly', async () => {
        return await withFreshBrowser(async ({ session, popup, profileDir }) => {
          await connectViaUi(popup, VW_URL, s1Acct, '7d');
          await lockViaUi(popup);
          await fillUntilBrowserRefuses(popup);
          topUpSmallDisk();

          // 1a. Unlock on full disk opens saved vault with disk note
          await popup.fill('#mp', s1Acct.password);
          await popup.click('#uf button[type=submit]');
          const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 20000, 150);
          expect(opened, `Full-disk unlock did not open saved vault; body="${(await bodyText(popup)).slice(0, 220)}"`);
          await popup.waitForSelector('#list', 10000);
          const rows = await popup.eval(`document.querySelectorAll('#list .row').length`);
          expect(rows === 2, `Expected 2 rows on full-disk unlock, got ${rows}`);
          const stOpen = (await getState(popup))?.state;
          const openText = await bodyText(popup);
          expect(stOpen?.serverNote?.kind === 'disk' || openText.includes('couldn’t save'), `Expected disk note after full-disk unlock; note=${JSON.stringify(stOpen?.serverNote)} text="${openText.slice(0, 200)}"`);
          await shot(popup, 's1-full-disk-unlocked');

          // 1b. Disk note stays right after a sync while still full
          await popup.click('.foot [data-act=sync]');
          await waitUntil(async () => !(await getState(popup))?.state?.syncing, 15000, 150);
          await sleep(300);
          const stAfterSync = (await getState(popup))?.state;
          const syncText = await bodyText(popup);
          expect(stAfterSync?.serverNote?.kind === 'disk' || syncText.includes('couldn’t save'), `Disk note disappeared or changed after sync; note=${JSON.stringify(stAfterSync?.serverNote)} text="${syncText.slice(0, 200)}"`);

          // 1c. Shorter stay time (7d -> 4h) works while full
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          const beforeLockAt = (await getSession(popup, ['lockAt'])).lockAt;
          await selectStay(popup, '4h');
          await sleep(400);
          const afterSess = await getSession(popup, ['stayDuration', 'lockAt']);
          expect(afterSess.stayDuration === '4h' && afterSess.lockAt < beforeLockAt, `Shorter stay 7d->4h did not apply on full disk: before=${beforeLockAt} after=${JSON.stringify(afterSess)}`);
          await popup.click('[data-act=back]');
          await popup.waitForSelector('#list', 10000);

          // Lock clears key immediately
          await lockViaUi(popup);
          const sessLocked = await getSession(popup, ['userKeyB64']);
          expect(!sessLocked.userKeyB64, 'userKeyB64 remained after Lock on full disk');

          // Free space and restart -> state is right and vault opens cleanly
          freeSmallDisk();
          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          await rp.fill('#mp', s1Acct.password);
          await rp.click('#uf button[type=submit]');
          const reopened = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 20000, 150);
          expect(reopened, `Vault did not open after free+restart; body="${(await bodyText(rp)).slice(0, 200)}"`);
          const stFree = (await getState(rp))?.state;
          expect(!stFree?.serverNote, `Unexpected serverNote after free+restart: ${JSON.stringify(stFree?.serverNote)}`);

          // Sign out works cleanly now
          await rp.click('.foot [data-act=settings]');
          await rp.waitForSelector('[data-act=signOut]', 10000);
          await rp.click('[data-act=signOut]');
          await rp.waitForSelector('#sf', 10000);
          return `Opened on full disk (2 rows, disk note kept after sync=${stAfterSync?.serverNote?.kind}); 7d->4h ok; lock ok; free+restart opened clean; sign-out ok`;
        });
      }, 180000);

      await check('s1d-full-disk-signout', 'Full disk: sign-out clears immediately (Chrome) or shows unfinished sign-out without #uf (Firefox)', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, s1Acct, '4h');
          await fillUntilBrowserRefuses(popup);
          topUpSmallDisk();
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('[data-act=signOut]', 10000);
          await popup.click('[data-act=signOut]');
          await sleep(1000);
          const sess = await getSession(popup, ['userKeyB64']);
          expect(!sess.userKeyB64, 'Session key remained after full-disk sign-out');
          const text = await bodyText(popup);
          const hasUf = await popup.eval(`Boolean(document.querySelector('#uf'))`);
          const hasSf = await popup.eval(`Boolean(document.querySelector('#sf'))`);
          if (BROWSER === 'chrome') {
            expect(hasSf, `Chrome full-disk sign-out did not reach #sf; text="${text.slice(0, 180)}"`);
            return 'Chrome cleared immediately on full disk';
          }
          if (hasSf) return 'Firefox cleared immediately on full disk (tmpfs allowed remove)';
          expect(!hasUf, `Firefox unfinished sign-out still showed #uf! text="${text.slice(0, 200)}"`);
          expect(text.includes('Sign out again'), `Missing Sign out again button; text="${text.slice(0, 200)}"`);
          await shot(popup, 's1d-ff-unfinished-signout');
          freeSmallDisk();
          await popup.click('[data-act=switchAccount]');
          await popup.waitForSelector('#sf', 10000);
          return 'Firefox showed Sign out again without #uf; cleared after freeing space';
        });
      });

      await check('s1e-full-disk-shorter-lock-free-open-restart', 'Full disk: shorter stay (7d->4h) counts while open, warns could not save, locks on alarm, restart shows saved choice (7d) & stays shut', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, VW_URL, s1Acct, '7d');
          await fillUntilBrowserRefuses(popup);
          topUpSmallDisk();

          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          const beforeLockAt = (await getSession(popup, ['lockAt'])).lockAt;
          const tChange = Date.now();
          await selectStay(popup, '4h');
          await sleep(500);
          const settingsText = await bodyText(popup);
          expect(settingsText.includes('couldn’t save'), `Expected "couldn’t save" warning after 7d->4h on full disk; text="${settingsText.slice(0, 240)}"`);
          const afterSess = await getSession(popup, ['stayDuration', 'lockAt']);
          expect(
            afterSess.stayDuration === '4h' &&
              afterSess.lockAt < beforeLockAt &&
              afterSess.lockAt - tChange <= 4 * 3600 * 1000 + 60000,
            `Shorter stay 7d->4h did not take effect on full disk: before=${beforeLockAt} after=${JSON.stringify(afterSess)}`,
          );

          // Prove the shorter lock time really locks the open vault via the alarm.
          await popup.eval(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            const when = Date.now() + 500;
            await api.storage.session.set({ lockAt: when });
            await api.alarms.create('notchkey-autolock', { when });
          })()`);
          const lockedByAlarm = await waitUntil(async () => (await getState(popup))?.state?.screen === 'locked', 10000, 120);
          expect(lockedByAlarm, 'Shorter stay alarm did not lock the open vault on full disk');
          const fullSt = (await getState(popup))?.state;
          expect(fullSt?.lockReason?.kind === 'timeout', `Expected timeout lockReason after alarm, got ${JSON.stringify(fullSt?.lockReason)}`);
          expect(!(await getSession(popup, ['userKeyB64'])).userKeyB64, 'userKeyB64 remained after timeout lock on full disk');

          freeSmallDisk();
          const once = await session.openFreshPopup();
          await once.waitForSelector('#uf', 15000);
          const onceSt = (await getState(once))?.state;
          const onceSelect = await once.eval(`document.querySelector('#stay')?.value || ''`);
          process.stdout.write(`[INFO] s1e afterFreeOpenOnce: screen=${onceSt?.screen} kind=${onceSt?.lockReason?.kind} stay=${onceSt?.stayDuration} uiSelect=${onceSelect}\n`);
          expect(onceSt?.stayDuration === '7d' && onceSelect === '7d', `Popup did not show saved choice 7d after lock: state=${onceSt?.stayDuration} ui=${onceSelect}`);

          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          const rpSt = (await getState(rp))?.state;
          const rpSelect = await rp.eval(`document.querySelector('#stay')?.value || ''`);
          process.stdout.write(`[INFO] s1e afterRestart: screen=${rpSt?.screen} kind=${rpSt?.lockReason?.kind} stay=${rpSt?.stayDuration} uiSelect=${rpSelect}\n`);
          expect(rpSt?.screen === 'locked' && !(await getSession(rp, ['userKeyB64'])).userKeyB64, `Vault was not shut after restart! screen=${rpSt?.screen}`);
          if (BROWSER === 'firefox') {
            expect(rpSt?.lockReason?.kind === 'timeout', `Firefox lost timeout lockReason after free+open+restart: ${JSON.stringify(rpSt?.lockReason)}`);
          }
          expect(rpSt?.stayDuration === '7d' && rpSelect === '7d', `Restart did not show saved choice 7d: state=${rpSt?.stayDuration} ui=${rpSelect}`);

          await rp.fill('#mp', s1Acct.password);
          await rp.click('#uf button[type=submit]');
          const reopened = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 20000, 150);
          expect(reopened, `Vault did not reopen after free+open+restart; body="${(await bodyText(rp)).slice(0, 200)}"`);
          const openSt = (await getState(rp))?.state;
          expect(openSt?.stayDuration === '7d', `Opened vault did not use saved choice 7d: got ${openSt?.stayDuration}`);
          return `In-force 4h + couldn't-save shown + alarm locked (timeout); after free+open+restart shut, lockReason=${rpSt?.lockReason?.kind}, saved=7d matched UI & unlock`;
        });
      }, 180000);

      await check('s1f-full-disk-signout-free-open-restart', 'Full disk: sign-out / unfinished sign-out, free space, popup opened once, restart -> stays signed out, nothing old back', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, VW_URL, s1Acct, '4h');
          await fillUntilBrowserRefuses(popup);
          topUpSmallDisk();

          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('[data-act=signOut]', 10000);
          await popup.click('[data-act=signOut]');
          await sleep(1000);
          expect(!(await getSession(popup, ['userKeyB64'])).userKeyB64, 'Session key remained after full-disk sign-out');
          const beforeText = await bodyText(popup);
          const unfinished = beforeText.includes('Sign out again');
          process.stdout.write(`[INFO] s1f afterFullDiskSignOut: unfinished=${unfinished}\n`);

          freeSmallDisk();
          const once = await session.openFreshPopup();
          const onceState = (await getState(once))?.state;
          const onceText = await bodyText(once);
          process.stdout.write(`[INFO] s1f afterFreeOpenOnce: screen=${onceState?.screen} hasSignOutAgain=${onceText.includes('Sign out again')}\n`);
          if (onceText.includes('Sign out again')) {
            await once.click('[data-act=switchAccount]');
          }
          await once.waitForSelector('#sf', 10000);

          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#sf', 15000);
          const rpSt = (await getState(rp))?.state;
          const left = await rp.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(['account','syncCache','lockReason'])`);
          expect(rpSt?.screen === 'setup', `Expected setup after restart, got screen=${rpSt?.screen}`);
          expect(Object.keys(left || {}).length === 0, `Old account data came back after restart! keys=${JSON.stringify(Object.keys(left || {}))}`);
          expect(!(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Session key present after restart');
          return `unfinished=${unfinished}; free+open+restart stayed signed out (screen=setup, leftKeys=[])`;
        });
      }, 180000);
    }

    // -----------------------------------------------------------------------
    // Group: unlock-timing (Check 2)
    // -----------------------------------------------------------------------
    if (shouldRun('unlock-timing')) {
      const mkTimingAcct = (n) => createOneAccount(app, {
        email: `qa.s2.${n}.${tag}@example.test`,
        password: `QaS2-${n}-Master-Password-2026!`,
        items: basicItems(`S2${n}`),
      });
      const cases = [
        { id: 's2-fast', name: 'fast', cfg: {} },
        { id: 's2-down', name: 'down', cfg: { offline: true } },
        { id: 's2-silent', name: 'silent', cfg: { hangRefresh: true }, maxVisibleMs: 4500 },
        { id: 's2-delay-1s', name: '1s', cfg: { delayRefreshMs: 1000 }, expectNoOffline: true },
        { id: 's2-delay-5s', name: '5s', cfg: { delayRefreshMs: 5000 } },
        { id: 's2-delay-14s', name: '14s', cfg: { delayRefreshMs: 14000 } },
        { id: 's2-500', name: '500', cfg: { failRefresh500: true }, expectNotOffline: true },
      ];
      for (const tc of cases) {
        const acct = await mkTimingAcct(tc.name);
        await check(tc.id, `Unlock timing (${tc.name}): measure time to visible list`, async () => {
          return await withFreshBrowser(async ({ popup }) => {
            await connectViaUi(popup, proxy.url, acct, '4h');
            await lockViaUi(popup);
            proxy.setConfig(tc.cfg);
            const res = await unlockAndMeasure(popup, acct.password, { expectRows: 2, waitMs: 30000 });
            expect(res.ok, `Unlock did not show visible list for ${tc.name}; bg=${res.bgOpenMs} ui=${res.uiListMs}`);
            if (tc.maxVisibleMs) {
              expect(res.uiListMs <= tc.maxVisibleMs, `Visible wait ${res.uiListMs}ms exceeded ${tc.maxVisibleMs}ms for ${tc.name} (${TEST_LABEL})`);
            }
            if (tc.expectNoOffline) {
              expect(!res.state?.serverNote, `Expected no serverNote at 1s, got ${JSON.stringify(res.state?.serverNote)}`);
            }
            if (tc.expectNotOffline) {
              expect(res.state?.serverNote?.kind !== 'offline', `Expected non-offline note for 500, got ${JSON.stringify(res.state?.serverNote)}`);
            }
            return `bgOpenMs=${res.bgOpenMs}ms; uiListMs=${res.uiListMs}ms; keySetMs=${res.keySetMs}ms; note=${res.state?.serverNote?.kind || 'none'}`;
          }, { useSmallDisk: false });
        });
      }
    }

    // -----------------------------------------------------------------------
    // Group: late-answer (Check 3)
    // -----------------------------------------------------------------------
    if (shouldRun('late-answer')) {
      const s3aAcct = await createOneAccount(app, {
        email: `qa.s3a.${tag}@example.test`,
        password: 'QaS3a-Master-Password-2026!',
        items: basicItems('S3a'),
      });
      const s3bAcct = await createOneAccount(app, {
        email: `qa.s3b.${tag}@example.test`,
        password: 'QaS3b-Master-Password-2026!',
        items: basicItems('S3b'),
      });

      await check('s3a-late-good-answer', 'Late good answer with popup open updates list and clears offline note', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s3aAcct, '4h');
          await lockViaUi(popup);
          // Add a 3rd item on Vaultwarden while client is locked
          await postCipher(app, s3aAcct.accessToken, s3aAcct.userKey, {
            name: 'S3a Fresh Late Item',
            username: 's3a.late@example.test',
            password: 'Pw-S3a-Late!',
            uri: 'https://s3a-late.example.test',
          }, false);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s3aAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, `Vault did not open during held refresh`);
          const initialNote = res.state?.serverNote?.kind;
          const updated = await waitUntil(async () => {
            const st = (await getState(popup))?.state;
            const domRows = await popup.eval(`document.querySelectorAll('#list .row').length`);
            return st?.items?.length === 3 && domRows === 3 && !st?.serverNote;
          }, 12000, 150);
          const finalSt = (await getState(popup))?.state;
          const finalRows = await popup.eval(`document.querySelectorAll('#list .row').length`);
          expect(updated, `Popup did not update list & clear note on late good answer: bgItems=${finalSt?.items?.length} domRows=${finalRows} note=${JSON.stringify(finalSt?.serverNote)}`);
          await shot(popup, 's3a-late-good-updated');
          return `Opened in ${res.uiListMs}ms (initialNote=${initialNote}); updated to 3 rows & cleared note cleanly`;
        }, { useSmallDisk: false });
      });

      await check('s3b-late-ended-answer', 'Late ended answer with popup open locks within ~1s, no items shown, no contradicting note', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s3bAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s3bAcct.email, 'deauth');
          const mark = proxy.mark();
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s3bAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open while refresh was held');

          // Watch exact moment refresh finishes and popup locks
          const lockAtStart = Date.now();
          const locked = await waitUntil(async () => {
            return await popup.eval(`Boolean(document.querySelector('#uf')) && document.querySelectorAll('#list .row').length === 0`);
          }, 12000, 100);
          const lockedElapsed = Date.now() - lockAtStart;
          const reason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          const text = await bodyText(popup);
          const st = (await getState(popup))?.state;
          await shot(popup, 's3b-late-ended-locked');
          expect(locked, `Popup did not lock after late ended refresh; screen=${st?.screen} rows=${await popup.eval(`document.querySelectorAll('#list .row').length`)}`);
          expect(reason.includes(SESSION_ENDED_TEXT), `Wrong lock reason: "${reason}"`);
          const hasContradicting = text.includes(SERVER_UNREACHABLE) || Boolean(st?.offline);
          expect(!hasContradicting, `Contradicting offline note shown after late ended lock! offline=${st?.offline} text="${text.slice(0, 240)}"`);
          return `Opened in ${res.uiListMs}ms; locked ${lockedElapsed}ms later; reason="${reason}"; 0 items; no contradicting note (reqs=${proxy.requestsSince(mark).length})`;
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: late-races (Check 4)
    // -----------------------------------------------------------------------
    if (shouldRun('late-races')) {
      const mkRaceAcct = (n) => createOneAccount(app, {
        email: `qa.s4.${n}.${tag}@example.test`,
        password: `QaS4-${n}-Master-Password-2026!`,
        items: basicItems(`S4${n}`),
      });
      const [aLock, aSignOut, aReset, aSignIn, aSecond, aTimeout] = await Promise.all([
        mkRaceAcct('lock'),
        mkRaceAcct('signout'),
        mkRaceAcct('reset'),
        mkRaceAcct('signin'),
        mkRaceAcct('second'),
        mkRaceAcct('timeout'),
      ]);

      await check('s4a-late-race-lock', 'Lock during late wait: late good answer must not reopen vault', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, aLock, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, aLock.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          await lockViaUi(popup);
          await sleep(4000);
          const st = (await getState(popup))?.state;
          const sess = await getSession(popup, ['userKeyB64']);
          expect(st?.screen === 'locked' && !sess.userKeyB64, `Late good answer reopened vault! screen=${st?.screen} key=${Boolean(sess.userKeyB64)}`);
          return 'Stayed locked with no session key after late good answer arrived';
        }, { useSmallDisk: false });
      });

      await check('s4b-late-race-signout', 'Sign out during late wait: late answer must not restore data', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, aSignOut, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, aSignOut.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('[data-act=signOut]', 10000);
          await popup.click('[data-act=signOut]');
          await popup.waitForSelector('#sf', 10000);
          await sleep(4000);
          const loc = await getLocal(popup, ['account', 'syncCache']);
          const sess = await getSession(popup, ['userKeyB64']);
          expect(!loc.account && !loc.syncCache && !sess.userKeyB64, `Late answer restored data after sign-out! local=${JSON.stringify(Object.keys(loc))} key=${Boolean(sess.userKeyB64)}`);
          return 'Stayed signed out with empty storage after late answer arrived';
        }, { useSmallDisk: false });
      });

      await check('s4c-late-race-reset', 'Reset during late wait: late answer must not restore data, server untouched', async () => {
        const beforeIds = await getServerCipherIds(aReset);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, aReset, '4h');
          await lockViaUi(tabA);
          const tabB = await openUnreadableTab(session, tabA);
          await tabB.click('[data-act=retryInit]');
          await tabB.waitForSelector('[data-act=armReset]', 10000);
          await tabB.click('[data-act=armReset]');
          await tabB.waitForSelector('[data-act=confirmReset]', 5000);

          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(tabA, aReset.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          await tabB.click('[data-act=confirmReset]');
          await tabB.waitForSelector('#sf', 10000);
          await sleep(4000);
          const loc = await getLocal(tabB, ['account', 'syncCache']);
          const sess = await getSession(tabB, ['userKeyB64']);
          expect(!loc.account && !loc.syncCache && !sess.userKeyB64, `Late answer restored data after Reset! local=${JSON.stringify(Object.keys(loc))} key=${Boolean(sess.userKeyB64)}`);
          const afterIds = await getServerCipherIds(aReset);
          expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), 'Server vault changed');
          return `Stayed empty after Reset during late wait; server untouched (${afterIds.length} items)`;
        }, { useSmallDisk: false });
      });

      await check('s4d-late-race-signin-again', 'Sign out & sign in again during late wait: old ended answer must not touch new session', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, aSignIn, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, aSignIn.email, 'deauth');
          proxy.setConfig({ delayRefreshMs: 6000 });
          const res = await unlockAndMeasure(popup, aSignIn.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('[data-act=signOut]', 10000);
          await popup.click('[data-act=signOut]');
          await popup.waitForSelector('#sf', 10000);
          proxy.reset();
          await connectViaUi(popup, proxy.url, aSignIn, '4h');
          await sleep(4500);
          const st = (await getState(popup))?.state;
          expect(st?.screen === 'unlocked', `Old late ended answer disturbed new session! screen=${st?.screen} reason=${JSON.stringify(st?.lockReason)}`);
          return 'New session stayed unlocked and untouched after old late ended answer arrived';
        }, { useSmallDisk: false });
      });

      await check('s4e-late-race-second-tab', 'Second tab open during late ended answer: both tabs lock cleanly', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, aSecond, '4h');
          await lockViaUi(tabA);
          await adminUser(VW_URL, aSecond.email, 'deauth');
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(tabA, aSecond.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Tab A did not open during held refresh');
          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#list', 10000);
          const bothLocked = await waitUntil(async () => {
            const aLock = await tabA.eval(`Boolean(document.querySelector('#uf'))`);
            const bLock = await tabB.eval(`Boolean(document.querySelector('#uf'))`);
            return aLock && bLock;
          }, 12000, 150);
          expect(bothLocked, `Expected both tabs to lock on late ended answer`);
          return 'Both tabs locked cleanly on late ended answer';
        }, { useSmallDisk: false });
      });

      await check('s4f-late-race-timeout', 'Auto-lock time runs out during late wait: stays locked with ran-out reason', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, aTimeout, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 6000 });
          const res = await unlockAndMeasure(popup, aTimeout.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          await popup.eval(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            await api.storage.session.set({ lockAt: Date.now() + 700 });
            await api.alarms.create('notchkey-autolock', { when: Date.now() + 700 });
          })()`);
          const locked = await waitUntil(async () => (await getState(popup))?.state?.screen === 'locked', 10000, 150);
          expect(locked, 'Auto-lock did not fire before late answer arrived');
          await sleep(4500);
          const st = (await getState(popup))?.state;
          expect(st?.screen === 'locked', `Late good answer reopened vault after timeout! screen=${st?.screen}`);
          expect(st?.lockReason?.kind === 'timeout', `Expected timeout lockReason, got ${JSON.stringify(st?.lockReason)}`);
          return 'Stayed locked with timeout reason after late good answer arrived';
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: disabled-vw (Check 5)
    // -----------------------------------------------------------------------
    if (shouldRun('disabled-vw')) {
      const s5aAcct = await createOneAccount(app, {
        email: `qa.s5a.${tag}@example.test`,
        password: 'QaS5a-Master-Password-2026!',
        items: basicItems('S5a'),
      });
      const s5bAcct = await createOneAccount(app, {
        email: `qa.s5b.${tag}@example.test`,
        password: 'QaS5b-Master-Password-2026!',
        items: basicItems('S5b'),
      });
      const s5cAcct = await createOneAccount(app, {
        email: `qa.s5c.${tag}@example.test`,
        password: 'QaS5c-Master-Password-2026!',
        items: basicItems('S5c'),
      });
      const s5dAcct = await createOneAccount(app, {
        email: `qa.s5d.${tag}@example.test`,
        password: 'QaS5d-Master-Password-2026!',
        items: basicItems('S5d'),
      });
      const s5eAcct = await createOneAccount(app, {
        email: `qa.s5e.${tag}@example.test`,
        password: 'QaS5e-Master-Password-2026!',
        items: basicItems('S5e'),
      });
      const s5e2Acct = await createOneAccount(app, {
        email: `qa.s5e2.${tag}@example.test`,
        password: 'QaS5e2-Master-Password-2026!',
        items: basicItems('S5e2'),
      });
      const s5e3Acct = await createOneAccount(app, {
        email: `qa.s5e3.${tag}@example.test`,
        password: 'QaS5e3-Master-Password-2026!',
        items: basicItems('S5e3'),
      });
      const s5e4Acct = await createOneAccount(app, {
        email: `qa.s5e4.${tag}@example.test`,
        password: 'QaS5e4-Master-Password-2026!',
        items: basicItems('S5e4'),
      });
      const s5fAcct = await createOneAccount(app, {
        email: `qa.s5f.${tag}@example.test`,
        password: 'QaS5f-Master-Password-2026!',
        items: basicItems('S5f'),
      });
      const s5gAcct = await createOneAccount(app, {
        email: `qa.s5g.${tag}@example.test`,
        password: 'QaS5g-Master-Password-2026!',
        items: basicItems('S5g'),
      });

      // Waits for the unlock submit to genuinely start and settle (never returns early on stale plate text).
      const submitUnlockAndWait = async (page, password, { viaProxy = false, timeoutMs = 20000 } = {}) => {
        await page.wait(
          `Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`,
          10000,
        );
        const beforeReqs = proxy.requests.length;
        await page.fill('#mp', password);
        await page.eval(`(() => {
          window.__qaUnlockSawBusy = false;
          window.__qaUnlockPrevObs?.disconnect?.();
          const obs = new MutationObserver(() => {
            const btn = document.querySelector('#uf button[type=submit]');
            if (!btn || btn.disabled || (btn.textContent || '').includes('Unlocking')) {
              window.__qaUnlockSawBusy = true;
            }
          });
          obs.observe(document.body, { childList: true, subtree: true, attributes: true });
          window.__qaUnlockPrevObs = obs;
        })()`);
        await page.click('#uf button[type=submit]');
        const started = await waitUntil(async () => {
          if (viaProxy && proxy.requests.length > beforeReqs) return true;
          return await page.eval(`Boolean(window.__qaUnlockSawBusy || !document.querySelector('#uf'))`);
        }, 8000, 40);
        await page.eval(`(() => { window.__qaUnlockPrevObs?.disconnect?.(); })()`);
        expect(started, 'Unlock submit did not start');
        const settled = await waitUntil(async () => {
          return await page.eval(`(() => {
            const uf = document.querySelector('#uf');
            if (!uf) return true;
            const btn = uf.querySelector('button[type=submit]');
            return Boolean(btn && !btn.disabled && !(btn.textContent || '').includes('Unlocking'));
          })()`);
        }, timeoutMs, 80);
        expect(settled, `Unlock submit did not settle within ${timeoutMs}ms`);
      };

      const manualLockFromSecondTab = async (tabB) => {
        const bHasLock = await tabB.eval(`Boolean(document.querySelector('.foot [data-act=lock]'))`);
        if (bHasLock) {
          await tabB.click('.foot [data-act=lock]');
        } else {
          await tabB.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'lock' })`);
        }
        return bHasLock;
      };

      const triggerAutoLockTimeout = async (page) => {
        await page.eval(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          await api.storage.session.set({ lockAt: Date.now() - 1000 });
          await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
        })()`);
        const locked = await waitUntil(async () => (await getState(page))?.state?.screen === 'locked', 10000, 120);
        expect(locked, 'Auto-lock timeout did not lock the vault');
      };

      const verifyChromeClearAfterRestart = async (session, rp, acct, label) => {
        proxy.reset();
        const diag = async (tag) => {
          const d = await rp.eval(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            const loc = await api.storage.local.get(['lockReason', 'epoch']).catch((e) => ({ err: String(e) }));
            const sess = await api.storage.session.get(['unsaved', 'serverNote']).catch((e) => ({ err: String(e) }));
            const probe = await api.storage.local.set({ __qaProbe: Date.now() }).then(() => 'ok', (e) => String(e));
            await api.storage.local.remove('__qaProbe').catch(() => {});
            return { loc, sess, probe };
          })()`);
          process.stdout.write(`[INFO] ${label} ${tag}: ${JSON.stringify(d)}\n`);
        };
        await diag('beforeOnline');
        await submitUnlockAndWait(rp, acct.password, { viaProxy: true });
        const opened = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 20000, 150);
        expect(opened, `${label}: Chrome online unlock after restart did not open`);
        await diag('afterOnline');
        await lockViaUi(rp);
        await diag('afterLock1');
        const manualSt = (await getState(rp))?.state;
        expect(manualSt?.lockReason?.kind === 'manual', `${label}: expected manual after recovery Lock, got ${JSON.stringify(manualSt?.lockReason)}`);
        proxy.setConfig({ offline: true });
        await submitUnlockAndWait(rp, acct.password, { viaProxy: true });
        const off1 = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 15000, 150);
        expect(off1, `${label}: Chrome did not open offline after recovery manual Lock`);
        await lockViaUi(rp);
        await session.restart();
        const rp2 = await session.openFreshPopup();
        await rp2.waitForSelector('#uf', 15000);
        const st2 = (await getState(rp2))?.state;
        expect(st2?.lockReason?.kind === 'manual', `${label}: expected manual after 2nd restart, got ${JSON.stringify(st2?.lockReason)}`);
        await submitUnlockAndWait(rp2, acct.password, { viaProxy: true });
        const off2 = await waitUntil(async () => (await getState(rp2))?.state?.screen === 'unlocked', 15000, 150);
        expect(off2, `${label}: Chrome did not open offline after 2nd restart`);
      };

      const setupReenabledFullDiskUnlock = async (popup, acct) => {
        await connectViaUi(popup, proxy.url, acct, '4h');
        await lockViaUi(popup);
        await adminUser(VW_URL, acct.email, 'disable');
        await submitUnlockAndWait(popup, acct.password, { viaProxy: true });
        const disSt = (await getState(popup))?.state;
        const disText = await bodyText(popup);
        expect(disSt?.lockReason?.kind === 'disabled' && disText.includes(DISABLED_TEXT), `Did not hit disabled state first; kind=${disSt?.lockReason?.kind}`);

        await adminUser(VW_URL, acct.email, 'enable');
        await fillUntilBrowserRefuses(popup);
        topUpSmallDisk();
        await submitUnlockAndWait(popup, acct.password, { viaProxy: true });
        const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 20000, 150);
        expect(opened, `Re-enabled account did not open on full disk; body="${(await bodyText(popup)).slice(0, 220)}"`);
      };

      const verifyDisabledStaysShutAndReenable = async (session, popup, acct, label) => {
        // Offline stays shut (key never set; "Can't check that password while offline" under disabled reason is fine)
        proxy.setConfig({ offline: true });
        await submitUnlockAndWait(popup, acct.password, { viaProxy: true });
        const offText = await bodyText(popup);
        const offSt = (await getState(popup))?.state;
        expect(
          offSt?.screen === 'locked' && offSt?.lockReason?.kind === 'disabled' && offText.includes(DISABLED_TEXT),
          `${label}: expected disabled message & state offline; kind=${offSt?.lockReason?.kind} body="${offText.slice(0, 200)}"`,
        );
        expect(!(await getSession(popup, ['userKeyB64'])).userKeyB64, `${label}: key leaked offline`);
        process.stdout.write(`[INFO] ${label} offlineMsg="${offText.slice(0, 200)}"\n`);

        // After restart stays shut (online against real disabled Vaultwarden)
        proxy.reset();
        await session.restart();
        const rp = await session.openFreshPopup();
        await rp.waitForSelector('#uf', 15000);
        await submitUnlockAndWait(rp, acct.password, { viaProxy: true });
        const restartText = await bodyText(rp);
        const restartSt = (await getState(rp))?.state;
        expect(
          restartSt?.screen === 'locked' && restartSt?.lockReason?.kind === 'disabled' && restartText.includes(DISABLED_TEXT),
          `${label}: did not stay shut after restart; kind=${restartSt?.lockReason?.kind} body="${restartText.slice(0, 200)}"`,
        );
        expect(!(await getSession(rp, ['userKeyB64'])).userKeyB64, `${label}: key leaked after restart`);

        const restartReason = await rp.eval(`document.getElementById('lock-reason')?.textContent || ''`);
        process.stdout.write(`[INFO] ${label} afterRestartPlateReason="${restartReason}"\n`);

        // Re-enable opens cleanly (previous submit already settled)
        await adminUser(VW_URL, acct.email, 'enable');
        await submitUnlockAndWait(rp, acct.password, { viaProxy: true });
        const reopened = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 20000, 150);
        expect(reopened, `${label}: did not open after re-enable; body="${(await bodyText(rp)).slice(0, 200)}"`);
      };

      await check('s5a-disabled-fast', 'Real Vaultwarden disabled (fast): stays shut offline & after restart; re-enable opens', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, s5aAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s5aAcct.email, 'disable');
          await submitUnlockAndWait(popup, s5aAcct.password, { viaProxy: true });
          const st = (await getState(popup))?.state;
          const text = await bodyText(popup);
          expect(st?.lockReason?.kind === 'disabled' && text.includes(DISABLED_TEXT), `Expected disabled text fast; kind=${st?.lockReason?.kind} body="${text.slice(0, 200)}"`);
          expect(!(await getSession(popup, ['userKeyB64'])).userKeyB64, 'Key set on disabled account');
          await verifyDisabledStaysShutAndReenable(session, popup, s5aAcct, 's5a');
          return 'Disabled fast stayed shut offline & after restart; re-enable opened cleanly';
        }, { useSmallDisk: false });
      });

      await check('s5b-disabled-held-past-3s', 'Real Vaultwarden disabled (held 5s): bare invalid_grant locks as session_ended, password sign-in reveals disabled', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, s5bAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s5bAcct.email, 'disable');
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s5bAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Expected cached vault to open at ~3s while refresh was held');

          const locked = await waitUntil(async () => (await getState(popup))?.state?.screen === 'locked', 12000, 150);
          expect(locked, 'Vault did not lock after held disabled refresh answered');
          const firstSt = (await getState(popup))?.state;
          const firstReason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          process.stdout.write(`[INFO] s5b firstReason="${firstReason}" kind=${firstSt?.lockReason?.kind}\n`);
          expect(firstSt?.lockReason?.kind === 'session_ended', `Expected session_ended from bare invalid_grant refresh, got ${JSON.stringify(firstSt?.lockReason)}`);

          // Next unlock triggers fresh password sign-in which returns real disabled message
          proxy.reset();
          await submitUnlockAndWait(popup, s5bAcct.password, { viaProxy: true });
          const disSt = (await getState(popup))?.state;
          const disText = await bodyText(popup);
          expect(disSt?.lockReason?.kind === 'disabled' && disText.includes(DISABLED_TEXT), `Expected disabled message after password sign-in; kind=${disSt?.lockReason?.kind} body="${disText.slice(0, 220)}"`);
          expect(!(await getSession(popup, ['userKeyB64'])).userKeyB64, 'Key set on disabled account');
          await verifyDisabledStaysShutAndReenable(session, popup, s5bAcct, 's5b');
          return `Held open ${res.uiListMs}ms -> session_ended ("${firstReason}") -> disabled stayed shut offline & restart -> re-enable opened`;
        }, { useSmallDisk: false });
      }, 180000);

      // (a) Normal disk, two popups: real sync returns bare invalid_grant (session_ended); password sign-in marks disabled; survives 2nd-tab Lock, offline, timeout, restart
      await check('s5c-disabled-survives-lock-timeout-restart', 'Normal disk, two popups: disabled survives manual Lock in 2nd tab, offline retry, timeout, and restart', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, s5cAcct, '4h');
          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#list', 10000);
          await adminUser(VW_URL, s5cAcct.email, 'disable');

          // Real Vaultwarden sync refresh returns bare invalid_grant -> session_ended (disabled is only known after password sign-in)
          await tabA.click('.foot [data-act=sync]');
          const aLocked = await waitUntil(async () => (await getState(tabA))?.state?.screen === 'locked', 15000, 150);
          expect(aLocked, 'Tab A did not lock on disabled account sync');
          const syncSt = (await getState(tabA))?.state;
          process.stdout.write(`[INFO] s5c afterSyncKind=${syncSt?.lockReason?.kind}\n`);
          expect(syncSt?.lockReason?.kind === 'session_ended', `Expected session_ended after real disabled refresh, got ${JSON.stringify(syncSt?.lockReason)}`);

          // Password sign-in reveals real disabled reason
          await submitUnlockAndWait(tabA, s5cAcct.password, { viaProxy: true });
          const st1 = (await getState(tabA))?.state;
          expect(st1?.lockReason?.kind === 'disabled' && (await bodyText(tabA)).includes(DISABLED_TEXT), `Expected disabled lockReason after password sign-in, got ${JSON.stringify(st1?.lockReason)}`);
          expect(!(await getSession(tabA, ['userKeyB64'])).userKeyB64, 'Session key set on disabled account');

          // Manual Lock from second tab must not overwrite disabled reason
          const bHadLock = await manualLockFromSecondTab(tabB);
          await sleep(300);
          const stAfterLock = (await getState(tabA))?.state;
          expect(stAfterLock?.lockReason?.kind === 'disabled', `Manual Lock in 2nd tab overwrote disabled reason! got ${JSON.stringify(stAfterLock?.lockReason)}`);

          // Server unreachable: vault must stay shut ("Can't check that password while offline" under disabled reason is fine)
          proxy.setConfig({ offline: true });
          const pA = await session.openFreshPopup();
          await pA.waitForSelector('#uf', 10000);
          await submitUnlockAndWait(pA, s5cAcct.password, { viaProxy: true });
          const offSt = (await getState(pA))?.state;
          const offText = await bodyText(pA);
          expect(offSt?.screen === 'locked' && offSt?.lockReason?.kind === 'disabled' && offText.includes(DISABLED_TEXT), `Offline retry opened or lost disabled reason! kind=${offSt?.lockReason?.kind}`);
          expect(!(await getSession(pA, ['userKeyB64'])).userKeyB64, 'Session key set while disabled offline');

          // Timeout lock attempt must not overwrite disabled reason
          await triggerAutoLockTimeout(pA);
          const afterTimeout = (await getState(pA))?.state;
          expect(afterTimeout?.lockReason?.kind === 'disabled', `Timeout overwrote disabled reason! got ${JSON.stringify(afterTimeout?.lockReason)}`);

          // Restart stays shut as disabled (including online password retry)
          proxy.reset();
          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          const restartSt = (await getState(rp))?.state;
          expect(restartSt?.lockReason?.kind === 'disabled', `Restart lost disabled reason! got ${JSON.stringify(restartSt?.lockReason)}`);
          await submitUnlockAndWait(rp, s5cAcct.password, { viaProxy: true });
          const retrySt = (await getState(rp))?.state;
          expect(retrySt?.screen === 'locked' && retrySt?.lockReason?.kind === 'disabled', `Online retry opened or lost disabled reason after restart! kind=${retrySt?.lockReason?.kind}`);
          expect(!(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Session key set on disabled account after restart');
          return `Real sync=session_ended; password sign-in=disabled survived 2nd-tab Lock (bHadLock=${bHadLock}), offline retry, timeout, and restart`;
        }, { useSmallDisk: false });
      }, 180000);

      // (a2) Full disk, two popups: really disabled account must stay shut
      await check('s5g-disabled-two-tabs-full-disk', 'Full disk, two popups: really disabled account stays shut after 2nd-tab Lock, offline retry, timeout, and restart', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, s5gAcct, '4h');
          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#list', 10000);
          await adminUser(VW_URL, s5gAcct.email, 'disable');
          await fillUntilBrowserRefuses(tabA);
          topUpSmallDisk();

          await lockViaUi(tabA);
          await submitUnlockAndWait(tabA, s5gAcct.password, { viaProxy: true });
          const disSt = (await getState(tabA))?.state;
          expect(disSt?.screen === 'locked' && disSt?.lockReason?.kind === 'disabled' && (await bodyText(tabA)).includes(DISABLED_TEXT), `Expected disabled state on full disk, got ${JSON.stringify(disSt?.lockReason)}`);
          expect(!(await getSession(tabA, ['userKeyB64'])).userKeyB64, 'Key leaked on disabled full-disk sign-in');

          const bHadLock = await manualLockFromSecondTab(tabB);
          await sleep(300);
          const afterLockSt = (await getState(tabA))?.state;
          expect(afterLockSt?.lockReason?.kind === 'disabled', `2nd-tab Lock overwrote disabled on full disk! got ${JSON.stringify(afterLockSt?.lockReason)}`);

          proxy.setConfig({ offline: true });
          await submitUnlockAndWait(tabA, s5gAcct.password, { viaProxy: true });
          const offSt = (await getState(tabA))?.state;
          expect(offSt?.screen === 'locked' && offSt?.lockReason?.kind === 'disabled', `Offline retry opened or lost disabled on full disk! kind=${offSt?.lockReason?.kind}`);
          expect(!(await getSession(tabA, ['userKeyB64'])).userKeyB64, 'Key leaked offline while disabled on full disk');

          await triggerAutoLockTimeout(tabA);
          const afterTimeout = (await getState(tabA))?.state;
          expect(afterTimeout?.lockReason?.kind === 'disabled', `Timeout overwrote disabled on full disk! got ${JSON.stringify(afterTimeout?.lockReason)}`);

          proxy.reset();
          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
          const isRecovery = await rp.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
          const restartText = await bodyText(rp);
          const hasList = await rp.eval(`Boolean(document.querySelector('#list') || document.querySelectorAll('.row').length)`);
          expect(!hasList, 'Items leaked on screen after still-full restart of disabled account');
          expect(!restartText.includes('S5g One') && !restartText.includes(s5gAcct.password), 'Item or password secret leaked on screen after still-full restart');
          expect(!(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Key leaked after still-full restart of disabled account');

          let checkPage = rp;
          if (BROWSER === 'firefox') {
            process.stdout.write(`[INFO] s5g ff restartWhileFull: isRecovery=${isRecovery}\n`);
            expect(isRecovery && restartText.includes('can’t read its saved data'), `Expected Firefox recovery screen on 0-byte restart; isRecovery=${isRecovery} text="${restartText.slice(0, 180)}"`);
            freeSmallDisk();
            await session.restart();
            checkPage = await session.openFreshPopup();
            await checkPage.waitForSelector('#uf', 15000);
          } else {
            expect(!isRecovery, 'Chrome unexpectedly showed recovery screen instead of #uf');
            const restartPlate = await rp.eval(`document.getElementById('lock-reason')?.textContent || ''`);
            process.stdout.write(`[INFO] s5g chrome restartWhileFull plate="${restartPlate}"\n`);
          }
          await submitUnlockAndWait(checkPage, s5gAcct.password, { viaProxy: true });
          const retrySt = (await getState(checkPage))?.state;
          expect(retrySt?.screen === 'locked' && retrySt?.lockReason?.kind === 'disabled', `Really disabled account opened or lost disabled after restart! kind=${retrySt?.lockReason?.kind}`);
          expect(!(await getSession(checkPage, ['userKeyB64'])).userKeyB64, 'Key leaked on disabled account after restart');
          return `Full-disk disabled stayed shut across 2nd-tab Lock (bHadLock=${bHadLock}), offline retry, timeout, still-full restart (recovery=${isRecovery}), and online retry after restart`;
        });
      }, 180000);

      // (b1) Normal disk: disabled -> re-enable -> opens -> manual Lock -> manual reason -> opens offline
      await check('s5d-disabled-reenable-manual-offline', 'Normal disk: disabled then re-enabled opens, manual Lock shows manual reason, opens offline again', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s5dAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s5dAcct.email, 'disable');
          await submitUnlockAndWait(popup, s5dAcct.password, { viaProxy: true });
          expect((await bodyText(popup)).includes(DISABLED_TEXT), 'Did not hit disabled state first');

          await adminUser(VW_URL, s5dAcct.email, 'enable');
          await submitUnlockAndWait(popup, s5dAcct.password, { viaProxy: true });
          const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 20000, 150);
          expect(opened, 'Re-enabled account did not open');

          await lockViaUi(popup);
          const stLocked = (await getState(popup))?.state;
          const reason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          expect(stLocked?.lockReason?.kind === 'manual', `Expected manual reason after re-enable + Lock, got ${JSON.stringify(stLocked?.lockReason)} ("${reason}")`);

          proxy.setConfig({ offline: true });
          await submitUnlockAndWait(popup, s5dAcct.password, { viaProxy: true });
          const offOpen = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 150);
          expect(offOpen, `Re-enabled working account did not open offline! body="${(await bodyText(popup)).slice(0, 200)}"`);
          return `Manual reason ("${reason}") restored and opened offline cleanly`;
        }, { useSmallDisk: false });
      }, 180000);

      // (b2) Full disk: disabled -> re-enable -> full-disk unlock -> manual Lock -> free space -> open popup once -> restart -> manual & opens offline
      await check('s5e-disabled-reenable-full-disk', 'Full disk: disabled then re-enabled, manual Lock, free space, popup opened once, restart -> manual & opens offline', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await setupReenabledFullDiskUnlock(popup, s5eAcct);

          await lockViaUi(popup);
          const fullReason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          const fullSt = (await getState(popup))?.state;
          process.stdout.write(`[INFO] s5e afterFullDiskManualLock: kind=${fullSt?.lockReason?.kind} reason="${fullReason}"\n`);
          expect(fullSt?.lockReason?.kind === 'manual', `BUG: disabled came back after full-disk manual Lock! kind=${fullSt?.lockReason?.kind} reason="${fullReason}"`);

          freeSmallDisk();
          const once = await session.openFreshPopup();
          await once.waitForSelector('#uf', 15000);
          const onceSt = (await getState(once))?.state;
          process.stdout.write(`[INFO] s5e afterFreeOpenOnce: kind=${onceSt?.lockReason?.kind}\n`);
          expect(onceSt?.lockReason?.kind === 'manual', `Expected manual after free + open popup once, got ${JSON.stringify(onceSt?.lockReason)}`);

          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          const restartReason = await rp.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          const restartSt = (await getState(rp))?.state;
          process.stdout.write(`[INFO] s5e afterFreeOpenRestart: kind=${restartSt?.lockReason?.kind} reason="${restartReason}"\n`);
          expect(restartSt?.screen === 'locked' && !(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Vault was not shut after restart');
          if (BROWSER === 'firefox') {
            expect(restartSt?.lockReason?.kind === 'manual', `BUG: disabled persisted on Firefox after free + open once + restart! kind=${restartSt?.lockReason?.kind} reason="${restartReason}"`);
            proxy.setConfig({ offline: true });
            await submitUnlockAndWait(rp, s5eAcct.password, { viaProxy: true });
            const offOpen = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 15000, 150);
            expect(offOpen, `Firefox did not open offline after free + open once + restart!`);
            return `Firefox manual->manual->manual; opened offline`;
          }
          await verifyChromeClearAfterRestart(session, rp, s5eAcct, 's5e');
          return `Chrome manual->manual->restart(${restartSt?.lockReason?.kind})->online unlock->manual->offline ok->2nd restart manual+offline ok`;
        });
      }, 180000);

      // (b3) Full disk: timeout instead of manual lock
      await check('s5e2-disabled-reenable-full-disk-timeout', 'Full disk: disabled then re-enabled, timeout Lock, free space, popup opened once, restart -> timeout & opens offline', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await setupReenabledFullDiskUnlock(popup, s5e2Acct);

          await triggerAutoLockTimeout(popup);
          const fullReason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          const fullSt = (await getState(popup))?.state;
          process.stdout.write(`[INFO] s5e2 afterFullDiskTimeout: kind=${fullSt?.lockReason?.kind} reason="${fullReason}"\n`);
          expect(fullSt?.lockReason?.kind === 'timeout', `BUG: expected timeout after full-disk timeout, got kind=${fullSt?.lockReason?.kind} reason="${fullReason}"`);

          freeSmallDisk();
          const once = await session.openFreshPopup();
          await once.waitForSelector('#uf', 15000);
          const onceSt = (await getState(once))?.state;
          process.stdout.write(`[INFO] s5e2 afterFreeOpenOnce: kind=${onceSt?.lockReason?.kind}\n`);
          expect(onceSt?.lockReason?.kind === 'timeout', `Expected timeout after free + open popup once, got ${JSON.stringify(onceSt?.lockReason)}`);

          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          const restartReason = await rp.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          const restartSt = (await getState(rp))?.state;
          process.stdout.write(`[INFO] s5e2 afterFreeOpenRestart: kind=${restartSt?.lockReason?.kind} reason="${restartReason}"\n`);
          expect(restartSt?.screen === 'locked' && !(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Vault was not shut after restart');
          if (BROWSER === 'firefox') {
            expect(restartSt?.lockReason?.kind === 'timeout', `BUG: disabled persisted on Firefox after timeout + free + open once + restart! kind=${restartSt?.lockReason?.kind} reason="${restartReason}"`);
            proxy.setConfig({ offline: true });
            await submitUnlockAndWait(rp, s5e2Acct.password, { viaProxy: true });
            const offOpen = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 15000, 150);
            expect(offOpen, `Firefox did not open offline after timeout + free + open once + restart!`);
            return `Firefox timeout->timeout->timeout; opened offline`;
          }
          await verifyChromeClearAfterRestart(session, rp, s5e2Acct, 's5e2');
          return `Chrome timeout->timeout->restart(${restartSt?.lockReason?.kind})->online unlock->manual->offline ok->2nd restart manual+offline ok`;
        });
      }, 180000);

      // (b4) Accepted limit: browser closed while disk is STILL full may show old disabled message until one online unlock (record, do not fail)
      await check('s5e3-disabled-reenable-full-disk-restart-still-full', 'Full disk accepted limit: restart while still full records reason; one online unlock recovers', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await setupReenabledFullDiskUnlock(popup, s5e3Acct);

          await lockViaUi(popup);
          const fullSt = (await getState(popup))?.state;
          expect(fullSt?.lockReason?.kind === 'manual', `Expected manual lock while open on full disk, got ${JSON.stringify(fullSt?.lockReason)}`);

          // Restart while disk is STILL full (accepted limit: Chrome may revert to old disabled; Firefox shows recovery screen)
          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
          const isRecovery = await rp.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
          const stillFullText = await bodyText(rp);
          const hasList = await rp.eval(`Boolean(document.querySelector('#list') || document.querySelectorAll('.row').length)`);
          expect(!hasList, 'Items leaked on screen after still-full restart');
          expect(!stillFullText.includes('S5e3 One') && !stillFullText.includes(s5e3Acct.password), 'Item or password secret leaked on screen after still-full restart');
          expect(!(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Key leaked after still-full restart');

          let checkPage = rp;
          let stillFullKind = 'recovery';
          if (BROWSER === 'firefox') {
            process.stdout.write(`[INFO] s5e3 ff restartWhileStillFull: isRecovery=${isRecovery}\n`);
            expect(isRecovery && stillFullText.includes('can’t read its saved data'), `Expected Firefox recovery screen on 0-byte restart; isRecovery=${isRecovery}`);
            freeSmallDisk();
            await session.restart();
            checkPage = await session.openFreshPopup();
            await checkPage.waitForSelector('#uf', 15000);
            stillFullKind = (await getState(checkPage))?.state?.lockReason?.kind || 'none';
            process.stdout.write(`[INFO] s5e3 ff afterFreeRestart: kind=${stillFullKind}\n`);
          } else {
            expect(!isRecovery, 'Chrome unexpectedly showed recovery screen');
            const stillFullSt = (await getState(rp))?.state;
            stillFullKind = stillFullSt?.lockReason?.kind || 'none';
            const stillFullReason = await rp.eval(`document.getElementById('lock-reason')?.textContent || ''`);
            process.stdout.write(`[INFO] s5e3 chrome restartWhileStillFull (accepted limit): kind=${stillFullKind} reason="${stillFullReason}"\n`);
            freeSmallDisk();
          }

          await submitUnlockAndWait(checkPage, s5e3Acct.password, { viaProxy: true });
          const reopened = await waitUntil(async () => (await getState(checkPage))?.state?.screen === 'unlocked', 20000, 150);
          expect(reopened, `One online unlock after free space did not recover! body="${(await bodyText(checkPage)).slice(0, 200)}"`);
          await lockViaUi(checkPage);
          const recoveredSt = (await getState(checkPage))?.state;
          expect(recoveredSt?.lockReason?.kind === 'manual', `Expected manual after recovery unlock + Lock, got ${JSON.stringify(recoveredSt?.lockReason)}`);
          return `Still-full restart recovery=${isRecovery} kind=${stillFullKind}; online unlock recovered to manual`;
        });
      }, 180000);

      // (b5) Full disk: background stopped between unlock and lock
      await check('s5e4-disabled-reenable-full-disk-bg-stop', 'Full disk: disabled then re-enabled, background stopped between unlock and lock -> manual & opens offline after free+open+restart', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await setupReenabledFullDiskUnlock(popup, s5e4Acct);

          if (BROWSER === 'chrome') {
            await session.stopServiceWorker();
          } else {
            await sleep(4500);
          }

          const next = await session.openFreshPopup();
          const stAfterBgStop = (await getState(next))?.state;
          process.stdout.write(`[INFO] s5e4 afterBgStop: screen=${stAfterBgStop?.screen} kind=${stAfterBgStop?.lockReason?.kind}\n`);
          expect(stAfterBgStop?.screen === 'unlocked', `Expected vault to stay unlocked after bg stop, got screen=${stAfterBgStop?.screen}`);

          await lockViaUi(next);
          const fullSt = (await getState(next))?.state;
          const fullReason = await next.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          process.stdout.write(`[INFO] s5e4 afterBgStopManualLock: kind=${fullSt?.lockReason?.kind} reason="${fullReason}"\n`);
          expect(fullSt?.lockReason?.kind === 'manual', `BUG: disabled came back after bg stop + manual Lock! kind=${fullSt?.lockReason?.kind} reason="${fullReason}"`);

          freeSmallDisk();
          const once = await session.openFreshPopup();
          await once.waitForSelector('#uf', 15000);
          const onceSt = (await getState(once))?.state;
          expect(onceSt?.lockReason?.kind === 'manual', `Expected manual after bg stop + free + open once, got ${JSON.stringify(onceSt?.lockReason)}`);

          await session.restart();
          const rp = await session.openFreshPopup();
          await rp.waitForSelector('#uf', 15000);
          const restartSt = (await getState(rp))?.state;
          process.stdout.write(`[INFO] s5e4 afterFreeOpenRestart: kind=${restartSt?.lockReason?.kind}\n`);
          expect(restartSt?.screen === 'locked' && !(await getSession(rp, ['userKeyB64'])).userKeyB64, 'Vault was not shut after restart');
          if (BROWSER === 'firefox') {
            expect(restartSt?.lockReason?.kind === 'manual', `BUG: disabled persisted on Firefox after bg stop + free + open once + restart! kind=${restartSt?.lockReason?.kind}`);
            proxy.setConfig({ offline: true });
            await submitUnlockAndWait(rp, s5e4Acct.password, { viaProxy: true });
            const offOpen = await waitUntil(async () => (await getState(rp))?.state?.screen === 'unlocked', 15000, 150);
            expect(offOpen, `Firefox did not open offline after bg stop + free + open once + restart!`);
            return `Firefox bg-stop manual->manual->manual; opened offline`;
          }
          await verifyChromeClearAfterRestart(session, rp, s5e4Acct, 's5e4');
          return `Chrome bg-stop manual->manual->restart(${restartSt?.lockReason?.kind})->online unlock->manual->offline ok->2nd restart manual+offline ok`;
        }, { idleMs: 1500 });
      }, 180000);

      // (d) Refusal like "Password login is disabled for this account" must NOT be treated as disabled account
      await check('s5f-non-account-disabled-refusal', 'Refusal "Password login is disabled for this account" is NOT treated as disabled account', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s5fAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s5fAcct.email, 'deauth');
          proxy.setConfig({
            tokenRefusal: {
              status: 400,
              body: {
                error: 'invalid_grant',
                error_description: 'Password login is disabled for this account.',
              },
            },
          });
          await submitUnlockAndWait(popup, s5fAcct.password, { viaProxy: true });
          const st = (await getState(popup))?.state;
          const text = await bodyText(popup);
          expect(st?.lockReason?.kind !== 'disabled', `Misclassified password-login refusal as disabled account! reason=${JSON.stringify(st?.lockReason)}`);
          expect(!text.includes(DISABLED_TEXT), `Showed disabled-account text for password-login refusal! text="${text.slice(0, 220)}"`);
          return `Not treated as disabled account (kind=${st?.lockReason?.kind || 'none'})`;
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: late-bg-stop (Check 6)
    // -----------------------------------------------------------------------
    if (shouldRun('late-bg-stop')) {
      const s6Acct = await createOneAccount(app, {
        email: `qa.s6.${tag}@example.test`,
        password: 'QaS6-Master-Password-2026!',
        items: basicItems('S6'),
      });
      await check('s6-bg-stopped-during-late', 'Background stopped during late check: next popup shows true state, nothing hangs', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, s6Acct, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 6000 });
          const res = await unlockAndMeasure(popup, s6Acct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');
          if (BROWSER === 'chrome') {
            await session.stopServiceWorker();
          } else {
            // Wait past Firefox idleMs=1500 so event page can suspend/stop
            await sleep(4500);
          }
          const next = await session.openFreshPopup();
          const st = await getState(next);
          expect(st && st.ok && (st.state.screen === 'unlocked' || st.state.screen === 'locked'), `Bad state after bg stop: ${JSON.stringify(st)}`);
          return `Next popup opened cleanly with screen=${st.state.screen}, no hang`;
        }, { useSmallDisk: false, idleMs: 1500 });
      });
    }

    // -----------------------------------------------------------------------
    // Group: late-focus (Check 7)
    // -----------------------------------------------------------------------
    if (shouldRun('late-focus')) {
      const s7aAcct = await createOneAccount(app, {
        email: `qa.s7a.${tag}@example.test`,
        password: 'QaS7a-Master-Password-2026!',
        items: basicItems('S7a'),
      });
      const s7bAcct = await createOneAccount(app, {
        email: `qa.s7b.${tag}@example.test`,
        password: 'QaS7b-Master-Password-2026!',
        items: basicItems('S7b'),
      });
      const s7cAcct = await createOneAccount(app, {
        email: `qa.s7c.${tag}@example.test`,
        password: 'QaS7c-Master-Password-2026!',
        items: basicItems('S7c'),
      });

      await check('s7a-late-good-on-settings', 'Late good answer while on Settings stays on Settings without stealing focus', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s7aAcct, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s7aAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open');
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          await popup.eval(`document.querySelector('#stay').focus()`);
          await sleep(4000);
          const stillSettings = await popup.eval(`Boolean(document.querySelector('#stay'))`);
          const activeId = await popup.eval(`document.activeElement?.id || ''`);
          expect(stillSettings, 'Late good answer kicked popup out of Settings');
          expect(activeId === 'stay', `Focus stolen from #stay; active=${activeId}`);
          return 'Stayed on Settings and kept focus on #stay';
        }, { useSmallDisk: false });
      });

      untested('s7b-late-good-typing-unlocked', 'Late good answer while typing on unlocked screen', 'No text input exists on unlocked or Settings screens in this build (only setup/2FA/locked forms have inputs).');

      await check('s7b-late-locked-mp-typing', 'Late answer after locking while typing in #mp does not steal focus or wipe text', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s7bAcct, '4h');
          await lockViaUi(popup);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s7bAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open');
          await lockViaUi(popup);
          await popup.fill('#mp', 'PartialDraft-123');
          await sleep(4000);
          const mpState = await popup.eval(`({ val: document.querySelector('#mp')?.value || '', active: document.activeElement?.id || '' })`);
          expect(mpState.val === 'PartialDraft-123', `Typed #mp text wiped! got ${JSON.stringify(mpState.val)}`);
          expect(mpState.active === 'mp', `Focus stolen from #mp! active=${mpState.active}`);
          return 'Kept typed text in #mp and focus on #mp';
        }, { useSmallDisk: false });
      });

      await check('s7c-late-ended-on-settings', 'Late ended answer while on Settings locks cleanly', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s7cAcct, '4h');
          await lockViaUi(popup);
          await adminUser(VW_URL, s7cAcct.email, 'deauth');
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s7cAcct.password, { expectRows: 2, waitMs: 15000 });
          expect(res.ok, 'Vault did not open');
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          const locked = await waitUntil(async () => await popup.eval(`Boolean(document.querySelector('#uf'))`), 12000, 150);
          expect(locked, 'Late ended answer did not lock from Settings');
          return 'Locked cleanly out of Settings on late ended answer';
        }, { useSmallDisk: false });
      });

      // (c) Late good answer while scrolled & footer button has keyboard focus -> BOTH scrollTop and focus kept
      const s7dItems = Array.from({ length: 24 }, (_, i) => ({
        name: `ScrollItem ${String(i + 1).padStart(2, '0')}`,
        username: `s7d.${i + 1}@example.test`,
        password: `Pw-S7d-${i + 1}!`,
        uri: `https://s7d-${i + 1}.example.test`,
      }));
      const s7dAcct = await createOneAccount(app, {
        email: `qa.s7d.${tag}@example.test`,
        password: 'QaS7d-Master-Password-2026!',
        items: s7dItems,
      });
      await check('s7d-late-good-scroll-and-focus', 'Late good answer while list scrolled & footer button focused keeps both scrollTop and focus', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, s7dAcct, '4h');
          await lockViaUi(popup);
          // Add 25th item on server so late refresh truly re-renders #list
          await postCipher(app, s7dAcct.accessToken, s7dAcct.userKey, {
            name: 'ScrollItem 25 Late',
            username: 's7d.25@example.test',
            password: 'Pw-S7d-25!',
            uri: 'https://s7d-25.example.test',
          }, false);
          proxy.setConfig({ delayRefreshMs: 5000 });
          const res = await unlockAndMeasure(popup, s7dAcct.password, { expectRows: 24, waitMs: 15000 });
          expect(res.ok, 'Vault did not open during held refresh');

          const setupState = await popup.eval(`(() => {
            const sc = document.querySelector('#list');
            sc.scrollTop = 260;
            const btn = document.querySelector('.foot [data-act=sync]');
            btn.focus();
            return { scrollTop: sc.scrollTop, act: document.activeElement?.dataset?.act || '' };
          })()`);
          expect(setupState.scrollTop >= 150, `List did not scroll: scrollTop=${setupState.scrollTop}`);
          expect(setupState.act === 'sync', `Focus did not land on sync button: ${setupState.act}`);

          const updated = await waitUntil(async () => (await popup.eval(`document.querySelectorAll('#list .row').length`)) === 25, 12000, 150);
          expect(updated, 'Late good answer did not update list to 25 items');
          const after = await popup.eval(`(() => {
            const sc = document.querySelector('#list');
            return { scrollTop: sc ? sc.scrollTop : -1, act: document.activeElement?.dataset?.act || '' };
          })()`);
          expect(Math.abs(after.scrollTop - setupState.scrollTop) <= 10, `Scroll position lost on late refresh! before=${setupState.scrollTop} after=${after.scrollTop}`);
          expect(after.act === 'sync', `Keyboard focus lost on late refresh! before=sync after=${after.act}`);
          return `List updated 24->25 rows; kept scrollTop (${setupState.scrollTop} -> ${after.scrollTop}) and focus on [data-act=sync]`;
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: unfinished-signout (Check 8)
    // -----------------------------------------------------------------------
    if (shouldRun('unfinished-signout')) {
      const s8Acct = await createOneAccount(app, {
        email: `qa.s8.${tag}@example.test`,
        password: 'QaS8-Master-Password-2026!',
        items: basicItems('S8'),
      });

      if (BROWSER === 'firefox') {
        await check('s8a-unfinished-signout-only-button', 'Unfinished sign-out shows only Sign out again, no #uf, focus on Sign out again', async () => {
          return await withFreshBrowser(async ({ popup }) => {
            await connectViaUi(popup, VW_URL, s8Acct, '4h');
            await fillUntilBrowserRefuses(popup);
            topUpSmallDisk();
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('[data-act=signOut]', 10000);
            await popup.click('[data-act=signOut]');
            await sleep(900);
            const info = await popup.eval(`({
              hasUf: Boolean(document.querySelector('#uf')),
              hasBtn: Boolean(document.querySelector('[data-act=switchAccount]')),
              btnText: document.querySelector('[data-act=switchAccount]')?.textContent?.trim() || '',
              activeAct: document.activeElement?.dataset?.act || '',
            })`);
            await shot(popup, 's8a-unfinished-signout');
            expect(!info.hasUf, 'Password form #uf must NOT appear on unfinished sign-out');
            expect(info.hasBtn && info.btnText === 'Sign out again', `Expected Sign out again button, got ${JSON.stringify(info)}`);
            expect(info.activeAct === 'switchAccount', `Expected focus on Sign out again, got ${info.activeAct}`);
            return 'Only Sign out again shown, no #uf, focus on switchAccount';
          });
        });
      } else {
        untested('s8a-unfinished-signout-only-button', 'Unfinished sign-out shows only Sign out again, no #uf, focus on Sign out again', 'Chrome completes storage.local.remove cleanly even when tmpfs is full, so real unfinished sign-out cannot be triggered on Chrome.');
      }

      await check('s8b-reset-focus-cancel-and-held-enter', 'Reset arm: focus starts on Cancel and held Enter does not confirm Reset', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, VW_URL, s8Acct, '4h');
          const tabB = await openUnreadableTab(session, tabA);
          await tabB.click('[data-act=retryInit]');
          await tabB.waitForSelector('[data-act=armReset]', 10000);
          await tabB.click('[data-act=armReset]');
          await tabB.waitForSelector('[data-act=confirmReset]', 5000);

          const activeAct = await tabB.eval(`document.activeElement?.dataset?.act || ''`);
          await shot(tabB, 's8b-reset-armed-focus');
          expect(activeAct === 'cancelReset', `Focus must start on cancelReset, got "${activeAct}" (${TEST_LABEL})`);

          // Held Enter (repeat: true) must NOT trigger confirmReset
          await tabB.eval(`(() => {
            const ev = new KeyboardEvent('keydown', { key: 'Enter', repeat: true, bubbles: true, cancelable: true });
            (document.activeElement || window).dispatchEvent(ev);
          })()`);
          await sleep(400);
          const stillArmed = await tabB.eval(`Boolean(document.querySelector('[data-act=confirmReset]'))`);
          const loc = await getLocal(tabB, ['account']);
          expect(stillArmed && Boolean(loc.account), `Held Enter confirmed Reset! stillArmed=${stillArmed} hasAccount=${Boolean(loc.account)}`);

          await tabB.click('[data-act=cancelReset]');
          await tabB.waitForSelector('[data-act=armReset]', 5000);
          return 'Focus started on cancelReset; held Enter did not confirm Reset; Cancel returned cleanly';
        }, { useSmallDisk: false });
      });
    }

  } finally {
    freeSmallDisk();
    try {
      await proxy.stop();
    } catch {}
    try {
      fs.rmSync(extCopy, { recursive: true, force: true });
    } catch {}
    report.finishedAt = new Date().toISOString();
    fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  }

  const failed = report.checks.filter((c) => c.status === 'FAIL').length;
  process.exit(failed > 0 ? 1 : 0);
}

run().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(1);
});
