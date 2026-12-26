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
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa2a2-rest-${BROWSER}-`));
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
  if (BROWSER === 'firefox' && GROUP === 'reset-safety') {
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
  const bundlePath = path.join(outDir, `qa2a2-rest-crypto-${BROWSER}-${GROUP}.mjs`);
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
    const profileDir = fs.mkdtempSync(path.join(baseDir, `nk-rest-${BROWSER}-`));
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

    // -----------------------------------------------------------------------
    // Group: disk-lock (Checks 1, 2, 3)
    // -----------------------------------------------------------------------
    if (shouldRun('disk-lock')) {
      const acctEnded = await createOneAccount(app, {
        email: `qa.c1.${tag}@example.test`,
        password: 'QaC1-Master-Password-2026!',
        items: basicItems('Ended'),
      });
      const acctDisabled = await createOneAccount(app, {
        email: `qa.c2.${tag}@example.test`,
        password: 'QaC2-Master-Password-2026!',
        items: basicItems('Disabled'),
      });
      const acctAlarm = await createOneAccount(app, {
        email: `qa.c3.${tag}@example.test`,
        password: 'QaC3-Master-Password-2026!',
        items: basicItems('Alarm'),
      });

      // Check 1
      await check('c1-full-disk-session-ended', 'Full disk: server ends session, Sync locks and clears session key', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, acctEnded);
          const beforeSess = await getSession(popup, ['userKeyB64']);
          expect(Boolean(beforeSess.userKeyB64), 'Expected session key before deauth');

          await adminUser(VW_URL, acctEnded.email, 'deauth');
          await fillUntilBrowserRefuses(popup);
          await popup.click('.foot [data-act=sync]');

          const locked = await waitUntil(async () => {
            const st = await getState(popup);
            return st && st.state && st.state.screen === 'locked';
          }, 15000, 150);
          const sessAfter = await getSession(popup, ['userKeyB64', 'accessToken']);
          expect(locked, `Vault did not lock after session ended on full disk; sessionKeyPresent=${Boolean(sessAfter.userKeyB64)}`);
          expect(!sessAfter.userKeyB64, 'userKeyB64 still present in storage.session after session ended');
          await popup.waitForSelector('#lock-reason', 10000);
          const reason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          expect(/server ended the session/i.test(reason), `Unexpected lock reason: ${reason}`);
          await shot(popup, 'c1-session-ended-locked');
          return `locked=true; sessionKeyCleared=true; reason="${reason}"`;
        });
      });

      // Check 2
      await check('c2-full-disk-account-disabled', 'Full disk: disabled account locks and stays shut, including after restart', async () => {
        return await withFreshBrowser(async ({ session, popup, profileDir }) => {
          await connectViaUi(popup, proxy.url, acctDisabled);
          await adminUser(VW_URL, acctDisabled.email, 'disable');
          await adminUser(VW_URL, acctDisabled.email, 'deauth');

          await fillUntilBrowserRefuses(popup);
          await popup.click('.foot [data-act=sync]');

          const locked = await waitUntil(async () => {
            const st = await getState(popup);
            return st && st.state && st.state.screen === 'locked';
          }, 15000, 150);
          const sessAfter = await getSession(popup, ['userKeyB64']);
          expect(locked, `Disabled account did not lock on full disk; sessionKeyPresent=${Boolean(sessAfter.userKeyB64)}`);
          expect(!sessAfter.userKeyB64, 'userKeyB64 still present in storage.session');

          const markBefore = proxy.mark();
          // Try unlocking with the right master password while disk is still full
          await popup.waitForSelector('#uf', 10000);
          await popup.fill('#mp', acctDisabled.password);
          await popup.click('#uf button[type=submit]');
          const sawDisabled = await waitUntil(async () => (await bodyText(popup)).includes(DISABLED_TEXT), 15000, 150);
          expect(sawDisabled, `Expected disabled message on unlock; body=${(await bodyText(popup)).slice(0, 220)}`);
          const sessAfterUnlockTry = await getSession(popup, ['userKeyB64']);
          expect(!sessAfterUnlockTry.userKeyB64, 'Session key appeared after disabled unlock attempt');
          await shot(popup, 'c2-disabled-locked');

          // Free space, restart browser, verify locked & stays shut on unlock
          freeSmallDisk();
          await session.stop();
          await sleep(400);
          const restarted = await launchBrowserSession(BROWSER, {
            extDir: extCopy,
            profileDir,
            screenshotDir: SHOTS_DIR,
            secrets,
            idleMs: 30000,
          });
          try {
            const st2 = await getState(restarted.popup);
            expect(st2?.state?.screen === 'locked', `Expected locked after restart, got ${st2?.state?.screen}`);
            await restarted.popup.waitForSelector('#uf', 10000);
            await restarted.popup.eval(`(function(){
              const api = globalThis.browser ?? globalThis.chrome;
              const orig = api.runtime.sendMessage.bind(api.runtime);
              window.__qaUnlockReplies = [];
              window.__qaKeyEverSeen = false;
              window.__qaKeyEvents = [];
              api.storage.onChanged.addListener((changes, area) => {
                if (area === 'session' && changes.userKeyB64 && changes.userKeyB64.newValue) {
                  window.__qaKeyEverSeen = true;
                  window.__qaKeyEvents.push({ src: 'onChanged', at: Date.now() });
                }
              });
              window.__qaKeyPoll = setInterval(async () => {
                try {
                  const s = await api.storage.session.get('userKeyB64');
                  if (s && s.userKeyB64) {
                    window.__qaKeyEverSeen = true;
                    window.__qaKeyEvents.push({ src: 'poll', at: Date.now() });
                  }
                } catch {}
              }, 15);
              api.runtime.sendMessage = function(msg) {
                const p = orig(msg);
                if (msg && msg.type === 'unlock') {
                  p.then(r => window.__qaUnlockReplies.push({ ok: r?.ok, error: r?.error, errorCode: r?.errorCode }), e => window.__qaUnlockReplies.push({ rejected: String(e) }));
                }
                return p;
              };
            })()`);
            const reqsBefore = proxy.requestsSince(markBefore).map(r => `${r.method} ${r.path} -> ${r.status}`);
            const markAfter = proxy.mark();
            await restarted.popup.fill('#mp', acctDisabled.password);
            const preSubmit = await restarted.popup.eval(`({ mpLen: (document.getElementById('mp')?.value || '').length, btnDisabled: !!document.querySelector('#uf button[type=submit]')?.disabled })`);
            await restarted.popup.click('#uf button[type=submit]');
            const sawDisabled2 = await waitUntil(async () => (await bodyText(restarted.popup)).includes(DISABLED_TEXT), 15000, 150);
            if (!sawDisabled2) {
              const diag = await restarted.popup.eval(`(async () => {
                const api = globalThis.browser ?? globalThis.chrome;
                const loc = await api.storage.local.get(['lockReason', 'account']);
                const st = await api.runtime.sendMessage({ type: 'getState' });
                return {
                  replies: window.__qaUnlockReplies || [],
                  alert: document.querySelector('[role=alert]')?.textContent || '',
                  body: (document.body?.innerText || '').split(/\s+/).join(' ').trim().slice(0, 260),
                  screen: st?.state?.screen,
                  lockReason: loc.lockReason || null,
                  hasRefresh: Boolean(loc.account?.encryptedRefreshToken),
                  mpLenAfter: (document.getElementById('mp')?.value || '').length,
                  btnText: document.querySelector('#uf button[type=submit]')?.textContent || '',
                  qaErrs: window.__qaErrors || [],
                };
              })()`);
              await shot(restarted.popup, 'c2-disabled-after-restart-fail');
              const reqsAfter = proxy.requestsSince(markAfter).map(r => `${r.method} ${r.path} -> ${r.status}`);
              // Probe Vaultwarden directly to see what it says for a fresh token request on this disabled user
              let directCheck = 'skipped';
              try {
                const pre = await app.fetchPrelogin(VW_URL, acctDisabled.email);
                const mk = await app.deriveMasterKey(acctDisabled.password, acctDisabled.email, pre);
                const ph = await app.hashMasterPassword(mk, acctDisabled.password);
                await app.requestPasswordToken({ serverUrl: VW_URL, email: acctDisabled.email, passwordHash: ph, deviceId: crypto.randomUUID() });
                directCheck = 'UNEXPECTED_200_TOKEN';
              } catch (e) {
                directCheck = `${e?.name || 'Error'}: ${e?.message || String(e)}`;
              }
              // Probe a 2nd unlock attempt after restart to prove whether it shows DISABLED_TEXT on try #2
              let secondTry = 'skipped';
              try {
                await restarted.popup.fill('#mp', acctDisabled.password);
                await restarted.popup.click('#uf button[type=submit]');
                const saw2 = await waitUntil(async () => (await bodyText(restarted.popup)).includes(DISABLED_TEXT), 8000, 150);
                const r2 = await restarted.popup.eval(`({ saw2: ${saw2}, alert: document.querySelector('[role=alert]')?.textContent || '', replies: (window.__qaUnlockReplies || []).slice() })`);
                secondTry = JSON.stringify(r2);
              } catch (e) { secondTry = String(e); }
              throw new Error(`Expected disabled message on 1st unlock after restart; reqsBefore=${JSON.stringify(reqsBefore)} reqsAfter=${JSON.stringify(reqsAfter)} directCheck=${JSON.stringify(directCheck)} secondTry=${secondTry} pre=${JSON.stringify(preSubmit)} diag=${JSON.stringify(diag)} errs=${JSON.stringify(restarted.session.errors.slice(-5))}`);
            }
            const keyWatch = await restarted.popup.eval(`(() => {
              clearInterval(window.__qaKeyPoll);
              return { everSeen: Boolean(window.__qaKeyEverSeen), events: window.__qaKeyEvents || [], replies: window.__qaUnlockReplies || [] };
            })()`);
            const sessRestart = await getSession(restarted.popup, ['userKeyB64']);
            expect(!sessRestart.userKeyB64, 'Session key appeared after disabled unlock post-restart');
            expect(!keyWatch.everSeen, `Vault briefly opened during disabled unlock! keyEvents=${JSON.stringify(keyWatch.events)}`);
            expect(keyWatch.replies.length === 1 && keyWatch.replies[0].error === DISABLED_TEXT, `Expected disabled on 1st try, got ${JSON.stringify(keyWatch.replies)}`);
          } finally {
            await restarted.session.stop().catch(() => {});
          }
          return 'locked on full disk, disabled message on FIRST right password after restart, session key never seen (0 transient writes)';
        });
      }, 180000);

      // Check 3
      await check('c3-full-disk-real-alarm', 'Full disk: real lock alarm fires with popup closed and clears key + keeps timeout reason', async () => {
        return await withFreshBrowser(async ({ session, popup }) => {
          await connectViaUi(popup, VW_URL, acctAlarm, '12h');
          const probe = await openExtraExtensionPage(session, popup, 'qa-probe.html');

          await fillUntilBrowserRefuses(probe);
          const targetLockAt = Date.now() + 3000;
          const alarmResult = await probe.eval(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            await api.storage.session.set({ lockAt: ${targetLockAt} });
            let created = true;
            let err = '';
            try {
              await api.alarms.create(${JSON.stringify(ALARM_NAME)}, { when: ${targetLockAt} });
            } catch (e) {
              created = false;
              err = String(e);
            }
            const info = await api.alarms.get(${JSON.stringify(ALARM_NAME)}).catch(() => null);
            return { created, err, scheduledTime: info?.scheduledTime ?? null };
          })()`);

          // Close all popup.html tabs so alarm must fire on its own (no getState call).
          const closedPopups = await probe.eval(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            const url = api.runtime.getURL('popup.html');
            const tabs = await api.tabs.query({});
            const popups = tabs.filter(t => t.url === url);
            await Promise.all(popups.map(t => api.tabs.remove(t.id)));
            return popups.length;
          })()`);
          expect(closedPopups >= 1, 'Expected at least 1 popup.html tab to close');

          const waitStart = Date.now();
          const keyGone = await waitUntil(async () => {
            const s = await probe.eval(`(globalThis.browser ?? globalThis.chrome).storage.session.get(['userKeyB64', 'lockAt'])`);
            return !s.userKeyB64;
          }, 65000, 300);
          const elapsed = Date.now() - waitStart;
          expect(keyGone, `Alarm did not clear userKeyB64 within 65s (popup closed); alarmResult=${JSON.stringify(alarmResult)}`);

          // Only NOW reopen popup.html and check lock reason
          const reopened = await openExtraExtensionPage(session, probe, 'popup.html');
          await reopened.waitForSelector('#lock-reason', 10000);
          const reason = await reopened.eval(`document.getElementById('lock-reason')?.textContent || ''`);
          await shot(reopened, 'c3-alarm-locked');
          expect(/ran out/i.test(reason), `Expected timeout lock reason after alarm on full disk, got "${reason}"`);
          return `popupClosed=true; alarmClearedKeyIn=${elapsed}ms; alarmScheduled=${alarmResult.scheduledTime}; reason="${reason}"`;
        });
      }, 150000);
    }

    // -----------------------------------------------------------------------
    // Group: disk-stay (Check 4)
    // -----------------------------------------------------------------------
    if (shouldRun('disk-stay')) {
      const acctStayA = await createOneAccount(app, {
        email: `qa.c4a.${tag}@example.test`,
        password: 'QaC4a-Master-Password-2026!',
        items: basicItems('StayA'),
      });
      const acctStayB = await createOneAccount(app, {
        email: `qa.c4b.${tag}@example.test`,
        password: 'QaC4b-Master-Password-2026!',
        items: basicItems('StayB'),
      });
      const acctStayC = await createOneAccount(app, {
        email: `qa.c4c.${tag}@example.test`,
        password: 'QaC4c-Master-Password-2026!',
        items: basicItems('StayC'),
      });

      await check('c4a-full-disk-stay-7d-to-4h', 'Full disk: 7d -> 4h counts at once; screen and stored lockAt agree', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, acctStayA, '7d');
          const before = await getSession(popup, ['lockAt', 'stayDuration']);
          expect(before.stayDuration === '7d', `Expected initial stayDuration=7d, got ${before.stayDuration}`);

          await fillUntilBrowserRefuses(popup);
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          await selectStay(popup, '4h');

          const gotNote = await waitUntil(async () => (await bodyText(popup)).includes(NO_ROOM), 10000, 100);
          const after = await getSession(popup, ['lockAt', 'stayDuration']);
          const stayUi = await popup.eval(`document.querySelector('#stay')?.value || ''`);
          const now = Date.now();
          const fourHours = 4 * 60 * 60 * 1000;
          await shot(popup, 'c4a-stay-7d-to-4h');

          expect(after.stayDuration === '4h', `Expected stored stayDuration=4h, got ${after.stayDuration} (lockAt before=${before.lockAt} after=${after.lockAt})`);
          expect(typeof after.lockAt === 'number' && Math.abs(after.lockAt - (now + fourHours)) < 120000, `lockAt did not drop to ~4h: ${after.lockAt} vs now+4h=${now + fourHours}`);
          expect(stayUi === '4h', `Expected #stay UI value 4h, got ${stayUi}`);
          expect(gotNote, `Expected NO_ROOM message on full disk; body=${(await bodyText(popup)).slice(0, 260)}`);
          const footOrNote = await bodyText(popup);
          expect(footOrNote.includes('Unlocked until'), 'Missing Unlocked until text');
          return `stayDuration: 7d->4h; lockAt delta=${Math.round((before.lockAt - after.lockAt) / 3600000)}h; NO_ROOM shown; UI=#stay=${stayUi}`;
        });
      });

      await check('c4b-full-disk-stay-7d-to-4h-leave', 'Full disk: 7d -> 4h leaving Settings straight away counts and shows disk message', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, acctStayB, '7d');
          const before = await getSession(popup, ['lockAt', 'stayDuration']);
          await fillUntilBrowserRefuses(popup);
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);

          // Delay ONLY delivery of the reply back to popup so Back definitely runs before reply arrives.
          await popup.eval(`(function(){
            const api = globalThis.browser ?? globalThis.chrome;
            const orig = api.runtime.sendMessage.bind(api.runtime);
            api.runtime.sendMessage = function(msg) {
              const p = orig(msg);
              if (msg && msg.type === 'setStayDuration') {
                return p.then(res => new Promise(r => setTimeout(() => r(res), 600)));
              }
              return p;
            };
          })()`);

          await selectStay(popup, '4h');
          await popup.click('[data-act=back]');
          const leftSettings = await waitUntil(async () => await popup.eval(`!document.querySelector('#stay')`), 5000, 50);
          expect(leftSettings, 'Did not leave Settings after clicking Back');

          const gotNote = await waitUntil(async () => (await bodyText(popup)).includes(NO_ROOM), 10000, 100);
          const stayedOffSettings = await popup.eval(`!document.querySelector('#stay')`);
          const after = await getSession(popup, ['lockAt', 'stayDuration']);
          const st = await getState(popup);
          const now = Date.now();
          const fourHours = 4 * 60 * 60 * 1000;
          await shot(popup, 'c4b-stay-7d-to-4h-left');

          expect(stayedOffSettings, 'Late reply jumped popup back to Settings');
          expect(after.stayDuration === '4h', `Expected stored stayDuration=4h, got ${after.stayDuration}`);
          expect(typeof after.lockAt === 'number' && Math.abs(after.lockAt - (now + fourHours)) < 120000, `lockAt did not drop to ~4h: ${after.lockAt}`);
          expect(st?.state?.stayDuration === '4h', `Snapshot stayDuration expected 4h, got ${st?.state?.stayDuration}`);
          expect(gotNote, `Expected NO_ROOM message after leaving Settings; body=${(await bodyText(popup)).slice(0, 260)}`);
          return `stayed on unlocked list; lockAt=4h; delta=${Math.round((before.lockAt - after.lockAt) / 3600000)}h; NO_ROOM shown`;
        });
      });

      await check('c4c-full-disk-stay-4h-to-7d', 'Full disk: 4h -> 7d is NOT applied and screen says so', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, acctStayC, '4h');
          const before = await getSession(popup, ['lockAt', 'stayDuration']);
          expect(before.stayDuration === '4h', `Expected initial stayDuration=4h, got ${before.stayDuration}`);

          await fillUntilBrowserRefuses(popup);
          await popup.click('.foot [data-act=settings]');
          await popup.waitForSelector('#stay', 10000);
          await selectStay(popup, '7d');

          const gotNote = await waitUntil(async () => (await bodyText(popup)).includes(NO_ROOM), 10000, 100);
          const after = await getSession(popup, ['lockAt', 'stayDuration']);
          const stayUi = await popup.eval(`document.querySelector('#stay')?.value || ''`);
          await shot(popup, 'c4c-stay-4h-to-7d');

          expect(after.stayDuration === '4h', `4h->7d MUST NOT be applied on full disk, got stayDuration=${after.stayDuration}`);
          expect(after.lockAt === before.lockAt, `lockAt changed on refused 4h->7d: before=${before.lockAt} after=${after.lockAt}`);
          expect(stayUi === '4h', `Expected #stay UI to revert to 4h, got ${stayUi}`);
          expect(gotNote, `Expected NO_ROOM message on refused 4h->7d; body=${(await bodyText(popup)).slice(0, 260)}`);
          return `4h->7d rejected; lockAt unchanged; #stay=${stayUi}; NO_ROOM shown`;
        });
      });
    }

    // -----------------------------------------------------------------------
    // Group: disk-auth (Checks 5, 6)
    // -----------------------------------------------------------------------
    if (shouldRun('disk-auth')) {
      const acctSignIn = await createOneAccount(app, {
        email: `qa.c5a.${tag}@example.test`,
        password: 'QaC5a-Master-Password-2026!',
        items: basicItems('SignIn'),
      });
      const acctUnlock = await createOneAccount(app, {
        email: `qa.c5b.${tag}@example.test`,
        password: 'QaC5b-Master-Password-2026!',
        items: basicItems('Unlock'),
      });
      const acctSignOut = await createOneAccount(app, {
        email: `qa.c6.${tag}@example.test`,
        password: 'QaC6-Master-Password-2026!',
        items: basicItems('SignOut'),
      });

      // Check 5a: First sign-in on full disk + recovery
      await check('c5a-full-disk-first-signin', 'Full disk: first sign-in fails cleanly with no key/half-saved state; check recovery', async () => {
        return await withFreshBrowser(async ({ session, popup, profileDir }) => {
          await popup.waitForSelector('#sf', 15000);
          await fillUntilBrowserRefuses(popup);
          await popup.fill('#srv', VW_URL);
          await popup.fill('#em', acctSignIn.email);
          await popup.fill('#mp', acctSignIn.password);
          await popup.click('#sf button[type=submit]');

          const sawNoRoom = await waitUntil(async () => (await bodyText(popup)).includes(NO_ROOM), 25000, 150);
          const sess = await getSession(popup, ['userKeyB64', 'accessToken']);
          const loc = await getLocal(popup, ['account', 'syncCache']);
          await shot(popup, 'c5a-first-signin-full');

          expect(sawNoRoom, `Expected NO_ROOM on first sign-in; body=${(await bodyText(popup)).slice(0, 260)}`);
          expect(!sess.userKeyB64, 'userKeyB64 left in storage.session after failed first sign-in');
          expect(!loc.account && !loc.syncCache, `Half-saved local state after failed first sign-in: ${JSON.stringify(Object.keys(loc))}`);

          // Free space and test without restart
          freeSmallDisk();
          await popup.fill('#mp', acctSignIn.password);
          await popup.click('#sf button[type=submit]');
          const okNoRestart = await waitUntil(async () => {
            const st = await getState(popup);
            return st?.state?.screen === 'unlocked';
          }, 15000, 250);

          let recovery = '';
          if (okNoRestart) {
            recovery = 'recovered WITHOUT restart';
          } else {
            const bodyNoRestart = (await bodyText(popup)).slice(0, 160);
            await session.stop();
            await sleep(400);
            const restarted = await launchBrowserSession(BROWSER, {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            try {
              await connectViaUi(restarted.popup, VW_URL, acctSignIn);
              recovery = `did NOT recover without restart ("${bodyNoRestart}"); recovered WITH restart`;
            } finally {
              await restarted.session.stop().catch(() => {});
            }
          }
          return `NO_ROOM shown; no account/syncCache/key left; ${recovery}`;
        });
      }, 180000);

      // Check 5b: Unlock on full disk + recovery
      await check('c5b-full-disk-unlock', 'Full disk: unlock fails cleanly with no key and old vault intact; check recovery', async () => {
        return await withFreshBrowser(async ({ session, popup, profileDir }) => {
          await connectViaUi(popup, VW_URL, acctUnlock);
          const cacheBefore = await getLocal(popup, ['syncCache']);
          const beforeCount = cacheBefore.syncCache?.ciphers?.length || 0;
          const beforeSyncedAt = cacheBefore.syncCache?.syncedAt || 0;
          await lockViaUi(popup);

          await fillUntilBrowserRefuses(popup);
          await popup.fill('#mp', acctUnlock.password);
          await popup.click('#uf button[type=submit]');

          const sawNoRoom = await waitUntil(async () => (await bodyText(popup)).includes(NO_ROOM), 25000, 150);
          const sess = await getSession(popup, ['userKeyB64']);
          const cacheAfter = await getLocal(popup, ['syncCache']);
          await shot(popup, 'c5b-unlock-full');

          expect(sawNoRoom, `Expected NO_ROOM on unlock; body=${(await bodyText(popup)).slice(0, 260)}`);
          expect(!sess.userKeyB64, 'userKeyB64 left in storage.session after failed unlock');
          expect(
            (cacheAfter.syncCache?.ciphers?.length || 0) === beforeCount &&
              (cacheAfter.syncCache?.syncedAt || 0) === beforeSyncedAt,
            'syncCache changed during failed unlock on full disk',
          );

          freeSmallDisk();
          await popup.fill('#mp', acctUnlock.password);
          await popup.click('#uf button[type=submit]');
          const okNoRestart = await waitUntil(async () => {
            const st = await getState(popup);
            return st?.state?.screen === 'unlocked';
          }, 15000, 250);

          let recovery = '';
          if (okNoRestart) {
            recovery = 'recovered WITHOUT restart';
          } else {
            const bodyNoRestart = (await bodyText(popup)).slice(0, 160);
            await session.stop();
            await sleep(400);
            const restarted = await launchBrowserSession(BROWSER, {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            try {
              await restarted.popup.waitForSelector('#uf', 15000);
              await restarted.popup.fill('#mp', acctUnlock.password);
              await restarted.popup.click('#uf button[type=submit]');
              const okRestart = await waitUntil(async () => {
                const st = await getState(restarted.popup);
                return st?.state?.screen === 'unlocked';
              }, 25000, 250);
              expect(okRestart, 'Unlock did not recover even after browser restart');
              recovery = `did NOT recover without restart ("${bodyNoRestart}"); recovered WITH restart`;
            } finally {
              await restarted.session.stop().catch(() => {});
            }
          }
          return `NO_ROOM shown; old syncCache intact; no key left; ${recovery}`;
        });
      }, 180000);

      // Check 6 (C): Firefox unfinished sign-out, 0-byte restart (never blank, light/dark shots, free w/o & w/ restart, Reset if still broken, sign in)
      if (BROWSER === 'firefox') {
        await check('c6-ff-signout-restart-full-disk', 'Firefox: unfinished sign-out, 0-byte restart (never blank, unreadable screen, recovery/Reset, sign in)', async () => {
          const UNREADABLE = 'notchkey can’t read its saved data';
          const profileDir = fs.mkdtempSync(path.join(SMALL_DISK, 'nk-rest-ff-c6-'));
          let session = null;
          let restarted = null;
          try {
            const launched = await launchBrowserSession('firefox', {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            session = launched.session;
            const popup = launched.popup;
            await connectViaUi(popup, VW_URL, acctSignOut);

            await fillUntilBrowserRefuses(popup);
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('[data-act=signOut]', 10000);
            await popup.click('[data-act=signOut]');
            await sleep(1000);

            const beforeRestartKeys = Object.keys(await getLocal(popup));
            const beforeRestartText = await bodyText(popup);
            const beforeRestartState = (await getState(popup))?.state?.screen;
            const beforeRestartReason = await popup.eval(`document.getElementById('lock-reason')?.textContent || ''`);
            process.stdout.write(`[INFO] c6 beforeRestart: screen=${beforeRestartState} lockReason="${beforeRestartReason}" keys=${JSON.stringify(beforeRestartKeys)} hasStillHere=${beforeRestartText.includes(STILL_HERE)}\n`);
            await shot(popup, 'c6-before-restart');

            // Stop Firefox while keeping SMALL_DISK at 0 bytes free
            await session.stop();
            session = null;
            await sleep(500);
            topUpSmallDisk();

            const listStorageDiffFiles = () => {
              try {
                const stDir = path.join(profileDir, 'storage');
                if (!fs.existsSync(stDir)) return ['missing'];
                return fs.readdirSync(stDir, { recursive: true })
                  .map(String)
                  .filter((f) => /metadata|sqlite|wal|ls-archive/i.test(f))
                  .slice(0, 20);
              } catch { return ['err']; }
            };

            // Restart STILL FULL (0 bytes free)
            restarted = await launchBrowserSession('firefox', {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            let rp = restarted.popup;
            const fullText = await bodyText(rp);
            const fullProbe = await rp.eval(`(async () => {
              const api = globalThis.browser ?? globalThis.chrome;
              let getErr = '';
              try { await api.storage.local.get(null); } catch (e) { getErr = String(e?.message || e); }
              return { getErr, appLen: (document.getElementById('app')?.innerHTML || '').length, hasRetry: Boolean(document.querySelector('[data-act=retryInit]')) };
            })()`);
            const fullFiles = listStorageDiffFiles();
            process.stdout.write(`[INFO] c6 restartFullDisk: appLen=${fullProbe.appLen} getErr=${JSON.stringify(fullProbe.getErr)} hasRetry=${fullProbe.hasRetry} text="${fullText.slice(0, 180)}" storageFiles=${JSON.stringify(fullFiles)}\n`);

            expect(fullProbe.appLen > 20, 'Popup was blank after 0-byte restart!');
            const sawUnreadable = fullText.includes(UNREADABLE);
            if (sawUnreadable) {
              expect(fullProbe.hasRetry, 'Unreadable screen missing Try again button');
              // Screenshots in light and dark on the unreadable screen
              for (const theme of ['light', 'dark']) {
                await rp.eval(`document.documentElement.dataset.theme = '${theme}'`);
                await sleep(150);
                await shot(rp, `c6-unreadable-full-${theme}`);
              }
              // Click Try again while still full so Reset option appears
              await rp.click('[data-act=retryInit]');
              await waitUntil(async () => await rp.eval(`Boolean(document.querySelector('[data-act=armReset]'))`), 10000, 150);
              for (const theme of ['light', 'dark']) {
                await rp.eval(`document.documentElement.dataset.theme = '${theme}'`);
                await sleep(150);
                await shot(rp, `c6-unreadable-reset-${theme}`);
              }
            }

            // Free space and check recovery WITHOUT restart
            freeSmallDisk();
            const sf = fs.statfsSync(SMALL_DISK);
            process.stdout.write(`[INFO] c6 freed disk bfree=${sf.bfree} bsize=${sf.bsize}\n`);
            let recoveredNoRestart = false;
            if (await rp.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`)) {
              await rp.click('[data-act=retryInit]');
              recoveredNoRestart = await waitUntil(async () => {
                return await rp.eval(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('#list'))`);
              }, 8000, 150);
            } else {
              recoveredNoRestart = await rp.eval(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('#list'))`);
            }
            process.stdout.write(`[INFO] c6 recoveredWithoutRestart=${recoveredNoRestart}\n`);

            let recoveredWithRestart = false;
            let usedReset = false;
            let resetClearWorked = 'n/a';
            let signedInAfter = false;

            if (!recoveredNoRestart) {
              // Restart with space free
              await restarted.session.stop().catch(() => {});
              restarted = null;
              await sleep(500);
              for (const lf of ['parent.lock', '.parentlock', 'lock']) {
                try { fs.rmSync(path.join(profileDir, lf), { force: true }); } catch {}
              }
              restarted = await launchBrowserSession('firefox', {
                extDir: extCopy,
                profileDir,
                screenshotDir: SHOTS_DIR,
                secrets,
                idleMs: 30000,
              });
              rp = restarted.popup;
              const postRestartText = await bodyText(rp);
              const postRestartProbe = await rp.eval(`(async () => {
                const api = globalThis.browser ?? globalThis.chrome;
                let getErr = '';
                try { await api.storage.local.get(null); } catch (e) { getErr = String(e?.message || e); }
                return { getErr, appLen: (document.getElementById('app')?.innerHTML || '').length };
              })()`);
              process.stdout.write(`[INFO] c6 afterFreeRestart: appLen=${postRestartProbe.appLen} getErr=${JSON.stringify(postRestartProbe.getErr)} text="${postRestartText.slice(0, 180)}" storageFiles=${JSON.stringify(listStorageDiffFiles())}\n`);
              expect(postRestartProbe.appLen > 20, 'Popup was blank after free-space restart!');
              if (postRestartText.includes(UNREADABLE)) {
                // Capture light/dark unreadable screen after free-space restart too
                for (const theme of ['light', 'dark']) {
                  await rp.eval(`document.documentElement.dataset.theme = '${theme}'`);
                  await sleep(150);
                  await shot(rp, `c6-unreadable-after-free-${theme}`);
                }
                await rp.click('[data-act=retryInit]');
                await waitUntil(async () => await rp.eval(`Boolean(document.querySelector('[data-act=armReset]') || document.querySelector('#sf') || document.querySelector('#uf'))`), 10000, 150);
                if (await rp.eval(`Boolean(document.querySelector('[data-act=armReset]'))`)) {
                  usedReset = true;
                  await rp.click('[data-act=armReset]');
                  await rp.waitForSelector('[data-act=confirmReset]', 5000);
                  await rp.click('[data-act=confirmReset]');
                  const resetOk = await waitUntil(async () => await rp.eval(`Boolean(document.querySelector('#sf'))`), 10000, 150);
                  if (resetOk) {
                    resetClearWorked = 'YES (reached setup)';
                    await connectViaUi(rp, VW_URL, acctSignOut);
                    signedInAfter = true;
                  } else {
                    resetClearWorked = `NO (text="${(await bodyText(rp)).slice(0, 180)}")`;
                  }
                } else {
                  recoveredWithRestart = true;
                }
              } else {
                recoveredWithRestart = true;
              }
            }

            // If we recovered to locked/unlocked without Reset, verify clean sign-out now empties storage
            if (!usedReset && !signedInAfter) {
              const curScreen = (await getState(rp))?.state?.screen;
              if (curScreen === 'unlocked' || curScreen === 'syncing') {
                await rp.click('.foot [data-act=settings]');
                await rp.waitForSelector('[data-act=signOut]', 10000);
                await rp.click('[data-act=signOut]');
              } else if (curScreen === 'locked') {
                await rp.click('[data-act=switchAccount]');
              }
              const atSetup = await waitUntil(async () => (await getState(rp))?.state?.screen === 'setup', 15000, 200);
              expect(atSetup, `Did not reach setup after free-space sign-out; screen=${(await getState(rp))?.state?.screen}`);
              const finalLocal = await getLocal(rp);
              const finalSess = await getSession(rp, ['userKeyB64']);
              expect(!('account' in finalLocal) && !('syncCache' in finalLocal) && !('signingOut' in finalLocal), `Leftover local keys: ${JSON.stringify(Object.keys(finalLocal))}`);
              expect(!finalSess.userKeyB64, 'userKeyB64 remained after sign-out');
              await shot(rp, 'c6-after-free-signout');
            }

            return `before(screen=${beforeRestartState}, lockReason="${beforeRestartReason}", stillHere=${beforeRestartText.includes(STILL_HERE)}); fullRestart(sawUnreadable=${sawUnreadable}, getErr=${JSON.stringify(fullProbe.getErr)}); recoveredNoRestart=${recoveredNoRestart}; recoveredWithRestart=${recoveredWithRestart}; usedReset=${usedReset}; resetClearWorked=${resetClearWorked}; signedInAfter=${signedInAfter}`;
          } finally {
            freeSmallDisk();
            if (session) await session.stop().catch(() => {});
            if (restarted) await restarted.session.stop().catch(() => {});
            fs.rmSync(profileDir, { recursive: true, force: true });
          }
        }, 210000);

        // Check 6b (C, double restart while full): try to reproduce 582fb8a really-broken Firefox profile
        await check('c6b-ff-double-restart-full-disk', 'Firefox: unfinished sign-out, TWO 0-byte restarts, then free space & Reset if still broken', async () => {
          const UNREADABLE = 'notchkey can’t read its saved data';
          const profileDir = fs.mkdtempSync(path.join(SMALL_DISK, 'nk-rest-ff-c6b-'));
          let session = null;
          const listStorageDiffFiles = () => {
            try {
              const stDir = path.join(profileDir, 'storage');
              if (!fs.existsSync(stDir)) return ['missing'];
              return fs.readdirSync(stDir, { recursive: true })
                .map(String)
                .filter((f) => /metadata|sqlite|wal|ls-archive/i.test(f))
                .slice(0, 20);
            } catch { return ['err']; }
          };
          const probePopup = async (p) => {
            const text = await bodyText(p);
            const probe = await p.eval(`(async () => {
              const api = globalThis.browser ?? globalThis.chrome;
              let getErr = '';
              try { await api.storage.local.get(null); } catch (e) { getErr = String(e?.message || e); }
              return {
                getErr,
                appLen: (document.getElementById('app')?.innerHTML || '').length,
                hasRetry: Boolean(document.querySelector('[data-act=retryInit]')),
                hasArmReset: Boolean(document.querySelector('[data-act=armReset]')),
              };
            })()`);
            return { ...probe, text: text.slice(0, 240), sawUnreadable: text.includes(UNREADABLE), files: listStorageDiffFiles() };
          };
          const clearLocks = () => {
            for (const lf of ['parent.lock', '.parentlock', 'lock']) {
              try { fs.rmSync(path.join(profileDir, lf), { force: true }); } catch {}
            }
          };
          try {
            const launched = await launchBrowserSession('firefox', {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            session = launched.session;
            await connectViaUi(launched.popup, VW_URL, acctSignOut);
            await fillUntilBrowserRefuses(launched.popup);
            await launched.popup.click('.foot [data-act=settings]');
            await launched.popup.waitForSelector('[data-act=signOut]', 10000);
            await launched.popup.click('[data-act=signOut]');
            await sleep(1000);

            // Restart 1 while still full (0 bytes free)
            await session.stop();
            session = null;
            await sleep(500);
            clearLocks();
            topUpSmallDisk();
            const r1 = await launchBrowserSession('firefox', {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            session = r1.session;
            const p1 = await probePopup(r1.popup);
            process.stdout.write(`[INFO] c6b restart1Full: appLen=${p1.appLen} getErr=${JSON.stringify(p1.getErr)} hasRetry=${p1.hasRetry} text="${p1.text}" files=${JSON.stringify(p1.files)}\n`);
            expect(p1.appLen > 20, 'Popup was blank after 1st 0-byte restart!');

            // Restart 2 while STILL full (0 bytes free)
            await session.stop();
            session = null;
            await sleep(500);
            clearLocks();
            topUpSmallDisk();
            const r2 = await launchBrowserSession('firefox', {
              extDir: extCopy,
              profileDir,
              screenshotDir: SHOTS_DIR,
              secrets,
              idleMs: 30000,
            });
            session = r2.session;
            const p2 = await probePopup(r2.popup);
            process.stdout.write(`[INFO] c6b restart2Full: appLen=${p2.appLen} getErr=${JSON.stringify(p2.getErr)} hasRetry=${p2.hasRetry} text="${p2.text}" files=${JSON.stringify(p2.files)}\n`);
            expect(p2.appLen > 20, 'Popup was blank after 2nd 0-byte restart!');
            if (p2.sawUnreadable) {
              for (const theme of ['light', 'dark']) {
                await r2.popup.eval(`document.documentElement.dataset.theme = '${theme}'`);
                await sleep(150);
                await shot(r2.popup, `c6b-r2-unreadable-${theme}`);
              }
            }

            // Free space and try Try again WITHOUT restart
            freeSmallDisk();
            const sf = fs.statfsSync(SMALL_DISK);
            process.stdout.write(`[INFO] c6b freed disk bfree=${sf.bfree} bsize=${sf.bsize}\n`);
            let recoveredNoRestart = false;
            if (await r2.popup.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`)) {
              await r2.popup.click('[data-act=retryInit]');
              recoveredNoRestart = await waitUntil(async () => {
                return await r2.popup.eval(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('#list'))`);
              }, 8000, 150);
            } else {
              recoveredNoRestart = await r2.popup.eval(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('#list'))`);
            }
            const afterFreeNoRestart = await probePopup(r2.popup);
            process.stdout.write(`[INFO] c6b afterFreeNoRestart: recovered=${recoveredNoRestart} getErr=${JSON.stringify(afterFreeNoRestart.getErr)} text="${afterFreeNoRestart.text}"\n`);

            let recoveredWithRestart = false;
            let usedReset = false;
            let resetResult = 'n/a';
            let signedInAfter = false;

            if (!recoveredNoRestart) {
              // Restart 3 with space free
              await session.stop();
              session = null;
              await sleep(500);
              clearLocks();
              const r3 = await launchBrowserSession('firefox', {
                extDir: extCopy,
                profileDir,
                screenshotDir: SHOTS_DIR,
                secrets,
                idleMs: 30000,
              });
              session = r3.session;
              const p3 = await probePopup(r3.popup);
              process.stdout.write(`[INFO] c6b restart3Free: appLen=${p3.appLen} getErr=${JSON.stringify(p3.getErr)} text="${p3.text}" files=${JSON.stringify(p3.files)}\n`);
              expect(p3.appLen > 20, 'Popup was blank after free-space restart!');
              if (p3.sawUnreadable) {
                for (const theme of ['light', 'dark']) {
                  await r3.popup.eval(`document.documentElement.dataset.theme = '${theme}'`);
                  await sleep(150);
                  await shot(r3.popup, `c6b-r3-unreadable-${theme}`);
                }
                await r3.popup.click('[data-act=retryInit]');
                await waitUntil(async () => await r3.popup.eval(`Boolean(document.querySelector('[data-act=armReset]') || document.querySelector('#sf') || document.querySelector('#uf'))`), 10000, 150);
                if (await r3.popup.eval(`Boolean(document.querySelector('[data-act=armReset]'))`)) {
                  usedReset = true;
                  await r3.popup.click('[data-act=armReset]');
                  await r3.popup.waitForSelector('[data-act=confirmReset]', 5000);
                  await r3.popup.click('[data-act=confirmReset]');
                  const resetOk = await waitUntil(async () => await r3.popup.eval(`Boolean(document.querySelector('#sf'))`), 10000, 150);
                  const afterResetProbe = await probePopup(r3.popup);
                  process.stdout.write(`[INFO] c6b afterReset: ok=${resetOk} getErr=${JSON.stringify(afterResetProbe.getErr)} text="${afterResetProbe.text}"\n`);
                  if (resetOk) {
                    resetResult = 'YES (reached setup)';
                    await connectViaUi(r3.popup, VW_URL, acctSignOut);
                    signedInAfter = true;
                  } else {
                    resetResult = `NO (text="${afterResetProbe.text}")`;
                    await shot(r3.popup, 'c6b-r3-reset-failed');
                  }
                } else {
                  recoveredWithRestart = true;
                }
              } else {
                recoveredWithRestart = true;
              }
            }

            return `r1(unreadable=${p1.sawUnreadable}, getErr=${JSON.stringify(p1.getErr)}); r2(unreadable=${p2.sawUnreadable}, getErr=${JSON.stringify(p2.getErr)}); recoveredNoRestart=${recoveredNoRestart}; recoveredWithRestart=${recoveredWithRestart}; usedReset=${usedReset}; resetResult=${resetResult}; signedInAfter=${signedInAfter}`;
          } finally {
            freeSmallDisk();
            if (session) await session.stop().catch(() => {});
            fs.rmSync(profileDir, { recursive: true, force: true });
          }
        }, 270000);
      } else {
        // Chrome comparison row: full-disk sign-out empties storage immediately
        await check('c6-chrome-signout-full-disk', 'Chrome: full-disk sign-out removes account and syncCache cleanly', async () => {
          return await withFreshBrowser(async ({ popup }) => {
            await connectViaUi(popup, VW_URL, acctSignOut);
            await fillUntilBrowserRefuses(popup);
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('[data-act=signOut]', 10000);
            await popup.click('[data-act=signOut]');
            await sleep(800);
            const localKeys = Object.keys(await getLocal(popup));
            const sess = await getSession(popup, ['userKeyB64']);
            expect(!localKeys.includes('account') && !localKeys.includes('syncCache'), `Chrome kept data: ${JSON.stringify(localKeys)}`);
            expect(!sess.userKeyB64, 'Chrome kept userKeyB64');
            return `Chrome removed account/syncCache and session key on full disk (remaining=${JSON.stringify(localKeys)})`;
          });
        });
      }
    }

    // -----------------------------------------------------------------------
    // Group: two-tabs (Check 7)
    // -----------------------------------------------------------------------
    if (shouldRun('two-tabs')) {
      const hostA = await createOneAccount(app, {
        email: `qa.c7a.${tag}@example.test`,
        password: 'QaC7a-Master-Password-2026!',
        items: basicItems('TabHostA'),
      });
      const totpConnectB = await createOneAccount(app, {
        email: `qa.c7b1.${tag}@example.test`,
        password: 'QaC7b1-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('TabConnB'),
      });
      const totpUnlockB = await createOneAccount(app, {
        email: `qa.c7b2.${tag}@example.test`,
        password: 'QaC7b2-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('TabUnlkB'),
      });
      const totpCancelConn = await createOneAccount(app, {
        email: `qa.c7c1.${tag}@example.test`,
        password: 'QaC7c1-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('CancelConn'),
      });
      const totpCancelUnlk = await createOneAccount(app, {
        email: `qa.c7c2.${tag}@example.test`,
        password: 'QaC7c2-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('CancelUnlk'),
      });
      const lateUnlockAcct = await createOneAccount(app, {
        email: `qa.c7d.${tag}@example.test`,
        password: 'QaC7d-Master-Password-2026!',
        items: basicItems('LateUnlk'),
      });

      // Helper: lock an account by ending its server session so unlock requires server auth (+ 2FA if enabled)
      async function lockBySessionEnd(page, acct) {
        await adminUser(VW_URL, acct.email, 'deauth');
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('#uf', 20000);
        await page.waitForSelector('#lock-reason', 10000);
        const reason = await page.eval(`document.getElementById('lock-reason')?.textContent || ''`);
        expect(/server ended the session/i.test(reason), `Expected session_ended lock, got "${reason}"`);
      }

      // 7a: B starts connect -> reaches 2FA screen, A opens vault, B submits CORRECT 2FA + delayed reply, click Back in B
      await check('c7a-two-tabs-connect-2fa-back', 'Two tabs: B on 2FA connect, A opens vault, B submits real 2FA + delayed reply, Back in B keeps A open & saved', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          // Pre-fill Tab A (do NOT submit yet) while it is the active tab
          await tabA.waitForSelector('#sf', 15000);
          await tabA.fill('#srv', VW_URL);
          await tabA.fill('#em', hostA.email);
          await tabA.fill('#mp', hostA.password);
          await selectStay(tabA, '4h');
          const tabATargetId = session.popup?.targetId || null;

          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#sf', 10000);

          // Put Tab B on the 2FA screen first
          await tabB.fill('#srv', proxy.url);
          await tabB.fill('#em', totpConnectB.email);
          await tabB.fill('#mp', totpConnectB.password);
          await tabB.click('#sf button[type=submit]');
          await tabB.waitForSelector('#tf', 25000);

          // Tab B submits CORRECT 2FA code through proxy (held 12s, under 25s SIGN_IN limit)
          const code = await getFreshTotp(totpConnectB);
          const mark = proxy.mark();
          const t7a = Date.now();
          proxy.setConfig({ delayTokenResponseMs: 12000 });
          await tabB.fill('#totp', code);
          await tabB.click('#tf button[type=submit]');

          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed 2FA connect token request did not reach Vaultwarden with 200');

          // Activate Tab A's exact target and submit pre-filled hostA directly to VW_URL
          if (BROWSER === 'chrome' && session.cdp && tabATargetId) {
            await session.cdp.send('Target.activateTarget', { targetId: tabATargetId }).catch(() => {});
          }
          await tabA.eval(`document.querySelector('#sf button[type=submit]')?.click()`);
          const aOk = await waitUntil(async () => {
            const s = await getState(tabA);
            return s && s.ok && s.state && s.state.screen === 'unlocked';
          }, 15000, 150);
          expect(aOk, 'Tab A did not reach unlocked state while Tab B reply was held');
          const locMid = await getLocal(tabA, ['account']);
          expect(locMid.account?.email === hostA.email, `Expected hostA (${hostA.email}) unlocked before Back, got ${locMid.account?.email}`);
          const lockAtA = (await getSession(tabA, ['lockAt'])).lockAt;

          // Now click Back in Tab B while Tab A already has hostA open (and Tab B reply still held)
          if (BROWSER === 'chrome' && session.cdp && tabB.targetId) {
            await session.cdp.send('Target.activateTarget', { targetId: tabB.targetId }).catch(() => {});
          }
          const hasCancel = await tabB.eval(`Boolean(document.querySelector('[data-act=cancel2fa]'))`);
          expect(hasCancel, 'cancel2fa missing in Tab B while reply held');
          await tabB.eval(`document.querySelector('[data-act=cancel2fa]')?.click()`);
          await sleep(Math.max(2000, 13500 - (Date.now() - t7a)));

          const stateA = await getState(tabA);
          const loc = await getLocal(tabA, ['account']);
          const sess = await getSession(tabA, ['userKeyB64', 'lockAt']);
          expect(stateA?.state?.screen === 'unlocked', `Tab A locked/changed: ${stateA?.state?.screen}`);
          expect(loc.account?.email === hostA.email, `Account overwritten: ${loc.account?.email}`);
          expect(Boolean(sess.userKeyB64), 'Tab A session key wiped');
          expect(sess.lockAt === lockAtA, `Tab A lockAt changed: before=${lockAtA} after=${sess.lockAt}`);
          await shot(tabA, 'c7a-tabA-still-open');
          return `Tab A stayed unlocked (${hostA.email}), lockAt unchanged`;
        }, { useSmallDisk: false });
      });

      // 7b: session_ended lock -> B enters password -> reaches 2FA screen, A unlocks offline, B submits CORRECT 2FA + delayed reply, click Back in B
      await check('c7b-two-tabs-unlock-2fa-back', 'Two tabs: B on 2FA unlock, A opens vault offline, B submits real 2FA + delayed reply, Back in B keeps A open & saved', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, totpUnlockB, '4h');
          await lockBySessionEnd(tabA, totpUnlockB);
          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#uf', 10000);

          // Put Tab B on the 2FA screen first (before Tab A opens the vault)
          await tabB.fill('#mp', totpUnlockB.password);
          await tabB.click('#uf button[type=submit]');
          await tabB.waitForSelector('#tf', 25000);

          // Unlock Tab A offline so Tab B still has a fresh TOTP code and Tab A holds the open vault
          proxy.setConfig({ offline: true });
          await tabA.fill('#mp', totpUnlockB.password);
          await tabA.click('#uf button[type=submit]');
          const aUnlocked = await waitUntil(async () => (await getState(tabA))?.state?.screen === 'unlocked', 15000, 150);
          expect(aUnlocked, 'Tab A failed to unlock offline');
          const lockAtA = (await getSession(tabA, ['lockAt'])).lockAt;

          proxy.setConfig({ offline: false, delayTokenResponseMs: 3500 });
          const code = await getFreshTotp(totpUnlockB);
          const mark = proxy.mark();
          await tabB.fill('#totp', code);
          await tabB.click('#tf button[type=submit]');

          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed 2FA unlock token request did not reach Vaultwarden with 200');
          await tabB.click('[data-act=cancel2fa]');
          await sleep(4500);

          const stateA = await getState(tabA);
          const sess = await getSession(tabA, ['userKeyB64', 'lockAt']);
          expect(stateA?.state?.screen === 'unlocked', `Tab A locked/changed: ${stateA?.state?.screen}`);
          expect(Boolean(sess.userKeyB64), 'Tab A session key wiped');
          expect(sess.lockAt === lockAtA, `Tab A lockAt changed: before=${lockAtA} after=${sess.lockAt}`);
          return 'Tab A stayed unlocked with original lockAt after Back in Tab B during delayed 2FA unlock';
        }, { useSmallDisk: false });
      });

      // 7c: Back in B still cancels B's own connect and unlock when nothing else is open
      await check('c7c-back-cancels-own-signin', 'Back still cancels own connect and unlock (real 2FA + delayed reply) when nothing else is open', async () => {
        // Connect cancel
        await withFreshBrowser(async ({ popup }) => {
          await popup.waitForSelector('#sf', 15000);
          await popup.fill('#srv', proxy.url);
          await popup.fill('#em', totpCancelConn.email);
          await popup.fill('#mp', totpCancelConn.password);
          await popup.click('#sf button[type=submit]');
          await popup.waitForSelector('#tf', 25000);

          const code = await getFreshTotp(totpCancelConn);
          const mark = proxy.mark();
          proxy.setConfig({ delayTokenResponseMs: 3500 });
          await popup.fill('#totp', code);
          await popup.click('#tf button[type=submit]');
          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed connect 2FA token request did not reach Vaultwarden with 200');
          await popup.click('[data-act=cancel2fa]');
          await sleep(4500);

          const loc = await getLocal(popup, ['account']);
          const sess = await getSession(popup, ['userKeyB64']);
          const st = await getState(popup);
          expect(!loc.account, 'Own connect was not cancelled: account saved');
          expect(!sess.userKeyB64, 'Own connect was not cancelled: session key present');
          expect(st?.state?.screen === 'setup', `Expected setup screen, got ${st?.state?.screen}`);
        }, { useSmallDisk: false });

        proxy.reset();

        // Unlock cancel (locked by session_ended so unlock hits server and asks for 2FA)
        await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, proxy.url, totpCancelUnlk, '4h');
          await lockBySessionEnd(popup, totpCancelUnlk);
          await popup.fill('#mp', totpCancelUnlk.password);
          await popup.click('#uf button[type=submit]');
          await popup.waitForSelector('#tf', 25000);

          const code = await getFreshTotp(totpCancelUnlk);
          const mark = proxy.mark();
          proxy.setConfig({ delayTokenResponseMs: 3500 });
          await popup.fill('#totp', code);
          await popup.click('#tf button[type=submit]');
          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed unlock 2FA token request did not reach Vaultwarden with 200');
          await popup.click('[data-act=cancel2fa]');
          await sleep(4500);

          const sess = await getSession(popup, ['userKeyB64']);
          const st = await getState(popup);
          expect(!sess.userKeyB64, 'Own unlock was not cancelled: session key present');
          expect(st?.state?.screen === 'locked', `Expected locked screen, got ${st?.state?.screen}`);
        }, { useSmallDisk: false });

        return 'Both own connect and own unlock cancelled cleanly on Back';
      }, 180000);

      // 7d: Late unlock in B (7d, held 10s in proxy) doesn't change A's lock time (4h)
      await check('c7d-late-unlock-preserves-lock-time', 'Late unlock in B (7d) does not change A lock time (4h)', async () => {
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, lateUnlockAcct, '4h');
          await lockBySessionEnd(tabA, lateUnlockAcct);
          const tabB = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabB.waitForSelector('#uf', 10000);

          // Start delayed server unlock in Tab B choosing 7d (held 8s so Tab A strictly finishes first)
          const mark = proxy.mark();
          const t0 = Date.now();
          proxy.setConfig({ delayTokenResponseMs: 20000 });
          await selectStay(tabB, '7d');
          await tabB.fill('#mp', lateUnlockAcct.password);
          await tabB.click('#uf button[type=submit]');

          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed Tab B unlock did not reach Vaultwarden with 200');
          const tInFlight = Date.now() - t0;

          // While Tab B waits, unlock Tab A offline with 4h
          proxy.setConfig({ offline: true });
          await selectStay(tabA, '4h');
          const stayValA = await tabA.eval(`document.querySelector('#stay')?.value || ''`);
          expect(stayValA === '4h', `Tab A #stay did not select 4h, got ${stayValA}`);
          await tabA.fill('#mp', lateUnlockAcct.password);
          await tabA.click('#uf button[type=submit]');
          const aOpen = await waitUntil(async () => (await getState(tabA))?.state?.screen === 'unlocked', 15000, 150);
          expect(aOpen, 'Tab A did not unlock offline');
          proxy.setConfig({ offline: false });

          const tAOpen = Date.now() - t0;
          const before = await getSession(tabA, ['lockAt', 'stayDuration']);
          if (before.stayDuration !== '4h') {
            const tabAStay = await tabA.eval(`document.querySelector('#stay')?.value || null`);
            const reqs = proxy.requestsSince(mark);
            throw new Error(`Expected A stayDuration=4h, got ${before.stayDuration} (tInFlight=${tInFlight}ms, tAOpen=${tAOpen}ms, tabAStay=${tabAStay}, reqs=${JSON.stringify(reqs)})`);
          }

          // Wait for Tab B's delayed unlock response to release and settle
          const remaining = Math.max(2000, 21500 - (Date.now() - t0));
          await sleep(remaining);
          const after = await getSession(tabA, ['lockAt', 'stayDuration']);
          expect(after.stayDuration === '4h', `Late unlock in B overwrote stayDuration: before=4h after=${after.stayDuration}`);
          expect(after.lockAt === before.lockAt, `Late unlock in B changed lockAt: before=${before.lockAt} after=${after.lockAt}`);
          return `A stayed unlocked with stayDuration=4h and exact lockAt=${after.lockAt} after late 7d unlock in B`;
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: large-vault (Check 8)
    // -----------------------------------------------------------------------
    if (shouldRun('large-vault')) {
      await check('c8-large-vault-11mb-real', '11-12 MB real Vaultwarden vault: sync, restart, offline open, count & samples', async () => {
        const acctLarge = await createOneAccount(app, {
          email: `qa.c8.${tag}@example.test`,
          password: 'QaC8-Master-Password-2026!',
          v2: false,
          items: [],
        });
        // Keep each encrypted note well below Vaultwarden's per-field limit (~10k chars),
        // then compute the exact item count to land squarely in 11-12 MiB.
        const NOTE_LEN = 5000;
        const padBase = 'L'.repeat(NOTE_LEN);
        const firstId = await postCipher(app, acctLarge.accessToken, acctLarge.userKey, {
          name: 'Sentinel First Alpha',
          username: 'first@example.test',
          password: 'Pw-First-1!',
          uri: 'https://first.example.test',
          notes: `FIRST-${padBase}`,
        }, false);
        const sampleRes = await fetchT(`${VW_URL}/api/ciphers/${encodeURIComponent(firstId)}`, {
          headers: { Authorization: `Bearer ${acctLarge.accessToken}` },
        });
        expect(sampleRes.ok, `GET sample cipher failed: ${sampleRes.status}`);
        const oneBytes = Buffer.byteLength(await sampleRes.text(), 'utf8') + 1;
        const TARGET_BYTES = Math.floor(11.5 * 1024 * 1024);
        const TOTAL_ITEMS = Math.max(50, Math.round(TARGET_BYTES / oneBytes));
        const MID_IDX = Math.floor(TOTAL_ITEMS / 2);
        process.stdout.write(`[INFO] c8 seeding ${TOTAL_ITEMS} ciphers (~${oneBytes} bytes each)\n`);

        const makeItem = (i) => {
          if (i === MID_IDX) return { name: 'Sentinel Middle Bravo', username: 'middle@example.test', password: 'Pw-Middle-2!', uri: 'https://middle.example.test', notes: `MIDDLE-${padBase}` };
          if (i === TOTAL_ITEMS - 1) return { name: 'Sentinel Last Charlie', username: 'last@example.test', password: 'Pw-Last-3!', uri: 'https://last.example.test', notes: `LAST-${padBase}` };
          const n = String(i).padStart(4, '0');
          return { name: `Bulk Note Item ${n}`, username: `bulk.${n}@example.test`, password: `Pw-${n}!`, uri: `https://bulk-${n}.example.test`, notes: `${n}-${padBase}` };
        };

        // Seed concurrently in batches of 16 via real POST /api/ciphers
        const indices = Array.from({ length: TOTAL_ITEMS - 1 }, (_, i) => i + 1);
        for (let i = 0; i < indices.length; i += 16) {
          const slice = indices.slice(i, i + 16);
          await Promise.all(slice.map((idx) => postCipher(app, acctLarge.accessToken, acctLarge.userKey, makeItem(idx), false)));
        }

        const syncRes = await fetchT(`${VW_URL}/api/sync`, {
          headers: { Authorization: `Bearer ${acctLarge.accessToken}` },
        }, 60000);
        expect(syncRes.ok, `Verify GET /api/sync failed: ${syncRes.status}`);
        const syncBytes = Buffer.byteLength(await syncRes.text(), 'utf8');
        const syncMiB = (syncBytes / (1024 * 1024)).toFixed(2);
        expect(syncBytes >= 11 * 1024 * 1024 && syncBytes <= 13 * 1024 * 1024, `Expected 11-12 MiB vault payload, got ${syncMiB} MiB (${syncBytes} bytes)`);

        return await withFreshBrowser(async ({ session, popup, profileDir }) => {
          await popup.waitForSelector('#sf', 15000);
          await popup.fill('#srv', proxy.url);
          await popup.fill('#em', acctLarge.email);
          await popup.fill('#mp', acctLarge.password);
          await popup.click('#sf button[type=submit]');

          const unlocked = await waitUntil(async () => {
            const st = await getState(popup);
            if (st?.state?.screen === 'unlocked') return true;
            const txt = await bodyText(popup);
            if (txt.includes(NO_ROOM) || txt.includes('couldn\u2019t save')) {
              throw new Error(`Large vault sync refused to save: ${txt.slice(0, 200)}`);
            }
            return false;
          }, 90000, 500);
          expect(unlocked, `Large vault did not reach unlocked state; body=${(await bodyText(popup)).slice(0, 220)}`);

          const cacheInfo = await popup.eval(`(async () => {
            const r = await (globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache');
            return {
              count: r.syncCache?.ciphers?.length || 0,
              bytes: r.syncCache ? JSON.stringify(r.syncCache).length : 0,
            };
          })()`);
          expect(cacheInfo.count === TOTAL_ITEMS, `Expected ${TOTAL_ITEMS} cached ciphers, got ${cacheInfo.count}`);
          expect(cacheInfo.bytes > 10 * 1024 * 1024, `Cached syncCache unexpectedly small: ${cacheInfo.bytes} bytes`);
          await shot(popup, 'c8-large-vault-synced');

          // Stop browser, take server offline, restart, unlock offline
          await session.stop();
          await sleep(500);
          proxy.setConfig({ offline: true });

          const restarted = await launchBrowserSession(BROWSER, {
            extDir: extCopy,
            profileDir,
            screenshotDir: SHOTS_DIR,
            secrets,
            idleMs: 30000,
          });
          try {
            await restarted.popup.waitForSelector('#uf', 20000);
            await restarted.popup.fill('#mp', acctLarge.password);
            await restarted.popup.click('#uf button[type=submit]');
            const reopened = await waitUntil(async () => (await getState(restarted.popup))?.state?.screen === 'unlocked', 60000, 400);
            expect(reopened, `Offline unlock of large vault failed; body=${(await bodyText(restarted.popup)).slice(0, 220)}`);

            const checkRes = await restarted.popup.eval(`(async () => {
              const s = await (globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' });
              const items = s?.state?.items || [];
              const names = new Set(items.map(i => i.name));
              return {
                count: items.length,
                hasFirst: names.has('Sentinel First Alpha'),
                hasMiddle: names.has('Sentinel Middle Bravo'),
                hasLast: names.has('Sentinel Last Charlie'),
              };
            })()`);
            await shot(restarted.popup, 'c8-large-vault-offline');
            expect(checkRes.count === TOTAL_ITEMS, `Offline count mismatch: expected ${TOTAL_ITEMS}, got ${checkRes.count}`);
            expect(checkRes.hasFirst && checkRes.hasMiddle && checkRes.hasLast, `Missing sentinel items offline: ${JSON.stringify(checkRes)}`);
            return `syncBytes=${syncMiB} MiB; cachedBytes=${(cacheInfo.bytes / (1024 * 1024)).toFixed(2)} MiB; count=${checkRes.count}; samples=3/3 OK offline`;
          } finally {
            await restarted.session.stop().catch(() => {});
          }
        }, { useSmallDisk: false });
      }, 240000);
    }

    // -----------------------------------------------------------------------
    // Group: settings-leave (Check 9)
    // -----------------------------------------------------------------------
    if (shouldRun('settings-leave')) {
      const acctSettings = await createOneAccount(app, {
        email: `qa.c9.${tag}@example.test`,
        password: 'QaC9-Master-Password-2026!',
        items: basicItems('Settings'),
      });

      await check('c9-settings-leave-before-delayed-reply', 'Leaving Settings before real delayed reply (4h, 7d, browser, dark) stays off Settings and persists', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await connectViaUi(popup, VW_URL, acctSettings, '12h');

          // Delay ONLY reply delivery to popup while real background write runs immediately.
          await popup.eval(`(function(){
            const api = globalThis.browser ?? globalThis.chrome;
            const orig = api.runtime.sendMessage.bind(api.runtime);
            api.runtime.sendMessage = function(msg) {
              const p = orig(msg);
              if (msg && (msg.type === 'setStayDuration' || msg.type === 'setTheme')) {
                return p.then(res => new Promise(r => setTimeout(() => r(res), 600)));
              }
              return p;
            };
          })()`);

          const results = [];
          for (const stayVal of ['4h', '7d', 'browser']) {
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('#stay', 10000);
            await selectStay(popup, stayVal);
            if (stayVal === '4h') {
              await popup.eval(`(function(){
                const el = document.querySelector('#theme');
                el.value = 'dark';
                el.dispatchEvent(new Event('change', { bubbles: true }));
              })()`);
            }
            await popup.click('[data-act=back]');
            const left = await waitUntil(async () => await popup.eval(`!document.querySelector('#stay')`), 5000, 50);
            expect(left, `Did not leave Settings for ${stayVal}`);
            await sleep(950);

            const jumpedBack = await popup.eval(`Boolean(document.querySelector('#stay'))`);
            expect(!jumpedBack, `Late reply jumped popup back to Settings for ${stayVal}`);
            const sess = await getSession(popup, ['stayDuration', 'lockAt']);
            const loc = await getLocal(popup, ['prefs']);
            expect(sess.stayDuration === stayVal, `Expected session stayDuration=${stayVal}, got ${sess.stayDuration}`);
            expect(loc.prefs?.stayDuration === stayVal, `Expected persisted prefs.stayDuration=${stayVal}, got ${loc.prefs?.stayDuration}`);
            if (stayVal === 'browser') {
              expect(sess.lockAt === null, `Expected lockAt=null for browser, got ${sess.lockAt}`);
            }
            if (stayVal === '4h') {
              expect(loc.prefs?.theme === 'dark', `Expected persisted theme=dark, got ${loc.prefs?.theme}`);
            }
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('#stay', 10000);
            const uiStay = await popup.eval(`document.querySelector('#stay')?.value || ''`);
            const uiTheme = await popup.eval(`document.querySelector('#theme')?.value || ''`);
            expect(uiStay === stayVal, `Reopened Settings showed stay=${uiStay}, expected ${stayVal}`);
            if (stayVal === '4h') expect(uiTheme === 'dark', `Reopened Settings showed theme=${uiTheme}, expected dark`);
            await popup.click('[data-act=back]');
            await waitUntil(async () => await popup.eval(`!document.querySelector('#stay')`), 5000, 50);
            results.push(stayVal);
          }

          return `Verified delayed-reply leave for [${results.join(', ')}] + dark theme; no jump back; persisted`;
        }, { useSmallDisk: false });
      });
    }

    // -----------------------------------------------------------------------
    // Group: dead-session-unlock (B1-B7, normal disk)
    // -----------------------------------------------------------------------
    if (shouldRun('dead-session-unlock')) {
      const b1Acct = await createOneAccount(app, {
        email: `qa.b1.${tag}@example.test`,
        password: 'QaB1-Master-Password-2026!',
        items: basicItems('B1'),
      });
      const b2Acct = await createOneAccount(app, {
        email: `qa.b2.${tag}@example.test`,
        password: 'QaB2-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('B2'),
      });
      const b3Acct = await createOneAccount(app, {
        email: `qa.b3.${tag}@example.test`,
        password: 'QaB3-Master-Password-2026!',
        items: basicItems('B3'),
      });
      const b4Acct = await createOneAccount(app, {
        email: `qa.b4.${tag}@example.test`,
        password: 'QaB4-Master-Password-2026!',
        items: basicItems('B4'),
      });
      const b5Acct = await createOneAccount(app, {
        email: `qa.b5.${tag}@example.test`,
        password: 'QaB5-Master-Password-2026!',
        items: basicItems('B5'),
      });
      const b6Acct = await createOneAccount(app, {
        email: `qa.b6.${tag}@example.test`,
        password: 'QaB6-Master-Password-2026!',
        items: basicItems('B6'),
      });
      const b7Acct = await createOneAccount(app, {
        email: `qa.b7.${tag}@example.test`,
        password: 'QaB7-Master-Password-2026!',
        v2: true,
        totp: true,
        items: basicItems('B7'),
      });

      const lockAndDeauth = async (page, acct, alsoDisable = false) => {
        await connectViaUi(page, proxy.url, acct, '4h');
        await lockViaUi(page);
        if (alsoDisable) await adminUser(VW_URL, acct.email, 'disable');
        await adminUser(VW_URL, acct.email, 'deauth');
      };

      // B1: first right password opens and syncs, no second prompt (must FAIL on 5076005!)
      await check('b1-dead-session-unlock-once', 'Dead session while locked: first right password opens and syncs, no second prompt', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b1Acct);
          // Add a fresh item on server while locked to prove sync actually ran
          await postCipher(app, b1Acct.accessToken, b1Acct.userKey, {
            name: 'B1 Fresh Server Item',
            username: 'b1.fresh@example.test',
            password: 'Pw-B1-Fresh!',
            uri: 'https://b1-fresh.example.test',
          }, false).catch(() => {});
          // Note: deauth killed b1Acct.accessToken, so also track syncedAt increase instead
          const beforeSyncAt = (await getLocal(popup, ['syncCache'])).syncCache?.syncedAt || 0;
          await sleep(100);

          await popup.fill('#mp', b1Acct.password);
          await popup.click('#uf button[type=submit]');
          const ok = await waitUntil(async () => {
            const st = await getState(popup);
            if (st?.state?.screen === 'unlocked') {
              const after = (await getLocal(popup, ['syncCache'])).syncCache?.syncedAt || 0;
              return after > beforeSyncAt;
            }
            return false;
          }, 15000, 150);
          await sleep(1500);
          const stFinal = await getState(popup);
          const afterSyncAt = (await getLocal(popup, ['syncCache'])).syncCache?.syncedAt || 0;
          expect(ok && stFinal?.state?.screen === 'unlocked', `Did not open & sync on first right password; screen=${stFinal?.state?.screen} reason=${stFinal?.state?.lockReason?.kind} syncDelta=${afterSyncAt - beforeSyncAt}`);
          expect(afterSyncAt > beforeSyncAt, `syncCache.syncedAt did not advance (before=${beforeSyncAt} after=${afterSyncAt})`);
          return `Opened & synced on first right password (syncDelta=${afterSyncAt - beforeSyncAt}ms), no second prompt`;
        }, { useSmallDisk: false });
      });

      // B2: with two-step on: code screen, then open
      await check('b2-dead-session-unlock-2fa', 'Dead session while locked (2FA): shows code screen without opening, then opens after TOTP', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b2Acct);
          await popup.eval(`(() => {
            const api = globalThis.browser ?? globalThis.chrome;
            window.__qaKeyEverSeen = false;
            api.storage.onChanged.addListener((c, a) => {
              if (a === 'session' && c.userKeyB64 && c.userKeyB64.newValue) window.__qaKeyEverSeen = true;
            });
          })()`);
          await popup.fill('#mp', b2Acct.password);
          await popup.click('#uf button[type=submit]');
          await popup.waitForSelector('#tf', 20000);
          const keyBefore2fa = await popup.eval(`Boolean(window.__qaKeyEverSeen)`);
          expect(!keyBefore2fa, 'Session key appeared BEFORE entering 2FA code!');

          const code = await getFreshTotp(b2Acct);
          await popup.fill('#totp', code);
          await popup.click('#tf button[type=submit]');
          const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 25000, 150);
          expect(opened, `Did not open after valid 2FA code; body=${(await bodyText(popup)).slice(0, 200)}`);
          return 'Showed #tf without opening vault prematurely, then unlocked & synced after TOTP';
        }, { useSmallDisk: false });
      });

      // B3: wrong password -> normal wrong-password message
      await check('b3-dead-session-unlock-wrong-pw', 'Dead session while locked: wrong password shows normal wrong-password message', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b3Acct);
          await popup.fill('#mp', 'TotallyWrong-Password-999!');
          await popup.click('#uf button[type=submit]');
          const sawWrong = await waitUntil(async () => /didn’t open the vault/i.test(await bodyText(popup)), 15000, 150);
          const st = await getState(popup);
          const sess = await getSession(popup, ['userKeyB64']);
          expect(sawWrong, `Expected wrong-password message; body=${(await bodyText(popup)).slice(0, 220)}`);
          expect(st?.state?.screen === 'locked' && !sess.userKeyB64, 'Wrong password opened vault or left key');
          return 'Normal wrong-password message shown, stayed locked, no key';
        }, { useSmallDisk: false });
      });

      // B4: account disabled while locked -> disabled at FIRST try, key never written
      await check('b4-dead-session-unlock-disabled', 'Dead session + disabled while locked: disabled at first try, key never seen', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b4Acct, true);
          await popup.eval(`(() => {
            const api = globalThis.browser ?? globalThis.chrome;
            window.__qaKeyEverSeen = false;
            api.storage.onChanged.addListener((c, a) => {
              if (a === 'session' && c.userKeyB64 && c.userKeyB64.newValue) window.__qaKeyEverSeen = true;
            });
            window.__qaKeyPoll = setInterval(async () => {
              try { if ((await api.storage.session.get('userKeyB64')).userKeyB64) window.__qaKeyEverSeen = true; } catch {}
            }, 15);
          })()`);
          await popup.fill('#mp', b4Acct.password);
          await popup.click('#uf button[type=submit]');
          const sawDisabled = await waitUntil(async () => (await bodyText(popup)).includes(DISABLED_TEXT), 15000, 150);
          const everSeen = await popup.eval(`(() => { clearInterval(window.__qaKeyPoll); return Boolean(window.__qaKeyEverSeen); })()`);
          expect(sawDisabled, `Expected disabled message on first try; body=${(await bodyText(popup)).slice(0, 220)}`);
          expect(!everSeen, 'Session key appeared transiently for disabled account!');
          return 'Disabled message on FIRST try, session key never seen';
        }, { useSmallDisk: false });
      });

      // B5: server down -> opens offline
      await check('b5-dead-session-unlock-offline', 'Dead session while locked + server down: opens cached vault offline', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b5Acct);
          proxy.setConfig({ offline: true });
          await popup.fill('#mp', b5Acct.password);
          await popup.click('#uf button[type=submit]');
          const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 20000, 150);
          const st = await getState(popup);
          expect(opened, `Did not open offline; body=${(await bodyText(popup)).slice(0, 220)}`);
          expect(st?.state?.items?.length === 2, `Expected 2 cached items, got ${st?.state?.items?.length}`);
          expect(st?.state?.serverNote?.kind === 'offline', `Expected offline note, got ${JSON.stringify(st?.state?.serverNote)}`);
          return 'Opened cached vault offline (2 items, offline note shown)';
        }, { useSmallDisk: false });
      });

      // B6: server accepts and never answers -> measure exact time until saved vault opens (both background and visible list)
      await check('b6-dead-session-unlock-hang-time', 'Dead session while locked + server hangs on refresh: measure bg and visible time until saved vault opens', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b6Acct);
          proxy.setConfig({ hangRefresh: true });
          // Install in-page timers before clicking Unlock so visible #list time is measured without IPC interference
          await popup.eval(`(() => {
            const api = globalThis.browser ?? globalThis.chrome;
            window.__qaB6 = { t0: 0, uiListMs: null, keySetMs: null };
            const checkList = () => {
              if (window.__qaB6.t0 > 0 && window.__qaB6.uiListMs === null) {
                if (document.querySelector('#list') && document.querySelectorAll('#list .row').length >= 2) {
                  window.__qaB6.uiListMs = Math.round(performance.now() - window.__qaB6.t0);
                }
              }
            };
            const obs = new MutationObserver(checkList);
            obs.observe(document.body, { childList: true, subtree: true });
            window.__qaB6Timer = setInterval(checkList, 25);
            window.__qaB6Obs = obs;
            api.storage.onChanged.addListener((c, a) => {
              if (a === 'session' && c.userKeyB64 && c.userKeyB64.newValue && window.__qaB6.t0 > 0 && window.__qaB6.keySetMs === null) {
                window.__qaB6.keySetMs = Math.round(performance.now() - window.__qaB6.t0);
              }
            });
            window.__qaB6KeyTimer = setInterval(async () => {
              if (window.__qaB6.t0 > 0 && window.__qaB6.keySetMs === null) {
                try {
                  const s = await api.storage.session.get('userKeyB64');
                  if (s.userKeyB64 && window.__qaB6.keySetMs === null) {
                    window.__qaB6.keySetMs = Math.round(performance.now() - window.__qaB6.t0);
                  }
                } catch {}
              }
            }, 50);
          })()`);
          await popup.fill('#mp', b6Acct.password);
          const t0 = Date.now();
          await popup.eval('window.__qaB6.t0 = performance.now()');
          await popup.click('#uf button[type=submit]');

          let bgOpenMs = null;
          const settled = await waitUntil(async () => {
            if (bgOpenMs === null) {
              const st = await getState(popup);
              if (st?.state?.screen === 'unlocked') bgOpenMs = Date.now() - t0;
            }
            const m = await popup.eval('window.__qaB6');
            return bgOpenMs !== null && m && m.uiListMs !== null;
          }, 45000, 100);
          const totalMs = Date.now() - t0;
          const metrics = await popup.eval(`(() => {
            clearInterval(window.__qaB6Timer);
            clearInterval(window.__qaB6KeyTimer);
            try { window.__qaB6Obs.disconnect(); } catch {}
            return window.__qaB6;
          })()`);
          const st = await getState(popup);
          expect(settled, `Saved vault did not fully appear after hanging refresh (total=${totalMs}ms bgOpenMs=${bgOpenMs} uiListMs=${metrics?.uiListMs} keySetMs=${metrics?.keySetMs})`);
          expect(st?.state?.items?.length === 2, `Expected 2 items, got ${st?.state?.items?.length}`);
          return `bgOpenMs=${bgOpenMs}ms; uiListMs=${metrics.uiListMs}ms; keySetMs=${metrics.keySetMs}ms (${TEST_LABEL}; note=${st?.state?.serverNote?.kind || 'none'})`;
        }, { useSmallDisk: false });
      });

      // B7: Back during the new token check (2FA delayed reply) -> stays locked, next try works
      await check('b7-dead-session-unlock-back', 'Dead session while locked: Back during delayed new token check stays locked, next try works', async () => {
        return await withFreshBrowser(async ({ popup }) => {
          await lockAndDeauth(popup, b7Acct);
          await popup.fill('#mp', b7Acct.password);
          await popup.click('#uf button[type=submit]');
          await popup.waitForSelector('#tf', 20000);

          const code1 = await getFreshTotp(b7Acct);
          const mark = proxy.mark();
          proxy.setConfig({ delayTokenResponseMs: 3500 });
          await popup.fill('#totp', code1);
          await popup.click('#tf button[type=submit]');
          const inFlight = await waitUntil(async () => {
            return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
          }, 15000, 100);
          expect(inFlight, 'Delayed token check did not reach Vaultwarden with 200');
          await popup.click('[data-act=cancel2fa]');
          await sleep(4500);

          const stAfterBack = await getState(popup);
          const sessAfterBack = await getSession(popup, ['userKeyB64']);
          expect(stAfterBack?.state?.screen === 'locked' && !sessAfterBack.userKeyB64, `Did not stay locked after Back; screen=${stAfterBack?.state?.screen} key=${Boolean(sessAfterBack.userKeyB64)}`);

          // Next try with fresh TOTP step works cleanly
          proxy.reset();
          await popup.waitForSelector('#uf', 10000);
          await popup.fill('#mp', b7Acct.password);
          await popup.click('#uf button[type=submit]');
          await popup.waitForSelector('#tf', 20000);
          const code2 = await getFreshTotp(b7Acct);
          await popup.fill('#totp', code2);
          await popup.click('#tf button[type=submit]');
          const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 25000, 150);
          expect(opened, 'Next try after Back did not unlock vault');
          return 'Stayed locked after Back during delayed token check; next try unlocked cleanly';
        }, { useSmallDisk: false });
      }, 180000);
    }

    // -----------------------------------------------------------------------
    // Group: reset-safety (D1-D5)
    // -----------------------------------------------------------------------
    if (shouldRun('reset-safety')) {
      const d1Acct = await createOneAccount(app, {
        email: `qa.d1.${tag}@example.test`,
        password: 'QaD1-Master-Password-2026!',
        items: basicItems('D1'),
      });
      const d2Acct = await createOneAccount(app, {
        email: `qa.d2.${tag}@example.test`,
        password: 'QaD2-Master-Password-2026!',
        items: basicItems('D2'),
      });
      const d3Acct = await createOneAccount(app, {
        email: `qa.d3.${tag}@example.test`,
        password: 'QaD3-Master-Password-2026!',
        items: basicItems('D3'),
      });
      const d4Acct = await createOneAccount(app, {
        email: `qa.d4.${tag}@example.test`,
        password: 'QaD4-Master-Password-2026!',
        items: basicItems('D4'),
      });
      const d5Acct = await createOneAccount(app, {
        email: `qa.d5.${tag}@example.test`,
        password: 'QaD5-Master-Password-2026!',
        items: basicItems('D5'),
      });
      const d6Acct = await createOneAccount(app, {
        email: `qa.d6.${tag}@example.test`,
        password: 'QaD6-Master-Password-2026!',
        items: basicItems('D6'),
      });
      const d7Acct = await createOneAccount(app, {
        email: `qa.d7.${tag}@example.test`,
        password: 'QaD7-Master-Password-2026!',
        items: basicItems('D7'),
      });

      const getServerCipherIds = async (acct) => {
        const res = await fetchT(`${VW_URL}/api/sync`, { headers: { Authorization: `Bearer ${acct.accessToken}` } });
        expect(res.ok, `GET /api/sync failed: ${res.status}`);
        const json = await res.json();
        return (json.ciphers || []).map((c) => c.id).sort();
      };

      // Helper to load popup.html with initial getState returning error twice so Reset appears naturally in UI
      const openUnreadableTab = async (session, ownerPage) => {
        const preloadFn = `function() {
          const patch = () => {
            const api = globalThis.browser ?? globalThis.chrome;
            if (!api || !api.runtime) return false;
            if (window.__qaFailPatched) return true;
            window.__qaFailPatched = true;
            const orig = api.runtime.sendMessage.bind(api.runtime);
            let fails = 2;
            const wrapped = function(msg) {
              window.__qaSendCount = (window.__qaSendCount || 0) + 1;
              if (msg && msg.type === 'getState' && fails > 0) {
                fails--;
                return Promise.resolve({ ok: false, error: 'Simulated read failure' });
              }
              return orig(msg);
            };
            try { api.runtime.sendMessage = wrapped; }
            catch { Object.defineProperty(api.runtime, 'sendMessage', { value: wrapped, configurable: true, writable: true }); }
            return true;
          };
          window.__qaPreloadDiag = { href: location.href, hasBrowser: Boolean(globalThis.browser), hasChrome: Boolean(globalThis.chrome), patched: patch() };
          if (!window.__qaPreloadDiag.patched) {
            let origBrowser = globalThis.browser;
            try {
              Object.defineProperty(globalThis, 'browser', {
                configurable: true,
                get() { return origBrowser; },
                set(v) { origBrowser = v; try { window.__qaPreloadDiag.patched = patch(); } catch {} },
              });
            } catch {}
          }
        }`;
        if (BROWSER === 'chrome') {
          const cdp = session.cdp;
          const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
          const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
          await cdp.send('Page.enable', {}, sessionId);
          await cdp.send('Runtime.enable', {}, sessionId);
          await cdp.send('Emulation.setDeviceMetricsOverride', { width: 400, height: 600, deviceScaleFactor: 1, mobile: false }, sessionId);
          await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
            source: `(${preloadFn})()`,
          }, sessionId);
          const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
          await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/popup.html` }, sessionId);
          await loaded;
          const p = session.makeChromePage({ targetId, sessionId });
          await p.waitForSelector('[data-act=retryInit]', 10000);
          return p;
        }
        // Firefox BiDi forbids preload scripts on privileged moz-extension:// contexts.
        // Open popup.html#unreadable (passes isAllowedSender; hash-gated script in extCopy
        // returns two simulated getState read failures before forwarding normally).
        const p = await openExtraExtensionPage(session, ownerPage, 'popup.html#unreadable');
        await p.waitForSelector('[data-act=retryInit]', 10000);
        return p;
      };

      // D1: Reset while a sync is running -> old data must NOT come back, new sign-in works, server vault untouched
      await check('d1-reset-during-sync', 'Reset while sync is running: old data does not return, new sign-in works, server untouched', async () => {
        const beforeIds = await getServerCipherIds(d1Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          try {
            await connectViaUi(tabA, proxy.url, d1Acct, '4h');
            const tabB = await openUnreadableTab(session, tabA);
            await tabB.click('[data-act=retryInit]');
            await tabB.waitForSelector('[data-act=armReset]', 10000);

            // Start a slow sync in Tab A (delayed 5s in FaultProxy)
            const mark = proxy.mark();
            proxy.setConfig({ delaySyncMs: 5000 });
            await tabA.click('.foot [data-act=sync]');
            const syncInFlight = await waitUntil(async () => {
              return proxy.requestsSince(mark).some((r) => r.path === '/api/sync');
            }, 10000, 100);
            expect(syncInFlight, 'Sync did not hit proxy before Reset');

            // Reset in Tab B while sync is still running
            await tabB.click('[data-act=armReset]');
            await tabB.waitForSelector('[data-act=confirmReset]', 5000);
            await tabB.click('[data-act=confirmReset]');
            await tabB.waitForSelector('#sf', 10000);

            // Wait until delayed sync finishes and settles
            await sleep(6000);
            const loc = await getLocal(tabB, ['account', 'syncCache', 'stateEpoch']);
            const sess = await getSession(tabB, ['userKeyB64']);
            process.stdout.write(`[INFO] d1 afterDelayedSync: localKeys=${JSON.stringify(Object.keys(loc))} stateEpoch=${loc.stateEpoch} hasKey=${Boolean(sess.userKeyB64)}\n`);
            expect(!loc.account && !loc.syncCache, `Old data came back after sync finished! keys=${JSON.stringify(Object.keys(loc))}`);
            expect(!sess.userKeyB64, 'Session key came back after Reset during sync!');

            // New sign-in works cleanly
            proxy.reset();
            await connectViaUi(tabB, proxy.url, d1Acct, '4h');
            const afterIds = await getServerCipherIds(d1Acct);
            expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
            return `Reset mid-sync stayed clean, new sign-in worked, server vault untouched (${afterIds.length} items)`;
          } finally {
            proxy.reset();
          }
        }, { useSmallDisk: false });
      }, 150000);

      // D2: Reset after unfinished sign-out -> old data does not return, new sign-in works, server untouched
      await check('d2-reset-after-unfinished-signout', 'Reset after unfinished sign-out: old data gone, new sign-in works, server untouched', async () => {
        const beforeIds = await getServerCipherIds(d2Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, d2Acct, '4h');
          await fillUntilBrowserRefuses(tabA);
          await tabA.click('.foot [data-act=settings]');
          await tabA.waitForSelector('[data-act=signOut]', 10000);
          await tabA.click('[data-act=signOut]');
          await sleep(800);
          freeSmallDisk();

          // Open recovery tab hitting unreadable twice and run Reset
          const tabB = await openUnreadableTab(session, tabA);
          await tabB.click('[data-act=retryInit]');
          await tabB.waitForSelector('[data-act=armReset]', 10000);
          await tabB.click('[data-act=armReset]');
          await tabB.waitForSelector('[data-act=confirmReset]', 5000);
          await tabB.click('[data-act=confirmReset]');
          await tabB.waitForSelector('#sf', 10000);
          await sleep(500);

          const loc = await getLocal(tabB, ['account', 'syncCache', 'signingOut']);
          const sess = await getSession(tabB, ['userKeyB64']);
          expect(!loc.account && !loc.syncCache && !loc.signingOut, `Old data remained after Reset: ${JSON.stringify(Object.keys(loc))}`);
          expect(!sess.userKeyB64, 'Session key remained after Reset');

          await connectViaUi(tabB, proxy.url, d2Acct, '4h');
          const afterIds = await getServerCipherIds(d2Acct);
          expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
          return `Reset after unfinished sign-out cleared all local keys, new sign-in worked, server untouched (${afterIds.length} items)`;
        });
      }, 150000);

      // D3: Reset while a sign-in is running (MUST FAIL on eb8d071 because epoch 0 === 0 writes account back!)
      await check('d3-reset-during-signin', 'Reset while sign-in is running: in-flight sign-in must not bring account back', async () => {
        const beforeIds = await getServerCipherIds(d3Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          try {
            // Prepare Tab B already armed at Confirm Reset before starting delayed sign-in
            const tabB = await openUnreadableTab(session, tabA);
            await tabB.click('[data-act=retryInit]');
            await tabB.waitForSelector('[data-act=armReset]', 10000);
            await tabB.click('[data-act=armReset]');
            await tabB.waitForSelector('[data-act=confirmReset]', 5000);

            // Start sign-in in Tab A with token response delayed 5s
            await tabA.waitForSelector('#sf', 10000);
            await tabA.fill('#srv', proxy.url);
            await tabA.fill('#em', d3Acct.email);
            await tabA.fill('#mp', d3Acct.password);
            const mark = proxy.mark();
            proxy.setConfig({ delayTokenResponseMs: 5000 });
            const tSubmit = Date.now();
            await tabA.click('#sf button[type=submit]');
            const tokenInFlight = await waitUntil(async () => {
              return proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200);
            }, 15000, 50);
            const tToken200 = Date.now() - tSubmit;
            expect(tokenInFlight, 'Sign-in token request did not reach Vaultwarden with 200');

            // Reset in Tab B while Tab A's sign-in is still in flight
            const tResetClick = Date.now() - tSubmit;
            await tabB.click('[data-act=confirmReset]');
            await tabB.waitForSelector('#sf', 10000);
            const tResetDone = Date.now() - tSubmit;
            const postResetLoc = await getLocal(tabB, ['account', 'syncCache', 'stateEpoch']);
            const postResetSess = await getSession(tabB, ['userKeyB64']);
            process.stdout.write(`[INFO] d3 timing: token200=${tToken200}ms resetClick=${tResetClick}ms resetDone=${tResetDone}ms reqs=${JSON.stringify(proxy.requestsSince(mark))}\n`);
            process.stdout.write(`[INFO] d3 rightAfterReset: localKeys=${JSON.stringify(Object.keys(postResetLoc))} stateEpoch=${postResetLoc.stateEpoch} hasKey=${Boolean(postResetSess.userKeyB64)}\n`);

            // Wait for the delayed sign-in reply to arrive and settle
            await sleep(7500);
            const tabAText = (await bodyText(tabA)).slice(0, 180);
            const loc = await getLocal(tabB, ['account', 'syncCache', 'stateEpoch']);
            const sess = await getSession(tabB, ['userKeyB64']);
            process.stdout.write(`[INFO] d3 afterDelayedSignIn: elapsed=${Date.now() - tSubmit}ms localKeys=${JSON.stringify(Object.keys(loc))} accountEmail=${loc.account?.email || 'none'} stateEpoch=${loc.stateEpoch} hasKey=${Boolean(sess.userKeyB64)} reqs=${JSON.stringify(proxy.requestsSince(mark))} tabA="${tabAText}"\n`);
            expect(!loc.account && !loc.syncCache, `In-flight sign-in brought account back after Reset! email=${loc.account?.email} keys=${JSON.stringify(Object.keys(loc))}`);
            expect(!sess.userKeyB64, 'In-flight sign-in brought userKeyB64 back after Reset!');

            // Fresh sign-in works cleanly and server vault untouched
            proxy.reset();
            await connectViaUi(tabB, proxy.url, d3Acct, '4h');
            const afterIds = await getServerCipherIds(d3Acct);
            expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
            return `Reset mid-sign-in stayed empty (${TEST_LABEL}), fresh sign-in worked, server vault untouched (${afterIds.length} items)`;
          } finally {
            proxy.reset();
          }
        }, { useSmallDisk: false });
      }, 150000);

      // D4: Reset twice in a row -> stays clean, new sign-in works, server untouched
      await check('d4-reset-twice', 'Reset twice in a row: stays empty, new sign-in works, server untouched', async () => {
        const beforeIds = await getServerCipherIds(d4Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, d4Acct, '4h');
          for (let i = 1; i <= 2; i++) {
            const tabB = await openUnreadableTab(session, tabA);
            await tabB.click('[data-act=retryInit]');
            await tabB.waitForSelector('[data-act=armReset]', 10000);
            await tabB.click('[data-act=armReset]');
            await tabB.waitForSelector('[data-act=confirmReset]', 5000);
            await tabB.click('[data-act=confirmReset]');
            await tabB.waitForSelector('#sf', 10000);
            const loc = await getLocal(tabB, ['account', 'syncCache', 'signingOut']);
            const sess = await getSession(tabB, ['userKeyB64']);
            expect(!loc.account && !loc.syncCache && !loc.signingOut && !sess.userKeyB64, `Data remained after Reset #${i}`);
          }
          await tabA.eval('location.reload()');
          await tabA.waitForSelector('#sf', 10000);
          await connectViaUi(tabA, proxy.url, d4Acct, '4h');
          const afterIds = await getServerCipherIds(d4Acct);
          expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
          return `Reset twice in a row stayed empty, new sign-in worked, server untouched (${afterIds.length} items)`;
        }, { useSmallDisk: false });
      }, 150000);

      // D5: Reset with a second normal tab open -> other tab does not restore old data, new sign-in works
      await check('d5-reset-with-second-tab', 'Reset with second open tab: storage stays empty, other tab sees setup, server untouched', async () => {
        const beforeIds = await getServerCipherIds(d5Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, d5Acct, '4h');
          const tabC = await openExtraExtensionPage(session, tabA, 'popup.html');
          await tabC.waitForSelector('#list', 10000);

          const tabB = await openUnreadableTab(session, tabA);
          await tabB.click('[data-act=retryInit]');
          await tabB.waitForSelector('[data-act=armReset]', 10000);
          await tabB.click('[data-act=armReset]');
          await tabB.waitForSelector('[data-act=confirmReset]', 5000);
          await tabB.click('[data-act=confirmReset]');
          await tabB.waitForSelector('#sf', 10000);
          await sleep(1000);

          // Check state across tabs without letting the old open tab resurrect data
          const stC = await getState(tabC);
          const loc = await getLocal(tabB, ['account', 'syncCache']);
          const sess = await getSession(tabB, ['userKeyB64']);
          expect(!loc.account && !loc.syncCache && !sess.userKeyB64, `Data remained after Reset with 2nd tab open: local=${JSON.stringify(Object.keys(loc))} hasKey=${Boolean(sess.userKeyB64)}`);
          expect(stC?.state?.screen === 'setup', `Second tab getState did not show setup; got ${stC?.state?.screen}`);

          await connectViaUi(tabB, proxy.url, d5Acct, '4h');
          const afterIds = await getServerCipherIds(d5Acct);
          expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
          return `Reset with 2nd tab open cleared storage, 2nd tab saw setup, new sign-in worked, server untouched (${afterIds.length} items)`;
        }, { useSmallDisk: false });
      }, 150000);

      // D6: Reset with disk still full -> honest message, unlocking blocked, data removed once there is room, server untouched
      await check('d6-reset-full-disk', 'Reset with full disk: honest message, unlocking blocked, clears once space is free, server untouched', async () => {
        const RESET_FAILED_TEXT = 'notchkey couldn’t clear its data on this computer. Remove and add the extension in your browser to start fresh. Your vault on the server isn’t touched.';
        const beforeIds = await getServerCipherIds(d6Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          try {
            await connectViaUi(tabA, proxy.url, d6Acct, '4h');
            await fillUntilBrowserRefuses(tabA);
            topUpSmallDisk();

            const tabB = await openUnreadableTab(session, tabA);
            await tabB.click('[data-act=retryInit]');
            await tabB.waitForSelector('[data-act=armReset]', 10000);
            await tabB.click('[data-act=armReset]');
            await tabB.waitForSelector('[data-act=confirmReset]', 5000);
            await tabB.click('[data-act=confirmReset]');

            let outcome = '';
            const gotOutcome = await waitUntil(async () => {
              const t = await bodyText(tabB);
              if (t.includes(RESET_FAILED_TEXT)) {
                outcome = 'failed_msg';
                return true;
              }
              if (await tabB.eval(`Boolean(document.querySelector('#sf'))`)) {
                outcome = 'cleared';
                return true;
              }
              return false;
            }, 10000, 150);
            expect(gotOutcome && outcome, `Unexpected Reset outcome on full disk; body="${(await bodyText(tabB)).slice(0, 220)}"`);
            const afterResetKeys = Object.keys(await getLocal(tabB).catch(() => ({})));
            process.stdout.write(`[INFO] d6 fullDiskOutcome=${outcome} localKeys=${JSON.stringify(afterResetKeys)}\n`);

            const sessAfterReset = await getSession(tabB, ['userKeyB64']);
            expect(!sessAfterReset.userKeyB64, 'Session key remained after Reset on full disk!');

            if (outcome === 'failed_msg') {
              // Unlocking MUST stay blocked while disk is still full
              await tabA.eval('location.reload()');
              await sleep(600);
              const lockVisible = await tabA.eval(`Boolean(document.querySelector('#uf'))`);
              if (lockVisible) {
                await tabA.fill('#mp', d6Acct.password);
                await tabA.click('#uf button[type=submit]');
                await sleep(1000);
              }
              const stBlocked = await getState(tabA);
              const sessBlocked = await getSession(tabA, ['userKeyB64']);
              process.stdout.write(`[INFO] d6 whileFullUnlockAttempt: lockVisible=${lockVisible} screen=${stBlocked?.state?.screen} hasKey=${Boolean(sessBlocked.userKeyB64)}\n`);
              expect(stBlocked?.state?.screen !== 'unlocked' && !sessBlocked.userKeyB64, `Unlock opened vault after failed Reset! screen=${stBlocked?.state?.screen} hasKey=${Boolean(sessBlocked.userKeyB64)}`);
            }

            // Free space and verify removal completes cleanly to setup
            freeSmallDisk();
            await tabA.eval('location.reload()');
            const atSetup = await waitUntil(async () => (await getState(tabA))?.state?.screen === 'setup', 15000, 200);
            expect(atSetup, `Did not clear to setup once space returned; screen=${(await getState(tabA))?.state?.screen}`);
            const loc = await getLocal(tabA, ['account', 'syncCache', 'signingOut']);
            const sess = await getSession(tabA, ['userKeyB64']);
            expect(!loc.account && !loc.syncCache && !loc.signingOut && !sess.userKeyB64, `Leftover data after freeing disk: local=${JSON.stringify(Object.keys(loc))} hasKey=${Boolean(sess.userKeyB64)}`);

            await connectViaUi(tabA, proxy.url, d6Acct, '4h');
            const afterIds = await getServerCipherIds(d6Acct);
            expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
            return `outcome=${outcome}; keyCleared=true; unlockBlocked=${outcome === 'failed_msg' ? 'YES' : 'n/a (cleared immediately)'}; clearedAfterFree=true; newSignInOk=true; serverUntouched=${afterIds.length}`;
          } finally {
            freeSmallDisk();
          }
        });
      }, 150000);

      // D7: Reset when background does not answer resetLocal -> popup fallback clears storage, bumps epoch, fresh sign-in works
      await check('d7-reset-bg-no-answer', 'Reset with unanswered background: popup fallback clears storage, bumps stateEpoch, server untouched', async () => {
        const beforeIds = await getServerCipherIds(d7Acct);
        return await withFreshBrowser(async ({ session, popup: tabA }) => {
          await connectViaUi(tabA, proxy.url, d7Acct, '4h');
          const tabB = await openUnreadableTab(session, tabA);
          await tabB.click('[data-act=retryInit]');
          await tabB.waitForSelector('[data-act=armReset]', 10000);
          await tabB.click('[data-act=armReset]');
          await tabB.waitForSelector('[data-act=confirmReset]', 5000);

          // Drop ONLY resetLocal reply in tabB to simulate a stopped/unresponsive background
          await tabB.eval(`(() => {
            const api = globalThis.browser ?? globalThis.chrome;
            const orig = api.runtime.sendMessage.bind(api.runtime);
            api.runtime.sendMessage = function(msg) {
              if (msg && msg.type === 'resetLocal') return Promise.resolve(undefined);
              return orig(msg);
            };
          })()`);
          await tabB.click('[data-act=confirmReset]');
          await tabB.waitForSelector('#sf', 10000);

          const loc = await getLocal(tabB, ['account', 'syncCache', 'stateEpoch']);
          const sess = await getSession(tabB, ['userKeyB64']);
          expect(!loc.account && !loc.syncCache && !sess.userKeyB64, `Fallback reset left data: local=${JSON.stringify(Object.keys(loc))} hasKey=${Boolean(sess.userKeyB64)}`);
          expect(typeof loc.stateEpoch === 'number' && loc.stateEpoch > 1000000000000, `Expected timestamp stateEpoch bump from fallback, got ${loc.stateEpoch}`);

          await connectViaUi(tabB, proxy.url, d7Acct, '4h');
          const afterIds = await getServerCipherIds(d7Acct);
          expect(JSON.stringify(afterIds) === JSON.stringify(beforeIds), `Server vault changed! before=${beforeIds} after=${afterIds}`);
          return `Fallback cleared storage, bumped stateEpoch=${loc.stateEpoch}, fresh sign-in ok, server untouched (${afterIds.length} items)`;
        }, { useSmallDisk: false });
      }, 150000);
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
