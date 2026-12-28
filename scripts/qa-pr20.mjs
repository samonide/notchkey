/**
 * Independent browser QA harness for notchkey PR 20 (sign-out epoch preservation + PR 18 regression suite).
 * Uses real built extensions, real popup UI, and a throwaway Vaultwarden 1.38.0 server.
 * Made-up accounts only. Never logs secrets, tokens, or local machine paths.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './qa/browser.mjs';
import { KDF, waitForServer } from './qa/seed.mjs';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const BROWSER = arg('--browser', 'chrome');
const GROUP = arg('--group', 'all');
const OUT_PATH = arg('--out', '');
const KILL_ITERS = Number.parseInt(arg('--kill-iters', '5'), 10) || 5;
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const IS_FIREFOX = BROWSER === 'firefox';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return true;
    } catch {}
    await sleep(stepMs);
  }
  return false;
}
function log(msg) {
  process.stdout.write(`[QA-PR20:${BROWSER}:${GROUP}] ${msg}\n`);
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
function withTimeout(name, ms, fn) {
  let timer;
  return Promise.race([
    fn().finally(() => clearTimeout(timer)),
    new Promise((_, rej) => {
      timer = setTimeout(() => rej(new Error(`Timeout (${ms}ms) in ${name}`)), ms);
    }),
  ]);
}

// ---------------------------------------------------------------------------
// Self-contained HTTP proxy to Vaultwarden with holdOnce(pathPrefix) support
// ---------------------------------------------------------------------------
class QaProxy {
  constructor(targetBase) {
    this.targetBase = targetBase.replace(/\/+$/, '');
    this.server = null;
    this.url = '';
    this.holds = [];
  }
  reset() {
    for (const h of this.holds) h.release();
    this.holds = [];
  }
  holdOnce(pathPrefix) {
    let resolveArrived;
    let resolveRelease;
    const arrived = new Promise((r) => { resolveArrived = r; });
    const released = new Promise((r) => { resolveRelease = r; });
    const entry = { pathPrefix, used: false, arrived, released, markArrived: resolveArrived, release: resolveRelease };
    this.holds.push(entry);
    return { arrived, release: resolveRelease };
  }
  async handle(req, res) {
    const reqPath = req.url || '/';
    const hold = this.holds.find((h) => !h.used && reqPath.startsWith(h.pathPrefix));
    if (hold) {
      hold.used = true;
      hold.markArrived();
      await hold.released;
    }
    const targetUrl = new URL(reqPath, this.targetBase);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const headers = { ...req.headers, host: targetUrl.host };
    delete headers['content-length'];
    if (body.length > 0) headers['content-length'] = String(body.length);
    try {
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : body,
        redirect: 'manual',
      });
      const outHeaders = {};
      upstream.headers.forEach((v, k) => {
        if (k.toLowerCase() !== 'content-encoding' && k.toLowerCase() !== 'transfer-encoding') {
          outHeaders[k] = v;
        }
      });
      const data = Buffer.from(await upstream.arrayBuffer());
      outHeaders['content-length'] = String(data.length);
      res.writeHead(upstream.status, outHeaders);
      res.end(data);
    } catch {
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_gateway' }));
      }
    }
  }
  async start() {
    this.server = http.createServer((req, res) => { void this.handle(req, res); });
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', resolve);
    });
    this.url = `http://127.0.0.1:${this.server.address().port}`;
  }
  async stop() {
    this.reset();
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(resolve));
    this.server = null;
  }
}

// ---------------------------------------------------------------------------
// Local HTTP signal server (used only to synchronize SIGKILL right after clear())
// ---------------------------------------------------------------------------
function startSignalServer() {
  let waiters = new Map();
  const server = http.createServer((req, res) => {
    const key = (req.url || '/').split('?')[0];
    const list = waiters.get(key);
    if (list && list.length > 0) {
      waiters.delete(key);
      for (const fn of list) fn();
    }
    res.writeHead(200);
    res.end('ok');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        waitFor(key, timeoutMs = 15000) {
          return new Promise((res, rej) => {
            const t = setTimeout(() => rej(new Error(`Signal ${key} never arrived within ${timeoutMs}ms`)), timeoutMs);
            const arr = waiters.get(key) || [];
            arr.push(() => {
              clearTimeout(t);
              res();
            });
            waiters.set(key, arr);
          });
        },
        close() {
          server.close();
        },
      });
    });
  });
}

// ---------------------------------------------------------------------------
// Extension copy & fault-hook controller (same extDir across restarts = same Chrome extId/OPFS)
// ---------------------------------------------------------------------------
function makeCleanExtCopy(srcDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa20-${BROWSER}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (IS_FIREFOX) {
    const bgPath = path.join(tmp, 'background.js');
    fs.appendFileSync(
      bgPath,
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n",
    );
  }
  return tmp;
}

function buildBgHookSource(signalPort) {
  return `
;(() => {
  const cfg = globalThis.__QA_BG_CFG || {};
  const state = {
    blockBackupDel: Boolean(cfg.blockBackupDel),
    opfsUnavailable: Boolean(cfg.opfsUnavailable),
    failGetState: Number(cfg.failGetState || 0),
    killAfterClear: Boolean(cfg.killAfterClear),
    failMarkReadCount: Number(cfg.failMarkReadCount || 0),
    markReadFailedCount: 0,
    markReadSucceededCount: 0,
    backupDelBlockedCount: 0,
  };
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === '__qaSetBgFault') {
      cfgLoaded = true;
      Object.assign(state, msg.patch || {});
      sendResponse({ ok: true, state: { ...state } });
      return true;
    }
    if (msg && msg.type === '__qaGetBgStats') {
      sendResponse({ ok: true, state: { ...state } });
      return true;
    }
    if (msg && msg.type === 'getState' && state.failGetState > 0) {
      state.failGetState--;
      sendResponse({ ok: false, error: 'Injected read failure' });
      return true;
    }
  });
  let cfgLoaded = false;
  async function loadFileCfg() {
    if (cfgLoaded) return;
    cfgLoaded = true;
    try {
      const res = await fetch(chrome.runtime.getURL('qa-faults.json'), { cache: 'no-store' });
      if (res.ok) {
        const fileCfg = await res.json();
        if (fileCfg && typeof fileCfg === 'object') Object.assign(state, fileCfg);
      }
    } catch {}
  }
  const origDir = navigator.storage.getDirectory.bind(navigator.storage);
  navigator.storage.getDirectory = async () => {
    await loadFileCfg();
    if (state.opfsUnavailable) throw new Error('Injected OPFS unavailable');
    const r = await origDir();
    const origRm = r.removeEntry.bind(r);
    r.removeEntry = async (name) => {
      if (state.blockBackupDel && name === 'nk-backup.json') {
        state.backupDelBlockedCount++;
        throw new Error('Injected nk-backup.json delete failure');
      }
      return origRm(name);
    };
    const origGetFh = r.getFileHandle.bind(r);
    r.getFileHandle = async (name, opts) => {
      if (name === 'nk-signing-out' && !(opts && opts.create)) {
        if (state.failMarkReadCount > 0) {
          state.failMarkReadCount--;
          state.markReadFailedCount++;
          throw new Error('Injected transient nk-signing-out read failure');
        }
        state.markReadSucceededCount++;
      }
      return origGetFh(name, opts);
    };
    return r;
  };
  const origClear = chrome.storage.local.clear.bind(chrome.storage.local);
  chrome.storage.local.clear = async () => {
    await origClear();
    if (state.killAfterClear) {
      state.killAfterClear = false;
      await fetch('http://127.0.0.1:${signalPort}/bg-cleared').catch(() => {});
      await new Promise(() => {});
    }
  };
})();
`;
}

function buildPopupHookSource(signalPort) {
  return `
;(() => {
  const cfg = globalThis.__QA_POPUP_CFG || {};
  if (cfg.dropBg) {
    const origSend = chrome.runtime.sendMessage.bind(chrome.runtime);
    chrome.runtime.sendMessage = async (msg, ...rest) => {
      if (msg && (msg.type === 'getState' || msg.type === 'resetLocal')) {
        throw new Error('Injected background not answering');
      }
      return origSend(msg, ...rest);
    };
  }
  if (cfg.blockBackupDel) {
    const origDir = navigator.storage.getDirectory.bind(navigator.storage);
    navigator.storage.getDirectory = async () => {
      const r = await origDir();
      const origRm = r.removeEntry.bind(r);
      r.removeEntry = async (name) => {
        if (name === 'nk-backup.json') throw new Error('Injected popup nk-backup.json delete failure');
        return origRm(name);
      };
      return r;
    };
  }
  if (cfg.hangFirstLocalGet) {
    let hung = false;
    const origGet = chrome.storage.local.get.bind(chrome.storage.local);
    chrome.storage.local.get = (keys) => {
      if (!hung && Array.isArray(keys) && keys.includes('account') && keys.includes('stateEpoch')) {
        hung = true;
        return new Promise(() => {});
      }
      return origGet(keys);
    };
  }
  if (cfg.killAfterClear) {
    const origClear = chrome.storage.local.clear.bind(chrome.storage.local);
    chrome.storage.local.clear = async () => {
      await origClear();
      await fetch('http://127.0.0.1:${signalPort}/popup-cleared').catch(() => {});
      await new Promise(() => {});
    };
  }
})();
`;
}

function createFaultableExt(srcDir, signalPort) {
  const extDir = makeCleanExtCopy(srcDir);
  const origBg = fs.readFileSync(path.join(extDir, 'background.js'), 'utf8');
  const origPopup = fs.readFileSync(path.join(extDir, 'popup.js'), 'utf8');
  const bgHook = buildBgHookSource(signalPort);
  const popupHook = buildPopupHookSource(signalPort);

  function configure({ bg = null, popup = null } = {}) {
    fs.writeFileSync(
      path.join(extDir, 'qa-faults.json'),
      JSON.stringify({
        blockBackupDel: Boolean(bg?.blockBackupDel),
        opfsUnavailable: Boolean(bg?.opfsUnavailable),
        failMarkReadCount: Number(bg?.failMarkReadCount || 0),
      }),
    );
    fs.writeFileSync(
      path.join(extDir, 'background.js'),
      bg ? `globalThis.__QA_BG_CFG = ${JSON.stringify(bg)};\n${bgHook}\n${origBg}` : origBg,
    );
    fs.writeFileSync(
      path.join(extDir, 'popup.js'),
      popup ? `globalThis.__QA_POPUP_CFG = ${JSON.stringify(popup)};\n${popupHook}\n${origPopup}` : origPopup,
    );
  }
  configure({});
  return { extDir, configure };
}

// ---------------------------------------------------------------------------
// Process lifecycle helpers (clean stop vs SIGKILL)
// ---------------------------------------------------------------------------
async function stopChromeClean(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try {
    if (cdp) {
      await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
      cdp.close();
    }
  } catch {}
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  session.popup = null;
  await sleep(250);
}

async function stopChromeKill(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null; i++) await sleep(50);
  }
  session.popup = null;
  await sleep(250);
}

async function restartBrowser(session, { kill = false, beforeLaunch = null } = {}) {
  if (IS_FIREFOX) {
    await session.stop();
    if (beforeLaunch) beforeLaunch();
    await sleep(300);
    await session.launch();
    return session.popup;
  }
  if (kill) await stopChromeKill(session);
  else await stopChromeClean(session);
  if (beforeLaunch) beforeLaunch();
  await session.launch();
  return session.openPopup();
}

async function openSecondPopup(session) {
  if (!IS_FIREFOX) {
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
    await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/popup.html` }, sessionId);
    await loaded;
    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(
          (r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'Eval error').slice(0, 400),
        );
      }
      return r.result?.value;
    };
    const page = {
      eval: evalJs,
      async wait(expr, timeoutMs = 10000) {
        const end = Date.now() + timeoutMs;
        while (Date.now() < end) {
          try { if (await evalJs('Boolean(' + expr + ')')) return true; } catch {}
          await sleep(60);
        }
        throw new Error('Timed out waiting for: ' + expr);
      },
      async waitForSelector(sel, timeoutMs = 10000) {
        await page.wait('document.querySelector(' + JSON.stringify(sel) + ')', timeoutMs);
      },
      async click(sel) {
        await page.waitForSelector(sel);
        await evalJs(`document.querySelector(${JSON.stringify(sel)}).click()`);
      },
      async close() {
        await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      },
    };
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  // Firefox BiDi second popup tab
  const bidi = session.bidi;
  const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
  const popupUrl = await session.popup.eval(`browser.runtime.getURL('popup.html')`);
  await bidi.send('browsingContext.navigate', { context, url: popupUrl, wait: 'complete' });
  const { unwrapBiDiValue } = await import('./test-browsers.mjs');
  const evalJs = async (expr) => {
    const r = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') {
      throw new Error((r.exceptionDetails?.exception?.description || r.exceptionDetails?.text || 'Eval error').slice(0, 400));
    }
    return unwrapBiDiValue(r.result);
  };
  const page = {
    eval: evalJs,
    async wait(expr, timeoutMs = 10000) {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        try { if (await evalJs('Boolean(' + expr + ')')) return true; } catch {}
        await sleep(60);
      }
      throw new Error('Timed out waiting for: ' + expr);
    },
    async waitForSelector(sel, timeoutMs = 10000) {
      await page.wait('document.querySelector(' + JSON.stringify(sel) + ')', timeoutMs);
    },
    async click(sel) {
      await page.waitForSelector(sel);
      await evalJs(`document.querySelector(${JSON.stringify(sel)}).click()`);
    },
    async close() {
      await bidi.send('browsingContext.close', { context }).catch(() => {});
    },
  };
  await page.waitForSelector('#app');
  await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
  return page;
}

// ---------------------------------------------------------------------------
// Vaultwarden throwaway account & cipher helpers
// ---------------------------------------------------------------------------
async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa-pr20-crypto-${BROWSER}-${GROUP}.mjs`);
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

async function fetchJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, text, json };
}

async function postCipher(app, token, userKey, item) {
  const body = {
    type: 1,
    name: await app.encryptV1(app.utf8ToBytes(item.name), userKey.rawKey),
    login: {
      username: await app.encryptV1(app.utf8ToBytes(item.username), userKey.rawKey),
      password: await app.encryptV1(app.utf8ToBytes(item.password), userKey.rawKey),
      uris: item.uri ? [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), userKey.rawKey), match: null }] : [],
    },
  };
  const r = await fetchJson(VW_URL + '/api/ciphers', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  expect(r.ok, `postCipher failed: ${r.status}`);
}

async function createAccount(app, { email, password, items }) {
  const kdf = KDF.pbkdf2;
  const masterKey = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(masterKey);
  const masterPasswordHash = await app.hashMasterPassword(masterKey, password);
  const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await fetchJson(VW_URL + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA User', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  let emailVerificationToken = ver.text.replace(/^"|"$/g, '');
  if (ver.json && typeof ver.json === 'string') emailVerificationToken = ver.json;
  else if (ver.json && typeof ver.json.token === 'string') emailVerificationToken = ver.json.token;
  const reg = await fetchJson(VW_URL + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA User',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status}`);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: masterPasswordHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = { version: 1, rawKey: rawUserKey };
  for (const item of items) await postCipher(app, tok.accessToken, userKey, item);
  return { email, password, kdf, accessToken: tok.accessToken, userKey };
}

// ---------------------------------------------------------------------------
// Popup UI driving & inspection helpers
// ---------------------------------------------------------------------------
const getState = (p) =>
  p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
const getLocalRaw = (p, keys) =>
  p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(${JSON.stringify(keys)})`).catch(() => ({ err: true }));
const bodyText = (p) =>
  p.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);
const listOpfs = (p) =>
  p.eval(`(async () => {
    if (!navigator.storage?.getDirectory) return [];
    const root = await navigator.storage.getDirectory();
    const out = [];
    for await (const [k] of root.entries()) out.push(k);
    return out.sort();
  })()`);
const readOpfsText = (p, name) =>
  p.eval(`(async (n) => {
    try {
      const root = await navigator.storage.getDirectory();
      const fh = await root.getFileHandle(n);
      const f = await fh.getFile();
      return await f.text();
    } catch { return null; }
  })(${JSON.stringify(name)})`);

async function seedBackupFromLocal(p) {
  return p.eval(`(async () => {
    const all = await chrome.storage.local.get(null);
    const acct = all.account;
    const env = { v: 1, gen: all.storageGen || 0, epoch: all.stateEpoch || 0, deviceId: acct?.deviceId || null, data: all };
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle('nk-backup.json', { create: true });
    const w = await fh.createWritable();
    await w.write(JSON.stringify(env));
    await w.close();
    return { deviceId: env.deviceId, epoch: env.epoch, gen: env.gen };
  })()`);
}

async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await getState(page))?.state?.screen === 'unlocked', 45000, 200);
  expect(ok, `connectViaUi failed for ${acct.email}`);
  await page.waitForSelector('#list', 15000);
}

async function lockViaUi(page) {
  await page.click('.foot [data-act=lock]');
  await page.waitForSelector('#uf', 15000);
}

async function unlockViaUi(page, password) {
  await page.wait(
    `Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`,
    15000,
  );
  await page.fill('#mp', password);
  await page.click('#uf button[type=submit]');
  await page.waitForSelector('#list', 20000);
}

async function signOutViaUi(page) {
  await page.click('.foot [data-act=settings]');
  await page.waitForSelector('[data-act=signOut]', 10000);
  await page.click('[data-act=signOut]');
}

async function driveUnreadableResetViaUi(page) {
  await page.waitForSelector('[data-act=retryInit]', 15000);
  await page.click('[data-act=retryInit]');
  await page.waitForSelector('[data-act=armReset]', 15000);
  await page.click('[data-act=armReset]');
  await page.waitForSelector('[data-act=confirmReset]', 15000);
  await page.click('[data-act=confirmReset]');
}

async function scanCanaries(page, canaries) {
  return page.eval(`((needles) => {
    const html = document.documentElement?.innerHTML || '';
    const text = document.body?.innerText || '';
    const inputs = [...document.querySelectorAll('input,textarea')].map((el) => el.value || '').join('\\n');
    const attrs = [...document.querySelectorAll('[data-x],[data-item-id],[title],[aria-label]')]
      .map((el) => [el.getAttribute('data-x'), el.getAttribute('data-item-id'), el.getAttribute('title'), el.getAttribute('aria-label')].filter(Boolean).join(' '))
      .join('\\n');
    const hay = html + '\\n' + text + '\\n' + inputs + '\\n' + attrs;
    return needles.filter((n) => n && hay.includes(n));
  })(${JSON.stringify(canaries)})`);
}

async function withSession(extDir, fn) {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa20-prof-${BROWSER}-`));
  let session = null;
  try {
    const launched = await launchBrowserSession(BROWSER, { extDir, profileDir, headless: true });
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    try { if (session) await session.stop(); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

// ---------------------------------------------------------------------------
// Main test runner
// ---------------------------------------------------------------------------
async function main() {
  await waitForServer(VW_URL, 60000);
  const proxy = new QaProxy(VW_URL);
  await proxy.start();
  const sig = await startSignalServer();
  const app = await buildCryptoBundle();
  const distDir = path.join(ROOT, 'dist', BROWSER);
  const tag = `${BROWSER}.${GROUP}.${Date.now().toString(36)}`;
  const mkAcct = (label, itemName = `Canary-${label}-Bank`, userName = `u.${label}@example.test`) =>
    createAccount(app, {
      email: `qa20.${label}.${tag}@example.test`,
      password: `Qa20-${label}-Pass!2026`,
      items: [{ name: itemName, username: userName, password: `Secret-${label}!`, uri: `https://${label}.example.test` }],
    });

  const results = [];
  const record = async (id, meta, fn, timeoutMs = 240000) => {
    log(`START ${id}`);
    const t0 = Date.now();
    try {
      const detail = await withTimeout(id, timeoutMs, fn);
      const entry = { id, browser: BROWSER, status: 'PASS', ms: Date.now() - t0, ...meta, detail };
      results.push(entry);
      log(`PASS ${id} (${entry.ms}ms): ${JSON.stringify(detail)}`);
    } catch (e) {
      const entry = { id, browser: BROWSER, status: 'FAIL', ms: Date.now() - t0, ...meta, error: String(e?.message || e) };
      results.push(entry);
      log(`FAIL ${id} (${entry.ms}ms): ${entry.error}`);
    } finally {
      proxy.reset();
    }
  };

  const want = (g) => GROUP === 'all' || GROUP === g;

  try {
    // =========================================================================
    // CHROME CASE 1: Sign out & Reset with undeletable backup + SIGKILL after clear()
    // =========================================================================
    if (!IS_FIREFOX && want('crash-signout-reset')) {
      const a1 = await mkAcct('c1-so', 'Case1SignOutVault');
      await record(
        'chrome-case1a-signout-kill',
        {
          caseNum: '1a',
          faultHook: 'Background wrapper throws on OPFS removeEntry("nk-backup.json") and pauses after storage.local.clear() to trigger SIGKILL',
          stayedReal: 'Built dist/chrome extension, real popup Settings -> Sign out click, real OPFS nk-backup.json & nk-signing-out, real Chrome LevelDB storage.local, real SIGKILL + restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              let completed = 0;
              for (let i = 1; i <= KILL_ITERS; i++) {
                if (i > 1) p = await session.openFreshPopup();
                await connectViaUi(p, proxy.url, a1);
                expect((await bodyText(p)).includes('Case1SignOutVault'), `iter ${i}: item not shown`);
                await seedBackupFromLocal(p);
                const armed = await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { blockBackupDel: true, killAfterClear: true } })`);
                expect(armed?.ok === true, `iter ${i}: arm failed`);
                const cleared = sig.waitFor('/bg-cleared', 15000);
                await signOutViaUi(p);
                await cleared;
                p = await restartBrowser(session, { kill: true, beforeLaunch: () => ext.configure({ bg: {} }) });
                await p.waitForSelector('#sf', 15000);
                const st = (await getState(p))?.state;
                const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
                const opfs = await listOpfs(p);
                expect(!left.account && !left.syncCache, `iter ${i}: account/syncCache returned: ${Object.keys(left)}`);
                expect(st?.screen === 'setup', `iter ${i}: expected setup, got ${st?.screen}`);
                expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `iter ${i}: leftover OPFS: ${opfs}`);
                completed++;
              }
              return { iterations: completed };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const a2 = await mkAcct('c1-rst', 'Case1ResetVault');
      await record(
        'chrome-case1b-reset-kill',
        {
          caseNum: '1b',
          faultHook: 'Background wrapper fails 2 getState calls (to surface real unreadable Reset UI), throws on OPFS removeEntry("nk-backup.json"), and pauses after storage.local.clear() to trigger SIGKILL',
          stayedReal: 'Built dist/chrome extension, real popup unreadable screen -> Try again -> armReset -> confirmReset clicks, real OPFS nk-backup.json & nk-signing-out, real Chrome LevelDB storage.local, real SIGKILL + restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              let completed = 0;
              for (let i = 1; i <= KILL_ITERS; i++) {
                if (i > 1) p = await session.openFreshPopup();
                await connectViaUi(p, proxy.url, a2);
                expect((await bodyText(p)).includes('Case1ResetVault'), `iter ${i}: item not shown`);
                await seedBackupFromLocal(p);
                const armed = await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { failGetState: 2, blockBackupDel: true, killAfterClear: true } })`);
                expect(armed?.ok === true, `iter ${i}: arm failed`);
                p = await session.openFreshPopup();
                const cleared = sig.waitFor('/bg-cleared', 15000);
                await driveUnreadableResetViaUi(p);
                await cleared;
                p = await restartBrowser(session, { kill: true, beforeLaunch: () => ext.configure({ bg: {} }) });
                await p.waitForSelector('#sf', 15000);
                const st = (await getState(p))?.state;
                const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
                const opfs = await listOpfs(p);
                expect(!left.account && !left.syncCache, `iter ${i}: account/syncCache returned: ${Object.keys(left)}`);
                expect(st?.screen === 'setup', `iter ${i}: expected setup, got ${st?.screen}`);
                expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `iter ${i}: leftover OPFS: ${opfs}`);
                completed++;
              }
              return { iterations: completed };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }

    // =========================================================================
    // CHROME CASE 2 & CASE 3
    // =========================================================================
    if (!IS_FIREFOX && want('reset-twice-and-chain')) {
      const acctA2 = await mkAcct('c2-a', 'Case2AccountA');
      const acctB2 = await mkAcct('c2-b', 'Case2AccountB');
      await record(
        'chrome-case2-reset-twice-signin-b-opfs-down',
        {
          caseNum: '2',
          faultHook: 'Background wrapper surfaces unreadable Reset UI twice with undeletable nk-backup.json, SIGKILLs after 2nd clear(), then throws on navigator.storage.getDirectory() while signing in as B, then zero faults on final restart',
          stayedReal: 'Built dist/chrome extension, real popup Reset clicks (x2), real popup sign-in as B, real OPFS mark merge & preservation of B on restart, real popup unlock of B',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              await connectViaUi(p, proxy.url, acctA2);
              const seedA = await seedBackupFromLocal(p);

              // Reset #1 via real popup with backup undeletable (creates nk-signing-out with devA)
              await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { failGetState: 2, blockBackupDel: true } })`);
              p = await session.openFreshPopup();
              await driveUnreadableResetViaUi(p);
              const markRaw1 = await waitUntil(async () => Boolean(await readOpfsText(p, 'nk-signing-out')), 15000, 120);
              expect(markRaw1, 'nk-signing-out was not written after Reset #1');
              await p.wait(`!document.querySelector('[data-act=confirmReset]')`, 15000);
              const markAfterR1 = JSON.parse((await readOpfsText(p, 'nk-signing-out')) || 'null');
              expect(markAfterR1 && markAfterR1.deviceIds.includes(seedA.deviceId) && markAfterR1.unknown === false, `Bad mark after Reset #1: ${JSON.stringify(markAfterR1)}`);

              // Reset #2 via real popup with backup still undeletable + SIGKILL after clear()
              await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { failGetState: 2, blockBackupDel: true, killAfterClear: true } })`);
              p = await session.openFreshPopup();
              const cleared = sig.waitFor('/bg-cleared', 15000);
              await driveUnreadableResetViaUi(p);
              await cleared;

              // Restart with OPFS unavailable, sign in as new account B
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({ bg: { opfsUnavailable: true } }),
              });
              await p.waitForSelector('#sf', 15000);
              await connectViaUi(p, proxy.url, acctB2);
              expect((await bodyText(p)).includes('Case2AccountB'), 'Account B item missing after sign-in');
              const localB = await getLocalRaw(p, ['account', 'stateEpoch']);
              expect(localB.account?.email === acctB2.email, 'Account B not saved in storage.local');

              // Restart cleanly with OPFS back and ZERO fault hooks
              p = await restartBrowser(session, {
                kill: false,
                beforeLaunch: () => ext.configure({}),
              });
              await p.waitForSelector('#uf', 15000);
              const lockTxt = await bodyText(p);
              expect(lockTxt.includes(acctB2.email), `Expected Account B on lock screen, got: ${lockTxt.slice(0, 140)}`);
              await unlockViaUi(p, acctB2.password);
              const homeTxt = await bodyText(p);
              expect(homeTxt.includes('Case2AccountB') && !homeTxt.includes('Case2AccountA'), 'Account B did not unlock cleanly');
              const afterLocal = await getLocalRaw(p, ['account', 'stateEpoch']);
              const opfs = await listOpfs(p);
              expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `Leftover OPFS after B recovery: ${opfs}`);
              expect(afterLocal.stateEpoch >= markAfterR1.epoch, `Epoch not bumped: ${afterLocal.stateEpoch} < ${markAfterR1.epoch}`);
              return { markEpochR1: markAfterR1.epoch, epochAfterB: afterLocal.stateEpoch, opfsAfter: opfs };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const acctA3 = await mkAcct('c3-a', 'Case3AccountA');
      const acctB3 = await mkAcct('c3-b', 'Case3AccountB');
      await record(
        'chrome-case3-signout-a-stuck-signin-b-signout-b-kill',
        {
          caseNum: '3',
          faultHook: 'Background wrapper holds nk-backup.json undeletable on sign-out A and sign-out B, SIGKILLs after clear(), and temporarily disables OPFS to allow signing in as B before restoring OPFS',
          stayedReal: 'Built dist/chrome extension, real popup sign-in/sign-out for both A and B, real OPFS nk-signing-out multi-deviceId merge, real SIGKILL + clean restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              // Sign in A, seed A's backup, sign out A with backup stuck + SIGKILL
              await connectViaUi(p, proxy.url, acctA3);
              const seedA = await seedBackupFromLocal(p);
              await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { blockBackupDel: true, killAfterClear: true } })`);
              let cleared = sig.waitFor('/bg-cleared', 15000);
              await signOutViaUi(p);
              await cleared;

              // Restart with OPFS unavailable, sign in B
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({ bg: { opfsUnavailable: true } }),
              });
              await connectViaUi(p, proxy.url, acctB3);
              const devB = (await getLocalRaw(p, ['account'])).account?.deviceId;
              expect(Boolean(devB) && devB !== seedA.deviceId, 'Account B deviceId invalid');

              // Restart with OPFS back while A's backup stays stuck, unlock B, then sign out B + SIGKILL
              p = await restartBrowser(session, {
                kill: false,
                beforeLaunch: () => ext.configure({ bg: { blockBackupDel: true } }),
              });
              await unlockViaUi(p, acctB3.password);
              expect((await bodyText(p)).includes('Case3AccountB'), 'Account B did not unlock before sign-out');
              await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { blockBackupDel: true, killAfterClear: true } })`);
              cleared = sig.waitFor('/bg-cleared', 15000);
              await signOutViaUi(p);
              await cleared;

              // Restart cleanly with ZERO fault hooks: neither A nor B returns
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({}),
              });
              await p.waitForSelector('#sf', 15000);
              const st = (await getState(p))?.state;
              const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              const opfs = await listOpfs(p);
              expect(!left.account && !left.syncCache, `Account returned after A->B sign-out chain: ${JSON.stringify(left)}`);
              expect(st?.screen === 'setup', `Expected setup, got ${st?.screen}`);
              expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `Leftover OPFS: ${opfs}`);
              return { screen: st.screen, opfsAfter: opfs };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }

    // =========================================================================
    // CHROME CASE 4: Background not answering -> popup emergency Reset (clearLocalFallback)
    // =========================================================================
    if (!IS_FIREFOX && want('popup-emergency-reset')) {
      const a4a = await mkAcct('c4a', 'Case4aVault');
      await record(
        'chrome-case4a-emergency-reset-kill',
        {
          caseNum: '4a',
          faultHook: 'Popup wrapper rejects sendMessage(getState/resetLocal) so background does not answer, throws on OPFS removeEntry("nk-backup.json"), and pauses after popup storage.local.clear() for SIGKILL',
          stayedReal: 'Built dist/chrome popup.js clearLocalFallback, real popup unreadable -> retryInit -> armReset -> confirmReset UI, real OPFS nk-signing-out write, real SIGKILL + clean restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({});
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              await connectViaUi(p, proxy.url, a4a);
              await seedBackupFromLocal(p);
              // Enable popup-only emergency Reset fault hooks before opening fresh popup
              ext.configure({ popup: { dropBg: true, blockBackupDel: true, killAfterClear: true } });
              p = await session.openFreshPopup();
              const cleared = sig.waitFor('/popup-cleared', 15000);
              await driveUnreadableResetViaUi(p);
              await cleared;
              p = await restartBrowser(session, { kill: true, beforeLaunch: () => ext.configure({}) });
              await p.waitForSelector('#sf', 15000);
              const st = (await getState(p))?.state;
              const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              const opfs = await listOpfs(p);
              expect(!left.account && !left.syncCache, `Account returned after emergency Reset kill`);
              expect(st?.screen === 'setup', `Expected setup, got ${st?.screen}`);
              expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `Leftover OPFS: ${opfs}`);
              return { screen: st.screen, opfsAfter: opfs };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const a4b = await mkAcct('c4b-a', 'Case4bAccountA');
      const b4b = await mkAcct('c4b-b', 'Case4bAccountB');
      await record(
        'chrome-case4b-emergency-reset-twice-signin-b-opfs-down',
        {
          caseNum: '4b',
          faultHook: 'Popup wrapper drops background replies and blocks nk-backup.json delete across 2 emergency Resets (SIGKILL after 2nd clear()), then background OPFS unavailable while signing in B, then zero faults on final restart',
          stayedReal: 'Built dist/chrome popup.js clearLocalFallback, real popup UI for both emergency Resets, real sign-in B, real prepareRead preservation & unlock of B',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({});
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              await connectViaUi(p, proxy.url, a4b);
              const seedA = await seedBackupFromLocal(p);

              // Emergency Reset #1 (no kill)
              ext.configure({ popup: { dropBg: true, blockBackupDel: true } });
              p = await session.openFreshPopup();
              await driveUnreadableResetViaUi(p);
              await p.wait(`(document.body?.innerText || '').includes('couldn’t clear')`, 15000);
              const mark1 = JSON.parse((await readOpfsText(p, 'nk-signing-out')) || 'null');
              expect(mark1 && mark1.deviceIds.includes(seedA.deviceId) && mark1.unknown === false, `Bad mark after fallback Reset #1: ${JSON.stringify(mark1)}`);

              // Emergency Reset #2 + SIGKILL after clear()
              ext.configure({ popup: { dropBg: true, blockBackupDel: true, killAfterClear: true } });
              p = await session.openFreshPopup();
              const cleared = sig.waitFor('/popup-cleared', 15000);
              await driveUnreadableResetViaUi(p);
              await cleared;

              // Restart with OPFS unavailable, sign in as B
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({ bg: { opfsUnavailable: true } }),
              });
              await connectViaUi(p, proxy.url, b4b);

              // Restart cleanly with OPFS back and ZERO faults
              p = await restartBrowser(session, { kill: false, beforeLaunch: () => ext.configure({}) });
              await p.waitForSelector('#uf', 15000);
              expect((await bodyText(p)).includes(b4b.email), 'Account B missing on lock screen');
              await unlockViaUi(p, b4b.password);
              expect((await bodyText(p)).includes('Case4bAccountB'), 'Account B did not unlock');
              const opfs = await listOpfs(p);
              expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `Leftover OPFS: ${opfs}`);
              return { mark1Epoch: mark1.epoch, opfsAfter: opfs };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const a4c = await mkAcct('c4c-a', 'Case4cAccountA');
      const b4c = await mkAcct('c4c-b', 'Case4cAccountB');
      await record(
        'chrome-case4c-emergency-reset-chain-a-then-b',
        {
          caseNum: '4c',
          faultHook: 'Sign out A with stuck backup + SIGKILL, sign in B with OPFS unavailable, then popup emergency Reset on B with stuck backup + SIGKILL',
          stayedReal: 'Built dist/chrome extension, real popup sign-out A, real sign-in B, real popup clearLocalFallback on B merging deviceIds, real SIGKILL + clean restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              await connectViaUi(p, proxy.url, a4c);
              await seedBackupFromLocal(p);
              await p.eval(`chrome.runtime.sendMessage({ type: '__qaSetBgFault', patch: { blockBackupDel: true, killAfterClear: true } })`);
              let cleared = sig.waitFor('/bg-cleared', 15000);
              await signOutViaUi(p);
              await cleared;

              // Restart with OPFS unavailable, sign in B
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({ bg: { opfsUnavailable: true } }),
              });
              await connectViaUi(p, proxy.url, b4c);

              // Run popup emergency Reset on B with backup still stuck + SIGKILL
              ext.configure({ popup: { dropBg: true, blockBackupDel: true, killAfterClear: true } });
              p = await session.openFreshPopup();
              cleared = sig.waitFor('/popup-cleared', 15000);
              await driveUnreadableResetViaUi(p);
              await cleared;

              // Restart cleanly: neither A nor B returns
              p = await restartBrowser(session, { kill: true, beforeLaunch: () => ext.configure({}) });
              await p.waitForSelector('#sf', 15000);
              const st = (await getState(p))?.state;
              const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              const opfs = await listOpfs(p);
              expect(!left.account && !left.syncCache, `Account returned after 4c emergency chain`);
              expect(st?.screen === 'setup', `Expected setup, got ${st?.screen}`);
              expect(!opfs.includes('nk-backup.json') && !opfs.includes('nk-signing-out'), `Leftover OPFS: ${opfs}`);
              return { screen: st.screen, opfsAfter: opfs };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const a4d = await mkAcct('c4d', 'Case4dHangReadVault');
      await record(
        'chrome-case4d-emergency-reset-hanging-storage-read',
        {
          caseNum: '4d',
          faultHook: 'Popup wrapper drops background replies and makes the first storage.local.get([account, stateEpoch]) hang forever (never resolves); tested both with normal OPFS and with stuck backup + SIGKILL',
          stayedReal: 'Built dist/chrome popup.js clearLocalFallback with real 2000ms OPFS_SHORT_TIMEOUT_MS bounded wait, real erase, real nk-signing-out unknown:true mark, real SIGKILL + clean restart',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({});
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              // Part 1: Hanging read + normal OPFS -> still ends in erase without hanging
              await connectViaUi(p, proxy.url, a4d);
              await seedBackupFromLocal(p);
              ext.configure({ popup: { dropBg: true, hangFirstLocalGet: true } });
              p = await session.openFreshPopup();
              const t0 = Date.now();
              await driveUnreadableResetViaUi(p);
              // Wait until storage.local is actually erased (account & syncCache gone)
              const erased = await waitUntil(async () => {
                const raw = await getLocalRaw(p, ['account', 'syncCache']);
                return !raw.account && !raw.syncCache;
              }, 15000, 150);
              const part1Ms = Date.now() - t0;
              expect(erased, 'Hanging storage.local.get prevented erase in Part 1');
              const opfs1 = await listOpfs(p);
              expect(!opfs1.includes('nk-backup.json') && !opfs1.includes('nk-signing-out'), `Part 1 leftover OPFS: ${opfs1}`);

              // Part 2: Hanging read + undeletable backup + SIGKILL -> unknown:true mark, restart clean -> never returns
              p = await restartBrowser(session, { kill: false, beforeLaunch: () => ext.configure({}) });
              await connectViaUi(p, proxy.url, a4d);
              await seedBackupFromLocal(p);
              ext.configure({ popup: { dropBg: true, hangFirstLocalGet: true, blockBackupDel: true, killAfterClear: true } });
              p = await session.openFreshPopup();
              const cleared = sig.waitFor('/popup-cleared', 15000);
              await driveUnreadableResetViaUi(p);
              await cleared;
              p = await restartBrowser(session, { kill: true, beforeLaunch: () => ext.configure({}) });
              await p.waitForSelector('#sf', 15000);
              const st = (await getState(p))?.state;
              const left = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              const opfs2 = await listOpfs(p);
              expect(!left.account && !left.syncCache, 'Account returned in Part 2');
              expect(st?.screen === 'setup', `Expected setup in Part 2, got ${st?.screen}`);
              expect(!opfs2.includes('nk-backup.json') && !opfs2.includes('nk-signing-out'), `Part 2 leftover OPFS: ${opfs2}`);
              return { part1EraseMs: part1Ms, part2Screen: st.screen, opfsAfter: opfs2 };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }

    // =========================================================================
    // CASE 5 (Chrome) & CASE 6 (Chrome + Firefox): Normal use + Step 2c lock/sign-out
    // =========================================================================
    if (want('normal-and-2c')) {
      const aNorm = await mkAcct('norm', 'NormalUseItem1', 'norm1@example.test');
      await record(
        `${BROWSER}-case5-normal-use`,
        {
          caseNum: IS_FIREFOX ? '6-normal' : '5',
          faultHook: 'None (pure built extension; host_permissions added only for local throwaway Vaultwarden)',
          stayedReal: `Unmodified dist/${BROWSER} background.js and popup.js, real Vaultwarden 1.38.0, real popup sign-in/lock/unlock/sync/sign-out/reset/restart`,
        },
        async () => {
          const extDir = makeCleanExtCopy(distDir);
          try {
            return await withSession(extDir, async ({ session, popup }) => {
              let p = popup;
              // 1. Sign in
              await connectViaUi(p, proxy.url, aNorm);
              expect((await bodyText(p)).includes('NormalUseItem1'), 'Item 1 not visible after sign-in');

              // 2. Lock + unlock
              await lockViaUi(p);
              await unlockViaUi(p, aNorm.password);
              expect((await bodyText(p)).includes('NormalUseItem1'), 'Item 1 not visible after unlock');

              // 3. Sync new item added on Vaultwarden
              await postCipher(app, aNorm.accessToken, aNorm.userKey, {
                name: 'SyncedItem2',
                username: 'norm2@example.test',
                password: 'SyncPass2!',
                uri: 'https://synced2.example.test',
              });
              await p.click('.foot [data-act=sync]');
              const synced = await waitUntil(async () => (await bodyText(p)).includes('SyncedItem2'), 20000, 150);
              expect(synced, 'SyncedItem2 did not appear after Sync');

              // Check no false error notes
              const hasAlertBeforeSignOut = await p.eval(`Boolean(document.querySelector('[role=alert], .note'))`);
              expect(!hasAlertBeforeSignOut, 'Unexpected error note during normal use');

              // 4. Clean sign-out via Settings UI
              await signOutViaUi(p);
              await p.waitForSelector('#sf', 15000);
              const leftSO = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              expect(!leftSO.account && !leftSO.syncCache && !leftSO.signingOut, `Leftover storage after sign-out: ${JSON.stringify(leftSO)}`);
              const opfsSO = await listOpfs(p);
              expect(!opfsSO.includes('nk-backup.json') && !opfsSO.includes('nk-backup.tmp') && !opfsSO.includes('nk-signing-out'), `Leftover OPFS after sign-out: ${opfsSO}`);
              if (IS_FIREFOX) {
                expect(!opfsSO.some((f) => f.startsWith('nk-')), `Firefox created OPFS files: ${opfsSO}`);
              }

              // 5. Sign in again + clean Reset (resetLocal)
              await connectViaUi(p, proxy.url, aNorm);
              const resetRes = await p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
              expect(resetRes?.ok === true && resetRes?.state?.screen === 'setup', `Clean resetLocal failed: ${JSON.stringify(resetRes)}`);
              await p.waitForSelector('#sf', 15000);
              const leftRst = await getLocalRaw(p, ['account', 'syncCache', 'signingOut']);
              expect(!leftRst.account && !leftRst.syncCache && !leftRst.signingOut, `Leftover storage after clean reset: ${JSON.stringify(leftRst)}`);
              const opfsRst = await listOpfs(p);
              expect(!opfsRst.includes('nk-backup.json') && !opfsRst.includes('nk-backup.tmp') && !opfsRst.includes('nk-signing-out'), `Leftover OPFS after clean reset: ${opfsRst}`);

              // 6. Sign in again + clean browser restart + unlock
              await connectViaUi(p, proxy.url, aNorm);
              p = await restartBrowser(session, { kill: false });
              await p.waitForSelector('#uf', 15000);
              await unlockViaUi(p, aNorm.password);
              const finalText = await bodyText(p);
              expect(finalText.includes('NormalUseItem1') && finalText.includes('SyncedItem2'), 'Items missing after restart+unlock');
              const hasAlertFinal = await p.eval(`Boolean(document.querySelector('[role=alert], .note'))`);
              expect(!hasAlertFinal, 'Unexpected false error note after restart+unlock');
              const opfsFinal = await listOpfs(p);
              expect(!opfsFinal.includes('nk-backup.json') && !opfsFinal.includes('nk-backup.tmp') && !opfsFinal.includes('nk-signing-out'), `Leftover OPFS after restart: ${opfsFinal}`);
              if (IS_FIREFOX) {
                expect(!opfsFinal.some((f) => f.startsWith('nk-')), `Firefox created OPFS files after restart: ${opfsFinal}`);
              }
              return { opfsAfterSignOut: opfsSO, opfsAfterReset: opfsRst, opfsFinal };
            });
          } finally {
            try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );

      const a2c = await mkAcct('2c', 'Canary2cSecretBank', 'canary2c.user@example.test');
      const canaries = ['Canary2cSecretBank', 'canary2c.user@example.test'];
      await record(
        `${BROWSER}-case6-step2c-lock-signout`,
        {
          caseNum: '6-2c',
          faultHook: 'None in extension; FaultProxy delays /api/sync once to test in-flight sync lock',
          stayedReal: `Unmodified dist/${BROWSER} extension, two real open popup copies, real alarm auto-lock, real canary DOM/input/attribute leak scan`,
        },
        async () => {
          const extDir = makeCleanExtCopy(distDir);
          try {
            return await withSession(extDir, async ({ session, popup }) => {
              const p1 = popup;
              await connectViaUi(p1, proxy.url, a2c);
              expect((await bodyText(p1)).includes('Canary2cSecretBank'), 'Item missing in popup 1');

              // 1. Two popup copies open: manual Lock clears BOTH with 0 leaks
              let p2 = await openSecondPopup(session);
              await p2.waitForSelector('#list', 15000);
              await p1.eval(`(() => { const q = document.getElementById('q'); q.focus(); q.value = 'Canary2c'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
              await lockViaUi(p1);
              await p2.waitForSelector('#uf', 15000);
              const leakLock1 = await scanCanaries(p1, [...canaries, 'Canary2c']);
              const leakLock2 = await scanCanaries(p2, canaries);
              expect(leakLock1.length === 0 && leakLock2.length === 0, `Leak after 2-copy lock: p1=${leakLock1}, p2=${leakLock2}`);
              await p2.close();

              // 2. Unlock, open 2nd copy, in-flight /api/sync in p1 while p2 locks -> both lock cleanly, 0 leaks after sync releases
              await unlockViaUi(p1, a2c.password);
              p2 = await openSecondPopup(session);
              await p2.waitForSelector('#list', 15000);
              const holdSync = proxy.holdOnce('/api/sync');
              await p1.click('.foot [data-act=sync]');
              await holdSync.arrived;
              await lockViaUi(p2);
              await p1.waitForSelector('#uf', 15000);
              holdSync.release();
              await sleep(600);
              const stAfterRelease = (await getState(p1))?.state?.screen;
              expect(stAfterRelease === 'locked', `Expected locked after delayed sync release, got ${stAfterRelease}`);
              const leakSync1 = await scanCanaries(p1, canaries);
              const leakSync2 = await scanCanaries(p2, canaries);
              expect(leakSync1.length === 0 && leakSync2.length === 0, `Leak after in-flight sync lock`);
              await p2.close();

              // 3. Real alarm auto-lock fires passively -> both popups lock with 0 leaks
              await unlockViaUi(p1, a2c.password);
              p2 = await openSecondPopup(session);
              await p2.waitForSelector('#list', 15000);
              await p1.eval(`(async () => {
                const ext = globalThis.browser ?? globalThis.chrome;
                await ext.storage.session.set({ lockAt: Date.now() - 1000 });
                await ext.alarms.create('notchkey-autolock', { when: Date.now() + 200 });
              })()`);
              await p1.waitForSelector('#uf', 15000);
              await p2.waitForSelector('#uf', 15000);
              const leakAlarm1 = await scanCanaries(p1, canaries);
              const leakAlarm2 = await scanCanaries(p2, canaries);
              expect(leakAlarm1.length === 0 && leakAlarm2.length === 0, `Leak after real alarm auto-lock`);
              await p2.close();

              // 4. Two popup copies open: Sign out in p1 clears BOTH to #sf with 0 leaks
              await unlockViaUi(p1, a2c.password);
              p2 = await openSecondPopup(session);
              await p2.waitForSelector('#list', 15000);
              await signOutViaUi(p1);
              await p1.waitForSelector('#sf', 15000);
              await p2.waitForSelector('#sf', 15000);
              const leakSO1 = await scanCanaries(p1, canaries);
              const leakSO2 = await scanCanaries(p2, canaries);
              expect(leakSO1.length === 0 && leakSO2.length === 0, `Leak after 2-copy sign-out`);
              await p2.close();

              // 5. Two popup copies open: Reset clears BOTH to #sf with 0 leaks
              await connectViaUi(p1, proxy.url, a2c);
              p2 = await openSecondPopup(session);
              await p2.waitForSelector('#list', 15000);
              const r = await p1.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
              expect(r?.ok === true, `resetLocal failed in 2-copy check`);
              await p1.waitForSelector('#sf', 15000);
              await p2.waitForSelector('#sf', 15000);
              const leakRst1 = await scanCanaries(p1, canaries);
              const leakRst2 = await scanCanaries(p2, canaries);
              expect(leakRst1.length === 0 && leakRst2.length === 0, `Leak after 2-copy reset`);
              await p2.close();
              return { twoCopyLock: 'ok', inFlightSyncLock: 'ok', alarmAutoLock: 'ok', twoCopySignOut: 'ok', twoCopyReset: 'ok', leaks: 0 };
            });
          } finally {
            try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }

    // =========================================================================
    // CASE 7 (PR 20): Unfinished sign-out + undeletable backup + high-epoch nk-signing-out
    //                 with first mark read failing and later reads succeeding
    // =========================================================================
    if (!IS_FIREFOX && want('pr20-high-epoch-mark')) {
      const a7 = await mkAcct('c7-a', 'Case7OldAccountA');
      const b7 = await mkAcct('c7-b', 'Case7NewAccountB');
      await record(
        'chrome-case7-pr20-high-epoch-mark-recovery',
        {
          caseNum: '7',
          faultHook: 'Background wrapper throws on first OPFS getFileHandle("nk-signing-out") read (later reads succeed) and throws on OPFS removeEntry("nk-backup.json") during first cold start; zero faults on subsequent restarts',
          stayedReal: 'Built dist/chrome extension, real OPFS nk-backup.json & high-epoch nk-signing-out mark, real cold browser restarts, real R2 crash recovery, real sign-in & unlock of new account B',
        },
        async () => {
          const ext = createFaultableExt(distDir, sig.port);
          try {
            ext.configure({ bg: {} });
            return await withSession(ext.extDir, async ({ session, popup }) => {
              let p = popup;
              // 1. Sign in as Account A and seed backup + unfinished sign-out state + higher-epoch mark on disk
              await connectViaUi(p, proxy.url, a7);
              expect((await bodyText(p)).includes('Case7OldAccountA'), 'Account A item missing after initial sign-in');
              const seedA = await seedBackupFromLocal(p);
              const highMarkEpoch = Date.now() + 86_400_000;
              expect(highMarkEpoch > seedA.epoch, `Expected highMarkEpoch (${highMarkEpoch}) > local epoch (${seedA.epoch})`);

              await p.eval(`(async (highEpoch, devId) => {
                const root = await navigator.storage.getDirectory();
                const fh = await root.getFileHandle('nk-signing-out', { create: true });
                const w = await fh.createWritable();
                await w.write(JSON.stringify({ epoch: highEpoch, deviceIds: [devId], unknown: false }));
                await w.close();
                await chrome.storage.local.set({ signingOut: true });
              })(${JSON.stringify(highMarkEpoch)}, ${JSON.stringify(seedA.deviceId)})`);

              // 2. Cold start Chrome with first nk-signing-out read failing and nk-backup.json undeletable
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({ bg: { blockBackupDel: true, failMarkReadCount: 1 } }),
              });
              const gotSt1 = await waitUntil(async () => Boolean((await getState(p))?.state), 15000, 100);
              expect(gotSt1, `getState never returned after cold start: ${JSON.stringify(await getState(p))}`);
              const st1 = (await getState(p))?.state;
              const stats1 = await p.eval(`chrome.runtime.sendMessage({ type: '__qaGetBgStats' })`);
              const left1 = await getLocalRaw(p, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
              const sess1 = await p.eval(`chrome.storage.session.get(['unsaved'])`);
              const opfs1 = await listOpfs(p);
              const mark1 = JSON.parse((await readOpfsText(p, 'nk-signing-out')) || 'null');

              expect(stats1?.ok === true, `Failed to read bg fault stats: ${JSON.stringify(stats1)}`);
              expect(stats1.state.markReadFailedCount === 1, `Expected 1 failed mark read, got ${stats1.state.markReadFailedCount} (stats=${JSON.stringify(stats1.state)})`);
              expect(stats1.state.markReadSucceededCount >= 1, `Expected >=1 succeeding mark read, got ${stats1.state.markReadSucceededCount} (stats=${JSON.stringify(stats1.state)})`);
              expect(stats1.state.backupDelBlockedCount >= 1, `Expected >=1 blocked backup delete, got ${stats1.state.backupDelBlockedCount} (stats=${JSON.stringify(stats1.state)})`);

              expect(!left1.account && !left1.syncCache, `Old account came back during blocked recovery: ${Object.keys(left1)}`);
              expect(st1?.screen === 'locked' && st1?.email === null && Boolean(st1?.signOutNote), `Expected locked unfinished-signout screen with no email, got ${JSON.stringify({ screen: st1?.screen, email: st1?.email, signOutNote: st1?.signOutNote })}`);
              expect(left1.signingOut === true, `Expected signingOut to remain true while backup is undeletable`);
              expect(
                typeof left1.stateEpoch === 'number' && left1.stateEpoch >= highMarkEpoch,
                `Saved stateEpoch (${left1.stateEpoch}) dropped below mark epoch (${highMarkEpoch})`,
              );
              expect(
                typeof sess1?.unsaved?.epoch === 'number' && sess1.unsaved.epoch >= highMarkEpoch,
                `Session unsaved.epoch (${sess1?.unsaved?.epoch}) dropped below mark epoch (${highMarkEpoch})`,
              );
              expect(opfs1.includes('nk-backup.json') && opfs1.includes('nk-signing-out'), `Expected backup and mark still on disk: ${opfs1}`);
              expect(mark1 && mark1.epoch >= highMarkEpoch, `OPFS mark epoch regressed: ${JSON.stringify(mark1)}`);

              // 3. Allow backup deletion (zero fault hooks) and cold start Chrome: sign-out must finish cleanly
              p = await restartBrowser(session, {
                kill: true,
                beforeLaunch: () => ext.configure({}),
              });
              await p.waitForSelector('#sf', 15000);
              const st2 = (await getState(p))?.state;
              const left2 = await getLocalRaw(p, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
              const opfs2 = await listOpfs(p);

              expect(!left2.account && !left2.syncCache, `Old account came back after backup unblocked: ${Object.keys(left2)}`);
              expect(!left2.signingOut, `Expected signingOut cleared once backup could be deleted`);
              expect(st2?.screen === 'setup', `Expected setup screen after sign-out finished, got ${st2?.screen}`);
              expect(
                typeof left2.stateEpoch === 'number' && left2.stateEpoch >= highMarkEpoch,
                `Final stateEpoch (${left2.stateEpoch}) dropped below mark epoch (${highMarkEpoch})`,
              );
              expect(!opfs2.includes('nk-backup.json') && !opfs2.includes('nk-signing-out'), `Leftover OPFS after sign-out finished: ${opfs2}`);

              // 4. Sign in as new Account B and verify it survives another cold restart
              await connectViaUi(p, proxy.url, b7);
              expect((await bodyText(p)).includes('Case7NewAccountB'), 'New Account B item missing after sign-in');
              p = await restartBrowser(session, {
                kill: false,
                beforeLaunch: () => ext.configure({}),
              });
              await p.waitForSelector('#uf', 15000);
              expect((await bodyText(p)).includes(b7.email), 'Account B missing on lock screen after restart');
              await unlockViaUi(p, b7.password);
              const finalTxt = await bodyText(p);
              expect(finalTxt.includes('Case7NewAccountB') && !finalTxt.includes('Case7OldAccountA'), 'Account B did not survive restart cleanly');
              const left3 = await getLocalRaw(p, ['account', 'stateEpoch']);
              expect(left3.account?.email === b7.email, 'Wrong account stored after restart');
              expect(
                typeof left3.stateEpoch === 'number' && left3.stateEpoch >= highMarkEpoch,
                `Account B stateEpoch (${left3.stateEpoch}) dropped below mark epoch (${highMarkEpoch})`,
              );
              return {
                initialEpoch: seedA.epoch,
                highMarkEpoch,
                epochDuringBlockedRecovery: left1.stateEpoch,
                epochAfterSignOutFinished: left2.stateEpoch,
                epochAfterNewSignInRestart: left3.stateEpoch,
                markReadFailedCount: stats1.state.markReadFailedCount,
                markReadSucceededCount: stats1.state.markReadSucceededCount,
                backupDelBlockedCount: stats1.state.backupDelBlockedCount,
                opfsAfterFinish: opfs2,
              };
            });
          } finally {
            try { fs.rmSync(ext.extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }

    if (IS_FIREFOX && want('pr20-high-epoch-mark')) {
      const a7f = await mkAcct('c7f-a', 'Case7FxOldAccountA');
      const b7f = await mkAcct('c7f-b', 'Case7FxNewAccountB');
      await record(
        'firefox-case7-pr20-unfinished-signout-recovery',
        {
          caseNum: '7',
          faultHook: 'None in extension; test writes signingOut:true to storage.local before cold restart (OPFS storage-heal is intentionally disabled on Firefox moz-extension: origin)',
          stayedReal: 'Unmodified dist/firefox extension, real Firefox cold restarts, real R2 unfinished sign-out recovery, real sign-in & unlock of new account B',
        },
        async () => {
          const extDir = makeCleanExtCopy(distDir);
          try {
            return await withSession(extDir, async ({ session, popup }) => {
              let p = popup;
              // 1. Sign in as Account A and mark sign-out unfinished in storage.local
              await connectViaUi(p, proxy.url, a7f);
              expect((await bodyText(p)).includes('Case7FxOldAccountA'), 'Firefox Account A item missing after sign-in');
              const before = await getLocalRaw(p, ['account', 'stateEpoch']);
              const initialEpoch = typeof before.stateEpoch === 'number' ? before.stateEpoch : 0;
              await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ signingOut: true })`);

              // 2. Cold start Firefox: R2 recovery must finish sign-out, not bring back Account A, and not regress epoch
              p = await restartBrowser(session, { kill: false });
              await p.waitForSelector('#sf', 15000);
              const st1 = (await getState(p))?.state;
              const left1 = await getLocalRaw(p, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
              const opfs1 = await listOpfs(p);
              expect(!left1.account && !left1.syncCache, `Firefox old account came back: ${Object.keys(left1)}`);
              expect(!left1.signingOut, 'Firefox signingOut was not cleared after R2 recovery');
              expect(st1?.screen === 'setup', `Firefox expected setup screen, got ${st1?.screen}`);
              expect(
                typeof left1.stateEpoch === 'number' && left1.stateEpoch >= initialEpoch,
                `Firefox stateEpoch (${left1.stateEpoch}) regressed below initial (${initialEpoch})`,
              );
              expect(!opfs1.some((f) => f.startsWith('nk-')), `Firefox unexpectedly created OPFS files: ${opfs1}`);

              // 3. Sign in as new Account B and verify it survives another cold restart
              await connectViaUi(p, proxy.url, b7f);
              expect((await bodyText(p)).includes('Case7FxNewAccountB'), 'Firefox Account B item missing after sign-in');
              p = await restartBrowser(session, { kill: false });
              await p.waitForSelector('#uf', 15000);
              expect((await bodyText(p)).includes(b7f.email), 'Firefox Account B missing on lock screen after restart');
              await unlockViaUi(p, b7f.password);
              const finalTxt = await bodyText(p);
              expect(finalTxt.includes('Case7FxNewAccountB') && !finalTxt.includes('Case7FxOldAccountA'), 'Firefox Account B did not survive restart cleanly');
              const left2 = await getLocalRaw(p, ['account', 'stateEpoch']);
              expect(left2.account?.email === b7f.email, 'Firefox wrong account stored after restart');
              expect(
                typeof left2.stateEpoch === 'number' && left2.stateEpoch >= left1.stateEpoch,
                `Firefox Account B epoch (${left2.stateEpoch}) regressed below post-signout epoch (${left1.stateEpoch})`,
              );
              return {
                initialEpoch,
                epochAfterRecovery: left1.stateEpoch,
                epochAfterNewSignInRestart: left2.stateEpoch,
                opfsFiles: opfs1,
                note: 'OPFS nk-signing-out / nk-backup.json healer is Chrome-only (isChromeOpfsAvailable requires chrome-extension:); verified Firefox R2 unfinished sign-out recovery and non-OPFS path.',
              };
            });
          } finally {
            try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
          }
        },
      );
    }
  } finally {
    sig.close();
    await proxy.stop();
  }

  const summary = {
    browser: BROWSER,
    group: GROUP,
    passed: results.filter((r) => r.status === 'PASS').length,
    failed: results.filter((r) => r.status === 'FAIL').length,
    results,
  };
  if (OUT_PATH) {
    fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
    fs.writeFileSync(OUT_PATH, JSON.stringify(summary, null, 2) + '\n');
  }
  log(`SUMMARY: ${summary.passed} passed, ${summary.failed} failed`);
  if (summary.failed > 0 || summary.passed === 0) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
