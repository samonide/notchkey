// Independent QA verification script for the password and word-phrase generator core.
// Runs against real packed Chrome and Firefox extensions. Uses made-up data only.
// Never logs generated passwords or secrets.

import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  BiDi,
  CDP,
  CHROME_BIN,
  FIREFOX_BIN,
  sleep,
  unwrapBiDiValue,
} from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const WORDLIST_TXT = path.join(ROOT, 'core', 'wordlist', 'eff_large_wordlist.txt');
const EXPECTED_WORDLIST_SHA256 = 'addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e';
const EXPECTED_HYPHEN_WORDS = ['drop-down', 'felt-tip', 't-shirt', 'yo-yo'];

const LOWER_CHARS = 'abcdefghijkmnopqrstuvwxyz';
const UPPER_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const DIGIT_CHARS = '23456789';
const SYMBOL_CHARS = '!#$%&*+-=?@_';
const LOOKALIKES_RE = /[0O1lI|]/;

const args = process.argv.slice(2);
function getArg(flag, fallback = null) {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
}

const TARGET_BROWSER = getArg('--browser', 'chrome');
const OUT_PATH = getArg('--out', null);
const MAIN_DIST = getArg('--main-dist', null);
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const EFF_LIVE_TXT = getArg('--eff-live', null);

const QA_ACCOUNT = {
  email: 'qa-pr22@example.test',
  password: 'QA-Synthetic-Pass-22!',
};

const QA_ITEMS = [
  {
    name: 'QA Mail Entry',
    username: 'qa-mail-user@example.test',
    password: 'Synthetic-Item-Pw-1!',
    uri: 'https://app.mail.example/inbox',
  },
  {
    name: 'QA Bank Notes',
    username: 'qa-bank-user@example.test',
    password: 'Synthetic-Item-Pw-2!',
    uri: 'https://bank.example/login',
  },
];

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function sha256Str(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function makeHeadlessExtCopy(srcDir, target) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa-pr22-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox') {
    // Firefox BiDi blocks navigating a web tab to moz-extension://, so open popup.html
    // from the disposable test copy's background script on load.
    const bgPath = path.join(tmpDir, 'background.js');
    const opener = "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n";
    fs.appendFileSync(bgPath, opener);
  }
  return tmpDir;
}

// --- Load crypto/api helpers to seed the throwaway Vaultwarden server ---
async function loadAppHelpers() {
  const helperOut = path.join(ROOT, 'out', 'qa-pr22-helpers.mjs');
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/api/client.ts';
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
  return import(helperOut);
}

async function seedVaultwarden(app) {
  const readyDeadline = Date.now() + 30000;
  let alive = false;
  while (!alive && Date.now() < readyDeadline) {
    try {
      const r = await fetch(`${VW_URL}/alive`, { signal: AbortSignal.timeout(2000) });
      alive = r.ok;
    } catch {}
    if (!alive) await sleep(300);
  }
  if (!alive) throw new Error(`Vaultwarden not ready at ${VW_URL}`);

  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await app.deriveMasterKey(QA_ACCOUNT.password, QA_ACCOUNT.email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, QA_ACCOUNT.password);
  const rawUserKey = app.randomBytes(64);
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);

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
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: QA_ACCOUNT.email,
      name: 'QA User',
      receiveMarketingEmails: false,
    }),
  });
  if (!verRes.ok) throw new Error(`send-verification-email failed: ${verRes.status}`);
  const emailVerificationToken = (await verRes.text()).replace(/^"|"$/g, '');

  const finishRes = await fetch(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: QA_ACCOUNT.email,
      name: 'QA User',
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
    }),
  });
  if (!finishRes.ok) throw new Error(`register/finish failed: ${finishRes.status}`);

  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email: QA_ACCOUNT.email,
    passwordHash: masterPasswordHash,
    deviceId: crypto.randomUUID(),
  });

  for (const item of QA_ITEMS) {
    const body = {
      type: 1,
      name: await app.encryptV1(app.utf8ToBytes(item.name), rawUserKey),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(item.username), rawUserKey),
        password: await app.encryptV1(app.utf8ToBytes(item.password), rawUserKey),
        uris: [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), rawUserKey), match: null }],
      },
    };
    const r = await fetch(`${VW_URL}/api/ciphers`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tok.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(`POST /api/ciphers failed: ${r.status}`);
  }
  return true;
}

// --- Load and verify EFF Large Wordlist ---
function loadEffWordlist() {
  const sha = sha256File(WORDLIST_TXT);
  const raw = fs.readFileSync(WORDLIST_TXT, 'utf8');
  const words = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length !== 2) throw new Error(`Unexpected wordlist line format: ${parts.length} fields`);
    words.push(parts[1]);
  }
  const wordSet = new Set(words);
  const hyphenWords = words.filter((w) => w.includes('-')).sort();

  const sorted = [...wordSet].sort();
  let prefixPairs = 0;
  for (let i = 0; i < sorted.length - 1; i++) {
    if (sorted[i + 1].startsWith(sorted[i])) prefixPairs++;
  }

  let liveMatch = null;
  let liveSha = null;
  if (EFF_LIVE_TXT && fs.existsSync(EFF_LIVE_TXT)) {
    liveSha = sha256File(EFF_LIVE_TXT);
    liveMatch = liveSha === sha;
  }

  return { words, wordSet, sha, hyphenWords, prefixPairs, liveMatch, liveSha };
}

// Parse a word phrase into exact EFF words WITHOUT blindly splitting on '-'.
// Caller passes the phrase body after optional trailing "-NN" suffix has been checked/removed.
function parseEffPhrase(body, wordSet) {
  const memo = new Map();
  function solve(pos) {
    if (pos === body.length) return [];
    if (memo.has(pos)) return memo.get(pos);
    let idx = body.indexOf('-', pos);
    while (true) {
      const end = idx === -1 ? body.length : idx;
      const candidate = body.slice(pos, end);
      const lower = candidate.toLowerCase();
      if (wordSet.has(lower)) {
        if (idx === -1) {
          memo.set(pos, [candidate]);
          return [candidate];
        }
        const rest = solve(idx + 1);
        if (rest !== null) {
          const out = [candidate, ...rest];
          memo.set(pos, out);
          return out;
        }
      }
      if (idx === -1) break;
      idx = body.indexOf('-', idx + 1);
    }
    memo.set(pos, null);
    return null;
  }
  return solve(0);
}

// --- Local hostile web page server (unprivileged http://127.0.0.1 origin) ---
async function startHostileServer() {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>QA Probe</title></head><body><p>probe</p></body></html>');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}/hostile.html`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

// --- Validators ---
function validateRandomValue(value, opts) {
  if (typeof value !== 'string') return { ok: false, err: `non-string value (${typeof value})` };
  const expectedLen = opts.length === undefined ? 20 : opts.length;
  const wantCaps = opts.caps === undefined ? true : opts.caps;
  const wantNum = opts.num === undefined ? true : opts.num;
  const wantSym = opts.sym === undefined ? true : opts.sym;

  if (value.length !== expectedLen) {
    return { ok: false, err: `length ${value.length} !== expected ${expectedLen}` };
  }
  if (LOOKALIKES_RE.test(value)) {
    const ch = value.match(LOOKALIKES_RE)[0];
    return { ok: false, err: `look-alike char code ${ch.charCodeAt(0)} present` };
  }
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSym = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (LOWER_CHARS.includes(ch)) {
      hasLower = true;
    } else if (UPPER_CHARS.includes(ch)) {
      if (!wantCaps) return { ok: false, err: `unexpected uppercase char when caps=false` };
      hasUpper = true;
    } else if (DIGIT_CHARS.includes(ch)) {
      if (!wantNum) return { ok: false, err: `unexpected digit char when num=false` };
      hasDigit = true;
    } else if (SYMBOL_CHARS.includes(ch)) {
      if (!wantSym) return { ok: false, err: `unexpected symbol char when sym=false` };
      hasSym = true;
    } else {
      return { ok: false, err: `disallowed char code ${ch.charCodeAt(0)}` };
    }
  }
  if (!hasLower) return { ok: false, err: 'missing lowercase class' };
  if (wantCaps && !hasUpper) return { ok: false, err: 'missing uppercase class' };
  if (wantNum && !hasDigit) return { ok: false, err: 'missing digit class' };
  if (wantSym && !hasSym) return { ok: false, err: 'missing symbol class' };
  return { ok: true };
}

function validateWordsValue(value, opts, wordSet) {
  if (typeof value !== 'string') return { ok: false, err: `non-string value (${typeof value})` };
  const expectedWords = opts.words === undefined ? 4 : opts.words;
  const wantCaps = opts.caps === undefined ? true : opts.caps;
  const wantNum = opts.num === undefined ? true : opts.num;

  let body = value;
  if (wantNum) {
    const m = /-(\d{2})$/.exec(value);
    if (!m) return { ok: false, err: 'missing trailing -NN suffix' };
    const n = Number(m[1]);
    if (n < 10 || n > 99) return { ok: false, err: `suffix number out of 10..99 range (${n})` };
    body = value.slice(0, -3);
  } else if (/\d/.test(value)) {
    return { ok: false, err: 'unexpected digit when num=false' };
  }

  const parsed = parseEffPhrase(body, wordSet);
  if (!parsed) {
    return { ok: false, err: `phrase did not segment into EFF words (len=${body.length}, hyphens=${(body.match(/-/g) || []).length})` };
  }
  if (parsed.length !== expectedWords) {
    return { ok: false, err: `word count ${parsed.length} !== expected ${expectedWords}` };
  }

  let hyphenHits = 0;
  for (const tok of parsed) {
    const lower = tok.toLowerCase();
    if (!wordSet.has(lower)) {
      return { ok: false, err: `word not in EFF list (len=${tok.length})` };
    }
    if (lower.includes('-')) hyphenHits++;
    if (wantCaps) {
      const expected = lower[0].toUpperCase() + lower.slice(1);
      if (tok !== expected) {
        return { ok: false, err: `capitalization mismatch when caps=true (hyphen=${lower.includes('-')})` };
      }
    } else if (tok !== lower) {
      return { ok: false, err: 'uppercase letter present when caps=false' };
    }
  }
  return { ok: true, hyphenHits };
}

// --- Browser drivers (with full console/exception capture) ---
async function launchChromeQA(extDir, userDataDir) {
  if (!CHROME_BIN) throw new Error('Chromium binary not found');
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
  let stderrBuf = '';
  proc.stderr.on('data', (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 45000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Chromium did not start: ${stderrBuf}`);
  }

  const cdp = new CDP(wsUrl);
  await cdp.open();

  const consoleLogs = [];
  const attachedSwSessions = new Set();

  cdp.ws.addEventListener('message', (ev) => {
    let m;
    try {
      m = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (m.method === 'Runtime.consoleAPICalled') {
      const text = (m.params?.args || [])
        .map((a) => (a.value !== undefined ? String(a.value) : a.description || ''))
        .join(' ');
      consoleLogs.push({ source: attachedSwSessions.has(m.sessionId) ? 'sw' : 'page', level: m.params?.type || 'log', text });
    } else if (m.method === 'Runtime.exceptionThrown') {
      const desc = m.params?.exceptionDetails?.exception?.description || m.params?.exceptionDetails?.text || '';
      consoleLogs.push({ source: attachedSwSessions.has(m.sessionId) ? 'sw' : 'page', level: 'exception', text: String(desc) });
    } else if (m.method === 'Log.entryAdded') {
      consoleLogs.push({
        source: attachedSwSessions.has(m.sessionId) ? 'sw' : 'page',
        level: m.params?.entry?.level || 'log',
        text: String(m.params?.entry?.text || ''),
      });
    }
  });

  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  const extOrigin = `chrome-extension://${extId}/`;

  async function attachSwIfPresent() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.startsWith(extOrigin));
    if (!sw) return null;
    try {
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
      attachedSwSessions.add(sessionId);
      await cdp.send('Runtime.enable', {}, sessionId);
      await cdp.send('Log.enable', {}, sessionId);
      return { targetId: sw.targetId, sessionId };
    } catch {
      return null;
    }
  }

  let swInfo = null;
  for (let i = 0; i < 100 && !swInfo; i++) {
    swInfo = await attachSwIfPresent();
    if (!swInfo) await sleep(100);
  }
  if (!swInfo) throw new Error('Chrome service worker did not start');

  async function openPage(url) {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send('Log.enable', {}, sessionId);
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 20000);
    await cdp.send('Page.navigate', { url }, sessionId);
    await loaded;
    const evalJs = async (expression, timeoutMs = 60000) => {
      const run = cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      const r = await Promise.race([
        run,
        new Promise((_, rej) => setTimeout(() => rej(new Error(`CDP eval timeout (${timeoutMs}ms)`)), timeoutMs)),
      ]);
      if (r.exceptionDetails) {
        throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'Eval error');
      }
      return r.result?.value;
    };
    const close = async () => {
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
    };
    return { targetId, sessionId, evalJs, close };
  }

  async function openPopup() {
    const p = await openPage(`${extOrigin}popup.html`);
    for (let i = 0; i < 60; i++) {
      const len = await p.evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return p;
  }

  async function stopServiceWorkerNow() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.startsWith(extOrigin));
    if (sw) {
      await cdp.send('Target.closeTarget', { targetId: sw.targetId });
    }
    await sleep(300);
    const after = await cdp.send('Target.getTargets');
    const stopped = !after.targetInfos.some((t) => t.type === 'service_worker' && t.url.startsWith(extOrigin));
    return { stopped, method: 'cdp-closeTarget-service-worker' };
  }

  async function reattachSw() {
    for (let i = 0; i < 50; i++) {
      const info = await attachSwIfPresent();
      if (info) return true;
      await sleep(100);
    }
    return false;
  }

  async function permissionWarnings(permissions) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-warn-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: 'warn-check', version: '1.0', permissions: ['management'] }),
      );
      const { id } = await cdp.send('Extensions.loadUnpacked', { path: dir });
      const { targetId } = await cdp.send('Target.createTarget', { url: `chrome-extension://${id}/manifest.json` });
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      await cdp.send('Runtime.enable', {}, sessionId);
      const manifest = { manifest_version: 3, name: 'check', version: '0.1.0', permissions };
      const r = await cdp.send(
        'Runtime.evaluate',
        {
          expression: `chrome.management.getPermissionWarningsByManifest(${JSON.stringify(JSON.stringify(manifest))})`,
          awaitPromise: true,
          returnByValue: true,
        },
        sessionId,
      );
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result?.value || [];
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  async function stop() {
    try {
      await cdp.send('Browser.close');
    } catch {}
    cdp.close();
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return {
    browser: 'chrome',
    extId,
    extOrigin,
    consoleLogs,
    openPopup,
    openPage,
    stopServiceWorkerNow,
    reattachSw,
    permissionWarnings,
    stop,
  };
}

async function launchFirefoxQA(extDir, profileDir, idleMs = 2000) {
  if (!FIREFOX_BIN) throw new Error('Firefox binary not found');
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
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

  const bidi = new BiDi(`${wsUrl}/session`);
  await bidi.open();

  const consoleLogs = [];
  bidi.ws.addEventListener('message', (ev) => {
    let m;
    try {
      m = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (m.method === 'log.entryAdded') {
      const p = m.params || {};
      consoleLogs.push({
        source: p.source?.context || 'firefox',
        level: p.level || 'info',
        text: String(p.text || ''),
      });
    }
  });

  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('session.subscribe', { events: ['log.entryAdded'] }).catch(() => {});
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  let popupContext = null;
  for (let i = 0; i < 80 && !popupContext; i++) {
    const { contexts } = await bidi.send('browsingContext.getTree', {});
    const found = contexts.find(
      (c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'),
    );
    if (found) popupContext = found.context;
    else await sleep(150);
  }
  if (!popupContext) throw new Error('Firefox popup context not found');

  function makePage(context) {
    const evalJs = async (expression, timeoutMs = 60000) => {
      const run = bidi.send('script.evaluate', {
        expression,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      const r = await Promise.race([
        run,
        new Promise((_, rej) => setTimeout(() => rej(new Error(`BiDi eval timeout (${timeoutMs}ms)`)), timeoutMs)),
      ]);
      if (r.type === 'exception') {
        throw new Error(`Firefox eval error: ${r.exceptionDetails?.text || 'exception'}`);
      }
      return unwrapBiDiValue(r.result);
    };
    const close = async () => {
      await bidi.send('browsingContext.close', { context }).catch(() => {});
    };
    return { context, evalJs, close };
  }

  const popupHandle = makePage(popupContext);
  const extOrigin = await popupHandle.evalJs('browser.runtime.getURL("")');
  const extId = await popupHandle.evalJs('browser.runtime.id');

  async function openPopup() {
    await bidi.send('browsingContext.reload', { context: popupContext, wait: 'complete' });
    const p = makePage(popupContext);
    for (let i = 0; i < 60; i++) {
      const len = await p.evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return { ...p, close: async () => {} };
  }

  async function openPage(url) {
    const created = await bidi.send('browsingContext.create', { type: 'tab' });
    const ctx = created.context;
    await bidi.send('browsingContext.navigate', { context: ctx, url, wait: 'complete' });
    return makePage(ctx);
  }

  async function stopServiceWorkerNow() {
    await sleep(idleMs + 700);
    return { stopped: true, method: `firefox-idle-timeout-${idleMs}ms` };
  }

  async function reattachSw() {
    return true;
  }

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
    return unwrapBiDiValue(r.result) || [];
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

  return {
    browser: 'firefox',
    extId,
    extOrigin,
    consoleLogs,
    openPopup,
    openPage,
    stopServiceWorkerNow,
    reattachSw,
    permissionWarnings,
    stop,
  };
}

// --- Helper to wait for a selector in a popup page ---
async function waitForSelector(evalJs, selector, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const ok = await evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`).catch(() => false);
    if (ok) return;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for selector: ${selector}`);
}

async function waitForCondition(evalJs, expr, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const ok = await evalJs(`Boolean(${expr})`).catch(() => false);
    if (ok) return;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for condition: ${expr}`);
}

async function connectAndUnlockViaUi(popup) {
  await waitForCondition(popup.evalJs, 'document.getElementById("sf") || document.getElementById("uf") || document.querySelector("[data-item-id]")', 20000);
  const state = await popup.evalJs(`(() => {
    if (document.querySelector('[data-item-id]')) return 'unlocked';
    if (document.getElementById('uf')) return 'locked';
    if (document.getElementById('sf')) return 'setup';
    return 'unknown';
  })()`);
  if (state === 'unlocked') return;
  if (state === 'setup') {
    await popup.evalJs(`
      document.getElementById('srv').value = ${JSON.stringify(VW_URL)};
      document.getElementById('em').value = ${JSON.stringify(QA_ACCOUNT.email)};
      document.getElementById('mp').value = ${JSON.stringify(QA_ACCOUNT.password)};
      document.getElementById('sf').requestSubmit();
    `);
  } else if (state === 'locked') {
    await popup.evalJs(`
      document.getElementById('mp').value = ${JSON.stringify(QA_ACCOUNT.password)};
      document.getElementById('uf').requestSubmit();
    `);
  } else {
    throw new Error(`Unexpected popup screen state: ${state}`);
  }
  await waitForSelector(popup.evalJs, '[data-item-id]', 30000);
}

// --- Test case builders ---
function buildRandomSchedule(total = 5000) {
  const switchCombos = [
    { caps: false, num: false, sym: false },
    { caps: true, num: false, sym: false },
    { caps: false, num: true, sym: false },
    { caps: false, num: false, sym: true },
    { caps: true, num: true, sym: false },
    { caps: true, num: false, sym: true },
    { caps: false, num: true, sym: true },
    { caps: true, num: true, sym: true },
  ];
  const lengths = [8, 9, 10, 12, 15, 16, 19, 21, 24, 32, 40, 48, 56, 63, 64];
  const schedule = [];

  // 1,500 at length 20 (including defaults and explicit switch combos) for uniqueness check
  for (let i = 0; i < 1500; i++) {
    if (i < 500) {
      schedule.push({ kind: 'random' }); // omitted length & switches
    } else if (i < 1000) {
      schedule.push({ kind: 'random', length: 20, lower: true, caps: true, num: true, sym: true });
    } else {
      const sw = switchCombos[i % switchCombos.length];
      schedule.push({ kind: 'random', length: 20, ...sw });
    }
  }

  // Remaining 3,500 across varied lengths (8..64) and all 8 switch combinations
  for (let i = 0; i < total - 1500; i++) {
    const length = lengths[i % lengths.length];
    const sw = switchCombos[Math.floor(i / lengths.length) % switchCombos.length];
    const opts = { kind: 'random', length, ...sw };
    if (i % 3 === 0) opts.lower = true;
    schedule.push(opts);
  }
  return schedule;
}

function buildWordsSchedule(total = 5000) {
  const counts = [3, 4, 5, 6, 7, 8];
  const switchCombos = [
    {}, // defaults (caps: true, num: true)
    { caps: true, num: true },
    { caps: true, num: false },
    { caps: false, num: true },
    { caps: false, num: false },
  ];
  const schedule = [];
  for (let i = 0; i < total; i++) {
    if (i < 400) {
      schedule.push({ kind: 'words' }); // omitted count & switches
    } else {
      const words = counts[i % counts.length];
      const sw = switchCombos[Math.floor(i / counts.length) % switchCombos.length];
      schedule.push({ kind: 'words', words, ...sw });
    }
  }
  return schedule;
}

function buildBadInputs() {
  const wrongSwitchVals = ['true', 'false', 1, 0, null, {}, []];
  const cases = [
    // Missing / empty / non-object options
    { label: 'options omitted', rawMsg: { type: 'generatePassword' } },
    { label: 'options null', options: null },
    { label: 'options empty {}', options: {} },
    { label: 'options array []', options: [] },
    { label: 'options string', options: 'random' },
    { label: 'options number', options: 42 },
    { label: 'options boolean', options: true },

    // Unknown / missing kind
    { label: 'kind missing ({length:20})', options: { length: 20 } },
    { label: 'kind unknown "pin"', options: { kind: 'pin' } },
    { label: 'kind unknown "passphrase"', options: { kind: 'passphrase' } },
    { label: 'kind empty string', options: { kind: '' } },
    { label: 'kind wrong case "RANDOM"', options: { kind: 'RANDOM' } },
    { label: 'kind wrong case "WORDS"', options: { kind: 'WORDS' } },
    { label: 'kind number 123', options: { kind: 123 } },
    { label: 'kind null', options: { kind: null } },
    { label: 'kind object', options: { kind: {} } },

    // Invalid random lengths
    { label: 'random length 7', options: { kind: 'random', length: 7 } },
    { label: 'random length 65', options: { kind: 'random', length: 65 } },
    { label: 'random length 20.5', options: { kind: 'random', length: 20.5 } },
    { label: 'random length "20"', options: { kind: 'random', length: '20' } },
    { label: 'random length null', options: { kind: 'random', length: null } },
    { label: 'random length 0', options: { kind: 'random', length: 0 } },
    { label: 'random length -1', options: { kind: 'random', length: -1 } },
    { label: 'random length -20', options: { kind: 'random', length: -20 } },
    { label: 'random length 100', options: { kind: 'random', length: 100 } },
    { label: 'random length true', options: { kind: 'random', length: true } },
    { label: 'random length false', options: { kind: 'random', length: false } },
    { label: 'random length []', options: { kind: 'random', length: [] } },
    { label: 'random length {}', options: { kind: 'random', length: {} } },

    // lower: false must be refused
    { label: 'random lower false', options: { kind: 'random', length: 20, lower: false } },
    { label: 'random all switches false', options: { kind: 'random', length: 20, lower: false, caps: false, num: false, sym: false } },

    // Invalid word counts
    { label: 'words count 2', options: { kind: 'words', words: 2 } },
    { label: 'words count 9', options: { kind: 'words', words: 9 } },
    { label: 'words count 4.5', options: { kind: 'words', words: 4.5 } },
    { label: 'words count "4"', options: { kind: 'words', words: '4' } },
    { label: 'words count null', options: { kind: 'words', words: null } },
    { label: 'words count 0', options: { kind: 'words', words: 0 } },
    { label: 'words count -4', options: { kind: 'words', words: -4 } },
    { label: 'words count true', options: { kind: 'words', words: true } },
    { label: 'words count []', options: { kind: 'words', words: [] } },
    { label: 'words count {}', options: { kind: 'words', words: {} } },
  ];

  for (const sw of ['lower', 'caps', 'num', 'sym']) {
    for (const badVal of wrongSwitchVals) {
      cases.push({
        label: `random ${sw}=${JSON.stringify(badVal)}`,
        options: { kind: 'random', length: 20, [sw]: badVal },
      });
    }
  }
  for (const sw of ['caps', 'num']) {
    for (const badVal of wrongSwitchVals) {
      cases.push({
        label: `words ${sw}=${JSON.stringify(badVal)}`,
        options: { kind: 'words', words: 4, [sw]: badVal },
      });
    }
  }
  return cases;
}

// --- Main QA Runner ---
async function main() {
  const results = [];
  const generatedHashes = new Set();
  const generatedValues = []; // Kept strictly in memory for leak scanning; never printed.
  const recordSecret = (val) => {
    if (typeof val === 'string' && val.length >= 8) {
      generatedHashes.add(sha256Str(val));
      generatedValues.push(val);
    }
  };
  const recordCheck = (id, status, summary, evidence = {}) => {
    results.push({ id, status, summary, evidence });
    console.log(`[${status}] ${id}: ${summary}`);
  };

  console.log(`=== QA PR 22 (${TARGET_BROWSER}) ===`);

  // Self-check parser against all 4 hyphenated EFF words before running
  const eff = loadEffWordlist();
  const parserSelfCheck = {
    wordCount: eff.words.length,
    sha256: eff.sha,
    shaMatchesPinned: eff.sha === EXPECTED_WORDLIST_SHA256,
    liveMatch: eff.liveMatch,
    liveSha: eff.liveSha,
    prefixPairs: eff.prefixPairs,
    hyphenWords: eff.hyphenWords,
  };
  if (eff.words.length !== 7776 || eff.sha !== EXPECTED_WORDLIST_SHA256 || eff.prefixPairs !== 0) {
    throw new Error(`EFF wordlist sanity check failed: ${JSON.stringify(parserSelfCheck)}`);
  }
  const hyphenSample = 'Drop-down-Felt-tip-T-shirt-Yo-yo-42';
  const hyphenCheck = validateWordsValue(hyphenSample, { kind: 'words', words: 4, caps: true, num: true }, eff.wordSet);
  if (!hyphenCheck.ok || hyphenCheck.hyphenHits !== 4) {
    throw new Error(`Hyphen parser self-check failed: ${JSON.stringify(hyphenCheck)}`);
  }
  console.log(`[ok] EFF wordlist verified (${eff.words.length} words, sha256 match, 0 prefix pairs, 4 hyphenated words: ${eff.hyphenWords.join(', ')})`);

  // Seed throwaway Vaultwarden 1.38.0
  const app = await loadAppHelpers();
  await seedVaultwarden(app);
  console.log(`[ok] Seeded throwaway Vaultwarden account with ${QA_ITEMS.length} made-up items`);

  // Prepare disposable headless extension copy (keep original dist/ untouched for Check 5)
  const shippedDist = path.join(DIST, TARGET_BROWSER);
  const extCopy = makeHeadlessExtCopy(shippedDist, TARGET_BROWSER);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa-prof-${TARGET_BROWSER}-`));
  const hostile = await startHostileServer();

  let inst = null;
  let popup = null;
  const errorResponsesText = [];

  try {
    inst =
      TARGET_BROWSER === 'chrome'
        ? await launchChromeQA(extCopy, profileDir)
        : await launchFirefoxQA(extCopy, profileDir);
    console.log(`[ok] Launched real ${TARGET_BROWSER} (extId=${inst.extId})`);

    // --- CHECK 5: permissions compared to main ---
    try {
      const prManifest = JSON.parse(fs.readFileSync(path.join(shippedDist, 'manifest.json'), 'utf8'));
      const keysToCompare = [
        'permissions',
        'optional_permissions',
        'optional_host_permissions',
        'host_permissions',
        'content_security_policy',
        'web_accessible_resources',
        'externally_connectable',
        'content_scripts',
        'background',
      ];
      let mainManifest = null;
      let diffs = [];
      let sizeDelta = {};
      if (MAIN_DIST && fs.existsSync(path.join(MAIN_DIST, TARGET_BROWSER, 'manifest.json'))) {
        mainManifest = JSON.parse(fs.readFileSync(path.join(MAIN_DIST, TARGET_BROWSER, 'manifest.json'), 'utf8'));
        for (const k of keysToCompare) {
          const a = JSON.stringify(prManifest[k] ?? null);
          const b = JSON.stringify(mainManifest[k] ?? null);
          if (a !== b) diffs.push({ key: k, main: mainManifest[k] ?? null, pr: prManifest[k] ?? null });
        }
        const trackedFiles = ['background.js', 'popup.js', 'notchkey_core.wasm', 'psl.bin', 'wordlist.bin'];
        for (const f of trackedFiles) {
          const prFile = path.join(shippedDist, f);
          const mainFile = path.join(MAIN_DIST, TARGET_BROWSER, f);
          const prSize = fs.existsSync(prFile) ? fs.statSync(prFile).size : 0;
          const mainSize = fs.existsSync(mainFile) ? fs.statSync(mainFile).size : 0;
          sizeDelta[f] = { mainBytes: mainSize, prBytes: prSize, deltaBytes: prSize - mainSize };
        }
      } else {
        diffs.push({ key: '__main_dist__', main: 'missing', pr: 'present' });
      }
      const warnings = await inst.permissionWarnings(prManifest.permissions || []);
      const ok = diffs.length === 0 && warnings.length === 0;
      recordCheck(
        'permissions',
        ok ? 'PASS' : 'FAIL',
        ok
          ? `Manifest permissions/CSP/background identical to main; browser warnings: []`
          : `Diffs: ${JSON.stringify(diffs)}; warnings: ${JSON.stringify(warnings)}`,
        { permissions: prManifest.permissions, diffs, warnings, sizeDelta },
      );
    } catch (err) {
      recordCheck('permissions', 'FAIL', err.message);
    }

    popup = await inst.openPopup();

    // --- CHECK 4a: signed-out generation works on fresh profile ---
    let signedOutGenOk = false;
    let signedOutDetail = '';
    try {
      const r = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const a = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random' } });
        const b = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words' } });
        return { a, b };
      })()`);
      if (r?.a?.ok) recordSecret(r.a.value);
      if (r?.b?.ok) recordSecret(r.b.value);
      const va = r?.a?.ok ? validateRandomValue(r.a.value, { kind: 'random' }) : { ok: false, err: JSON.stringify(r?.a) };
      const vb = r?.b?.ok ? validateWordsValue(r.b.value, { kind: 'words' }, eff.wordSet) : { ok: false, err: JSON.stringify(r?.b) };
      signedOutGenOk = va.ok && vb.ok;
      signedOutDetail = signedOutGenOk ? 'random + words generated while signed out' : `va=${va.err || 'ok'} vb=${vb.err || 'ok'}`;
    } catch (err) {
      signedOutDetail = err.message;
    }

    // --- CHECK 1: random (5,000 passwords) ---
    try {
      const schedule = buildRandomSchedule(5000);
      const batchSize = 50;
      const len20Set = new Set();
      let len20Count = 0;
      let len20Dupes = 0;
      let passed = 0;
      const failures = [];
      const t0 = Date.now();

      for (let i = 0; i < schedule.length; i += batchSize) {
        const batch = schedule.slice(i, i + batchSize);
        const resBatch = await popup.evalJs(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const optsList = ${JSON.stringify(batch)};
          return Promise.all(optsList.map((options) => api.runtime.sendMessage({ type: 'generatePassword', options })));
        })()`, 120000);

        for (let j = 0; j < batch.length; j++) {
          const opts = batch[j];
          const res = resBatch[j];
          if (!res || res.ok !== true) {
            failures.push({ idx: i + j, opts, err: `bad response: ${res?.reason || 'missing'}` });
            continue;
          }
          recordSecret(res.value);
          const v = validateRandomValue(res.value, opts);
          if (!v.ok) {
            failures.push({ idx: i + j, opts, err: v.err });
            continue;
          }
          const expectedLen = opts.length === undefined ? 20 : opts.length;
          if (expectedLen === 20) {
            len20Count++;
            const h = sha256Str(res.value);
            if (len20Set.has(h)) len20Dupes++;
            else len20Set.add(h);
          }
          passed++;
        }
        if ((i + batchSize) % 1000 === 0) {
          console.log(`  [progress] random ${Math.min(i + batchSize, schedule.length)}/${schedule.length}`);
        }
      }
      const elapsedMs = Date.now() - t0;
      if (len20Dupes > 0) failures.push({ idx: -1, err: `${len20Dupes} duplicate length-20 passwords` });
      const ok = failures.length === 0 && passed === 5000 && len20Dupes === 0;
      recordCheck(
        'random-5000',
        ok ? 'PASS' : 'FAIL',
        ok
          ? `5000/5000 valid in ${elapsedMs}ms (${len20Count} at length 20, 0 duplicates)`
          : `${passed}/5000 valid, ${failures.length} failures, ${len20Dupes} len-20 dupes`,
        { passed, total: 5000, len20Count, len20Dupes, elapsedMs, sampleFailures: failures.slice(0, 15) },
      );
    } catch (err) {
      recordCheck('random-5000', 'FAIL', err.message);
    }

    // --- CHECK 2: words (5,000 phrases) ---
    try {
      const schedule = buildWordsSchedule(5000);
      const batchSize = 50;
      let passed = 0;
      let totalHyphenWordHits = 0;
      let default4Set = new Set();
      let default4Count = 0;
      let default4Dupes = 0;
      const failures = [];
      const t0 = Date.now();

      for (let i = 0; i < schedule.length; i += batchSize) {
        const batch = schedule.slice(i, i + batchSize);
        const resBatch = await popup.evalJs(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const optsList = ${JSON.stringify(batch)};
          return Promise.all(optsList.map((options) => api.runtime.sendMessage({ type: 'generatePassword', options })));
        })()`, 120000);

        for (let j = 0; j < batch.length; j++) {
          const opts = batch[j];
          const res = resBatch[j];
          if (!res || res.ok !== true) {
            failures.push({ idx: i + j, opts, err: `bad response: ${res?.reason || 'missing'}` });
            continue;
          }
          recordSecret(res.value);
          const v = validateWordsValue(res.value, opts, eff.wordSet);
          if (!v.ok) {
            failures.push({ idx: i + j, opts, err: v.err });
            continue;
          }
          totalHyphenWordHits += v.hyphenHits || 0;
          if (opts.words === undefined) {
            default4Count++;
            const h = sha256Str(res.value);
            if (default4Set.has(h)) default4Dupes++;
            else default4Set.add(h);
          }
          passed++;
        }
        if ((i + batchSize) % 1000 === 0) {
          console.log(`  [progress] words ${Math.min(i + batchSize, schedule.length)}/${schedule.length}`);
        }
      }
      const elapsedMs = Date.now() - t0;
      const ok = failures.length === 0 && passed === 5000 && default4Dupes === 0;
      recordCheck(
        'words-5000',
        ok ? 'PASS' : 'FAIL',
        ok
          ? `5000/5000 valid in ${elapsedMs}ms (${totalHyphenWordHits} hyphenated EFF word hits parsed cleanly, liveListMatch=${eff.liveMatch})`
          : `${passed}/5000 valid, ${failures.length} failures, ${default4Dupes} default dupes`,
        {
          passed,
          total: 5000,
          totalHyphenWordHits,
          default4Count,
          default4Dupes,
          elapsedMs,
          wordlist: parserSelfCheck,
          sampleFailures: failures.slice(0, 15),
        },
      );
    } catch (err) {
      recordCheck('words-5000', 'FAIL', err.message);
    }

    // --- CHECK 3: bad input ---
    try {
      const cases = buildBadInputs();
      const resList = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const cases = ${JSON.stringify(cases)};
        const out = [];
        for (const c of cases) {
          const payload = c.rawMsg ? c.rawMsg : { type: 'generatePassword', options: c.options };
          const r = await api.runtime.sendMessage(payload);
          out.push({ label: c.label, r });
        }
        // Extra probes: NaN/Infinity become null over JSON/structured clone; also check unknown extra field
        const nanRes = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: NaN } });
        const infRes = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: Infinity } });
        const extraFieldRes = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20, extraUnknown: true } });
        const recovery = await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20 } });
        return { out, nanRes, infRes, extraFieldRes, recovery };
      })()`, 60000);

      const failures = [];
      for (const item of resList.out) {
        const r = item.r;
        if (r && typeof r.error === 'string') errorResponsesText.push(r.error);
        if (!r || r.ok !== false || 'value' in r || typeof r.error !== 'string' || !r.error.trim() || typeof r.reason !== 'string') {
          failures.push({ label: item.label, response: r });
        }
      }
      for (const [label, r] of [['random length NaN', resList.nanRes], ['random length Infinity', resList.infRes]]) {
        if (r && typeof r.error === 'string') errorResponsesText.push(r.error);
        if (!r || r.ok !== false || 'value' in r || typeof r.error !== 'string' || !r.error.trim()) {
          failures.push({ label, response: r });
        }
      }
      if (resList.extraFieldRes?.ok) recordSecret(resList.extraFieldRes.value);
      const recoveryOk = resList.recovery?.ok === true && validateRandomValue(resList.recovery.value, { kind: 'random', length: 20 }).ok;
      if (resList.recovery?.ok) recordSecret(resList.recovery.value);
      if (!recoveryOk) failures.push({ label: 'recovery-after-bad-inputs', response: { ok: resList.recovery?.ok } });

      const totalCases = cases.length + 2;
      const ok = failures.length === 0;
      recordCheck(
        'bad-input',
        ok ? 'PASS' : 'FAIL',
        ok
          ? `${totalCases}/${totalCases} bad inputs cleanly refused with error & no password; recovery OK (extraUnknownField=${resList.extraFieldRes?.ok ? 'ignored' : 'refused'})`
          : `${failures.length}/${totalCases + 1} bad-input checks failed`,
        {
          totalCases,
          extraUnknownFieldOk: resList.extraFieldRes?.ok ?? null,
          extraUnknownFieldReason: resList.extraFieldRes?.reason ?? null,
          failures: failures.slice(0, 20),
        },
      );
    } catch (err) {
      recordCheck('bad-input', 'FAIL', err.message);
    }

    // --- CHECK 4b: 50 requests at once ---
    let burst50Ok = false;
    let burst50Detail = '';
    try {
      const burstOpts = [];
      for (let i = 0; i < 20; i++) burstOpts.push({ kind: 'random', length: 20 });
      for (let i = 0; i < 10; i++) burstOpts.push({ kind: 'random', length: 8 + i * 5, caps: i % 2 === 0, num: i % 3 !== 0, sym: i % 2 === 1 });
      for (let i = 0; i < 15; i++) burstOpts.push({ kind: 'words', words: 3 + (i % 6), caps: i % 2 === 0, num: i % 3 !== 0 });
      burstOpts.push({ kind: 'random', length: 7 });
      burstOpts.push({ kind: 'random', length: 65 });
      burstOpts.push({ kind: 'random', lower: false });
      burstOpts.push({ kind: 'words', words: 9 });
      burstOpts.push({ kind: 'unknown' });

      const t0 = Date.now();
      const resBurst = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const list = ${JSON.stringify(burstOpts)};
        return Promise.all(list.map((options) => api.runtime.sendMessage({ type: 'generatePassword', options })));
      })()`, 60000);
      const elapsedMs = Date.now() - t0;

      const errs = [];
      const seen20 = new Set();
      for (let i = 0; i < 45; i++) {
        const r = resBurst[i];
        if (!r?.ok) {
          errs.push(`idx ${i} failed: ${r?.reason}`);
          continue;
        }
        recordSecret(r.value);
        const v = burstOpts[i].kind === 'random'
          ? validateRandomValue(r.value, burstOpts[i])
          : validateWordsValue(r.value, burstOpts[i], eff.wordSet);
        if (!v.ok) errs.push(`idx ${i} invalid: ${v.err}`);
        if (i < 20) {
          const h = sha256Str(r.value);
          if (seen20.has(h)) errs.push(`duplicate len-20 at idx ${i}`);
          seen20.add(h);
        }
      }
      for (let i = 45; i < 50; i++) {
        if (!resBurst[i] || resBurst[i].ok !== false || 'value' in resBurst[i]) {
          errs.push(`invalid idx ${i} was not refused`);
        }
      }
      burst50Ok = errs.length === 0;
      burst50Detail = burst50Ok ? `45 valid + 5 invalid handled concurrently in ${elapsedMs}ms (20/20 len-20 unique)` : errs.join('; ');
    } catch (err) {
      burst50Detail = err.message;
    }

    // --- CHECK 4c: background stopped halfway ---
    let bgStopOk = false;
    let bgStopEvidence = {};
    try {
      // Warm up generator first
      await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        await api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random' } });
      })()`);

      let inflightSummary = { total: 25, ok: 0, rejected: 0, unexpected: 0 };
      if (TARGET_BROWSER === 'chrome') {
        // Launch 25 concurrent requests without awaiting yet, then terminate SW mid-flight
        const inflightPromise = popup.evalJs(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const jobs = Array.from({ length: 25 }, (_, i) =>
            api.runtime.sendMessage({ type: 'generatePassword', options: i % 2 === 0 ? { kind: 'random', length: 24 } : { kind: 'words', words: 4 } })
              .then((r) => ({ state: 'resolved', ok: r?.ok === true, value: r?.ok ? r.value : undefined, reason: r?.reason }))
              .catch((e) => ({ state: 'rejected', msg: String(e?.message || e) }))
          );
          return Promise.all(jobs);
        })()`, 30000);
        await sleep(5);
        const stopInfo = await inst.stopServiceWorkerNow();
        const inflight = await inflightPromise;
        for (const item of inflight) {
          if (item.state === 'resolved' && item.ok) {
            recordSecret(item.value);
            const ok = item.value.length === 24
              ? validateRandomValue(item.value, { kind: 'random', length: 24 }).ok
              : validateWordsValue(item.value, { kind: 'words', words: 4 }, eff.wordSet).ok;
            if (ok) inflightSummary.ok++;
            else inflightSummary.unexpected++;
          } else if (item.state === 'rejected' || (item.state === 'resolved' && !item.ok)) {
            inflightSummary.rejected++;
          } else {
            inflightSummary.unexpected++;
          }
        }
        bgStopEvidence.stopInfo = stopInfo;
      } else {
        // Firefox: wait past idle timeout so MV3 event page suspends, then wake with concurrent calls
        const stopInfo = await inst.stopServiceWorkerNow();
        bgStopEvidence.stopInfo = stopInfo;
        inflightSummary = { note: 'Firefox BiDi suspends event page on idle timeout rather than force-killing mid-flight' };
      }

      // Immediately after stop/suspend, verify fresh random + words calls wake background and succeed
      const post = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        return Promise.all([
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20 } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 32 } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words', words: 4 } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words', words: 6, caps: false, num: false } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 12, sym: false } }),
        ]);
      })()`, 30000);
      await inst.reattachSw();

      const postChecks = [
        { kind: 'random', length: 20 },
        { kind: 'random', length: 32 },
        { kind: 'words', words: 4 },
        { kind: 'words', words: 6, caps: false, num: false },
        { kind: 'random', length: 12, sym: false },
      ];
      let postOkCount = 0;
      for (let i = 0; i < post.length; i++) {
        if (post[i]?.ok) {
          recordSecret(post[i].value);
          const v = postChecks[i].kind === 'random'
            ? validateRandomValue(post[i].value, postChecks[i])
            : validateWordsValue(post[i].value, postChecks[i], eff.wordSet);
          if (v.ok) postOkCount++;
        }
      }
      bgStopEvidence.inflight = inflightSummary;
      bgStopEvidence.postOkCount = postOkCount;
      bgStopOk = postOkCount === 5 && (TARGET_BROWSER !== 'chrome' || inflightSummary.unexpected === 0);
    } catch (err) {
      bgStopEvidence.error = err.message;
    }

    // --- CHECK 4d: vault unlocked -> search & matching -> lock while generating -> unlock -> signOut while generating -> reconnect ---
    let vaultLifecycleOk = false;
    let vaultLifecycleEvidence = {};
    try {
      await connectAndUnlockViaUi(popup);
      const before = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const site = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://app.mail.example/inbox', pageOnly: true });
        const hostile = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://mail.example.evil.test/', pageOnly: true });
        const search = await api.runtime.sendMessage({ type: 'queryCore', query: 'qa mail' });
        return { site, hostile, search };
      })()`);
      const beforeOk =
        before?.site?.coreAvailable === true &&
        before.site.matches?.length === 1 &&
        before?.hostile?.coreAvailable === true &&
        before.hostile.matches?.length === 0 &&
        before?.search?.coreAvailable === true &&
        before.search.matches?.length >= 1;

      // Lock while generating 20 passwords concurrently
      const lockRace = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const genJobs = Array.from({ length: 20 }, (_, i) =>
          api.runtime.sendMessage({ type: 'generatePassword', options: i % 2 === 0 ? { kind: 'random', length: 20 } : { kind: 'words', words: 4 } })
        );
        const lockJob = api.runtime.sendMessage({ type: 'lock' });
        const [lockRes, gens] = await Promise.all([lockJob, Promise.all(genJobs)]);
        const stateAfter = await api.runtime.sendMessage({ type: 'getState' });
        const queryLocked = await api.runtime.sendMessage({ type: 'queryCore', query: 'qa mail' });
        const whileLocked = await Promise.all([
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20 } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words', words: 5 } }),
        ]);
        return { lockRes, gens, screenAfter: stateAfter?.state?.screen, queryLocked, whileLocked };
      })()`, 30000);

      let lockGenValid = 0;
      for (let i = 0; i < lockRace.gens.length; i++) {
        const r = lockRace.gens[i];
        if (!r?.ok) continue;
        recordSecret(r.value);
        const v = i % 2 === 0
          ? validateRandomValue(r.value, { kind: 'random', length: 20 })
          : validateWordsValue(r.value, { kind: 'words', words: 4 }, eff.wordSet);
        if (v.ok) lockGenValid++;
      }
      const whileLockedValid =
        lockRace.whileLocked?.[0]?.ok &&
        validateRandomValue(lockRace.whileLocked[0].value, { kind: 'random', length: 20 }).ok &&
        lockRace.whileLocked?.[1]?.ok &&
        validateWordsValue(lockRace.whileLocked[1].value, { kind: 'words', words: 5 }, eff.wordSet).ok;
      if (lockRace.whileLocked?.[0]?.ok) recordSecret(lockRace.whileLocked[0].value);
      if (lockRace.whileLocked?.[1]?.ok) recordSecret(lockRace.whileLocked[1].value);

      // Unlock again and confirm search & matching still work
      await popup.close();
      popup = await inst.openPopup();
      await connectAndUnlockViaUi(popup);
      const afterUnlock = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const site = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://bank.example/login', pageOnly: true });
        const search = await api.runtime.sendMessage({ type: 'queryCore', query: 'qa bank' });
        return { site, search };
      })()`);
      const afterUnlockOk =
        afterUnlock?.site?.coreAvailable === true &&
        afterUnlock.site.matches?.length === 1 &&
        afterUnlock?.search?.coreAvailable === true &&
        afterUnlock.search.matches?.length >= 1;

      // Sign out while generating 20 passwords concurrently
      const signOutRace = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const genJobs = Array.from({ length: 20 }, (_, i) =>
          api.runtime.sendMessage({ type: 'generatePassword', options: i % 2 === 0 ? { kind: 'random', length: 24 } : { kind: 'words', words: 4 } })
        );
        const soJob = api.runtime.sendMessage({ type: 'signOut' });
        const [soRes, gens] = await Promise.all([soJob, Promise.all(genJobs)]);
        const stateAfter = await api.runtime.sendMessage({ type: 'getState' });
        const whileSignedOut = await Promise.all([
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'random', length: 20 } }),
          api.runtime.sendMessage({ type: 'generatePassword', options: { kind: 'words', words: 4 } }),
        ]);
        return { soRes, gens, screenAfter: stateAfter?.state?.screen, whileSignedOut };
      })()`, 30000);

      let soGenValid = 0;
      for (let i = 0; i < signOutRace.gens.length; i++) {
        const r = signOutRace.gens[i];
        if (!r?.ok) continue;
        recordSecret(r.value);
        const v = i % 2 === 0
          ? validateRandomValue(r.value, { kind: 'random', length: 24 })
          : validateWordsValue(r.value, { kind: 'words', words: 4 }, eff.wordSet);
        if (v.ok) soGenValid++;
      }
      const whileSignedOutValid =
        signOutRace.whileSignedOut?.[0]?.ok &&
        validateRandomValue(signOutRace.whileSignedOut[0].value, { kind: 'random', length: 20 }).ok &&
        signOutRace.whileSignedOut?.[1]?.ok &&
        validateWordsValue(signOutRace.whileSignedOut[1].value, { kind: 'words', words: 4 }, eff.wordSet).ok;
      if (signOutRace.whileSignedOut?.[0]?.ok) recordSecret(signOutRace.whileSignedOut[0].value);
      if (signOutRace.whileSignedOut?.[1]?.ok) recordSecret(signOutRace.whileSignedOut[1].value);

      // Reconnect once more and confirm search & matching still work
      await popup.close();
      popup = await inst.openPopup();
      await connectAndUnlockViaUi(popup);
      const afterReconnect = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const site = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://app.mail.example/inbox', pageOnly: true });
        const hostile = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://mail.example.evil.test/', pageOnly: true });
        const search = await api.runtime.sendMessage({ type: 'queryCore', query: 'qa mail' });
        return { site, hostile, search };
      })()`);
      const afterReconnectOk =
        afterReconnect?.site?.coreAvailable === true &&
        afterReconnect.site.matches?.length === 1 &&
        afterReconnect?.hostile?.coreAvailable === true &&
        afterReconnect.hostile.matches?.length === 0 &&
        afterReconnect?.search?.coreAvailable === true &&
        afterReconnect.search.matches?.length >= 1;

      vaultLifecycleEvidence = {
        beforeOk,
        lockScreenAfter: lockRace.screenAfter,
        lockQueryReason: lockRace.queryLocked?.reason,
        lockGenValid,
        whileLockedValid,
        afterUnlockOk,
        signOutScreenAfter: signOutRace.screenAfter,
        soGenValid,
        whileSignedOutValid,
        afterReconnectOk,
      };
      vaultLifecycleOk =
        beforeOk &&
        lockRace.screenAfter === 'locked' &&
        lockRace.queryLocked?.coreAvailable === false &&
        lockRace.queryLocked?.reason === 'locked' &&
        lockGenValid === 20 &&
        whileLockedValid &&
        afterUnlockOk &&
        signOutRace.screenAfter === 'setup' &&
        soGenValid === 20 &&
        whileSignedOutValid &&
        afterReconnectOk;
    } catch (err) {
      vaultLifecycleEvidence.error = err.message;
    }

    // --- CHECK 4e: hostile web page trying to ask ---
    let webPageBlockedOk = false;
    let webPageEvidence = {};
    try {
      const wp = await inst.openPage(hostile.url);
      const probe = await wp.evalJs(`(async () => {
        const extId = ${JSON.stringify(inst.extId)};
        const extOrigin = ${JSON.stringify(inst.extOrigin)};
        const res = {};
        try {
          res.chromeRuntime = typeof globalThis.chrome?.runtime?.sendMessage;
          if (typeof globalThis.chrome?.runtime?.sendMessage === 'function') {
            res.chromeSend = await new Promise((resolve) => {
              try {
                globalThis.chrome.runtime.sendMessage(extId, { type: 'generatePassword', options: { kind: 'random' } }, (r) => {
                  resolve({ reply: r ?? null, lastError: globalThis.chrome.runtime.lastError?.message || null });
                });
                setTimeout(() => resolve({ timeout: true }), 1500);
              } catch (e) {
                resolve({ threw: String(e?.message || e) });
              }
            });
          }
        } catch (e) {
          res.chromeErr = String(e?.message || e);
        }
        try {
          res.browserRuntime = typeof globalThis.browser?.runtime?.sendMessage;
          if (typeof globalThis.browser?.runtime?.sendMessage === 'function') {
            res.browserSend = await globalThis.browser.runtime.sendMessage(extId, { type: 'generatePassword', options: { kind: 'random' } });
          }
        } catch (e) {
          res.browserErr = String(e?.message || e);
        }
        res.fetches = {};
        for (const asset of ['wordlist.bin', 'notchkey_core.wasm', 'popup.html']) {
          try {
            const fr = await fetch(extOrigin + asset);
            res.fetches[asset] = { ok: fr.ok, status: fr.status };
          } catch (e) {
            res.fetches[asset] = { blocked: true, err: String(e?.message || e).slice(0, 80) };
          }
        }
        return res;
      })()`, 20000);
      await wp.close();

      const gotPassword = Boolean(probe?.chromeSend?.reply?.value || probe?.browserSend?.value);
      const anyFetchOk = Object.values(probe?.fetches || {}).some((f) => f && f.ok);
      webPageBlockedOk = !gotPassword && !anyFetchOk;
      webPageEvidence = probe;
    } catch (err) {
      webPageEvidence.error = err.message;
    }

    // --- CHECK 4f: no generated password in storage or console ---
    let noLeakOk = false;
    let noLeakEvidence = {};
    try {
      const dump = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const local = await api.storage.local.get(null).catch(() => ({}));
        const session = api.storage.session?.get ? await api.storage.session.get(null).catch(() => ({})) : {};
        const sync = api.storage.sync?.get ? await api.storage.sync.get(null).catch(() => ({})) : {};
        const ls = Object.entries(globalThis.localStorage || {});
        const ss = Object.entries(globalThis.sessionStorage || {});
        return {
          localJson: JSON.stringify(local),
          sessionJson: JSON.stringify(session),
          syncJson: JSON.stringify(sync),
          lsJson: JSON.stringify(ls),
          ssJson: JSON.stringify(ss),
        };
      })()`, 30000);

      const storageCombined = `${dump.localJson}\n${dump.sessionJson}\n${dump.syncJson}\n${dump.lsJson}\n${dump.ssJson}`;
      const consoleCombined = inst.consoleLogs.map((l) => l.text).join('\n');
      const errorsCombined = errorResponsesText.join('\n');

      // Also check using a fast sliding check against all generated values (exact strings >= 8 chars)
      let storageHits = 0;
      let consoleHits = 0;
      let errorHits = 0;
      for (const val of generatedValues) {
        if (storageCombined.includes(val)) storageHits++;
        if (consoleCombined.includes(val)) consoleHits++;
        if (errorsCombined.includes(val)) errorHits++;
      }

      // Filter console errors that look like real extension errors (ignore expected hostile web-page fetch blocks)
      const extConsoleErrors = inst.consoleLogs.filter((l) => {
        if (l.level !== 'error' && l.level !== 'exception') return false;
        const t = l.text;
        if (/wordlist\.bin|notchkey_core\.wasm|popup\.html|chrome-extension|moz-extension|net::ERR_BLOCKED/i.test(t)) return false;
        return true;
      });

      noLeakOk = storageHits === 0 && consoleHits === 0 && errorHits === 0;
      noLeakEvidence = {
        scannedPasswords: generatedValues.length,
        uniqueHashes: generatedHashes.size,
        storageBytes: storageCombined.length,
        consoleLogCount: inst.consoleLogs.length,
        storageHits,
        consoleHits,
        errorHits,
        extConsoleErrors: extConsoleErrors.slice(0, 10),
      };
    } catch (err) {
      noLeakEvidence.error = err.message;
    }

    const aroundOk = signedOutGenOk && burst50Ok && bgStopOk && vaultLifecycleOk && webPageBlockedOk && noLeakOk;
    recordCheck(
      'around-it',
      aroundOk ? 'PASS' : 'FAIL',
      aroundOk
        ? 'All around-it checks passed (signed-out, 50-burst, bg-stop, lock/signOut races + search/matching, hostile web page blocked, 0 leaks in storage/console)'
        : `Failures: signedOut=${signedOutGenOk} burst50=${burst50Ok} bgStop=${bgStopOk} vaultLifecycle=${vaultLifecycleOk} webPageBlocked=${webPageBlockedOk} noLeak=${noLeakOk}`,
      {
        signedOut: { ok: signedOutGenOk, detail: signedOutDetail },
        burst50: { ok: burst50Ok, detail: burst50Detail },
        bgStop: { ok: bgStopOk, ...bgStopEvidence },
        vaultLifecycle: { ok: vaultLifecycleOk, ...vaultLifecycleEvidence },
        webPageBlocked: { ok: webPageBlockedOk, ...webPageEvidence },
        noLeak: { ok: noLeakOk, ...noLeakEvidence },
      },
    );
  } finally {
    if (inst) await inst.stop().catch(() => {});
    await hostile.close().catch(() => {});
    fs.rmSync(extCopy, { recursive: true, force: true });
    fs.rmSync(profileDir, { recursive: true, force: true });
    // Clear in-memory list explicitly
    generatedValues.fill('');
  }

  const failed = results.filter((r) => r.status !== 'PASS');
  const summary = {
    browser: TARGET_BROWSER,
    verdict: failed.length === 0 ? 'PASS' : 'FAIL',
    timestamp: new Date().toISOString(),
    results,
  };

  if (OUT_PATH) {
    fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
    fs.writeFileSync(OUT_PATH, JSON.stringify(summary, null, 2) + '\n');
  }

  console.log('\n=== SUMMARY ===');
  for (const r of results) console.log(`  ${r.status.padEnd(4)} | ${r.id} | ${r.summary}`);
  console.log(`VERDICT (${TARGET_BROWSER}): ${summary.verdict}`);

  if (failed.length > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('QA script crashed:', err);
  process.exit(1);
});
