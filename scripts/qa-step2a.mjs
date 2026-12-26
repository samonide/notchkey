// Independent Step 2a browser QA (real Chromium / Firefox, real Vaultwarden 1.38.0).
// Public repository and artifacts: no real secrets, tokens, or local filesystem paths.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import {
  seedAll,
  waitForServer,
  generateTotp,
  changeMasterPassword,
  verifyV2ServerMarking,
  adminUser,
  adminConfig,
} from './qa/seed.mjs';
import { FaultProxy, startHtmlLoginServer } from './qa/fault-proxy.mjs';
import { launchBrowserSession } from './qa/browser.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const args = process.argv.slice(2);
function argVal(flag, def = null) {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
}
const BROWSER = argVal('--browser', 'chrome');
const GROUP = argVal('--group', 'all');
const WATCHDOG_MS = 60000;
const SCREENSHOT_DIR = path.resolve(argVal('--screenshots', path.join(ROOT, 'qa-evidence', 'screenshots', BROWSER)));
const REPORT_PATH = path.resolve(argVal('--report', path.join(ROOT, 'qa-evidence', 'report-' + BROWSER + '.json')));
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const CONTAINER = process.env.QA_CONTAINER_NAME || '';
const PROXY_PORT = Number(process.env.QA_PROXY_PORT || 18081);
const HTML_PORT = Number(process.env.QA_HTML_PORT || 18082);

const report = {
  browser: BROWSER,
  group: GROUP,
  buildCommit: process.env.GITHUB_SHA || '',
  vaultwarden: '1.38.0',
  customPort: Number(new URL(VW_URL).port || 80),
  testCopyHostPermissionPreGranted: true,
  checks: [],
  screenshots: [],
  errors: [],
  storage: {},
  diskScan: null,
  timings: {},
  fatal: null,
};
let secrets = [];
function addSecret(value) {
  if (typeof value === 'string' && value.length >= 5 && !secrets.includes(value)) secrets.push(value);
}
function sanitize(input) {
  let s = String(input ?? '');
  for (const secret of secrets) {
    if (secret && s.includes(secret)) s = s.split(secret).join('[redacted]');
  }
  s = s.replace(/\/home\/[^\s"'<>)]+/g, '<path>');
  s = s.replace(/\/tmp\/[^\s"'<>)]+/g, '<tmp>');
  s = s.replace(/\/var\/folders\/[^\s"'<>)]+/g, '<path>');
  return s.slice(0, 1200);
}
function log(line) {
  console.log(sanitize(line));
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function fetchT(url, init = {}) {
  return fetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(20000) });
}
async function waitUntil(fn, timeoutMs = 10000, intervalMs = 80) {
  const start = Date.now();
  let lastErr = null;
  while (Date.now() - start < timeoutMs) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      lastErr = e;
    }
    await sleep(intervalMs);
  }
  throw new Error('Timed out waiting' + (lastErr ? ': ' + lastErr.message : ''));
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
function groupFor(id) {
  if (id === 'errors-console-page' || id === 's5-profile-disk-scan') return 'all';
  if (id.startsWith('s2a-refusal-') || id.startsWith('s2a-ended-session-') || id === 's2a-empty-vault-hidden-sync') return 'refusals';
  if (
    id.startsWith('s2a-bg-stop-') ||
    id.startsWith('s2a-back-') ||
    id.startsWith('s2a-escape-') ||
    id.startsWith('s2a-late-') ||
    id.startsWith('s2a-first-sync-') ||
    id === 's2a-long-server-name-layout' ||
    id === 's2a-2fa-network-error-calm-dark'
  ) return 'interactions';
  if (
    id.startsWith('s2a-timeout-') ||
    id === 's2a-slow-sync-keeps-sending' ||
    id.startsWith('s2a-oversize-') ||
    id === 's2a-big-vault-storage-full' ||
    id === 's2a-autolock-during-dripping-sync' ||
    id.startsWith('s2a-redirect-')
  ) return 'limits';
  return 'step1';
}
function checkInGroup(id) {
  if (GROUP === 'all') return true;
  const g = groupFor(id);
  return g === 'all' || g === GROUP;
}
async function recoverBrowserAfterWatchdog() {
  if (!session) return;
  try {
    await Promise.race([
      session.restart(),
      sleep(30000).then(() => { throw new Error('browser restart watchdog'); }),
    ]);
    page = BROWSER === 'chrome' ? await session.openPopup() : session.popup;
    await page.waitForSelector('#app', 15000);
    log('[RECOVER] fresh browser started after watchdog');
  } catch (e) {
    log('[RECOVER-FAIL] ' + sanitize(e && e.message ? e.message : String(e)));
  }
}
async function check(id, title, fn, watchdogMs = WATCHDOG_MS) {
  if (!checkInGroup(id)) return;
  log('[START] ' + id + ' - ' + title);
  const work = Promise.resolve().then(fn);
  work.catch(() => {});
  let timerId = null;
  const timeout = new Promise((_, reject) => {
    timerId = setTimeout(() => {
      const e = new Error('WATCHDOG: check exceeded ' + watchdogMs + 'ms');
      e.watchdog = true;
      reject(e);
    }, watchdogMs);
  });
  try {
    const res = await Promise.race([work, timeout]);
    clearTimeout(timerId);
    let actual = 'passed';
    let evidence = [];
    if (typeof res === 'string') actual = res;
    else if (res && typeof res === 'object') {
      actual = res.actual ? String(res.actual) : 'passed';
      evidence = res.evidence || [];
    }
    report.checks.push({
      id,
      title,
      status: 'PASS',
      expected: title,
      actual: sanitize(actual).slice(0, 700),
      evidence,
    });
    log('[PASS] ' + id + ' - ' + title + ' :: ' + actual);
  } catch (e) {
    clearTimeout(timerId);
    const isWatchdog = Boolean(e && e.watchdog);
    let msg = sanitize(e && e.message ? e.message : String(e));
    if (isWatchdog && page) {
      try {
        const diag = await Promise.race([
          page.eval('({href:location.href,text:(document.getElementById("app")?.textContent||"").slice(0,220),active:(document.activeElement&&(document.activeElement.id||document.activeElement.dataset?.act||document.activeElement.tagName))||""})'),
          sleep(2000).then(() => null),
        ]);
        if (diag) msg += ' diag=' + sanitize(JSON.stringify(diag));
      } catch {}
      await recoverBrowserAfterWatchdog();
    }
    report.checks.push({
      id,
      title,
      status: 'FAIL',
      expected: title,
      actual: msg.slice(0, 900),
      evidence: [],
    });
    log('[FAIL] ' + id + ' - ' + title + ' :: ' + msg);
  }
}
function untested(id, title, reason) {
  if (!checkInGroup(id)) return;
  report.checks.push({ id, title, status: 'UNTESTED', expected: title, actual: sanitize(reason), evidence: [] });
  log('[UNTESTED] ' + id + ' - ' + title + ' :: ' + reason);
}

// --- Build crypto/API bundle used to seed made-up fixtures server-side ---
const outDir = path.join(ROOT, 'out');
fs.mkdirSync(outDir, { recursive: true });
const bundlePath = path.join(outDir, 'qa-crypto-' + BROWSER + '.mjs');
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
const app = await import(pathToFileURL(bundlePath).href);

function makeTestExtCopy() {
  const src = path.join(ROOT, 'dist', BROWSER);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-ext-' + BROWSER + '-'));
  fs.cpSync(src, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*', 'http://long-server-name-for-qa-layout-check.example.test/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (BROWSER === 'firefox') {
    const bgPath = path.join(tmp, 'background.js');
    const extra =
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n" +
      ";(async()=>{try{const k='__qaBgBoot';const r=await browser.storage.session.get(k);await browser.storage.session.set({[k]:Number(r[k]||0)+1});}catch{}})();\n";
    fs.appendFileSync(bgPath, extra);
  }
  return tmp;
}

function checkShippedManifest(target) {
  const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'dist', target, 'manifest.json'), 'utf8'));
  expect(m.manifest_version === 3, target + ' manifest_version must be 3');
  expect(!m.host_permissions, target + ' must not declare broad host_permissions');
  const optKey = target === 'chrome' ? 'optional_host_permissions' : 'optional_permissions';
  expect(Array.isArray(m[optKey]), target + ' missing ' + optKey);
  for (const pattern of ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*', 'http://[::1]/*']) {
    expect(m[optKey].includes(pattern), target + ' ' + optKey + ' missing ' + pattern);
  }
  expect(JSON.stringify(m.permissions.slice().sort()) === JSON.stringify(['alarms', 'storage', 'unlimitedStorage']), target + ' permissions unexpected: ' + JSON.stringify(m.permissions));
  if (target === 'chrome') expect(m.background && m.background.service_worker === 'background.js', 'chrome service_worker missing');
  else expect(m.background && Array.isArray(m.background.scripts) && m.background.scripts.includes('background.js'), 'firefox background scripts missing');
  return target + ': MV3, optional per-server permissions only, permissions=' + m.permissions.join(',');
}

async function stopServer() {
  if (!CONTAINER) throw new Error('QA_CONTAINER_NAME is not set; cannot stop real Vaultwarden container');
  const run = (cmd, a) => {
    try {
      execFileSync(cmd, a, { stdio: 'ignore', timeout: 30000 });
      return true;
    } catch {
      return false;
    }
  };
  const ok = run('docker', ['stop', CONTAINER]) || run('sudo', ['-n', 'docker', 'stop', CONTAINER]);
  expect(ok, 'docker stop failed for Vaultwarden container');
  await waitUntil(async () => {
    try {
      const res = await fetchT(VW_URL + '/alive');
      return !res.ok;
    } catch {
      return true;
    }
  }, 15000, 200).catch(() => {});
  let stillUp = false;
  try {
    const res = await fetchT(VW_URL + '/alive');
    stillUp = res.ok;
  } catch {}
  expect(!stillUp, 'Vaultwarden still answers after stop');
}
async function startServer() {
  if (!CONTAINER) throw new Error('QA_CONTAINER_NAME is not set; cannot start real Vaultwarden container');
  const run = (cmd, a) => {
    try {
      execFileSync(cmd, a, { stdio: 'ignore', timeout: 30000 });
      return true;
    } catch {
      return false;
    }
  };
  const ok = run('docker', ['start', CONTAINER]) || run('sudo', ['-n', 'docker', 'start', CONTAINER]);
  expect(ok, 'docker start failed for Vaultwarden container');
  await waitForServer(VW_URL, 60000);
}
async function ensureServerUp() {
  try {
    const res = await fetchT(VW_URL + '/alive');
    if (res.ok) return;
  } catch {}
  await startServer();
}

// Sentinel values checked in storage / profile disk. Labels never include secret values.
const sentinels = [];
const capturedTokens = new Set();
function addSentinel(label, value) {
  if (typeof value === 'string' && value && !sentinels.some((s) => s.value === value)) {
    sentinels.push({ label, value });
  }
}
function buildSentinels(accounts) {
  addSecret('Definitely-Wrong-Setup-Pass!');
  addSentinel('wrongPassword:setup', 'Definitely-Wrong-Setup-Pass!');
  addSecret('Qa-Unlock-Wrong-Pass-2026!');
  addSentinel('wrongPassword:unlock', 'Qa-Unlock-Wrong-Pass-2026!');
  for (const [acctName, acct] of Object.entries(accounts)) {
    addSentinel('masterPassword:' + acctName, acct.password);
    addSecret(acct.password);
    if (acct.totpSecret) {
      addSentinel('totpSecret:' + acctName, acct.totpSecret);
      addSecret(acct.totpSecret);
    }
    if (acctName === 'bulk') {
      addSentinel('bulkItemNamePrefix', 'Bulk Login ');
      addSentinel('bulkUsernamePrefix', 'bulk.user.');
      addSentinel('bulkPasswordPrefix', 'Bulk-Secret-');
      for (const item of acct.items) {
        if (item.kind) {
          addSentinel('bulkSpecialName:' + item.kind, item.name);
          addSentinel('bulkSpecialUsername:' + item.kind, item.username);
          addSentinel('bulkSpecialPassword:' + item.kind, item.password);
          addSecret(item.password);
        }
      }
      for (const [tag, it] of [['first', acct.items[0]], ['last', acct.items[995]]]) {
        addSentinel('bulk' + tag + 'Name', it.name);
        addSentinel('bulk' + tag + 'Username', it.username);
        addSentinel('bulk' + tag + 'Password', it.password);
      }
    } else {
      for (const item of acct.items) {
        addSentinel('itemName:' + acctName + ':' + item.id.slice(0, 8), item.name);
        addSentinel('username:' + acctName + ':' + item.id.slice(0, 8), item.username);
        addSentinel('itemPassword:' + acctName + ':' + item.id.slice(0, 8), item.password);
        addSecret(item.password);
      }
    }
  }
}

async function storageSummary() {
  const sentinelJson = JSON.stringify(sentinels);
  return await page.eval(
    `(async()=>{
      const api=globalThis.browser??globalThis.chrome;
      const local=await api.storage.local.get(null);
      const session=await api.storage.session.get(null);
      const localStr=JSON.stringify(local);
      const sessionStr=JSON.stringify(session);
      const sentinels=${sentinelJson};
      const hits=(text)=>sentinels.filter(s=>text.includes(s.value)).map(s=>s.label);
      const ignored=(k)=>String(k).startsWith('__qa');
      const acct=local.account||null;
      const enc=acct&&typeof acct.encryptedRefreshToken==='string'?acct.encryptedRefreshToken:null;
      return {
        localKeys:Object.keys(local).filter(k=>!ignored(k)).sort(),
        sessionKeys:Object.keys(session).filter(k=>!ignored(k)).sort(),
        hasAccount:!!acct,
        hasSyncCache:!!local.syncCache,
        cacheCount:local.syncCache&&Array.isArray(local.syncCache.ciphers)?local.syncCache.ciphers.length:0,
        syncedAt:local.syncCache?local.syncCache.syncedAt:null,
        prefs:local.prefs||null,
        lockReason:local.lockReason||null,
        encryptedRefreshTokenPresent:!!enc,
        encryptedRefreshTokenOk:typeof enc==='string'&&/^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(enc)&&enc.length>30,
        legacyRefreshToken:!!(acct&&Object.prototype.hasOwnProperty.call(acct,'refreshToken')),
        accountEmail:acct?acct.email:null,
        accountServer:acct?acct.serverUrl:null,
        accountHasAccessToken:!!(acct&&Object.prototype.hasOwnProperty.call(acct,'accessToken')),
        sessionHasUserKey:typeof session.userKeyB64==='string'&&session.userKeyB64.length>0,
        sessionHasAccessToken:typeof session.accessToken==='string'&&session.accessToken.length>0,
        sessionLockAt:typeof session.lockAt==='number'?session.lockAt:null,
        sessionStay:typeof session.stayDuration==='string'?session.stayDuration:null,
        localPlaintextHits:hits(localStr),
        sessionPlaintextHits:hits(sessionStr),
        bgBoot:Number(session.__qaBgBoot||0)
      };
    })()`,
  );
}

function assertNoPlaintext(summary, where) {
  expect(summary.localPlaintextHits.length === 0, where + ': plaintext found in storage.local: ' + summary.localPlaintextHits.join(', '));
  expect(summary.sessionPlaintextHits.length === 0, where + ': plaintext found in storage.session: ' + summary.sessionPlaintextHits.join(', '));
  expect(!summary.accountHasAccessToken, where + ': accessToken stored in storage.local account');
  expect(!summary.legacyRefreshToken, where + ': legacy plaintext refreshToken field present in storage.local');
}
function assertLockedStorage(summary, where) {
  expect(summary.sessionKeys.length === 0, where + ': session keys remain: ' + summary.sessionKeys.join(', '));
  expect(!summary.sessionHasUserKey, where + ': userKey remains in session');
  expect(!summary.sessionHasAccessToken, where + ': accessToken remains in session');
  assertNoPlaintext(summary, where);
}
function assertSignedOutStorage(summary, where) {
  expect(!summary.hasAccount, where + ': account remains after sign out');
  expect(!summary.hasSyncCache, where + ': syncCache remains after sign out');
  expect(!summary.localKeys.includes('lockReason'), where + ': lockReason remains after sign out');
  expect(!summary.localKeys.includes('signingOut'), where + ': signingOut marker remains after sign out');
  assertLockedStorage(summary, where);
}

async function alarmInfo() {
  return await page.eval(
    `(async()=>{
      const api=globalThis.browser??globalThis.chrome;
      if(!api.alarms||typeof api.alarms.get!=='function') return {supported:false};
      try{
        const a=await api.alarms.get('notchkey-autolock');
        return {supported:true, alarm:a?{scheduledTime:typeof a.scheduledTime==='number'?a.scheduledTime:null, periodInMinutes:a.periodInMinutes??null}:null};
      }catch(e){return {supported:false, error:String(e&&e.message||e)};}
    })()`,
  );
}
async function rowsEval() {
  return await page.eval(
    `Array.from(document.querySelectorAll('.row')).map(r=>({id:r.getAttribute('data-item-id')||'',name:(r.querySelector('.nm')?.textContent||''),username:(r.querySelector('.us')?.textContent||'')}))`,
  );
}
function expectedRows(acct) {
  return acct.items.map((it) => ({
    id: it.id,
    name: it.kind === 'broken' ? 'Can’t read this item' : it.name,
    username: it.kind === 'broken' ? 'It may be damaged. Nothing was changed.' : it.username,
  }));
}
function compareRows(actual, acct) {
  const exp = expectedRows(acct);
  expect(actual.length === exp.length, 'row count mismatch: DOM ' + actual.length + ' vs expected ' + exp.length);
  const byId = new Map(actual.map((r) => [r.id, r]));
  for (const e of exp) {
    const got = byId.get(e.id);
    expect(got, 'missing row for item id ending ' + e.id.slice(-6));
    expect(got.name === e.name, 'name mismatch for item ending ' + e.id.slice(-6) + ': got ' + JSON.stringify(got.name).slice(0, 100));
    expect(got.username === e.username, 'username mismatch for item ending ' + e.id.slice(-6) + ': got ' + JSON.stringify(got.username).slice(0, 100));
  }
  return exp.length + ' rows match seeded plaintext';
}
async function serverSyncIds() {
  const token = await page.eval(
    "(async()=>{const api=globalThis.browser??globalThis.chrome;const s=await api.storage.session.get('accessToken');return typeof s.accessToken==='string'?s.accessToken:null;})()",
  );
  expect(typeof token === 'string' && token.length > 0, 'no access token in session to compare with server');
  const res = await fetchT(VW_URL + '/api/sync', {
    headers: { Authorization: 'Bearer ' + token, Accept: 'application/json' },
  });
  expect(res.ok, 'server /api/sync returned HTTP ' + res.status);
  const json = await res.json();
  return (Array.isArray(json.ciphers) ? json.ciphers : [])
    .filter((c) => c && !c.deletedDate && c.id)
    .map((c) => c.id);
}
async function verifyRowsAgainstServer(acct, label) {
  const actual = await rowsEval();
  const desc = compareRows(actual, acct);
  const serverIds = await serverSyncIds();
  expect(serverIds.length === acct.items.length, label + ': server holds ' + serverIds.length + ' non-deleted ciphers, expected ' + acct.items.length);
  const expIds = new Set(acct.items.map((i) => i.id));
  for (const id of serverIds) expect(expIds.has(id), label + ': server cipher id not seeded');
  for (const id of expIds) expect(serverIds.includes(id), label + ': seeded cipher id missing on server');
  const domIds = new Set(actual.map((r) => r.id));
  expect(domIds.size === serverIds.length, label + ': DOM ids count ' + domIds.size + ' vs server ' + serverIds.length);
  for (const id of serverIds) expect(domIds.has(id), label + ': server item missing from popup list');
  return desc + '; server non-deleted ciphers=' + serverIds.length + '; DOM ids match server';
}

// --- Page state helpers (each scenario starts from a clean setup) ---
let page = null;
let session = null;
async function freshPopup() {
  page = await session.openFreshPopup();
  await page.waitForSelector('#app', 15000);
  await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20', 15000);
  return page;
}
async function waitForAny(selectors, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    for (const sel of selectors) {
      try {
        if (await page.eval('Boolean(document.querySelector(' + JSON.stringify(sel) + '))')) return sel;
      } catch {}
    }
    await sleep(80);
  }
  let diag = '';
  try {
    diag = await page.eval('({text:(document.getElementById("app")?.textContent||"").slice(0,160),active:document.activeElement?.id||document.activeElement?.dataset?.act||document.activeElement?.tagName})');
  } catch {}
  throw new Error('Timed out waiting for any of ' + selectors.join(', ') + ' diag=' + JSON.stringify(diag));
}
async function waitSetup() {
  await page.waitForSelector('#sf');
}
async function waitLocked() {
  await page.waitForSelector('#uf');
}
async function waitList(minRows = 1, timeoutMs = 30000) {
  await page.waitForSelector('#list', timeoutMs);
  await waitUntil(async () => (await page.eval('document.querySelectorAll(".row").length')) >= minRows, timeoutMs, 100);
}
async function ensureSetup() {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      await freshPopup();
      const view = await waitForAny(['#sf', '#wt', '#tf', '#uf', '#theme', '#list'], 12000);
      if (view === '#sf') return;
      if (view === '#wt') {
        await page.click('[data-act=weakback]');
        await page.waitForSelector('#sf');
        return;
      }
      if (view === '#tf') {
        await page.click('[data-act=cancel2fa]');
        await page.waitForSelector('#sf');
        return;
      }
      if (view === '#uf') {
        await page.click('[data-act=switchAccount]');
        await page.waitForSelector('#sf');
        return;
      }
      if (view === '#theme') {
        await page.click('[data-act=signOut]');
        await page.waitForSelector('#sf');
        return;
      }
      if (view === '#list') {
        await page.click('[data-act=settings]');
        await page.waitForSelector('[data-act=signOut]');
        await page.click('[data-act=signOut]');
        await page.waitForSelector('#sf');
        return;
      }
    } catch {
      try {
        await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;await api.runtime.sendMessage({type:'signOut'});return true;})()");
      } catch {}
    }
  }
  throw new Error('Could not return popup to setup screen');
}
async function ensureTheme(theme) {
  const cur = await page.eval('document.documentElement.dataset.theme');
  if (cur === theme) return;
  await page.eval(
    "(async()=>{const api=globalThis.browser??globalThis.chrome;await api.runtime.sendMessage({type:" +
      JSON.stringify('setTheme') +
      ",theme:" +
      JSON.stringify(theme) +
      "});return true;})()",
  );
  await freshPopup();
}
async function connectAccount(acct, opts = {}) {
  const serverUrl = opts.serverUrl || VW_URL;
  const stay = opts.stay || '12h';
  const password = opts.password || acct.password;
  await ensureSetup();
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', password);
  await page.selectByKeyboard('#stay', stay);
  await page.click('#sf button[type=submit]');
  const first = await waitForAny(['#wt', '#list', '#uf', '#srve', '#mpe', '#tf'], 20000);
  if (first === '#wt') {
    if (!opts.acceptWeak) throw new Error('Unexpected weaker-password-protection screen for ' + acct.email);
    await page.click('[data-act=weakgo]');
    const second = await waitForAny(['#list', '#uf', '#srve', '#mpe'], 20000);
    if (second !== '#list') {
      const err = await page.eval('document.querySelector("[role=alert]")?.textContent || ""');
      throw new Error('Weak-KDF continue failed: ' + err.slice(0, 120));
    }
  } else if (first === '#srve' || first === '#mpe') {
    const err = await page.eval('document.querySelector("[role=alert]")?.textContent || ""');
    throw new Error('Setup error for ' + acct.email + ': ' + err.slice(0, 140));
  } else if (first === '#uf') {
    throw new Error('Unexpected locked screen after connect for ' + acct.email);
  } else if (first === '#tf') {
    throw new Error('Unexpected 2FA screen for ' + acct.email);
  }
  const minRows = opts.minRows ?? Math.max(1, acct.items.length);
  await waitList(minRows, opts.timeout || 30000);
  return await storageSummary();
}
async function lockNow() {
  await page.click('.foot [data-act=lock]');
  await waitLocked();
}
async function openSettings() {
  await page.click('[data-act=settings]');
  await page.waitForSelector('#theme');
}
async function signOutToSetup() {
  if (await page.eval('Boolean(document.querySelector("#sf"))')) return;
  if (await page.eval('Boolean(document.querySelector("#uf"))')) {
    await page.click('[data-act=switchAccount]');
    await page.waitForSelector('#sf');
    return;
  }
  if (!(await page.eval('Boolean(document.querySelector("#theme"))'))) {
    await page.click('[data-act=settings]');
    await page.waitForSelector('[data-act=signOut]');
  }
  await page.click('[data-act=signOut]');
  await page.waitForSelector('#sf');
}

async function waitNextTotpStep(secret, previousCode) {
  const start = Date.now();
  while (Date.now() - start < 32000) {
    const now = Date.now();
    if (generateTotp(secret, now) !== previousCode) {
      await sleep(700);
      return generateTotp(secret, Date.now());
    }
    await sleep(1000);
  }
  throw new Error('TOTP time step did not advance');
}
async function bgState() {
  return await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const r=await api.runtime.sendMessage({type:'getState'});return (r&&r.state)||null;})()");
}
async function waitBgState(pred, timeoutMs = 15000) {
  let last = null;
  return await waitUntil(async () => {
    last = await bgState();
    return last && pred(last) ? last : null;
  }, timeoutMs, 100);
}
async function alertText(timeoutMs = 15000) {
  await page.waitForSelector('[role=alert]', timeoutMs);
  return await page.eval('document.querySelector("[role=alert]")?.textContent || ""');
}
async function endSessionByDeauth(acct) {
  await adminUser(VW_URL, acct.email, 'deauth');
  await page.click('.foot [data-act=sync]');
  await waitLocked();
  const reason = await page.eval('document.getElementById("lock-reason")?.textContent || ""');
  expect(/server ended the session/i.test(reason), 'expected server-ended-session lock reason, got: ' + reason);
  return reason;
}
async function expectRefusedNote(expectedReason) {
  await waitBgState((s) => s.serverNote && s.serverNote.kind === 'refused', 15000);
  const st = await bgState();
  expect(st.screen === 'unlocked', 'expected unlocked cached vault with refused note, got screen ' + st.screen);
  expect(st.offline === false, 'refusal note must not be marked offline');
  expect(st.needsSignIn === true, 'refused cached vault should set needsSignIn true');
  const dom = await page.eval(
    "(function(){var note=document.querySelector('.note');return {noteText:note?note.textContent:'',heading:note&&note.querySelector('b')?note.querySelector('b').textContent:'',btnText:note&&note.querySelector('button')?note.querySelector('button').textContent:'',btnAct:note&&note.querySelector('button')?note.querySelector('button').dataset.act:'',tall:!!(note&&note.classList.contains('tall')),syncButtons:document.querySelectorAll('[data-act=sync]').length,rows:document.querySelectorAll('.row').length};})()",
  );
  expect(dom.heading === 'The server refused the sign-in', 'refused note heading wrong: ' + dom.heading);
  expect(dom.noteText.includes(expectedReason), 'refused note missing reason "' + expectedReason + '": ' + dom.noteText.slice(0, 240));
  expect(dom.noteText.includes('Your logins still work.'), 'refused note missing cached-vault reassurance: ' + dom.noteText.slice(0, 240));
  expect(dom.btnText === 'Sign in again' && dom.btnAct === 'lock', 'refused note should offer Sign in again (lock), got ' + dom.btnText + ' / ' + dom.btnAct);
  expect(dom.tall, 'refusal note should use the tall note layout');
  expect(dom.syncButtons === 0, 'refused cached vault should hide every Sync now/Try again control');
  return { st, dom };
}
async function scanProfile(profileDir, entries) {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        try {
          walk(full);
        } catch {}
      } else if (ent.isFile()) files.push(full);
    }
  };
  walk(profileDir);
  const patterns = [];
  for (const e of entries) {
    patterns.push({ label: e.label, buf: Buffer.from(e.value, 'utf8'), encoding: 'utf8' });
    patterns.push({ label: e.label, buf: Buffer.from(e.value, 'utf16le'), encoding: 'utf16le' });
  }
  const hits = [];
  let bytesScanned = 0;
  let filesScanned = 0;
  for (const file of files) {
    let buf;
    try {
      const st = fs.statSync(file);
      if (st.size > 60 * 1024 * 1024) continue;
      buf = fs.readFileSync(file);
    } catch {
      continue;
    }
    filesScanned++;
    bytesScanned += buf.length;
    const rel = path.relative(profileDir, file).replace(/\\/g, '/');
    for (const pat of patterns) {
      if (pat.buf.length > 0 && buf.includes(pat.buf)) {
        if (hits.length < 30) hits.push({ label: pat.label, encoding: pat.encoding, file: rel.slice(0, 120) });
        else hits.push({ label: 'more_hits', encoding: '', file: '' });
        break;
      }
    }
  }
  return { filesScanned, bytesScanned, hits };
}

async function main() {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  let extCopy = null;
  let profileDir = null;
  let proxy = null;
  let targetPortProxy = null;
  let targetHostProxy = null;
  let htmlServer = null;

  for (const target of ['chrome', 'firefox']) {
    await check('manifest-' + target, 'Shipped ' + target + ' MV3 manifest uses per-server optional permissions only', async () => checkShippedManifest(target));
  }

  try {
    proxy = await new FaultProxy({
      listenPort: PROXY_PORT,
      targetBase: VW_URL,
      knownMasterPasswords: [],
    }).start();
    proxy.onRefreshToken = (tok) => {
      if (typeof tok === 'string' && tok.length > 10 && !capturedTokens.has(tok)) {
        capturedTokens.add(tok);
        addSentinel('refreshTokenPlaintext:' + capturedTokens.size, tok);
        proxy.capturedRefreshTokenCount = capturedTokens.size;
      }
    };
    htmlServer = await startHtmlLoginServer(HTML_PORT);
    targetPortProxy = await new FaultProxy({ listenPort: 18083, targetBase: VW_URL }).start();
    targetHostProxy = await new FaultProxy({ listenPort: 18084, targetBase: VW_URL }).start();
    await waitForServer(VW_URL, 60000);

    const tSeed = Date.now();
    const accounts = await seedAll(app, VW_URL);
    report.timings.seedMs = Date.now() - tSeed;
    log('Seeded made-up accounts/items on real Vaultwarden 1.38.0 (count=' + Object.keys(accounts).length + ' accounts)');
    buildSentinels(accounts);
    proxy.knownMasterPasswords = Object.values(accounts).map((a) => a.password);

    extCopy = makeTestExtCopy();
    profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-prof-' + BROWSER + '-'));
    const launched = await launchBrowserSession(BROWSER, {
      extDir: extCopy,
      profileDir,
      screenshotDir: SCREENSHOT_DIR,
      secrets,
      // Forced 3s idle is only needed for stop/wake and Back/Escape race groups; timeout/refusal
      // groups use 30s so the product's own 15s/25s request limits fire first.
      firefoxIdleMs: (GROUP === 'step1' || GROUP === 'interactions') ? 3000 : 30000,
    });
    session = launched.session;
    page = launched.popup;

    const shot = async (name) => {
      try {
        const f = await page.screenshot(BROWSER + '-' + name);
        if (f && !report.screenshots.includes(f)) report.screenshots.push(f);
        return f || '';
      } catch (e) {
        log('Screenshot failed (' + name + '): ' + sanitize(e.message));
        return '';
      }
    };

    const daily = accounts.daily;
    const main = accounts.main;
    const totp2 = accounts.totp2;
    const v1 = accounts.v1;
    const v2argon = accounts.v2argon;
    const proxyAcct = accounts.v1pbkdf2;
    const bulk = accounts.bulk;
    const weakAcct = accounts.weak;
    const pwAcct = accounts.pwchange;
    const emptyAcct = accounts.empty;
    const refuseSso = accounts.refuseSso;
    const refuseUnverified = accounts.refuseUnverified;
    const refuseVersion = accounts.refuseVersion;
    const refuseUnknown = accounts.refuseUnknown;
    const refuseDisabled = accounts.refuseDisabled;
    const wrongPwAcct = accounts.wrongpw;
    const firstSyncAcct = accounts.firstsync;
    const endedAcct = accounts.ended;
    const totpNet = accounts.totpNet;
    const totpLateBack = accounts.totpLateBack;
    const totpBack = accounts.totpBack;
    const totpEscape = accounts.totpEscape;

    await check('browser-extension-loaded', BROWSER + ' loads built MV3 extension and popup', async () => {
      await page.waitForSelector('#app');
      const proto = await page.eval('location.protocol');
      expect(proto === 'chrome-extension:' || proto === 'moz-extension:', 'unexpected extension protocol');
      const len = await page.eval('(document.getElementById("app")?.innerHTML||"").length');
      expect(len > 20, 'popup did not render');
      return BROWSER + ' extension loaded, popup rendered (' + len + ' chars)';
    });

    // ================= S0: setup validation / negative cases =================
    await check('s0-initial-setup', 'Fresh setup screen: focus on server field, default 12h, light theme', async () => {
      await ensureSetup();
      const s = await page.eval('({theme:document.documentElement.dataset.theme,stay:document.getElementById("stay")?.value,active:document.activeElement?.id,h1:document.querySelector("h1")?.textContent})');
      expect(s.active === 'srv', 'initial focus expected #srv, got ' + s.active);
      expect(s.stay === '12h', 'default stay expected 12h got ' + s.stay);
      expect(s.theme === 'light', 'expected light theme on fresh profile, got ' + s.theme);
      expect(/Connect your server/i.test(s.h1 || ''), 'setup heading missing');
      await shot('setup-light');
      return 'theme=' + s.theme + ', stay=' + s.stay + ', focus=#srv';
    });

    await check('s0-https-only', 'Rejects plain HTTP for non-local server before any network call', async () => {
      await ensureSetup();
      await page.fill('#srv', 'http://vault.example.test');
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Typed-Https-Pass-1!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve');
      const err = await page.eval('document.getElementById("srve").textContent');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(/HTTPS/i.test(err), 'expected HTTPS error, got ' + err);
      expect(!mpBad, 'password field wrongly marked invalid');
      return 'server error: ' + err.slice(0, 120);
    });

    await check('s0-empty-server', 'Empty server address shows clear field error', async () => {
      await ensureSetup();
      await page.fill('#srv', '');
      await page.fill('#mp', 'Typed-Empty-Pass-1!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve');
      const err = await page.eval('document.getElementById("srve").textContent');
      expect(/address/i.test(err), 'unexpected empty URL error: ' + err);
      return 'server error: ' + err.slice(0, 120);
    });

    await check('s0-mistyped-keeps-password', 'Mistyped or unreachable server address shows error and keeps typed master password', async () => {
      await ensureSetup();
      await page.fill('#srv', 'http://vault.example.test');
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Typed-Keep-Pass-1!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve');
      const kept1 = await page.eval('document.getElementById("mp").value');
      expect(kept1 === 'Typed-Keep-Pass-1!', 'HTTPS error cleared typed master password');
      await page.fill('#srv', 'http://127.0.0.1:18099');
      await page.fill('#mp', 'Typed-Keep-Pass-2!');
      await page.click('#sf button[type=submit]');
      await waitUntil(async () => {
        const txt = await page.eval('document.getElementById("srve")?.textContent || ""');
        return txt.length > 3 ? txt : '';
      }, 12000, 100);
      const kept2 = await page.eval('document.getElementById("mp").value');
      const err = await page.eval('document.getElementById("srve").textContent');
      expect(kept2 === 'Typed-Keep-Pass-2!', 'unreachable-address error cleared typed master password');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(!mpBad, 'password field wrongly blamed for unreachable address');
      return 'HTTPS error kept password; unreachable error kept password; server error=' + err.slice(0, 100);
    });

    await check('s0-html-login-page', 'Login/HTML page returned instead of JSON shows clear network error, not wrong password', async () => {
      await ensureSetup();
      await page.fill('#srv', htmlServer.url);
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Typed-Html-Pass-1!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve', 12000);
      const err = await page.eval('document.getElementById("srve").textContent');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(/Unexpected response|network|VPN/i.test(err), 'HTML login page not reported as network error: ' + err);
      expect(!mpBad, 'password field wrongly marked invalid for HTML response');
      return 'server error: ' + err.slice(0, 140);
    });

    await check('s0-server-down-setup', 'Server down at setup (real container stopped): clear network error, keeps password, recovers', async () => {
      await ensureSetup();
      await stopServer();
      try {
        await page.fill('#srv', VW_URL);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#srve', 15000);
        const err = await page.eval('document.getElementById("srve").textContent');
        const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
        const kept = await page.eval('document.getElementById("mp").value');
        expect(err.length > 3, 'missing error while server down');
        expect(!mpBad, 'password field wrongly blamed while server down');
        expect(!/wrong|didn’t open|incorrect/i.test(err), 'server-down message wrongly blames password: ' + err);
        expect(kept === daily.password, 'server-down setup error cleared master password');
        return 'while down: ' + err.slice(0, 140) + '; password retained';
      } finally {
        await startServer();
      }
    });

    await check('s0-unsupported-2fa', 'Other two-step method (non-authenticator) gets clear not-supported-yet message', async () => {
      await ensureSetup();
      proxy.setConfig({ twoFactorProviderForEmail: accounts.unsupported.email, twoFactorProviders: ['1'] });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', accounts.unsupported.email);
        await page.fill('#mp', accounts.unsupported.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#sf [role=alert]', 12000);
        const err = await page.eval('document.querySelector("#sf [role=alert]").textContent');
        expect(/not supported yet/i.test(err), 'expected not-supported message, got: ' + err);
        return err.slice(0, 160);
      } finally {
        proxy.reset();
      }
    });

    await check('s0-wrong-password-setup', 'Wrong master password at setup shows clear auth error (not network/raw 400)', async () => {
      await ensureSetup();
      await page.fill('#srv', VW_URL);
      await page.fill('#em', daily.email);
      await page.fill('#mp', 'Definitely-Wrong-Setup-Pass!');
      await page.click('#sf button[type=submit]');
      const sel = await waitForAny(['#mpe', '#srve', '#sf [role=alert]'], 15000);
      const err = await page.eval((sel === '#mpe' ? 'document.getElementById("mpe")' : 'document.querySelector("[role=alert]")') + '?.textContent || ""');
      expect(/Email or master password is wrong|password.*wrong|didn’t/i.test(err), 'wrong password at setup gave unclear error: ' + err.slice(0, 140));
      expect(!/Sign-in failed \(400\)|No answer|network/i.test(err), 'wrong password at setup blamed network: ' + err.slice(0, 140));
      const field = await page.eval('({value:document.getElementById("mp")?.value ?? null,bad:document.getElementById("mp")?.getAttribute("aria-invalid") === "true",boxBad:!!document.querySelector("#sf .box.bad")})');
      expect(field.value === '', 'real wrong password at setup must clear the master password field, got ' + JSON.stringify(field.value));
      expect(field.bad && field.boxBad, 'real wrong password at setup must mark the password field red');
      return 'error: ' + err.slice(0, 140) + '; field cleared and marked';
    });

    // ================= S1: V2 + PBKDF2 list/sync and TOTP =================
    await check('s1-connect-v2-pbkdf2-list-sync', 'Connect real Vaultwarden on custom port: V2 + PBKDF2, list matches server, sync now', async () => {
      await ensureServerUp();
      const tBefore = Date.now();
      const summary = await connectAccount(daily, { stay: '4h' });
      const tAfter = Date.now();
      const desc = await verifyRowsAgainstServer(daily, 'daily');
      assertNoPlaintext(summary, 'after V2 connect');
      expect(summary.hasAccount && summary.hasSyncCache, 'account/cache missing in local storage');
      expect(summary.encryptedRefreshTokenPresent && summary.encryptedRefreshTokenOk, 'encryptedRefreshToken missing/malformed');
      expect(summary.sessionHasUserKey && summary.sessionHasAccessToken, 'session key/token missing');
      expect(summary.sessionStay === '4h', 'session stay expected 4h got ' + summary.sessionStay);
      expect(typeof summary.sessionLockAt === 'number', 'lockAt missing');
      const lockAt = summary.sessionLockAt;
      expect(lockAt >= tBefore + 4 * 3600 * 1000 - 1000 && Math.abs(lockAt - (tAfter + 4 * 3600 * 1000)) < 15000, 'lockAt not ~= unlock time + 4h');
      const alarm = await alarmInfo();
      if (alarm.supported && alarm.alarm && alarm.alarm.scheduledTime) {
        expect(Math.abs(alarm.alarm.scheduledTime - lockAt) < 10000, 'alarm scheduledTime differs from lockAt');
      }
      await shot('daily-unlocked-light');
      await page.click('.foot [data-act=sync]');
      await waitUntil(async () => {
        const t = await page.eval('document.querySelector("[role=status]")?.textContent || ""');
        return /Up to date/i.test(t);
      }, 15000, 100);
      const desc2 = await verifyRowsAgainstServer(daily, 'daily-sync');
      return desc + '; sync now ok: ' + desc2 + '; stay=4h, lockAt-now=' + Math.round((lockAt - Date.now()) / 1000) + 's';
    });

    await check('s1-wrong-totp-message', 'Wrong authenticator code shows clear wrong-code message (not raw 400)', async () => {
      await ensureServerUp();
      await ensureSetup();
      let alertText = '';
      try {
        await page.fill('#srv', VW_URL);
        await page.fill('#em', main.email);
        await page.fill('#mp', main.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        const focus = await page.eval('document.activeElement?.id');
        expect(focus === 'totp', '2FA focus expected #totp, got ' + focus);
        await page.fill('#totp', '000000');
        await page.click('#tf button[type=submit]');
        await page.waitForSelector('#tpe, #tf [role=alert]', 15000);
        alertText = await page.eval('document.querySelector("#tpe, #tf [role=alert]")?.textContent || ""');
      } finally {
        if (await page.eval('Boolean(document.querySelector("#tf"))')) {
          await page.click('[data-act=cancel2fa]');
          await page.waitForSelector('#sf');
        }
      }
      expect(/That code did not work/i.test(alertText), 'wrong TOTP code message unclear: ' + alertText.slice(0, 140));
      return 'message: ' + alertText.slice(0, 140);
    });

    await check('s1-totp-login-success', 'V2 + PBKDF2 account with authenticator code connects, list matches server', async () => {
      await ensureServerUp();
      await ensureSetup();
      await page.fill('#srv', VW_URL);
      await page.fill('#em', main.email);
      await page.fill('#mp', main.password);
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#tf', 20000);
      const code = generateTotp(main.totpSecret, Date.now());
      await page.fill('#totp', code);
      await page.click('#tf button[type=submit]');
      await waitList(2, 30000);
      const desc = await verifyRowsAgainstServer(main, 'main');
      const summary = await storageSummary();
      assertNoPlaintext(summary, 'after TOTP login');
      expect(summary.encryptedRefreshTokenOk, 'encryptedRefreshToken missing after TOTP login');
      expect(summary.sessionHasUserKey && summary.sessionHasAccessToken, 'session missing after TOTP login');
      await shot('totp-unlocked-light');
      return desc + '; encrypted refresh token stored';
    });

    // ================= S2: server down/offline/lock/timeout/durations/restart/cycles =================
    await check('s2-server-down-offline-list', 'Server down later: offline banner appears, cached list stays visible', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '4h' });
      await stopServer();
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 15000);
        const banner = await page.eval('document.querySelector(".note").textContent');
        expect(/Can’t reach/i.test(banner), 'offline banner missing: ' + banner);
        expect(/Your logins still work/i.test(banner), 'offline reassurance missing: ' + banner);
        const r = await rowsEval();
        expect(r.length === 3, 'expected 3 cached rows offline, got ' + r.length);
        await shot('offline-list-light');
        return 'banner=' + banner.replace(/\s+/g, ' ').slice(0, 120) + '; rows=' + r.length;
      } finally {
        await startServer();
      }
    });

    await check('s2-manual-lock-offline-wrongpw-offline-unlock', 'Manual lock reason, offline wrong password rejected, offline unlock opens cached vault', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '4h' });
      await stopServer();
      try {
        await lockNow();
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason), 'unexpected manual lock reason: ' + reason);
        const s1 = await storageSummary();
        assertLockedStorage(s1, 'manual lock');
        expect(s1.hasAccount && s1.hasSyncCache, 'encrypted account/cache should stay after lock');
        await shot('locked-manual-offline-light');
        await page.fill('#mp', 'Wrong-Master-Offline!');
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('#uf [role=alert]', 15000);
        const err = await page.eval('document.querySelector("#uf [role=alert]")?.textContent || ""');
        expect(/offline/i.test(err), 'wrong-password offline message should explain offline check: ' + err);
        expect(/changed it elsewhere|connection|didn’t open/i.test(err), 'wrong-password offline message unclear: ' + err);
        const offlineUi = await page.eval('({bad:!!document.querySelector("#uf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",mp:document.getElementById("mp")?.value||""})');
        expect(!offlineUi.bad && !offlineUi.invalid, 'offline check must be a plain hint, not a red wrong-password field');
        expect(offlineUi.mp === 'Wrong-Master-Offline!', 'offline check should keep the typed password in the field');
        const s2 = await storageSummary();
        assertLockedStorage(s2, 'wrong offline password');
        await page.fill('#mp', daily.password);
        await page.click('#uf button[type=submit]');
        await waitList(3, 25000);
        await page.waitForSelector('.note', 10000);
        const desc = compareRows(await rowsEval(), daily) + ' (offline; server unreachable)';
        const s3 = await storageSummary();
        assertNoPlaintext(s3, 'offline unlock');
        expect(s3.sessionHasUserKey, 'session key missing after offline unlock');
        await shot('offline-unlocked-light');
        return 'reason=' + reason.slice(0, 70) + '; wrong offline pw=' + err.slice(0, 60) + '; ' + desc;
      } finally {
        await startServer();
      }
    });

    await check('s2-timeout-sleep-4h', 'Timeout after simulated sleep/clock jump past 4h locks with 4 hours reason', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '4h' });
      await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;await api.storage.session.set({lockAt:Date.now()-60000});return true;})()');
      await freshPopup();
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/Your 4 hours ran out/i.test(reason), 'expected 4 hours timeout reason, got: ' + reason);
      const summary = await storageSummary();
      assertLockedStorage(summary, 'timeout 4h');
      expect(summary.lockReason && summary.lockReason.kind === 'timeout', 'lockReason not timeout');
      expect(summary.lockReason.duration === '4h', 'lockReason duration not 4h');
      await shot('locked-timeout-4h-light');
      return 'reason=' + reason.slice(0, 100);
    });

    await check('s2-server-recovery-online-sync', 'After server returns: offline unlock then reconnect clears banner and syncs', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      await stopServer();
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 15000);
        await lockNow();
        await page.fill('#mp', daily.password);
        await page.click('#uf button[type=submit]');
        await waitList(3, 25000);
        await page.waitForSelector('.note', 10000);
      } finally {
        await startServer();
      }
      await page.click('.note [data-act=sync]');
      await waitUntil(async () => !(await page.eval('Boolean(document.querySelector(".note"))')), 15000, 150);
      await waitList(3, 10000);
      const desc = await verifyRowsAgainstServer(daily, 'daily-reconnected');
      const summary = await storageSummary();
      expect(summary.sessionHasAccessToken, 'access token missing after online reconnect');
      assertNoPlaintext(summary, 'server back online');
      await shot('restored-light');
      return desc;
    });

    await check('s2b-settings-change-duration', 'Settings changes Stay unlocked for 7d/browser/12h with exact lockAt and alarms', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      await openSettings();
      await shot('settings-light');
      await page.selectByKeyboard('#stay', '7d');
      const s7 = await waitUntil(async () => {
        const s = await storageSummary();
        return s.prefs && s.prefs.stayDuration === '7d' && s.sessionStay === '7d' && typeof s.sessionLockAt === 'number' ? s : null;
      }, 5000, 80);
      expect(Math.abs(s7.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 12000, '7d lockAt not ~= now+7d');
      const alarm7 = await alarmInfo();
      if (alarm7.supported && alarm7.alarm && alarm7.alarm.scheduledTime) {
        expect(Math.abs(alarm7.alarm.scheduledTime - s7.sessionLockAt) < 10000, '7d alarm scheduledTime not matching lockAt');
      }
      await page.selectByKeyboard('#stay', 'browser');
      const sBrowser = await waitUntil(async () => {
        const s = await storageSummary();
        return s.prefs && s.prefs.stayDuration === 'browser' && s.sessionStay === 'browser' && s.sessionLockAt === null ? s : null;
      }, 5000, 80);
      const alarmBrowser = await alarmInfo();
      if (alarmBrowser.supported) expect(!alarmBrowser.alarm, 'browser duration should clear auto-lock alarm');
      const footer = await page.eval('document.querySelector(".foot")?.textContent || ""');
      expect(/browser closes/i.test(footer), 'footer missing browser-closes label: ' + footer);
      await page.selectByKeyboard('#stay', '12h');
      const s12 = await waitUntil(async () => {
        const s = await storageSummary();
        return s.prefs && s.prefs.stayDuration === '12h' && s.sessionStay === '12h' && typeof s.sessionLockAt === 'number' ? s : null;
      }, 5000, 80);
      expect(Math.abs(s12.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 12000, '12h lockAt not ~= now+12h');
      const alarm12 = await alarmInfo();
      if (alarm12.supported && alarm12.alarm && alarm12.alarm.scheduledTime) {
        expect(Math.abs(alarm12.alarm.scheduledTime - s12.sessionLockAt) < 10000, '12h alarm scheduledTime not matching lockAt');
      }
      await shot('settings-12h-light');
      return '7d lockAt delta=' + Math.round((s7.sessionLockAt - Date.now()) / 1000) + 's; browser lockAt=null/alarm cleared; 12h delta=' + Math.round((s12.sessionLockAt - Date.now()) / 1000) + 's';
    });

    await check('s2b-timeout-changed-7d', 'Timeout after changed duration reports 7 days reason', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '7d' });
      await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;await api.storage.session.set({lockAt:Date.now()-60000,stayDuration:"7d"});return true;})()');
      await freshPopup();
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/Your 7 days ran out/i.test(reason), 'expected 7 days timeout reason, got: ' + reason);
      const summary = await storageSummary();
      assertLockedStorage(summary, 'timeout 7d');
      expect(summary.lockReason && summary.lockReason.kind === 'timeout' && summary.lockReason.duration === '7d', 'stored timeout duration not 7d');
      await shot('locked-timeout-7d-light');
      return reason.slice(0, 110);
    });

    await check('s2b-unlock-stay-exact', 'Unlock with chosen 12h duration sets lockAt exactly and persists preference', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '4h' });
      await lockNow();
      await page.selectByKeyboard('#stay', '12h');
      const hint = await page.eval('document.getElementById("untl")?.textContent || ""');
      expect(hint.length > 5, 'unlock stay hint missing');
      await page.fill('#mp', daily.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 25000);
      const summary = await storageSummary();
      expect(summary.sessionStay === '12h' && summary.prefs.stayDuration === '12h', '12h stay not persisted');
      expect(Math.abs(summary.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 15000, 'unlock lockAt not ~= now+12h');
      assertNoPlaintext(summary, 'unlock 12h');
      return 'stay=12h; lockAt-now=' + Math.round((summary.sessionLockAt - Date.now()) / 1000) + 's';
    });

    // ================= S2c browser restart =================
    await check('s2c-browser-restart', 'Browser restart locks vault with restart reason; session cleared, account cache kept', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      try {
        await page?.drainWindowErrors?.();
      } catch {}
      await session.restart();
      page = BROWSER === 'chrome' ? await session.openPopup() : session.popup;
      await page.waitForSelector('#app', 15000);
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/browser restarted/i.test(reason), 'expected browser restart reason, got: ' + reason);
      const summary = await storageSummary();
      assertLockedStorage(summary, 'browser restart');
      expect(summary.hasAccount && summary.hasSyncCache, 'encrypted account/cache lost on restart');
      await shot('locked-restart-light');
      await page.fill('#mp', daily.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 25000);
      const after = await storageSummary();
      expect(after.sessionStay === '12h', 'restart unlock stay expected 12h got ' + after.sessionStay);
      expect(Math.abs(after.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 15000, 'restart unlock lockAt not ~12h');
      await verifyRowsAgainstServer(daily, 'daily-after-restart');
      return 'reason=' + reason.slice(0, 80) + '; unlocked after restart with 12h';
    });

    // ================= S2d background stop/wake cycles =================
    await check('s2d-background-stop-wake-cycles', 'Background stopped and woken 10 times in a row: stays unlocked, never asks password early', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      const startSummary = await storageSummary();
      const lockAt0 = startSummary.sessionLockAt;
      expect(typeof lockAt0 === 'number', 'lockAt missing before cycles');
      let bootPrev = startSummary.bgBoot || 0;
      const cycles = 10;
      for (let i = 0; i < cycles; i++) {
        if (BROWSER === 'chrome') {
          if (i % 2 === 0) {
            await page.close();
            const stopped = await session.stopServiceWorker();
            expect(stopped, 'cycle ' + (i + 1) + ': Chrome service worker did not stop');
            await sleep(150);
            page = await session.openPopup();
            await waitList(3, 15000);
          } else {
            const stopped = await session.stopServiceWorker();
            expect(stopped, 'cycle ' + (i + 1) + ': Chrome service worker did not stop (popup open)');
            await page.click('.foot [data-act=sync]');
            await sleep(350);
            await waitList(3, 15000);
          }
        } else {
          await session.stopServiceWorker();
          if (i % 2 === 0) {
            page = await session.openFreshPopup();
            await waitList(3, 15000);
          } else {
            await page.click('.foot [data-act=sync]');
            await sleep(350);
            await waitList(3, 15000);
          }
        }
        const isLocked = await page.eval('Boolean(document.querySelector("#uf"))');
        expect(!isLocked, 'cycle ' + (i + 1) + ': password prompt appeared early');
        const s = await storageSummary();
        expect(s.sessionHasUserKey, 'cycle ' + (i + 1) + ': user key lost');
        expect(s.sessionLockAt === lockAt0, 'cycle ' + (i + 1) + ': lockAt changed during background restart');
        if (BROWSER === 'firefox') {
          const sBoot = await waitUntil(async () => {
            const cur = await storageSummary();
            return cur.bgBoot > bootPrev ? cur : null;
          }, 3000, 100).catch(() => s);
          expect(sBoot.bgBoot > bootPrev, 'cycle ' + (i + 1) + ': Firefox event page did not restart (boot ' + bootPrev + ' -> ' + sBoot.bgBoot + ')');
          bootPrev = sBoot.bgBoot;
        }
      }
      return cycles + ' cycles stayed unlocked; lockAt unchanged; Firefox bg boots=' + (BROWSER === 'firefox' ? bootPrev : 'n/a');
    });

    // ================= S2e 1,000 items + special cases =================
    await check('s2e-bulk-1000-special', '1,000 items: long name, emoji, RTL, one broken item; list matches server, no overflow', async () => {
      await ensureServerUp();
      await ensureSetup();
      const t0 = Date.now();
      const summary = await connectAccount(bulk, { stay: '12h', minRows: 1000, timeout: 60000 });
      const elapsed = Date.now() - t0;
      report.timings.bulkUnlockAndRenderMs = elapsed;
      const count = await page.eval('document.querySelectorAll(".row").length');
      expect(count === 1000, 'expected 1000 rows, got ' + count);
      const header = await page.eval('document.querySelector(".plate .top .soft")?.textContent || ""');
      expect(/1,000 items/.test(header), 'header count missing/incorrect: ' + header);
      const desc = await verifyRowsAgainstServer(bulk, 'bulk');
      assertNoPlaintext(summary, 'bulk unlocked');
      expect(summary.encryptedRefreshTokenOk, 'bulk encryptedRefreshToken missing');
      const brokenId = bulk.items.find((i) => i.kind === 'broken').id;
      const brokenSelector = '.row[data-item-id="' + brokenId + '"]';
      const brokenRow = await page.eval(
        '(function(){var el=document.querySelector(' + JSON.stringify(brokenSelector) + '); if(!el) return null; return {name:el.querySelector(".nm")?.textContent||"",username:el.querySelector(".us")?.textContent||""};})()',
      );
      expect(brokenRow && brokenRow.name === 'Can’t read this item', 'broken item row missing/mislabeled: ' + JSON.stringify(brokenRow));
      expect(/damaged|Nothing was changed/i.test(brokenRow.username), 'broken item explanation missing: ' + JSON.stringify(brokenRow));
      await shot('bulk-top-light');
      const longItem = bulk.items.find((i) => i.kind === 'long');
      const emojiItem = bulk.items.find((i) => i.kind === 'emoji');
      const rtlItem = bulk.items.find((i) => i.kind === 'rtl');
      const ids = [longItem.id, emojiItem.id, rtlItem.id, brokenId];
      const layout = await page.eval(
        `(function(){var ids=${JSON.stringify(ids)};var out={scrollWidth:document.documentElement.scrollWidth,innerWidth:window.innerWidth,rows:[]};for(var i=0;i<ids.length;i++){var el=document.querySelector('.row[data-item-id="'+ids[i]+'"]');if(!el){out.rows.push({id:ids[i],missing:true});continue;}var nm=el.querySelector('.nm');var us=el.querySelector('.us');var cs=getComputedStyle(nm);var r=el.getBoundingClientRect();out.rows.push({id:ids[i],name:nm.textContent,username:us.textContent,right:Math.round(r.right),width:Math.round(r.width),clientWidth:nm.clientWidth,scrollWidth:nm.scrollWidth,overflow:cs.overflow,textOverflow:cs.textOverflow});}return out;})()`,
      );
      expect(layout.scrollWidth <= layout.innerWidth + 1, 'horizontal overflow: scrollWidth=' + layout.scrollWidth + ' innerWidth=' + layout.innerWidth);
      expect(layout.rows.length === 4 && layout.rows.every((r) => !r.missing), 'one of the special rows is missing');
      const byId = new Map(layout.rows.map((r) => [r.id, r]));
      const lr = byId.get(longItem.id);
      expect(lr.name === longItem.name, 'long name text corrupted');
      expect(lr.textOverflow === 'ellipsis' && lr.overflow === 'hidden', 'long name not ellipsis-truncated: overflow=' + lr.overflow + ' textOverflow=' + lr.textOverflow);
      expect(lr.scrollWidth > lr.clientWidth, 'long name does not visually truncate');
      expect(lr.right <= layout.innerWidth + 1, 'long row overflows viewport');
      expect(byId.get(emojiItem.id).name === emojiItem.name, 'emoji name text mismatch');
      expect(byId.get(rtlItem.id).name === rtlItem.name, 'RTL name text mismatch');
      expect(byId.get(emojiItem.id).username === emojiItem.username, 'emoji username mismatch');
      expect(byId.get(rtlItem.id).username === rtlItem.username, 'RTL username mismatch');
      const rtlSelector = '.row[data-item-id="' + rtlItem.id + '"]';
      await page.eval('(function(){var el=document.querySelector(' + JSON.stringify(rtlSelector) + '); if(el) el.scrollIntoView({block:"center"});})()');
      await sleep(120);
      await shot('bulk-rtl-special-light');
      await page.click('.foot [data-act=sync]');
      await sleep(500);
      const afterSync = await page.eval('document.querySelectorAll(".row").length');
      expect(afterSync === 1000, 'list changed after sync: ' + afterSync);
      return 'rows=1000 in ' + elapsed + 'ms; ' + desc + '; scrollWidth=' + layout.scrollWidth + '/' + layout.innerWidth + '; long truncated=' + lr.scrollWidth + '>' + lr.clientWidth + '; emoji/RTL exact; broken isolated';
    });

    // ================= S3: proxy, token encryption, races, weak screen, password change =================
    await check('s3-proxy-connect-signin-token-encrypted', 'Connect via proxy to real server; sign-in refresh token is encrypted/not readable in storage', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      const summary = await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      const desc = await verifyRowsAgainstServer(proxyAcct, 'proxy-account');
      assertNoPlaintext(summary, 'proxy connect');
      expect(summary.accountServer === proxy.url, 'account server URL mismatch: ' + summary.accountServer);
      expect(summary.encryptedRefreshTokenPresent && summary.encryptedRefreshTokenOk, 'encryptedRefreshToken missing/malformed on disk account');
      expect(capturedTokens.size >= 1, 'proxy did not observe any real refresh token to compare');
      expect(summary.localPlaintextHits.length === 0 && summary.sessionPlaintextHits.length === 0, 'captured sign-in token appeared in plaintext in storage');
      return desc + '; encryptedRefreshToken=v1 AES-GCM format; captured real refresh tokens not readable in local/session storage (count=' + capturedTokens.size + ')';
    });

    await check('s3-html-on-sync', 'Login page returned instead of sync data shows offline state, not crash', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      proxy.setConfig({ htmlOnPrefix: '/api/sync' });
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 12000);
        const banner = await page.eval('document.querySelector(".note").textContent');
        expect(/Can’t reach/i.test(banner), 'expected offline banner after HTML sync, got: ' + banner.slice(0, 120));
        const r = await rowsEval();
        expect(r.length === 1, 'cached row lost after HTML sync');
        expect(!(await page.eval('Boolean(document.querySelector("#uf"))')), 'HTML sync wrongly locked vault');
      } finally {
        proxy.reset();
      }
      await page.click('.note [data-act=sync]');
      await waitUntil(async () => !(await page.eval('Boolean(document.querySelector(".note"))')), 15000, 150);
      return 'HTML sync produced offline banner; retry cleared it';
    });

    await check('s3-race-lock-during-sync', 'Lock while sync in flight: stays locked, no stale cache write, session clean', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      const before = await storageSummary();
      const syncedAt0 = before.syncedAt;
      proxy.setConfig({ delaySyncMs: 700 });
      try {
        const mark = proxy.mark();
        await page.click('.foot [data-act=sync]');
        await sleep(150);
        await page.click('.foot [data-act=lock]');
        await waitLocked();
        await waitUntil(async () => proxy.requestsSince(mark).some((r) => r.path === '/api/sync' && r.status !== null), 6000, 80);
        await sleep(350);
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason), 'manual lock reason missing: ' + reason);
        const s = await storageSummary();
        assertLockedStorage(s, 'lock during sync');
        expect(s.hasAccount, 'account unexpectedly removed by lock');
        expect(s.syncedAt === syncedAt0, 'stale sync wrote cache after lock (syncedAt changed)');
        await freshPopup();
        await waitLocked();
        const reason2 = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason2), 'lock reason changed after reopen: ' + reason2);
      } finally {
        proxy.reset();
      }
      return 'locked during sync; cache unchanged; reopened still manual locked';
    });

    await check('s3-race-signout-during-sync', 'Sign out while sync in flight: setup remains, account/cache not restored', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      proxy.setConfig({ delaySyncMs: 700 });
      try {
        const mark = proxy.mark();
        await page.click('.foot [data-act=sync]');
        await sleep(150);
        await page.click('.foot [data-act=settings]');
        await page.waitForSelector('[data-act=signOut]');
        await page.click('[data-act=signOut]');
        await waitSetup();
        await waitUntil(async () => proxy.requestsSince(mark).some((r) => r.path === '/api/sync' && r.status !== null), 6000, 80);
        await sleep(350);
        const s = await storageSummary();
        assertSignedOutStorage(s, 'signOut during sync');
        await freshPopup();
        await waitSetup();
        const s2 = await storageSummary();
        assertSignedOutStorage(s2, 'after reopen post signOut-during-sync');
      } finally {
        proxy.reset();
      }
      return 'signOut during sync left setup with no account/cache after completion';
    });

    await check('s3-session-ended-reason', 'Server ends session: locks with server-ended reason, encrypted refresh token cleared', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      proxy.setConfig({ failSync401: true, failToken401: true });
      let reason = '';
      try {
        await page.click('.foot [data-act=sync]');
        await waitLocked();
        reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/Your server ended the session/i.test(reason), 'expected session-ended reason, got: ' + reason);
        const s = await storageSummary();
        assertLockedStorage(s, 'session ended');
        expect(!s.encryptedRefreshTokenPresent && !s.legacyRefreshToken, 'refresh token should be removed after session ended');
        await shot('locked-session-ended-light');
      } finally {
        proxy.reset();
      }
      return 'reason=' + reason.slice(0, 100) + '; encrypted refresh token cleared';
    });

    await check('s3-race-signout-during-unlock', 'Sign out while unlock is running: setup stays, nothing left in storage', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      proxy.setConfig({ failSync401: true, failToken401: true });
      await page.click('.foot [data-act=sync]');
      await waitLocked();
      proxy.reset();
      proxy.setConfig({ delayTokenMs: 600 });
      try {
        const mark = proxy.mark();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await sleep(200);
        const busy = await page.eval('document.querySelector("#uf button[type=submit]")?.disabled === true');
        expect(busy, 'unlock did not enter busy state');
        await page.click('[data-act=switchAccount]');
        await waitSetup();
        await waitUntil(async () => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status !== null), 8000, 100);
        await sleep(350);
        const s = await storageSummary();
        assertSignedOutStorage(s, 'signOut during unlock');
        await freshPopup();
        await waitSetup();
        const s2 = await storageSummary();
        assertSignedOutStorage(s2, 'after reopen post signOut-during-unlock');
      } finally {
        proxy.reset();
      }
      return 'signOut during unlock left setup; storage empty';
    });

    await check('s3-race-lock-during-unlock', 'Lock while unlock is running: stays locked, no session/account resurrection', async () => {
      await ensureServerUp();
      await connectAccount(proxyAcct, { serverUrl: proxy.url, stay: '12h' });
      proxy.setConfig({ failSync401: true, failToken401: true });
      await page.click('.foot [data-act=sync]');
      await waitLocked();
      proxy.reset();
      proxy.setConfig({ delayTokenMs: 600 });
      try {
        const before = await storageSummary();
        expect(!before.encryptedRefreshTokenPresent, 'precondition: refresh token should be stripped');
        const mark = proxy.mark();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await sleep(200);
        const busy = await page.eval('document.querySelector("#uf button[type=submit]")?.disabled === true');
        expect(busy, 'unlock did not enter busy state before lock race');
        const lockedNow = await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const r=await api.runtime.sendMessage({type:'lock'});return !!r&&r.ok===true;})()");
        expect(lockedNow, 'runtime lock request failed');
        try {
          await waitUntil(async () => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status !== null), 8000, 100);
        } catch {
          throw new Error('unlock token request did not complete; proxy requests=' + JSON.stringify(proxy.requestsSince(mark)));
        }
        try {
          await waitUntil(async () => /You locked the vault/i.test(await page.eval('document.getElementById("lock-reason")?.textContent || ""')), 6000, 120);
        } catch {
          const diag = await page.eval('({reason:document.getElementById("lock-reason")?.textContent||"",busy:document.querySelector("#uf button[type=submit]")?.disabled===true,view:document.querySelector("#uf")?"locked":document.querySelector("#list")?"unlocked":"other"})');
          throw new Error('manual lock reason did not appear after race; dom=' + JSON.stringify(diag));
        }
        await waitLocked();
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason), 'expected manual lock reason after race, got: ' + reason);
        const s = await storageSummary();
        assertLockedStorage(s, 'lock during unlock');
        expect(s.hasAccount, 'account unexpectedly gone after lock-during-unlock');
        expect(!s.encryptedRefreshTokenPresent, 'aborted unlock wrote refresh token back');
        await freshPopup();
        await waitLocked();
        const reason2 = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason2), 'lock reason changed after reopen');
      } finally {
        proxy.reset();
      }
      return 'lock during unlock stayed locked; no session/refresh token written';
    });

    await check('s3-weak-password-protection', 'First setup with weak older account: Go back keeps fields, Continue signs in, no sign-in call before choice', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      const mark = proxy.mark();
      await page.fill('#srv', proxy.url);
      await page.fill('#em', weakAcct.email);
      await page.fill('#mp', weakAcct.password);
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#wt', 20000);
      const weakText = await page.eval('document.getElementById("app").textContent || ""');
      expect(/Weaker password protection/i.test(weakText), 'weak protection heading missing: ' + weakText.slice(0, 100));
      expect(/Stopped before signing in|No password was sent/i.test(weakText), 'weak protection explanation missing: ' + weakText.slice(0, 140));
      const weakFocus = await page.eval('document.activeElement?.dataset?.act || ""');
      expect(weakFocus === 'weakback', 'expected focus on Go back, got ' + weakFocus);
      const reqs1 = proxy.requestsSince(mark);
      const tokenCalls1 = reqs1.filter((r) => r.method === 'POST' && r.path === '/identity/connect/token').length;
      expect(tokenCalls1 === 0, 'token/sign-in request reached server before weak confirmation: ' + tokenCalls1);
      expect(reqs1.some((r) => r.path.includes('/prelogin')), 'prelogin request not observed');
      expect(reqs1.every((r) => !r.masterLeak), 'master password leaked to server request');
      await shot('weak-protection-light');
      // Held Enter must not activate Go back
      await page.eval("(function(){var btn=document.querySelector('[data-act=weakback]'); if(btn) btn.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',repeat:true,bubbles:true,cancelable:true}));})()");
      await sleep(120);
      expect(await page.eval('Boolean(document.getElementById("wt"))'), 'held Enter left weak protection screen');
      // Go back keeps server, email and master password
      await page.click('[data-act=weakback]');
      await page.waitForSelector('#sf');
      const back = await page.eval('({srv:document.getElementById("srv").value,em:document.getElementById("em").value,mp:document.getElementById("mp").value})');
      expect(back.srv === proxy.url, 'Go back lost server address');
      expect(back.em === weakAcct.email, 'Go back lost email');
      expect(back.mp === weakAcct.password, 'Go back lost master password');
      // Submit again -> weak screen -> Continue anyway
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#wt', 20000);
      const reqs2 = proxy.requestsSince(mark);
      expect(reqs2.filter((r) => r.method === 'POST' && r.path === '/identity/connect/token').length === 0, 'sign-in request sent before Continue anyway');
      await page.click('[data-act=weakgo]');
      await waitList(1, 30000);
      const desc = await verifyRowsAgainstServer(weakAcct, 'weak');
      const reqs3 = proxy.requestsSince(mark);
      const tokenCalls3 = reqs3.filter((r) => r.method === 'POST' && r.path === '/identity/connect/token').length;
      expect(tokenCalls3 >= 1, 'no token request after Continue anyway');
      const s = await storageSummary();
      assertNoPlaintext(s, 'weak account connect');
      expect(s.encryptedRefreshTokenOk, 'weak account encrypted refresh token missing');
      return 'no token calls before choice; Go back kept server/email/password; Continue anyway signed in (' + desc + '); token calls after choice=' + tokenCalls3;
    });

    await check('s3-password-changed-elsewhere', 'Master password changed on another device: new opens, old rejected, offline explains why it cannot check', async () => {
      await ensureServerUp();
      await connectAccount(pwAcct, { stay: '12h' });
      await verifyRowsAgainstServer(pwAcct, 'pwchange-initial');
      await lockNow();
      const oldPassword = pwAcct.password;
      const newPassword = 'QaPwChange-New-Master-2026!';
      await changeMasterPassword(app, VW_URL, pwAcct, newPassword);
      addSentinel('masterPassword:pwchange:new', newPassword);
      addSecret(newPassword);
      // Offline attempt with new password: local key is old -> must explain it cannot check offline
      await stopServer();
      let offlineErr = '';
      try {
        await page.fill('#mp', newPassword);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('#uf [role=alert]', 15000);
        offlineErr = await page.eval('document.querySelector("#uf [role=alert]")?.textContent || ""');
        expect(/offline/i.test(offlineErr), 'offline changed-password error does not mention offline: ' + offlineErr);
        expect(/changed it elsewhere|connection/i.test(offlineErr), 'offline changed-password error does not explain why: ' + offlineErr);
        const changedUi = await page.eval('({bad:!!document.querySelector("#uf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",mp:document.getElementById("mp")?.value||""})');
        expect(!changedUi.bad && !changedUi.invalid, 'offline changed-password check must be a plain hint, not a red wrong-password field');
        expect(changedUi.mp === newPassword, 'offline changed-password check should keep the typed password in the field');
        expect(await page.eval('Boolean(document.querySelector("#uf"))'), 'offline changed-password attempt did not stay locked');
        const sLocked = await storageSummary();
        assertLockedStorage(sLocked, 'offline password changed attempt');
      } finally {
        await startServer();
      }
      // New password online opens the vault
      await page.fill('#mp', newPassword);
      await page.click('#uf button[type=submit]');
      await waitList(2, 25000);
      const descNew = await verifyRowsAgainstServer(pwAcct, 'pwchange-new');
      const sOpen = await storageSummary();
      assertNoPlaintext(sOpen, 'unlock new password');
      expect(sOpen.encryptedRefreshTokenOk, 'new password unlock did not store encrypted refresh token');
      // Old password online must be rejected now
      await lockNow();
      await page.fill('#mp', oldPassword);
      await page.click('#uf button[type=submit]');
      await page.waitForSelector('#mpe', 15000);
      const oldErr = await page.eval('document.getElementById("mpe").textContent');
      expect(/didn’t open|wrong|incorrect|invalid/i.test(oldErr), 'old password rejection message unclear: ' + oldErr.slice(0, 120));
      expect(await page.eval('Boolean(document.querySelector("#uf"))'), 'old password unexpectedly unlocked vault');
      expect(oldErr.length > 3, 'old password gave no error');
      const sOld = await storageSummary();
      assertLockedStorage(sOld, 'old password rejected');
      // New password still works after old-password rejection
      await page.fill('#mp', newPassword);
      await page.click('#uf button[type=submit]');
      await waitList(2, 25000);
      const descAgain = await verifyRowsAgainstServer(pwAcct, 'pwchange-new-again');
      return 'offline error="' + offlineErr.slice(0, 100) + '"; new password opened (' + descNew + '); old password rejected="' + oldErr.slice(0, 80) + '"; new password reopened (' + descAgain + ')';
    });

    await check('s3-online-wrong-password-unlock', 'Wrong master password at unlock shows clear auth error and stays locked', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      await lockNow();
      await page.fill('#mp', 'Wrong-Online-Master-Pass!');
      await page.click('#uf button[type=submit]');
      await page.waitForSelector('#mpe', 15000);
      const err = await page.eval('document.getElementById("mpe").textContent');
      expect(/didn’t open|wrong|incorrect/i.test(err), 'online wrong password message unclear: ' + err.slice(0, 120));
      expect(!/Sign-in failed|Failed to fetch|NetworkError/i.test(err), 'wrong password blamed network: ' + err.slice(0, 120));
      expect(await page.eval('Boolean(document.querySelector("#uf"))'), 'wrong password unlocked vault');
      const s = await storageSummary();
      assertLockedStorage(s, 'online wrong password');
      return 'error: ' + err.slice(0, 100);
    });

    await check('s3-double-enter-unlock', 'Enter pressed twice on unlock does not lock again; focus moves to popup', async () => {
      await ensureServerUp();
      await connectAccount(daily, { stay: '12h' });
      await lockNow();
      await page.fill('#mp', daily.password);
      await page.press('Enter');
      await page.press('Enter');
      await waitList(3, 25000);
      const active = await page.active();
      expect(active && active.tag === 'MAIN' && active.id === 'app', 'focus after unlock expected popup #app (MAIN), got ' + JSON.stringify(active));
      await sleep(600);
      expect(!(await page.eval('Boolean(document.querySelector("#uf"))')), 'second Enter locked the vault again');
      expect((await page.eval('document.querySelectorAll(".row").length')) === 3, 'list lost after double Enter');
      const s = await storageSummary();
      expect(s.sessionHasUserKey, 'session lost after double Enter');
      expect(!s.lockReason, 'lockReason set after double Enter: ' + JSON.stringify(s.lockReason));
      await page.press('Enter');
      await sleep(250);
      expect(!(await page.eval('Boolean(document.querySelector("#uf"))')), 'Enter on focused popup locked the vault');
      expect((await page.eval('document.querySelectorAll(".row").length')) === 3, 'list lost after Enter on popup');
      return 'double Enter on unlock stayed unlocked; focus=MAIN#app; extra Enter did not lock';
    });

    // ================= S4: keyboard-only light and dark =================
    await check('s4-keyboard-light-full', 'Keyboard-only light flow: setup, 2FA, unlock, settings, lock, wrong pw, unlock, dark theme, sign out', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      const theme0 = await page.eval('document.documentElement.dataset.theme');
      expect(theme0 === 'light', 'expected light theme for keyboard light flow, got ' + theme0);
      let a = await page.active();
      expect(a && a.id === 'srv', 'expected initial focus #srv, got ' + JSON.stringify(a));
      await page.type(VW_URL);
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'em', 'Tab 1 expected #em, got ' + JSON.stringify(a));
      await page.type(totp2.email);
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'mp', 'Tab 2 expected #mp, got ' + JSON.stringify(a));
      await page.type(totp2.password);
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'reveal', 'Tab 3 expected reveal button, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'stay', 'Tab 4 expected #stay, got ' + JSON.stringify(a));
      await page.selectByKeyboard('#stay', '4h');
      await page.selectByKeyboard('#stay', '12h');
      await page.press('Tab');
      a = await page.active();
      expect(a.tag === 'BUTTON' && /Connect and unlock/i.test(a.label), 'Tab 5 expected submit button, got ' + JSON.stringify(a));
      await page.press('Enter');
      await page.waitForSelector('#tf', 20000);
      a = await page.active();
      expect(a.id === 'totp', '2FA focus expected #totp, got ' + JSON.stringify(a));
      const code = generateTotp(totp2.totpSecret, Date.now());
      await page.type(code);
      await page.press('Enter');
      await waitList(1, 30000);
      const desc = await verifyRowsAgainstServer(totp2, 'totp2');
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'focus after unlock expected MAIN#app, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'lock', 'first Tab after unlock expected lock button, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(/sync/i.test(a.label || ''), 'Tab expected sync button, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(/settings/i.test(a.label || ''), 'Tab expected settings button, got ' + JSON.stringify(a));
      await page.press('Enter');
      await page.waitForSelector('#theme');
      a = await page.active();
      expect(a.act === 'back', 'settings focus expected back button, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'stay', 'settings Tab expected #stay, got ' + JSON.stringify(a));
      await page.selectByKeyboard('#stay', '4h');
      await waitUntil(async () => {
        const s = await storageSummary();
        return s.prefs && s.prefs.stayDuration === '4h' && s.sessionStay === '4h';
      }, 5000, 80);
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'theme', 'settings Tab expected #theme, got ' + JSON.stringify(a));
      const focusStyle = await page.eval('(function(){var a=document.activeElement;var s=getComputedStyle(a);return {outline:s.outlineStyle+" "+s.outlineWidth,boxShadow:s.boxShadow};})()');
      expect((focusStyle.outline !== 'none' && parseFloat(focusStyle.outline.split(' ')[1]) >= 1) || focusStyle.boxShadow !== 'none', 'no visible focus indicator on #theme: ' + JSON.stringify(focusStyle));
      await page.press('Escape');
      await waitList(1, 10000);
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'Escape back after unlock should focus MAIN#app, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'lock', 'Tab from popup expected lock button, got ' + JSON.stringify(a));
      await page.press('Enter');
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/You locked the vault/i.test(reason), 'keyboard lock reason unexpected: ' + reason);
      a = await page.active();
      expect(a.id === 'mp', 'locked focus expected #mp, got ' + JSON.stringify(a));
      await page.type('Wrong-Keyboard-Password!');
      await page.press('Enter');
      await page.waitForSelector('#mpe', 12000);
      const err = await page.eval('document.getElementById("mpe").textContent');
      expect(/didn’t open/i.test(err), 'keyboard wrong-password message unexpected: ' + err);
      a = await page.active();
      expect(a.id === 'mp', 'wrong-pw focus should stay #mp, got ' + JSON.stringify(a));
      await page.type(totp2.password);
      await page.press('Enter');
      await waitList(1, 25000);
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'focus after second unlock expected MAIN#app, got ' + JSON.stringify(a));
      const s = await storageSummary();
      expect(s.sessionStay === '4h', 'keyboard unlock stay expected 4h got ' + s.sessionStay);
      assertNoPlaintext(s, 'keyboard unlock');
      // Switch theme to dark by keyboard
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Tab');
      a = await page.active();
      expect(/settings/i.test(a.label || ''), 'expected settings focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await page.waitForSelector('#theme');
      await page.press('Tab');
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'theme', 'expected #theme focus, got ' + JSON.stringify(a));
      await page.selectByKeyboard('#theme', 'dark');
      await waitUntil(async () => {
        const s2 = await storageSummary();
        const theme = await page.eval('document.documentElement.dataset.theme');
        return theme === 'dark' && s2.prefs && s2.prefs.theme === 'dark';
      }, 5000, 100);
      const colors = await page.eval('(function(){var b=getComputedStyle(document.body);return {bodyBg:b.backgroundColor,color:getComputedStyle(document.querySelector("#app")||document.body).color};})()');
      await shot('keyboard-settings-dark');
      await page.press('Escape');
      await waitList(1, 10000);
      await shot('keyboard-unlocked-dark');
      // Sign out by keyboard
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'expected popup focus after dark Escape, got ' + JSON.stringify(a));
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Enter');
      await page.waitForSelector('[data-act=signOut]');
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'signOut', 'expected Sign out focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await waitSetup();
      await freshPopup();
      await waitSetup();
      const themeAfter = await page.eval('document.documentElement.dataset.theme');
      expect(themeAfter === 'dark', 'dark theme did not persist to setup, got ' + themeAfter);
      const sAfter = await storageSummary();
      assertSignedOutStorage(sAfter, 'keyboard sign out');
      return 'keyboard-only light flow complete; ' + desc + '; focus ring visible on #theme (' + focusStyle.outline + '); dark theme switch+signout ok; colors=' + JSON.stringify(colors);
    });

    await check('s4-keyboard-dark-full', 'Keyboard-only dark flow: setup, V1/Argon2 unlock, 7d duration, sync, settings, lock, unlock', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('dark');
      await freshPopup();
      await waitSetup();
      const theme0 = await page.eval('document.documentElement.dataset.theme');
      expect(theme0 === 'dark', 'dark flow must start dark, got ' + theme0);
      let a = await page.active();
      expect(a && a.id === 'srv', 'dark setup expected focus #srv, got ' + JSON.stringify(a));
      await shot('setup-dark');
      await page.type(VW_URL);
      await page.press('Tab');
      await page.type(v1.email);
      await page.press('Tab');
      await page.type(v1.password);
      await page.press('Tab');
      await page.press('Tab');
      a = await page.active();
      expect(a.id === 'stay', 'dark Tab expected #stay, got ' + JSON.stringify(a));
      await page.selectByKeyboard('#stay', '7d');
      await page.press('Tab');
      await page.press('Enter');
      await waitList(2, 30000);
      const desc = await verifyRowsAgainstServer(v1, 'v1');
      const summary = await storageSummary();
      expect(summary.sessionStay === '7d' && summary.prefs.stayDuration === '7d', 'dark flow 7d stay not applied');
      expect(Math.abs(summary.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 15000, '7d lockAt not exact');
      expect(summary.sessionHasUserKey, 'dark flow user key missing');
      assertNoPlaintext(summary, 'dark flow unlocked');
      await shot('unlocked-dark');
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'dark unlocked expected MAIN#app focus, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'lock', 'dark first Tab expected lock focus, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(/sync/i.test(a.label || ''), 'dark expected sync focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await waitUntil(async () => {
        const t = await page.eval('document.querySelector("[role=status]")?.textContent || ""');
        return /Up to date/i.test(t);
      }, 15000, 100);
      await waitList(2, 10000);
      a = await page.active();
      expect(a.act === 'sync', 'sync should refocus sync button, got ' + JSON.stringify(a));
      await waitUntil(async () => await page.eval('Boolean(document.querySelector(".foot [data-act=lock]"))'), 4000, 100);
      await page.press('Tab');
      a = await page.active();
      expect(/settings/i.test(a.label || ''), 'dark expected settings focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await page.waitForSelector('#theme');
      a = await page.active();
      expect(a.act === 'back', 'dark settings expected back focus, got ' + JSON.stringify(a));
      const vals = await page.eval('({stay:document.getElementById("stay").value,theme:document.getElementById("theme").value,themeAttr:document.documentElement.dataset.theme})');
      expect(vals.stay === '7d', 'settings stay expected 7d got ' + vals.stay);
      expect(vals.theme === 'dark' && vals.themeAttr === 'dark', 'settings theme expected dark');
      await shot('settings-dark');
      await page.press('Escape');
      await waitList(2, 10000);
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'dark Escape expected popup focus, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(a.act === 'lock', 'dark Tab expected lock focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/You locked the vault/i.test(reason), 'dark manual lock reason unexpected: ' + reason);
      await shot('locked-dark');
      await page.type(v1.password);
      await page.press('Enter');
      await waitList(2, 25000);
      const after = await storageSummary();
      expect(after.sessionStay === '7d', 'dark re-unlock stay expected 7d got ' + after.sessionStay);
      expect(Math.abs(after.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 15000, 'dark re-unlock 7d lockAt not exact');
      a = await page.active();
      expect(a && a.tag === 'MAIN' && a.id === 'app', 'dark re-unlock expected MAIN#app focus, got ' + JSON.stringify(a));
      return 'dark keyboard flow complete; ' + desc + '; stay=7d exact; sync refocuses sync button';
    });

    // ================= S2A: real V2 proof, time limits, slow sync, background stops =================
    await check('s2a-v2-account-server-marked', 'V2 accounts are really marked V2 on Vaultwarden 1.38.0; 2026.10.0 is refused, 2026.10.1 accepted', async () => {
      const proven = [];
      for (const [name, acct] of [['daily', daily], ['v2argon', v2argon], ['refuseVersion', refuseVersion]]) {
        expect(acct.v2 === true, name + ': fixture is not flagged v2');
        expect(acct.serverSecurityVersion === 2, name + ': server profile securityVersion=' + acct.serverSecurityVersion);
        expect(acct.serverPrivateKeyV2 === true, name + ': server profile privateKey is not a type 7 key');
        const probe = await verifyV2ServerMarking(app, VW_URL, acct);
        expect(probe.status === 400 && probe.error === 'invalid_client_version', name + ': server did not refuse client 2026.10.0 (status=' + probe.status + ', error=' + probe.error + ')');
        proven.push(name + ':securityVersion=2,privateKey=7.x,2026.10.0->400 invalid_client_version');
      }
      const prelogin = await app.fetchPrelogin(VW_URL, daily.email);
      const mk = await app.deriveMasterKey(daily.password, daily.email, prelogin);
      const hash = await app.hashMasterPassword(mk, daily.password);
      const form = new URLSearchParams({
        grant_type: 'password', username: daily.email.toLowerCase(), password: hash,
        scope: 'api offline_access', client_id: 'browser', deviceType: '2',
        deviceIdentifier: 'qa-v2-version-probe-2026', deviceName: 'notchkey-qa-version-probe',
      });
      const okRes = await fetchT(VW_URL + '/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', 'Bitwarden-Client-Version': '2026.10.1' },
        body: form.toString(),
      });
      expect(okRes.status === 200, 'server refused client 2026.10.1 with status ' + okRes.status);
      const okBody = await okRes.json();
      expect(typeof okBody.access_token === 'string' && okBody.access_token.length > 10, '2026.10.1 response had no access token');
      expect(typeof okBody.Key === 'string' || typeof okBody.key === 'string' || okBody.UserDecryptionOptions, '2026.10.1 response had no vault key');
      return proven.join('; ') + '; 2026.10.1->200 with wrapped user key';
    });

    await check('s2a-timeout-prelogin', 'Prelogin that accepts and never answers ends in clear message within 15s, no spinner, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ hangPrelogin: true });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        const t0 = Date.now();
        await page.click('#sf button[type=submit]');
        const err = await alertText(18000);
        const elapsed = Date.now() - t0;
        expect(/No answer in time\. Check the address, or your VPN\./.test(err), 'prelogin timeout message wrong: ' + err);
        expect(elapsed >= 13500 && elapsed <= 18000, 'prelogin timeout outside 15s limit: ' + elapsed + 'ms');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true,label:document.querySelector("#sf button[type=submit]")?.textContent||"",mp:document.getElementById("mp")?.value||""})');
        expect(ui.setup && !ui.disabled, 'setup did not recover from prelogin timeout: ' + JSON.stringify(ui));
        expect(ui.mp === daily.password, 'prelogin timeout cleared the typed master password');
        await shot('timeout-prelogin-light');
        return 'no answer ended in ' + elapsed + 'ms with "' + err.slice(0, 80) + '"; button enabled; password kept';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-timeout-signin', 'Sign-in that accepts and never answers ends in clear message within 25s, no spinner, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ hangToken: true, hangTokenGrant: 'password' });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        const t0 = Date.now();
        await page.click('#sf button[type=submit]');
        const err = await alertText(28000);
        const elapsed = Date.now() - t0;
        expect(/No answer in time\. Check the address, or your VPN\./.test(err), 'sign-in timeout message wrong: ' + err);
        expect(elapsed >= 23000 && elapsed <= 28000, 'sign-in timeout outside 25s limit: ' + elapsed + 'ms');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true,label:document.querySelector("#sf button[type=submit]")?.textContent||"",mp:document.getElementById("mp")?.value||""})');
        expect(ui.setup && !ui.disabled, 'setup did not recover from sign-in timeout: ' + JSON.stringify(ui));
        expect(ui.mp === daily.password, 'sign-in timeout cleared the typed master password');
        await shot('timeout-signin-light');
        return 'no answer ended in ' + elapsed + 'ms with "' + err.slice(0, 80) + '"; button enabled; password kept';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-timeout-refresh', 'Refresh that accepts and never answers ends within 15s; cached vault opens with clear offline note, no spinner', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      await lockNow();
      proxy.setConfig({ hangRefresh: true });
      try {
        const t0 = Date.now();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitBgState((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'offline', 20000);
        const elapsed = Date.now() - t0;
        expect(elapsed >= 2500 && elapsed <= 4500, 'refresh timeout outside 3s fast-open limit: ' + elapsed + 'ms');
        await waitList(1, 5000);
        await page.waitForSelector('.note', 10000);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',spinning:!!document.querySelector('.foot .spin'),busy:!!document.querySelector('#uf button[type=submit]:disabled'),syncBtn:!!document.querySelector('.foot [data-act=sync]'),btnDisabled:document.querySelector('.foot [data-act=sync]')?.disabled===true})");
        expect(/Can’t reach/.test(dom.note), 'refresh timeout did not show offline note: ' + dom.note.slice(0, 160));
        expect(!dom.spinning && !dom.busy, 'spinner/busy state remained after refresh timeout');
        expect(dom.syncBtn && !dom.btnDisabled, 'Try again/sync control missing or disabled after refresh timeout');
        await shot('timeout-refresh-offline-note-light');
        return 'refresh timeout ended in ' + elapsed + 'ms; cached vault opened with "' + dom.note.slice(0, 90) + '"; no spinner';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-timeout-sync', 'Sync that accepts and never answers ends within 25s with clear note, no spinner; Try again recovers', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      proxy.setConfig({ hangSync: true });
      try {
        const t0 = Date.now();
        await page.click('.foot [data-act=sync]');
        await waitBgState((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'offline' && !s.syncing, 30000);
        const elapsed = Date.now() - t0;
        expect(elapsed >= 23000 && elapsed <= 30000, 'sync timeout outside 25s limit: ' + elapsed + 'ms');
        await page.waitForSelector('.note', 10000);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',spinning:!!document.querySelector('.foot .spin'),btnText:document.querySelector('.note button')?.textContent||'',btnAct:document.querySelector('.note button')?.dataset?.act||'',btnDisabled:document.querySelector('.note button')?.disabled===true})");
        expect(/Can’t reach/.test(dom.note), 'sync timeout did not show offline note: ' + dom.note.slice(0, 160));
        expect(!dom.spinning, 'footer spinner remained after sync timeout');
        expect(dom.btnText === 'Try again' && dom.btnAct === 'sync' && !dom.btnDisabled, 'offline note should offer enabled Try again: ' + JSON.stringify(dom));
        await shot('timeout-sync-offline-note-light');
        proxy.reset();
        await page.click('.note button');
        await waitUntil(async () => {
          const st = await bgState();
          return st && !st.syncing && !st.serverNote;
        }, 15000, 100);
        await verifyRowsAgainstServer(proxyAcct, 'after-timeout-retry');
        return 'sync timeout ended in ' + elapsed + 'ms; Try again recovered and rows match server';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-slow-sync-keeps-sending', 'Slow sync that keeps sending for >25s is not cut off and finishes with correct data', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      proxy.setConfig({ dripSyncTotalMs: 30000, dripSyncIntervalMs: 2000 });
      try {
        const mark = proxy.mark();
        const t0 = Date.now();
        await page.click('.foot [data-act=sync]');
        await sleep(26000);
        const mid = await bgState();
        expect(mid && mid.screen === 'unlocked' && mid.syncing === true, 'slow sync was cut off before 26s: ' + JSON.stringify({ screen: mid && mid.screen, syncing: mid && mid.syncing, note: mid && mid.serverNote }));
        expect(!(mid.serverNote && mid.serverNote.kind === 'offline'), 'slow sync got an offline note while data was still arriving');
        const midDom = await page.eval("({note:!!document.querySelector('.note'),spinning:!!document.querySelector('.foot .spin')})");
        expect(!midDom.note, 'slow sync showed an error note while data was still arriving');
        await waitUntil(async () => {
          const st = await bgState();
          return st && st.screen === 'unlocked' && st.syncing === false && !st.serverNote;
        }, 20000, 100);
        const elapsed = Date.now() - t0;
        expect(elapsed >= 27000, 'slow sync finished too early to prove total >25s: ' + elapsed + 'ms');
        await waitList(1, 5000);
        const reqs = proxy.requestsSince(mark).filter((r) => r.path === '/api/sync');
        expect(reqs.length >= 1 && reqs[reqs.length - 1].status === 200, 'slow sync request did not complete with 200');
        await verifyRowsAgainstServer(proxyAcct, 'slow-sync');
        await shot('slow-sync-complete-light');
        return 'sync stayed alive past 26s and completed at ' + elapsed + 'ms with server-matching rows';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-bg-stop-mid-setup', 'Background stopped mid-setup: popup recovers to setup, keeps password, no partial account, retry works', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ delayTokenMs: 7000 });
      try {
        const mark = proxy.mark();
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token'), 8000, 80);
        await session.stopServiceWorker();
        const err = await alertText(14000);
        expect(/interrupted before it finished|interrupted/i.test(err), 'mid-setup stop message wrong: ' + err);
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup, 'popup did not recover to setup after background stopped mid-setup');
        expect(ui.mp === daily.password, 'typed password lost after background stopped mid-setup');
        expect(!ui.disabled, 'setup button stayed disabled after interrupted connect');
        const s = await storageSummary();
        expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'interrupted setup wrote partial account/session: ' + JSON.stringify({ account: s.hasAccount, cache: s.hasSyncCache, userKey: s.sessionHasUserKey }));
        proxy.reset();
        await page.click('#sf button[type=submit]');
        await waitList(3, 30000);
        const desc = await verifyRowsAgainstServer(daily, 'after-bg-stop-setup');
        return 'recovered setup with password kept; no partial state; retry ok: ' + desc + '; Firefox relies on forced 3s idle stop';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-bg-stop-mid-unlock', 'Background stopped mid-unlock: popup shows interrupted hint, keeps password in field, stays locked, retry works (dark)', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('dark');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      await connectAccount(firstSyncAcct, { serverUrl: proxy.url });
      await endSessionByDeauth(firstSyncAcct);
      proxy.setConfig({ delayTokenMs: 7000 });
      try {
        const mark = proxy.mark();
        await page.fill('#mp', firstSyncAcct.password);
        await page.click('#uf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token'), 8000, 80);
        await session.stopServiceWorker();
        const err = await alertText(14000);
        expect(/Unlocking was interrupted\. Try again\./.test(err), 'mid-unlock stop message wrong: ' + err);
        const ui = await page.eval('({locked:!!document.querySelector("#uf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#uf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",active:document.activeElement?.id||"",disabled:document.querySelector("#uf button[type=submit]")?.disabled===true})');
        expect(ui.locked, 'popup did not stay/recover locked after background stopped mid-unlock');
        expect(ui.mp === firstSyncAcct.password, 'typed password lost after background stopped mid-unlock');
        expect(!ui.bad && !ui.invalid, 'interrupted unlock wrongly marked password field red/invalid');
        expect(ui.active === 'mp', 'interrupted unlock focus should stay #mp, got ' + ui.active);
        expect(!ui.disabled, 'unlock button stayed disabled after interrupted unlock');
        const s = await storageSummary();
        assertLockedStorage(s, 'bg stop mid-unlock');
        await shot('interrupted-unlock-dark');
        proxy.reset();
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const desc = await verifyRowsAgainstServer(firstSyncAcct, 'after-bg-stop-unlock');
        return 'interrupted hint shown, password kept, stayed locked, retry ok in dark: ' + desc + '; Firefox relies on forced 3s idle stop';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-bg-stop-mid-sync', 'Background stopped mid-sync: popup recovers unlocked true state without spinner, retry sync works', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      const before = await storageSummary();
      proxy.setConfig({ delaySyncMs: 7000 });
      try {
        const mark = proxy.mark();
        await page.click('.foot [data-act=sync]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/api/sync'), 8000, 80);
        await session.stopServiceWorker();
        await waitUntil(async () => {
          const dom = await page.eval("({list:!!document.querySelector('#list'),spinning:!!document.querySelector('.foot .spin'),disabled:document.querySelector('.foot [data-act=sync]')?.disabled===true,text:document.querySelector('.foot')?.textContent||''})");
          return dom.list && !dom.spinning && !dom.disabled && !/Up to date/i.test(dom.text);
        }, 12000, 100);
        const st = await bgState();
        expect(st && st.screen === 'unlocked' && st.syncing === false, 'background state not recovered after mid-sync stop: ' + JSON.stringify({ screen: st && st.screen, syncing: st && st.syncing }));
        const s = await storageSummary();
        expect(s.hasSyncCache && s.cacheCount === before.cacheCount, 'cache changed/lost after interrupted sync');
        expect(s.syncedAt === before.syncedAt, 'sync timestamp changed despite interrupted sync');
        await shot('interrupted-sync-recovered-light');
        proxy.reset();
        await page.click('.foot [data-act=sync]');
        await waitUntil(async () => {
          const t = await page.eval('document.querySelector(".foot [role=status]")?.textContent || ""');
          const st2 = await bgState();
          return /Up to date/i.test(t) && st2 && st2.syncing === false && !st2.serverNote;
        }, 15000, 100);
        await verifyRowsAgainstServer(proxyAcct, 'after-bg-stop-sync');
        return 'popup recovered unlocked state with cache intact; retry sync completed with server-matching rows; Firefox relies on forced 3s idle stop';
      } finally {
        proxy.reset();
      }
    });

    // ================= S2A: real server sign-in refusals at setup and unlock =================
    const SSO_CONFIG = { sso_enabled: true, sso_only: true, sso_client_id: 'none', sso_client_secret: 'none', sso_authority: 'http://127.0.0.1:1' };
    const UNVERIFIED_CONFIG = { signups_verify: true, smtp_host: '127.0.0.1', smtp_port: 1, smtp_security: 'off', smtp_from: 'server@example.test' };
    const SSO_TEXT = 'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.';
    const UNVERIFIED_TEXT = 'Verify your email address with your server first, then try again.';
    const VERSION_TEXT = 'This server needs a newer version of notchkey. Update notchkey, then try again.';
    const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
    const UNKNOWN_TEXT = 'The server refused the sign-in. Contact whoever runs your server.';

    await check('s2a-refusal-sso-setup', 'SSO-only server at setup: plain SSO message, not wrong-password, no red field, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      await adminConfig(VW_URL, SSO_CONFIG);
      try {
        await page.fill('#srv', VW_URL);
        await page.fill('#em', refuseSso.email);
        await page.fill('#mp', refuseSso.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(15000);
        expect(err === SSO_TEXT, 'SSO setup message wrong: ' + err);
        expect(!/Email or master password is wrong/i.test(err), 'SSO refusal blamed the password');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup && !ui.disabled, 'setup did not recover from SSO refusal');
        expect(ui.mp === refuseSso.password, 'SSO refusal cleared the typed password');
        expect(!ui.bad && !ui.invalid, 'SSO refusal marked the password field red');
        const s = await storageSummary();
        expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'SSO refusal wrote account/session state');
        return 'message="' + err + '"; password kept; field not red; no state written';
      } finally {
        await adminConfig(VW_URL, null);
      }
    });

    await check('s2a-refusal-sso-unlock-note', 'SSO refusal on saved vault: cached vault opens with tall refused note, Sign in again; keyboard/focus light+dark; old date format', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      await connectAccount(refuseSso);
      await verifyRowsAgainstServer(refuseSso, 'sso-before');
      await endSessionByDeauth(refuseSso);
      await adminConfig(VW_URL, SSO_CONFIG);
      try {
        await page.fill('#mp', refuseSso.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const { dom } = await expectRefusedNote(SSO_TEXT);
        expect(dom.rows === 1, 'cached vault row missing under refused note: ' + dom.rows);
        const oldTs = Date.now() - 2 * 24 * 3600 * 1000;
        await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;const l=await api.storage.local.get("syncCache");l.syncCache.syncedAt=' + oldTs + ';await api.storage.local.set({syncCache:l.syncCache});return true;})()');
        await freshPopup();
        await waitList(1, 10000);
        const oldNote = await page.eval('document.querySelector(".note")?.textContent || ""');
        expect(/Last synced \d{1,2} [A-Z][a-z]{2}, \d{2}:\d{2}\./.test(oldNote), 'refused note old sync date should include day/month/time: ' + oldNote.slice(0, 220));
        let a = await page.active();
        expect(a && a.tag === 'MAIN' && a.id === 'app', 'unlocked refused note should focus popup app, got ' + JSON.stringify(a));
        await page.press('Tab');
        a = await page.active();
        expect(a && a.act === 'lock' && /Sign in again/i.test(a.label || ''), 'Tab should focus note Sign in again, got ' + JSON.stringify(a));
        const ring = await page.eval('(function(){var b=document.querySelector(".note button");if(!b)return null;var s=getComputedStyle(b);return {outline:s.outlineStyle+" "+s.outlineWidth,offset:s.outlineOffset};})()');
        expect(ring && !/none/.test(ring.outline), 'Sign in again has no visible focus ring: ' + JSON.stringify(ring));
        await shot('refused-sso-note-light');
        await ensureTheme('dark');
        await freshPopup();
        await waitList(1, 10000);
        const dark = await page.eval('({theme:document.documentElement.dataset.theme,note:document.querySelector(".note")?.textContent||"",appScroll:document.getElementById("app").scrollWidth,appClient:document.getElementById("app").clientWidth,btn:document.querySelector(".note button")?.textContent||""})');
        expect(dark.theme === 'dark', 'dark theme did not persist on refused note');
        expect(/The server refused the sign-in/.test(dark.note) && dark.btn === 'Sign in again', 'refused note did not persist in dark theme');
        expect(dark.appScroll <= dark.appClient + 1, 'refused note overflows app width in dark');
        a = await page.active();
        expect(a && a.tag === 'MAIN' && a.id === 'app', 'dark refused note should focus app, got ' + JSON.stringify(a));
        await page.press('Tab');
        a = await page.active();
        expect(a && a.act === 'lock' && /Sign in again/i.test(a.label || ''), 'dark Tab should focus Sign in again, got ' + JSON.stringify(a));
        await shot('refused-sso-note-dark');
        await page.press('Enter');
        await waitLocked();
        const focusAfter = await page.eval('document.activeElement?.id || ""');
        expect(focusAfter === 'mp', 'keyboard Sign in again should land on #mp, got ' + focusAfter);
        return 'SSO refused note light+dark; old date shown; keyboard Sign in again focused and locked; focus ring ' + JSON.stringify(ring);
      } finally {
        await adminConfig(VW_URL, null);
      }
    });

    await check('s2a-refusal-unverified-setup', 'Unverified email at setup: plain verification message, not wrong-password, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      await adminConfig(VW_URL, UNVERIFIED_CONFIG);
      try {
        await page.fill('#srv', VW_URL);
        await page.fill('#em', refuseUnverified.email);
        await page.fill('#mp', refuseUnverified.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(15000);
        expect(err === UNVERIFIED_TEXT, 'unverified setup message wrong: ' + err);
        expect(!/Email or master password is wrong/i.test(err), 'unverified refusal blamed the password');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup && !ui.disabled && ui.mp === refuseUnverified.password && !ui.bad, 'unverified setup UI state wrong: ' + JSON.stringify(ui));
        const s = await storageSummary();
        expect(!s.hasAccount && !s.sessionHasUserKey, 'unverified refusal wrote state');
        return 'message="' + err + '"; password kept; no red field';
      } finally {
        await adminConfig(VW_URL, null);
      }
    });

    await check('s2a-refusal-unverified-unlock-note', 'Unverified email on saved vault: cached vault opens with refused note and Sign in again', async () => {
      await ensureServerUp();
      await ensureSetup();
      await connectAccount(refuseUnverified);
      await endSessionByDeauth(refuseUnverified);
      await adminConfig(VW_URL, UNVERIFIED_CONFIG);
      try {
        await page.fill('#mp', refuseUnverified.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const { dom } = await expectRefusedNote(UNVERIFIED_TEXT);
        expect(dom.rows === 1, 'cached row missing under unverified refusal note');
        await shot('refused-unverified-note-light');
        return 'cached vault opened; note reason "' + UNVERIFIED_TEXT + '"; Sign in again present; Sync hidden';
      } finally {
        await adminConfig(VW_URL, null);
      }
    });

    await check('s2a-refusal-version-setup', 'Client version refusal at setup (real V2 server, downgraded header): newer-version message, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ downgradeClientVersion: true });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', refuseVersion.email);
        await page.fill('#mp', refuseVersion.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(15000);
        expect(err === VERSION_TEXT, 'version setup message wrong: ' + err);
        expect(!/Email or master password is wrong/i.test(err), 'version refusal blamed the password');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup && !ui.disabled && ui.mp === refuseVersion.password && !ui.bad, 'version setup UI state wrong: ' + JSON.stringify(ui));
        const s = await storageSummary();
        expect(!s.hasAccount && !s.sessionHasUserKey, 'version refusal wrote state');
        return 'message="' + err + '"; real V2 account refused by real server at 2026.10.0; password kept';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-refusal-version-unlock-note', 'Client version refusal on saved V2 vault: cached vault opens with refused note and Sign in again', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(refuseVersion, { serverUrl: proxy.url });
      await endSessionByDeauth(refuseVersion);
      proxy.setConfig({ downgradeClientVersion: true });
      try {
        await page.fill('#mp', refuseVersion.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const { dom } = await expectRefusedNote(VERSION_TEXT);
        expect(dom.rows === 1, 'cached row missing under version refusal note');
        await shot('refused-version-note-light');
        return 'cached V2 vault opened; note reason "' + VERSION_TEXT + '"; Sign in again present; Sync hidden';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-refusal-unknown-setup', 'Unknown refusal at setup: generic plain message, raw server text never shown, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ tokenRefusal: { status: 400, body: { message: 'Unusual sign-in failure', errorModel: { message: 'Unusual sign-in failure' } } } });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', refuseUnknown.email);
        await page.fill('#mp', refuseUnknown.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(15000);
        expect(err === UNKNOWN_TEXT, 'unknown refusal setup message wrong: ' + err);
        const text = await page.eval('document.getElementById("app")?.textContent || ""');
        expect(!/Unusual sign-in failure/.test(text), 'raw server refusal text was shown at setup');
        expect(!/Email or master password is wrong/i.test(err), 'unknown refusal blamed the password');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup && !ui.disabled && ui.mp === refuseUnknown.password && !ui.bad, 'unknown setup UI state wrong: ' + JSON.stringify(ui));
        return 'message="' + err + '"; raw server text hidden; password kept';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-refusal-unknown-unlock-note', 'Unknown refusal on saved vault: cached vault opens with generic refused note, raw server text hidden', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(refuseUnknown, { serverUrl: proxy.url });
      await endSessionByDeauth(refuseUnknown);
      proxy.setConfig({ tokenRefusal: { status: 400, body: { message: 'Unusual sign-in failure', errorModel: { message: 'Unusual sign-in failure' } } } });
      try {
        await page.fill('#mp', refuseUnknown.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const { dom } = await expectRefusedNote('Contact whoever runs your server.');
        expect(dom.rows === 1, 'cached row missing under unknown refusal note');
        const text = await page.eval('document.getElementById("app")?.textContent || ""');
        expect(!/Unusual sign-in failure/.test(text), 'raw unknown refusal text was shown in note');
        await shot('refused-unknown-note-light');
        return 'cached vault opened; note reason "Contact whoever runs your server."; raw server text hidden';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-refusal-disabled-setup', 'Disabled account at setup: plain disabled message, not wrong-password, password kept, no red field', async () => {
      await ensureServerUp();
      await ensureSetup();
      await adminUser(VW_URL, refuseDisabled.email, 'disable');
      await page.fill('#srv', VW_URL);
      await page.fill('#em', refuseDisabled.email);
      await page.fill('#mp', refuseDisabled.password);
      await page.click('#sf button[type=submit]');
      const err = await alertText(15000);
      expect(err === DISABLED_TEXT, 'disabled setup message wrong: ' + err);
      expect(!/Email or master password is wrong/i.test(err), 'disabled refusal blamed the password');
      const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
      expect(ui.setup && !ui.disabled && ui.mp === refuseDisabled.password && !ui.bad && !ui.invalid, 'disabled setup UI state wrong: ' + JSON.stringify(ui));
      const s = await storageSummary();
      expect(!s.hasAccount && !s.sessionHasUserKey, 'disabled refusal wrote state');
      return 'message="' + err + '"; password kept; plain hint not red';
    });

    await check('s2a-refusal-disabled-unlock-stays-shut', 'Disabled account on saved vault: stays shut at unlock, after reload/dark theme and after browser restart', async () => {
      await ensureServerUp();
      await ensureSetup();
      await adminUser(VW_URL, refuseDisabled.email, 'enable');
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      await connectAccount(refuseDisabled);
      await verifyRowsAgainstServer(refuseDisabled, 'disabled-before');
      await adminUser(VW_URL, refuseDisabled.email, 'disable');
      await adminUser(VW_URL, refuseDisabled.email, 'deauth');
      await page.click('.foot [data-act=sync]');
      await waitLocked();
      try {
        await page.fill('#mp', refuseDisabled.password);
        await page.click('#uf button[type=submit]');
        const err = await alertText(15000);
        expect(err === DISABLED_TEXT, 'disabled unlock message wrong: ' + err);
        const ui = await page.eval('({locked:!!document.querySelector("#uf"),bad:!!document.querySelector("#uf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",active:document.activeElement?.id||"",list:!!document.querySelector("#list")})');
        expect(ui.locked && !ui.list, 'disabled account opened the cached vault: ' + JSON.stringify(ui));
        expect(!ui.bad && !ui.invalid, 'disabled account marked the password field red/invalid');
        expect(ui.active === 'mp', 'disabled unlock focus expected #mp, got ' + ui.active);
        const s = await storageSummary();
        assertLockedStorage(s, 'disabled unlock');
        await shot('disabled-locked-light');
        await ensureTheme('dark');
        await freshPopup();
        await waitLocked();
        await page.fill('#mp', refuseDisabled.password);
        await page.click('#uf button[type=submit]');
        const errDark = await alertText(15000);
        expect(errDark === DISABLED_TEXT, 'disabled dark unlock message wrong: ' + errDark);
        const darkUi = await page.eval('({locked:!!document.querySelector("#uf"),bad:!!document.querySelector("#uf .box.bad"),theme:document.documentElement.dataset.theme,active:document.activeElement?.id||""})');
        expect(darkUi.locked && !darkUi.bad && darkUi.theme === 'dark' && darkUi.active === 'mp', 'disabled dark UI state wrong: ' + JSON.stringify(darkUi));
        await shot('disabled-locked-dark');
        await session.restart();
        page = BROWSER === 'chrome' ? await session.openPopup() : session.popup;
        await page.waitForSelector('#app', 15000);
        await waitLocked();
        await page.fill('#mp', refuseDisabled.password);
        await page.click('#uf button[type=submit]');
        const errRestart = await alertText(15000);
        expect(errRestart === DISABLED_TEXT, 'disabled after restart message wrong: ' + errRestart);
        const restartUi = await page.eval('({locked:!!document.querySelector("#uf"),list:!!document.querySelector("#list"),active:document.activeElement?.id||""})');
        expect(restartUi.locked && !restartUi.list, 'disabled account opened after browser restart: ' + JSON.stringify(restartUi));
        const s2 = await storageSummary();
        assertLockedStorage(s2, 'disabled after restart');
        return 'stayed locked with disabled message before/after dark reload and browser restart; focus #mp; no cache opened';
      } catch (e) {
        throw e;
      }
    });

    // ================= S2A: ended session with server down/back, wrong password, first sync, long host =================
    await check('s2a-ended-session-server-down-cached', 'Ended session while server down: cached vault opens with offline note, Sign in again, no Sync controls', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      await connectAccount(endedAcct);
      await verifyRowsAgainstServer(endedAcct, 'ended-before');
      await endSessionByDeauth(endedAcct);
      await stopServer();
      try {
        await page.fill('#mp', endedAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        await waitBgState((s) => s.screen === 'unlocked' && s.offline === true && s.needsSignIn === true, 15000);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',btn:document.querySelector('.note button')?.textContent||'',act:document.querySelector('.note button')?.dataset?.act||'',syncCount:document.querySelectorAll('[data-act=sync]').length,rows:document.querySelectorAll('.row').length})");
        expect(/Can’t reach/.test(dom.note), 'ended-session server-down note wrong: ' + dom.note.slice(0, 180));
        expect(dom.btn === 'Sign in again' && dom.act === 'lock', 'server-down note should offer Sign in again, got ' + dom.btn + ' / ' + dom.act);
        expect(dom.syncCount === 0, 'server-down ended-session cached vault should hide Sync now/Try again');
        expect(dom.rows === 1, 'cached row missing while server down: ' + dom.rows);
        const s = await storageSummary();
        expect(!s.sessionHasAccessToken, 'session access token unexpectedly present after offline cached unlock');
        await shot('ended-session-server-down-light');
        return 'cached vault opened while server down; note "' + dom.note.slice(0, 90) + '"; Sign in again; Sync hidden';
      } finally {
        await ensureServerUp();
      }
    });

    await check('s2a-ended-session-server-back-recovers', 'Ended session: Sign in again locks, then server back lets unlock recover online and clear note', async () => {
      await ensureServerUp();
      await ensureSetup();
      await connectAccount(endedAcct);
      await endSessionByDeauth(endedAcct);
      await stopServer();
      try {
        await page.fill('#mp', endedAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        const down = await page.eval("({btn:document.querySelector('.note button')?.textContent||'',act:document.querySelector('.note button')?.dataset?.act||''})");
        expect(down.btn === 'Sign in again' && down.act === 'lock', 'expected Sign in again while server down, got ' + JSON.stringify(down));
        await page.click('.note button');
        await waitLocked();
        const focus = await page.eval('document.activeElement?.id || ""');
        expect(focus === 'mp', 'Sign in again should focus #mp, got ' + focus);
        await ensureServerUp();
        await page.fill('#mp', endedAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        await waitBgState((s) => s.screen === 'unlocked' && !s.serverNote && s.needsSignIn === false, 15000);
        const dom = await page.eval("({note:!!document.querySelector('.note'),sync:!!document.querySelector('.foot [data-act=sync]'),rows:document.querySelectorAll('.row').length})");
        expect(!dom.note, 'offline note remained after online Sign in again recovery');
        expect(dom.sync && dom.rows === 1, 'Sync control or cached row missing after recovery: ' + JSON.stringify(dom));
        await verifyRowsAgainstServer(endedAcct, 'ended-recovered');
        await page.click('.foot [data-act=sync]');
        await waitUntil(async () => {
          const t = await page.eval('document.querySelector(".foot [role=status]")?.textContent || ""');
          return /Up to date/i.test(t);
        }, 15000, 100);
        await shot('ended-session-recovered-light');
        return 'Sign in again -> lock -> server back -> online unlock succeeded, note cleared, Sync visible, sync ok';
      } finally {
        await ensureServerUp();
      }
    });

    await check('s2a-wrong-password-unlock-clears-field', 'Real wrong password at unlock clears the field, marks it red, keeps vault locked; correct password then opens', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      await connectAccount(wrongPwAcct);
      await lockNow();
      await page.fill('#mp', 'Qa-Unlock-Wrong-Pass-2026!');
      await page.click('#uf button[type=submit]');
      const err = await alertText(15000);
      expect(/That password didn’t open the vault\./.test(err), 'wrong unlock password message wrong: ' + err);
      const ui = await page.eval('({value:document.getElementById("mp")?.value ?? null,bad:!!document.querySelector("#uf .box.bad"),invalid:document.getElementById("mp")?.getAttribute("aria-invalid")==="true",locked:!!document.querySelector("#uf"),list:!!document.querySelector("#list"),active:document.activeElement?.id||""})');
      expect(ui.value === '', 'real wrong unlock password must clear the field, got ' + JSON.stringify(ui.value));
      expect(ui.bad && ui.invalid, 'real wrong unlock password must mark the password field red/invalid');
      expect(ui.locked && !ui.list && ui.active === 'mp', 'wrong unlock password should stay locked focused on #mp: ' + JSON.stringify(ui));
      const s = await storageSummary();
      assertLockedStorage(s, 'wrong pw unlock');
      const text = await page.eval('document.getElementById("app")?.textContent || ""');
      expect(!text.includes('Qa-Unlock-Wrong-Pass-2026!'), 'wrong password appeared in page text');
      await shot('wrong-password-unlock-light');
      await page.fill('#mp', wrongPwAcct.password);
      await page.click('#uf button[type=submit]');
      await waitList(1, 30000);
      await verifyRowsAgainstServer(wrongPwAcct, 'after-wrong-pw');
      return 'field cleared + red; stayed locked; wrong password not stored/shown; correct password then opened vault';
    });

    await check('s2a-empty-vault-hidden-sync', 'Empty saved vault with refused note hides every Sync now control and offers Sign in again', async () => {
      await ensureServerUp();
      await ensureSetup();
      await connectAccount(emptyAcct, { minRows: 0 });
      await waitUntil(async () => /Your vault is empty/.test(await page.eval('document.querySelector(".empty h2")?.textContent || ""')), 10000, 100);
      await endSessionByDeauth(emptyAcct);
      await adminConfig(VW_URL, SSO_CONFIG);
      try {
        await page.fill('#mp', emptyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitUntil(async () => /Your vault is empty/.test(await page.eval('document.querySelector(".empty h2")?.textContent || ""')), 15000, 100);
        await waitBgState((s) => s.screen === 'unlocked' && s.needsSignIn === true && s.serverNote && s.serverNote.kind === 'refused', 15000);
        const dom = await page.eval("({empty:document.querySelector('.empty h2')?.textContent||'',note:document.querySelector('.note')?.textContent||'',syncCount:document.querySelectorAll('[data-act=sync]').length,signIn:document.querySelector('.note button')?.textContent||'',rows:document.querySelectorAll('.row').length})");
        expect(dom.empty === 'Your vault is empty' && dom.rows === 0, 'empty cached vault state missing: ' + JSON.stringify(dom));
        expect(/The server refused the sign-in/.test(dom.note), 'empty refused vault missing refused note: ' + dom.note.slice(0, 160));
        expect(dom.signIn === 'Sign in again', 'empty refused vault missing Sign in again');
        expect(dom.syncCount === 0, 'empty refused vault still exposes Sync now controls: ' + dom.syncCount);
        await shot('empty-vault-refused-light');
        return 'empty cached vault opened under SSO refusal; 0 Sync controls; Sign in again shown';
      } finally {
        await adminConfig(VW_URL, null);
      }
    });

    await check('s2a-first-sync-problem-retry', 'First sync fails with server problem: real empty state, Try again focused, Enter retry succeeds', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      proxy.setConfig({ failSync500: true });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('.empty', 30000);
        const dom = await page.eval("({heading:document.getElementById('fst')?.textContent||'',body:document.getElementById('fsd')?.textContent||'',btn:document.querySelector('.empty button')?.textContent||'',act:document.querySelector('.empty button')?.dataset?.act||'',focus:document.activeElement?.dataset?.act||'',sk:document.querySelectorAll('.sk').length,note:!!document.querySelector('.note')})");
        expect(dom.heading === 'Couldn’t get your vault', 'first-sync problem heading wrong: ' + dom.heading);
        expect(/The server had a problem\. Try again in a moment\./.test(dom.body), 'first-sync problem body wrong: ' + dom.body);
        expect(dom.btn === 'Try again' && dom.act === 'sync' && dom.focus === 'sync', 'first-sync problem button/focus wrong: ' + JSON.stringify(dom));
        expect(dom.sk === 0 && !dom.note, 'first-sync failed state still shows skeleton/warning strip');
        await shot('first-sync-problem-light');
        proxy.reset();
        await page.press('Enter');
        await waitList(3, 30000);
        await waitBgState((s) => s.screen === 'unlocked' && !s.serverNote && s.syncing === false, 15000);
        await verifyRowsAgainstServer(daily, 'first-sync-problem-retry');
        return 'empty state heading/body correct; Try again focused; Enter retry loaded 3 rows';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-first-sync-refusal-no-doomed-sync', 'First sync after refusal with no saved vault: refused empty state, Sign in again focused, no doomed sync request', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      proxy.setConfig({ failSync401: true, failRefresh401: true });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', firstSyncAcct.email);
        await page.fill('#mp', firstSyncAcct.password);
        await page.click('#sf button[type=submit]');
        await waitLocked();
        const locked = await storageSummary();
        expect(locked.hasAccount && !locked.hasSyncCache && locked.sessionKeys.length === 0, 'precondition failed: expected saved account, no vault cache, locked session');
        proxy.reset();
        await adminConfig(VW_URL, SSO_CONFIG);
        await page.eval("globalThis.__qaSkeleton=false; new MutationObserver(()=>{if(document.querySelector('.sk')) globalThis.__qaSkeleton=true;}).observe(document.getElementById('app'),{childList:true,subtree:true}); true");
        const unlockMark = proxy.mark();
        await page.fill('#mp', firstSyncAcct.password);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('.empty', 20000);
        await waitUntil(async () => {
          const d = await page.eval("({heading:document.getElementById('fst')?.textContent||'',btn:document.querySelector('.empty button')?.textContent||'',focus:document.activeElement?.dataset?.act||''})");
          return d.heading === 'The server refused the sign-in' && d.btn === 'Sign in again' && d.focus === 'lock';
        }, 15000, 100);
        await sleep(800);
        const syncReqs = proxy.requestsSince(unlockMark).filter((r) => r.path === '/api/sync');
        const dom = await page.eval("({heading:document.getElementById('fst')?.textContent||'',body:document.getElementById('fsd')?.textContent||'',btn:document.querySelector('.empty button')?.textContent||'',act:document.querySelector('.empty button')?.dataset?.act||'',focus:document.activeElement?.dataset?.act||'',sk:document.querySelectorAll('.sk').length})");
        expect(dom.body.includes(SSO_TEXT), 'first-sync refusal body wrong: ' + dom.body);
        expect(dom.btn === 'Sign in again' && dom.act === 'lock' && dom.focus === 'lock', 'first-sync refusal button/focus wrong: ' + JSON.stringify(dom));
        expect(dom.sk === 0, 'first-sync refusal still shows loading skeleton');
        const st = await bgState();
        expect(st && st.screen === 'syncing' && st.syncing === false && st.needsSignIn === true, 'first-sync refusal background state wrong: ' + JSON.stringify({ screen: st && st.screen, syncing: st && st.syncing, needsSignIn: st && st.needsSignIn }));
        expect(syncReqs.length === 0, 'doomed sync request was sent after refusal with no saved vault: count=' + syncReqs.length);
        const flashed = await page.eval('globalThis.__qaSkeleton === true');
        expect(!flashed, 'first sync after refusal flashed a loading skeleton before Sign in again');
        await shot('first-sync-refused-light');
        await page.press('Enter');
        await waitLocked();
        const focus = await page.eval('document.activeElement?.id || ""');
        expect(focus === 'mp', 'Enter on Sign in again should focus #mp, got ' + focus);
        return 'refused empty state correct; Sign in again focused; 0 sync requests after refusal; Enter locked to #mp';
      } finally {
        await adminConfig(VW_URL, null);
        proxy.reset();
      }
    });

    await check('s2a-first-sync-refusal-dark-focus', 'Dark theme first sync after refusal: refused empty state, Sign in again focused, Enter locks', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('dark');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      proxy.setConfig({ failSync401: true, failRefresh401: true });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', firstSyncAcct.email);
        await page.fill('#mp', firstSyncAcct.password);
        await page.click('#sf button[type=submit]');
        await waitLocked();
        proxy.reset();
        await adminConfig(VW_URL, SSO_CONFIG);
        await page.fill('#mp', firstSyncAcct.password);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('.empty', 20000);
        await waitUntil(async () => {
          const d = await page.eval("({heading:document.getElementById('fst')?.textContent||'',btn:document.querySelector('.empty button')?.textContent||'',focus:document.activeElement?.dataset?.act||''})");
          return d.heading === 'The server refused the sign-in' && d.btn === 'Sign in again' && d.focus === 'lock';
        }, 15000, 100);
        const dom = await page.eval("({theme:document.documentElement.dataset.theme,heading:document.getElementById('fst')?.textContent||'',btn:document.querySelector('.empty button')?.textContent||'',focus:document.activeElement?.dataset?.act||'',appScroll:document.getElementById('app').scrollWidth,appClient:document.getElementById('app').clientWidth})");
        expect(dom.theme === 'dark', 'dark theme not active on first-sync refusal');
        expect(dom.heading === 'The server refused the sign-in' && dom.btn === 'Sign in again' && dom.focus === 'lock', 'dark first-sync refusal UI/focus wrong: ' + JSON.stringify(dom));
        expect(dom.appScroll <= dom.appClient + 1, 'dark first-sync refusal overflows app width');
        await shot('first-sync-refused-dark');
        await page.press('Enter');
        await waitLocked();
        const focus = await page.eval('document.activeElement?.id || ""');
        expect(focus === 'mp', 'dark Enter on Sign in again should focus #mp, got ' + focus);
        return 'dark first-sync refused state, Sign in again focused, Enter locked to #mp';
      } finally {
        await adminConfig(VW_URL, null);
        proxy.reset();
      }
    });

    await check('s2a-long-server-name-layout', 'Very long server name wraps in first-sync failed state, focus and layout hold light+dark', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('light');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      proxy.setConfig({ htmlOnPrefix: '/api/sync' });
      const longUrl = 'http://long-server-name-for-qa-layout-check.example.test:18081';
      const readLayout = async () => await page.eval("(function(){var app=document.getElementById('app');var p=document.getElementById('fsd');var b=document.querySelector('.empty button');var r=b?b.getBoundingClientRect():null;return {heading:document.getElementById('fst')?.textContent||'',body:p?p.textContent:'',btn:b?b.textContent:'',act:b?b.dataset.act:'',focus:document.activeElement?document.activeElement.dataset.act:'',appScroll:app.scrollWidth,appClient:app.clientWidth,pScroll:p?p.scrollWidth:0,pClient:p?p.clientWidth:0,btnLeft:r?r.left:999,btnRight:r?r.right:999,sk:document.querySelectorAll('.sk').length};})()");
      try {
        // The address validator allows plain HTTP only for localhost, so save the long hostname
        // in the account after connecting; the extension then fetches it for real (hosts entry).
        await page.fill('#srv', proxy.url);
        await page.fill('#em', v2argon.email);
        await page.fill('#mp', v2argon.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('.empty', 30000);
        await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;const l=await api.storage.local.get("account");l.account.serverUrl=' + JSON.stringify(longUrl) + ';await api.storage.local.set({account:l.account});return true;})()');
        await freshPopup();
        await page.waitForSelector('.empty', 15000);
        const light = await readLayout();
        expect(light.heading === 'Can’t reach your server', 'long host first-sync heading wrong: ' + light.heading);
        expect(light.body.includes('long-server-name-for-qa-layout-check.example.test'), 'long host missing from first-sync body: ' + light.body);
        expect(light.btn === 'Try again' && light.act === 'sync' && light.focus === 'sync', 'long host Try again focus wrong: ' + JSON.stringify(light));
        expect(light.appScroll <= light.appClient + 1 && light.pScroll <= light.pClient + 1, 'long host overflows width: ' + JSON.stringify(light));
        expect(light.btnLeft >= 0 && light.btnRight <= 401, 'Try again button outside popup width: ' + JSON.stringify(light));
        expect(light.sk === 0, 'long host first-sync failure still shows skeleton');
        await shot('first-sync-failed-long-host-light');
        await ensureTheme('dark');
        await freshPopup();
        await page.waitForSelector('.empty', 15000);
        const dark = await readLayout();
        const darkTheme = await page.eval('document.documentElement.dataset.theme');
        expect(darkTheme === 'dark', 'dark theme not active for long host state');
        expect(dark.heading === 'Can’t reach your server' && dark.focus === 'sync', 'dark long host heading/focus wrong: ' + JSON.stringify(dark));
        expect(dark.appScroll <= dark.appClient + 1 && dark.pScroll <= dark.pClient + 1 && dark.btnLeft >= 0 && dark.btnRight <= 401, 'dark long host overflows width: ' + JSON.stringify(dark));
        await shot('first-sync-failed-long-host-dark');
        return 'long host wraps in 400px popup light+dark; Try again focus held; button stays in bounds';
      } finally {
        proxy.reset();
      }
    });

    // ================= S2A: non-auth 2FA error, late replies, redirects, secret handling =================
    await check('s2a-2fa-network-error-calm-dark', 'Two-step screen after network error: plain hint, no red code field, focus stays, retry succeeds (dark)', async () => {
      await ensureServerUp();
      await ensureSetup();
      await ensureTheme('dark');
      await freshPopup();
      await waitSetup();
      proxy.reset();
      proxy.setConfig({ twoFactorProviderForEmail: totpNet.email, twoFactorProviders: ['0'] });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', totpNet.email);
        await page.fill('#mp', totpNet.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        proxy.setConfig({ htmlOnPrefix: '/identity/connect/token' });
        await page.fill('#totp', generateTotp(totpNet.totpSecret, Date.now()));
        await page.click('#tf button[type=submit]');
        const err = await alertText(15000);
        expect(/Unexpected response from server\. Check your network or VPN\./.test(err), '2FA network error message wrong: ' + err);
        const ui = await page.eval('({tf:!!document.querySelector("#tf"),bad:!!document.querySelector("#tf .box.bad"),invalid:document.getElementById("totp")?.getAttribute("aria-invalid")==="true",active:document.activeElement?.id||"",theme:document.documentElement.dataset.theme,disabled:document.querySelector("#tf button[type=submit]")?.disabled===true})');
        expect(ui.tf && ui.theme === 'dark' && !ui.disabled, '2FA screen did not recover from network error: ' + JSON.stringify(ui));
        expect(!ui.bad && !ui.invalid, 'non-auth 2FA network error wrongly marked code field red/invalid');
        expect(ui.active === 'totp', '2FA error focus should stay #totp, got ' + ui.active);
        await shot('2fa-network-error-dark');
        proxy.reset();
        await page.fill('#totp', generateTotp(totpNet.totpSecret, Date.now()));
        await page.click('#tf button[type=submit]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(totpNet, 'after-2fa-network-error');
        return 'plain non-red hint shown; focus stayed #totp; retry with current code opened 1 row in dark';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-late-error-after-switch-account', 'Late unlock error after switching account must not show old password or message on setup', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      await endSessionByDeauth(proxyAcct);
      proxy.setConfig({ delayTokenMs: 2000, tokenRefusal: { status: 400, body: { message: 'Username or password is incorrect.', errorModel: { message: 'Username or password is incorrect.' } } } });
      try {
        const mark = proxy.mark();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token'), 8000, 80);
        await page.click('[data-act=switchAccount]');
        await waitSetup();
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status !== null), 10000, 100);
        await sleep(500);
        const dom = await page.eval("({setup:!!document.querySelector('#sf'),alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),mp:document.getElementById('mp')?.value??null,em:document.getElementById('em')?.value??null,locked:!!document.querySelector('#uf'),tf:!!document.querySelector('#tf'),text:document.getElementById('app')?.textContent||''})");
        expect(dom.setup && !dom.locked && !dom.tf, 'late unlock error changed the setup view: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0 && !/didn’t open|wrong password|incorrect/i.test(dom.text), 'late unlock error appeared on setup: ' + JSON.stringify(dom.alerts));
        expect(dom.mp === '' && dom.em === '', 'old password/email leaked into setup after switching account: ' + JSON.stringify({ mp: dom.mp, em: dom.em }));
        await shot('late-error-after-switch-clean-setup-light');
        return 'late auth error ignored after switching account; setup has no alert and no old password/email';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-late-2fa-after-switch-account', 'Late 2FA-required reply after switching account must not hijack setup into 2FA screen', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      await endSessionByDeauth(proxyAcct);
      proxy.setConfig({ delayTokenMs: 2000, tokenRefusal: { status: 400, body: { error: 'invalid_grant', error_description: 'Two factor required.', TwoFactorProviders: ['0'] } } });
      try {
        const mark = proxy.mark();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token'), 8000, 80);
        await page.click('[data-act=switchAccount]');
        await waitSetup();
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status !== null), 10000, 100);
        await sleep(500);
        const dom = await page.eval("({setup:!!document.querySelector('#sf'),tf:!!document.querySelector('#tf'),mp:document.getElementById('mp')?.value??null,em:document.getElementById('em')?.value??null,alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),text:document.getElementById('app')?.textContent||''})");
        expect(dom.setup && !dom.tf, 'late 2FA reply hijacked setup into 2FA view: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0, 'late 2FA reply wrote an alert onto setup: ' + JSON.stringify(dom.alerts));
        expect(dom.mp === '' && dom.em === '', 'late 2FA reply leaked old password/email onto setup: ' + JSON.stringify({ mp: dom.mp, em: dom.em }));
        await shot('late-2fa-after-switch-clean-setup-light');
        return 'late 2FA-required reply ignored after switching account; setup stayed clean';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-late-2fa-error-after-back', 'Late wrong-code error after Back from 2FA must not appear on locked screen', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', totpLateBack.email);
        await page.fill('#mp', totpLateBack.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        await page.fill('#totp', generateTotp(totpLateBack.totpSecret, Date.now()));
        await page.click('#tf button[type=submit]');
        await waitList(1, 30000);
        await endSessionByDeauth(totpLateBack);
        proxy.setConfig({ delayTokenMs: 2000 });
        await page.fill('#mp', totpLateBack.password);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('#tf', 10000);
        proxy.setConfig({ tokenRefusal: { status: 400, body: { message: 'Invalid TOTP token.', errorModel: { message: 'Invalid TOTP token.' } } } });
        const mark = proxy.mark();
        await page.fill('#totp', '000000');
        await page.click('#tf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token'), 8000, 80);
        await page.click('[data-act=cancel2fa]');
        await waitLocked();
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status !== null), 10000, 100);
        await sleep(500);
        const dom = await page.eval("({locked:!!document.querySelector('#uf'),tf:!!document.querySelector('#tf'),alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),text:document.getElementById('app')?.textContent||'',active:document.activeElement?.id||''})");
        expect(dom.locked && !dom.tf, 'Back from 2FA did not stay on locked screen: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0, 'late 2FA error appeared on locked screen: ' + JSON.stringify(dom.alerts));
        expect(!/did not work|invalid totp/i.test(dom.text), 'late 2FA error text appeared after Back');
        await shot('late-2fa-error-after-back-clean-light');
        return 'late wrong-code error ignored after Back; locked screen has no alert and focus stays usable';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-redirect-prelogin-refused', 'Redirect on prelogin is refused, not followed to redirect target; clear error, no state', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ redirectOnPrefix: '/identity/accounts/prelogin', redirectStatus: 307 });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(10000);
        const redirected = proxy.requests.filter((r) => r.path === '/__redirect_target');
        expect(redirected.length === 0, 'redirect target was followed on prelogin: ' + redirected.length + ' request(s)');
        expect(err.length > 0 && !/Server returned 404/i.test(err), 'redirect should show a clear connection error, got: ' + err);
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true})');
        expect(ui.setup && !ui.disabled, 'setup did not recover after prelogin redirect: ' + JSON.stringify(ui));
        const s = await storageSummary();
        expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'redirected prelogin wrote state');
        await shot('redirect-prelogin-refused-light');
        return 'redirect not followed (0 target hits); error="' + err.slice(0, 100) + '"; no state';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-redirect-token-refused', 'Redirect on sign-in token is refused, not followed; credentials never sent to redirect target', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ redirectOnPrefix: '/identity/connect/token', redirectStatus: 307 });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        const err = await alertText(10000);
        const redirected = proxy.requests.filter((r) => r.path === '/__redirect_target');
        expect(redirected.length === 0, 'redirect target was followed on token sign-in: ' + JSON.stringify(redirected));
        expect(err.length > 0 && !/Server returned 404/i.test(err), 'token redirect should show a clear error, got: ' + err);
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true,mp:document.getElementById("mp")?.value||""})');
        expect(ui.setup && !ui.disabled, 'setup did not recover after token redirect: ' + JSON.stringify(ui));
        const s = await storageSummary();
        expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'redirected sign-in wrote state');
        await shot('redirect-token-refused-light');
        return 'token redirect not followed (0 target hits); error="' + err.slice(0, 100) + '"; no credentials sent to target';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-password-not-in-network-storage-or-logs', 'Master passwords never appear in network bodies, storage, DOM or browser logs', async () => {
      const s = await storageSummary();
      assertNoPlaintext(s, 'secret check');
      const dom = await page.eval('document.body.textContent || ""');
      for (const secret of secrets) {
        expect(!dom.includes(secret), 'secret appeared in popup DOM text');
      }
      expect(proxy.bodyLeakPaths.size === 0, 'proxy saw plaintext master password in request body paths: ' + Array.from(proxy.bodyLeakPaths).join(', '));
      for (const e of session.errors || []) {
        for (const secret of secrets) {
          expect(!String(e.text || '').includes(secret), 'secret appeared in browser error/log: ' + String(e.text || '').slice(0, 120));
        }
      }
      return 'no secret in DOM/storage/browser errors; 0 proxy request bodies containing a master password; wrong-password sentinels absent';
    });

    // ================= S2A: Back/Escape, redirects, reply limits, big vault =================
    const REDIRECT_TEXT = 'That address redirects somewhere else. Enter your server’s final address.';

    await check('s2a-back-during-2fa-signin', 'Back during running two-step sign-in with a valid code (server 200, reply delayed) stays signed out, also after reopen; second attempt works', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', totpBack.email);
        await page.fill('#mp', totpBack.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        const firstCode = generateTotp(totpBack.totpSecret, Date.now());
        proxy.setConfig({ delayTokenResponseMs: 3000 });
        const mark = proxy.mark();
        await page.fill('#totp', firstCode);
        await page.click('#tf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200), 8000, 80);
        const firstReq = proxy.requestsSince(mark).find((r) => r.path === '/identity/connect/token' && r.status === 200);
        expect(firstReq && firstReq.status === 200, 'proxy did not observe server 200 for the valid code before Back');
        await page.click('[data-act=cancel2fa]');
        await waitSetup();
        await sleep(3500);
        const dom = await page.eval("({setup:!!document.querySelector('#sf'),tf:!!document.querySelector('#tf'),list:!!document.querySelector('#list'),alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),mp:document.getElementById('mp')?.value??null})");
        expect(dom.setup && !dom.tf && !dom.list, 'Back during 2FA sign-in did not stay signed out: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0, 'late 200 reply wrote an alert after Back: ' + JSON.stringify(dom.alerts));
        const st = await bgState();
        expect(st && st.screen === 'setup', 'background finished the backed-out sign-in: screen=' + (st && st.screen));
        const s = await storageSummary();
        assertSignedOutStorage(s, 'Back during 2FA sign-in');
        await freshPopup();
        await waitSetup();
        const secondCode = await waitNextTotpStep(totpBack.totpSecret, firstCode);
        proxy.reset();
        await page.fill('#srv', proxy.url);
        await page.fill('#em', totpBack.email);
        await page.fill('#mp', totpBack.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        await page.fill('#totp', secondCode);
        await page.click('#tf button[type=submit]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(totpBack, 'after-back-2fa-signin');
        return 'server answered 200 for valid code before Back; stayed signed out after delayed reply (background + reopened popup); next-step second attempt signed in';
      } finally {
        proxy.reset();
      }
    }, 85000);

    await check('s2a-escape-during-2fa-unlock', 'Escape during running two-step unlock with a valid code (server 200, reply delayed) stays locked with same reason, also after reopen; second attempt works', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', totpEscape.email);
        await page.fill('#mp', totpEscape.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#tf', 20000);
        const connectCode = generateTotp(totpEscape.totpSecret, Date.now());
        await page.fill('#totp', connectCode);
        await page.click('#tf button[type=submit]');
        await waitList(1, 30000);
        await endSessionByDeauth(totpEscape);
        const reason0 = await page.eval('document.getElementById("lock-reason")?.textContent || ""');
        await page.fill('#mp', totpEscape.password);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('#tf', 10000);
        const firstCode = await waitNextTotpStep(totpEscape.totpSecret, connectCode);
        proxy.setConfig({ delayTokenResponseMs: 3000 });
        const mark = proxy.mark();
        await page.fill('#totp', firstCode);
        await page.click('#tf button[type=submit]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200), 8000, 80);
        const firstReq = proxy.requestsSince(mark).find((r) => r.path === '/identity/connect/token' && r.status === 200);
        expect(firstReq && firstReq.status === 200, 'proxy did not observe server 200 for the valid code before Escape');
        await page.press('Escape');
        await waitLocked();
        await sleep(3500);
        const dom = await page.eval("({locked:!!document.querySelector('#uf'),tf:!!document.querySelector('#tf'),list:!!document.querySelector('#list'),alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),reason:document.getElementById('lock-reason')?.textContent||'',active:document.activeElement?.id||''})");
        expect(dom.locked && !dom.tf && !dom.list, 'Escape during 2FA unlock did not stay locked: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0, 'late 200 reply wrote an alert after Escape: ' + JSON.stringify(dom.alerts));
        expect(dom.reason === reason0, 'lock reason changed after Escape: ' + dom.reason);
        expect(dom.active === 'mp', 'locked focus after Escape expected #mp, got ' + dom.active);
        const st = await bgState();
        expect(st && st.screen === 'locked', 'background opened the vault after Escape: screen=' + (st && st.screen));
        const s = await storageSummary();
        assertLockedStorage(s, 'Escape during 2FA unlock');
        await freshPopup();
        await waitLocked();
        const secondCode = await waitNextTotpStep(totpEscape.totpSecret, firstCode);
        proxy.reset();
        await page.fill('#mp', totpEscape.password);
        await page.click('#uf button[type=submit]');
        await page.waitForSelector('#tf', 10000);
        await page.fill('#totp', secondCode);
        await page.click('#tf button[type=submit]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(totpEscape, 'after-escape-2fa-unlock');
        return 'server answered 200 for valid code before Escape; stayed locked with same reason after delayed reply (background + reopened popup); next-step second attempt opened vault';
      } finally {
        proxy.reset();
      }
    }, 115000);

    await check('s2a-escape-during-weak-protection', 'Escape while Continue anyway is running stays signed out, also after reopen; second attempt works', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', weakAcct.email);
        await page.fill('#mp', weakAcct.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#wt', 20000);
        proxy.setConfig({ delayTokenResponseMs: 3000 });
        const mark = proxy.mark();
        await page.click('[data-act=weakgo]');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/identity/connect/token' && r.status === 200), 8000, 80);
        const firstReq = proxy.requestsSince(mark).find((r) => r.path === '/identity/connect/token' && r.status === 200);
        expect(firstReq && firstReq.status === 200, 'proxy did not observe server 200 for the right password before Escape');
        await page.press('Escape');
        await waitSetup();
        await sleep(3500);
        const dom = await page.eval("({setup:!!document.querySelector('#sf'),wt:!!document.querySelector('#wt'),list:!!document.querySelector('#list'),alerts:Array.from(document.querySelectorAll('[role=alert]')).map(e=>e.textContent),mp:document.getElementById('mp')?.value??null})");
        expect(dom.setup && !dom.wt && !dom.list, 'Escape during weak-protection continue did not stay signed out: ' + JSON.stringify(dom));
        expect(dom.alerts.length === 0, 'late 200 reply wrote an alert after Escape: ' + JSON.stringify(dom.alerts));
        expect(dom.mp === weakAcct.password, 'Escape from weak protection lost the typed password');
        const st = await bgState();
        expect(st && st.screen === 'setup', 'background finished the backed-out weak sign-in: screen=' + (st && st.screen));
        const s = await storageSummary();
        assertSignedOutStorage(s, 'Escape during weak protection');
        await freshPopup();
        await waitSetup();
        proxy.reset();
        await page.fill('#srv', proxy.url);
        await page.fill('#em', weakAcct.email);
        await page.fill('#mp', weakAcct.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#wt', 20000);
        await page.click('[data-act=weakgo]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(weakAcct, 'after-escape-weak');
        return 'server answered 200 for right password before Escape; stayed signed out after delayed reply (background + reopened popup); password kept; second attempt signed in';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-redirect-setup-all-statuses', 'Setup redirects 301/302/307/308 (same host, other port, other hostname): refused, clear message, nothing sent to target, works after redirect gone without restart', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      const statuses = [301, 302, 307, 308];
      const seen = [];
      try {
        for (const status of statuses) {
          await ensureSetup();
          proxy.reset();
          targetPortProxy.requests = [];
          targetHostProxy.requests = [];
          const mark = proxy.mark();
          proxy.setConfig({ redirectOnPrefix: '/identity/connect/token', redirectStatus: status, redirectLocation: proxy.url + '/__redirect_target' });
          await page.fill('#srv', proxy.url);
          await page.fill('#em', daily.email);
          await page.fill('#mp', daily.password);
          await page.click('#sf button[type=submit]');
          const err = await alertText(10000);
          expect(err === REDIRECT_TEXT, 'setup redirect ' + status + ' message wrong: ' + err);
          expect(proxy.requestsSince(mark).filter((r) => r.path === '/__redirect_target').length === 0, 'same-host redirect ' + status + ' was followed');
          expect(targetPortProxy.requests.length === 0 && targetHostProxy.requests.length === 0, 'setup redirect ' + status + ' reached a second server');
          const ui = await page.eval('({setup:!!document.querySelector("#sf"),mp:document.getElementById("mp")?.value||"",disabled:document.querySelector("#sf button[type=submit]")?.disabled===true,focus:document.activeElement?.id||""})');
          expect(ui.setup && !ui.disabled && ui.mp === daily.password, 'setup redirect ' + status + ' UI state wrong: ' + JSON.stringify(ui));
          const s = await storageSummary();
          expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'setup redirect ' + status + ' wrote state');
          seen.push(status);
        }
        for (const [label, status, location, target] of [
          ['other port', 307, 'http://127.0.0.1:18083/__redirect_target', targetPortProxy],
          ['other hostname', 301, 'http://long-server-name-for-qa-layout-check.example.test:18084/__redirect_target', targetHostProxy],
        ]) {
          await ensureSetup();
          proxy.reset();
          targetPortProxy.requests = [];
          targetHostProxy.requests = [];
          proxy.setConfig({ redirectOnPrefix: '/identity/connect/token', redirectStatus: status, redirectLocation: location });
          await page.fill('#srv', proxy.url);
          await page.fill('#em', daily.email);
          await page.fill('#mp', daily.password);
          await page.click('#sf button[type=submit]');
          const err = await alertText(10000);
          expect(err === REDIRECT_TEXT, label + ' redirect message wrong: ' + err);
          expect(target.requests.length === 0, label + ' redirect target received traffic: ' + JSON.stringify(target.requests));
          seen.push(status + ':' + label);
        }
        // Once the redirect is gone, connect without restarting the browser.
        proxy.reset();
        targetPortProxy.requests = [];
        targetHostProxy.requests = [];
        await ensureSetup();
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        await page.click('#sf button[type=submit]');
        await waitList(3, 30000);
        await verifyRowsAgainstServer(daily, 'after-setup-redirects');
        await shot('redirect-setup-recovered-light');
        return 'refused ' + seen.join(', ') + '; target hits 0; same browser then connected and synced 3 rows';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-redirect-unlock-note-recovers', 'Unlock redirect to other port: clear note, cached vault opens, nothing sent to target, recovers once redirect gone', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      await endSessionByDeauth(proxyAcct);
      targetPortProxy.requests = [];
      targetHostProxy.requests = [];
      const mark = proxy.mark();
      proxy.setConfig({ redirectOnPrefix: '/identity/connect/token', redirectStatus: 302, redirectLocation: 'http://127.0.0.1:18083/__redirect_target' });
      try {
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        await waitBgState((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'problem', 15000);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',btn:document.querySelector('.note button')?.textContent||'',act:document.querySelector('.note button')?.dataset?.act||'',rows:document.querySelectorAll('.row').length,sync:document.querySelectorAll('[data-act=sync]').length})");
        expect(dom.note.includes(REDIRECT_TEXT), 'unlock redirect note wrong: ' + dom.note.slice(0, 220));
        expect(!/Can’t reach/.test(dom.note), 'unlock redirect wrongly called offline');
        expect(dom.rows === 1, 'cached vault row missing under redirect note');
        expect(targetPortProxy.requests.length === 0 && targetHostProxy.requests.length === 0 && proxy.requestsSince(mark).filter((r) => r.path === '/__redirect_target').length === 0, 'unlock redirect target received traffic');
        await shot('redirect-unlock-note-light');
        proxy.reset();
        if (dom.act === 'lock') {
          await page.click('.note button');
          await waitLocked();
          await page.fill('#mp', proxyAcct.password);
          await page.click('#uf button[type=submit]');
        } else {
          await page.click('.note button');
        }
        await waitList(1, 30000);
        await waitBgState((s) => s.screen === 'unlocked' && !s.serverNote && !s.syncing, 15000);
        await verifyRowsAgainstServer(proxyAcct, 'after-unlock-redirect');
        return 'unlock redirect note shown; target hits 0; cached vault opened; recovered without browser restart';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-redirect-sync-note-recovers', 'Sync redirect to other hostname: clear problem note, not offline, target gets nothing, recovers once redirect gone', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      const before = await storageSummary();
      targetPortProxy.requests = [];
      targetHostProxy.requests = [];
      const mark = proxy.mark();
      proxy.setConfig({ redirectOnPrefix: '/api/sync', redirectStatus: 308, redirectLocation: 'http://long-server-name-for-qa-layout-check.example.test:18084/__redirect_target' });
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 15000);
        await waitBgState((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'problem' && !s.syncing, 15000);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',btn:document.querySelector('.note button')?.textContent||'',act:document.querySelector('.note button')?.dataset?.act||'',rows:document.querySelectorAll('.row').length,spin:!!document.querySelector('.foot .spin')})");
        expect(dom.note.includes(REDIRECT_TEXT), 'sync redirect note wrong: ' + dom.note.slice(0, 220));
        expect(!/Can’t reach/.test(dom.note), 'sync redirect wrongly called unreachable');
        expect(dom.rows === 1 && !dom.spin, 'saved vault not intact or spinner remained after sync redirect: ' + JSON.stringify(dom));
        expect(targetHostProxy.requests.length === 0 && targetPortProxy.requests.length === 0 && proxy.requestsSince(mark).filter((r) => r.path === '/__redirect_target').length === 0, 'sync redirect target received traffic');
        const s = await storageSummary();
        expect(s.syncedAt === before.syncedAt && s.cacheCount === before.cacheCount, 'sync redirect changed saved cache');
        await shot('redirect-sync-note-light');
        proxy.reset();
        await page.click('.note button');
        await waitUntil(async () => {
          const st = await bgState();
          return st && st.screen === 'unlocked' && !st.serverNote && !st.syncing;
        }, 15000, 100);
        await verifyRowsAgainstServer(proxyAcct, 'after-sync-redirect');
        return 'sync redirect note shown (not offline); target hits 0; cache intact; recovered without browser restart';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-oversize-signin', 'Sign-in reply over 1 MiB is refused with clear message, no state, password kept', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      proxy.setConfig({ oversizePrefix: '/identity/connect/token', oversizeBytes: 1536 * 1024 });
      try {
        await page.fill('#srv', proxy.url);
        await page.fill('#em', daily.email);
        await page.fill('#mp', daily.password);
        const t0 = Date.now();
        await page.click('#sf button[type=submit]');
        const err = await alertText(15000);
        const elapsed = Date.now() - t0;
        expect(err === 'The server sent more data than expected, so notchkey stopped.', 'oversize sign-in message wrong: ' + err);
        expect(elapsed < 10000, 'oversize sign-in did not stop promptly: ' + elapsed + 'ms');
        const ui = await page.eval('({setup:!!document.querySelector("#sf"),disabled:document.querySelector("#sf button[type=submit]")?.disabled===true,mp:document.getElementById("mp")?.value||"",bad:!!document.querySelector("#sf .box.bad")})');
        expect(ui.setup && !ui.disabled && ui.mp === daily.password && !ui.bad, 'oversize sign-in UI state wrong: ' + JSON.stringify(ui));
        const s = await storageSummary();
        expect(!s.hasAccount && !s.hasSyncCache && !s.sessionHasUserKey, 'oversize sign-in wrote state');
        await shot('oversize-signin-light');
        return '1.5 MiB sign-in reply stopped in ' + elapsed + 'ms with "' + err + '"; no state; password kept';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-oversize-sync', 'Sync reply over 64 MiB is refused with clear note, saved vault survives and opens again', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      const before = await storageSummary();
      proxy.setConfig({ oversizePrefix: '/api/sync', oversizeBytes: 65 * 1024 * 1024 });
      try {
        const t0 = Date.now();
        await page.click('.foot [data-act=sync]');
        await waitBgState((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'problem' && !s.syncing, 25000);
        const elapsed = Date.now() - t0;
        await page.waitForSelector('.note', 10000);
        await waitUntil(async () => (await page.eval('document.querySelector(".note")?.textContent || ""')).length > 0, 5000, 100);
        const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',rows:document.querySelectorAll('.row').length,spin:!!document.querySelector('.foot .spin')})");
        expect(dom.note.includes('The server sent more data than expected, so notchkey stopped.'), 'oversize sync note wrong: ' + dom.note.slice(0, 220));
        expect(!/Can’t reach/.test(dom.note), 'oversize sync wrongly called offline');
        expect(dom.rows === 1 && !dom.spin, 'saved vault not intact after oversize sync: ' + JSON.stringify(dom));
        expect(elapsed < 20000, 'oversize sync took too long to stop: ' + elapsed + 'ms');
        const s = await storageSummary();
        expect(s.syncedAt === before.syncedAt && s.cacheCount === before.cacheCount, 'oversize sync changed saved cache');
        await shot('oversize-sync-note-light');
        proxy.reset();
        await lockNow();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(proxyAcct, 'after-oversize-sync');
        return '65 MiB sync reply stopped in ' + elapsed + 'ms; old cache intact; lock/unlock opened saved vault again';
      } finally {
        proxy.reset();
      }
    });

    await check('s2a-autolock-during-dripping-sync', 'Auto-lock fires on time while a dripping sync is still running; stays locked, cache unchanged, vault opens after', async () => {
      await ensureServerUp();
      await ensureSetup();
      proxy.reset();
      await connectAccount(proxyAcct, { serverUrl: proxy.url });
      const before = await storageSummary();
      await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;const s=await api.storage.session.get(null);await api.storage.session.set({lockAt:Date.now()+8000});return true;})()');
      proxy.setConfig({ dripSyncTotalMs: 30000, dripSyncIntervalMs: 2000 });
      try {
        const mark = proxy.mark();
        const t0 = Date.now();
        await page.click('.foot [data-act=sync]');
        await waitBgState((s) => s.screen === 'locked', 15000);
        const lockElapsed = Date.now() - t0;
        expect(lockElapsed >= 6500 && lockElapsed <= 12000, 'auto-lock did not fire on time during dripping sync: ' + lockElapsed + 'ms');
        const locked = await storageSummary();
        assertLockedStorage(locked, 'auto-lock during dripping sync');
        await waitUntil(() => proxy.requestsSince(mark).some((r) => r.path === '/api/sync' && r.status === 200), 35000, 150);
        await sleep(600);
        const st = await bgState();
        expect(st && st.screen === 'locked', 'dripping sync reopened vault after auto-lock');
        const after = await storageSummary();
        assertLockedStorage(after, 'after dripping sync finished');
        expect(after.syncedAt === before.syncedAt && after.cacheCount === before.cacheCount, 'late dripping sync changed saved cache');
        await freshPopup();
        await waitLocked();
        proxy.reset();
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await waitList(1, 30000);
        await verifyRowsAgainstServer(proxyAcct, 'after-autolock-drip');
        await shot('autolock-during-drip-locked-light');
        return 'auto-lock fired at ' + lockElapsed + 'ms while sync dripped; stayed locked after sync ended; cache intact; reopen/unlock ok';
      } finally {
        proxy.reset();
      }
    });

    if (BROWSER === 'chrome') {
      await check('s2a-big-vault-storage-full', 'Chrome vault over 10 MB saves with unlimitedStorage and opens cleanly', async () => {
        await ensureServerUp();
        await ensureSetup();
        proxy.reset();
        await connectAccount(proxyAcct, { serverUrl: proxy.url });
        const before = await storageSummary();
        proxy.setConfig({ bigSyncBytes: 12 * 1024 * 1024, bigSyncItemBytes: 10000 });
        try {
          await page.click('.foot [data-act=sync]');
          await waitBgState((s) => s.screen === 'unlocked' && !s.syncing, 30000);
          const s = await storageSummary();
          expect(!s.serverNote, '12 MiB vault failed with note: ' + JSON.stringify(s.serverNote));
          expect(s.syncedAt && s.syncedAt !== before.syncedAt, '12 MiB vault did not update syncedAt');
          await shot('big-vault-saved-light');
          await freshPopup();
          await waitList(1, 15000);
          proxy.reset();
          const bigSyncAt = s.syncedAt;
          await page.click('.foot [data-act=sync]');
          await waitUntil(async () => {
            const cur = await storageSummary();
            return cur.syncedAt && cur.syncedAt !== bigSyncAt;
          }, 15000, 150);
          await waitBgState((st) => st.screen === 'unlocked' && !st.serverNote && !st.syncing, 15000);
          const settled = await storageSummary();
          const settledBg = await bgState();
          const settledDomCount = await page.eval('document.querySelectorAll(".row").length');
          let listUpdated = false;
          try {
            await waitUntil(async () => {
              return (await page.eval('document.querySelectorAll(".row").length')) === proxyAcct.items.length;
            }, 10000, 150);
            listUpdated = true;
          } catch {}
          if (!listUpdated) {
            const finalDomCount = await page.eval('document.querySelectorAll(".row").length');
            const finalBg = await bgState();
            expect(false, `after recovery sync (syncedAt ${bigSyncAt} -> ${settled.syncedAt}, cacheCount=${settled.cacheCount}, bgItems=${settledBg?.items?.length}, domAtSettle=${settledDomCount}), list stayed at ${finalDomCount} rows after 10s (bgItems=${finalBg?.items?.length})`);
          }
          await verifyRowsAgainstServer(proxyAcct, 'after-big-vault-recovery');
          return `12 MiB vault saved cleanly with unlimitedStorage (bigCache=${s.cacheCount}); reopened and synced back to ${proxyAcct.items.length} row (syncedAt ${bigSyncAt} -> ${settled.syncedAt}, domAtSettle=${settledDomCount})`;
        } finally {
          proxy.reset();
        }
      });
    } else {
      untested('s2a-big-vault-storage-full', 'Vault too big for browser storage (10 MB in Chrome)', 'Specified for Chrome storage quota; Firefox storage quota differs and is covered in step2a2 real Vaultwarden >10 MB test');
    }

    untested('s2a-redirect-https-to-http', 'HTTPS to HTTP redirect refused', 'Throwaway server is plain HTTP on 127.0.0.1; no trusted HTTPS origin/certificate is available in the test environment; unit tests cover redirect scheme downgrade');

    // ================= S5: final locked state / disk scan =================
    await check('s5-final-locked-state', 'Final locked state keeps encrypted cache, clears session, no plaintext in storage', async () => {
      await ensureServerUp();
      await ensureSetup();
      await connectAccount(v1, { stay: '12h' });
      await lockNow();
      const s = await storageSummary();
      assertLockedStorage(s, 'final locked state');
      expect(s.hasAccount && s.hasSyncCache && s.cacheCount > 0, 'encrypted account/cache missing before profile scan');
      expect(s.encryptedRefreshTokenOk, 'final locked state encrypted refresh token missing');
      report.storage.beforeDiskScan = {
        localKeys: s.localKeys,
        cacheCount: s.cacheCount,
        encryptedRefreshTokenPresent: s.encryptedRefreshTokenPresent,
        encryptedRefreshTokenOk: s.encryptedRefreshTokenOk,
        legacyRefreshToken: s.legacyRefreshToken,
        localPlaintextHits: s.localPlaintextHits,
        sessionKeys: s.sessionKeys,
      };
      return 'locked; local keys=' + s.localKeys.join(',') + '; cacheCount=' + s.cacheCount + '; session keys=0; encrypted refresh token stored';
    });
  } catch (e) {
    report.fatal = sanitize(e && e.message ? e.message : String(e));
    log('FATAL: ' + report.fatal);
  } finally {
    try {
      await page?.drainWindowErrors?.();
      if (page) await page.close?.();
    } catch {}
    if (session) {
      try {
        await session.stop();
      } catch {}
      report.errors = (session.errors || []).map((e) => ({
        kind: e.kind || 'error',
        status: e.status,
        path: e.path,
        text: sanitize(e.text || '').slice(0, 300),
      }));
    }
    if (profileDir) {
      try {
        const disk = await scanProfile(profileDir, sentinels);
        report.diskScan = {
          filesScanned: disk.filesScanned,
          bytesScanned: disk.bytesScanned,
          hitCount: disk.hits.length,
          hits: disk.hits,
          masterPasswordHits: disk.hits.filter((h) => h.label.startsWith('masterPassword')).length,
          itemDataHits: disk.hits.filter((h) => h.label.startsWith('itemName') || h.label.startsWith('username') || h.label.startsWith('itemPassword') || h.label.startsWith('bulk')).length,
          totpSecretHits: disk.hits.filter((h) => h.label.startsWith('totpSecret')).length,
          refreshTokenHits: disk.hits.filter((h) => h.label.startsWith('refreshTokenPlaintext')).length,
          capturedRefreshTokensSearched: capturedTokens.size,
        };
        await check('s5-profile-disk-scan', 'Profile folder disk scan: zero master password, plaintext vault data or refresh tokens', async () => {
          expect(disk.hits.length === 0, 'plaintext found in profile: ' + disk.hits.slice(0, 8).map((h) => h.label + ' (' + h.encoding + ', ' + h.file + ')').join('; '));
          return 'scanned ' + disk.filesScanned + ' files, ' + disk.bytesScanned + ' bytes; 0 master-password hits, 0 plaintext item hits, 0 refresh-token hits (searched ' + capturedTokens.size + ' captured tokens)';
        });
      } catch (e) {
        await check('s5-profile-disk-scan', 'Profile folder disk scan: zero master password, plaintext vault data or refresh tokens', async () => {
          throw e;
        });
      }
      try {
        fs.rmSync(profileDir, { recursive: true, force: true });
      } catch {}
    } else {
      untested('s5-profile-disk-scan', 'Profile folder disk scan', 'browser profile was not created');
    }
    if (extCopy) {
      try {
        fs.rmSync(extCopy, { recursive: true, force: true });
      } catch {}
    }
    if (proxy) {
      try {
        await proxy.stop();
      } catch {}
      report.proxy = proxy.summary();
    }
    if (htmlServer) {
      try {
        await htmlServer.stop();
      } catch {}
    }
    if (targetPortProxy) {
      try {
        await targetPortProxy.stop();
      } catch {}
    }
    if (targetHostProxy) {
      try {
        await targetHostProxy.stop();
      } catch {}
    }
  }

  await check('errors-console-page', 'No uncaught page errors or unexpected console errors during flows', async () => {
    const errs = report.errors || [];
    const pageErrors = errs.filter((e) => e.kind === 'page');
    const httpErrors = errs.filter((e) => e.kind === 'http');
    const networkErrors = errs.filter((e) => e.kind === 'network');
    const consoleErrs = errs.filter((e) => e.kind === 'console' || e.kind === 'log');
    const expectedPattern = /Failed to load resource: the server responded with a status of (400|401|404|502)|net::ERR_CONNECTION_REFUSED|net::ERR_EMPTY_RESPONSE|NetworkError when attempting to fetch resource|Failed to fetch|Unexpected response from server|Server returned \d+|No answer\. Check the address/i;
    const unexpectedConsole = consoleErrs.filter((e) => !expectedPattern.test(e.text || ''));
    report.errorSummary = {
      total: errs.length,
      pageErrors: pageErrors.length,
      consoleErrors: consoleErrs.length,
      expectedConsoleNetworkNoise: consoleErrs.length - unexpectedConsole.length,
      unexpectedConsoleErrors: unexpectedConsole.length,
      networkFailures: networkErrors.length,
      httpErrors: httpErrors.length,
    };
    expect(pageErrors.length === 0, 'uncaught page errors: ' + pageErrors.slice(0, 3).map((e) => e.text).join(' | '));
    expect(unexpectedConsole.length === 0, 'unexpected console errors: ' + unexpectedConsole.slice(0, 3).map((e) => e.text).join(' | '));
    return JSON.stringify(report.errorSummary);
  });

  const counts = { pass: 0, fail: 0, untested: 0, total: report.checks.length };
  for (const c of report.checks) {
    if (c.status === 'PASS') counts.pass++;
    else if (c.status === 'FAIL') counts.fail++;
    else counts.untested++;
  }
  report.counts = counts;
  report.status = counts.fail > 0 ? 'FAIL' : 'PASS';
  if (report.fatal) report.status = 'FAIL';
  report.finishedAt = new Date().toISOString();
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  log('SUMMARY ' + JSON.stringify({ status: report.status, counts, errors: report.errorSummary || null, disk: report.diskScan || null }));
  if (report.status !== 'PASS') process.exitCode = 1;
}

await main();
