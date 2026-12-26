// Independent Step 1 browser QA (real Chromium / Firefox, real Vaultwarden 1.38.0).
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
const SCREENSHOT_DIR = path.resolve(argVal('--screenshots', path.join(ROOT, 'qa-evidence', 'screenshots', BROWSER)));
const REPORT_PATH = path.resolve(argVal('--report', path.join(ROOT, 'qa-evidence', 'report-' + BROWSER + '.json')));
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const CONTAINER = process.env.QA_CONTAINER_NAME || '';
const PROXY_PORT = Number(process.env.QA_PROXY_PORT || 18081);
const HTML_PORT = Number(process.env.QA_HTML_PORT || 18082);

const report = {
  browser: BROWSER,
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
async function check(id, title, fn) {
  try {
    const res = await fn();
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
    const msg = sanitize(e && e.message ? e.message : String(e));
    report.checks.push({
      id,
      title,
      status: 'FAIL',
      expected: title,
      actual: msg,
      evidence: [],
    });
    log('[FAIL] ' + id + ' - ' + title + ' :: ' + msg);
  }
}
function untested(id, title, reason) {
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
  m.host_permissions = ['http://127.0.0.1/*'];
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
  expect(JSON.stringify(m.permissions.slice().sort()) === JSON.stringify(['alarms', 'storage']), target + ' permissions unexpected: ' + JSON.stringify(m.permissions));
  if (target === 'chrome') expect(m.background && m.background.service_worker === 'background.js', 'chrome service_worker missing');
  else expect(m.background && Array.isArray(m.background.scripts) && m.background.scripts.includes('background.js'), 'firefox background scripts missing');
  return target + ': MV3, optional per-server permissions only, permissions=' + m.permissions.join(',');
}

async function stopServer() {
  if (!CONTAINER) throw new Error('QA_CONTAINER_NAME is not set; cannot stop real Vaultwarden container');
  const run = (cmd, a) => {
    try {
      execFileSync(cmd, a, { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  };
  const ok = run('docker', ['stop', CONTAINER]) || run('sudo', ['-n', 'docker', 'stop', CONTAINER]);
  expect(ok, 'docker stop failed for Vaultwarden container');
  await waitUntil(async () => {
    try {
      const res = await fetch(VW_URL + '/alive');
      return !res.ok;
    } catch {
      return true;
    }
  }, 15000, 200).catch(() => {});
  let stillUp = false;
  try {
    const res = await fetch(VW_URL + '/alive');
    stillUp = res.ok;
  } catch {}
  expect(!stillUp, 'Vaultwarden still answers after stop');
}
async function startServer() {
  if (!CONTAINER) throw new Error('QA_CONTAINER_NAME is not set; cannot start real Vaultwarden container');
  const run = (cmd, a) => {
    try {
      execFileSync(cmd, a, { stdio: 'ignore' });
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
    const res = await fetch(VW_URL + '/alive');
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
  const res = await fetch(VW_URL + '/api/sync', {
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
      return 'error: ' + err.slice(0, 140);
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
        await page.waitForSelector('#mpe', 15000);
        const err = await page.eval('document.getElementById("mpe").textContent');
        expect(/offline/i.test(err), 'wrong-password offline message should explain offline check: ' + err);
        expect(/changed it elsewhere|connection|didn’t open/i.test(err), 'wrong-password offline message unclear: ' + err);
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
        await page.waitForSelector('#mpe', 15000);
        offlineErr = await page.eval('document.getElementById("mpe").textContent');
        expect(/offline/i.test(offlineErr), 'offline changed-password error does not mention offline: ' + offlineErr);
        expect(/changed it elsewhere|connection/i.test(offlineErr), 'offline changed-password error does not explain why: ' + offlineErr);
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
  report.status = counts.fail > 0 || counts.untested > 0 ? 'FAIL' : 'PASS';
  if (report.fatal) report.status = 'FAIL';
  report.finishedAt = new Date().toISOString();
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  log('SUMMARY ' + JSON.stringify({ status: report.status, counts, errors: report.errorSummary || null, disk: report.diskScan || null }));
  if (report.status !== 'PASS') process.exitCode = 1;
}

await main();
