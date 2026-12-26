// Independent Step 1 browser QA (real Chromium / Firefox, real Vaultwarden 1.38.0).
// Public repository and artifacts: no real secrets, tokens, or local filesystem paths.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import { seedAll, waitForServer, generateTotp, assert } from './qa/seed.mjs';
import { FaultProxy, startHtmlLoginServer } from './qa/fault-proxy.mjs';
import { launchBrowserSession, CHROME_BIN, FIREFOX_BIN } from './qa/browser.mjs';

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
      actual: sanitize(actual).slice(0, 600),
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

// --- Build crypto bundle used only to seed made-up fixtures server-side ---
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

// Sentinel values checked in storage / profile disk. Labels never include secret values.
const sentinels = [];
function addSentinel(label, value) {
  if (typeof value === 'string' && value) sentinels.push({ label, value });
}
function buildSentinels(accounts) {
  const bulkKeys = new Set(['Bulk Login ', 'bulk.user.', 'Bulk-Secret-']);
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
      const first = acct.items[0];
      const lastNormal = acct.items[995];
      for (const [tag, it] of [['first', first], ['last', lastNormal]]) {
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

async function storageSummary(page) {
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
      return {
        localKeys:Object.keys(local).filter(k=>!ignored(k)).sort(),
        sessionKeys:Object.keys(session).filter(k=>!ignored(k)).sort(),
        hasAccount:!!local.account,
        hasSyncCache:!!local.syncCache,
        cacheCount:local.syncCache&&Array.isArray(local.syncCache.ciphers)?local.syncCache.ciphers.length:0,
        syncedAt:local.syncCache?local.syncCache.syncedAt:null,
        prefs:local.prefs||null,
        lockReason:local.lockReason||null,
        refreshTokenPresent:!!(local.account&&local.account.refreshToken),
        accountEmail:local.account?local.account.email:null,
        accountServer:local.account?local.account.serverUrl:null,
        accountHasAccessToken:!!(local.account&&Object.prototype.hasOwnProperty.call(local.account,'accessToken')),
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
  assertLockedStorage(summary, where);
}

async function alarmInfo(page) {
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

async function rows(page) {
  return await page.eval(
    `Array.from(document.querySelectorAll('.row')).map(r=>({id:r.getAttribute('data-item-id')||'',name:(r.querySelector('.nm')?.textContent||''),username:(r.querySelector('.us')?.textContent||'')}))`,
  );
}

function expectedRows(acct) {
  return acct.items.map((it, idx) => ({
    id: it.id,
    name: it.kind === 'broken' ? 'Could not decrypt item' : it.name,
    username: it.kind === 'broken' ? 'Integrity check failed. Item left untouched.' : it.username,
    broken: it.kind === 'broken',
  }));
}
function compareRows(actual, acct) {
  const exp = expectedRows(acct);
  expect(actual.length === exp.length, 'row count mismatch: DOM ' + actual.length + ' vs expected ' + exp.length);
  const byId = new Map(actual.map((r) => [r.id, r]));
  for (const e of exp) {
    const got = byId.get(e.id);
    expect(got, 'missing row for item id ending ' + e.id.slice(-6));
    expect(got.name === e.name, 'name mismatch for item ending ' + e.id.slice(-6) + ': got ' + JSON.stringify(got.name).slice(0, 120));
    expect(got.username === e.username, 'username mismatch for item ending ' + e.id.slice(-6) + ': got ' + JSON.stringify(got.username).slice(0, 120));
  }
  return exp.length + ' rows match seeded plaintext';
}

async function serverSyncIds(page) {
  const token = await page.eval(
    "(async()=>{const api=globalThis.browser??globalThis.chrome;const s=await api.storage.session.get('accessToken');return typeof s.accessToken==='string'?s.accessToken:null;})()",
  );
  expect(typeof token === 'string' && token.length > 0, 'no access token in session to compare with server');
  const res = await fetch(VW_URL + '/api/sync', {
    headers: { Authorization: 'Bearer ' + token, Accept: 'application/json' },
  });
  expect(res.ok, 'server /api/sync returned HTTP ' + res.status);
  const json = await res.json();
  const ids = (Array.isArray(json.ciphers) ? json.ciphers : [])
    .filter((c) => c && !c.deletedDate && c.id)
    .map((c) => c.id);
  return ids;
}

async function verifyRowsAgainstServer(page, acct, label) {
  const actual = await rows(page);
  const desc = compareRows(actual, acct);
  const serverIds = await serverSyncIds(page);
  expect(serverIds.length === acct.items.length, label + ': server holds ' + serverIds.length + ' non-deleted ciphers, expected ' + acct.items.length);
  const expIds = new Set(acct.items.map((i) => i.id));
  for (const id of serverIds) expect(expIds.has(id), label + ': server cipher id not seeded');
  for (const id of expIds) expect(serverIds.includes(id), label + ': seeded cipher id missing on server');
  const domIds = new Set(actual.map((r) => r.id));
  expect(domIds.size === serverIds.length, label + ': DOM ids count ' + domIds.size + ' vs server ' + serverIds.length);
  for (const id of serverIds) expect(domIds.has(id), label + ': server item missing from popup list');
  return desc + '; server non-deleted ciphers=' + serverIds.length + '; DOM ids match server';
}

async function fillSetup(page, { serverUrl, email, password, stay = '12h' }) {
  await page.waitForSelector('#sf');
  await page.fill('#srv', serverUrl);
  await page.fill('#em', email);
  await page.fill('#mp', password);
  if (stay) await page.selectByKeyboard('#stay', stay);
  await page.click('#sf button[type=submit]');
}

async function signOutToSetup(page) {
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
  let session = null;
  let page = null;
  let proxy = null;
  let htmlServer = null;

  const existingChecks = [];
  for (const target of ['chrome', 'firefox']) {
    await check('manifest-' + target, 'Shipped ' + target + ' MV3 manifest uses per-server optional permissions only', async () => checkShippedManifest(target));
  }

  try {
    proxy = await new FaultProxy({
      listenPort: PROXY_PORT,
      targetBase: VW_URL,
      knownMasterPasswords: [],
    }).start();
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
    const freshPopup = async () => {
      page = await session.openFreshPopup();
      await page.waitFor('#app');
      return page;
    };
    const waitList = async (minRows = 1, timeoutMs = 30000) => {
      await page.waitForSelector('#list', timeoutMs);
      await waitUntil(async () => (await page.eval('document.querySelectorAll(".row").length')) >= minRows, timeoutMs, 100);
    };
    const waitLocked = async () => {
      await page.waitForSelector('#uf');
    };
    const waitSetup = async () => {
      await page.waitForSelector('#sf');
    };

    await check('browser-extension-loaded', BROWSER + ' loads built MV3 extension and popup', async () => {
      await page.waitForSelector('#app');
      const href = await page.eval('location.protocol');
      expect(href === 'chrome-extension:' || href === 'moz-extension:', 'unexpected extension protocol');
      const len = await page.eval('(document.getElementById("app")?.innerHTML||"").length');
      expect(len > 20, 'popup did not render');
      return BROWSER + ' extension loaded, popup rendered (' + len + ' chars)';
    });

    // ================= S0: setup validation and negative cases =================
    await check('s0-initial-setup', 'Fresh setup screen: focus on server field, default 12h, light theme', async () => {
      await waitSetup();
      const s = await page.eval('({theme:document.documentElement.dataset.theme,stay:document.getElementById("stay")?.value,active:document.activeElement?.id,h1:document.querySelector("h1")?.textContent})');
      expect(s.active === 'srv', 'initial focus expected #srv, got ' + s.active);
      expect(s.stay === '12h', 'default stay expected 12h got ' + s.stay);
      expect(s.theme === 'light', 'expected light theme on fresh profile, got ' + s.theme);
      expect(/Connect your server/i.test(s.h1 || ''), 'setup heading missing');
      await shot('setup-light');
      return 'theme=' + s.theme + ', stay=' + s.stay + ', focus=#srv';
    });

    await check('s0-https-only', 'Rejects plain HTTP for non-local server before any network call', async () => {
      await page.fill('#srv', 'http://vault.example.test');
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Not-A-Real-Pass-1!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve');
      const err = await page.eval('document.getElementById("srve").textContent');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(/HTTPS/i.test(err), 'expected HTTPS error, got ' + err);
      expect(!mpBad, 'password field wrongly marked invalid');
      return 'server error: ' + err.slice(0, 120);
    });

    await check('s0-empty-server', 'Empty server address shows clear field error', async () => {
      await page.fill('#srv', '');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve');
      const err = await page.eval('document.getElementById("srve").textContent');
      expect(/address/i.test(err), 'unexpected empty URL error: ' + err);
      return 'server error: ' + err.slice(0, 120);
    });

    await check('s0-wrong-address', 'Unreachable address shows server/network error, not password error', async () => {
      await page.fill('#srv', 'http://127.0.0.1:18099');
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Not-A-Real-Pass-2!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve', 12000);
      const err = await page.eval('document.getElementById("srve").textContent');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(err.length > 3, 'missing server error text');
      expect(!mpBad, 'password field wrongly blamed for unreachable address');
      return 'server error: ' + err.slice(0, 140);
    });

    await check('s0-html-login-page', 'Login/HTML page returned instead of JSON shows clear network error, not wrong password', async () => {
      await page.fill('#srv', htmlServer.url);
      await page.fill('#em', 'qa.invalid@example.test');
      await page.fill('#mp', 'Not-A-Real-Pass-3!');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#srve', 12000);
      const err = await page.eval('document.getElementById("srve").textContent');
      const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
      expect(/Unexpected response|network|VPN/i.test(err), 'HTML login page not reported as network error: ' + err);
      expect(!mpBad, 'password field wrongly marked invalid for HTML response');
      return 'server error: ' + err.slice(0, 140);
    });

    await check('s0-server-down-setup', 'Server down at setup (real container stopped): clear network error, recovers after start', async () => {
      await stopServer();
      try {
        await page.fill('#srv', VW_URL);
        await page.fill('#em', accounts.main.email);
        await page.fill('#mp', accounts.main.password);
        await page.click('#sf button[type=submit]');
        await page.waitForSelector('#srve', 15000);
        const err = await page.eval('document.getElementById("srve").textContent');
        const mpBad = await page.eval('document.getElementById("mp").getAttribute("aria-invalid") === "true"');
        expect(err.length > 3, 'missing error while server down');
        expect(!mpBad, 'password field wrongly blamed while server down');
        expect(!/wrong|didn’t open|incorrect/i.test(err), 'server-down message wrongly blames password: ' + err);
        return 'while down: ' + err.slice(0, 140);
      } finally {
        await startServer();
      }
    });

    await check('s0-unsupported-2fa', 'Other two-step method (non-authenticator) gets clear not-supported-yet message', async () => {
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

    // ================= S1: main V2 + PBKDF2 + TOTP account =================
    const main = accounts.main;
    let mainLockAt = null;
    await check('s1-connect-v2-totp', 'Connect real Vaultwarden on custom port: V2 + PBKDF2 + authenticator code', async () => {
      await waitSetup();
      const tBefore = Date.now();
      await page.fill('#srv', VW_URL);
      await page.fill('#em', main.email);
      await page.fill('#mp', main.password);
      await page.selectByKeyboard('#stay', '4h');
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#tf', 20000);
      const activeAfterChallenge = await page.eval('document.activeElement?.id');
      expect(activeAfterChallenge === 'totp', 'expected focus on #totp, got ' + activeAfterChallenge);
      await shot('totp-light');
      // wrong code first
      await page.fill('#totp', '000000');
      await page.click('#tf button[type=submit]');
      await page.waitForSelector('#tpe', 12000);
      const wrongCode = await page.eval('document.getElementById("tpe").textContent');
      expect(/That code did not work/i.test(wrongCode), 'unexpected wrong-code message: ' + wrongCode);
      // correct current code
      const code = generateTotp(main.totpSecret, Date.now());
      await page.fill('#totp', code);
      await page.click('#tf button[type=submit]');
      await waitList(3, 30000);
      const tAfter = Date.now();
      const actualRows = await verifyRowsAgainstServer(page, main, 'main');
      const summary = await storageSummary(page);
      assertNoPlaintext(summary, 'after V2 connect');
      expect(summary.hasAccount && summary.hasSyncCache, 'account/cache missing in local storage');
      expect(summary.refreshTokenPresent, 'refresh token missing from local account');
      expect(summary.sessionHasUserKey && summary.sessionHasAccessToken, 'session key/token missing');
      expect(summary.sessionStay === '4h', 'session stay expected 4h got ' + summary.sessionStay);
      expect(typeof summary.sessionLockAt === 'number', 'lockAt missing');
      mainLockAt = summary.sessionLockAt;
      const expected = tBefore + 4 * 3600 * 1000;
      expect(mainLockAt >= expected - 1000 && mainLockAt <= Date.now() + 4 * 3600 * 1000 + 5000, 'lockAt not ~= unlock time + 4h');
      expect(Math.abs(mainLockAt - (tAfter + 4 * 3600 * 1000)) < 15000, 'lockAt offset from unlock completion > 15s');
      const alarm = await alarmInfo(page);
      if (alarm.supported && alarm.alarm && alarm.alarm.scheduledTime) {
        expect(Math.abs(alarm.alarm.scheduledTime - mainLockAt) < 10000, 'alarm scheduledTime differs from lockAt');
      }
      await shot('main-unlocked-light');
      return 'wrong code rejected: ' + wrongCode.slice(0, 80) + '; ' + actualRows + '; stay=4h, lockAt-now=' + Math.round((mainLockAt - Date.now()) / 1000) + 's';
    });

    await check('s1-sync-now', 'Sync now keeps list and shows Up to date status', async () => {
      await page.click('.foot [data-act=sync]');
      await waitUntil(async () => {
        const t = await page.eval('document.querySelector("[role=status]")?.textContent || ""');
        return /Up to date/i.test(t);
      }, 15000, 100);
      const r = await verifyRowsAgainstServer(page, main, 'main-sync');
      return r;
    });

    // ================= S2: server down later, offline, lock, timeout, restore =================
    await check('s2-server-down-later', 'Server down later: offline banner appears, cached list stays visible', async () => {
      await stopServer();
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 15000);
        const banner = await page.eval('document.querySelector(".note").textContent');
        expect(/Can’t reach/i.test(banner), 'offline banner missing: ' + banner);
        expect(/Your logins still work/i.test(banner), 'offline reassurance missing: ' + banner);
        const r = await rows(page);
        expect(r.length === 3, 'expected 3 cached rows offline, got ' + r.length);
        await shot('offline-list-light');
        return 'banner=' + banner.replace(/\s+/g, ' ').slice(0, 120) + '; rows=' + r.length;
      } catch (e) {
        try {
          await startServer();
        } catch {}
        throw e;
      }
    });

    await check('s2-manual-lock-offline-wrong-pw', 'Manual Lock shows clear reason; wrong password offline rejected locally', async () => {
      await page.click('.foot [data-act=lock]');
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/You locked the vault/i.test(reason), 'unexpected manual lock reason: ' + reason);
      const s1 = await storageSummary(page);
      assertLockedStorage(s1, 'manual lock');
      expect(s1.hasAccount && s1.hasSyncCache, 'encrypted account/cache should stay after lock');
      await shot('locked-manual-offline-light');
      await page.fill('#mp', 'Wrong-Master-Offline!');
      await page.click('#uf button[type=submit]');
      await page.waitForSelector('#mpe', 15000);
      const err = await page.eval('document.getElementById("mpe").textContent');
      expect(/didn’t open/i.test(err), 'wrong-password offline message unexpected: ' + err);
      const s2 = await storageSummary(page);
      assertLockedStorage(s2, 'wrong offline password');
      return 'reason=' + reason.slice(0, 80) + '; wrong pw=' + err.slice(0, 80);
    });

    await check('s2-offline-unlock-cached', 'Offline unlock with server down opens cached encrypted vault', async () => {
      await page.fill('#mp', main.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 20000);
      await page.waitForSelector('.note', 10000);
      const r = await verifyRowsAgainstServer(page, main, 'main-offline');
      const summary = await storageSummary(page);
      assertNoPlaintext(summary, 'offline unlock');
      expect(summary.sessionHasUserKey, 'session key missing after offline unlock');
      await shot('offline-unlocked-light');
      return 'cached rows shown offline: ' + r;
    });

    await check('s2-timeout-sleep-4h', 'Timeout after sleep/clock jump past 4h deadline locks with 4 hours reason', async () => {
      await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;await api.storage.session.set({lockAt:Date.now()-60000});})()');
      await freshPopup();
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/Your 4 hours ran out/i.test(reason), 'expected 4 hours timeout reason, got: ' + reason);
      const summary = await storageSummary(page);
      assertLockedStorage(summary, 'timeout 4h');
      expect(summary.lockReason && summary.lockReason.kind === 'timeout', 'lockReason not timeout');
      expect(summary.lockReason.duration === '4h', 'lockReason duration not 4h');
      await shot('locked-timeout-4h-light');
      return 'reason=' + reason.slice(0, 100);
    });

    await check('s2-server-back-online', 'Server restart: unlock reconnects and clears offline banner', async () => {
      await startServer();
      await page.fill('#mp', main.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 25000);
      await waitUntil(async () => !(await page.eval('Boolean(document.querySelector(".note"))')), 12000, 150);
      const r = await verifyRowsAgainstServer(page, main, 'main-reconnected');
      const summary = await storageSummary(page);
      expect(summary.sessionHasAccessToken, 'access token missing after online reconnect');
      assertNoPlaintext(summary, 'server back online');
      return r;
    });

    // ================= S2b durations / settings / timeout 7d =================
    await check('s2b-settings-change-duration', 'Settings changes Stay unlocked for 7d/browser/12h with exact lockAt and alarms', async () => {
      await page.click('[data-act=settings]');
      await page.waitForSelector('#theme');
      await shot('settings-light');
      const before = Date.now();
      await page.selectByKeyboard('#stay', '7d');
      const s7 = await waitUntil(async () => {
        const s = await storageSummary(page);
        return s.prefs && s.prefs.stayDuration === '7d' && s.sessionStay === '7d' && typeof s.sessionLockAt === 'number' ? s : null;
      }, 5000, 80);
      expect(Math.abs(s7.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 12000, '7d lockAt not ~= now+7d');
      const alarm7 = await alarmInfo(page);
      if (alarm7.supported && alarm7.alarm && alarm7.alarm.scheduledTime) {
        expect(Math.abs(alarm7.alarm.scheduledTime - s7.sessionLockAt) < 10000, '7d alarm scheduledTime not matching lockAt');
      }
      await page.selectByKeyboard('#stay', 'browser');
      const sBrowser = await waitUntil(async () => {
        const s = await storageSummary(page);
        return s.prefs && s.prefs.stayDuration === 'browser' && s.sessionStay === 'browser' && s.sessionLockAt === null ? s : null;
      }, 5000, 80);
      const alarmBrowser = await alarmInfo(page);
      if (alarmBrowser.supported) expect(!alarmBrowser.alarm, 'browser duration should clear auto-lock alarm');
      const footer = await page.eval('document.querySelector(".foot")?.textContent || ""');
      expect(/browser closes/i.test(footer), 'footer missing browser-closes label: ' + footer);
      await page.selectByKeyboard('#stay', '12h');
      const s12 = await waitUntil(async () => {
        const s = await storageSummary(page);
        return s.prefs && s.prefs.stayDuration === '12h' && s.sessionStay === '12h' && typeof s.sessionLockAt === 'number' ? s : null;
      }, 5000, 80);
      expect(Math.abs(s12.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 12000, '12h lockAt not ~= now+12h');
      const alarm12 = await alarmInfo(page);
      if (alarm12.supported && alarm12.alarm && alarm12.alarm.scheduledTime) {
        expect(Math.abs(alarm12.alarm.scheduledTime - s12.sessionLockAt) < 10000, '12h alarm scheduledTime not matching lockAt');
      }
      await shot('settings-12h-light');
      await page.click('[data-act=back]');
      await waitList(3, 10000);
      return '7d lockAt-now=' + Math.round((s7.sessionLockAt - before) / 1000) + 's; browser lockAt=null; 12h lockAt-now=' + Math.round((s12.sessionLockAt - Date.now()) / 1000) + 's';
    });

    await check('s2b-timeout-changed-7d', 'Timeout after changed duration reports 7 days reason', async () => {
      await page.eval('(async()=>{const api=globalThis.browser??globalThis.chrome;await api.storage.session.set({lockAt:Date.now()-60000,stayDuration:"7d"});})()');
      await freshPopup();
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/Your 7 days ran out/i.test(reason), 'expected 7 days timeout reason, got: ' + reason);
      const summary = await storageSummary(page);
      assertLockedStorage(summary, 'timeout 7d');
      expect(summary.lockReason && summary.lockReason.kind === 'timeout' && summary.lockReason.duration === '7d', 'stored timeout duration not 7d');
      await shot('locked-timeout-7d-light');
      return reason.slice(0, 110);
    });

    await check('s2b-unlock-stay-exact', 'Unlock with chosen 12h duration sets lockAt exactly and persists preference', async () => {
      await page.selectByKeyboard('#stay', '12h');
      const t0 = Date.now();
      await page.fill('#mp', main.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 20000);
      const summary = await storageSummary(page);
      expect(summary.sessionStay === '12h' && summary.prefs.stayDuration === '12h', '12h stay not persisted');
      expect(Math.abs(summary.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 15000, 'unlock lockAt not ~= now+12h');
      assertNoPlaintext(summary, 'unlock 12h');
      return 'lockAt-now=' + Math.round((summary.sessionLockAt - Date.now()) / 1000) + 's, elapsed=' + (Date.now() - t0) + 'ms';
    });

    // ================= S2c browser restart =================
    await check('s2c-browser-restart', 'Browser restart locks vault with restart reason; session cleared, account cache kept', async () => {
      try {
        await page?.drainWindowErrors?.();
      } catch {}
      await session.restart();
      page = BROWSER === 'chrome' ? await session.openPopup() : session.popup;
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/browser restarted/i.test(reason), 'expected browser restart reason, got: ' + reason);
      const summary = await storageSummary(page);
      assertLockedStorage(summary, 'browser restart');
      expect(summary.hasAccount && summary.hasSyncCache, 'encrypted account/cache lost on restart');
      await shot('locked-restart-light');
      // Unlock after restart with prefs duration 12h
      await page.fill('#mp', main.password);
      await page.click('#uf button[type=submit]');
      await waitList(3, 20000);
      const after = await storageSummary(page);
      expect(after.sessionStay === '12h', 'restart unlock stay expected 12h got ' + after.sessionStay);
      expect(Math.abs(after.sessionLockAt - (Date.now() + 12 * 3600 * 1000)) < 15000, 'restart unlock lockAt not ~12h');
      await verifyRowsAgainstServer(page, main, 'main-after-restart');
      return 'reason=' + reason.slice(0, 80) + '; unlocked after restart with 12h';
    });

    // ================= S2d background stop/wake cycles =================
    await check('s2d-background-stop-wake-cycles', 'Background stopped and woken 10 times in a row: stays unlocked, never asks password early', async () => {
      await waitList(3, 10000);
      const startSummary = await storageSummary(page);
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
          const stopped = await session.stopServiceWorker();
          expect(stopped, 'cycle ' + (i + 1) + ': Firefox idle wait failed');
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
        await waitList(3, 15000);
        const s = await storageSummary(page);
        expect(s.sessionHasUserKey, 'cycle ' + (i + 1) + ': user key lost');
        expect(s.sessionLockAt === lockAt0, 'cycle ' + (i + 1) + ': lockAt changed during background restart');
        if (BROWSER === 'firefox') {
          const sBoot = await waitUntil(async () => {
            const cur = await storageSummary(page);
            return cur.bgBoot > bootPrev ? cur : null;
          }, 3000, 100).catch(() => s);
          expect(sBoot.bgBoot > bootPrev, 'cycle ' + (i + 1) + ': Firefox event page did not restart (boot ' + bootPrev + ' -> ' + sBoot.bgBoot + ')');
          bootPrev = sBoot.bgBoot;
        }
      }
      return cycles + ' cycles stayed unlocked; lockAt unchanged; Firefox bg boots=' + (BROWSER === 'firefox' ? bootPrev : 'n/a');
    });

    // ================= S2e 1,000 items + special cases =================
    const bulk = accounts.bulk;
    await check('s2e-bulk-1000-items', '1,000 items: long name, emoji, RTL, one broken item; list matches server', async () => {
      await signOutToSetup(page);
      const so = await storageSummary(page);
      assertSignedOutStorage(so, 'sign out main');
      const t0 = Date.now();
      await page.fill('#srv', VW_URL);
      await page.fill('#em', bulk.email);
      await page.fill('#mp', bulk.password);
      await page.click('#sf button[type=submit]');
      await waitList(1000, 45000);
      const elapsed = Date.now() - t0;
      report.timings.bulkUnlockAndRenderMs = elapsed;
      const count = await page.eval('document.querySelectorAll(".row").length');
      expect(count === 1000, 'expected 1000 rows, got ' + count);
      const header = await page.eval('document.querySelector(".plate .top .soft")?.textContent || ""');
      expect(/1,000 items/.test(header), 'header count missing/incorrect: ' + header);
      const desc = await verifyRowsAgainstServer(page, bulk, 'bulk');
      const brokenSelector = '.row[data-item-id="' + bulk.items.find((i) => i.kind === 'broken').id + '"]';
      const brokenRow = await page.eval(
        '(function(){var el=document.querySelector(' + JSON.stringify(brokenSelector) + '); if(!el) return null; return {name:el.querySelector(".nm")?.textContent||"",username:el.querySelector(".us")?.textContent||""};})()',
      );
      expect(brokenRow && brokenRow.name === 'Could not decrypt item', 'broken item row missing/mislabeled');
      expect(/Integrity check failed/.test(brokenRow.username), 'broken item integrity message missing');
      const summary = await storageSummary(page);
      assertNoPlaintext(summary, 'bulk unlocked');
      expect(summary.sessionStay === '12h', 'bulk stay expected 12h');
      await shot('bulk-top-light');
      return 'rows=1000 in ' + elapsed + 'ms; ' + desc + '; broken row isolated';
    });

    await check('s2e-bulk-layout-special', 'Bulk long/emoji/RTL names readable, no horizontal overflow; special rows present', async () => {
      const longItem = bulk.items.find((i) => i.kind === 'long');
      const emojiItem = bulk.items.find((i) => i.kind === 'emoji');
      const rtlItem = bulk.items.find((i) => i.kind === 'rtl');
      const brokenItem = bulk.items.find((i) => i.kind === 'broken');
      const layout = await page.eval(
        '(function(){var ids=' +
          JSON.stringify([longItem.id, emojiItem.id, rtlItem.id, brokenItem.id]) +
          ';var out={scrollWidth:document.documentElement.scrollWidth,innerWidth:window.innerWidth,rows:[]};for(var i=0;i<ids.length;i++){var el=document.querySelector(".row[data-item-id=\""+ids[i]+"\"]");if(!el){out.rows.push({missing:true});continue;}var nm=el.querySelector(".nm");var us=el.querySelector(".us");var cs=getComputedStyle(nm);var r=el.getBoundingClientRect();out.rows.push({id:ids[i],name:nm.textContent,username:us.textContent,right:Math.round(r.right),width:Math.round(r.width),clientWidth:nm.clientWidth,scrollWidth:nm.scrollWidth,overflow:cs.overflow,textOverflow:cs.textOverflow});}return out;})()',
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
      return 'scrollWidth=' + layout.scrollWidth + '/' + layout.innerWidth + '; long truncated=' + lr.scrollWidth + '>' + lr.clientWidth + '; emoji/RTL exact; broken isolated; sync keeps 1000';
    });

    // ================= S3: proxy fault tests + races =================
    const proxyAcct = accounts.v1pbkdf2;
    await check('s3-proxy-real-server', 'Connect through local fault proxy to real Vaultwarden; list matches server', async () => {
      await signOutToSetup(page);
      const so = await storageSummary(page);
      assertSignedOutStorage(so, 'sign out bulk');
      await page.fill('#srv', proxy.url);
      await page.fill('#em', proxyAcct.email);
      await page.fill('#mp', proxyAcct.password);
      await page.click('#sf button[type=submit]');
      await waitList(1, 20000);
      const desc = await verifyRowsAgainstServer(page, proxyAcct, 'proxy-account');
      const summary = await storageSummary(page);
      assertNoPlaintext(summary, 'proxy connect');
      expect(summary.accountServer === proxy.url, 'account server URL mismatch: ' + summary.accountServer);
      return desc + '; serverUrl=' + summary.accountServer;
    });

    await check('s3-html-on-sync', 'Login page returned instead of sync data shows offline state, not crash', async () => {
      proxy.setConfig({ htmlOnPrefix: '/api/sync' });
      try {
        await page.click('.foot [data-act=sync]');
        await page.waitForSelector('.note', 12000);
        const banner = await page.eval('document.querySelector(".note").textContent');
        expect(/Can’t reach/i.test(banner), 'expected offline banner after HTML sync, got: ' + banner.slice(0, 120));
        const r = await rows(page);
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
      const before = await storageSummary(page);
      const syncedAt0 = before.syncedAt;
      proxy.setConfig({ delaySyncMs: 1500 });
      try {
        await page.click('.foot [data-act=sync]');
        await sleep(180);
        await page.click('.foot [data-act=lock]');
        await waitLocked();
        await sleep(1800);
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason), 'manual lock reason missing: ' + reason);
        const s = await storageSummary(page);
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
      await page.fill('#mp', proxyAcct.password);
      await page.click('#uf button[type=submit]');
      await waitList(1, 15000);
      proxy.setConfig({ delaySyncMs: 1500 });
      try {
        await page.click('.foot [data-act=sync]');
        await sleep(180);
        await page.click('.foot [data-act=settings]');
        await page.waitForSelector('[data-act=signOut]');
        await page.click('[data-act=signOut]');
        await waitSetup();
        await sleep(1900);
        const s = await storageSummary(page);
        assertSignedOutStorage(s, 'signOut during sync');
        await freshPopup();
        await waitSetup();
        const s2 = await storageSummary(page);
        assertSignedOutStorage(s2, 'after reopen post signOut-during-sync');
      } finally {
        proxy.reset();
      }
      return 'signOut during sync left setup with no account/cache after completion';
    });

    await check('s3-session-ended-reason', 'Server ends session: locks with server-ended reason, refresh token removed', async () => {
      await page.fill('#srv', proxy.url);
      await page.fill('#em', proxyAcct.email);
      await page.fill('#mp', proxyAcct.password);
      await page.click('#sf button[type=submit]');
      await waitList(1, 15000);
      proxy.setConfig({ failSync401: true, failToken401: true });
      try {
        await page.click('.foot [data-act=sync]');
        await waitLocked();
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/Your server ended the session/i.test(reason), 'expected session-ended reason, got: ' + reason);
        const s = await storageSummary(page);
        assertLockedStorage(s, 'session ended');
        expect(!s.refreshTokenPresent, 'refreshToken should be removed after session ended');
        await shot('locked-session-ended-light');
      } finally {
        proxy.reset();
      }
      return 'reason=' + reason.slice(0, 100) + '; refreshToken removed';
    });

    await check('s3-race-signout-during-unlock', 'Sign out while unlock is running: setup stays, nothing left in storage', async () => {
      proxy.setConfig({ delayTokenMs: 1500 });
      try {
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await sleep(200);
        const busy = await page.eval('document.querySelector("#uf button[type=submit]")?.disabled === true');
        expect(busy, 'unlock did not enter busy state');
        await page.click('[data-act=switchAccount]');
        await waitSetup();
        await sleep(1900);
        const s = await storageSummary(page);
        assertSignedOutStorage(s, 'signOut during unlock');
        await freshPopup();
        await waitSetup();
        const s2 = await storageSummary(page);
        assertSignedOutStorage(s2, 'after reopen post signOut-during-unlock');
      } finally {
        proxy.reset();
      }
      return 'signOut during unlock left setup; storage empty';
    });

    await check('s3-race-lock-during-unlock', 'Lock while unlock is running: stays locked, no session/account resurrection', async () => {
      // Connect, force session ended to require reauth on next unlock
      await page.fill('#srv', proxy.url);
      await page.fill('#em', proxyAcct.email);
      await page.fill('#mp', proxyAcct.password);
      await page.click('#sf button[type=submit]');
      await waitList(1, 15000);
      proxy.setConfig({ failSync401: true, failToken401: true });
      await page.click('.foot [data-act=sync]');
      await waitLocked();
      proxy.reset();
      proxy.setConfig({ delayTokenMs: 1500 });
      try {
        const before = await storageSummary(page);
        expect(!before.refreshTokenPresent, 'precondition: refreshToken should be stripped');
        await page.fill('#mp', proxyAcct.password);
        await page.click('#uf button[type=submit]');
        await sleep(200);
        const lockedNow = await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const r=await api.runtime.sendMessage({type:'lock'});return !!r&&r.ok===true;})()");
        expect(lockedNow, 'runtime lock request failed');
        await waitLocked();
        await sleep(1900);
        const reason = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason), 'expected manual lock reason after race, got: ' + reason);
        const s = await storageSummary(page);
        assertLockedStorage(s, 'lock during unlock');
        expect(s.hasAccount, 'account unexpectedly gone after lock-during-unlock');
        expect(!s.refreshTokenPresent, 'aborted unlock wrote refreshToken back');
        await freshPopup();
        await waitLocked();
        const reason2 = await page.eval('document.getElementById("lock-reason").textContent');
        expect(/You locked the vault/i.test(reason2), 'lock reason changed after reopen');
      } finally {
        proxy.reset();
      }
      return 'lock during unlock stayed locked; no session/refresh token written';
    });

    // ================= S4: keyboard-only light and dark =================
    const totp2 = accounts.totp2;
    const v1 = accounts.v1;
    await check('s4-keyboard-light-setup-2fa-unlock', 'Keyboard-only light flow: setup, 2FA, unlock, sync/settings, lock, wrong password, unlock', async () => {
      await signOutToSetup(page);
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
      const desc = await verifyRowsAgainstServer(page, totp2, 'totp2');
      a = await page.active();
      expect(a.act === 'lock', 'unlocked focus expected lock action, got ' + JSON.stringify(a));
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
        const s = await storageSummary(page);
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
      expect(a.act === 'lock', 'Escape back should focus lock, got ' + JSON.stringify(a));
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
      await waitList(1, 20000);
      const s = await storageSummary(page);
      expect(s.sessionStay === '4h', 'keyboard unlock stay expected 4h got ' + s.sessionStay);
      assertNoPlaintext(s, 'keyboard unlock');
      return 'keyboard-only flow complete; ' + desc + '; focus ring visible on #theme (' + focusStyle.outline + ')';
    });

    await check('s4-keyboard-theme-dark-signout', 'Keyboard-only theme switch to dark and sign out', async () => {
      let a = await page.active();
      expect(a.act === 'lock', 'expected lock focused before opening settings');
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
        const s = await storageSummary(page);
        const theme = await page.eval('document.documentElement.dataset.theme');
        return theme === 'dark' && s.prefs && s.prefs.theme === 'dark';
      }, 5000, 100);
      const colors = await page.eval('(function(){var b=getComputedStyle(document.body);var s=getComputedStyle(document.querySelector(".plate")||document.body);return {bodyBg:b.backgroundColor,plateBg:s.backgroundColor,color:getComputedStyle(document.querySelector("h1")||document.body).color};})()');
      await shot('keyboard-settings-dark');
      await page.press('Escape');
      await waitList(1, 10000);
      await shot('keyboard-unlocked-dark');
      // Re-open settings and sign out by keyboard
      let activeNow = await page.active();
      expect(activeNow.act === 'lock', 'expected lock focused after Escape');
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Enter');
      await page.waitForSelector('[data-act=signOut]');
      await page.press('Tab');
      await page.press('Tab');
      await page.press('Tab');
      activeNow = await page.active();
      expect(activeNow.act === 'signOut', 'expected Sign out focus, got ' + JSON.stringify(activeNow));
      await page.press('Enter');
      await waitSetup();
      await freshPopup();
      await waitSetup();
      const theme = await page.eval('document.documentElement.dataset.theme');
      expect(theme === 'dark', 'dark theme did not persist to setup, got ' + theme);
      const s = await storageSummary(page);
      assertSignedOutStorage(s, 'keyboard sign out');
      return 'theme=dark persisted; signout cleared storage; colors=' + JSON.stringify(colors);
    });

    await check('s4-keyboard-dark-full-flow', 'Keyboard-only dark flow: setup, unlock V1/Argon2, 7d duration, sync, lock, unlock', async () => {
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
      const desc = await verifyRowsAgainstServer(page, v1, 'v1');
      const summary = await storageSummary(page);
      expect(summary.sessionStay === '7d' && summary.prefs.stayDuration === '7d', 'dark flow 7d stay not applied');
      expect(Math.abs(summary.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 15000, '7d lockAt not exact');
      expect(summary.sessionHasUserKey, 'dark flow user key missing');
      assertNoPlaintext(summary, 'dark flow unlocked');
      await shot('unlocked-dark');
      // sync via Tab from lock button
      a = await page.active();
      expect(a.act === 'lock', 'dark unlocked expected lock focus, got ' + JSON.stringify(a));
      await page.press('Tab');
      a = await page.active();
      expect(/sync/i.test(a.label || ''), 'dark expected sync focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await sleep(400);
      await waitList(2, 10000);
      for (let t = 0; t < 6; t++) {
        a = await page.active();
        if (/settings/i.test(a.label || '')) break;
        await page.press('Tab');
      }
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
      expect(a.act === 'lock', 'dark escape expected lock focus, got ' + JSON.stringify(a));
      await page.press('Enter');
      await waitLocked();
      const reason = await page.eval('document.getElementById("lock-reason").textContent');
      expect(/You locked the vault/i.test(reason), 'dark manual lock reason unexpected: ' + reason);
      await shot('locked-dark');
      await page.type(v1.password);
      await page.press('Enter');
      await waitList(2, 25000);
      const after = await storageSummary(page);
      expect(after.sessionStay === '7d', 'dark re-unlock stay expected 7d got ' + after.sessionStay);
      expect(Math.abs(after.sessionLockAt - (Date.now() + 7 * 24 * 3600 * 1000)) < 15000, 'dark re-unlock 7d lockAt not exact');
      return 'dark keyboard flow complete; ' + desc + '; stay=7d exact';
    });

    // Final state: locked with cached encrypted vault on disk for profile scan
    await check('s5-final-locked-state', 'Final locked state keeps encrypted cache, clears session, no plaintext in storage', async () => {
      const a = await page.active();
      expect(a.act === 'lock', 'expected lock focus before final lock');
      await page.press('Enter');
      await waitLocked();
      const s = await storageSummary(page);
      assertLockedStorage(s, 'final locked state');
      expect(s.hasAccount && s.hasSyncCache && s.cacheCount > 0, 'encrypted account/cache missing before profile scan');
      report.storage.beforeDiskScan = {
        localKeys: s.localKeys,
        cacheCount: s.cacheCount,
        refreshTokenPresent: s.refreshTokenPresent,
        localPlaintextHits: s.localPlaintextHits,
        sessionKeys: s.sessionKeys,
      };
      return 'locked; local keys=' + s.localKeys.join(',') + '; cacheCount=' + s.cacheCount + '; session keys=0';
    });
  } catch (e) {
    report.fatal = sanitize(e && e.stack ? e.message : String(e));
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
          itemDataHits: disk.hits.filter((h) => !h.label.startsWith('masterPassword') && !h.label.startsWith('totpSecret')).length,
          totpSecretHits: disk.hits.filter((h) => h.label.startsWith('totpSecret')).length,
        };
        await check('s5-profile-disk-scan', 'Profile folder disk scan: zero master password or plaintext vault item data', async () => {
          expect(disk.hits.length === 0, 'plaintext found in profile: ' + disk.hits.slice(0, 8).map((h) => h.label + ' (' + h.encoding + ', ' + h.file + ')').join('; '));
          return 'scanned ' + disk.filesScanned + ' files, ' + disk.bytesScanned + ' bytes; 0 master-password hits, 0 plaintext item hits';
        });
      } catch (e) {
        await check('s5-profile-disk-scan', 'Profile folder disk scan: zero master password or plaintext vault item data', async () => {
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

  // Error accounting check
  await check('errors-console-page', 'No uncaught page errors or unexpected console errors during flows', async () => {
    const errs = report.errors || [];
    const pageErrors = errs.filter((e) => e.kind === 'page');
    const httpErrors = errs.filter((e) => e.kind === 'http');
    const networkErrors = errs.filter((e) => e.kind === 'network');
    const consoleErrs = errs.filter((e) => e.kind === 'console' || e.kind === 'log');
    const expectedPattern = /Failed to load resource: the server responded with a status of (400|401|404|502)|net::ERR_CONNECTION_REFUSED|net::ERR_EMPTY_RESPONSE|NetworkError when attempting to fetch resource|Failed to fetch|Unexpected response from server|Server returned \d+/i;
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
