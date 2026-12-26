// Independent Step 2a slow-limit browser QA: 4-minute total sync ceiling.
// Uses only made-up accounts on real Vaultwarden 1.38.0. No secrets are logged.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import { seedAll, waitForServer } from './qa/seed.mjs';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { launchBrowserSession } from './qa/browser.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const args = process.argv.slice(2);
const argVal = (flag, def = null) => {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
};
const BROWSER = argVal('--browser', 'chrome');
const SCREENSHOT_DIR = path.resolve(argVal('--screenshots', path.join(ROOT, 'qa-evidence', 'screenshots', BROWSER)));
const REPORT_PATH = path.resolve(argVal('--report', path.join(ROOT, 'qa-evidence', 'report-' + BROWSER + '.json')));
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const PROXY_PORT = Number(process.env.QA_PROXY_PORT || 18081);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { browser: BROWSER, buildCommit: process.env.GITHUB_SHA || '', vaultwarden: '1.38.0', slow: true, checks: [], screenshots: [], fatal: null };
function expect(cond, msg) { if (!cond) throw new Error(msg); }
function log(line) { console.log(String(line).replace(/\/home\/[^\s"']+/g, '<path>').slice(0, 500)); }
async function waitUntil(fn, timeoutMs, intervalMs = 100) {
  const start = Date.now();
  let lastErr = null;
  while (Date.now() - start < timeoutMs) {
    try { const v = await fn(); if (v) return v; } catch (e) { lastErr = e; }
    await sleep(intervalMs);
  }
  throw new Error('Timed out waiting' + (lastErr ? ': ' + lastErr.message : ''));
}
async function check(id, title, fn) {
  try {
    const actual = await fn();
    report.checks.push({ id, title, status: 'PASS', actual: String(actual).slice(0, 700) });
    log('[PASS] ' + id + ' - ' + title + ' :: ' + actual);
  } catch (e) {
    const msg = String(e && e.message ? e.message : e).slice(0, 700);
    report.checks.push({ id, title, status: 'FAIL', actual: msg });
    log('[FAIL] ' + id + ' - ' + title + ' :: ' + msg);
  }
}

const outDir = path.join(ROOT, 'out');
fs.mkdirSync(outDir, { recursive: true });
const bundlePath = path.join(outDir, 'qa-crypto-slow-' + BROWSER + '.mjs');
await esbuild.build({
  stdin: {
    contents: "export * from './src/crypto/bytes.ts'; export * from './src/crypto/kdf.ts'; export * from './src/crypto/enc-v1.ts'; export * from './src/crypto/cose.ts'; export * from './src/crypto/vault.ts'; export * from './src/api/client.ts';",
    resolveDir: ROOT, loader: 'ts',
  },
  bundle: true, format: 'esm', platform: 'node', target: 'node20', packages: 'external', outfile: bundlePath,
});
const app = await import(pathToFileURL(bundlePath).href);

function makeExtCopy() {
  const src = path.join(ROOT, 'dist', BROWSER);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-slow-' + BROWSER + '-'));
  fs.cpSync(src, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (BROWSER === 'firefox') {
    const bgPath = path.join(tmp, 'background.js');
    fs.appendFileSync(bgPath, "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n");
  }
  return tmp;
}

let extCopy = null;
let profileDir = null;
let proxy = null;
let session = null;
try {
  proxy = await new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL }).start();
  await waitForServer(VW_URL, 60000);
  const accounts = await seedAll(app, VW_URL);
  const acct = accounts.v1pbkdf2;
  extCopy = makeExtCopy();
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-slow-prof-' + BROWSER + '-'));
  const launched = await launchBrowserSession(BROWSER, { extDir: extCopy, profileDir, screenshotDir: SCREENSHOT_DIR, secrets: [acct.password] });
  session = launched.session;
  const page = launched.popup;
  await page.waitForSelector('#app', 15000);
  const shot = async (name) => {
    try { const f = await page.screenshot(BROWSER + '-' + name); if (f) report.screenshots.push(f); } catch {}
  };
  const bgState = async () => await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const r=await api.runtime.sendMessage({type:'getState'});return (r&&r.state)||null;})()");
  const waitBg = async (pred, timeoutMs) => await waitUntil(async () => { const s = await bgState(); return s && pred(s) ? s : null; }, timeoutMs, 200);
  const waitList = async (minRows, timeoutMs) => {
    await page.waitForSelector('#list', timeoutMs);
    await waitUntil(async () => (await page.eval('document.querySelectorAll(".row").length')) >= minRows, timeoutMs, 150);
  };

  await check('s2a-sync-total-4min', 'Dripping sync stops at the 4-minute total ceiling with clear note; saved vault still opens and retries', async () => {
    await page.fill('#srv', proxy.url);
    await page.fill('#em', acct.email);
    await page.fill('#mp', acct.password);
    await page.click('#sf button[type=submit]');
    await waitList(1, 30000);
    const before = await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const l=await api.storage.local.get('syncCache');return {syncedAt:l.syncCache.syncedAt,count:l.syncCache.ciphers.length};})()");
    // Chunks every 2s keep the Firefox event page awake (forced 3s idle timeout) while the
    // total transfer lasts past the 240s ceiling.
    proxy.setConfig({ dripSyncTotalMs: 250000, dripSyncIntervalMs: 2000 });
    const mark = proxy.mark();
    const t0 = Date.now();
    await page.click('.foot [data-act=sync]');
    await page.waitForSelector('.note', 270000);
    const elapsed = Date.now() - t0;
    await waitBg((s) => s.screen === 'unlocked' && s.serverNote && s.serverNote.kind === 'problem' && !s.syncing, 20000);
    const dom = await page.eval("({note:document.querySelector('.note')?.textContent||'',rows:document.querySelectorAll('.row').length,spin:!!document.querySelector('.foot .spin'),btn:document.querySelector('.note button')?.textContent||'',act:document.querySelector('.note button')?.dataset?.act||''})");
    expect(dom.note.includes('Your vault took too long to download. Try again.'), '4-minute sync timeout note wrong: ' + dom.note.slice(0, 240));
    expect(!/Can’t reach/.test(dom.note), '4-minute sync timeout wrongly called offline');
    expect(elapsed >= 235000 && elapsed <= 260000, '4-minute sync ceiling fired outside expected window: ' + elapsed + 'ms');
    expect(dom.rows === 1 && !dom.spin, 'saved vault not intact or spinner remained after 4-minute sync stop: ' + JSON.stringify(dom));
    expect(dom.btn === 'Try again' && dom.act === 'sync', 'Try again control missing after 4-minute sync stop');
    const after = await page.eval("(async()=>{const api=globalThis.browser??globalThis.chrome;const l=await api.storage.local.get('syncCache');return {syncedAt:l.syncCache.syncedAt,count:l.syncCache.ciphers.length};})()");
    expect(after.syncedAt === before.syncedAt && after.count === before.count, '4-minute sync timeout changed saved cache');
    expect(proxy.requestsSince(mark).some((r) => r.path === '/api/sync'), 'no sync request recorded');
    await shot('sync-total-4min-timeout-light');
    proxy.reset();
    await page.click('.note button');
    await page.waitForSelector('.foot [data-act=lock]', 15000);
    await waitUntil(async () => {
      const dom = await page.eval("({note:!!document.querySelector('.note'),lock:!!document.querySelector('.foot [data-act=lock]')})");
      const s = await bgState();
      return dom.lock && !dom.note && s && !s.serverNote && !s.syncing;
    }, 15000, 150);
    await page.click('.foot [data-act=lock]');
    await page.waitForSelector('#uf', 10000);
    await page.fill('#mp', acct.password);
    await page.click('#uf button[type=submit]');
    await waitList(1, 30000);
    await verifyRows();
    await shot('sync-total-4min-recovered-light');
    return 'dripping sync stopped at ' + elapsed + 'ms with clear timeout note; old cache intact; lock/unlock and Try again recovered';
  });

  async function verifyRows() {
    const ids = await page.eval('Array.from(document.querySelectorAll(".row")).map(r=>r.dataset.itemId)');
    expect(ids.length === 1 && ids[0] === acct.items[0].id, 'popup row id does not match seeded item');
  }
} catch (e) {
  report.fatal = String(e && e.message ? e.message : e).slice(0, 500);
  log('FATAL: ' + report.fatal);
} finally {
  try { if (session) await session.stop(); } catch {}
  if (proxy) { try { await proxy.stop(); } catch {} }
  if (profileDir) { try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {} }
  if (extCopy) { try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {} }
}
fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
const fails = report.checks.filter((c) => c.status !== 'PASS').length;
log('SUMMARY ' + JSON.stringify({ browser: BROWSER, pass: report.checks.length - fails, fail: fails, fatal: report.fatal }));
process.exit(fails > 0 || report.fatal ? 1 : 0);
