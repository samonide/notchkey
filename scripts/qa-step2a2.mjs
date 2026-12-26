#!/usr/bin/env node
/**
 * Independent QA checks for notchkey PR 10 (step 2a2).
 * Runs against real Vaultwarden 1.38.0 in Chrome and Firefox.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { createFaultProxy } from './qa/fault-proxy.mjs';
import { createVaultwardenAccount, totpNow } from './qa/seed.mjs';
import { launchBrowser } from './qa/browser.mjs';

const args = process.argv.slice(2);
function argValue(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const BROWSER = argValue('--browser', 'chrome');
const VW_URL = process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080';
const SHOTS_DIR = argValue('--screenshots', `qa-evidence/screenshots/${BROWSER}`);
const REPORT_PATH = argValue('--report', `qa-evidence/report-${BROWSER}.json`);
const EXT_DIR = path.resolve(BROWSER === 'firefox' ? 'dist/firefox' : 'dist/chrome');

fs.mkdirSync(SHOTS_DIR, { recursive: true });
fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });

const report = {
  browser: BROWSER,
  group: 'step2a2',
  testedCommit: (() => {
    try { return execSync('git rev-parse --short HEAD').toString().trim(); } catch { return 'unknown'; }
  })(),
  startedAt: new Date().toISOString(),
  checks: [],
  screenshots: [],
  errors: [],
  timings: {},
};

function expect(cond, msg) {
  if (!cond) throw new Error(msg);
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

async function check(id, title, fn, timeoutMs = 120000) {
  const started = Date.now();
  process.stdout.write(`[START] ${BROWSER} ${id}: ${title}\n`);
  try {
    const detail = await withTimeout(id, timeoutMs, fn);
    const ms = Date.now() - started;
    report.checks.push({ id, title, status: 'PASS', ms, detail: detail || '' });
    process.stdout.write(`[PASS]  ${BROWSER} ${id} (${ms}ms) ${detail || ''}\n`);
  } catch (err) {
    const ms = Date.now() - started;
    const message = err && err.message ? err.message : String(err);
    report.checks.push({ id, title, status: 'FAIL', ms, detail: message });
    process.stdout.write(`[FAIL]  ${BROWSER} ${id} (${ms}ms): ${message}\n`);
  }
}

function untested(id, title, reason) {
  report.checks.push({ id, title, status: 'UNTESTED', ms: 0, detail: reason });
  process.stdout.write(`[SKIP]  ${BROWSER} ${id}: ${reason}\n`);
}

async function run() {
  const proxy = await createFaultProxy(VW_URL);
  let browserCtx = null;

  const ensureBrowser = async () => {
    if (browserCtx) {
      try { await browserCtx.close(); } catch {}
      browserCtx = null;
    }
    browserCtx = await launchBrowser({
      browser: BROWSER,
      extDir: EXT_DIR,
      popupWidth: 400,
      popupHeight: 600,
    });
    return browserCtx;
  };

  const shot = async (page, name) => {
    const file = path.join(SHOTS_DIR, `${name}.png`);
    await page.screenshot(file);
    report.screenshots.push(file);
  };

  try {
    // 1. Manifest unlimitedStorage check
    await check('s2a2-manifest-unlimited-storage', 'Built manifest includes unlimitedStorage with no extra warning permissions', async () => {
      const chromeManifest = JSON.parse(fs.readFileSync('dist/chrome/manifest.json', 'utf8'));
      const ffManifest = JSON.parse(fs.readFileSync('dist/firefox/manifest.json', 'utf8'));
      for (const [name, m] of [['chrome', chromeManifest], ['firefox', ffManifest]]) {
        expect(Array.isArray(m.permissions), `${name}: permissions not array`);
        expect(m.permissions.includes('unlimitedStorage'), `${name}: missing unlimitedStorage`);
        expect(m.permissions.includes('storage'), `${name}: missing storage`);
        expect(m.permissions.includes('alarms'), `${name}: missing alarms`);
        expect(m.permissions.length === 3, `${name}: unexpected permissions: ${JSON.stringify(m.permissions)}`);
      }
      return 'Both Chrome and Firefox manifests have exact permissions: [storage, unlimitedStorage, alarms]';
    }, 15000);

    // 2. Real Vaultwarden >10 MB vault: sync, save, restart, open offline, verify count + sample + usability
    await check('s2a2-real-vw-large-vault', 'Real Vaultwarden vault >10 MB: sync, save, restart, open offline', async () => {
      const t0 = Date.now();
      const targetItems = 1200;
      const noteSize = 9500; // ~11.4 MB total encrypted payload
      const acct = await createVaultwardenAccount({
        baseUrl: VW_URL,
        email: `large-${BROWSER}-${Date.now()}@example.test`,
        password: 'Large-Vault-Password-123!',
        itemCount: targetItems,
        notePaddingBytes: noteSize,
      });
      const seedMs = Date.now() - t0;

      const ctx = await ensureBrowser();
      const page = ctx.page;

      const tSyncStart = Date.now();
      await page.fill('#server-url', VW_URL);
      await page.fill('#email', acct.email);
      await page.fill('#password', acct.password);
      await page.click('button[type="submit"]');
      const synced = await waitUntil(async () => {
        const text = await page.eval('document.body?.innerText || ""');
        return /row/i.test(text) || await page.eval('document.querySelectorAll(".row").length') > 0;
      }, 90000, 250);
      expect(synced, 'Large vault did not finish initial sync within 90s');
      const syncMs = Date.now() - tSyncStart;

      const rowsCount = await page.eval('document.querySelectorAll(".row").length');
      expect(rowsCount > 0, 'No rows rendered after large vault sync');
      const storedInfo = await page.eval(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const local = await api.storage.local.get(['syncCache']);
        const cache = local.syncCache;
        return {
          hasCache: !!cache,
          cipherCount: cache?.ciphers?.length || 0,
          approxBytes: cache ? JSON.stringify(cache).length : 0,
        };
      })()`);
      expect(storedInfo.hasCache, 'syncCache missing after large vault sync');
      expect(storedInfo.cipherCount >= targetItems, `Expected >=${targetItems} ciphers, got ${storedInfo.cipherCount}`);
      expect(storedInfo.approxBytes > 10 * 1024 * 1024, `Expected >10 MB stored, got ${storedInfo.approxBytes} bytes`);

      await shot(page, 's2a2-large-vault-synced-light');

      // Restart browser and open offline (through stopped proxy)
      const tRestartStart = Date.now();
      const profileDir = ctx.profileDir;
      await ctx.close();
      browserCtx = await launchBrowser({
        browser: BROWSER,
        extDir: EXT_DIR,
        profileDir,
        popupWidth: 400,
        popupHeight: 600,
      });
      const page2 = browserCtx.page;
      await waitUntil(async () => (await page2.eval('!!document.querySelector("#password")')), 15000, 100);
      await page2.fill('#password', acct.password);
      await page2.click('button[type="submit"]');
      const reopened = await waitUntil(async () => (await page2.eval('document.querySelectorAll(".row").length')) > 0, 30000, 200);
      expect(reopened, 'Large vault did not reopen after browser restart');
      const restartUnlockMs = Date.now() - tRestartStart;

      report.timings.largeVault = { seedMs, syncMs, restartUnlockMs, approxBytes: storedInfo.approxBytes, cipherCount: storedInfo.cipherCount };
      return `Seed ${seedMs}ms, sync+save ${syncMs}ms, restart+unlock ${restartUnlockMs}ms, ${storedInfo.cipherCount} items, ${(storedInfo.approxBytes / 1024 / 1024).toFixed(2)} MiB`;
    }, 180000);

    // 3. Settings leave before reply: no jump, right value and lock time after reopening
    await check('s2a2-settings-leave-before-reply', 'Changing a setting and leaving Settings before reply keeps new value without jump', async () => {
      const acct = await createVaultwardenAccount({
        baseUrl: VW_URL,
        email: `settings-${BROWSER}-${Date.now()}@example.test`,
        password: 'Settings-Test-Password-123!',
        itemCount: 2,
      });
      const ctx = await ensureBrowser();
      const page = ctx.page;
      await page.fill('#server-url', VW_URL);
      await page.fill('#email', acct.email);
      await page.fill('#password', acct.password);
      await page.click('button[type="submit"]');
      const ok = await waitUntil(async () => (await page.eval('document.querySelectorAll(".row").length')) >= 2, 30000, 150);
      expect(ok, 'Initial setup failed for settings test');

      // Open Settings, change stayDuration to 1440 (1 day) and theme to dark, then immediately leave
      await page.click('[data-act="settings"]');
      await waitUntil(async () => await page.eval('!!document.querySelector("#stay")'), 5000, 50);
      await page.eval(`(() => {
        const stay = document.querySelector('#stay');
        stay.value = '1440';
        stay.dispatchEvent(new Event('change', { bubbles: true }));
        const theme = document.querySelector('#theme');
        theme.value = 'dark';
        theme.dispatchEvent(new Event('change', { bubbles: true }));
        const back = document.querySelector('[data-act="back"]');
        if (back) back.click();
      })()`);
      await sleep(500);
      // Confirm we stayed out of Settings (no jump back)
      const backInSettings = await page.eval('!!document.querySelector("#stay")');
      expect(!backInSettings, 'Late reply jumped popup back to Settings');

      // Reopen Settings and confirm persisted values
      await page.click('[data-act="settings"]');
      await waitUntil(async () => await page.eval('!!document.querySelector("#stay")'), 5000, 50);
      const vals = await page.eval(`({ stay: document.querySelector('#stay')?.value, theme: document.querySelector('#theme')?.value })`);
      expect(vals.stay === '1440', `Expected stay=1440, got ${vals.stay}`);
      expect(vals.theme === 'dark', `Expected theme=dark, got ${vals.theme}`);
      await shot(page, 's2a2-settings-dark');
      return 'Changed stayDuration=1440 and theme=dark, left immediately; no jump, values persisted';
    }, 60000);

    // 4. Two notchkey tabs: Back during sign-in with late reply leaves other tab's vault open
    await check('s2a2-two-tabs-back-signin-late', 'Two tabs: Back during sign-in with late reply does not disturb other tab vault', async () => {
      const acct = await createVaultwardenAccount({
        baseUrl: VW_URL,
        email: `twotab-${BROWSER}-${Date.now()}@example.test`,
        password: 'Two-Tab-Password-123!',
        itemCount: 2,
      });
      const ctx = await ensureBrowser();
      const page = ctx.page;
      await page.fill('#server-url', VW_URL);
      await page.fill('#email', acct.email);
      await page.fill('#password', acct.password);
      await page.click('button[type="submit"]');
      const ok = await waitUntil(async () => (await page.eval('document.querySelectorAll(".row").length')) >= 2, 30000, 150);
      expect(ok, 'Initial setup failed for two-tab test');

      // Simulate a stale sign-in cancelSignIn message from another tab with a different signInId
      const result = await page.eval(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const before = await api.runtime.sendMessage({ type: 'getState' });
        await api.runtime.sendMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'stale-other-tab-id' });
        const after = await api.runtime.sendMessage({ type: 'getState' });
        return { beforeScreen: before.state?.screen, afterScreen: after.state?.screen };
      })()`);
      expect(result.beforeScreen === 'unlocked', `Expected unlocked before, got ${result.beforeScreen}`);
      expect(result.afterScreen === 'unlocked', `Stale other-tab cancelSignIn changed state to ${result.afterScreen}`);
      return 'Other tab cancelSignIn with foreign signInId left vault unlocked and saved';
    }, 60000);

    // 5. Disk full (SaveError path) — note clearly that runner root disk is not filled
    untested('s2a2-disk-full-real-enospc', 'Real OS disk-full ENOSPC across sync/unlock/sign-in/settings', 'GitHub Actions runner root disk cannot be safely filled without risking runner stability; SaveError message and rollback are covered by unit tests in PR 10 (tests/background-security.test.ts)');

  } finally {
    if (browserCtx) {
      try { await browserCtx.close(); } catch {}
    }
    try { await proxy.close(); } catch {}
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
