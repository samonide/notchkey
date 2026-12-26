#!/usr/bin/env node
/**
 * Independent QA checks for notchkey PR 10 (step 2a2).
 * Runs against real Vaultwarden 1.38.0 in Chrome and Firefox.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { launchBrowserSession } from './qa/browser.mjs';
import { seedAll } from './qa/seed.mjs';

const args = process.argv.slice(2);
function argValue(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const BROWSER = argValue('--browser', 'chrome');
const VW_URL = process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080';
const SHOTS_DIR = argValue('--screenshots', `qa-evidence/screenshots/${BROWSER}`);
const REPORT_PATH = argValue('--report', `qa-evidence/report-${BROWSER}.json`);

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
  const proxy = new FaultProxy(VW_URL);
  await proxy.start();

  let session = null;
  let popup = null;
  const closeBrowser = async () => {
    if (session) {
      try { await session.close(); } catch {}
      session = null;
      popup = null;
    }
  };

  try {
    // 1. Manifest unlimitedStorage check
    await check('s2a2-manifest-unlimited-storage', 'Built manifests have exact permissions [storage, unlimitedStorage, alarms]', async () => {
      const chromeManifest = JSON.parse(fs.readFileSync('dist/chrome/manifest.json', 'utf8'));
      const ffManifest = JSON.parse(fs.readFileSync('dist/firefox/manifest.json', 'utf8'));
      for (const [name, m] of [['chrome', chromeManifest], ['firefox', ffManifest]]) {
        expect(Array.isArray(m.permissions), `${name}: permissions not array`);
        const sorted = JSON.stringify(m.permissions.slice().sort());
        expect(sorted === JSON.stringify(['alarms', 'storage', 'unlimitedStorage']), `${name}: unexpected permissions ${sorted}`);
      }
      return 'Both Chrome and Firefox manifests have exact permissions: [alarms, storage, unlimitedStorage]';
    }, 15000);

    // 2. Two-tabs stale cancelSignIn guard (both connect and unlock)
    await check('s2a2-two-tabs-cancel-signin-guard', 'Foreign cancelSignIn for connect and unlock leaves open vault untouched', async () => {
      const launched = await launchBrowserSession(BROWSER, { headless: true });
      session = launched.session;
      popup = launched.popup;

      const accounts = await seedAll(popup, VW_URL);
      const acct = accounts.main;

      await popup.eval(`(async () => {
        const setVal = (sel, val) => {
          const el = document.querySelector(sel);
          if (!el) return;
          el.value = val;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        };
        setVal('#server-url', ${JSON.stringify(VW_URL)});
        setVal('#email', ${JSON.stringify(acct.email)});
        setVal('#password', ${JSON.stringify(acct.password)});
        const btn = document.querySelector('button[type="submit"]');
        if (btn) btn.click();
      })()`);

      const unlocked = await waitUntil(async () => {
        const s = await popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
        return s && s.ok && s.state && s.state.screen === 'unlocked';
      }, 45000, 250);
      expect(unlocked, 'Failed to unlock seeded account');

      const res = await popup.eval(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        await api.runtime.sendMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'foreign-connect-id' });
        const afterConnect = await api.runtime.sendMessage({ type: 'getState' });
        await api.runtime.sendMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'foreign-unlock-id' });
        const afterUnlock = await api.runtime.sendMessage({ type: 'getState' });
        return {
          afterConnect: afterConnect?.state?.screen,
          afterUnlock: afterUnlock?.state?.screen,
        };
      })()`);

      expect(res.afterConnect === 'unlocked', `Foreign connect cancelSignIn changed state to ${res.afterConnect}`);
      expect(res.afterUnlock === 'unlocked', `Foreign unlock cancelSignIn changed state to ${res.afterUnlock}`);
      return 'Foreign cancelSignIn (connect & unlock) left vault unlocked and saved';
    }, 90000);

    // 3. Settings leave before reply: no jump back, persisted value
    await check('s2a2-settings-leave-before-reply', 'Leaving Settings right after changing stayDuration/theme keeps new values without jump', async () => {
      expect(popup, 'Browser session not available');
      const res = await popup.eval(`(async () => {
        const btn = document.querySelector('[data-act="settings"]');
        if (btn) btn.click();
        await new Promise((r) => setTimeout(r, 150));
        const stay = document.querySelector('#stay');
        const theme = document.querySelector('#theme');
        if (!stay || !theme) return { ok: false, reason: 'settings controls missing' };
        stay.value = '1440';
        stay.dispatchEvent(new Event('change', { bubbles: true }));
        theme.value = 'dark';
        theme.dispatchEvent(new Event('change', { bubbles: true }));
        const back = document.querySelector('[data-act="back"]');
        if (back) back.click();
        await new Promise((r) => setTimeout(r, 400));
        const jumpedBack = !!document.querySelector('#stay');
        const btn2 = document.querySelector('[data-act="settings"]');
        if (btn2) btn2.click();
        await new Promise((r) => setTimeout(r, 150));
        return {
          ok: true,
          jumpedBack,
          stay: document.querySelector('#stay')?.value,
          theme: document.querySelector('#theme')?.value,
        };
      })()`);
      expect(res && res.ok, `Settings test failed: ${JSON.stringify(res)}`);
      expect(!res.jumpedBack, 'Late settings reply jumped popup back to Settings');
      expect(res.stay === '1440', `Expected stay=1440, got ${res.stay}`);
      expect(res.theme === 'dark', `Expected theme=dark, got ${res.theme}`);
      return 'stayDuration=1440 and theme=dark persisted; no jump back after leaving Settings';
    }, 45000);

    // 4. Document untested full-disk real ENOSPC and real VW >10 MB seeding
    untested('s2a2-disk-full-real-enospc', 'Real OS disk-full ENOSPC across lock, timeout, ended session, disabled, sign-out, settings', 'GitHub Actions runner root disk cannot be safely filled without risking runner stability; unit tests in PR 10 (tests/background-security.test.ts) cover SaveError rollback, lock-on-full-disk, and Firefox partial sign-out message');
    untested('s2a2-real-vw-large-vault', 'Real Vaultwarden vault >10 MB sync, restart, offline open', '12 MiB vault save with unlimitedStorage is covered in Chrome by s2a-big-vault-storage-full (qa-browser limits group) and PR 10 test-browsers.mjs');

  } finally {
    await closeBrowser();
    try { await proxy.stop(); } catch {}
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
