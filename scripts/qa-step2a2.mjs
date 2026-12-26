#!/usr/bin/env node
/**
 * Independent QA checks for notchkey PR 10 (step 2a2).
 * Every check runs in its own fresh browser with profile on SMALL_DISK (/mnt/small tmpfs).
 * Runs against real Vaultwarden 1.38.0 in Chrome and Firefox.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { launchBrowserSession } from './qa/browser.mjs';
import { seedAll } from './qa/seed.mjs';

const ROOT = process.cwd();
const args = process.argv.slice(2);
function argValue(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const BROWSER = argValue('--browser', 'chrome');
const VW_URL = process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080';
const SHOTS_DIR = path.resolve(argValue('--screenshots', `qa-evidence/screenshots/${BROWSER}`));
const REPORT_PATH = path.resolve(argValue('--report', `qa-evidence/report-${BROWSER}.json`));
const SMALL_DISK = process.env.SMALL_DISK || '';

fs.mkdirSync(SHOTS_DIR, { recursive: true });
fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });

const NO_ROOM = 'notchkey couldn’t save to this computer. Free up some disk space, then try again. If that doesn’t help, restart your browser.';
const STILL_HERE = 'Signing out didn’t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';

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

function makeTestExtCopy() {
  const src = path.join(ROOT, 'dist', BROWSER);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa2a2-ext-${BROWSER}-`));
  fs.cpSync(src, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*', 'http://long-server-name-for-qa-layout-check.example.test/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (BROWSER === 'firefox') {
    const bgPath = path.join(tmp, 'background.js');
    const extra =
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n";
    fs.appendFileSync(bgPath, extra);
  }
  return tmp;
}

let fillerIdx = 0;
let keepFullTimer = null;

function fillDiskChunk(filePath) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58); // 1 MiB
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
    // Smaller tail writes to exhaust remaining blocks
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
      try { fs.closeSync(fd); } catch {}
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

function freeSmallDisk() {
  if (keepFullTimer) {
    clearInterval(keepFullTimer);
    keepFullTimer = null;
  }
  if (!SMALL_DISK) return;
  try {
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('qa-filler-')) {
        try { fs.rmSync(path.join(SMALL_DISK, f), { force: true }); } catch {}
      }
    }
  } catch {}
}

async function fillUntilBrowserRefuses(popup) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK is not set; mount tmpfs at /mnt/small');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local
      .set({ ['__qaPad' + Date.now()]: 'x'.repeat(700) }).then(() => true, () => false)`).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused === 2) return;
  }
  throw new Error('Browser storage.local.set never refused while filling SMALL_DISK');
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

async function connectAccount(popup, serverUrl, acct) {
  await popup.evalJs(`(async () => {
    const setVal = (sel, val) => {
      const el = document.querySelector(sel);
      if (!el) return;
      el.value = val;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    };
    setVal('#server', ${JSON.stringify(serverUrl)});
    setVal('#email', ${JSON.stringify(acct.email)});
    setVal('#password', ${JSON.stringify(acct.password)});
    const btn = document.querySelector('button[type="submit"]');
    if (btn) btn.click();
  })()`);
  const ok = await waitUntil(async () => {
    const s = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
    return s && s.ok && s.state && s.state.screen === 'unlocked';
  }, 45000, 250);
  expect(ok, 'Account did not reach unlocked state');
}

async function run() {
  const proxy = new FaultProxy(VW_URL);
  await proxy.start();
  const extCopy = makeTestExtCopy();
  const secrets = [];

  const withFreshBrowser = async (fn) => {
    const baseDir = SMALL_DISK || os.tmpdir();
    const profileDir = fs.mkdtempSync(path.join(baseDir, `nk-qa2a2-${BROWSER}-`));
    let session = null;
    try {
      const launched = await launchBrowserSession(BROWSER, {
        extDir: extCopy,
        profileDir,
        screenshotDir: SHOTS_DIR,
        secrets,
        idleMs: 30000,
      });
      session = launched.session;
      return await fn({ session, popup: launched.popup, profileDir });
    } finally {
      freeSmallDisk();
      if (session) {
        try { await session.stop(); } catch {}
      }
      try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    }
  };

  try {
    // Build crypto/API bundle used to seed made-up fixtures server-side
    const outDir = path.join(ROOT, 'out');
    fs.mkdirSync(outDir, { recursive: true });
    const bundlePath = path.join(outDir, `qa2a2-crypto-${BROWSER}.mjs`);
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

    // Seed real Vaultwarden accounts once using app crypto bundle
    const seeded = await seedAll(app, VW_URL);
    const acct = seeded.v1 || seeded.argon || seeded.main || Object.values(seeded)[0];
    expect(acct && acct.email && acct.password, 'No usable seeded account');

    // 1. Manifest unlimitedStorage check
    await check('s2a2-manifest-unlimited-storage', 'Built manifests have exact permissions [alarms, storage, unlimitedStorage]', async () => {
      const chromeManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'dist/chrome/manifest.json'), 'utf8'));
      const ffManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'dist/firefox/manifest.json'), 'utf8'));
      for (const [name, m] of [['chrome', chromeManifest], ['firefox', ffManifest]]) {
        const sorted = JSON.stringify(m.permissions.slice().sort());
        expect(sorted === JSON.stringify(['alarms', 'storage', 'unlimitedStorage']), `${name}: unexpected permissions ${sorted}`);
      }
      return 'Chrome and Firefox manifests both have [alarms, storage, unlimitedStorage]';
    }, 15000);

    // 2. Full disk on sync: clear message, old copy & syncedAt intact, light+dark screenshots
    await check('s2a2-full-disk-sync', 'Real full disk on sync shows exact message and preserves old cache', async () => {
      return await withFreshBrowser(async ({ popup }) => {
        await connectAccount(popup, VW_URL, acct);
        const before = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache').then(r => ({ syncedAt: r.syncCache?.syncedAt || 0, count: r.syncCache?.ciphers?.length || 0 }))`);
        await fillUntilBrowserRefuses(popup);
        await popup.evalJs(`document.querySelector('.foot [data-act=sync]')?.click()`);
        const noted = await waitUntil(async () => {
          const t = await popup.evalJs(`(document.querySelector('.note')?.textContent || '').trim()`);
          return t.length > 0;
        }, 15000, 150);
        expect(noted, 'No .note shown after sync on full disk');
        const noteText = await popup.evalJs(`(document.querySelector('.note')?.textContent || '').replace(/\\s+/g, ' ').trim()`);
        expect(noteText.includes(NO_ROOM), `Unexpected note text: ${noteText}`);
        const after = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache').then(r => ({ syncedAt: r.syncCache?.syncedAt || 0, count: r.syncCache?.ciphers?.length || 0 }))`);
        expect(after.syncedAt === before.syncedAt && after.count === before.count, `Old cache changed on full disk: before=${JSON.stringify(before)} after=${JSON.stringify(after)}`);
        for (const theme of ['light', 'dark']) {
          await popup.evalJs(`document.documentElement.dataset.theme = '${theme}'`);
          await sleep(200);
          await popup.screenshot(`s2a2-disk-full-sync-${theme}`);
        }
        freeSmallDisk();
        return 'Exact NO_ROOM message shown; old syncCache & syncedAt preserved';
      });
    }, 120000);

    // 3. Full disk on Lock: locks immediately and stays locked after browser restart
    await check('s2a2-full-disk-lock', 'Real full disk on Lock locks immediately and stays locked after restart', async () => {
      return await withFreshBrowser(async ({ session, popup, profileDir }) => {
        await connectAccount(popup, VW_URL, acct);
        await fillUntilBrowserRefuses(popup);
        await popup.evalJs(`document.querySelector('[data-act=lock]')?.click()`);
        const locked = await waitUntil(async () => {
          const s = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
          return s && s.ok && s.state && s.state.screen === 'locked';
        }, 15000, 150);
        expect(locked, 'Vault did not lock on full disk');
        freeSmallDisk();
        await session.stop();
        await sleep(400);
        const relaunched = await launchBrowserSession(BROWSER, {
          extDir: extCopy,
          profileDir,
          screenshotDir: SHOTS_DIR,
          secrets,
          idleMs: 30000,
        });
        try {
          const state = await relaunched.popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`);
          expect(state?.state?.screen === 'locked', `Expected locked after restart, got ${state?.state?.screen}`);
        } finally {
          await relaunched.session.stop().catch(() => {});
        }
        return 'Locked immediately on full disk and remained locked after restart';
      });
    }, 120000);

    // 4. Full disk on Sign out: real storage check (Chrome empty; Firefox reports unfinished if data left)
    await check('s2a2-full-disk-signout', 'Real full disk on sign-out removes data in Chrome or reports unfinished in Firefox', async () => {
      return await withFreshBrowser(async ({ popup }) => {
        await connectAccount(popup, VW_URL, acct);
        await fillUntilBrowserRefuses(popup);
        await popup.evalJs(`document.querySelector('[data-act=settings]')?.click()`);
        await sleep(200);
        await popup.evalJs(`document.querySelector('[data-act=signout]')?.click()`);
        await sleep(800);
        const state = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`);
        const storageKeys = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.local.get(null).then(r => Object.keys(r))`);
        const bodyText = await popup.evalJs(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);
        if (BROWSER === 'chrome') {
          expect(!storageKeys.includes('account') && !storageKeys.includes('syncCache'), `Chrome still has keys after sign-out: ${JSON.stringify(storageKeys)}`);
          return `Chrome removed account/syncCache on full disk (remaining keys: ${storageKeys.length})`;
        } else {
          if (storageKeys.includes('account') || storageKeys.includes('syncCache')) {
            expect(bodyText.includes(STILL_HERE), `Firefox kept data but did not show unfinished message; screen=${state?.state?.screen} text=${bodyText.slice(0, 200)}`);
            return `Firefox kept data and showed exact STILL_HERE message`;
          }
          return `Firefox removed account/syncCache cleanly on full disk`;
        }
      });
    }, 120000);

    // 5. Two-tabs stale cancelSignIn guard (connect and unlock)
    await check('s2a2-two-tabs-cancel-signin-guard', 'Foreign cancelSignIn for connect and unlock leaves open vault untouched', async () => {
      return await withFreshBrowser(async ({ popup }) => {
        await connectAccount(popup, VW_URL, acct);
        const res = await popup.evalJs(`(async () => {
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
      });
    }, 90000);

    // 6. Settings leave before reply: no jump back, persisted value
    await check('s2a2-settings-leave-before-reply', 'Leaving Settings right after changing stayDuration/theme keeps new values without jump', async () => {
      return await withFreshBrowser(async ({ popup }) => {
        await connectAccount(popup, VW_URL, acct);
        const res = await popup.evalJs(`(async () => {
          document.querySelector('[data-act="settings"]')?.click();
          await new Promise((r) => setTimeout(r, 150));
          const stay = document.querySelector('#stay');
          const theme = document.querySelector('#theme');
          if (!stay || !theme) return { ok: false, reason: 'settings controls missing' };
          stay.value = '1440';
          stay.dispatchEvent(new Event('change', { bubbles: true }));
          theme.value = 'dark';
          theme.dispatchEvent(new Event('change', { bubbles: true }));
          document.querySelector('[data-act="back"]')?.click();
          await new Promise((r) => setTimeout(r, 400));
          const jumpedBack = !!document.querySelector('#stay');
          document.querySelector('[data-act="settings"]')?.click();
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
      });
    }, 90000);

  } finally {
    freeSmallDisk();
    try { await proxy.stop(); } catch {}
    try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {}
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
