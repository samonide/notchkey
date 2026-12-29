import * as esbuild from 'esbuild';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  makeTestExtCopy,
  TARGET_BROWSER,
  waitFor,
} from './test-popup-2d2.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const EMAIL = 'stick@example.test';
const PASSWORD = 'Stick-Master-Password!';
const KDF = { kdf: 0, kdfIterations: 600000 };
const HOST = 'github.com';

const xd = (...args) => execFileSync('xdotool', args.map(String)).toString().trim();

async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'spike-stick-crypto.mjs');
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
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

async function makeFixture(c) {
  const enc = (text, key) => c.encryptV1(c.utf8ToBytes(text), key);
  const masterKey = await c.deriveMasterKey(PASSWORD, EMAIL, { kdf: 0, iterations: KDF.kdfIterations });
  const stretched = await c.stretchMasterKey(masterKey);
  const rawUserKey = c.randomBytes(64);
  const wrappedUserKey = await c.encryptV1(rawUserKey, stretched);
  const ciphers = [];
  for (let i = 1; i <= 30; i++) {
    const pad = String(i).padStart(2, '0');
    ciphers.push({
      id: `item-${pad}`,
      type: 1,
      organizationId: null,
      reprompt: 0,
      viewPassword: true,
      name: await enc(`Account ${pad}`, rawUserKey),
      login: {
        username: await enc(`user${pad}@example.test`, rawUserKey),
        password: await enc(`Pass-${pad}!`, rawUserKey),
        uris: i === 1 ? [{ uri: await enc(`https://${HOST}/login`, rawUserKey), match: 1 }] : [],
      },
    });
  }
  return {
    wrappedUserKey,
    sync: { profile: { organizations: [] }, ciphers },
  };
}

function startMockServer(fixture) {
  let syncCount = 0;
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      if (url === '/paste-probe') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!doctype html><input id="clip" autofocus>');
        return;
      }
      if (url === '/identity/accounts/prelogin') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(KDF));
        return;
      }
      if (url === '/identity/connect/token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          access_token: 'mock-access', refresh_token: 'mock-refresh', expires_in: 3600,
          token_type: 'Bearer', Key: fixture.wrappedUserKey, Kdf: KDF.kdf, KdfIterations: KDF.kdfIterations,
        }));
        return;
      }
      if (url === '/api/sync') {
        syncCount++;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(fixture.sync));
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        getSyncCount: () => syncCount,
        close() { return new Promise((r) => server.close(r)); },
      });
    });
  });
}

const INSTALL_RECORDER = `(() => {
  if (window.__psRec) return;
  const r = { t0: performance.now(), events: [], lastMove: null };
  window.__psRec = r;
  window.__psReset = () => { r.t0 = performance.now(); r.events = []; };
  for (const type of ['pointerdown', 'pointerup', 'pointercancel', 'blur', 'contextmenu', 'keydown', 'change', 'input']) {
    window.addEventListener(type, (e) => {
      const tg = e.target?.id ? '#' + e.target.id : (e.target?.tagName || String(e.target));
      r.events.push({
        t: Math.round(performance.now() - r.t0),
        type,
        target: tg,
        btn: typeof e.button === 'number' ? e.button : undefined,
        btns: typeof e.buttons === 'number' ? e.buttons : undefined,
        key: e.key || undefined,
      });
    }, true);
  }
  window.addEventListener('pointerover', (e) => {
    r.events.push({ t: Math.round(performance.now() - r.t0), type: 'pointerover', btns: e.buttons });
  }, true);
  window.addEventListener('pointermove', (e) => {
    r.lastMove = { t: Math.round(performance.now() - r.t0), x: e.clientX, y: e.clientY, btns: e.buttons };
  }, true);
  window.__psSummary = () => {
    const counts = {};
    for (const ev of r.events) counts[ev.type] = (counts[ev.type] || 0) + 1;
    const movesZero = r.lastMove ? r.lastMove.btns === 0 : null;
    return { counts, sawUp: Boolean(counts.pointerup), sawCancel: Boolean(counts.pointercancel), sawBlur: Boolean(counts.blur), lastMove: r.lastMove, movesZero, events: r.events.slice(-25) };
  };
})()`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function calibrate(popup) {
  const js = (e) => popup.evalJs(e);
  await js(INSTALL_RECORDER);
  // First click inside popup to focus window under openbox, then find viewport screen offset via mousemove.
  const winId = (() => {
    try {
      const ids = xd('search', '--onlyvisible', '--name', '.').split(/\s+/).filter(Boolean);
      return ids[ids.length - 1] || '';
    } catch { return ''; }
  })();
  let offX = 300;
  let offY = 230;
  // Probe grid across likely chrome/firefox popup viewport positions.
  const candidates = [
    [450, 350], [350, 300], [250, 250], [500, 400], [640, 450], [150, 200],
  ];
  for (const [tx, ty] of candidates) {
    await js('window.__psRec.lastMove = null');
    xd('mousemove', tx, ty);
    await sleep(120);
    const m = await js('window.__psRec.lastMove');
    if (m) {
      offX = Math.round(tx - m.x);
      offY = Math.round(ty - m.y);
      console.log(`CALIBRATED offset=(${offX}, ${offY}) from screen=(${tx},${ty}) client=(${m.x},${m.y}) win=${winId}`);
      return { offX, offY };
    }
  }
  // Fallback: center of screen
  console.log(`CALIBRATE_FALLBACK using screen probe (${offX}, ${offY})`);
  return { offX, offY };
}

async function main() {
  const bname = TARGET_BROWSER === 'chrome' ? 'chrome' : 'firefox';
  const cryptoHelper = await loadCryptoHelper();
  const fixture = await makeFixture(cryptoHelper);
  const server = await startMockServer(fixture);
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extDir = makeTestExtCopy(distDir, `https://${HOST}/login`);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-stick-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  process.env.HEADED = '1';
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);

  const report = [];
  try {
    const popup = await browser.openPopup();
    await popup.bringToFront();
    const js = (e) => popup.evalJs(e);
    const until = (e, label, ms = 8000) => waitFor(() => js(e), label, ms);

    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await until('document.querySelectorAll("#list .row").length >= 5', 'home list populated');
    const { offX, offY } = await calibrate(popup);
    const toScreen = async (selector) => {
      const r = await js(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); const b = el.getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height, right: b.right, bottom: b.bottom, top: b.top, left: b.left }; })()`);
      return {
        x: Math.round(offX + r.x + r.w / 2),
        y: Math.round(offY + r.y + r.h / 2),
        left: Math.round(offX + r.left),
        right: Math.round(offX + r.right),
        top: Math.round(offY + r.top),
        bottom: Math.round(offY + r.bottom),
        w: r.w,
        h: r.h,
      };
    };

    const triggerSyncNoClick = async () => {
      await js(`window.__oldFoot = document.querySelector('footer.foot'); window.__syncDone = false; (globalThis.browser||globalThis.chrome).runtime.sendMessage({type:'sync'}).then(() => { window.__syncDone = true; });`);
    };

    // A. Scrollbar drag on #list, let go, then type search with keyboard only
    await js('window.__psReset()');
    const listBox = await toScreen('#list');
    const scrollBefore = await js('document.getElementById("list").scrollTop');
    const barX = listBox.right - 5;
    const barY0 = listBox.top + 30;
    const barY1 = Math.min(listBox.bottom - 20, listBox.top + 200);
    xd('mousemove', barX, barY0, 'mousedown', 1);
    await sleep(120);
    xd('mousemove', '--sync', barX, barY1);
    await sleep(120);
    xd('mouseup', 1);
    await sleep(250);
    const scrollAfter = await js('document.getElementById("list").scrollTop');
    const recA = await js('window.__psSummary()');
    // Type search with keyboard only (no click!)
    await js('document.getElementById("q").focus()');
    xd('type', '--delay', 20, 'Account 25');
    let searchUpdated = false;
    try {
      await until('document.getElementById("list").textContent.includes("Account 25")', 'search updated after scrollbar drag', 2500);
      searchUpdated = true;
    } catch {}
    report.push({ scenario: 'scrollbar-drag-then-search', scrollBefore, scrollAfter, searchUpdated, ...recA });
    // Reset search & click once to clear any stuck state before next scenario
    await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    xd('mousemove', offX + 20, offY + 20, 'click', 1);
    await sleep(200);

    // B. #stay native dropdown on Locked screen, pick a value, then sync/redraw without clicking
    await js('document.querySelector("[data-act=lock]").click()');
    await until('Boolean(document.getElementById("stay"))', 'locked screen #stay visible');
    await js('window.__psReset(); window.__stayBefore = document.getElementById("stay").value;');
    const stayBox = await toScreen('#stay');
    xd('mousemove', stayBox.x, stayBox.y, 'click', 1);
    await sleep(250);
    xd('key', 'Down');
    await sleep(120);
    xd('key', 'Return');
    await sleep(300);
    const stayAfter = await js('document.getElementById("stay").value');
    const recB = await js('window.__psSummary()');
    // Trigger an async redraw (fake stateChanged via getState/unlock prompt? Check if #untl updated and test sync note via footer/render)
    await js('window.__untlText = document.getElementById("untl")?.textContent || ""');
    report.push({ scenario: 'stay-dropdown', stayChanged: stayAfter !== await js('window.__stayBefore'), stayAfter, ...recB });
    // Unlock again to test #theme in Settings
    await js(`document.getElementById("mp").value = ${JSON.stringify(PASSWORD)}; document.getElementById("uf").requestSubmit();`);
    await until('Boolean(document.getElementById("q"))', 'unlocked for settings');

    // C. #theme native dropdown in Settings, pick a value, then sync without clicking
    await js('document.querySelector("[data-act=settings]").click()');
    await until('Boolean(document.getElementById("theme"))', 'settings #theme visible');
    await js('window.__psReset(); window.__themeBefore = document.getElementById("theme").value;');
    const themeBox = await toScreen('#theme');
    xd('mousemove', themeBox.x, themeBox.y, 'click', 1);
    await sleep(250);
    xd('key', 'Down');
    await sleep(120);
    xd('key', 'Return');
    await sleep(350);
    const themeAfter = await js('document.getElementById("theme").value');
    const recC = await js('window.__psSummary()');
    await triggerSyncNoClick();
    await sleep(1000);
    const footChangedC = await js('document.querySelector("footer.foot") !== window.__oldFoot');
    const syncDoneC = await js('window.__syncDone');
    report.push({ scenario: 'theme-dropdown-then-sync', themeChanged: themeAfter !== await js('window.__themeBefore'), themeAfter, syncDone: syncDoneC, footChanged: footChangedC, ...recC });
    await js('document.querySelector("[data-act=back]").click()');
    await until('Boolean(document.getElementById("q"))', 'back to home for drag-out');

    // D. Press and hold inside popup, drag far outside, release outside, move back in, sync without clicking
    await js('window.__psReset()');
    const plateBox = await toScreen('#home-plate h1, #home-plate');
    xd('mousemove', plateBox.x, plateBox.y, 'mousedown', 1);
    await sleep(150);
    xd('mousemove', '--sync', 10, 10);
    await sleep(150);
    xd('mouseup', 1);
    await sleep(150);
    xd('mousemove', '--sync', plateBox.x, plateBox.y);
    await sleep(250);
    const recD = await js('window.__psSummary()');
    await triggerSyncNoClick();
    await sleep(1000);
    const footChangedD = await js('document.querySelector("footer.foot") !== window.__oldFoot');
    const syncDoneD = await js('window.__syncDone');
    report.push({ scenario: 'drag-out-release-outside-then-sync', syncDone: syncDoneD, footChanged: footChangedD, ...recD });
    // Clear any stuck pointer
    xd('mousemove', offX + 20, offY + 20, 'click', 1);
    await sleep(200);

    // E. Right-click context menu, close with Escape, sync without clicking
    await js('window.__psReset()');
    xd('mousemove', plateBox.x, plateBox.y, 'click', 3);
    await sleep(250);
    xd('key', 'Escape');
    await sleep(250);
    const recE = await js('window.__psSummary()');
    await triggerSyncNoClick();
    await sleep(1000);
    const footChangedE = await js('document.querySelector("footer.foot") !== window.__oldFoot');
    const syncDoneE = await js('window.__syncDone');
    report.push({ scenario: 'context-menu-close-then-sync', syncDone: syncDoneE, footChanged: footChangedE, ...recE });

    console.log(`\n=== REAL MOUSE REPORT (${bname}) ===`);
    for (const r of report) {
      console.log(JSON.stringify(r));
    }
  } finally {
    await browser.close();
    try { fs.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
