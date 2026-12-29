// Independent QA runner for notchkey PR 34 (Points 2 & 3 + Back-label cross-check)
// against real throwaway Vaultwarden 1.38.0 via qa-pr34/proxy.mjs.
// --browser chrome|firefox --label chrome|firefox|firefox-140
// --proxy http://127.0.0.1:8090 --control http://127.0.0.1:8091 --fixture <path> --out <dir>
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from '../test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const opt = (name, fallback = '') => {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? fallback : process.argv[i + 1];
};
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const PROXY_URL = opt('proxy', 'http://127.0.0.1:8090').replace(/\/+$/, '');
const CONTROL_URL = opt('control', 'http://127.0.0.1:8091').replace(/\/+$/, '');
const FIXTURE_PATH = path.resolve(opt('fixture'));
const OUT = path.resolve(opt('out', path.join(ROOT, 'out', 'qa-pr34')));
const SHOTS = path.join(OUT, `screenshots-vw-${LABEL}`);
fs.mkdirSync(SHOTS, { recursive: true });
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa34-'));

const fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
const { items, member, openOrg } = fixture;
const EXT_ID = 'notchkey@notchkey.example';
const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';

async function until(fn, what, ms = 15000) {
  const end = Date.now() + ms;
  let lastErr = null;
  while (Date.now() < end) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      lastErr = e;
    }
    await sleep(80);
  }
  throw new Error(`timed out: ${what}${lastErr ? ` (${lastErr.message})` : ''}`);
}

const setProxyMode = async (mode) => {
  const r = await fetch(`${CONTROL_URL}/mode`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(mode),
  });
  if (!r.ok) throw new Error(`proxy /mode failed: ${r.status}`);
  return r.json();
};

async function startBrowser() {
  const srcExt = path.join(ROOT, 'dist', BROWSER === 'chrome' ? 'chrome' : 'firefox');
  const extDir = path.join(TMP, `ext-${BROWSER}`);
  fs.cpSync(srcExt, extDir, { recursive: true });
  const manifestPath = path.join(extDir, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.host_permissions = [...new Set([...(manifest.host_permissions || []), 'http://127.0.0.1/*'])];
  fs.writeFileSync(manifestPath, JSON.stringify(manifest));

  if (BROWSER === 'chrome') {
    const userDataDir = path.join(TMP, 'chrome-prof');
    fs.mkdirSync(userDataDir, { recursive: true });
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
      { stdio: ['ignore', 'ignore', 'pipe'] },
    );
    const wsUrl = await new Promise((resolve, reject) => {
      let buf = '';
      const t = setTimeout(() => reject(new Error('Chrome DevTools WS timeout')), 20000);
      proc.stderr.on('data', (d) => {
        buf += d.toString();
        const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      proc.on('exit', (code) => {
        clearTimeout(t);
        reject(new Error(`Chrome exited early: ${code}\n${buf}`));
      });
    });
    const browserCdp = new CDP(wsUrl);
    await browserCdp.open();
    const { id: extId } = await browserCdp.send('Extensions.loadUnpacked', { path: extDir });
    await until(async () => {
      const { targetInfos } = await browserCdp.send('Target.getTargets');
      return targetInfos.some(
        (t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`,
      );
    }, 'Chrome extension service worker');
    const { targetId } = await browserCdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await browserCdp.send('Target.attachToTarget', { targetId, flatten: true });
    await browserCdp.send('Page.enable', {}, sessionId);
    await browserCdp.send('Runtime.enable', {}, sessionId);
    await browserCdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 2, mobile: false },
      sessionId,
    );
    const loaded = browserCdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
    await browserCdp.send('Page.navigate', { url: `chrome-extension://${extId}/popup.html` }, sessionId);
    await loaded;
    await until(async () => {
      const r = await browserCdp.send(
        'Runtime.evaluate',
        { expression: `Boolean(document.querySelector('#app'))`, returnByValue: true },
        sessionId,
      );
      return r.result?.value === true;
    }, 'Chrome popup ready');

    return {
      async evalJs(expr) {
        const r = await browserCdp.send(
          'Runtime.evaluate',
          { expression: expr, awaitPromise: true, returnByValue: true },
          sessionId,
        );
        if (r.exceptionDetails) {
          throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'JS error');
        }
        return r.result?.value;
      },
      async screenshot(name) {
        const r = await browserCdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
        fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.data, 'base64'));
      },
      async stop() {
        browserCdp.close();
        proc.kill('SIGTERM');
        await sleep(300);
      },
    };
  }

  // Firefox / Firefox 140 ESR via BiDi
  const profileDir = path.join(TMP, 'ff-prof');
  fs.mkdirSync(profileDir, { recursive: true });
  // Open popup.html from the extension background so newer Firefox BiDi allows accessing the extension context.
  fs.appendFileSync(
    path.join(extDir, 'background.js'),
    `\n;(() => { const api = globalThis.browser ?? globalThis.chrome; api.tabs.create({ url: api.runtime.getURL('popup.html') }); })();\n`,
  );
  const prefs = [
    `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID }))});`,
    `user_pref("xpinstall.signatures.required", false);`,
    `user_pref("browser.shell.checkDefaultBrowser", false);`,
    `user_pref("browser.tabs.warnOnClose", false);`,
    `user_pref("browser.startup.page", 0);`,
  ].join('\n');
  fs.writeFileSync(path.join(profileDir, 'user.js'), prefs);

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--remote-debugging-port=0', '-profile', profileDir, 'about:blank'],
    {
      stdio: ['ignore', 'ignore', 'pipe'],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
    },
  );
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const t = setTimeout(() => reject(new Error('Firefox BiDi WS timeout')), 25000);
    proc.stderr.on('data', (d) => {
      buf += d.toString();
      const m = buf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(t);
        resolve(m[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(t);
      reject(new Error(`Firefox exited early: ${code}\n${buf}`));
    });
  });
  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  const context = await until(async () => {
    const { contexts } = await bidi.send('browsingContext.getTree', {});
    const found = contexts.find((c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'));
    return found ? found.context : null;
  }, 'Firefox popup tab', 20000);
  try {
    await bidi.send('browsingContext.setViewport', { context, viewport: { width: 400, height: 600 } });
  } catch {
    // Firefox 161 rejects setViewport on privileged extension contexts.
  }
  await until(async () => {
    const r = await bidi.send('script.evaluate', {
      expression: `Boolean(document.querySelector('#app'))`,
      target: { context },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    return r.type === 'success' && unwrapBiDiValue(r.result) === true;
  }, 'Firefox popup ready');

  return {
    async evalJs(expr) {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error(r.exceptionDetails?.text || 'BiDi JS exception');
      }
      return unwrapBiDiValue(r.result);
    },
    async screenshot(name) {
      const r = await bidi.send('browsingContext.captureScreenshot', { context });
      fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.data, 'base64'));
    },
    async stop() {
      bidi.close();
      proc.kill('SIGTERM');
      await sleep(300);
    },
  };
}

const results = [];
function record(name, pass, detail) {
  results.push({ name, pass, detail });
  console.log(`[${LABEL}] ${pass ? 'PASS' : 'FAIL'} ${name}: ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
}

const wantBackLabel = BROWSER === 'firefox' ? 'Back' : 'Back (Esc)';
const extSend = (msg) =>
  `(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    return await api.runtime.sendMessage(${JSON.stringify(msg)});
  })()`;

const b = await startBrowser();
try {
  // Helper: read popup text, tab count, and back label
  const text = () => b.evalJs(`document.body.innerText`);
  const backLabel = () =>
    b.evalJs(`(() => {
      const el = document.querySelector('[data-act=back]');
      return el ? { aria: el.getAttribute('aria-label'), title: el.getAttribute('title') } : null;
    })()`);
  const loginsCount = () =>
    b.evalJs(`(() => {
      const tab = document.querySelector('#tab-logins .num') || document.querySelector('#tab-logins');
      if (!tab) return null;
      const m = tab.textContent?.match(/\\d+/);
      return m ? Number(m[0]) : null;
    })()`);
  const setSearch = (q) =>
    b.evalJs(`(() => {
      const el = document.querySelector('#q');
      if (!el) return false;
      el.value = ${JSON.stringify(q)};
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    })()`);
  const clickOpenItem = (namePart) =>
    b.evalJs(`(() => {
      const btns = [...document.querySelectorAll('#list .row .open')];
      const match = btns.find((e) => e.textContent?.includes(${JSON.stringify(namePart)}));
      if (!match) return false;
      match.click();
      return true;
    })()`);
  const clickSel = (sel) =>
    b.evalJs(`(() => {
      const el = document.querySelector(${JSON.stringify(sel)});
      if (!el) return false;
      el.click();
      return true;
    })()`);

  // 1. Connect to real Vaultwarden 1.38.0 via proxy (host permission for 127.0.0.1 granted in temp manifest)
  const connRes = await b.evalJs(
    extSend({
      type: 'connect',
      serverUrl: PROXY_URL,
      email: member.email,
      masterPassword: member.password,
      stayDuration: '4h',
    }),
  );
  if (!connRes?.ok) throw new Error(`connect failed: ${JSON.stringify(connRes)}`);
  await b.evalJs(`location.reload(); true`);
  await sleep(300);
  await until(() => b.evalJs(`Boolean(document.querySelector('#list .row'))`), 'vault unlocked and list shown', 30000);
  await until(async () => (await loginsCount()) === 4, 'baseline logins count = 4', 10000);

  // Check 2a: Baseline open state
  const baseCount = await loginsCount();
  const baseHasOpen = await b.evalJs(`document.body.innerText.includes('Open Shared App')`);
  const baseHasPersonal = await b.evalJs(`document.body.innerText.includes('Personal QA App')`);
  record('2a-baseline-open', baseCount === 4 && baseHasOpen && baseHasPersonal, { baseCount, baseHasOpen, baseHasPersonal });

  // Open the shared item page
  const openedShared = await clickOpenItem('Open Shared App');
  if (!openedShared) throw new Error('Could not click Open Shared App');
  await until(() => b.evalJs(`Boolean(document.querySelector('#detail-scroll')) && document.body.innerText.includes('shared-open@example.test')`), 'shared item detail page');

  // Cross-check back label on item page, settings, generator
  const itemBack = await backLabel();
  record('1x-item-back-label', itemBack?.aria === wantBackLabel && itemBack?.title === wantBackLabel, { got: itemBack, want: wantBackLabel });

  // Check 2b: Keep shared item page OPEN, corrupt org key on proxy, trigger real sync
  await setProxyMode({ corruptOrgId: openOrg.id, blankOrgName: false, addOrphanCipher: false });
  const badSyncRes = await b.evalJs(extSend({ type: 'sync' }));
  if (!badSyncRes?.ok) throw new Error(`bad sync failed: ${JSON.stringify(badSyncRes)}`);

  // Wait for open shared item page to re-render with the closed-group warning
  await until(async () => {
    const t = await text();
    return t.includes('Can’t open shared logins from QA Open Collective.') || t.includes('This item is no longer in your vault');
  }, 'item page update after bad sync', 10000);
  const closedItemText = await text();
  const itemShowsClosedWarn = closedItemText.includes('Can’t open shared logins from QA Open Collective.');
  const itemShowsNoLonger = closedItemText.includes('This item is no longer in your vault');
  await b.screenshot('closed-item-page');
  record('2b-open-item-closed-warning', itemShowsClosedWarn && !itemShowsNoLonger, {
    itemShowsClosedWarn,
    itemShowsNoLonger,
    snippet: closedItemText.replace(/\s+/g, ' ').slice(0, 220),
  });

  // Go back to home screen and verify closed-group warning
  await clickSel('[data-act=back]');
  await until(() => b.evalJs(`Boolean(document.querySelector('#list'))`), 'home screen after back');
  await until(async () => (await text()).includes('Can’t open shared logins from QA Open Collective.'), 'home closed-group warning', 10000);
  const closedHomeText = await text();
  await b.screenshot('closed-home');
  record('2b-home-closed-warning', closedHomeText.includes('Can’t open shared logins from QA Open Collective.'), {
    snippet: closedHomeText.replace(/\s+/g, ' ').slice(0, 260),
  });

  // Check 3: Closed items excluded from search results, counts, copy, and reveal
  const closedCount = await loginsCount();
  await setSearch('ZebraSharedToken99');
  await sleep(350);
  const searchSharedDom = await b.evalJs(`document.querySelectorAll('#list .row').length`);
  const searchSharedCore = await b.evalJs(extSend({ type: 'queryCore', query: 'ZebraSharedToken99', pageUrl: 'https://personal.qa.test/login' }));
  const searchSharedCoreIds = searchSharedCore?.ok ? (searchSharedCore.matches || []).map((m) => m.id) : null;
  await setSearch('');
  await sleep(250);

  const revealOpenShared = await b.evalJs(extSend({ type: 'revealItemSecret', itemId: items.sharedOpen.id, target: { kind: 'password' } }));
  const copyOpenSharedUser = await b.evalJs(extSend({ type: 'copyItemValue', itemId: items.sharedOpen.id, target: { kind: 'username' } }));
  const copyOpenSharedPw = await b.evalJs(extSend({ type: 'copyItemValue', itemId: items.sharedOpen.id, target: { kind: 'password' } }));
  const revealHiddenShared = await b.evalJs(extSend({ type: 'revealItemSecret', itemId: items.sharedHidden.id, target: { kind: 'password' } }));
  const copyHiddenSharedPw = await b.evalJs(extSend({ type: 'copyItemValue', itemId: items.sharedHidden.id, target: { kind: 'password' } }));

  const check3Pass =
    closedCount === 2 &&
    searchSharedDom === 0 &&
    Array.isArray(searchSharedCoreIds) &&
    searchSharedCoreIds.length === 0 &&
    revealOpenShared?.ok === false &&
    copyOpenSharedUser?.ok === false &&
    copyOpenSharedPw?.ok === false &&
    revealHiddenShared?.ok === false &&
    copyHiddenSharedPw?.ok === false;

  record('3-closed-excluded-and-refused', check3Pass, {
    closedCount,
    searchSharedDom,
    searchSharedCoreIds,
    revealOpenShared: { ok: revealOpenShared?.ok, error: revealOpenShared?.error },
    copyOpenSharedUser: { ok: copyOpenSharedUser?.ok, error: copyOpenSharedUser?.error },
    copyOpenSharedPw: { ok: copyOpenSharedPw?.ok, error: copyOpenSharedPw?.error },
    revealHiddenShared: { ok: revealHiddenShared?.ok, error: revealHiddenShared?.error },
    copyHiddenSharedPw: { ok: copyHiddenSharedPw?.ok, error: copyHiddenSharedPw?.error },
  });

  // Check 2c: Personal logins still work while org is closed
  await setSearch('PersonalOKToken88');
  await sleep(350);
  const personalSearchRows = await b.evalJs(`document.querySelectorAll('#list .row').length`);
  await setSearch('');
  await sleep(250);
  const personalReveal = await b.evalJs(extSend({ type: 'revealItemSecret', itemId: items.personal.id, target: { kind: 'password' } }));
  const personalCopy = await b.evalJs(extSend({ type: 'copyItemValue', itemId: items.personal.id, target: { kind: 'password' } }));
  const personalOk =
    personalSearchRows === 1 &&
    personalReveal?.ok === true &&
    personalReveal?.value === items.personal.password &&
    personalCopy?.ok === true &&
    personalCopy?.value === items.personal.password;
  record('2c-personal-works-while-closed', personalOk, {
    personalSearchRows,
    revealMatch: personalReveal?.ok && personalReveal?.value === items.personal.password,
    copyMatch: personalCopy?.ok && personalCopy?.value === items.personal.password,
  });

  // Check 2d: Restore good sync -> item back ONCE with exact right values
  await setProxyMode({ corruptOrgId: null, blankOrgName: false, addOrphanCipher: false });
  const goodSyncRes = await b.evalJs(extSend({ type: 'sync' }));
  if (!goodSyncRes?.ok) throw new Error(`good sync failed: ${JSON.stringify(goodSyncRes)}`);
  await until(async () => (await loginsCount()) === 4, 'recovered logins count = 4', 10000);
  await sleep(200);
  const recHomeText = await text();
  const recWarnGone = !recHomeText.includes('Can’t open shared logins from QA Open Collective.');
  const recRowCount = await b.evalJs(`(() => {
    const btns = [...document.querySelectorAll('#list .row .open')];
    return btns.filter((e) => e.textContent?.includes('Open Shared App')).length;
  })()`);
  const recReveal = await b.evalJs(extSend({ type: 'revealItemSecret', itemId: items.sharedOpen.id, target: { kind: 'password' } }));
  const recCopyUser = await b.evalJs(extSend({ type: 'copyItemValue', itemId: items.sharedOpen.id, target: { kind: 'username' } }));
  await clickOpenItem('Open Shared App');
  await until(() => b.evalJs(`Boolean(document.querySelector('#detail-scroll')) && document.body.innerText.includes('shared-open@example.test')`), 'recovered shared detail page');
  await b.screenshot('recovered-item-page');
  const recOk =
    recWarnGone &&
    recRowCount === 1 &&
    recReveal?.ok === true &&
    recReveal?.value === items.sharedOpen.password &&
    recCopyUser?.ok === true &&
    recCopyUser?.value === items.sharedOpen.username;
  record('2d-recovered-once-right-values', recOk, {
    recWarnGone,
    recRowCount,
    passwordMatch: recReveal?.ok && recReveal?.value === items.sharedOpen.password,
    usernameMatch: recCopyUser?.ok && recCopyUser?.value === items.sharedOpen.username,
  });

  // Back label cross-check on Settings & Generator
  await clickSel('[data-act=back]');
  await until(() => b.evalJs(`Boolean(document.querySelector('[data-act=settings]'))`), 'home settings button');
  await clickSel('[data-act=settings]');
  await until(() => b.evalJs(`Boolean(document.querySelector('#theme, [data-act=signOut]'))`), 'settings screen');
  const settingsBack = await backLabel();
  record('1x-settings-back-label', settingsBack?.aria === wantBackLabel && settingsBack?.title === wantBackLabel, { got: settingsBack, want: wantBackLabel });
  await clickSel('[data-act=back]');
  await until(() => b.evalJs(`Boolean(document.querySelector('.foot [data-act=gen]'))`), 'home generator button');
  await clickSel('.foot [data-act=gen]');
  await until(() => b.evalJs(`Boolean(document.querySelector('[data-act=copyGen]:not(:disabled)'))`), 'generator screen');
  const genBack = await backLabel();
  record('1x-generator-back-label', genBack?.aria === wantBackLabel && genBack?.title === wantBackLabel, { got: genBack, want: wantBackLabel });
  await clickSel('[data-act=back]');
  await until(() => b.evalJs(`Boolean(document.querySelector('#list'))`), 'home before nameless check');

  // Check 2e: Nameless closed org + orphan cipher deduplicates "your organisation"
  await setProxyMode({ corruptOrgId: openOrg.id, blankOrgName: true, addOrphanCipher: true });
  const namelessSyncRes = await b.evalJs(extSend({ type: 'sync' }));
  if (!namelessSyncRes?.ok) throw new Error(`nameless sync failed: ${JSON.stringify(namelessSyncRes)}`);
  await until(async () => (await text()).includes('Can’t open shared logins from your organisation.'), 'nameless closed notice', 10000);
  const namelessText = await text();
  const occurrences = (namelessText.match(/your organisation/g) || []).length;
  const hasDouble = namelessText.includes('your organisation and your organisation');
  await b.screenshot('nameless-dedup-home');
  record('2e-nameless-dedup-once', occurrences === 1 && !hasDouble, {
    occurrences,
    hasDouble,
    snippet: namelessText.replace(/\s+/g, ' ').slice(0, 220),
  });
  await setProxyMode({ corruptOrgId: null, blankOrgName: false, addOrphanCipher: false });
} finally {
  await b.stop();
  fs.rmSync(TMP, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.pass);
fs.writeFileSync(path.join(OUT, `qa-pr34-vw-${LABEL}.json`), JSON.stringify({ label: LABEL, browser: BROWSER, results }, null, 2));
console.log(`SUMMARY vw-${LABEL}: ${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
