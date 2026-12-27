import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');

const args = process.argv.slice(2);
const ssIdx = args.indexOf('--screenshots');
const SCREENSHOT_DIR = ssIdx >= 0 ? path.resolve(args[ssIdx + 1]) : null;
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
const browserIdx = args.indexOf('--browser');
const TARGET_BROWSER = browserIdx >= 0 ? args[browserIdx + 1] : 'all';

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

let cryptoHelper = null;
async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'test-2d1-crypto-helper.mjs');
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
  cryptoHelper = await import(helperOut);
}

function base32Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

// Made-up test secrets for leak checks (generated dynamically)
const SECRETS = {
  fullPass: ' Ab1!<tag>Zy9? ',
  fullPassUpdated: 'Updated-Pass-88!',
  fullHidden: 'Hidden-Pin-7741',
  fullTotpKey: base32Encode(Buffer.from('HelloWorld')),
  fullNotes: 'Line one\nLine two <img src=x onerror=alert(1)>\nשלום עולם',
  repromptPass: 'Reprompt-Only-Pass-55!',
  repromptTotpKey: base32Encode(Buffer.from('1234567890')),
  sharedPass: 'Shared-Hidden-Pass-33!',
};

function makeTestExtCopy(srcDir) {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-2d1-ext-'));
  fs.cpSync(srcDir, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  // Only allow the local mock Vaultwarden server on 127.0.0.1 in headless test runs.
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  return copyDir;
}

function checkShippedBuildClean() {
  for (const [name, dir] of [
    ['chrome', DIST_CHROME],
    ['firefox', DIST_FIREFOX],
  ]) {
    const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
    assert(
      JSON.stringify(m.permissions) ===
        JSON.stringify(['storage', 'unlimitedStorage', 'alarms', 'activeTab']),
      `${name}: unexpected permissions ${JSON.stringify(m.permissions)}`,
    );
    assert(!m.host_permissions, `${name}: must not declare host_permissions`);
    assert(!m.content_scripts, `${name}: must not declare content_scripts`);
    const popupJs = fs.readFileSync(path.join(dir, 'popup.js'), 'utf8');
    assert(!popupJs.includes('__test'), `${name}: popup.js contains test hook`);
  }
  console.log('  [ok] Shipped builds keep exact permissions and contain zero test hooks');
}

async function startMockServer() {
  const email = 'detail2d1@example.test';
  const masterPassword = 'Detail-2d1-Master-Password!';
  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await cryptoHelper.deriveMasterKey(masterPassword, email, kdf);
  const stretched = await cryptoHelper.stretchMasterKey(mk);
  const loginHash = await cryptoHelper.hashMasterPassword(mk, masterPassword);
  const userKey = new Uint8Array(64).fill(0x52);
  const enc = (t) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(t), userKey);
  const wrappedUserKey = await cryptoHelper.encryptV1(userKey, stretched);

  async function buildInitialCiphers() {
    return [
      {
        id: 'full-1',
        type: 1,
        favorite: true,
        name: await enc('Atlas Banking'),
        notes: await enc(SECRETS.fullNotes),
        fields: [
          { name: await enc('Branch'), value: await enc('Northgate'), type: 0 },
          { name: await enc('Support PIN'), value: await enc(SECRETS.fullHidden), type: 1 },
        ],
        login: {
          username: await enc('mira.holt@atlas.example'),
          password: await enc(SECRETS.fullPass),
          totp: await enc(`otpauth://totp/Atlas?secret=${SECRETS.fullTotpKey}&period=3&digits=6`),
          passwordRevisionDate: '2025-11-11T00:00:00Z',
          fido2Credentials: [{ credentialId: 'fake-pk-1' }],
          uris: [
            { uri: await enc('https://atlas.example/signin'), match: null },
            { uri: await enc('http://legacy.atlas.example/login'), match: null },
          ],
        },
        deletedDate: null,
      },
      {
        id: 'reprompt-1',
        type: 1,
        reprompt: 1,
        name: await enc('Cloud Root'),
        login: {
          username: await enc('root@cloud.example'),
          password: await enc(SECRETS.repromptPass),
          totp: await enc(`otpauth://totp/Cloud?secret=${SECRETS.repromptTotpKey}&period=30&digits=6`),
          uris: [{ uri: await enc('https://cloud.example/console'), match: null }],
        },
        deletedDate: null,
      },
      {
        id: 'bad-totp-1',
        type: 1,
        name: await enc('Game Store'),
        login: {
          username: await enc('player@games.example'),
          password: await enc('Game-Pass-123!'),
          totp: await enc(`steam://${SECRETS.fullTotpKey}`),
          uris: [{ uri: await enc('https://games.example/login'), match: null }],
        },
        deletedDate: null,
      },
      {
        id: 'shared-noview-1',
        type: 1,
        organizationId: 'org-shared-1',
        viewPassword: false,
        name: await enc('Team Billing'),
        login: {
          username: await enc('billing@team.example'),
          password: await enc(SECRETS.sharedPass),
          uris: [{ uri: await enc('https://billing.example/'), match: null }],
        },
        deletedDate: null,
      },
      {
        id: 'card-1',
        type: 3,
        name: await enc('Everyday Card'),
        deletedDate: null,
      },
    ];
  }

  let ciphers = await buildInitialCiphers();

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString('utf8');
    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'POST' && url.pathname === '/identity/accounts/prelogin') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ kdf: kdf.kdf, kdfIterations: kdf.iterations }));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/identity/connect/token') {
      const form = new URLSearchParams(body);
      if (form.get('grant_type') === 'password') {
        if (form.get('username') !== email || form.get('password') !== loginHash) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          access_token: 'mock-access-2d1',
          refresh_token: 'mock-refresh-2d1',
          expires_in: 3600,
          token_type: 'Bearer',
          Key: wrappedUserKey,
          Kdf: kdf.kdf,
          KdfIterations: kdf.iterations,
        }),
      );
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/sync') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ profile: { email, key: wrappedUserKey }, ciphers }));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/untrusted-page') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><h1>Untrusted Page</h1></body></html>');
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  return {
    serverUrl: `http://127.0.0.1:${port}`,
    untrustedUrl: `http://localhost:${port}/untrusted-page`,
    email,
    masterPassword,
    async updateFullItem() {
      const target = ciphers.find((c) => c.id === 'full-1');
      if (target) {
        target.notes = await enc('Updated note from another device');
        target.login.password = await enc(SECRETS.fullPassUpdated);
      }
    },
    deleteFullItem() {
      ciphers = ciphers.filter((c) => c.id !== 'full-1');
    },
    async resetCiphers() {
      ciphers = await buildInitialCiphers();
    },
    close: () => new Promise((r) => server.close(r)),
  };
}

async function launchChrome(extDir, userDataDir) {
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
      '--enable-unsafe-extension-debugging',
      `--user-data-dir=${userDataDir}`,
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
  const deadline = Date.now() + 30000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Chrome did not start: ${stderrBuf}`);
  }
  const cdp = new CDP(wsUrl);
  await cdp.open();
  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });

  // Wait for service worker
  for (let i = 0; i < 60; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    if (targetInfos.some((t) => t.type === 'service_worker' && t.url.includes(extId))) break;
    await sleep(100);
  }

  async function attachTarget(targetId) {
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    const consoleLogs = [];
    const consoleErrors = [];
    cdp.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.sessionId === sessionId && m.method === 'Runtime.exceptionThrown') {
        consoleErrors.push(m.params?.exceptionDetails?.text || 'exception');
      }
      if (m.sessionId === sessionId && m.method === 'Runtime.consoleAPICalled') {
        consoleLogs.push((m.params?.args || []).map((a) => String(a.value ?? a.description ?? '')).join(' '));
      }
    });
    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(`Eval error: ${r.exceptionDetails.text || JSON.stringify(r.exceptionDetails)}`);
      }
      return r.result?.value;
    };
    const key = async (keyName, code = keyName) => {
      await cdp.send('Page.bringToFront', {}, sessionId);
      const map = { ArrowDown: 40, ArrowUp: 38, Enter: 13, Escape: 27, Tab: 9 };
      const vk = map[code] || map[keyName] || 0;
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: keyName, code, windowsVirtualKeyCode: vk }, sessionId);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: keyName, code, windowsVirtualKeyCode: vk }, sessionId);
    };
    const screenshot = async (name) => {
      if (!SCREENSHOT_DIR) return;
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, 'base64'));
    };
    const close = async () => {
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
    };
    return { targetId, sessionId, evalJs, key, screenshot, close, consoleLogs, consoleErrors };
  }

  async function openPopup() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const page = await attachTarget(targetId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 2, mobile: false },
      page.sessionId,
    );
    const loaded = cdp.waitForEvent('Page.loadEventFired', page.sessionId, 10000);
    await cdp.send('Page.navigate', { url: `chrome-extension://${extId}/popup.html` }, page.sessionId);
    await loaded;
    for (let i = 0; i < 60; i++) {
      const len = await page.evalJs('document.getElementById("app")?.innerHTML.length || 0');
      if (len > 20) break;
      await sleep(50);
    }
    return page;
  }

  async function openUrl(url) {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const page = await attachTarget(targetId);
    const loaded = cdp.waitForEvent('Page.loadEventFired', page.sessionId, 10000);
    await cdp.send('Page.navigate', { url }, page.sessionId);
    await loaded;
    return page;
  }

  async function stopServiceWorker() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
    if (!sw) return false;
    await cdp.send('Target.closeTarget', { targetId: sw.targetId });
    await sleep(250);
    return true;
  }

  async function testOtherExtensionBlocked() {
    const otherDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-other-ext-'));
    try {
      fs.writeFileSync(
        path.join(otherDir, 'manifest.json'),
        JSON.stringify({
          manifest_version: 3,
          name: 'Other Extension',
          version: '0.0.1',
        }),
      );
      fs.writeFileSync(path.join(otherDir, 'probe.html'), '<!doctype html><html><body>probe</body></html>');
      const { id: otherId } = await cdp.send('Extensions.loadUnpacked', { path: otherDir });
      const page = await openUrl(`chrome-extension://${otherId}/probe.html`);
      const res = await page.evalJs(`(async () => {
        try {
          const r = await chrome.runtime.sendMessage(${JSON.stringify(extId)}, { type: 'getItemDetail', itemId: 'full-1' });
          return { ok: true, r };
        } catch (e) {
          return { ok: false, err: String(e) };
        }
      })()`);
      await page.close();
      assert(!res.ok || res.r === undefined, `Another extension must be rejected, got: ${JSON.stringify(res)}`);
    } finally {
      fs.rmSync(otherDir, { recursive: true, force: true });
    }
  }

  async function stop() {
    cdp.close();
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return {
    name: 'chrome',
    extId,
    openPopup,
    openUrl,
    stopServiceWorker,
    testOtherExtensionBlocked,
    stop,
  };
}

async function launchFirefox(extDir, profileDir) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID }))});`,
      `user_pref("extensions.eventPages.enabled", true);`,
      `user_pref("xpinstall.signatures.required", false);`,
    ].join('\n') + '\n',
  );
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
  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  async function chromeEval(expr) {
    const { contexts } = await bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
    const main = contexts.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
    assert(main, 'Firefox main window not found');
    const r = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context: main.context },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') throw new Error(`Firefox chrome eval error: ${r.exceptionDetails?.text}`);
    return unwrapBiDiValue(r.result);
  }

  async function pageIn(context) {
    const consoleLogs = [];
    const consoleErrors = [];
    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') throw new Error(`Firefox eval error: ${r.exceptionDetails?.text}`);
      return unwrapBiDiValue(r.result);
    };
    const key = async (keyName, code = keyName) => {
      await chromeEval(`(async () => {
        const tab = gBrowser.tabs.find((t) => t.linkedBrowser.currentURI.spec.endsWith('/popup.html'));
        if (tab) { gBrowser.selectedTab = tab; window.focus(); tab.linkedBrowser.focus(); }
        await new Promise((r) => setTimeout(r, 60));
        const tip = Cc['@mozilla.org/text-input-processor;1'].createInstance(Ci.nsITextInputProcessor);
        if (!tip.beginInputTransactionForTests(window)) throw new Error('no input transaction');
        const map = { ArrowDown: 40, ArrowUp: 38, Enter: 13, Escape: 27, Tab: 9 };
        const ev = new KeyboardEvent('', { key: ${JSON.stringify(keyName)}, code: ${JSON.stringify(code)}, keyCode: map[${JSON.stringify(keyName)}] || 0 });
        tip.keydown(ev);
        tip.keyup(ev);
      })()`);
    };
    const screenshot = async (name) => {
      if (!SCREENSHOT_DIR) return;
      const { data } = await bidi.send('browsingContext.captureScreenshot', { context });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, 'base64'));
    };
    const close = async () => {
      await bidi.send('browsingContext.close', { context }).catch(() => {});
    };
    await bidi
      .send('browsingContext.setViewport', { context, viewport: { width: 400, height: 600 }, devicePixelRatio: 2 })
      .catch(() => {});
    return { context, evalJs, key, screenshot, close, consoleLogs, consoleErrors };
  }

  async function openPopup() {
    const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.navigate', {
      context,
      url: `moz-extension://${EXT_UUID}/popup.html`,
      wait: 'complete',
    });
    const page = await pageIn(context);
    for (let i = 0; i < 60; i++) {
      const len = await page.evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return page;
  }

  async function openUrl(url) {
    const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.navigate', { context, url, wait: 'complete' });
    return pageIn(context);
  }

  async function stop() {
    bidi.close();
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return {
    name: 'firefox',
    extId: EXT_ID,
    openPopup,
    openUrl,
    stopServiceWorker: null,
    testOtherExtensionBlocked: null,
    stop,
  };
}

async function waitFor(fn, msg, timeoutMs = 10000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const val = await fn();
    if (val) return val;
    await sleep(80);
  }
  throw new Error(`Timed out waiting for: ${msg}`);
}

async function assertNoSecretsInPageAndStorage(page, forbiddenList, label) {
  const dump = await page.evalJs(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    const loc = await api.storage.local.get(null).catch(() => ({}));
    const ses = await api.storage.session.get(null).catch(() => ({}));
    return {
      html: document.documentElement.innerHTML,
      title: document.title,
      loc: JSON.stringify(loc),
      ses: JSON.stringify(ses),
    };
  })()`);
  const logs = page.consoleLogs.join('\n');
  for (const secret of forbiddenList) {
    if (!secret) continue;
    assert(!dump.html.includes(secret), `${label}: DOM leaked secret`);
    assert(!dump.title.includes(secret), `${label}: title leaked secret`);
    assert(!dump.loc.includes(secret), `${label}: storage.local leaked secret`);
    assert(!dump.ses.includes(secret), `${label}: storage.session leaked secret`);
    assert(!logs.includes(secret), `${label}: console leaked secret`);
  }
}

async function setTheme(page, theme) {
  await page.evalJs(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    await api.runtime.sendMessage({ type: 'setTheme', theme: ${JSON.stringify(theme)} });
    document.documentElement.dataset.theme = ${JSON.stringify(theme)};
  })()`);
  await sleep(100);
}

async function runSuite(browser, mock) {
  const bname = browser.name;
  console.log(`\n=== Running Step 2d1 browser tests on ${bname} ===`);
  const popup = await browser.openPopup();

  // Connect & unlock via runtime (avoids interactive host-permission dialog in headless browsers)
  const connRes = await popup.evalJs(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    let r = await api.runtime.sendMessage({
      type: 'connect',
      serverUrl: ${JSON.stringify(mock.serverUrl)},
      email: ${JSON.stringify(mock.email)},
      masterPassword: ${JSON.stringify(mock.masterPassword)},
      stayDuration: '12h',
    });
    if (r?.ok && r.state?.screen === 'syncing') {
      r = await api.runtime.sendMessage({ type: 'sync' });
    }
    return { ok: Boolean(r?.ok), screen: r?.state?.screen ?? null, error: r?.error ?? null };
  })()`);
  assert(connRes?.ok && connRes.screen === 'unlocked', `${bname} connect failed: ${JSON.stringify(connRes)}`);
  await popup.evalJs('location.reload()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} home unlocked`, 20000);

  // 1. Open Atlas Banking via keyboard (ArrowDown + Enter) and check detail hidden state
  await popup.evalJs('document.getElementById("q").focus()');
  await popup.key('ArrowDown');
  await popup.key('Enter');
  await waitFor(
    () => popup.evalJs('Boolean(document.getElementById("detail-totp-code"))'),
    `${bname} detail loaded with TOTP`,
  );

  // Verify TOTP key, password, and hidden field are NOT in DOM/storage/console before Show
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullHidden, SECRETS.fullTotpKey],
    `${bname} detail before Show`,
  );

  // Check HTML-escaped notes, RTL, No HTTPS badge, passkey message, revision date
  const initialCheck = await popup.evalJs(`(() => ({
    h1: document.querySelector('h1')?.textContent,
    hasNoHttps: document.body.textContent.includes('No HTTPS'),
    hasPasskey: document.body.textContent.includes('This login has a passkey. notchkey can’t use passkeys yet.'),
    hasRevDate: document.body.textContent.includes('11 November 2025'),
    hasImgTag: Boolean(document.querySelector('img')),
    notesText: document.querySelector('.detail-notes')?.textContent || '',
    totpCode: document.getElementById('detail-totp-code')?.textContent || '',
  }))()`);
  assert(initialCheck.h1 === 'Atlas Banking', `${bname} wrong h1: ${initialCheck.h1}`);
  assert(initialCheck.hasNoHttps, `${bname} missing No HTTPS tag`);
  assert(initialCheck.hasPasskey, `${bname} missing passkey message`);
  assert(initialCheck.hasRevDate, `${bname} missing revision date`);
  assert(!initialCheck.hasImgTag, `${bname} HTML injection in notes!`);
  assert(initialCheck.notesText.includes('<img src=x'), `${bname} escaped HTML text missing`);
  assert(/^\d{3} \d{3}$/.test(initialCheck.totpCode), `${bname} bad TOTP format: ${initialCheck.totpCode}`);

  // Screenshots: detail hidden light & dark
  await setTheme(popup, 'light');
  await popup.screenshot(`${bname}-detail-hidden-light`);
  await setTheme(popup, 'dark');
  await popup.screenshot(`${bname}-detail-hidden-dark`);
  await setTheme(popup, 'light');

  // 2. Live 2FA code turnover (3s period)
  const firstCode = initialCheck.totpCode;
  await waitFor(
    async () => {
      const cur = await popup.evalJs('document.getElementById("detail-totp-code")?.textContent || ""');
      return cur && cur !== firstCode;
    },
    `${bname} 2FA code turnover`,
    6000,
  );
  console.log(`  [ok] ${bname}: live 2FA code turned over cleanly`);

  // 3. Show password -> verify focus stays, leading/trailing spaces visible, symbols/digits marked
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(
    () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1!")'),
    `${bname} password revealed`,
  );
  const shownCheck = await popup.evalJs(`(() => ({
    text: document.getElementById('detail-pw-val')?.textContent,
    activeAct: document.activeElement?.getAttribute('data-act'),
    edgeSpaces: document.querySelectorAll('#detail-pw-val .pw-sp').length,
    digits: document.querySelectorAll('#detail-pw-val .d').length,
    symbols: document.querySelectorAll('#detail-pw-val .s').length,
  }))()`);
  assert(shownCheck.text === SECRETS.fullPass, `${bname} revealed password mismatch`);
  assert(shownCheck.activeAct === 'togglePassword', `${bname} focus did not stay on Show/Hide`);
  assert(shownCheck.edgeSpaces === 2, `${bname} expected 2 edge spaces, got ${shownCheck.edgeSpaces}`);
  assert(shownCheck.digits >= 2 && shownCheck.symbols >= 2, `${bname} missing digit/symbol styling`);
  // Hidden custom field must still NOT be present when only password is shown
  await assertNoSecretsInPageAndStorage(popup, [SECRETS.fullHidden, SECRETS.fullTotpKey], `${bname} only password shown`);

  // Screenshots: detail shown light & dark
  await setTheme(popup, 'light');
  await popup.screenshot(`${bname}-detail-shown-light`);
  await setTheme(popup, 'dark');
  await popup.screenshot(`${bname}-detail-shown-dark`);
  await setTheme(popup, 'light');

  // 4. Hide password -> verify secret gone from DOM/storage/console & focus stays
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(
    () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent === "••••••••••••"'),
    `${bname} password hidden`,
  );
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullHidden, SECRETS.fullTotpKey],
    `${bname} after Hide`,
  );
  console.log(`  [ok] ${bname}: show/hide password keeps focus and wipes secret`);

  // 5. Chrome SW stop + retry once on Show password
  if (browser.stopServiceWorker) {
    await browser.stopServiceWorker();
    await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
    await waitFor(
      () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1!")'),
      `${bname} password revealed after SW stop`,
    );
    await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
    console.log(`  [ok] ${bname}: recovered cleanly after background service worker stop`);
  }

  // 6. Sync while item is open: changed item updates & hides old password
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(
    () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1!")'),
    `${bname} password shown before sync`,
  );
  await mock.updateFullItem();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    () => popup.evalJs('document.querySelector(".detail-notes")?.textContent === "Updated note from another device"'),
    `${bname} updated notes after sync`,
  );
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullPassUpdated, SECRETS.fullTotpKey],
    `${bname} after sync update`,
  );
  console.log(`  [ok] ${bname}: sync while open updated item and hid old password`);

  // 7. Sync while item is open: deleted item shows not available and wipes secrets
  await mock.deleteFullItem();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("This item is no longer in your vault.")'),
    `${bname} deleted item notice`,
  );
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullPassUpdated, SECRETS.fullNotes, SECRETS.fullTotpKey],
    `${bname} after sync delete`,
  );
  await mock.resetCiphers();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    () => popup.evalJs('!document.querySelector(".spin")'),
    `${bname} sync after reset finished`,
  );

  // 8. Esc goes back to home and wipes secrets
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back to home`);
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullHidden, SECRETS.fullNotes, SECRETS.fullTotpKey],
    `${bname} after Back`,
  );

  // 9. Reprompt flow on Cloud Root
  await waitFor(
    () => popup.evalJs('Boolean(document.querySelector(\'[data-x="reprompt-1"]\'))'),
    `${bname} reprompt-1 row visible`,
  );
  await popup.evalJs('document.querySelector(\'[data-x="reprompt-1"]\').click()');
  await waitFor(
    () =>
      popup.evalJs(
        'document.querySelector("h1")?.textContent === "Cloud Root" && Boolean(document.querySelector("[data-act=togglePassword]"))',
      ),
    `${bname} reprompt item loaded`,
  );
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("rmp"))'), `${bname} reprompt prompt opened`);

  await setTheme(popup, 'light');
  await popup.screenshot(`${bname}-detail-reprompt-light`);
  await setTheme(popup, 'dark');
  await popup.screenshot(`${bname}-detail-reprompt-dark`);
  await setTheme(popup, 'light');

  // Wrong password first
  await popup.evalJs(`(() => {
    document.getElementById('rmp').value = 'wrong-master';
    document.getElementById('rf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(
    () => popup.evalJs('document.getElementById("rmpe")?.textContent.includes("didn’t match")'),
    `${bname} wrong reprompt password error`,
  );
  await sleep(1100); // backoff cooldown

  // Correct password
  await popup.evalJs(`(() => {
    document.getElementById('rmp').value = ${JSON.stringify(mock.masterPassword)};
    document.getElementById('rf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(
    () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent === ' + JSON.stringify(SECRETS.repromptPass)),
    `${bname} reprompt unlocked password`,
  );
  console.log(`  [ok] ${bname}: reprompt verified locally and revealed password`);

  // 10. Two popups open: lock in popup 2 -> popup 1 locks and wipes secrets
  const popup2 = await browser.openPopup();
  await waitFor(() => popup2.evalJs('Boolean(document.querySelector("[data-act=lock]"))'), `${bname} popup2 ready`);
  await popup2.evalJs('document.querySelector("[data-act=lock]").click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), `${bname} popup1 locked after popup2 lock`);
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.repromptPass, SECRETS.repromptTotpKey, SECRETS.fullPass, SECRETS.fullTotpKey],
    `${bname} after lock from second popup`,
  );
  await popup2.close();
  console.log(`  [ok] ${bname}: second popup lock wiped first popup secrets`);

  // Unlock again to check bad TOTP, shared viewPassword: false, and card basic page
  await popup.evalJs(`(() => {
    document.getElementById('mp').value = ${JSON.stringify(mock.masterPassword)};
    document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} re-unlocked`, 20000);

  // Bad TOTP item
  await waitFor(
    () => popup.evalJs('Boolean(document.querySelector(\'[data-x="bad-totp-1"]\'))'),
    `${bname} bad-totp-1 row visible`,
  );
  await popup.evalJs('document.querySelector(\'[data-x="bad-totp-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("This 2FA key can’t be used here")'),
    `${bname} bad totp message`,
  );
  await setTheme(popup, 'light');
  await popup.screenshot(`${bname}-detail-bad-totp-light`);
  await setTheme(popup, 'dark');
  await popup.screenshot(`${bname}-detail-bad-totp-dark`);
  await setTheme(popup, 'light');
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from bad totp`);

  // Shared viewPassword: false item
  await waitFor(
    () => popup.evalJs('Boolean(document.querySelector(\'[data-x="shared-noview-1"]\'))'),
    `${bname} shared-noview-1 row visible`,
  );
  await popup.evalJs('document.querySelector(\'[data-x="shared-noview-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("doesn’t let you see the password")'),
    `${bname} viewPassword false message`,
  );
  await assertNoSecretsInPageAndStorage(popup, [SECRETS.sharedPass], `${bname} shared viewPassword false`);
  await setTheme(popup, 'light');
  await popup.screenshot(`${bname}-detail-shared-noview-light`);
  await setTheme(popup, 'dark');
  await popup.screenshot(`${bname}-detail-shared-noview-dark`);
  await setTheme(popup, 'light');
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from shared`);

  // 11. Untrusted web page cannot query background
  const webPage = await browser.openUrl(mock.untrustedUrl);
  const webRes = await webPage.evalJs(`(async () => {
    const rt = globalThis.chrome?.runtime || globalThis.browser?.runtime;
    if (!rt || !rt.sendMessage) return { blocked: true };
    try {
      const r = await rt.sendMessage(${JSON.stringify(browser.extId)}, { type: 'getItemDetail', itemId: 'full-1' });
      return { blocked: r === undefined };
    } catch {
      return { blocked: true };
    }
  })()`);
  assert(webRes.blocked, `${bname}: untrusted web page must not reach background`);
  await webPage.close();
  console.log(`  [ok] ${bname}: untrusted web page rejected`);

  if (browser.testOtherExtensionBlocked) {
    await browser.testOtherExtensionBlocked();
    console.log(`  [ok] ${bname}: another extension rejected`);
  }

  assert(popup.consoleErrors.length === 0, `${bname} console errors: ${popup.consoleErrors.join('; ')}`);
  await popup.close();
}

await loadCryptoHelper();
checkShippedBuildClean();
const mock = await startMockServer();

try {
  if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'chrome') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-2d1-chrome-'));
    const extCopy = makeTestExtCopy(DIST_CHROME);
    const chrome = await launchChrome(extCopy, dir);
    try {
      await runSuite(chrome, mock);
    } finally {
      await chrome.stop();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(extCopy, { recursive: true, force: true });
    }
  }
  if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'firefox') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-2d1-firefox-'));
    const extCopy = makeTestExtCopy(DIST_FIREFOX);
    const ff = await launchFirefox(extCopy, dir);
    try {
      await runSuite(ff, mock);
    } finally {
      await ff.stop();
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(extCopy, { recursive: true, force: true });
    }
  }
} finally {
  await mock.close();
}

console.log('\nALL STEP 2D1 BROWSER TESTS PASSED');
