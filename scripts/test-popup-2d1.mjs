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
  fullPass: ' Ab1żóe\u0301_.,!<tag>Zy9? ',
  fullPassUpdated: 'Updated-Pass-88!',
  fullHidden: 'Hidden-Pin-7741',
  fullTotpKey: base32Encode(Buffer.from('HelloWorld')),
  altTotpKey: base32Encode(Buffer.from('9876543210')),
  fullNotes:
    'Line one\nLine two <img src=x onerror=alert(1)>\nשלום עולם\nRecovery instructions: keep offline.\nSupport hours: 09:00-17:00 UTC.\nBranch code: Northgate-44.',
  repromptPass: 'Reprompt-Only-Pass-55!',
  repromptHidden: 'Reprompt-Hidden-9942',
  repromptTotpKey: base32Encode(Buffer.from('1234567890')),
  sharedPass: 'Shared-Hidden-Pass-33!',
  badChecksumUri: 'https://tampered.atlas.example/phish',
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

function assertPngDimensions(buf, label) {
  // PNG IHDR width/height live at bytes 16..23 (big-endian uint32).
  assert(buf.length > 24 && buf.toString('ascii', 1, 4) === 'PNG', `${label}: not a PNG`);
  const w = buf.readUInt32BE(16);
  const h = buf.readUInt32BE(20);
  const valid = (w === 400 && h === 600) || (w === 800 && h === 1200);
  assert(valid, `${label}: expected 400x600 (or 800x1200 @2x) PNG, got ${w}x${h}`);
}

function checkShippedBuildClean() {
  for (const [name, dir] of [
    ['chrome', DIST_CHROME],
    ['firefox', DIST_FIREFOX],
  ]) {
    const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
    const expectedPerms =
      name === 'chrome'
        ? ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting', 'offscreen']
        : ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting'];
    assert(
      JSON.stringify(m.permissions) === JSON.stringify(expectedPerms),
      `${name}: unexpected permissions ${JSON.stringify(m.permissions)}`,
    );
    if (name !== 'chrome') {
      assert(!m.permissions.includes('offscreen'), `${name}: must not request offscreen`);
    }
    for (const opt of ['clipboardRead', 'clipboardWrite', 'contextMenus', 'idle']) {
      assert(!m.permissions.includes(opt), `${name}: must not request ${opt} at install`);
    }
    assert(
      JSON.stringify(m.host_permissions) === JSON.stringify(['https://*/*', 'http://*/*']),
      `${name}: unexpected host_permissions ${JSON.stringify(m.host_permissions)}`,
    );
    assert(!m.host_permissions.includes('<all_urls>'), `${name}: must not include <all_urls>`);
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
          // Normal 30 s period for all screenshots & standard checks
          totp: await enc(`otpauth://totp/Atlas?secret=${SECRETS.fullTotpKey}&period=30&digits=6`),
          passwordRevisionDate: '2025-11-11T00:00:00Z',
          fido2Credentials: [{ credentialId: 'fake-pk-1' }],
          uris: [
            { uri: await enc('https://atlas.example/signin'), match: null },
            { uri: await enc('http://legacy.atlas.example/login'), match: null },
            { uri: await enc('atlas.example'), match: null },
            { uri: await enc('androidapp://com.atlas.bank'), match: null },
            {
              uri: await enc(SECRETS.badChecksumUri),
              match: null,
              uriChecksum: await enc('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
            },
          ],
        },
        deletedDate: null,
      },
      {
        id: 'totp-fast-1',
        type: 1,
        name: await enc('Fast Turnover'),
        login: {
          username: await enc('fast@turnover.example'),
          password: await enc('Fast-Pass-1!'),
          totp: await enc(`otpauth://totp/Fast?secret=${SECRETS.fullTotpKey}&period=3&digits=6`),
          uris: [{ uri: await enc('https://turnover.example/'), match: null }],
        },
        deletedDate: null,
      },
      {
        id: 'reprompt-1',
        type: 1,
        reprompt: 1,
        name: await enc('Cloud Root'),
        notes: await enc(
          Array.from({ length: 14 }, (_, i) => `Operations note line ${i + 1}: keep access strictly audited.`).join('\n'),
        ),
        fields: [
          { name: await enc('Recovery PIN'), value: await enc(SECRETS.repromptHidden), type: 1 },
        ],
        login: {
          username: await enc('root@cloud.example'),
          password: await enc(SECRETS.repromptPass),
          totp: await enc(`otpauth://totp/Cloud?secret=${SECRETS.repromptTotpKey}&period=30&digits=6`),
          uris: [{ uri: await enc('https://cloud.example/console'), match: null }],
        },
        deletedDate: null,
      },
      {
        id: 'empty-1',
        type: 1,
        name: await enc('Bare Login'),
        login: {},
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
        id: 'damaged-1',
        type: 1,
        name: '2.corrupted|notvalid|mac',
        login: {
          username: '2.corrupted|notvalid|mac',
          password: '2.corrupted|notvalid|mac',
          uris: [],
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
    async updateFastTotpKey() {
      const target = ciphers.find((c) => c.id === 'totp-fast-1');
      if (target) {
        target.login.totp = await enc(`otpauth://totp/Fast?secret=${SECRETS.altTotpKey}&period=30&digits=6`);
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
      const buf = Buffer.from(data, 'base64');
      assertPngDimensions(buf, name);
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), buf);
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
    // After a 30 s wait Chrome may have already idle-terminated the SW; either way it is stopped.
    if (!sw) return true;
    await cdp.send('Target.closeTarget', { targetId: sw.targetId });
    await sleep(250);
    return true;
  }

  async function testOtherExtensionBlocked() {
    const otherDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-other-ext-'));
    try {
      fs.writeFileSync(
        path.join(otherDir, 'manifest.json'),
        JSON.stringify({ manifest_version: 3, name: 'Other Extension', version: '0.0.1' }),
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
      try { fs.rmSync(otherDir, { recursive: true, force: true }); } catch {}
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
  const OTHER_ID = 'other-probe@notchkey.example';
  const OTHER_UUID = '11112222-3333-4444-5555-666677778888';
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID, [OTHER_ID]: OTHER_UUID }))});`,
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
      // Clip to exact 400x600 popup box so Firefox screenshots match Chrome's 400x600 frame.
      const { data } = await bidi.send('browsingContext.captureScreenshot', {
        context,
        clip: { type: 'box', x: 0, y: 0, width: 400, height: 600 },
      });
      const buf = Buffer.from(data, 'base64');
      assertPngDimensions(buf, name);
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), buf);
    };
    const close = async () => {
      await bidi.send('browsingContext.close', { context }).catch(() => {});
    };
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

  async function stopServiceWorker() {
    try {
      const stopped = await chromeEval(`(async () => {
        const policy = WebExtensionPolicy.getByID(${JSON.stringify(EXT_ID)});
        const ext = policy?.extension;
        if (!ext || typeof ext.terminateBackground !== 'function') return false;
        await ext.terminateBackground({ disableResetIdleForTest: false });
        return true;
      })()`);
      await sleep(250);
      return Boolean(stopped);
    } catch {
      return false;
    }
  }

  async function testOtherExtensionBlocked() {
    const otherDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-other-ff-'));
    try {
      fs.writeFileSync(
        path.join(otherDir, 'manifest.json'),
        JSON.stringify({
          manifest_version: 3,
          name: 'Other Extension',
          version: '0.0.1',
          browser_specific_settings: { gecko: { id: OTHER_ID } },
        }),
      );
      fs.writeFileSync(path.join(otherDir, 'probe.html'), '<!doctype html><html><body>probe</body></html>');
      await bidi.send('webExtension.install', { extensionData: { type: 'path', path: otherDir } });
      const page = await openUrl(`moz-extension://${OTHER_UUID}/probe.html`);
      const res = await page.evalJs(`(async () => {
        try {
          const r = await browser.runtime.sendMessage(${JSON.stringify(EXT_ID)}, { type: 'getItemDetail', itemId: 'full-1' });
          return { ok: true, r };
        } catch (e) {
          return { ok: false, err: String(e) };
        }
      })()`);
      await page.close();
      assert(!res.ok || res.r === undefined, `Firefox: another extension must be rejected, got: ${JSON.stringify(res)}`);
    } finally {
      try { fs.rmSync(otherDir, { recursive: true, force: true }); } catch {}
    }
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
    stopServiceWorker,
    testOtherExtensionBlocked,
    stop,
  };
}

async function waitFor(fn, msg, timeoutMs = 10000, onTimeout = null) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const val = await fn();
    if (val) return val;
    await sleep(80);
  }
  const extra = onTimeout ? ` (${await onTimeout().catch((e) => `diag failed: ${e.message}`)})` : '';
  throw new Error(`Timed out waiting for: ${msg}${extra}`);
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

async function shotBothThemes(page, prefix) {
  await setTheme(page, 'light');
  await page.screenshot(`${prefix}-light`);
  await setTheme(page, 'dark');
  await page.screenshot(`${prefix}-dark`);
  await setTheme(page, 'light');
}

async function runSuite(browser, mock) {
  const bname = browser.name;
  console.log(`\n=== Running Step 2d1 browser tests on ${bname} ===`);
  const popup = await browser.openPopup();

  // Connect & unlock via runtime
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
  await popup.evalJs('window.__beforeReload = true; location.reload()');
  await waitFor(
    () =>
      popup.evalJs(
        '!window.__beforeReload && document.readyState === "complete" && Boolean(document.getElementById("q")) && Boolean(document.querySelector(\'[data-x="full-1"]\'))',
      ),
    `${bname} home unlocked`,
    20000,
  );
  // Wait for the initial refreshCurrentTab() IPC to settle; otherwise its null -> popup.html
  // transition calls resetSelectionForSiteChange() and clears ArrowDown's selection before Enter.
  await popup.evalJs(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    if (api.tabs?.query) await api.tabs.query({ active: true, currentWindow: true }).catch(() => {});
    await new Promise((r) => setTimeout(r, 0));
  })()`);

  // 1. Capture Loading state screenshot & prove late reply for old item is dropped
  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origSendMessage = orig;
    window.__heldDetail = null;
    window.__holdNextDetail = true;
    window.__detailMsgs = [];
    window.__inFlightQueryCore = 0;
    window.__queryCoreCount = 0;
    window.__inFlightSaveStatus = 0;
    window.__saveStatusCount = 0;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg?.type) window.__detailMsgs.push({ type: msg.type, itemId: msg.itemId ?? null });
      const isQueryCore = msg?.type === 'queryCore';
      const isSaveStatus = msg?.type === 'saveStatus';
      if (isQueryCore) {
        window.__queryCoreCount++;
        window.__inFlightQueryCore++;
      }
      if (isSaveStatus) {
        window.__saveStatusCount++;
        window.__inFlightSaveStatus++;
      }
      let out;
      if (window.__holdNextDetail && msg && msg.type === 'getItemDetail' && msg.itemId === 'full-1') {
        window.__holdNextDetail = false;
        out = new Promise((resolve) => {
          window.__heldDetail = () => orig(msg, ...rest).then(resolve);
        });
      } else {
        try {
          out = orig(msg, ...rest);
        } catch (err) {
          if (isQueryCore) window.__inFlightQueryCore--;
          if (isSaveStatus) window.__inFlightSaveStatus--;
          throw err;
        }
      }
      if (isQueryCore || isSaveStatus) {
        Promise.resolve(out)
          .finally(() => {
            if (isQueryCore) window.__inFlightQueryCore--;
            if (isSaveStatus) window.__inFlightSaveStatus--;
          })
          .catch(() => {});
      }
      return out;
    };
  })()`);
  const loadingDiag = () =>
    popup.evalJs(`JSON.stringify({
      url: location.href,
      rs: document.readyState,
      active: document.activeElement?.id || document.activeElement?.tagName || null,
      cur: document.querySelector('.row.cur')?.dataset?.itemId || null,
      hasFull1: Boolean(document.querySelector('[data-x="full-1"]')),
      hold: window.__holdNextDetail,
      held: Boolean(window.__heldDetail),
      inFlightQueryCore: window.__inFlightQueryCore,
      queryCoreCount: window.__queryCoreCount,
      inFlightSaveStatus: window.__inFlightSaveStatus,
      saveStatusCount: window.__saveStatusCount,
      msgs: window.__detailMsgs,
    })`);
  const waitBootIpcSettled = async (waitForFirstMs = 300) => {
    const start = Date.now();
    while (Date.now() - start < waitForFirstMs) {
      const s = await popup.evalJs(`({
        qc: window.__queryCoreCount,
        ifQc: window.__inFlightQueryCore,
        ss: window.__saveStatusCount,
        ifSs: window.__inFlightSaveStatus,
      })`);
      if (s.ss > 0 && s.ifQc === 0 && s.ifSs === 0) break;
      await sleep(25);
    }
    await waitFor(
      () => popup.evalJs('window.__inFlightQueryCore === 0 && window.__inFlightSaveStatus === 0'),
      `${bname} boot queryCore/saveStatus settled`,
      10000,
      loadingDiag,
    );
  };
  await waitBootIpcSettled();
  // Boot's refreshCurrentTab() may resolve after our initial tabs.query and call
  // resetSelectionForSiteChange(), clearing .row.cur and firing queryCore. Retry only
  // when a new queryCore actually fired during the attempt.
  let loadingShown = false;
  for (let attempt = 0; attempt < 3; attempt++) {
    const beforeQc = await popup.evalJs('window.__queryCoreCount');
    await popup.evalJs('document.getElementById("q").focus()');
    await popup.key('ArrowDown');
    const selected = await waitFor(
      () =>
        popup.evalJs(`(() => {
          if (document.querySelector('.row.cur')?.dataset?.itemId === 'full-1') return 'selected';
          if (window.__queryCoreCount > ${beforeQc}) return 'reset';
          return '';
        })()`),
      `${bname} full-1 selected after ArrowDown`,
      10000,
      loadingDiag,
    );
    if (selected === 'reset') {
      await waitBootIpcSettled(100);
      continue;
    }
    await popup.key('Enter');
    const opened = await waitFor(
      () =>
        popup.evalJs(`(() => {
          if (document.querySelector('.detail-loading')) return 'loading';
          if (window.__holdNextDetail && window.__queryCoreCount > ${beforeQc}) return 'reset';
          return '';
        })()`),
      `${bname} loading state visible`,
      10000,
      loadingDiag,
    );
    if (opened === 'reset') {
      await waitBootIpcSettled(100);
      continue;
    }
    loadingShown = true;
    break;
  }
  assert(
    loadingShown,
    `${bname} loading state not visible after boot queryCore retries (${await loadingDiag()})`,
  );
  await sleep(300);
  await shotBothThemes(popup, `${bname}-detail-loading`);

  // Navigate Back & open bad-totp-1 while full-1 reply is still held, then release full-1 reply
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back during loading`);
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="bad-totp-1"]\'))'), `${bname} bad-totp-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="bad-totp-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("This 2FA key can’t be used here")'),
    `${bname} bad totp opened`,
  );
  await popup.evalJs('window.__heldDetail && window.__heldDetail()');
  await sleep(300);
  const lateCheck = await popup.evalJs(`({
    h1: document.querySelector('h1')?.textContent,
    hasOldNotes: document.body.textContent.includes('Northgate-44'),
  })`);
  assert(lateCheck.h1 === 'Game Store' && !lateCheck.hasOldNotes, `${bname} late reply overwrote current item: ${JSON.stringify(lateCheck)}`);
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origSendMessage; })()');
  await shotBothThemes(popup, `${bname}-detail-bad-totp`);
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from bad totp`);
  console.log(`  [ok] ${bname}: loading state captured and late reply for old item dropped`);

  // 2. Open Atlas Banking (30 s TOTP) & verify Fix 3 (focus NOT dropped to BODY) + Fix 5 (bad uriChecksum note)
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="full-1"]\'))'), `${bname} full-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="full-1"]\').click()');
  await waitFor(
    () => popup.evalJs('Boolean(document.getElementById("detail-totp-code"))'),
    `${bname} detail loaded with 30s TOTP`,
  );
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullHidden, SECRETS.fullTotpKey, SECRETS.badChecksumUri],
    `${bname} detail before Show`,
  );

  const initialCheck = await popup.evalJs(`(() => ({
    h1: document.querySelector('h1')?.textContent,
    activeTag: document.activeElement?.tagName,
    activeAct: document.activeElement?.dataset?.act || null,
    httpTagCount: document.querySelectorAll('.detail-http-tag').length,
    httpTagText: document.querySelector('.detail-http-tag')?.textContent || '',
    hasPlainUri: document.body.textContent.includes('atlas.example'),
    hasAppUri: document.body.textContent.includes('androidapp://com.atlas.bank'),
    hasChecksumNote: document.body.textContent.includes('An address was left out because it may have been changed.'),
    hasPasskey: document.body.textContent.includes('Saved in vault. Turn on Passkeys in Settings to use it.'),
    hasOldPasskeyBox: Boolean(document.querySelector('.detail-passkey')),
    hasRevDate: document.body.textContent.includes('11 November 2025'),
    hasImgTag: Boolean(document.querySelector('img')),
    notesText: document.querySelector('.detail-notes')?.textContent || '',
    totpCode: document.getElementById('detail-totp-code')?.textContent || '',
  }))()`);
  assert(initialCheck.h1 === 'Atlas Banking', `${bname} wrong h1: ${initialCheck.h1}`);
  assert(initialCheck.activeAct === 'back', `${bname} Fix 3 failed: focus dropped to ${initialCheck.activeTag}/${initialCheck.activeAct}`);
  assert(initialCheck.httpTagCount === 1 && initialCheck.httpTagText === 'Not secure', `${bname} Item 6 failed: expected exactly 1 "Not secure" tag, got ${initialCheck.httpTagCount}/${initialCheck.httpTagText}`);
  assert(initialCheck.hasPlainUri && initialCheck.hasAppUri, `${bname} missing plain/app URIs`);
  assert(initialCheck.hasChecksumNote, `${bname} Fix 5 failed: missing bad checksum notice`);
  assert(initialCheck.hasPasskey && !initialCheck.hasOldPasskeyBox, `${bname} Item 5 failed: passkey row mismatch`);
  assert(initialCheck.hasRevDate, `${bname} missing revision date`);
  assert(!initialCheck.hasImgTag, `${bname} HTML injection in notes!`);
  assert(initialCheck.notesText.includes('<img src=x'), `${bname} escaped HTML text missing`);
  assert(/^\d{3} \d{3}$/.test(initialCheck.totpCode), `${bname} bad TOTP format: ${initialCheck.totpCode}`);

  await shotBothThemes(popup, `${bname}-detail-hidden`);

  // 3. Show password & verify Item 3 (Unicode letters + symbols without dotted underline) + Item 4 ("Each box is a space.")
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(
    () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1")'),
    `${bname} password revealed`,
  );
  const shownCheck = await popup.evalJs(`(() => {
    const symEls = Array.from(document.querySelectorAll('#detail-pw-val .s'));
    const symText = symEls.map((e) => e.textContent).join('');
    const deco = symEls[0] ? getComputedStyle(symEls[0]).textDecorationLine : 'none';
    return {
      text: document.getElementById('detail-pw-val')?.textContent,
      activeAct: document.activeElement?.getAttribute('data-act'),
      edgeSpaces: document.querySelectorAll('#detail-pw-val .pw-sp').length,
      digits: document.querySelectorAll('#detail-pw-val .d').length,
      symbols: symEls.length,
      symText,
      deco,
      hasSpaceHint: document.body.textContent.includes('Each box is a space.'),
    };
  })()`);
  assert(shownCheck.text === SECRETS.fullPass, `${bname} revealed password mismatch`);
  assert(shownCheck.activeAct === 'togglePassword', `${bname} focus did not stay on Show/Hide`);
  assert(shownCheck.edgeSpaces === 2 && shownCheck.hasSpaceHint, `${bname} Item 4 failed: edge spaces or hint missing`);
  assert(shownCheck.digits >= 2 && shownCheck.symbols >= 4, `${bname} missing digit/symbol styling`);
  assert(!shownCheck.symText.includes('ż') && !shownCheck.symText.includes('ó') && !shownCheck.symText.includes('\u0301'), `${bname} Item 3 failed: Unicode letter styled as symbol (${shownCheck.symText})`);
  assert(shownCheck.symText.includes('_') && shownCheck.symText.includes('.') && shownCheck.symText.includes(','), `${bname} Item 3 failed: _ . , not styled as symbols`);
  assert(shownCheck.deco === 'none', `${bname} Item 3 failed: symbol still has text-decoration ${shownCheck.deco}`);
  await assertNoSecretsInPageAndStorage(popup, [SECRETS.fullHidden, SECRETS.fullTotpKey], `${bname} only password shown`);
  await shotBothThemes(popup, `${bname}-detail-shown`);

  // 4. Scroll down to notes & custom fields (screenshot), reveal hidden field (screenshot), and prove live 30 s auto-hide for BOTH password & hidden field
  await popup.evalJs('(() => { const s = document.getElementById("detail-scroll"); s.scrollTop = s.scrollHeight; })()');
  await sleep(100);
  await shotBothThemes(popup, `${bname}-detail-scrolled`);

  await popup.evalJs('document.querySelector(\'[data-act="toggleField"][data-x="1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes(' + JSON.stringify(SECRETS.fullHidden) + ')'),
    `${bname} hidden field revealed`,
  );
  await shotBothThemes(popup, `${bname}-detail-hidden-field-shown`);

  // Fix 2: sync while scrolled down and focused on toggleField -> no "Loading login…", scroll > 0, focus kept
  await popup.evalJs(`(() => {
    window.__sawLoadingOnSync = false;
    window.__moSync = new MutationObserver(() => {
      if (document.querySelector('.detail-loading')) window.__sawLoadingOnSync = true;
    });
    window.__moSync.observe(document.getElementById('app'), { childList: true, subtree: true });
    document.querySelector('[data-act="toggleField"][data-x="1"]').focus({ preventScroll: true });
  })()`);
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(() => popup.evalJs('!document.querySelector(".spin")'), `${bname} sync on scrolled detail`);
  await sleep(200);
  const syncScrollCheck = await popup.evalJs(`(() => {
    window.__moSync?.disconnect();
    return {
      sawLoading: window.__sawLoadingOnSync,
      scrollTop: document.getElementById('detail-scroll')?.scrollTop ?? 0,
      activeAct: document.activeElement?.dataset?.act || null,
      activeX: document.activeElement?.dataset?.x || null,
    };
  })()`);
  assert(!syncScrollCheck.sawLoading, `${bname} Fix 2 failed: sync showed Loading login…`);
  assert(syncScrollCheck.scrollTop > 20, `${bname} Fix 2 failed: scrollTop reset to ${syncScrollCheck.scrollTop}`);
  assert(
    syncScrollCheck.activeAct === 'toggleField' && syncScrollCheck.activeX === '1',
    `${bname} Fix 2 failed: focus lost on sync (${JSON.stringify(syncScrollCheck)})`,
  );
  console.log(`  [ok] ${bname}: Fix 2 verified (sync kept page, scroll=${syncScrollCheck.scrollTop}, focus on toggleField)`);

  // Reveal BOTH password and hidden field again and prove live 30 s auto-hide (plus Fix 3 focus preservation)
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(() => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1")'), `${bname} pw shown for 30s test`);
  await popup.evalJs('document.querySelector(\'[data-act="toggleField"][data-x="1"]\').click()');
  await waitFor(() => popup.evalJs('document.body.textContent.includes(' + JSON.stringify(SECRETS.fullHidden) + ')'), `${bname} field shown for 30s test`);
  await sleep(31_000);
  const afterAutoHide = await popup.evalJs(`({
    pwDots: document.getElementById('detail-pw-val')?.textContent === '••••••••••••',
    activeTag: document.activeElement?.tagName,
    activeAct: document.activeElement?.dataset?.act || null,
  })`);
  assert(afterAutoHide.pwDots, `${bname} password did not auto-hide after 30 s`);
  assert(afterAutoHide.activeTag !== 'BODY', `${bname} Fix 3 failed: focus dropped to BODY after auto-hide`);
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullHidden, SECRETS.fullTotpKey],
    `${bname} after 30s auto-hide`,
  );
  console.log(`  [ok] ${bname}: live 30 s auto-hide cleared password + hidden field and preserved focus`);

  // Hidden field error screenshot (simulate background not answering on revealItemSecret for field 1)
  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origFieldErr = orig;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg && msg.type === 'revealItemSecret' && msg.target?.kind === 'field') {
        return Promise.resolve(undefined);
      }
      return orig(msg, ...rest);
    };
  })()`);
  await popup.evalJs('document.querySelector(\'[data-act="toggleField"][data-x="1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("notchkey didn’t answer. Try again.")'),
    `${bname} hidden field error shown`,
  );
  await popup.evalJs('(() => { const s = document.getElementById("detail-scroll"); s.scrollTop = s.scrollHeight; })()');
  await shotBothThemes(popup, `${bname}-detail-field-error`);
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origFieldErr; })()');

  // 5. Background stopped (Chrome SW + Firefox event page) + retry once on Show password
  if (browser.stopServiceWorker) {
    const stopped = await browser.stopServiceWorker();
    assert(stopped, `${bname}: stopServiceWorker returned false`);
    await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
    await waitFor(
      () => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1")'),
      `${bname} password revealed after background stop`,
    );
    await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
    console.log(`  [ok] ${bname}: recovered cleanly after background stopped`);
  }

  // 6. Sync while open: changed item updates & hides old password
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(() => popup.evalJs('document.getElementById("detail-pw-val")?.textContent.includes("Ab1")'), `${bname} pw shown before update sync`);
  await mock.updateFullItem();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    () => popup.evalJs('document.querySelector(".detail-notes")?.textContent === "Updated note from another device"'),
    `${bname} updated notes after sync`,
  );
  await assertNoSecretsInPageAndStorage(popup, [SECRETS.fullPass, SECRETS.fullPassUpdated, SECRETS.fullTotpKey], `${bname} after sync update`);

  // 7. Sync while open: deleted item -> item gone screenshot + Fix 4 (old notes cleared)
  await mock.deleteFullItem();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("This item is no longer in your vault.")'),
    `${bname} deleted item notice`,
  );
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.fullPass, SECRETS.fullPassUpdated, 'Updated note from another device', SECRETS.fullTotpKey],
    `${bname} after sync delete`,
  );
  await shotBothThemes(popup, `${bname}-detail-gone`);
  await mock.resetCiphers();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(() => popup.evalJs('!document.querySelector(".spin")'), `${bname} sync after reset`);

  // 8. Back to home -> open Fast Turnover (3s) -> sync -> prove 2FA does NOT freeze after sync, then change ONLY 2FA key on server -> sync -> new code shows
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back to home`);
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="totp-fast-1"]\'))'), `${bname} totp-fast-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="totp-fast-1"]\').click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("detail-totp-code"))'), `${bname} fast totp loaded`);
  const fastCode1 = await popup.evalJs('document.getElementById("detail-totp-code").textContent');
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(() => popup.evalJs('!document.querySelector(".spin")'), `${bname} sync on fast totp`);
  await waitFor(
    async () => {
      const c = await popup.evalJs('document.getElementById("detail-totp-code")?.textContent || ""');
      return c && c !== fastCode1;
    },
    `${bname} 2FA turnover after sync`,
    6000,
  );
  const codeBeforeKeySwap = await popup.evalJs('document.getElementById("detail-totp-code").textContent');
  await mock.updateFastTotpKey();
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(
    async () => {
      const c = await popup.evalJs('document.getElementById("detail-totp-code")?.textContent || ""');
      return c && c !== codeBeforeKeySwap;
    },
    `${bname} 2FA code updated after server key-only change`,
    6000,
  );
  await mock.resetCiphers();
  console.log(`  [ok] ${bname}: live 2FA turned over after sync and updated immediately when server 2FA key changed`);
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from fast totp`);

  // Bare login (Later #1) & failed-to-load screenshot
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="empty-1"]\'))'), `${bname} empty-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="empty-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("Nothing else is saved in this login.")'),
    `${bname} bare login note`,
  );
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from bare login`);

  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origLoadFail = orig;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg && msg.type === 'getItemDetail') return Promise.resolve(undefined);
      return orig(msg, ...rest);
    };
  })()`);
  await popup.evalJs('document.querySelector(\'[data-x="empty-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("notchkey didn’t answer.")'),
    `${bname} failed-to-load state`,
  );
  await shotBothThemes(popup, `${bname}-detail-failed-load`);
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origLoadFail; })()');
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from failed-to-load`);

  // 9. Damaged item screenshot (can't read)
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="damaged-1"]\'))'), `${bname} damaged-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="damaged-1"]\').click()');
  await waitFor(() => popup.evalJs('document.body.textContent.includes("It may be damaged")'), `${bname} damaged item shown`);
  await shotBothThemes(popup, `${bname}-detail-unreadable`);
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from damaged`);

  // 10. Reprompt flow on Cloud Root:
  // (a) Item 1: prompt opened from hidden field under long notes -> sits directly under that row, scrolled into view, survives sync + 1.8s flashStatus
  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="reprompt-1"]\'))'), `${bname} reprompt-1 row`);
  await popup.evalJs('document.querySelector(\'[data-x="reprompt-1"]\').click()');
  await waitFor(
    () =>
      popup.evalJs(
        'document.querySelector("h1")?.textContent === "Cloud Root" && Boolean(document.querySelector("[data-act=togglePassword]"))',
      ),
    `${bname} reprompt item loaded`,
  );
  await popup.evalJs('(() => { const s = document.getElementById("detail-scroll"); s.scrollTop = s.scrollHeight; })()');
  await popup.evalJs('document.querySelector(\'[data-act="toggleField"][data-x="0"]\').click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("rmp"))'), `${bname} reprompt under hidden field opened`);
  const fieldPromptPos = await popup.evalJs(`(() => {
    const rf = document.getElementById('rf');
    const prev = rf?.previousElementSibling;
    const rect = rf?.getBoundingClientRect();
    return {
      afterField: Boolean(prev?.querySelector('[data-act="toggleField"][data-x="0"]')),
      visible: Boolean(rect && rect.top >= 0 && rect.bottom <= 600),
    };
  })()`);
  assert(fieldPromptPos.afterField && fieldPromptPos.visible, `${bname} Item 1 failed: prompt not under/visible below hidden field (${JSON.stringify(fieldPromptPos)})`);
  await shotBothThemes(popup, `${bname}-detail-reprompt-field`);

  // Typed text & focus in new place survive sync + 1.8 s flashStatus
  await popup.evalJs(`(() => {
    const el = document.getElementById('rmp');
    el.focus();
    el.value = 'still-typing-master';
  })()`);
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(() => popup.evalJs('!document.querySelector(".spin")'), `${bname} sync during reprompt`);
  await popup.evalJs('document.getElementById("rmp")?.focus()');
  await sleep(2200);
  const fix1Check = await popup.evalJs(`({
    val: document.getElementById('rmp')?.value ?? null,
    activeId: document.activeElement?.id ?? null,
  })`);
  assert(
    fix1Check.val === 'still-typing-master' && fix1Check.activeId === 'rmp',
    `${bname} Fix 1 failed: #rmp wiped or focus moved (${JSON.stringify(fix1Check)})`,
  );
  console.log(`  [ok] ${bname}: Item 1 + Fix 1 verified (prompt under hidden field, typed #rmp & focus survived sync + 1.8 s flashStatus)`);

  // Close field prompt, open password prompt for standard reprompt screenshots
  await popup.evalJs('document.querySelector("[data-act=cancelReprompt]").click()');
  await popup.evalJs('(() => { const s = document.getElementById("detail-scroll"); s.scrollTop = 0; })()');
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("rmp"))'), `${bname} reprompt opened under password`);
  await shotBothThemes(popup, `${bname}-detail-reprompt`);

  // Wrong password clears #rmp, keeps focus on #rmp, and shows error
  await popup.evalJs(`(() => {
    document.getElementById('rmp').value = 'wrong-master';
    document.getElementById('rf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(
    () => popup.evalJs('document.getElementById("rmpe")?.textContent.includes("didn’t match")'),
    `${bname} wrong reprompt password error`,
  );
  const wrongRmpCheck = await popup.evalJs(`({
    val: document.getElementById('rmp')?.value ?? null,
    activeId: document.activeElement?.id ?? null,
  })`);
  assert(
    wrongRmpCheck.val === '' && wrongRmpCheck.activeId === 'rmp',
    `${bname}: #rmp must clear and keep focus after wrong password (${JSON.stringify(wrongRmpCheck)})`,
  );
  await shotBothThemes(popup, `${bname}-detail-reprompt-wrong`);
  await sleep(1100);

  // Typed text survives "notchkey didn’t answer" error on verifyReprompt
  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origVerifyFail = orig;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg && msg.type === 'verifyReprompt') return Promise.resolve(undefined);
      return orig(msg, ...rest);
    };
    document.getElementById('rmp').value = 'keep-on-timeout';
    document.getElementById('rf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(
    () => popup.evalJs('document.getElementById("rmpe")?.textContent.includes("notchkey didn’t answer")'),
    `${bname} reprompt no-answer error`,
  );
  const keepOnFail = await popup.evalJs(`({
    val: document.getElementById('rmp')?.value ?? null,
    activeId: document.activeElement?.id ?? null,
  })`);
  assert(
    keepOnFail.val === 'keep-on-timeout' && keepOnFail.activeId === 'rmp',
    `${bname}: typed text must survive no-answer error (${JSON.stringify(keepOnFail)})`,
  );
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origVerifyFail; })()');

  // Silent-reload Bug 2 + Item 2: hold verifyReprompt across sync, release -> password AND 2FA code BOTH open!
  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origVerifyHold = orig;
    window.__releaseVerify = null;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg && msg.type === 'verifyReprompt') {
        return new Promise((resolve) => {
          window.__releaseVerify = () => orig(msg, ...rest).then(resolve);
        });
      }
      return orig(msg, ...rest);
    };
    document.getElementById('rmp').value = ${JSON.stringify(mock.masterPassword)};
    document.getElementById('rf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await sleep(150);
  await popup.evalJs('document.querySelector("[data-act=sync]").click()');
  await waitFor(() => popup.evalJs('!document.querySelector(".spin")'), `${bname} sync during verifyReprompt`);
  await popup.evalJs('window.__releaseVerify && window.__releaseVerify()');
  await waitFor(
    () =>
      popup.evalJs(
        'document.getElementById("detail-pw-val")?.textContent === ' +
          JSON.stringify(SECRETS.repromptPass) +
          ' && Boolean(document.getElementById("detail-totp-code"))',
      ),
    `${bname} verifyReprompt survived sync and opened BOTH password and 2FA code`,
  );
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origVerifyHold; })()');
  console.log(`  [ok] ${bname}: Silent Bug 2 + Item 2 verified (verify survived sync and opened both password + 2FA)`);

  // 11. Lock while decrypting (hold revealItemSecret reply, lock from second popup, release)
  const popup2 = await browser.openPopup();
  await waitFor(() => popup2.evalJs('Boolean(document.querySelector("[data-act=lock]"))'), `${bname} popup2 ready`);
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()'); // hide first
  await waitFor(() => popup.evalJs('document.getElementById("detail-pw-val")?.textContent === "••••••••••••"'), `${bname} reprompt pw hidden`);
  await popup.evalJs(`(() => {
    const api = globalThis.browser || globalThis.chrome;
    const orig = api.runtime.sendMessage.bind(api.runtime);
    window.__origSend2 = orig;
    window.__releaseReveal = null;
    api.runtime.sendMessage = (msg, ...rest) => {
      if (msg && msg.type === 'revealItemSecret') {
        return new Promise((resolve) => {
          window.__releaseReveal = () => orig(msg, ...rest).then(resolve);
        });
      }
      return orig(msg, ...rest);
    };
  })()`);
  await popup.evalJs('document.querySelector("[data-act=togglePassword]").click()');
  await sleep(100);
  await popup2.evalJs('document.querySelector("[data-act=lock]").click()');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), `${bname} popup1 locked mid-decrypt`);
  await popup.evalJs('window.__releaseReveal && window.__releaseReveal()');
  await sleep(200);
  await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; if (window.__origSend2) api.runtime.sendMessage = window.__origSend2; })()');
  await assertNoSecretsInPageAndStorage(
    popup,
    [SECRETS.repromptPass, SECRETS.repromptTotpKey, SECRETS.fullPass, SECRETS.fullTotpKey],
    `${bname} after lock mid-decrypt`,
  );
  await popup2.close();
  console.log(`  [ok] ${bname}: lock while decrypting + second popup lock wiped all secrets`);

  // Unlock again -> check shared viewPassword: false
  await popup.evalJs(`(() => {
    document.getElementById('mp').value = ${JSON.stringify(mock.masterPassword)};
    document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} re-unlocked`, 20000);
  await popup.evalJs('document.getElementById("tab-logins")?.click()');

  await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="shared-noview-1"]\'))'), `${bname} shared-noview-1 row`);
  assert(
    !(await popup.evalJs('Boolean(document.querySelector(\'[data-act="rowCopyPass"][data-x="shared-noview-1"]\'))')),
    `${bname}: viewPassword:false row must omit rowCopyPass button`,
  );
  await popup.evalJs('document.querySelector(\'[data-x="shared-noview-1"]\').click()');
  await waitFor(
    () => popup.evalJs('document.body.textContent.includes("doesn’t let you see or copy it")'),
    `${bname} viewPassword false message`,
  );
  await assertNoSecretsInPageAndStorage(popup, [SECRETS.sharedPass], `${bname} shared viewPassword false`);
  await shotBothThemes(popup, `${bname}-detail-shared-noview`);
  await popup.key('Escape');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} back from shared`);

  // 12. Untrusted web page & second extension blocked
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
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {}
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
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {}
    }
  }
} finally {
  await mock.close();
}

console.log('\nALL STEP 2D1 BROWSER TESTS PASSED');
