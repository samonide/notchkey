import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');

const args = process.argv.slice(2);
const browserIdx = args.indexOf('--browser');
const TARGET_BROWSER = browserIdx >= 0 ? args[browserIdx + 1] : 'all';
const ssIdx = args.indexOf('--screenshots');
const SCREENSHOT_DIR = ssIdx >= 0 ? path.resolve(args[ssIdx + 1]) : null;
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

const sha256B64 = (s) => createHash('sha256').update(s, 'utf8').digest('base64');

let cryptoHelper = null;
async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'test-qa-pr26-crypto-helper.mjs');
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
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

function makeTestExtCopy(srcDir, activeSiteUrl) {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa26-ext-'));
  fs.cpSync(srcDir, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));

  const stubJs = `
    (() => {
      const api = globalThis.browser || globalThis.chrome;
      if (!api?.tabs) return;
      window.__nkTestTabUrl = ${JSON.stringify(activeSiteUrl)};
      const origQuery = api.tabs.query.bind(api.tabs);
      api.tabs.query = async (q) => {
        if (window.__nkTestTabUrl) {
          return [{ id: 101, windowId: 1, url: window.__nkTestTabUrl, active: true }];
        }
        return origQuery(q);
      };
      const updatedListeners = [];
      if (api.tabs.onUpdated?.addListener) {
        const origAdd = api.tabs.onUpdated.addListener.bind(api.tabs.onUpdated);
        api.tabs.onUpdated.addListener = (fn) => {
          updatedListeners.push(fn);
          return origAdd(fn);
        };
      }
      if (api.tabs.onActivated?.addListener) api.tabs.onActivated.addListener = () => {};
      window.__nkSetTabUrl = (url) => {
        window.__nkTestTabUrl = url;
        const tab = { id: 101, windowId: 1, url, active: true };
        for (const fn of updatedListeners) fn(101, { url }, tab);
      };
    })();
  `;
  fs.writeFileSync(path.join(copyDir, 'test-tab-stub.js'), stubJs);
  const htmlPath = path.join(copyDir, 'popup.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  fs.writeFileSync(
    htmlPath,
    html.replace(
      '<script type="module" src="popup.js"></script>',
      '<script src="test-tab-stub.js"></script>\n  <script type="module" src="popup.js"></script>',
    ),
  );
  return copyDir;
}

async function buildV1Cipher(id, name, username, password, userKey, useItemKey, urisSpec) {
  const itemKey = useItemKey ? crypto.getRandomValues(new Uint8Array(64)) : null;
  const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), itemKey ?? userKey);
  const uris = [];
  for (const spec of urisSpec) {
    const entry = { uri: await enc(spec.uri), match: null };
    if (spec.checksum === 'right') entry.uriChecksum = await enc(sha256B64(spec.uri));
    else if (spec.checksum === 'wrong') entry.uriChecksum = await enc(sha256B64('https://wrong-target.example/'));
    else if (spec.checksum === 'null') entry.uriChecksum = null;
    else if (spec.checksum === 'empty') entry.uriChecksum = '';
    uris.push(entry);
  }
  return {
    id,
    type: 1,
    key: itemKey ? await cryptoHelper.encryptV1(itemKey, userKey) : null,
    name: await enc(name),
    login: {
      username: await enc(username),
      password: await enc(password),
      uris,
    },
  };
}

async function buildV2WithItemKeyCipher(id, name, username, password, v2RawKey, urisSpec) {
  const itemKey = crypto.getRandomValues(new Uint8Array(64));
  const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), itemKey);
  const uris = [];
  for (const spec of urisSpec) {
    const entry = { uri: await enc(spec.uri), match: null };
    if (spec.checksum === 'right') entry.uriChecksum = await enc(sha256B64(spec.uri));
    else if (spec.checksum === 'wrong') entry.uriChecksum = await enc(sha256B64('https://wrong-target.example/'));
    else if (spec.checksum === 'null') entry.uriChecksum = null;
    else if (spec.checksum === 'empty') entry.uriChecksum = '';
    uris.push(entry);
  }
  const wrappedKeyBytes = await cryptoHelper.wrapV1KeyWithV2(itemKey, v2RawKey);
  return {
    id,
    type: 1,
    key: `7.${cryptoHelper.bytesToBase64(wrappedKeyBytes)}`,
    name: await enc(name),
    login: {
      username: await enc(username),
      password: await enc(password),
      uris,
    },
  };
}

async function startMockServer() {
  const accounts = new Map();

  // V1 account
  {
    const email = 'v1-qa@example.test';
    const password = 'QaPr26-V1-Password!';
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
    const wrappedUserKey = await cryptoHelper.encryptV1(rawUserKey, stretched);

    const ciphers = [
      await buildV1Cipher('v1-key-missing', 'V1 Key Missing', 'u-v1-miss', 'p-v1-miss-11', rawUserKey, true, [
        { uri: 'https://v1key-missing.example/login', checksum: 'missing' },
      ]),
      await buildV1Cipher('v1-key-null', 'V1 Key Null', 'u-v1-null', 'p-v1-null-22', rawUserKey, true, [
        { uri: 'https://v1key-null.example/login', checksum: 'null' },
      ]),
      await buildV1Cipher('v1-key-empty', 'V1 Key Empty', 'u-v1-empty', 'p-v1-empty-33', rawUserKey, true, [
        { uri: 'https://v1key-empty.example/login', checksum: 'empty' },
      ]),
      await buildV1Cipher('v1-legacy-missing', 'V1 Legacy NoKey', 'u-v1-legacy', 'p-v1-legacy-44', rawUserKey, false, [
        { uri: 'https://v1-legacy.example/login', checksum: 'missing' },
      ]),
      await buildV1Cipher('v1-key-right', 'V1 Key Right', 'u-v1-right', 'p-v1-right-55', rawUserKey, true, [
        { uri: 'https://v1key-right.example/login', checksum: 'right' },
      ]),
      await buildV1Cipher('v1-key-wrong', 'V1 Key Wrong', 'u-v1-wrong', 'p-v1-wrong-66', rawUserKey, true, [
        { uri: 'https://v1key-wrong.example/login', checksum: 'wrong' },
      ]),
      await buildV1Cipher('v1-mixed', 'V1 Mixed Uris', 'u-v1-mixed', 'p-v1-mixed-77', rawUserKey, true, [
        { uri: 'https://v1-refused-first.example/login', checksum: 'wrong' },
        { uri: 'https://v1-good-second.example/login', checksum: 'right' },
      ]),
    ];

    accounts.set(email, { email, authHash, kdf, wrappedUserKey, ciphers });
  }

  // V2 account
  {
    const email = 'v2-qa@example.test';
    const password = 'QaPr26-V2-Password!';
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const kid = new Uint8Array(16).fill(0x42);
    const k = new Uint8Array(32).fill(0x53);
    const rawCose = cryptoHelper.cborEncode(
      new Map([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, k],
      ]),
    );
    const padLen = 69 - rawCose.length;
    const rawV2Key = new Uint8Array(69);
    rawV2Key.set(rawCose);
    rawV2Key.fill(padLen, rawCose.length);
    const wrappedUserKey = await cryptoHelper.encryptV1(rawV2Key, stretched);

    // Also include a normal sealed V2 item to confirm it keeps suggesting cleanly.
    const sealedItemKey = crypto.getRandomValues(new Uint8Array(64));
    const contentMap = new Map([
      ['name', 'V2 Sealed Normal'],
      ['notes', ''],
      [
        'typeData',
        new Map([
          ['username', 'u-v2-sealed'],
          ['password', 'p-v2-sealed-99'],
          ['uris', [new Map([['uri', 'https://v2-sealed.example/login']])]],
        ]),
      ],
    ]);
    const { envelope, key: cek } = await cryptoHelper.sealV2Item(contentMap);
    const wrappedCek = await cryptoHelper.encryptV1(cek, sealedItemKey);
    const wrappedSealedKey = await cryptoHelper.wrapV1KeyWithV2(sealedItemKey, rawV2Key);

    const ciphers = [
      {
        id: 'v2-sealed-normal',
        type: 1,
        key: `7.${cryptoHelper.bytesToBase64(wrappedSealedKey)}`,
        data: JSON.stringify({
          format_version: 1,
          wrapped_cek: wrappedCek,
          envelope: cryptoHelper.bytesToBase64(envelope),
        }),
      },
      await buildV2WithItemKeyCipher('v2-key-missing', 'V2 Key Missing', 'u-v2-miss', 'p-v2-miss-11', rawV2Key, [
        { uri: 'https://v2key-missing.example/login', checksum: 'missing' },
      ]),
      await buildV2WithItemKeyCipher('v2-key-null', 'V2 Key Null', 'u-v2-null', 'p-v2-null-22', rawV2Key, [
        { uri: 'https://v2key-null.example/login', checksum: 'null' },
      ]),
      await buildV2WithItemKeyCipher('v2-key-empty', 'V2 Key Empty', 'u-v2-empty', 'p-v2-empty-33', rawV2Key, [
        { uri: 'https://v2key-empty.example/login', checksum: 'empty' },
      ]),
      await buildV2WithItemKeyCipher('v2-key-right', 'V2 Key Right', 'u-v2-right', 'p-v2-right-55', rawV2Key, [
        { uri: 'https://v2key-right.example/login', checksum: 'right' },
      ]),
      await buildV2WithItemKeyCipher('v2-key-wrong', 'V2 Key Wrong', 'u-v2-wrong', 'p-v2-wrong-66', rawV2Key, [
        { uri: 'https://v2key-wrong.example/login', checksum: 'wrong' },
      ]),
      await buildV2WithItemKeyCipher('v2-mixed', 'V2 Mixed Uris', 'u-v2-mixed', 'p-v2-mixed-77', rawV2Key, [
        { uri: 'https://v2-refused-first.example/login', checksum: 'missing' },
        { uri: 'https://v2-good-second.example/login', checksum: 'right' },
      ]),
    ];

    accounts.set(email, { email, authHash, kdf, wrappedUserKey, ciphers });
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/paste-probe') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<!doctype html><textarea id="clip"></textarea>');
      return;
    }
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const json = (status, data) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(data));
      };
      if (url.pathname === '/identity/accounts/prelogin') {
        const parsed = JSON.parse(body || '{}');
        const acct = accounts.get(String(parsed.email || '').toLowerCase());
        const kdf = acct ? acct.kdf : { kdf: 0, iterations: 600000 };
        return json(200, { kdf: kdf.kdf, kdfIterations: kdf.iterations });
      }
      if (url.pathname === '/identity/connect/token') {
        const params = new URLSearchParams(body);
        const email = String(params.get('username') || '').toLowerCase();
        const acct = accounts.get(email);
        if (!acct || params.get('password') !== acct.authHash) {
          return json(400, { error: 'invalid_grant' });
        }
        return json(200, {
          access_token: `tok:${email}`,
          refresh_token: `ref:${email}`,
          Key: acct.wrappedUserKey,
          Kdf: acct.kdf.kdf,
          KdfIterations: acct.kdf.iterations,
        });
      }
      if (url.pathname === '/api/sync') {
        const auth = String(req.headers.authorization || '');
        const email = auth.replace(/^Bearer tok:/, '');
        const acct = accounts.get(email);
        if (!acct) return json(401, { message: 'unauthorized' });
        return json(200, { ciphers: acct.ciphers });
      }
      res.writeHead(404);
      res.end('not found');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function waitFor(fn, label, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return;
    } catch {}
    await sleep(60);
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

async function launchChrome(extDir, profileDir, pasteUrl) {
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
      '--user-data-dir=' + profileDir,
      '--enable-unsafe-extension-debugging',
      '--window-size=400,600',
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let wsUrl = '';
  let stderr = '';
  proc.stderr.on('data', (d) => {
    stderr += d.toString();
    const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 40000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) throw new Error(`Chrome did not start. stderr:\n${stderr.slice(-1000)}`);

  const cdp = new CDP(wsUrl);
  await cdp.open();
  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  for (let i = 0; i < 80; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    if (targetInfos.some((t) => t.type === 'service_worker' && t.url.includes(extId))) break;
    await sleep(100);
  }

  const { targetId: pasteTid } = await cdp.send('Target.createTarget', { url: pasteUrl });
  const { sessionId: pasteSid } = await cdp.send('Target.attachToTarget', { targetId: pasteTid, flatten: true });
  await cdp.send('Page.enable', {}, pasteSid);
  await cdp.send('Runtime.enable', {}, pasteSid);
  await sleep(300);

  async function openPopup() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 1, mobile: false },
      sessionId,
    );
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
    await cdp.send('Page.navigate', { url: `chrome-extension://${extId}/popup.html` }, sessionId);
    await loaded;
    await cdp.send('Page.bringToFront', {}, sessionId);

    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, returnByValue: true, awaitPromise: true },
        sessionId,
      );
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
      return r.result?.value;
    };
    return {
      evalJs,
      async bringToFront() {
        await cdp.send('Page.bringToFront', {}, sessionId);
      },
      async realClick(selector) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) throw new Error('Missing element: ' + ${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: r.x + r.width/2, y: r.y + r.height/2 }; })()`,
        );
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
      },
      async screenshot(outPath) {
        const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
        fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
      },
      async close() {
        await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      },
    };
  }

  async function readClipboard(returnPopup) {
    await cdp.send('Page.bringToFront', {}, pasteSid);
    await cdp.send(
      'Runtime.evaluate',
      { expression: '(() => { const el = document.getElementById("clip"); el.value = ""; el.focus(); })()', returnByValue: true },
      pasteSid,
    );
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'v', code: 'KeyV', modifiers: 2, commands: ['paste'] }, pasteSid);
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'v', code: 'KeyV', modifiers: 2 }, pasteSid);
    await sleep(60);
    const r = await cdp.send(
      'Runtime.evaluate',
      { expression: 'document.getElementById("clip").value', returnByValue: true },
      pasteSid,
    );
    if (returnPopup) await returnPopup.bringToFront();
    return r.result?.value ?? '';
  }

  return {
    openPopup,
    readClipboard,
    async close() {
      await cdp.send('Browser.close').catch(() => {});
      cdp.close();
      proc.kill('SIGKILL');
    },
  };
}

async function launchFirefox(extDir, profileDir, pasteUrl) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  fs.mkdirSync(profileDir, { recursive: true });
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      'user_pref("extensions.webextensions.uuids", ' + JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID })) + ');',
      'user_pref("xpinstall.signatures.required", false);',
    ].join('\n') + '\n',
  );

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
  );
  let wsUrl = '';
  let stderr = '';
  proc.stderr.on('data', (d) => {
    stderr += d.toString();
    const m = stderr.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 40000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) throw new Error(`Firefox BiDi did not start. stderr:\n${stderr.slice(-1000)}`);

  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  const { contexts } = await bidi.send('browsingContext.getTree', {});
  const pasteCtx = contexts[0].context;
  await bidi.send('browsingContext.navigate', { context: pasteCtx, url: pasteUrl, wait: 'complete' });

  async function evalInCtx(ctx, expr) {
    const r = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context: ctx },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') {
      throw new Error(r.exceptionDetails?.text || 'Firefox eval exception');
    }
    return unwrapBiDiValue(r.result);
  }

  async function openPopup() {
    const { context: popupCtx } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.setViewport', { context: popupCtx, viewport: { width: 400, height: 600 } }).catch(() => {});
    await bidi.send('browsingContext.navigate', {
      context: popupCtx,
      url: `moz-extension://${EXT_UUID}/popup.html`,
      wait: 'complete',
    });
    await bidi.send('browsingContext.activate', { context: popupCtx }).catch(() => {});
    const evalJs = (expr) => evalInCtx(popupCtx, expr);
    return {
      evalJs,
      async bringToFront() {
        await bidi.send('browsingContext.activate', { context: popupCtx }).catch(() => {});
      },
      async realClick(selector) {
        await bidi.send('browsingContext.activate', { context: popupCtx }).catch(() => {});
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) throw new Error('Missing element: ' + ${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2) }; })()`,
        );
        await bidi.send('input.performActions', {
          context: popupCtx,
          actions: [
            {
              type: 'pointer',
              id: 'mouse',
              parameters: { pointerType: 'mouse' },
              actions: [
                { type: 'pointerMove', x: box.x, y: box.y, origin: 'viewport' },
                { type: 'pointerDown', button: 0 },
                { type: 'pointerUp', button: 0 },
              ],
            },
          ],
        });
      },
      async screenshot(outPath) {
        const { data } = await bidi.send('browsingContext.captureScreenshot', { context: popupCtx });
        fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
      },
      async close() {
        await bidi.send('browsingContext.close', { context: popupCtx }).catch(() => {});
      },
    };
  }

  async function readClipboard(returnPopup) {
    await bidi.send('browsingContext.activate', { context: pasteCtx });
    await evalInCtx(pasteCtx, '(() => { const el = document.getElementById("clip"); el.value = ""; el.focus(); })()');
    await bidi.send('input.performActions', {
      context: pasteCtx,
      actions: [
        {
          type: 'key',
          id: 'kb',
          actions: [
            { type: 'keyDown', value: '\uE009' },
            { type: 'keyDown', value: 'v' },
            { type: 'keyUp', value: 'v' },
            { type: 'keyUp', value: '\uE009' },
          ],
        },
      ],
    });
    await sleep(80);
    const val = await evalInCtx(pasteCtx, 'document.getElementById("clip").value');
    if (returnPopup) await returnPopup.bringToFront();
    return val ?? '';
  }

  return {
    openPopup,
    readClipboard,
    async close() {
      await bidi.send('session.end', {}).catch(() => {});
      bidi.close();
      proc.kill('SIGKILL');
    },
  };
}

async function connectInPopup(popup, serverUrl, email, password) {
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("srv"))'), 'setup screen');
  await popup.evalJs(`(() => {
    document.getElementById('srv').value = ${JSON.stringify(serverUrl)};
    document.getElementById('em').value = ${JSON.stringify(email)};
    document.getElementById('mp').value = ${JSON.stringify(password)};
    document.getElementById('sf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), 'unlocked home screen', 25000);
}

async function verifyItemChecks(browser, popup, bname, spec, record) {
  const { id, name, username, password, searchQuery, siteUrl, expectSuggested, expectedUris, expectedOmittedCount, label } = spec;

  // 1. Site suggestion check (ensure search is cleared so site card is shown)
  await popup.evalJs(`(() => {
    const q = document.getElementById('q');
    if (q && q.value) {
      q.value = '';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    }
    window.__nkSetTabUrl(${JSON.stringify(siteUrl)});
  })()`);
  if (expectSuggested) {
    await waitFor(
      () => popup.evalJs(`Array.from(document.querySelectorAll('#site-accts .acct')).some(el => el.dataset.itemId === ${JSON.stringify(id)})`),
      `${bname}: ${label} should be suggested on ${siteUrl}`,
    );
  } else {
    await waitFor(
      () => popup.evalJs(`document.body.textContent.includes("No login for this site yet.") && !Array.from(document.querySelectorAll('#site-accts .acct')).some(el => el.dataset.itemId === ${JSON.stringify(id)})`),
      `${bname}: ${label} must NOT be suggested on ${siteUrl}`,
    );
  }
  record(`${label}: site match (${expectSuggested ? 'suggested' : 'not suggested'})`);

  // 2. Full list check (clear search first)
  await popup.evalJs(`(() => {
    const tab = document.getElementById('tab-logins');
    if (tab) tab.click();
    const q = document.getElementById('q');
    q.value = '';
    q.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await waitFor(
    () => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(name)})`),
    `${bname}: ${label} visible in full list`,
  );
  record(`${label}: present in list`);

  // 3. Search check
  await popup.evalJs(`(() => {
    const q = document.getElementById('q');
    q.value = ${JSON.stringify(searchQuery)};
    q.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector('[data-item-id="${id}"]'))`),
    `${bname}: ${label} found via search "${searchQuery}"`,
  );
  record(`${label}: found in search`);

  // 4. Open detail view
  await popup.realClick(`[data-item-id="${id}"] .open`);
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector('[data-act="copyDetail"][data-kind="username"]'))`),
    `${bname}: ${label} detail view opened`,
  );

  // 5. Copy username and password
  await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
  await waitFor(() => popup.evalJs('document.body.textContent.includes("Username copied")'), `${bname}: ${label} username copied`);
  const copiedUser = await browser.readClipboard(popup);
  assert(copiedUser === username, `${bname}: ${label} username clipboard mismatch: got ${JSON.stringify(copiedUser)}, expected ${JSON.stringify(username)}`);

  await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
  await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: ${label} password copied`);
  const copiedPass = await browser.readClipboard(popup);
  assert(copiedPass === password, `${bname}: ${label} password clipboard mismatch: got ${JSON.stringify(copiedPass)}, expected ${JSON.stringify(password)}`);
  record(`${label}: username & password copy exact`);

  // 6. Verify shown URIs and omitted note
  const shownUris = await popup.evalJs(
    `Array.from(document.querySelectorAll('.detail-uri-text')).map(el => el.textContent.trim())`,
  );
  assert(
    JSON.stringify(shownUris) === JSON.stringify(expectedUris),
    `${bname}: ${label} shown URIs mismatch: got ${JSON.stringify(shownUris)}, expected ${JSON.stringify(expectedUris)}`,
  );
  const bodyText = await popup.evalJs('document.body.textContent');
  if (expectedOmittedCount === 1) {
    assert(
      bodyText.includes('An address was left out because it may have been changed.'),
      `${bname}: ${label} missing singular omitted address warning`,
    );
  } else if (expectedOmittedCount > 1) {
    assert(
      bodyText.includes(`${expectedOmittedCount} addresses were left out because they may have been changed.`),
      `${bname}: ${label} missing plural omitted address warning`,
    );
  } else {
    assert(
      !bodyText.includes('was left out because it may have been changed') &&
        !bodyText.includes('were left out because they may have been changed'),
      `${bname}: ${label} unexpectedly showed omitted address warning`,
    );
  }
  record(`${label}: displayed URIs match (${shownUris.length} shown, ${expectedOmittedCount} omitted)`);

  // 7. If URIs are shown, verify copy address gives exact shown URI
  if (expectedUris.length > 0) {
    await popup.realClick('[data-act="copyDetail"][data-kind="uri"][data-x="0"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Address copied")'), `${bname}: ${label} address copied`);
    const copiedUri = await browser.readClipboard(popup);
    assert(
      copiedUri === expectedUris[0],
      `${bname}: ${label} URI copy mismatch: got ${JSON.stringify(copiedUri)}, expected ${JSON.stringify(expectedUris[0])}`,
    );
    record(`${label}: copy address matches exact shown URI`);
  }

  // Optional screenshot for mixed URI case
  if (SCREENSHOT_DIR && (id === 'v1-mixed' || id === 'v2-mixed')) {
    await popup.screenshot(path.join(SCREENSHOT_DIR, `${bname}-${id}-detail.png`));
  }

  // Back to list
  await popup.realClick('[data-act="back"]');
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: ${label} returned to home`);
}

async function runAccountSuite(bname, server, accountLabel, email, password, cases, extraChecks, record) {
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extDir = makeTestExtCopy(distDir, 'https://empty-start.example/');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa26-${bname}-${accountLabel}-`));
  const pasteUrl = `${server.url}/paste-probe`;
  const browser =
    bname === 'chrome'
      ? await launchChrome(extDir, profDir, pasteUrl)
      : await launchFirefox(extDir, profDir, pasteUrl);

  try {
    const popup = await browser.openPopup();
    await connectInPopup(popup, server.url, email, password);
    for (const c of cases) {
      await verifyItemChecks(browser, popup, bname, c, record);
    }
    if (extraChecks) {
      await extraChecks(browser, popup);
    }
  } finally {
    await browser.close().catch(() => {});
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profDir, { recursive: true, force: true }); } catch {}
  }
}

async function runBrowser(bname, server) {
  console.log(`\n=== PR #26 URI checksum browser QA (${bname}) ===`);
  let passed = 0;
  const record = (msg) => {
    passed++;
    console.log(`  PASS [${bname}] ${msg}`);
  };

  const v1Cases = [
    {
      label: 'V1+itemKey missing checksum',
      id: 'v1-key-missing',
      name: 'V1 Key Missing',
      username: 'u-v1-miss',
      password: 'p-v1-miss-11',
      searchQuery: 'V1 Key Missing',
      siteUrl: 'https://v1key-missing.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V1+itemKey null checksum',
      id: 'v1-key-null',
      name: 'V1 Key Null',
      username: 'u-v1-null',
      password: 'p-v1-null-22',
      searchQuery: 'V1 Key Null',
      siteUrl: 'https://v1key-null.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V1+itemKey empty checksum',
      id: 'v1-key-empty',
      name: 'V1 Key Empty',
      username: 'u-v1-empty',
      password: 'p-v1-empty-33',
      searchQuery: 'V1 Key Empty',
      siteUrl: 'https://v1key-empty.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V1 legacy no itemKey missing checksum',
      id: 'v1-legacy-missing',
      name: 'V1 Legacy NoKey',
      username: 'u-v1-legacy',
      password: 'p-v1-legacy-44',
      searchQuery: 'V1 Legacy NoKey',
      siteUrl: 'https://v1-legacy.example/login',
      expectSuggested: true,
      expectedUris: ['https://v1-legacy.example/login'],
      expectedOmittedCount: 0,
    },
    {
      label: 'V1+itemKey right checksum',
      id: 'v1-key-right',
      name: 'V1 Key Right',
      username: 'u-v1-right',
      password: 'p-v1-right-55',
      searchQuery: 'V1 Key Right',
      siteUrl: 'https://v1key-right.example/login',
      expectSuggested: true,
      expectedUris: ['https://v1key-right.example/login'],
      expectedOmittedCount: 0,
    },
    {
      label: 'V1+itemKey wrong checksum',
      id: 'v1-key-wrong',
      name: 'V1 Key Wrong',
      username: 'u-v1-wrong',
      password: 'p-v1-wrong-66',
      searchQuery: 'V1 Key Wrong',
      siteUrl: 'https://v1key-wrong.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V1 mixed (refused first, good second)',
      id: 'v1-mixed',
      name: 'V1 Mixed Uris',
      username: 'u-v1-mixed',
      password: 'p-v1-mixed-77',
      searchQuery: 'V1 Mixed Uris',
      siteUrl: 'https://v1-good-second.example/login',
      expectSuggested: true,
      expectedUris: ['https://v1-good-second.example/login'],
      expectedOmittedCount: 1,
    },
  ];

  const v1Extra = async (_browser, popup) => {
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      if (q && q.value) { q.value = ''; q.dispatchEvent(new Event('input', { bubbles: true })); }
      window.__nkSetTabUrl("https://v1-refused-first.example/login");
    })()`);
    await waitFor(
      () => popup.evalJs('document.body.textContent.includes("No login for this site yet.")'),
      `${bname}: V1 mixed refused-first URI must NOT suggest login`,
    );
    record('V1 mixed: refused first address is not suggested');
  };

  await runAccountSuite(bname, server, 'v1', 'v1-qa@example.test', 'QaPr26-V1-Password!', v1Cases, v1Extra, record);

  const v2Cases = [
    {
      label: 'V2 sealed normal',
      id: 'v2-sealed-normal',
      name: 'V2 Sealed Normal',
      username: 'u-v2-sealed',
      password: 'p-v2-sealed-99',
      searchQuery: 'V2 Sealed Normal',
      siteUrl: 'https://v2-sealed.example/login',
      expectSuggested: true,
      expectedUris: ['https://v2-sealed.example/login'],
      expectedOmittedCount: 0,
    },
    {
      label: 'V2+itemKey missing checksum',
      id: 'v2-key-missing',
      name: 'V2 Key Missing',
      username: 'u-v2-miss',
      password: 'p-v2-miss-11',
      searchQuery: 'V2 Key Missing',
      siteUrl: 'https://v2key-missing.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V2+itemKey null checksum',
      id: 'v2-key-null',
      name: 'V2 Key Null',
      username: 'u-v2-null',
      password: 'p-v2-null-22',
      searchQuery: 'V2 Key Null',
      siteUrl: 'https://v2key-null.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V2+itemKey empty checksum',
      id: 'v2-key-empty',
      name: 'V2 Key Empty',
      username: 'u-v2-empty',
      password: 'p-v2-empty-33',
      searchQuery: 'V2 Key Empty',
      siteUrl: 'https://v2key-empty.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V2+itemKey right checksum',
      id: 'v2-key-right',
      name: 'V2 Key Right',
      username: 'u-v2-right',
      password: 'p-v2-right-55',
      searchQuery: 'V2 Key Right',
      siteUrl: 'https://v2key-right.example/login',
      expectSuggested: true,
      expectedUris: ['https://v2key-right.example/login'],
      expectedOmittedCount: 0,
    },
    {
      label: 'V2+itemKey wrong checksum',
      id: 'v2-key-wrong',
      name: 'V2 Key Wrong',
      username: 'u-v2-wrong',
      password: 'p-v2-wrong-66',
      searchQuery: 'V2 Key Wrong',
      siteUrl: 'https://v2key-wrong.example/login',
      expectSuggested: false,
      expectedUris: [],
      expectedOmittedCount: 1,
    },
    {
      label: 'V2 mixed (refused first, good second)',
      id: 'v2-mixed',
      name: 'V2 Mixed Uris',
      username: 'u-v2-mixed',
      password: 'p-v2-mixed-77',
      searchQuery: 'V2 Mixed Uris',
      siteUrl: 'https://v2-good-second.example/login',
      expectSuggested: true,
      expectedUris: ['https://v2-good-second.example/login'],
      expectedOmittedCount: 1,
    },
  ];

  const v2Extra = async (_browser, popup) => {
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      if (q && q.value) { q.value = ''; q.dispatchEvent(new Event('input', { bubbles: true })); }
      window.__nkSetTabUrl("https://v2-refused-first.example/login");
    })()`);
    await waitFor(
      () => popup.evalJs('document.body.textContent.includes("No login for this site yet.")'),
      `${bname}: V2 mixed refused-first URI must NOT suggest login`,
    );
    record('V2 mixed: refused first address is not suggested');
  };

  await runAccountSuite(bname, server, 'v2', 'v2-qa@example.test', 'QaPr26-V2-Password!', v2Cases, v2Extra, record);

  console.log(`\nSUMMARY [${bname}]: ${passed}/${passed} checks passed`);
  return passed;
}

async function main() {
  await loadCryptoHelper();
  const server = await startMockServer();
  try {
    const browsers = TARGET_BROWSER === 'all' ? ['chrome', 'firefox'] : [TARGET_BROWSER];
    for (const b of browsers) {
      await runBrowser(b, server);
    }
  } finally {
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
