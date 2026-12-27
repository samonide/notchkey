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
  const helperOut = path.join(ROOT, 'out', 'test-2c-crypto-helper.mjs');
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

// 1. Verify shipped builds contain zero test hooks, URL overrides, or extra permissions.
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
    const popupHtml = fs.readFileSync(path.join(dir, 'popup.html'), 'utf8');
    assert(!popupJs.includes('__test'), `${name}: popup.js contains test hook`);
    assert(!popupJs.includes('URLSearchParams'), `${name}: popup.js reads URL query params`);
    assert(!popupHtml.includes('test-tab-stub'), `${name}: popup.html references test stub`);
  }
  console.log('  [ok] Shipped builds use activeTab only and contain zero test hooks or URL overrides');
}

// 2. Make a local mock Vaultwarden server + a separate test website on localhost (outside 127.0.0.1).
async function startServers() {
  const accounts = new Map();

  async function addAccount(email, password, ciphers) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const loginHash = await cryptoHelper.hashMasterPassword(mk, password);
    const key = new Uint8Array(64).fill(0x41 + (accounts.size % 15));
    const enc = (t) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(t), key);
    const builtCiphers = await ciphers(enc);
    accounts.set(email, {
      email,
      password,
      kdf,
      loginHash,
      wrappedUserKey: await cryptoHelper.encryptV1(key, stretched),
      ciphers: builtCiphers,
    });
  }

  // Main 2c fixture account (made-up data only)
  await addAccount('popup2c@example.test', 'Popup-2c-Password!', async (enc) => {
    const login = async (id, name, user, uri, opts = {}) => ({
      id,
      type: 1,
      favorite: Boolean(opts.favorite),
      name: await enc(name),
      login: {
        username: await enc(user),
        password: await enc(`Fake-Pass-${id}`),
        uris: uri ? [{ uri: await enc(uri), match: opts.match ?? null }] : [],
      },
      deletedDate: null,
    });
    const list = [
      await login('one-1', 'One Site', 'mira@one.example', 'https://one.example/login', {
        favorite: true,
      }),
      await login('two-1', 'Two Site', 'mira@two.example', 'https://two.example/login'),
      await login('two-2', 'Two Site Ops', 'ops@two.example', 'https://sub.two.example/admin'),
      await login(
        'http-1',
        'Plain HTTP Site',
        'mira@secure-login.example',
        'https://secure-login.example/login',
      ),
      await login(
        'long-1',
        'Digital Portal',
        'mira@long.example',
        'https://anmeldung.serviceportal.verwaltung.digital-staatsmodernisierung.example/auth',
      ),
      await login(
        'bangla-1',
        'বাংলা ব্যাংক',
        'user@bangla.example',
        'https://bangla.example/login',
      ),
      await login(
        'xss-1',
        '<img src=x onerror="window.__xss=1"> & <b>Alert</b>',
        '<script>window.__xss=2</script>',
        'https://xss.example/login',
      ),
      await login('local-1', 'Local Test Page', 'tester@local.example', 'http://localhost/stage-a'),
      // Card, note, identity, SSH key
      {
        id: 'card-1',
        type: 3,
        favorite: true,
        name: await enc('Everyday Card'),
        card: { number: await enc('0000 0000 0000 4021') },
        deletedDate: null,
      },
      {
        id: 'note-1',
        type: 2,
        favorite: true,
        name: await enc('Home Router Note'),
        notes: await enc('Secret note text must not be decrypted in 2c'),
        deletedDate: null,
      },
      {
        id: 'ident-1',
        type: 4,
        favorite: false,
        name: await enc('Work Identity'),
        identity: {},
        deletedDate: null,
      },
      {
        id: 'ssh-1',
        type: 5,
        favorite: false,
        name: await enc('Lab SSH Key'),
        sshKey: {},
        deletedDate: null,
      },
      // Unreadable item
      {
        id: 'corrupt-1',
        type: 1,
        favorite: false,
        name: '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        deletedDate: null,
      },
    ];
    for (let i = 1; i <= 8; i++) {
      list.push(
        await login(
          `many-${i}`,
          `Many Account ${i}`,
          `user${i}@many.example`,
          i === 1 ? 'https://many.example/login' : 'https://many.example',
          { match: i === 1 ? 3 : 0 },
        ),
      );
    }
    return list;
  });

  // Empty favourites account
  await addAccount('nofav@example.test', 'NoFav-Password!', async (enc) => [
    {
      id: 'nf-1',
      type: 1,
      favorite: false,
      name: await enc('Plain Login'),
      login: {
        username: await enc('plain@example.test'),
        password: await enc('Fake-Pass'),
        uris: [{ uri: await enc('https://plain.example.test') }],
      },
      deletedDate: null,
    },
  ]);

  // Performance benchmark accounts: 1,000 and 10,000 items
  for (const [email, password, count] of [
    ['p1k@example.test', 'Perf1k-Pass!', 1000],
    ['p10k@example.test', 'Perf10k-Pass!', 10000],
  ]) {
    await addAccount(email, password, async (enc) =>
      Promise.all(
        Array.from({ length: count }, async (_, i) => ({
          id: `perf-${count}-${i}`,
          type: 1,
          favorite: i % 50 === 0,
          name: await enc(`Service ${String(i).padStart(5, '0')}`),
          login: {
            username: await enc(`user${i}@perf.example`),
            password: await enc(`Pass-${i}`),
            uris: [{ uri: await enc(`https://svc${i}.example/login`) }],
          },
          deletedDate: null,
        })),
      ),
    );
  }

  const state = {
    tokens: new Map(),
    extraItem: false,
  };

  const vwServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };

    if (req.url === '/identity/accounts/prelogin/password' && req.method === 'POST') {
      const { email } = JSON.parse(bodyText);
      const acct = accounts.get(String(email).toLowerCase());
      const kdf = acct?.kdf ?? { kdf: 0, iterations: 600000 };
      return json(200, {
        kdf: kdf.kdf,
        kdfIterations: kdf.iterations,
        kdfMemory: null,
        kdfParallelism: null,
      });
    }

    if (req.url === '/identity/connect/token' && req.method === 'POST') {
      const params = new URLSearchParams(bodyText);
      const grant = params.get('grant_type');
      if (grant === 'refresh_token') {
        const email = state.tokens.get(params.get('refresh_token'));
        if (!email) return json(400, { error: 'invalid_grant' });
        const acc = `acc-${Date.now()}-${Math.random()}`;
        state.tokens.set(acc, email);
        return json(200, {
          access_token: acc,
          refresh_token: params.get('refresh_token'),
          token_type: 'Bearer',
        });
      }
      const email = String(params.get('username') || '').toLowerCase();
      const acct = accounts.get(email);
      if (!acct || acct.loginHash !== params.get('password')) {
        return json(400, { message: 'Username or password is incorrect. Try again' });
      }
      const acc = `acc-${email}-${Date.now()}`;
      const ref = `ref-${email}-${Date.now()}`;
      state.tokens.set(acc, email);
      state.tokens.set(ref, email);
      return json(200, {
        access_token: acc,
        refresh_token: ref,
        token_type: 'Bearer',
        Kdf: acct.kdf.kdf,
        KdfIterations: acct.kdf.iterations,
        Key: acct.wrappedUserKey,
      });
    }

    if (req.url === '/api/sync' && req.method === 'GET') {
      const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      const email = state.tokens.get(auth);
      const acct = email ? accounts.get(email) : null;
      if (!acct) return json(401, { message: 'Unauthorized' });
      const ciphers = [...acct.ciphers];
      if (state.extraItem && email === 'popup2c@example.test') {
        // Extra item pushed on sync while user types
        ciphers.push({
          id: 'synced-extra-1',
          type: 1,
          favorite: false,
          name: '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          deletedDate: null,
        });
      }
      return json(200, {
        profile: { email: acct.email, key: acct.wrappedUserKey },
        ciphers,
        object: 'sync',
      });
    }

    res.writeHead(404);
    res.end('not found');
  });

  // Separate test web server bound to localhost so 127.0.0.1 host permission NEVER covers it.
  const siteServer = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><title>Test Site</title><h1>${req.url}</h1>`);
  });

  await new Promise((r) => vwServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => siteServer.listen(0, 'localhost', r));
  const vwUrl = `http://127.0.0.1:${vwServer.address().port}`;
  const siteUrl = `http://localhost:${siteServer.address().port}/stage-a`;
  const siteUrl2 = `http://localhost:${siteServer.address().port}/other-page`;
  return { vwServer, siteServer, vwUrl, siteUrl, siteUrl2, state };
}

// Create disposable temp extension copy. When stubTabs is true, injects a test-only
// stub script ONLY into the temp copy in os.tmpdir() — never into dist/.
function makeTempExtCopy(srcDir, target, { stubTabs = false } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-2c-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  // Only allow the local mock Vaultwarden server on 127.0.0.1 (never localhost, never tabs).
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));

  if (stubTabs) {
    // Test-only harness shim living solely inside the temp directory.
    const stubJs = `
(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origSend = api.runtime.sendMessage.bind(api.runtime);
  const updatedListeners = [];
  const activatedListeners = [];
  const removedListeners = [];
  let tab = { id: 101, windowId: 1, url: 'about:blank' };
  let coreOverride = null; // null | { mode: 'hang' | 'stale' | 'failed' | 'locked' | 'dropOnce' }
  let droppedOnce = false;
  let coreWaiters = [];

  globalThis.__nk2c = {
    setTab(url, id = 101) {
      const prevId = tab.id;
      tab = { id, windowId: 1, url };
      if (id !== prevId) {
        for (const fn of activatedListeners) fn({ tabId: id, windowId: 1 });
      } else {
        for (const fn of updatedListeners) fn(id, { url, status: 'complete' }, { ...tab });
      }
    },
    emitLoadingWithoutUrl() {
      tab = { ...tab, url: undefined };
      for (const fn of updatedListeners) fn(tab.id, { status: 'loading' }, { id: tab.id, windowId: 1 });
    },
    setCoreOverride(o) {
      coreOverride = o;
      droppedOnce = false;
    },
    releaseCoreWaiters() {
      const w = coreWaiters;
      coreWaiters = [];
      for (const r of w) r();
    },
  };

  Object.defineProperty(api, 'tabs', {
    configurable: true,
    value: {
      query: async () => [{ ...tab }],
      onUpdated: { addListener: (fn) => updatedListeners.push(fn), removeListener: () => {} },
      onActivated: { addListener: (fn) => activatedListeners.push(fn), removeListener: () => {} },
      onRemoved: { addListener: (fn) => removedListeners.push(fn), removeListener: () => {} },
    },
  });

  api.runtime.sendMessage = async (msg) => {
    if (msg && msg.type === 'queryCore' && coreOverride) {
      if (coreOverride.mode === 'hang') {
        await new Promise((r) => coreWaiters.push(r));
        return origSend(msg);
      }
      if (coreOverride.mode === 'stale') {
        return { ok: true, coreAvailable: false, reason: 'stale', totalMatched: 0, matches: [] };
      }
      if (coreOverride.mode === 'failed') {
        return { ok: true, coreAvailable: false, reason: 'failed', totalMatched: 0, matches: [] };
      }
      if (coreOverride.mode === 'locked') {
        return { ok: true, coreAvailable: false, reason: 'locked', totalMatched: 0, matches: [] };
      }
      if (coreOverride.mode === 'dropOnce' && !droppedOnce) {
        droppedOnce = true;
        throw new Error('Receiving end does not exist.');
      }
    }
    return origSend(msg);
  };
})();
`;
    fs.writeFileSync(path.join(tmpDir, 'test-tab-stub.js'), stubJs);
    const htmlPath = path.join(tmpDir, 'popup.html');
    const html = fs.readFileSync(htmlPath, 'utf8');
    fs.writeFileSync(
      htmlPath,
      html.replace('<script type="module" src="popup.js"></script>', '<script src="test-tab-stub.js"></script>\n  <script type="module" src="popup.js"></script>'),
    );
  }

  if (target === 'firefox' && stubTabs) {
    const bgPath = path.join(tmpDir, 'background.js');
    fs.appendFileSync(
      bgPath,
      `\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n`,
    );
  }
  return tmpDir;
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
      `--user-data-dir=${userDataDir}`,
      '--enable-unsafe-extension-debugging',
      '--window-size=460,680',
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
  const deadline = Date.now() + 45000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Chromium did not start: ${stderrBuf}`);
  }
  const cdp = new CDP(wsUrl);
  await cdp.open();
  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  let swTargetId = null;
  for (let i = 0; i < 60 && !swTargetId; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`,
    );
    if (sw) {
      swTargetId = sw.targetId;
      break;
    }
    await sleep(100);
  }
  assert(swTargetId, `Chrome SW did not register for ${extId}`);

  async function attachTarget(targetId) {
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    const consoleErrors = [];
    cdp.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.sessionId === sessionId && m.method === 'Runtime.exceptionThrown') {
        consoleErrors.push(m.params?.exceptionDetails?.text || 'exception');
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
    const key = async (keyName, code = keyName, text = '') => {
      await cdp.send('Page.bringToFront', {}, sessionId);
      const map = { ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Enter: 13, Escape: 27, Slash: 191, '/': 191, Home: 36, End: 35 };
      const vk = map[code] || map[keyName] || 0;
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: keyName, code, windowsVirtualKeyCode: vk, text }, sessionId);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: keyName, code, windowsVirtualKeyCode: vk }, sessionId);
    };
    const typeText = async (text) => {
      await cdp.send('Page.bringToFront', {}, sessionId);
      await cdp.send('Input.insertText', { text }, sessionId);
    };
    const screenshot = async (name) => {
      if (!SCREENSHOT_DIR) return;
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, 'base64'));
    };
    const close = async () => {
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
    };
    return { targetId, sessionId, evalJs, key, typeText, screenshot, close, consoleErrors };
  }

  async function openPopupAsTab() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const page = await attachTarget(targetId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 2, mobile: false },
      page.sessionId,
    );
    const loaded = cdp.waitForEvent('Page.loadEventFired', page.sessionId, 10000);
    await cdp.send(
      'Page.navigate',
      { url: `chrome-extension://${extId}/popup.html` },
      page.sessionId,
    );
    await loaded;
    for (let i = 0; i < 60; i++) {
      const len = await page.evalJs('document.getElementById("app")?.innerHTML.length || 0');
      if (len > 20) break;
      await sleep(50);
    }
    return page;
  }

  async function stopServiceWorker() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extId}/`),
    );
    if (sw) {
      await cdp.send('Target.closeTarget', { targetId: sw.targetId });
      await sleep(300);
    }
    return true;
  }

  async function stop() {
    cdp.close();
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return { extId, cdp, attachTarget, openPopupAsTab, stopServiceWorker, stop };
}

async function launchFirefox(extDir, profileDir, { idleMs = 30000 } = {}) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID }))});`,
      `user_pref("extensions.background.idle.timeout", ${idleMs});`,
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
    assert(main, 'Firefox main browser window not found');
    const r = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context: main.context },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (r.type === 'exception') {
      throw new Error(`Firefox chrome eval error: ${r.exceptionDetails?.text}`);
    }
    return unwrapBiDiValue(r.result);
  }

  let popupContext = null;
  async function findPopupContext(timeoutMs = 6000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const { contexts } = await bidi.send('browsingContext.getTree', {});
      const found = contexts.find(
        (c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'),
      );
      if (found) return found.context;
      await sleep(100);
    }
    return null;
  }

  async function pageIn(context) {
    const consoleErrors = [];
    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error(`Firefox eval error: ${r.exceptionDetails?.text}`);
      }
      return unwrapBiDiValue(r.result);
    };
    const key = async (keyName, code = keyName) => {
      await chromeEval(`(async () => {
        const tab = gBrowser.tabs.find((t) => t.linkedBrowser.currentURI.spec.endsWith('/popup.html'));
        if (tab) { gBrowser.selectedTab = tab; window.focus(); tab.linkedBrowser.focus(); }
        await new Promise((r) => setTimeout(r, 80));
        const tip = Cc['@mozilla.org/text-input-processor;1'].createInstance(Ci.nsITextInputProcessor);
        if (!tip.beginInputTransactionForTests(window)) throw new Error('no input transaction');
        const map = { ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Enter: 13, Escape: 27, '/': 191 };
        const ev = new KeyboardEvent('', { key: ${JSON.stringify(keyName)}, code: ${JSON.stringify(code)}, keyCode: map[${JSON.stringify(keyName)}] || 0 });
        tip.keydown(ev);
        tip.keyup(ev);
      })()`);
    };
    const typeText = async (text) => {
      await evalJs(`(() => {
        const el = document.activeElement;
        if (el && el.tagName === 'INPUT') {
          el.value += ${JSON.stringify(text)};
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
      })()`);
    };
    const close = async () => {};
    for (let i = 0; i < 60; i++) {
      const len = await evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return { context, evalJs, key, typeText, screenshot: async () => {}, close, consoleErrors };
  }

  async function openPopupAsTab() {
    if (popupContext) {
      await bidi.send('browsingContext.reload', { context: popupContext, wait: 'complete' }).catch(() => {
        popupContext = null;
      });
    }
    if (!popupContext) popupContext = await findPopupContext();
    assert(popupContext, 'Firefox popup context not found');
    return pageIn(popupContext);
  }

  async function stopServiceWorker() {
    await sleep(idleMs + 600);
    return true;
  }

  async function stop() {
    try {
      await bidi.send('session.end', {});
    } catch {}
    bidi.close();
    proc.kill('SIGTERM');
    await sleep(400);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return { bidi, chromeEval, openPopupAsTab, findPopupContext, pageIn, stopServiceWorker, stop };
}

async function waitForSelector(evalJs, sel, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const ok = await evalJs(`Boolean(document.querySelector(${JSON.stringify(sel)}))`);
    if (ok) return;
    await sleep(50);
  }
  const diag = await evalJs('document.getElementById("app")?.textContent?.slice(0, 260) || ""');
  throw new Error(`Timed out waiting for ${sel}. Text: ${diag}`);
}

async function connectViaRuntime(evalJs, vwUrl, email, password) {
  const res = await evalJs(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    let r = await api.runtime.sendMessage({
      type: 'connect',
      serverUrl: ${JSON.stringify(vwUrl)},
      email: ${JSON.stringify(email)},
      masterPassword: ${JSON.stringify(password)},
      stayDuration: '12h',
    });
    if (r?.ok && r.state?.screen === 'syncing') {
      r = await api.runtime.sendMessage({ type: 'sync' });
    }
    return { ok: Boolean(r?.ok), screen: r?.state?.screen ?? null, error: r?.error ?? null };
  })()`);
  assert(res?.ok && res.screen === 'unlocked', `connect/sync failed for ${email}: ${JSON.stringify(res)}`);
}

// --- Stage A proof: activeTab ONLY, NO stub, NO tabs permission, site on localhost ---
async function runStageA(browserName, servers) {
  console.log(`\nStage A (${browserName}): testing real activeTab grant on ${servers.siteUrl}...`);
  const srcDir = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const cleanCopy = makeTempExtCopy(srcDir, browserName, { stubTabs: false });
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-stagea-${browserName}-`));
  let inst = null;
  try {
    if (browserName === 'chrome') {
      inst = await launchChrome(cleanCopy, profileDir);
      // Open the test website (http://localhost:...) as the active tab in Chrome.
      const { targetId: siteTarget } = await inst.cdp.send('Target.createTarget', {
        url: servers.siteUrl,
      });
      await sleep(500);
      await inst.cdp.send('Target.activateTarget', { targetId: siteTarget });

      // Attempt real toolbar click via CDP Extensions.triggerAction (if supported by Chromium).
      let method = '';
      let popupTarget = null;
      try {
        await inst.cdp.send('Extensions.triggerAction', { targetId: siteTarget, id: inst.extId });
        method = 'CDP Extensions.triggerAction';
      } catch (err) {
        console.log(`  [info] chrome: Extensions.triggerAction unavailable (${err.message}); trying popup tab check`);
      }

      if (method) {
        for (let i = 0; i < 40 && !popupTarget; i++) {
          const { targetInfos } = await inst.cdp.send('Target.getTargets');
          popupTarget = targetInfos.find(
            (t) => t.url === `chrome-extension://${inst.extId}/popup.html` && t.targetId !== siteTarget,
          );
          if (!popupTarget) await sleep(100);
        }
      }

      if (!popupTarget) {
        // Check honestly whether opening popup.html as a tab receives activeTab (expected: NO).
        const tabPopup = await inst.openPopupAsTab();
        const urlFromTab = await tabPopup.evalJs(
          `chrome.tabs.query({ active: true, currentWindow: true }).then((ts) => ts[0]?.url ?? null).catch((e) => 'ERR:' + e.message)`,
        );
        console.log(
          `  [stage-a] chrome: real toolbar click NOT available in headless CDP; opened as extension tab -> tab.url=${JSON.stringify(urlFromTab)} (NOT claiming toolbar grant proven)`,
        );
        return;
      }

      const pop = await inst.attachTarget(popupTarget.targetId);
      const tabUrl = await pop.evalJs(
        `chrome.tabs.query({ active: true, currentWindow: true }).then((ts) => ts[0]?.url ?? null)`,
      );
      console.log(`  [stage-a] chrome: opened via ${method} -> tab.url=${JSON.stringify(tabUrl)}`);
      assert(tabUrl === servers.siteUrl, `chrome activeTab expected ${servers.siteUrl}, got ${tabUrl}`);
      console.log(`  [ok] chrome: Stage A PROVEN via ${method} with activeTab only`);
    } else {
      inst = await launchFirefox(cleanCopy, profileDir);
      // Open localhost test site as the selected tab in Firefox's real browser window.
      await inst.chromeEval(`(async () => {
        const tab = gBrowser.addTab(${JSON.stringify(servers.siteUrl)}, { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });
        gBrowser.selectedTab = tab;
        await new Promise((r) => setTimeout(r, 800));
        return tab.linkedBrowser.currentURI.spec;
      })()`);

      // Click the real extension toolbar button via browser chrome scope.
      const clickResult = await inst.chromeEval(`(async () => {
        const { CustomizableUI } = ChromeUtils.importESModule('resource:///modules/CustomizableUI.sys.mjs');
        const extId = 'notchkey@notchkey.example';
        const widgetId = extId.replace(/[^a-zA-Z0-9_-]/g, '_') + '-browser-action';
        const widget = CustomizableUI.getWidget(widgetId);
        const node = widget?.forWindow(window)?.node;
        if (!node) return { ok: false, reason: 'toolbar widget not found: ' + widgetId };
        node.click();
        await new Promise((r) => setTimeout(r, 800));
        return { ok: true, widgetId };
      })()`);
      console.log(`  [info] firefox: toolbar click attempt -> ${JSON.stringify(clickResult)}`);

      if (!clickResult?.ok) {
        console.log(`  [stage-a] firefox: real toolbar widget not clickable in headless mode (NOT claiming toolbar grant proven)`);
        return;
      }

      // Inspect the real extension popup browser inside the toolbar panel.
      const panelUrl = await inst.chromeEval(`(async () => {
        for (let i = 0; i < 30; i++) {
          const browsers = [...document.querySelectorAll('browser[webextension-view-type="popup"]')];
          const b = browsers.find((el) => el.currentURI?.spec?.endsWith('/popup.html'));
          if (b && b.contentWindow) {
            try {
              const api = b.contentWindow.wrappedJSObject?.browser;
              if (api) {
                const ts = await api.tabs.query({ active: true, currentWindow: true });
                return { ok: true, popupUrl: b.currentURI.spec, activeTabUrl: ts[0]?.url ?? null };
              }
            } catch (e) {
              return { ok: false, reason: String(e), popupUrl: b.currentURI.spec };
            }
          }
          await new Promise((r) => setTimeout(r, 150));
        }
        return { ok: false, reason: 'popup browser panel not found' };
      })()`);
      console.log(`  [stage-a] firefox: opened via real toolbar button click -> ${JSON.stringify(panelUrl)}`);
      if (panelUrl?.ok) {
        assert(
          panelUrl.activeTabUrl === servers.siteUrl,
          `firefox activeTab expected ${servers.siteUrl}, got ${panelUrl.activeTabUrl}`,
        );
        console.log(`  [ok] firefox: Stage A PROVEN via real toolbar button click with activeTab only`);
      } else {
        console.log(`  [stage-a] firefox: toolbar popup opened but activeTab check returned ${JSON.stringify(panelUrl)} (NOT claiming proven)`);
      }
    }
  } finally {
    await inst?.stop().catch(() => {});
    fs.rmSync(cleanCopy, { recursive: true, force: true });
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
}

// --- Full Step 2c suite (uses test-only temp copy stub in os.tmpdir()) ---
async function runPopup2cSuite(browserName, servers) {
  console.log(`\nRunning ${browserName} Step 2c popup home & search suite...`);
  const srcDir = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const takeShots = browserName === 'chrome' && Boolean(SCREENSHOT_DIR);
  const extCopy = makeTempExtCopy(srcDir, browserName, { stubTabs: true });
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-2c-prof-${browserName}-`));
  let inst = null;

  async function shot(popup, name) {
    if (!takeShots) return;
    await popup.evalJs('document.documentElement.dataset.theme = "light"');
    await sleep(180);
    await popup.screenshot(`${name}-light`);
    await popup.evalJs('document.documentElement.dataset.theme = "dark"');
    await sleep(180);
    await popup.screenshot(`${name}-dark`);
    await popup.evalJs('document.documentElement.dataset.theme = "light"');
  }

  try {
    inst =
      browserName === 'chrome'
        ? await launchChrome(extCopy, profileDir)
        : await launchFirefox(extCopy, profileDir);

    let popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#sf');
    await connectViaRuntime(popup.evalJs, servers.vwUrl, 'popup2c@example.test', 'Popup-2c-Password!');
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');

    // Verify search input focused on open and has item count placeholder
    const initCheck = await popup.evalJs(`({
      focusId: document.activeElement?.id || '',
      placeholder: document.getElementById('q')?.placeholder || '',
      hasDeadFill: /\\bFill\\b/.test(document.body.innerText),
      hasDeadAdd: Boolean(document.querySelector('[aria-label="Add a login"]')),
      hasDeadCopy: Boolean(document.querySelector('[aria-label*="Copy"]')),
      hasDeadGen: Boolean(document.querySelector('[aria-label*="generator"]')),
      hasOtherTab: Boolean(document.getElementById('tab-other')),
    })`);
    assert(initCheck.focusId === 'q', `${browserName}: expected focus on #q, got ${initCheck.focusId}`);
    assert(!initCheck.hasDeadFill, `${browserName}: dead Fill button found`);
    assert(!initCheck.hasDeadAdd, `${browserName}: dead Add button found`);
    assert(!initCheck.hasDeadCopy, `${browserName}: dead Copy button found`);
    assert(!initCheck.hasDeadGen, `${browserName}: dead generator button found`);
    assert(initCheck.hasOtherTab, `${browserName}: expected Other tab for identity/SSH key`);
    console.log(`  [ok] ${browserName}: #q focused on open, no dead buttons, Other tab visible`);

    // Not a website (about:blank)
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank')`);
    await sleep(200);
    const nonSite = await popup.evalJs(`({
      hasSiteHeading: Boolean(document.querySelector('#site-slot .site')),
      hasNoLogin: /No login for this site/.test(document.body.innerText),
    })`);
    assert(!nonSite.hasSiteHeading && !nonSite.hasNoLogin, `${browserName}: non-website showed site plate: ${JSON.stringify(nonSite)}`);
    await shot(popup, 'not-a-website');

    // 0 logins
    await popup.evalJs(`globalThis.__nk2c.setTab('https://empty.example/')`);
    await waitForSelector(popup.evalJs, '.site-none');
    assert(/No login for this site yet/.test(await popup.evalJs('document.getElementById("site-slot").textContent')));
    await shot(popup, 'site-0-logins');

    // 1 login
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitForSelector(popup.evalJs, '#site-accts .acct');
    assert((await popup.evalJs('document.querySelectorAll("#site-accts .acct").length')) === 1);
    await shot(popup, 'site-1-login');

    // 2 logins
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/')`);
    await sleep(250);
    assert((await popup.evalJs('document.querySelectorAll("#site-accts .acct").length')) === 2);
    await shot(popup, 'site-2-logins');

    // Hostile lookalike site -> 0 logins
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example.evil.test/')`);
    await waitForSelector(popup.evalJs, '.site-none');
    assert((await popup.evalJs('document.querySelectorAll("#site-accts .acct").length')) === 0, `${browserName}: lookalike site matched!`);
    console.log(`  [ok] ${browserName}: 0, 1, 2 logins + lookalike site rejected`);

    // 8 logins (scroll cap without pushing vault tabs off screen)
    await popup.evalJs(`globalThis.__nk2c.setTab('https://many.example/login')`);
    await sleep(250);
    const manyInfo = await popup.evalJs(`(() => {
      const box = document.getElementById('site-accts');
      const tabs = document.getElementById('tabs-slot')?.getBoundingClientRect();
      return {
        count: box?.querySelectorAll('.acct').length || 0,
        scrolls: (box?.scrollHeight || 0) > (box?.clientHeight || 0),
        tabsVisible: Boolean(tabs && tabs.bottom <= 560),
      };
    })()`);
    assert(manyInfo.count === 8 && manyInfo.scrolls && manyInfo.tabsVisible, `${browserName}: 8-login cap failed: ${JSON.stringify(manyInfo)}`);
    await shot(popup, 'site-8-logins');

    // HTTP downgrade warning
    await popup.evalJs(`globalThis.__nk2c.setTab('http://secure-login.example/login')`);
    await waitForSelector(popup.evalJs, '.site-warn');
    assert(/not secure|isn’t secure/i.test(await popup.evalJs('document.querySelector(".site-warn").textContent')));
    await shot(popup, 'site-http-downgrade');

    // Long host
    await popup.evalJs(`globalThis.__nk2c.setTab('https://anmeldung.serviceportal.verwaltung.digital-staatsmodernisierung.example/auth')`);
    await sleep(250);
    await shot(popup, 'long-host');

    // Tab changes while popup is open (including URL suppressed during cross-origin loading)
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitForSelector(popup.evalJs, '#site-accts .acct');
    await popup.evalJs(`globalThis.__nk2c.emitLoadingWithoutUrl()`);
    await sleep(150);
    assert((await popup.evalJs('document.querySelectorAll("#site-accts .acct").length')) === 0, `${browserName}: old site logins lingered after navigation!`);
    console.log(`  [ok] ${browserName}: 8-login scroll, HTTP warning, long host, live tab change clears old logins`);

    // Other tab screenshot & HTML escaping check
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank')`);
    await sleep(150);
    await popup.evalJs(`document.getElementById('tab-other').click()`);
    await sleep(150);
    await shot(popup, 'tabs-other');

    // XSS check with HTML-like login name
    await popup.evalJs(`globalThis.__nk2c.setTab('https://xss.example/login')`);
    await sleep(250);
    const xssRes = await popup.evalJs(`({
      xss: window.__xss ?? null,
      rawText: document.getElementById('site-slot').textContent || '',
    })`);
    assert(xssRes.xss === null, `${browserName}: XSS executed! ${JSON.stringify(xssRes)}`);
    assert(xssRes.rawText.includes('<script>'), `${browserName}: escaped script text missing`);
    console.log(`  [ok] ${browserName}: HTML-like names escaped, zero XSS`);

    // Capture search input DOM node identity so we prove #q is never rebuilt
    await popup.evalJs(`window.__origQ = document.getElementById('q')`);

    // Live search (English) + highlight
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.focus();
      q.value = 'two ops';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitForSelector(popup.evalJs, '#list mark');
    assert(await popup.evalJs(`document.getElementById('q') === window.__origQ`), `${browserName}: #q was rebuilt while typing!`);
    await shot(popup, 'search-results');

    // Search Bangla
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'বাংলা';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await sleep(250);
    const banglaText = await popup.evalJs(`document.getElementById('list').textContent || ''`);
    assert(banglaText.includes('বাংলা ব্যাংক'), `${browserName}: Bangla search failed: ${banglaText}`);

    // Search identity / SSH key so they are never hidden
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'SSH';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await sleep(200);
    assert((await popup.evalJs(`document.getElementById('list').textContent || ''`)).includes('Lab SSH Key'));

    // Nothing found
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'zzzz-no-match-999';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitForSelector(popup.evalJs, '.empty h2');
    assert(/Nothing matches/.test(await popup.evalJs('document.querySelector(".empty h2").textContent')));
    await shot(popup, 'search-nothing-found');

    // Background interrupted mid-search -> retries once and recovers
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'dropOnce' })`);
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'one site';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await sleep(250);
    assert((await popup.evalJs(`document.getElementById('list').textContent || ''`)).includes('One Site'));
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null)`);

    // Sync finishing while user types keeps search text and focus
    servers.state.extraItem = true;
    await popup.evalJs(`(() => {
      document.getElementById('q').focus();
      document.querySelector('[data-act="sync"]').click();
    })()`);
    await sleep(450);
    const afterSync = await popup.evalJs(`({
      val: document.getElementById('q')?.value || '',
      focusId: document.activeElement?.id || '',
      sameNode: document.getElementById('q') === window.__origQ,
    })`);
    assert(afterSync.val === 'one site' && afterSync.focusId === 'q' && afterSync.sameNode, `${browserName}: sync disturbed search: ${JSON.stringify(afterSync)}`);
    servers.state.extraItem = false;
    console.log(`  [ok] ${browserName}: search (multi-word, Bangla, SSH), retry on drop, sync keeps focus`);

    // Failure states: loading, stale, failed (never "no login" / "nothing matches")
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'stale' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'stale-test'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await sleep(200);
    const staleText = await popup.evalJs(`document.getElementById('list').textContent || ''`);
    assert(/Vault updated/.test(staleText) && !/Nothing matches/.test(staleText), `${browserName}: bad stale text: ${staleText}`);
    await shot(popup, 'core-stale');

    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'failed' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'fail-test'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await sleep(200);
    const failText = await popup.evalJs(`document.getElementById('list').textContent || ''`);
    assert(/aren’t working right now/.test(failText) && !/Nothing matches/.test(failText), `${browserName}: bad failed text: ${failText}`);
    await shot(popup, 'core-failed');

    // Site loading state screenshot
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'hang' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = ''; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitForSelector(popup.evalJs, '.site-loading');
    assert(!/No login for this site/.test(await popup.evalJs('document.getElementById("site-slot").textContent')));
    await shot(popup, 'site-loading');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null); globalThis.__nk2c.releaseCoreWaiters();`);
    await waitForSelector(popup.evalJs, '#site-accts .acct');

    // Keyboard-only flow: Down -> Enter opens item page -> Escape returns -> `/` focuses search -> tab arrows
    await popup.evalJs(`document.getElementById('q').focus()`);
    await popup.key('ArrowDown', 'ArrowDown');
    await popup.key('Enter', 'Enter');
    await waitForSelector(popup.evalJs, '.ttl h1');
    const itemTitle = await popup.evalJs(`document.querySelector('.ttl h1')?.textContent || ''`);
    assert(itemTitle.includes('One Site'), `${browserName}: expected One Site item page, got ${itemTitle}`);
    await shot(popup, 'item-page');
    await popup.key('Escape', 'Escape');
    await waitForSelector(popup.evalJs, '#q');
    // Tab arrow navigation + `/` focuses search
    await popup.evalJs(`document.getElementById('tab-logins').focus()`);
    await popup.key('ArrowRight', 'ArrowRight');
    await sleep(100);
    assert((await popup.evalJs(`document.getElementById('tab-fav')?.getAttribute('aria-selected')`)) === 'true', `${browserName}: ArrowRight did not move to Favourites tab`);
    await popup.key('/', 'Slash');
    await sleep(80);
    assert((await popup.evalJs(`document.activeElement?.id`)) === 'q', `${browserName}: / did not focus #q`);
    await popup.evalJs(`document.getElementById('tab-logins').click()`);
    await sleep(80);

    // Lock while searching clears everything from DOM
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'one'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#list mark');
    // Escape clears search and keeps focus on #q
    await popup.key('Escape', 'Escape');
    await sleep(100);
    assert((await popup.evalJs(`document.getElementById('q')?.value`)) === '', `${browserName}: Escape did not clear search`);
    assert((await popup.evalJs(`document.activeElement?.id`)) === 'q', `${browserName}: Escape clearing search lost focus`);
    // Now lock while searching
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'one'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#list mark');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'locked' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'two'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#uf');
    assert((await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0);
    assert(!(await popup.evalJs(`document.body.innerText.includes('One Site')`)));
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null)`);
    console.log(`  [ok] ${browserName}: stale/failed/loading states, keyboard item flow, lock clears search`);

    // Favourites empty screenshot (separate account)
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'signOut' });
    })()`);
    await connectViaRuntime(popup.evalJs, servers.vwUrl, 'nofav@example.test', 'NoFav-Password!');
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#tab-fav');
    await popup.evalJs(`document.getElementById('tab-fav').click()`);
    await sleep(150);
    await shot(popup, 'favourites-empty');

    assert(popup.consoleErrors.length === 0, `${browserName}: console errors: ${popup.consoleErrors.join('; ')}`);
    console.log(`  [ok] ${browserName}: favourites empty, zero console errors`);
  } finally {
    await inst?.stop().catch(() => {});
    fs.rmSync(extCopy, { recursive: true, force: true });
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
}

// --- Timing benchmarks at 1,000 and 10,000 items ---
async function runPopupPerf(browserName, servers) {
  console.log(`\nRunning ${browserName} popup UI timing (1,000 & 10,000 items)...`);
  const srcDir = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extCopy = makeTempExtCopy(srcDir, browserName, { stubTabs: true });

  for (const [label, email, password, targetUrl, searchWord, expectedName] of [
    ['1,000 items', 'p1k@example.test', 'Perf1k-Pass!', 'https://svc999.example/login', 'service 00999', 'Service 00999'],
    ['10,000 items', 'p10k@example.test', 'Perf10k-Pass!', 'https://svc9999.example/login', 'service 09999', 'Service 09999'],
  ]) {
    const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-2c-perf-${browserName}-`));
    const inst =
      browserName === 'chrome'
        ? await launchChrome(extCopy, profileDir)
        : await launchFirefox(extCopy, profileDir);
    try {
      let popup = await inst.openPopupAsTab();
      await waitForSelector(popup.evalJs, '#sf');
      await connectViaRuntime(popup.evalJs, servers.vwUrl, email, password);
      await popup.close();

      // Reopen cold popup and measure open + first site match
      const tOpen0 = Date.now();
      popup = await inst.openPopupAsTab();
      await waitForSelector(popup.evalJs, '#q');
      const openMs = Date.now() - tOpen0;

      const tFirst0 = Date.now();
      await popup.evalJs(`globalThis.__nk2c.setTab(${JSON.stringify(targetUrl)})`);
      await waitForSelector(popup.evalJs, '#site-accts .acct', 30000);
      const firstResultMs = Date.now() - tFirst0;

      const keySamples = [];
      for (let i = 0; i < 5; i++) {
        const ms = await popup.evalJs(`(async () => {
          const q = document.getElementById('q');
          const t0 = performance.now();
          q.value = ${JSON.stringify(searchWord)};
          q.dispatchEvent(new Event('input', { bubbles: true }));
          const deadline = t0 + 10000;
          while (performance.now() < deadline) {
            if ((document.getElementById('list')?.textContent || '').includes(${JSON.stringify(expectedName)})) {
              return Math.round((performance.now() - t0) * 10) / 10;
            }
            await new Promise((r) => setTimeout(r, 8));
          }
          throw new Error('search result timeout');
        })()`);
        keySamples.push(ms);
        await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = ''; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await sleep(30);
      }
      keySamples.sort((a, b) => a - b);
      const domRows = await popup.evalJs(`document.querySelectorAll('#list [data-item-id]').length`);
      console.log(
        `  [perf-2c] ${browserName} | ${label}: open=${openMs}ms, first_result=${firstResultMs}ms, keypress_median=${keySamples[2]}ms, dom_rows=${domRows}`,
      );
      assert(domRows > 0 && domRows < 100, `${browserName}: expected virtualized rows (<100), got ${domRows}`);
      await popup.close();
    } finally {
      await inst.stop().catch(() => {});
      fs.rmSync(profileDir, { recursive: true, force: true });
    }
  }
  fs.rmSync(extCopy, { recursive: true, force: true });
}

// Main
await loadCryptoHelper();
checkShippedBuildClean();
const servers = await startServers();
try {
  const targets = TARGET_BROWSER === 'all' ? ['chrome', 'firefox'] : [TARGET_BROWSER];
  for (const b of targets) {
    await runStageA(b, servers);
    await runPopup2cSuite(b, servers);
    await runPopupPerf(b, servers);
  }
  console.log(`\nPOPUP 2C TESTS PASSED (${TARGET_BROWSER})`);
} finally {
  servers.vwServer.close();
  servers.siteServer.close();
}
