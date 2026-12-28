import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import * as esbuild from 'esbuild';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');

const args = process.argv.slice(2);
const bIdx = args.indexOf('--browser');
const TARGET_BROWSER = bIdx >= 0 ? args[bIdx + 1] : 'chrome';

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

let cryptoHelper = null;
async function loadCryptoHelper() {
  const out = path.join(ROOT, 'out', 'copy-recent-e2e-crypto.mjs');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/totp.ts';
      `,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: out,
  });
  cryptoHelper = await import(out);
}

function base32Encode(buf) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let val = 0;
  let out = '';
  for (const b of buf) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alpha[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alpha[(val << (5 - bits)) & 31];
  return out;
}

const SITE_URL = 'https://shop.example/signin';

const DATA = {
  acct1Email: 'first-user@shop.example',
  acct1Pass: 'First-Master-Pass-1!',
  acct2Email: 'second-user@shop.example',
  acct2Pass: 'Second-Master-Pass-2!',
  siteA: {
    id: 'site-login-a',
    name: 'Shop 1 Primary',
    username: '  alpha@shop.example  ',
    password: '  Alpha-Pass-1!\nLine2  ',
    totp: base32Encode(Buffer.from('12345678901234567890')),
    notes: 'Alpha notes\nLine 2 - café',
    uri: 'https://shop.example/signin?account=alpha',
  },
  siteB: {
    id: 'site-login-b',
    name: 'Shop 2 Secondary',
    username: 'beta@shop.example',
    password: 'Beta-Pass-2!',
    totp: base32Encode(Buffer.from('ABCDEFGHIJKLMNOPQRST')),
    notes: 'Beta notes',
    uri: 'https://shop.example/signin?account=beta',
  },
  siteC: {
    id: 'site-login-c',
    name: 'Shop 3 Protected',
    username: 'gamma@shop.example',
    password: 'Gamma-Reprompt-3!',
    totp: base32Encode(Buffer.from('ZYXWVUTSRQPONMLKJIHG')),
    notes: 'Protected notes',
    uri: 'https://shop.example/signin?account=gamma',
  },
};

async function expectedTotp(secret, nowMs = Date.now()) {
  const gen = await cryptoHelper.computeTotp(secret, nowMs);
  assert(gen.ok, 'valid TOTP secret');
  return gen.code;
}

async function startMockServer() {
  const accounts = new Map();
  let syncCalls = 0;

  async function makeAccount(email, password, buildCiphers) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const rawUserKey = crypto.randomBytes(64);
    const wrappedUserKey = await cryptoHelper.encryptV1(rawUserKey, stretched);
    const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), rawUserKey);
    const ciphers = await buildCiphers(enc);
    const rec = { email, password, kdf, authHash, wrappedUserKey, enc, ciphers };
    accounts.set(email.toLowerCase(), rec);
    return rec;
  }

  const acct1 = await makeAccount(DATA.acct1Email, DATA.acct1Pass, async (enc) => {
    const list = [
      {
        id: DATA.siteA.id,
        type: 1,
        name: await enc(DATA.siteA.name),
        notes: await enc(DATA.siteA.notes),
        login: {
          username: await enc(DATA.siteA.username),
          password: await enc(DATA.siteA.password),
          totp: await enc(DATA.siteA.totp),
          uris: [{ uri: await enc(DATA.siteA.uri), match: null }],
        },
        favorite: false,
        reprompt: 0,
        revisionDate: '2026-01-01T00:00:00Z',
      },
      {
        id: DATA.siteB.id,
        type: 1,
        name: await enc(DATA.siteB.name),
        notes: await enc(DATA.siteB.notes),
        login: {
          username: await enc(DATA.siteB.username),
          password: await enc(DATA.siteB.password),
          totp: await enc(DATA.siteB.totp),
          uris: [{ uri: await enc(DATA.siteB.uri), match: null }],
        },
        favorite: false,
        reprompt: 0,
        revisionDate: '2026-01-01T00:00:00Z',
      },
      {
        id: DATA.siteC.id,
        type: 1,
        name: await enc(DATA.siteC.name),
        notes: await enc(DATA.siteC.notes),
        login: {
          username: await enc(DATA.siteC.username),
          password: await enc(DATA.siteC.password),
          totp: await enc(DATA.siteC.totp),
          uris: [{ uri: await enc(DATA.siteC.uri), match: null }],
        },
        favorite: false,
        reprompt: 1,
        revisionDate: '2026-01-01T00:00:00Z',
      },
    ];
    for (let i = 1; i <= 22; i++) {
      const n = String(i).padStart(2, '0');
      list.push({
        id: `other-${n}`,
        type: 1,
        name: await enc(`Service ${n}`),
        login: {
          username: await enc(`u${n}@svc${n}.example`),
          password: await enc(`Pass-Svc-${n}!`),
          uris: [{ uri: await enc(`https://svc${n}.example/login`), match: null }],
        },
        favorite: false,
        reprompt: 0,
        revisionDate: '2026-01-01T00:00:00Z',
      });
    }
    return list;
  });

  await makeAccount(DATA.acct2Email, DATA.acct2Pass, async (enc) => [
    {
      id: 'acct2-only-1',
      type: 1,
      name: await enc('Second Vault Login'),
      login: {
        username: await enc('second@other.example'),
        password: await enc('Second-Secret-1!'),
        uris: [{ uri: await enc('https://other.example/login'), match: null }],
      },
      favorite: false,
      reprompt: 0,
      revisionDate: '2026-01-01T00:00:00Z',
    },
  ]);

  const tokenToEmail = new Map();

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const u = new URL(req.url, 'http://127.0.0.1');
      if (u.pathname === '/paste-probe') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><textarea id="clip" rows="8" cols="60"></textarea></body></html>');
        return;
      }
      const json = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (u.pathname === '/identity/accounts/prelogin') {
        const parsed = JSON.parse(body || '{}');
        const acct = accounts.get(String(parsed.email || '').toLowerCase());
        return json(200, { kdf: acct?.kdf.kdf ?? 0, kdfIterations: acct?.kdf.iterations ?? 600000 });
      }
      if (u.pathname === '/identity/connect/token') {
        const params = new URLSearchParams(body);
        const email = String(params.get('username') || '').toLowerCase();
        const acct = accounts.get(email);
        if (!acct) return json(400, { error: 'invalid_grant', error_description: 'Unknown account.' });
        if (params.get('grant_type') === 'password' && params.get('password') !== acct.authHash) {
          return json(400, { error: 'invalid_grant', error_description: 'Invalid username or password.' });
        }
        const tok = `tok-${email}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        tokenToEmail.set(tok, email);
        return json(200, {
          access_token: tok,
          refresh_token: `ref-${email}`,
          expires_in: 3600,
          token_type: 'Bearer',
          Key: acct.wrappedUserKey,
          Kdf: acct.kdf.kdf,
          KdfIterations: acct.kdf.iterations,
        });
      }
      if (u.pathname === '/api/sync') {
        syncCalls++;
        const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        const email = tokenToEmail.get(auth);
        const acct = email ? accounts.get(email) : null;
        if (!acct) return json(401, { message: 'Unauthorized' });
        return json(200, {
          profile: {
            id: `uid-${email}`,
            email: acct.email,
            key: acct.wrappedUserKey,
            organizations: [],
          },
          folders: [],
          ciphers: acct.ciphers,
        });
      }
      return json(404, { message: 'not found' });
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    url: baseUrl,
    pasteUrl: `${baseUrl}/paste-probe`,
    acct1,
    getSyncCalls: () => syncCalls,
    resetSyncCalls: () => {
      syncCalls = 0;
    },
    close: () => new Promise((r) => server.close(r)),
  };
}

function makeExtCopy(srcDir) {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-e2e-ext-'));
  fs.cpSync(srcDir, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));

  const stub = `
    (() => {
      const api = globalThis.browser || globalThis.chrome;
      if (!api?.tabs) return;
      window.__nkTestTabUrl = ${JSON.stringify(SITE_URL)};
      const orig = api.tabs.query.bind(api.tabs);
      api.tabs.query = async (q) => {
        if (window.__nkTestTabUrl) return [{ id: 101, windowId: 1, url: window.__nkTestTabUrl, active: true }];
        return orig(q);
      };
    })();
  `;
  fs.writeFileSync(path.join(copyDir, 'tab-stub.js'), stub);
  const htmlPath = path.join(copyDir, 'popup.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  fs.writeFileSync(
    htmlPath,
    html.replace(
      '<script type="module" src="popup.js"></script>',
      '<script src="tab-stub.js"></script>\n  <script type="module" src="popup.js"></script>',
    ),
  );
  return copyDir;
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
  const deadline = Date.now() + 20000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) throw new Error('Chrome did not start');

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

    const evalJs = async (expression) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression, returnByValue: true, awaitPromise: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'eval error');
      }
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
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) throw new Error('missing ' + ${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: r.x + r.width/2, y: r.y + r.height/2 }; })()`,
        );
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
      },
      async realKey(key, focusSelector) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        if (focusSelector) {
          await evalJs(`document.querySelector(${JSON.stringify(focusSelector)})?.focus()`);
        }
        const vkMap = { Enter: 13, Escape: 27, ArrowDown: 40, ArrowUp: 38, Tab: 9 };
        const vk = vkMap[key] || 0;
        const extra = key === 'Enter' ? { text: '\r', unmodifiedText: '\r' } : {};
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, ...extra }, sessionId);
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk }, sessionId);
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
    await sleep(70);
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
      await sleep(150);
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
  const deadline = Date.now() + 25000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) throw new Error('Firefox BiDi did not start');

  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  const { contexts } = await bidi.send('browsingContext.getTree', {});
  const pasteCtx = contexts[0].context;
  await bidi.send('browsingContext.navigate', { context: pasteCtx, url: pasteUrl, wait: 'complete' });

  async function openPopup() {
    const { context: ctx } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.setViewport', { context: ctx, viewport: { width: 400, height: 600 } }).catch(() => {});
    await bidi.send('browsingContext.navigate', {
      context: ctx,
      url: `moz-extension://${EXT_UUID}/popup.html`,
      wait: 'complete',
    });
    await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});

    const evalJs = async (expression) => {
      const r = await bidi.send('script.evaluate', {
        expression,
        target: { context: ctx },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') throw new Error(r.exceptionDetails?.text || 'eval error');
      return unwrapBiDiValue(r.result);
    };

    const keyChar = {
      Enter: '\uE007',
      Escape: '\uE00C',
      ArrowDown: '\uE015',
      ArrowUp: '\uE013',
      Tab: '\uE004',
    };

    return {
      evalJs,
      async bringToFront() {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
      },
      async realClick(selector) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) throw new Error('missing ' + ${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2) }; })()`,
        );
        await bidi.send('input.performActions', {
          context: ctx,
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
      async realKey(key, focusSelector) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        if (focusSelector) {
          await evalJs(`document.querySelector(${JSON.stringify(focusSelector)})?.focus()`);
        }
        const ch = keyChar[key] || key;
        await bidi.send('input.performActions', {
          context: ctx,
          actions: [
            {
              type: 'key',
              id: 'kbd',
              actions: [
                { type: 'keyDown', value: ch },
                { type: 'keyUp', value: ch },
              ],
            },
          ],
        });
      },
      async close() {
        await bidi.send('browsingContext.close', { context: ctx }).catch(() => {});
      },
    };
  }

  async function readClipboard(returnPopup) {
    await bidi.send('browsingContext.activate', { context: pasteCtx }).catch(() => {});
    await bidi.send('script.evaluate', {
      expression: '(() => { const el = document.getElementById("clip"); el.value = ""; el.focus(); })()',
      target: { context: pasteCtx },
      awaitPromise: false,
      resultOwnership: 'none',
    });
    await bidi.send('input.performActions', {
      context: pasteCtx,
      actions: [
        {
          type: 'key',
          id: 'kbd',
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
    const r = await bidi.send('script.evaluate', {
      expression: 'document.getElementById("clip").value',
      target: { context: pasteCtx },
      awaitPromise: false,
      resultOwnership: 'none',
    });
    if (returnPopup) await returnPopup.bringToFront();
    return unwrapBiDiValue(r.result) ?? '';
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

async function waitFor(fn, desc, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return;
    } catch {}
    await sleep(60);
  }
  throw new Error(`Timed out waiting for: ${desc}`);
}

async function signIn(popup, url, email, password) {
  await waitFor(() => popup.evalJs(`Boolean(document.getElementById('sf'))`), 'setup form');
  await popup.evalJs(`
    document.getElementById('srv').value = ${JSON.stringify(url)};
    document.getElementById('em').value = ${JSON.stringify(email)};
    document.getElementById('mp').value = ${JSON.stringify(password)};
    document.getElementById('stay').value = '12h';
    document.getElementById('sf').requestSubmit();
  `);
  await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'unlocked home');
}

async function runSuite(bname) {
  console.log(`\nRunning independent copy & Recent checks on ${bname}...`);
  const mock = await startMockServer();
  const extDir = makeExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-e2e-prof-${bname}-`));
  const browser =
    bname === 'chrome'
      ? await launchChrome(extDir, profileDir, mock.pasteUrl)
      : await launchFirefox(extDir, profileDir, mock.pasteUrl);

  const failures = [];
  try {
    let popup = await browser.openPopup();
    await signIn(popup, mock.url, DATA.acct1Email, DATA.acct1Pass);
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`),
      '3 site logins visible',
    );

    // 1. Two+ logins on one site: Arrow keys, clicks, Enter, reprompt
    // Initial selection is siteA
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(
      () => popup.evalJs(`document.querySelector('[data-act="copyHome"][data-kind="password"]')?.textContent?.includes('Copied')`),
      'siteA copied',
    );
    assert((await browser.readClipboard(popup)) === DATA.siteA.password, `${bname}: initial home password copy matched siteA`);

    // ArrowDown twice from search input -> cur=0 (siteA), cur=1 (siteB)
    await popup.realKey('ArrowDown', '#q');
    await sleep(60);
    await popup.realKey('ArrowDown', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'ArrowDown highlights siteB',
    );
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteB.username, `${bname}: ArrowDown siteB username mismatch`);
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteB.password, `${bname}: ArrowDown siteB password mismatch`);
    const beforeTotpB = Date.now();
    await popup.realClick('[data-act="copyHome"][data-kind="totp"]');
    await sleep(150);
    const afterTotpB = Date.now();
    const pastedTotpB = await browser.readClipboard(popup);
    const validB = new Set([await expectedTotp(DATA.siteB.totp, beforeTotpB), await expectedTotp(DATA.siteB.totp, afterTotpB)]);
    assert(validB.has(pastedTotpB), `${bname}: ArrowDown siteB TOTP mismatch: got ${pastedTotpB}`);

    // ArrowUp -> back to siteA
    await popup.realKey('ArrowUp', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteA.id)}`),
      'ArrowUp highlights siteA',
    );
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.password, `${bname}: ArrowUp siteA password mismatch`);

    // Real click on unselected siteB row -> selects siteB
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'click selects siteB',
    );
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteB.password, `${bname}: clicked siteB password mismatch`);

    // ArrowDown to siteC (reprompt) -> copy password requires master password
    await popup.realKey('ArrowDown', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteC.id)}`),
      'ArrowDown highlights siteC',
    );
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('hrmp'))`), 'home reprompt shown');
    // Wrong password rejected, clipboard stays Beta-Pass-2!
    await popup.evalJs(`document.getElementById('hrmp').value = 'Wrong-Pass!';`);
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('hrmpe'))`), 'home reprompt error');
    assert((await browser.readClipboard(popup)) === DATA.siteB.password, `${bname}: wrong reprompt overwrote clipboard`);
    // Wait past reprompt wrong-attempt cooldown, then submit correct master password via real click
    await sleep(1300);
    await popup.evalJs(`document.getElementById('hrmp').value = ${JSON.stringify(DATA.acct1Pass)};`);
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs(`!document.getElementById('hrf')`), 'home reprompt closed');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteC.password, `${bname}: reprompt siteC password mismatch`);

    // ArrowUp to siteB, press Enter -> opens siteB detail
    await popup.realKey('ArrowUp', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'ArrowUp back to siteB',
    );
    await popup.realKey('Enter', '#q');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes(${JSON.stringify(DATA.siteB.name)}) && Boolean(document.querySelector('[data-act="back"]'))`),
      'Enter opened siteB detail',
    );
    await sleep(150);
    await popup.realClick('[data-act="back"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back to home');

    // Sync that removes the chosen login (siteB) — siteB stays selected after Back
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'siteB selected before removal sync',
    );
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.siteB.id);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 2`),
      'siteB removed after sync',
    );
    const remainingState = await popup.evalJs(`({
      onId: document.querySelector('#site-accts .acct.on')?.dataset?.itemId || null,
      curId: document.querySelector('#site-accts .acct.cur')?.dataset?.itemId || null,
    })`);
    console.log(`  [info] ${bname}: after sync removed siteB: ${JSON.stringify(remainingState)}`);
    assert(remainingState.onId === DATA.siteA.id, `${bname}: expected siteA selected after siteB removed, got ${remainingState.onId}`);
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await sleep(150);
    const copiedAfterRemove = await browser.readClipboard(popup);
    assert(copiedAfterRemove === DATA.siteA.password, `${bname}: copy after removing chosen login did not copy siteA`);

    // Prove what Enter opens right after sync removed siteB (while #q is focused)
    await popup.realKey('Enter', '#q');
    await waitFor(
      () => popup.evalJs(`Boolean(document.querySelector('[data-act="back"]'))`),
      'Enter opened a detail page after sync removal',
    );
    const openedHeading = await popup.evalJs(`(document.querySelector('h1, .detail-title, .head h2, .hd-t')?.textContent || document.body.innerText.slice(0, 120)).trim()`);
    console.log(`  [info] ${bname}: Enter after sync-removal opened: ${JSON.stringify(openedHeading)}`);
    if (remainingState.curId !== null && remainingState.curId !== remainingState.onId) {
      failures.push(
        `${bname}: sync removing chosen login leaves highlight split (.on=${remainingState.onId} copied, .cur=${remainingState.curId}, Enter opened ${JSON.stringify(openedHeading)})`,
      );
    } else if (!openedHeading.includes(DATA.siteA.name)) {
      failures.push(
        `${bname}: Enter after sync-removal opened ${JSON.stringify(openedHeading)} instead of ${DATA.siteA.name}`,
      );
    }
    // Ensure we are on siteA detail for section 2 (detail copy checks)
    if (!openedHeading.includes(DATA.siteA.name)) {
      await sleep(150);
      await popup.realClick('[data-act="back"]');
      await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back to home after split-highlight check');
      await popup.realClick(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
      await waitFor(
        () => popup.evalJs(`document.body.innerText.includes(${JSON.stringify(DATA.siteA.name)}) && Boolean(document.querySelector('[data-act="copyDetail"][data-kind="notes"]'))`),
        'opened siteA detail',
      );
    }
    console.log(`  [ok] ${bname}: site picker Arrow/click/Enter, reprompt, and sync-removes-chosen checked`);

    // 2. Detail page: copy username, password, 2FA code, notes, website; compare each pasted value
    await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: detail username exact paste mismatch`);

    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.password, `${bname}: detail password exact paste mismatch`);
    const pwDots = await popup.evalJs(`document.getElementById('detail-pw-val')?.classList.contains('dots')`);
    assert(pwDots === true, `${bname}: copying password must not reveal it in DOM`);

    const t0 = Date.now();
    await popup.realClick('[data-act="copyDetail"][data-kind="totp"]');
    await sleep(150);
    const t1 = Date.now();
    const pastedTotpA = await browser.readClipboard(popup);
    const validA = new Set([await expectedTotp(DATA.siteA.totp, t0), await expectedTotp(DATA.siteA.totp, t1)]);
    assert(validA.has(pastedTotpA) && !pastedTotpA.includes(' '), `${bname}: detail TOTP paste mismatch: ${pastedTotpA}`);

    await popup.realClick('[data-act="copyDetail"][data-kind="notes"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.notes, `${bname}: detail notes exact paste mismatch`);

    await popup.realClick('[data-act="copyDetail"][data-kind="uri"][data-x="0"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.uri, `${bname}: detail website exact paste mismatch`);
    console.log(`  [ok] ${bname}: detail copy username/password/2FA/notes/website exact paste`);

    // 3. Two popups open during a sync (Popup 1 on siteA detail, Popup 2 triggers sync)
    const popup2 = await browser.openPopup();
    await waitFor(() => popup2.evalJs(`Boolean(document.getElementById('q'))`), 'popup2 unlocked');
    const updatedNotes = 'Notes updated via sync from popup 2!';
    const siteACipher = mock.acct1.ciphers.find((c) => c.id === DATA.siteA.id);
    siteACipher.notes = await mock.acct1.enc(updatedNotes);
    mock.acct1.ciphers.push({
      id: 'synced-fresh-item',
      type: 1,
      name: await mock.acct1.enc('Fresh Synced Login'),
      login: {
        username: await mock.acct1.enc('fresh@sync.example'),
        password: await mock.acct1.enc('Fresh-Pass!'),
        uris: [{ uri: await mock.acct1.enc('https://sync.example'), match: null }],
      },
      favorite: false,
      reprompt: 0,
      revisionDate: '2026-01-02T00:00:00Z',
    });
    mock.resetSyncCalls();
    await popup2.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes(${JSON.stringify(updatedNotes)})`),
      'popup1 detail updated from popup2 sync',
    );
    await sleep(800);
    assert(mock.getSyncCalls() === 1, `${bname}: expected exactly 1 sync call, got ${mock.getSyncCalls()}`);
    await popup2.close();
    console.log(`  [ok] ${bname}: two popups open during sync updated both with no loop`);

    // 4. Refused clipboard write
    await popup.bringToFront();
    await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: sentinel before refused write`);
    await popup.evalJs(`
      window.__origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = () => Promise.reject(new DOMException('Refused', 'NotAllowedError'));
    `);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes('Press copy again')`),
      'refused clipboard shows Press copy again',
    );
    const btnHasOk = await popup.evalJs(`document.querySelector('[data-act="copyDetail"][data-kind="password"]')?.classList.contains('ok')`);
    assert(btnHasOk === false, `${bname}: refused write must not show check state`);
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: refused write must leave clipboard untouched`);
    await popup.evalJs(`navigator.clipboard.writeText = window.__origWriteText;`);
    console.log(`  [ok] ${bname}: refused clipboard write handled cleanly`);

    // 5. Lock during a copy
    await popup.evalJs(`
      (() => {
        const api = globalThis.browser || globalThis.chrome;
        const orig = api.runtime.sendMessage.bind(api.runtime);
        window.__origSendMessage = orig;
        api.runtime.sendMessage = async (msg) => {
          if (msg && msg.type === 'copyItemValue') {
            await orig({ type: 'lock' });
            return orig(msg);
          }
          return orig(msg);
        };
      })();
    `);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('uf'))`), 'locked screen after lock during copy');
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: lock during copy must not overwrite clipboard`);
    // Unlock again
    await popup.evalJs(`
      document.getElementById('mp').value = ${JSON.stringify(DATA.acct1Pass)};
      document.getElementById('uf').requestSubmit();
    `);
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 're-unlocked after lock-during-copy');
    await popup.evalJs(`
      const api = globalThis.browser || globalThis.chrome;
      if (window.__origSendMessage) api.runtime.sendMessage = window.__origSendMessage;
    `);
    console.log(`  [ok] ${bname}: lock during copy transitioned to Locked and did not copy`);

    // 6. Recent tab: order, limit of 20, nothing readable in storage, gone after sign-out & for second account
    // Record 22 distinct non-site items in order other-01 .. other-22, then re-use other-05 so it moves to top
    for (let i = 1; i <= 22; i++) {
      const id = `other-${String(i).padStart(2, '0')}`;
      const r = await popup.evalJs(`
        (globalThis.browser || globalThis.chrome).runtime.sendMessage({
          type: 'recordRecent',
          itemId: ${JSON.stringify(id)},
        })
      `);
      assert(r && r.ok, `${bname}: recordRecent ${id} failed`);
      await sleep(12);
    }
    const rTop = await popup.evalJs(`
      (globalThis.browser || globalThis.chrome).runtime.sendMessage({
        type: 'recordRecent',
        itemId: 'other-05',
      })
    `);
    assert(rTop && rTop.ok, `${bname}: recordRecent other-05 re-bump failed`);

    // Check storage.local: recentUsed must be encrypted v1.<iv>.<ct> with no readable IDs/timestamps,
    // and full storage.local must have zero plaintext names/usernames/passwords.
    const storageObj = await popup.evalJs(`(globalThis.browser || globalThis.chrome).storage.local.get(null)`);
    const recentRaw = JSON.stringify(storageObj.recentUsed ?? null);
    assert(typeof storageObj.recentUsed === 'string' && /^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(storageObj.recentUsed), `${bname}: expected encrypted v1 recentUsed blob, got ${recentRaw.slice(0, 80)}`);
    for (const needle of ['other-05', 'other-22', 'other-03', DATA.siteA.id, '2026']) {
      assert(!recentRaw.includes(needle), `${bname}: readable Recent metadata in recentUsed: ${needle}`);
    }
    const storageDump = JSON.stringify(storageObj);
    for (const needle of ['Service 22', 'Pass-Svc-22!', DATA.siteA.name, DATA.siteA.password, DATA.siteA.username]) {
      assert(!storageDump.includes(needle), `${bname}: plaintext secret leak in storage.local: ${needle}`);
    }

    // Reopen popup -> Recent tab should be default, limit 20, newest-first: other-05, other-22 .. other-03
    await popup.close();
    popup = await browser.openPopup();
    await waitFor(() => popup.evalJs(`document.getElementById('tab-recent')?.getAttribute('aria-selected') === 'true'`), 'Recent tab default');

    const recentIds = await popup.evalJs(`
      (globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' }).then((r) => r.state.recentIds)
    `);
    const expectedOrder = ['other-05'];
    for (let i = 22; i >= 3; i--) {
      const id = `other-${String(i).padStart(2, '0')}`;
      if (id !== 'other-05') expectedOrder.push(id);
    }
    // Wait: siteA was copied earlier before other-01..22, so siteA was pushed out past 20!
    assert(recentIds.length === 20, `${bname}: expected 20 recent items, got ${recentIds.length}`);
    assert(
      JSON.stringify(recentIds) === JSON.stringify(expectedOrder),
      `${bname}: recent order mismatch: got ${JSON.stringify(recentIds.slice(0, 6))} expected ${JSON.stringify(expectedOrder.slice(0, 6))}`,
    );

    // Also verify rendered top row in Recent tab is Service 05, and current-site items are excluded
    const firstRowId = await popup.evalJs(`document.querySelector('#list .row')?.dataset?.itemId`);
    assert(firstRowId === 'other-05', `${bname}: expected first rendered Recent row to be other-05, got ${firstRowId}`);

    // Sign out -> Recent gone from storage
    await popup.realClick('[data-act="settings"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('theme'))`), 'settings open');
    await popup.realClick('[data-act="signOut"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('sf'))`), 'signed out');
    const afterSignOutStorage = await popup.evalJs(`(globalThis.browser || globalThis.chrome).storage.local.get(null).then((r) => JSON.stringify(r))`);
    assert(!afterSignOutStorage.includes('recentUsed'), `${bname}: recentUsed still in storage after sign-out`);

    // Second account -> Recent is empty, Logins tab is default
    await signIn(popup, mock.url, DATA.acct2Email, DATA.acct2Pass);
    await waitFor(() => popup.evalJs(`document.getElementById('tab-logins')?.getAttribute('aria-selected') === 'true'`), 'Logins tab default for second account');
    const acct2Recent = await popup.evalJs(`
      (globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' }).then((r) => r.state.recentIds || [])
    `);
    assert(acct2Recent.length === 0, `${bname}: second account must have empty Recent, got ${JSON.stringify(acct2Recent)}`);
    console.log(`  [ok] ${bname}: Recent order, limit 20, encrypted storage, gone on sign-out & second account`);

    await popup.close();
    if (failures.length > 0) {
      console.error(`FAIL (${bname}): ${failures.join(' | ')}`);
      throw new Error(failures.join(' | '));
    }
    console.log(`PASS: ${bname} independent copy & Recent suite`);
  } finally {
    await browser.close().catch(() => {});
    await mock.close().catch(() => {});
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch {}
  }
}

async function main() {
  await loadCryptoHelper();
  if (TARGET_BROWSER === 'all') {
    await runSuite('chrome');
    await runSuite('firefox');
  } else {
    await runSuite(TARGET_BROWSER);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
