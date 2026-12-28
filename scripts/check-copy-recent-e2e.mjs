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
  site0: {
    id: 'site-login-0',
    name: 'Shop 0 Alpha',
    username: 'zero@shop.example',
    password: 'Zero-Pass-0!',
    uri: 'https://shop.example/signin?account=zero',
  },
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

  async function buildLoginCipher(enc, spec, reprompt = 0) {
    return {
      id: spec.id,
      type: 1,
      name: await enc(spec.name),
      notes: spec.notes ? await enc(spec.notes) : null,
      login: {
        username: await enc(spec.username),
        password: await enc(spec.password),
        totp: spec.totp ? await enc(spec.totp) : null,
        uris: [{ uri: await enc(spec.uri), match: null }],
      },
      favorite: false,
      reprompt,
      revisionDate: '2026-01-01T00:00:00Z',
    };
  }

  const acct1 = await makeAccount(DATA.acct1Email, DATA.acct1Pass, async (enc) => {
    const list = [
      await buildLoginCipher(enc, DATA.siteA, 0),
      await buildLoginCipher(enc, DATA.siteB, 0),
      await buildLoginCipher(enc, DATA.siteC, 1),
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
    buildLoginCipher: (spec, reprompt = 0) => buildLoginCipher(acct1.enc, spec, reprompt),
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
      window.__nkBlockTabActivated = true;
      window.__nkTabActivatedCount = 0;
      window.__nkBlockStateChanged = false;
      const orig = api.tabs.query.bind(api.tabs);
      api.tabs.query = async (q) => {
        if (window.__nkTestTabUrl) return [{ id: 101, windowId: 1, url: window.__nkTestTabUrl, active: true }];
        return orig(q);
      };
      if (api.tabs.onActivated && typeof api.tabs.onActivated.addListener === 'function') {
        const origAdd = api.tabs.onActivated.addListener.bind(api.tabs.onActivated);
        api.tabs.onActivated.addListener = (fn) => {
          return origAdd((info) => {
            if (window.__nkBlockTabActivated) return;
            window.__nkTabActivatedCount++;
            fn(info);
          });
        };
      }
      if (api.runtime?.onMessage && typeof api.runtime.onMessage.addListener === 'function') {
        const origMsgAdd = api.runtime.onMessage.addListener.bind(api.runtime.onMessage);
        api.runtime.onMessage.addListener = (fn) => {
          return origMsgAdd((msg, sender, sendResponse) => {
            if (window.__nkBlockStateChanged && msg && msg.type === 'stateChanged') return;
            return fn(msg, sender, sendResponse);
          });
        };
      }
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
  const deadline = Date.now() + 40000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) throw new Error(`Chrome did not start (stderr=${stderr.slice(0, 200)})`);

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

  async function switchTabsAndBack(returnPopup) {
    await cdp.send('Page.bringToFront', {}, pasteSid);
    await sleep(150);
    await returnPopup.bringToFront();
    await sleep(200);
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
    switchTabsAndBack,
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

  async function switchTabsAndBack(returnPopup) {
    await bidi.send('browsingContext.activate', { context: pasteCtx }).catch(() => {});
    await sleep(150);
    await returnPopup.bringToFront();
    await sleep(200);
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
    switchTabsAndBack,
    async close() {
      await bidi.send('session.end', {}).catch(() => {});
      bidi.close();
      proc.kill('SIGKILL');
      await sleep(150);
    },
  };
}

async function waitFor(fn, desc, timeoutMs = 15000, popup = null) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return;
    } catch {}
    await sleep(60);
  }
  const snap = popup
    ? await popup.evalJs(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 260)`).catch(() => '<eval failed>')
    : '';
  throw new Error(`Timed out waiting for: ${desc}${snap ? `; page=${JSON.stringify(snap)}` : ''}`);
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

async function assertSingleSiteHighlightCopyAndEnter(popup, browser, bname, expectedId, expectedName, expectedPass, label) {
  const st = await popup.evalJs(`({
    onIds: Array.from(document.querySelectorAll('#site-accts .acct.on')).map((e) => e.dataset.itemId),
    curIds: Array.from(document.querySelectorAll('#site-accts .acct.cur')).map((e) => e.dataset.itemId),
    listCurIds: Array.from(document.querySelectorAll('#list .row.cur')).map((e) => e.dataset.itemId),
  })`);
  assert(st.onIds.length === 1 && st.onIds[0] === expectedId, `${bname} [${label}]: expected .on=[${expectedId}], got ${JSON.stringify(st)}`);
  assert(st.listCurIds.length === 0, `${bname} [${label}]: unexpected list .cur ${JSON.stringify(st)}`);
  assert(
    st.curIds.length === 0 || (st.curIds.length === 1 && st.curIds[0] === expectedId),
    `${bname} [${label}]: split highlight! .on=${JSON.stringify(st.onIds)} .cur=${JSON.stringify(st.curIds)}`,
  );
  await popup.realClick('[data-act="copyHome"][data-kind="password"]');
  await sleep(150);
  const pasted = await browser.readClipboard(popup);
  assert(pasted === expectedPass, `${bname} [${label}]: Copy copied ${JSON.stringify(pasted)}, expected ${JSON.stringify(expectedPass)}`);

  await popup.realKey('Enter', '#q');
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector('[data-act="back"]'))`),
    `${label}: Enter opens detail`,
  );
  const bodyText = await popup.evalJs(`document.body.innerText`);
  assert(
    bodyText.includes(expectedName),
    `${bname} [${label}]: Enter opened wrong login (expected ${JSON.stringify(expectedName)}, body=${JSON.stringify(bodyText.slice(0, 140))})`,
  );
  await sleep(150);
  await popup.realClick('[data-act="back"]');
  await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), `${label}: back to home`);
}

async function runSuite(bname) {
  console.log(`\nRunning copy and recent checks on ${bname}...`);
  const mock = await startMockServer();
  const extDir = makeExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-e2e-prof-${bname}-`));
  const browser =
    bname === 'chrome'
      ? await launchChrome(extDir, profileDir, mock.pasteUrl)
      : await launchFirefox(extDir, profileDir, mock.pasteUrl);

  try {
    let popup = await browser.openPopup();
    await signIn(popup, mock.url, DATA.acct1Email, DATA.acct1Pass);
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`),
      '3 site logins visible',
    );

    // 1. FAILING CASE FIRST: sync removes the chosen site login (siteB)
    await popup.realKey('ArrowDown', '#q');
    await sleep(60);
    await popup.realKey('ArrowDown', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'ArrowDown highlights siteB',
    );
    const savedSiteB = mock.acct1.ciphers.find((c) => c.id === DATA.siteB.id);
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.siteB.id);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 2`),
      'siteB removed after sync',
    );
    await assertSingleSiteHighlightCopyAndEnter(
      popup,
      browser,
      bname,
      DATA.siteA.id,
      DATA.siteA.name,
      DATA.siteA.password,
      'sync removes chosen siteB',
    );
    console.log(`  [ok] ${bname}: sync removes chosen site login (single highlight, Copy and Enter agree)`);

    // Restore siteB for subsequent site-picker tests
    mock.acct1.ciphers.push(savedSiteB);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`),
      'siteB restored',
    );

    // 2. Login added ABOVE the chosen one
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'siteB chosen before add-above',
    );
    const site0Cipher = await mock.buildLoginCipher(DATA.site0, 0);
    mock.acct1.ciphers.push(site0Cipher);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 4`),
      'site0 added above siteB',
    );
    await assertSingleSiteHighlightCopyAndEnter(
      popup,
      browser,
      bname,
      DATA.siteB.id,
      DATA.siteB.name,
      DATA.siteB.password,
      'login added above chosen',
    );
    console.log(`  [ok] ${bname}: login added above chosen keeps single highlight, Copy and Enter`);

    // 3. Changed order of site logins (move site0 below siteB, move siteC above siteA)
    site0Cipher.name = await mock.acct1.enc('Shop 9 Omega');
    const siteCCipher = mock.acct1.ciphers.find((c) => c.id === DATA.siteC.id);
    siteCCipher.name = await mock.acct1.enc('Shop 0 First');
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct')?.dataset?.itemId === ${JSON.stringify(DATA.siteC.id)}`),
      'site logins reordered',
    );
    await assertSingleSiteHighlightCopyAndEnter(
      popup,
      browser,
      bname,
      DATA.siteB.id,
      DATA.siteB.name,
      DATA.siteB.password,
      'changed order',
    );
    // Restore original order (remove site0, restore siteC name)
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.site0.id);
    siteCCipher.name = await mock.acct1.enc(DATA.siteC.name);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3 && document.querySelector('#site-accts .acct')?.dataset?.itemId === ${JSON.stringify(DATA.siteA.id)}`),
      'site order restored',
    );
    console.log(`  [ok] ${bname}: changed order keeps single highlight, Copy and Enter`);

    // 4. Highlighted row in list below while site count changes
    await popup.realClick('#tab-logins');
    await sleep(80);
    // Navigate from #q down past 3 site logins into list rows (3 site + 2nd list row = 5 ArrowDowns)
    await popup.evalJs(`document.getElementById('q').focus()`);
    for (let k = 0; k < 5; k++) {
      await popup.realKey('ArrowDown', '#q');
      await sleep(50);
    }
    const listBefore = await popup.evalJs(`(() => {
      const row = document.querySelector('#list .row.cur');
      return row ? { id: row.dataset.itemId, text: row.textContent.trim() } : null;
    })()`);
    assert(listBefore && listBefore.id, `${bname}: expected highlighted list row before site-count change`);
    // Add site0 so site count increases from 3 -> 4
    const site0Again = await mock.buildLoginCipher(DATA.site0, 0);
    mock.acct1.ciphers.push(site0Again);
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 4`),
      'site count changed 3 -> 4',
    );
    const listAfter = await popup.evalJs(`document.querySelector('#list .row.cur')?.dataset?.itemId || null`);
    assert(listAfter === listBefore.id, `${bname}: list highlight drifted when site count changed: before=${listBefore.id} after=${listAfter}`);
    await popup.realKey('Enter', '#q');
    await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="back"]'))`), 'Enter opens list row after site-count change');
    const expectedListName = `Service ${listBefore.id.replace('other-', '')}`;
    const openedListBody = await popup.evalJs(`document.body.innerText`);
    assert(
      openedListBody.includes(expectedListName),
      `${bname}: Enter after site-count change opened wrong item (expected ${expectedListName})`,
    );
    await sleep(150);
    await popup.realClick('[data-act="back"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back from list item');
    // Remove site0 again
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.site0.id);
    await popup.realClick('[data-act="sync"]');
    await waitFor(() => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`), 'site count back to 3');
    console.log(`  [ok] ${bname}: list row highlight + Enter preserved when site count changes`);

    // 5. Sync during a search
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.focus();
      q.value = 'Service';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitFor(
      () => popup.evalJs(`document.querySelectorAll('#list .row').length >= 5`),
      'search results visible',
    );
    await popup.realKey('ArrowDown', '#q');
    await sleep(50);
    await popup.realKey('ArrowDown', '#q');
    await sleep(50);
    const searchTarget = await popup.evalJs(`(() => {
      const row = document.querySelector('#list .row.cur');
      return row ? { id: row.dataset.itemId, text: row.textContent.trim() } : null;
    })()`);
    assert(searchTarget && searchTarget.id, `${bname}: expected highlighted search result`);
    // Add a new item sorting ABOVE searchTarget and sync during search
    mock.acct1.ciphers.push({
      id: 'other-00',
      type: 1,
      name: await mock.acct1.enc('Service 00 Added'),
      login: {
        username: await mock.acct1.enc('u00@svc00.example'),
        password: await mock.acct1.enc('Pass-Svc-00!'),
        uris: [{ uri: await mock.acct1.enc('https://svc00.example/login'), match: null }],
      },
      favorite: false,
      reprompt: 0,
      revisionDate: '2026-01-01T00:00:00Z',
    });
    await popup.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes('Service 00 Added')`),
      'new item appeared in search after sync',
    );
    const searchCurAfter = await popup.evalJs(`document.querySelector('#list .row.cur')?.dataset?.itemId || null`);
    assert(searchCurAfter === searchTarget.id, `${bname}: search highlight drifted on sync: before=${searchTarget.id} after=${searchCurAfter}`);
    await popup.realKey('Enter', '#q');
    await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="back"]'))`), 'Enter opens search target after sync');
    const searchExpectedName = `Service ${searchTarget.id.replace('other-', '')}`;
    assert(
      await popup.evalJs(`document.body.innerText.includes(${JSON.stringify(searchExpectedName)})`),
      `${bname}: Enter after sync during search opened wrong item (expected ${searchExpectedName})`,
    );
    await sleep(150);
    await popup.realClick('[data-act="back"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back from search detail');
    await popup.realClick('[data-act="clear"]');
    await waitFor(() => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`), 'search cleared');
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== 'other-00');
    console.log(`  [ok] ${bname}: sync during search preserved highlighted row and Enter target`);

    // 6. Switching logins while a copy is running copies nothing from the first one
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`), 'siteB selected for sentinel');
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteB.username, `${bname}: sentinel before switch-mid-copy`);
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
    await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteA.id)}`), 'siteA selected for mid-copy switch');
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      window.__origSendForSwitch = api.runtime.sendMessage.bind(api.runtime);
      window.__releaseCopy = null;
      api.runtime.sendMessage = async (msg) => {
        if (msg && msg.type === 'copyItemValue' && msg.itemId === ${JSON.stringify(DATA.siteA.id)}) {
          const resPromise = window.__origSendForSwitch(msg);
          await new Promise((resolve) => { window.__releaseCopy = resolve; });
          return resPromise;
        }
        return window.__origSendForSwitch(msg);
      };
    })()`);
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`typeof window.__releaseCopy === 'function'`), 'siteA copy in flight');
    // Switch to siteB while siteA copy is still running
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`), 'switched to siteB mid-copy');
    await popup.evalJs(`window.__releaseCopy();`);
    await sleep(250);
    assert(
      (await browser.readClipboard(popup)) === DATA.siteB.username,
      `${bname}: late copy from siteA overwrote clipboard after switching to siteB`,
    );
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      if (window.__origSendForSwitch) api.runtime.sendMessage = window.__origSendForSwitch;
    })()`);
    console.log(`  [ok] ${bname}: switching logins mid-copy dropped first login copy`);

    // 7. Deleted login:
    // 7a. Hold stateChanged so popup still shows old login when background answers not_found -> "This login is no longer in your vault."
    const siteBForDelete = mock.acct1.ciphers.find((c) => c.id === DATA.siteB.id);
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="copyDetail"][data-kind="password"]'))`), 'siteB detail open', 15000, popup);
    const clipBeforeDelete = await browser.readClipboard(popup);
    await popup.evalJs(`window.__nkBlockStateChanged = true;`);
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.siteB.id);
    await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'sync' })`);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes('This login is no longer in your vault.')`),
      'deleted login message shown',
      15000,
      popup,
    );
    assert((await browser.readClipboard(popup)) === clipBeforeDelete, `${bname}: deleted login copy changed clipboard`);
    await popup.evalJs(`window.__nkBlockStateChanged = false;`);

    // 7b. Normal case (unblocked stateChanged): open siteB detail, delete on server, sync -> page redraws "Item not available", clipboard unchanged
    mock.acct1.ciphers.push(siteBForDelete);
    await sleep(100);
    await popup.realClick('[data-act="back"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back to home before 7b', 15000, popup);
    await popup.realClick('[data-act="sync"]');
    await waitFor(() => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`), 'siteB restored for 7b', 15000, popup);
    const alreadyOnB = await popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`);
    if (!alreadyOnB) {
      await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
      await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`), 'siteB selected for 7b', 15000, popup);
    }
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteB.id}"]`);
    await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="copyDetail"][data-kind="password"]'))`), 'siteB detail open for 7b', 15000, popup);
    mock.acct1.ciphers = mock.acct1.ciphers.filter((c) => c.id !== DATA.siteB.id);
    await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'sync' })`);
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes('Item not available')`),
      'Item not available shown on unblocked sync',
      15000,
      popup,
    );
    assert((await browser.readClipboard(popup)) === clipBeforeDelete, `${bname}: unblocked deleted-item sync changed clipboard`);

    // Restore siteB and return to Home
    mock.acct1.ciphers.push(siteBForDelete);
    if (await popup.evalJs(`Boolean(document.querySelector('[data-act="back"]'))`)) {
      await sleep(100);
      await popup.realClick('[data-act="back"]');
      await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 'back to home after deleted login', 15000, popup);
    }
    await popup.realClick('[data-act="sync"]');
    await waitFor(() => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`), 'siteB restored after deleted check', 15000, popup);
    console.log(`  [ok] ${bname}: deleted login shows "This login is no longer in your vault." and unblocked redraws "Item not available"`);

    // 8. Master password prompt: empty after wrong password + sync, but typing survives sync
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteC.id}"]`);
    await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteC.id)}`), 'siteC selected');
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('hrmp'))`), 'home reprompt shown');
    await popup.evalJs(`document.getElementById('hrmp').value = 'Wrong-Pass!';`);
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('hrmpe'))`), 'home reprompt wrong password error');
    assert((await popup.evalJs(`document.getElementById('hrmp')?.value`)) === '', `${bname}: #hrmp not cleared on wrong password`);
    // Sync after wrong password -> #hrmp must STAY empty
    await popup.realClick('[data-act="sync"]');
    await sleep(400);
    assert((await popup.evalJs(`document.getElementById('hrmp')?.value`)) === '', `${bname}: #hrmp refilled after wrong password + sync`);
    // Type partial text into #hrmp -> sync -> typed text MUST survive sync
    await popup.evalJs(`(() => {
      const el = document.getElementById('hrmp');
      el.focus();
      el.value = 'still-typing-123';
      el.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await popup.realClick('[data-act="sync"]');
    await sleep(400);
    assert(
      (await popup.evalJs(`document.getElementById('hrmp')?.value`)) === 'still-typing-123',
      `${bname}: text being typed in #hrmp was lost during sync`,
    );
    // Finish reprompt with correct master password -> copies siteC
    await sleep(1000);
    await popup.evalJs(`document.getElementById('hrmp').value = ${JSON.stringify(DATA.acct1Pass)};`);
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs(`!document.getElementById('hrf')`), 'home reprompt closed');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteC.password, `${bname}: reprompt copy siteC password mismatch`);
    console.log(`  [ok] ${bname}: reprompt empty after wrong+sync, typed text survives sync, valid copy works`);

    // 9. Detail page copy: username, password, 2FA, notes, website (exact Ctrl+V paste)
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
    await waitFor(() => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteA.id)}`), 'siteA selected');
    await popup.realClick(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
    await waitFor(() => popup.evalJs(`Boolean(document.querySelector('[data-act="copyDetail"][data-kind="notes"]'))`), 'siteA detail open');

    await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: detail username paste mismatch`);

    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.password, `${bname}: detail password paste mismatch`);
    assert(
      (await popup.evalJs(`document.getElementById('detail-pw-val')?.classList.contains('dots')`)) === true,
      `${bname}: password must stay hidden in DOM`,
    );

    const t0 = Date.now();
    await popup.realClick('[data-act="copyDetail"][data-kind="totp"]');
    await sleep(150);
    const t1 = Date.now();
    const pastedTotp = await browser.readClipboard(popup);
    const validTotp = new Set([await expectedTotp(DATA.siteA.totp, t0), await expectedTotp(DATA.siteA.totp, t1)]);
    assert(validTotp.has(pastedTotp) && !pastedTotp.includes(' '), `${bname}: detail TOTP paste mismatch: ${pastedTotp}`);

    await popup.realClick('[data-act="copyDetail"][data-kind="notes"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.notes, `${bname}: detail notes paste mismatch`);

    await popup.realClick('[data-act="copyDetail"][data-kind="uri"][data-x="0"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.uri, `${bname}: detail website paste mismatch`);
    console.log(`  [ok] ${bname}: detail copy username/password/2FA/notes/website exact paste`);

    // 10. Two popups open during sync
    const popup2 = await browser.openPopup();
    await waitFor(() => popup2.evalJs(`Boolean(document.getElementById('q'))`), 'popup2 unlocked');
    const updatedNotes = 'Notes updated via sync from popup 2!';
    const siteACipher = mock.acct1.ciphers.find((c) => c.id === DATA.siteA.id);
    siteACipher.notes = await mock.acct1.enc(updatedNotes);
    mock.resetSyncCalls();
    await popup2.realClick('[data-act="sync"]');
    await waitFor(
      () => popup.evalJs(`document.body.innerText.includes(${JSON.stringify(updatedNotes)})`),
      'popup1 detail updated from popup2 sync',
    );
    await sleep(800);
    assert(mock.getSyncCalls() === 1, `${bname}: expected 1 sync call, got ${mock.getSyncCalls()}`);
    await popup2.close();
    console.log(`  [ok] ${bname}: two popups open during sync updated both with no loop`);

    // 11. Refused clipboard write
    await popup.bringToFront();
    await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
    await sleep(150);
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: sentinel before refused write`);
    await popup.evalJs(`
      window.__origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = () => Promise.reject(new DOMException('Refused', 'NotAllowedError'));
    `);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`document.body.innerText.includes('Press copy again')`), 'Press copy again shown');
    assert(
      (await popup.evalJs(`document.querySelector('[data-act="copyDetail"][data-kind="password"]')?.classList.contains('ok')`)) === false,
      `${bname}: refused write must not show ok`,
    );
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: refused write touched clipboard`);
    await popup.evalJs(`navigator.clipboard.writeText = window.__origWriteText;`);
    console.log(`  [ok] ${bname}: refused clipboard write handled cleanly`);

    // 12. Lock during copy
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      const orig = api.runtime.sendMessage.bind(api.runtime);
      window.__origSendLock = orig;
      api.runtime.sendMessage = async (msg) => {
        if (msg && msg.type === 'copyItemValue') {
          await orig({ type: 'lock' });
          return orig(msg);
        }
        return orig(msg);
      };
    })()`);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('uf'))`), 'locked screen after lock-during-copy');
    assert((await browser.readClipboard(popup)) === DATA.siteA.username, `${bname}: lock during copy overwrote clipboard`);
    await popup.evalJs(`
      document.getElementById('mp').value = ${JSON.stringify(DATA.acct1Pass)};
      document.getElementById('uf').requestSubmit();
    `);
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('q'))`), 're-unlocked');
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      if (window.__origSendLock) api.runtime.sendMessage = window.__origSendLock;
    })()`);
    console.log(`  [ok] ${bname}: lock during copy transitioned to Locked and did not copy`);

    // 13. Real tab switch (unblocked tabs.onActivated): highlight, Copy, and Enter must agree
    await waitFor(() => popup.evalJs(`document.querySelectorAll('#site-accts .acct').length === 3`), 'site logins ready after unlock');
    await popup.realKey('ArrowDown', '#q');
    await sleep(50);
    await popup.realKey('ArrowDown', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId === ${JSON.stringify(DATA.siteB.id)}`),
      'siteB highlighted before real tab switch',
    );
    await popup.evalJs(`window.__nkBlockTabActivated = false; window.__nkTabActivatedCount = 0;`);
    await browser.switchTabsAndBack(popup);
    // Block again before reading clipboard inside assertSingleSiteHighlightCopyAndEnter
    const tabActivatedCount = await popup.evalJs(`window.__nkTabActivatedCount`);
    const postSwitchId = await popup.evalJs(`document.querySelector('#site-accts .acct.on')?.dataset?.itemId || null`);
    console.log(`  [info] ${bname}: after real tab switch: onActivatedCount=${tabActivatedCount}, selected=${postSwitchId}`);
    await popup.evalJs(`window.__nkBlockTabActivated = true;`);
    const postSwitchSpec = [DATA.siteA, DATA.siteB, DATA.siteC].find((s) => s.id === postSwitchId);
    assert(postSwitchSpec, `${bname}: unexpected selected login after real tab switch: ${postSwitchId}`);
    await assertSingleSiteHighlightCopyAndEnter(
      popup,
      browser,
      bname,
      postSwitchSpec.id,
      postSwitchSpec.name,
      postSwitchSpec.password,
      'after real tab switch',
    );
    console.log(`  [ok] ${bname}: real tab switch keeps highlight, Copy, and Enter in agreement`);

    // 14. Recent: ignores unknown IDs, order, limit 20, encrypted storage, gone on sign-out & 2nd account
    const badIds = ['does-not-exist-999', 'x'.repeat(200), ''];
    for (const badId of badIds) {
      await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'recordRecent', itemId: ${JSON.stringify(badId)} })`);
    }
    const afterBadIds = await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' }).then((r) => r.state.recentIds || [])`);
    for (const badId of badIds) {
      assert(!afterBadIds.includes(badId), `${bname}: Recent accepted unknown id ${JSON.stringify(badId)}`);
    }

    for (let i = 1; i <= 22; i++) {
      const id = `other-${String(i).padStart(2, '0')}`;
      const r = await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'recordRecent', itemId: ${JSON.stringify(id)} })`);
      assert(r && r.ok, `${bname}: recordRecent ${id} failed`);
      await sleep(12);
    }
    await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'recordRecent', itemId: 'other-05' })`);

    const storageObj = await popup.evalJs(`(globalThis.browser || globalThis.chrome).storage.local.get(null)`);
    const recentRaw = JSON.stringify(storageObj.recentUsed ?? null);
    assert(
      typeof storageObj.recentUsed === 'string' && /^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(storageObj.recentUsed),
      `${bname}: expected encrypted v1 recentUsed blob`,
    );
    for (const needle of ['other-05', 'other-22', 'other-03', DATA.siteA.id, '2026']) {
      assert(!recentRaw.includes(needle), `${bname}: readable metadata in recentUsed: ${needle}`);
    }
    const storageDump = JSON.stringify(storageObj);
    for (const needle of ['Service 22', 'Pass-Svc-22!', DATA.siteA.name, DATA.siteA.password, DATA.siteA.username]) {
      assert(!storageDump.includes(needle), `${bname}: plaintext leak in storage.local: ${needle}`);
    }

    await popup.close();
    popup = await browser.openPopup();
    await waitFor(() => popup.evalJs(`document.getElementById('tab-recent')?.getAttribute('aria-selected') === 'true'`), 'Recent tab default');
    const recentIds = await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' }).then((r) => r.state.recentIds)`);
    const expectedOrder = ['other-05'];
    for (let i = 22; i >= 3; i--) {
      const id = `other-${String(i).padStart(2, '0')}`;
      if (id !== 'other-05') expectedOrder.push(id);
    }
    assert(recentIds.length === 20, `${bname}: expected 20 recent items, got ${recentIds.length}`);
    assert(JSON.stringify(recentIds) === JSON.stringify(expectedOrder), `${bname}: recent order mismatch`);
    const firstRowId = await popup.evalJs(`document.querySelector('#list .row')?.dataset?.itemId`);
    assert(firstRowId === 'other-05', `${bname}: expected first rendered Recent row other-05, got ${firstRowId}`);

    // Sign out -> Recent wiped
    await popup.realClick('[data-act="settings"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('theme'))`), 'settings open');
    await popup.realClick('[data-act="signOut"]');
    await waitFor(() => popup.evalJs(`Boolean(document.getElementById('sf'))`), 'signed out');
    const afterSignOutStorage = await popup.evalJs(`(globalThis.browser || globalThis.chrome).storage.local.get(null).then((r) => JSON.stringify(r))`);
    assert(!afterSignOutStorage.includes('recentUsed'), `${bname}: recentUsed still in storage after sign-out`);

    // Second account -> empty Recent, Logins default
    await signIn(popup, mock.url, DATA.acct2Email, DATA.acct2Pass);
    await waitFor(() => popup.evalJs(`document.getElementById('tab-logins')?.getAttribute('aria-selected') === 'true'`), 'Logins default for 2nd account');
    const acct2Recent = await popup.evalJs(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' }).then((r) => r.state.recentIds || [])`);
    assert(acct2Recent.length === 0, `${bname}: 2nd account must have empty Recent`);
    console.log(`  [ok] ${bname}: Recent ignores unknown ids, order, limit 20, encrypted storage, sign-out & 2nd account`);

    await popup.close();
    console.log(`PASS: ${bname} copy and recent checks`);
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
