import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
export const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
export const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');

const args = process.argv.slice(2);
const ssIdx = args.indexOf('--screenshots');
const SCREENSHOT_DIR = ssIdx >= 0 ? path.resolve(args[ssIdx + 1]) : null;
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
const browserIdx = args.indexOf('--browser');
export const TARGET_BROWSER = browserIdx >= 0 ? args[browserIdx + 1] : 'all';

export function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

let cryptoHelper = null;
export async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'test-2d2-crypto-helper.mjs');
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
        export * from './tests/v2-account-keys.ts';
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
  return cryptoHelper;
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

const SECRETS = {
  userExact: '  mira+copy@atlas.example  ',
  passExact: '  Lead-żółć\nLine2!  ',
  hiddenExact: '  Pin-7741-secret  ',
  notesExact: 'Line one\n  Line two — שלום  ',
  uriExact: 'https://atlas.example/login?next=1',
  totpKey: base32Encode(Buffer.from('12345678901234567890')),
  repromptPass: 'Reprompt-Copy-Pass-99!',
  repromptTotpKey: base32Encode(Buffer.from('ABCDEFGHIJKLMNOPQRST')),
  sharedDeniedPass: 'Denied-Shared-Pass-44!',
  v2Pass: '  V2-Copy-Exact-55!  ',
};

export function verifyManifestPermissions(distDir, label) {
  const m = JSON.parse(fs.readFileSync(path.join(distDir, 'manifest.json'), 'utf8'));
  const perms = m.permissions || [];
  const isChrome = label === 'chrome';
  assert(!perms.includes('clipboardWrite'), `${label}: manifest must not request clipboardWrite`);
  assert(!perms.includes('clipboardRead'), `${label}: manifest must not request clipboardRead`);
  assert(!perms.includes('contextMenus'), `${label}: manifest must not request contextMenus`);
  assert(!perms.includes('idle'), `${label}: manifest must not request idle`);
  if (!isChrome) {
    assert(!perms.includes('offscreen'), `${label}: manifest must not request offscreen`);
  }
  const expectedPerms = isChrome
    ? ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting', 'offscreen']
    : ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting'];
  assert(
    JSON.stringify(perms) === JSON.stringify(expectedPerms),
    `${label}: unexpected manifest permissions: ${JSON.stringify(perms)}`,
  );
}

export function makeTestExtCopy(srcDir, activeSiteUrl) {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-2d2-ext-'));
  fs.cpSync(srcDir, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*', ...(activeSiteUrl ? [] : ['http://localhost/*'])];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (!activeSiteUrl) return copyDir; // Real tabs and real tab signals

  // Runs before the popup: notes everything the page logs, and overrides the tab URL for current-site matching.
  const stubJs = `
    (() => {
      const said = (window.__nkConsole = []);
      const asText = (x) => {
        if (x instanceof Error) return x.message + ' ' + x.stack;
        if (typeof x === 'string') return x;
        try { return JSON.stringify(x) ?? String(x); } catch { return String(x); }
      };
      for (const k of ['log', 'info', 'warn', 'error', 'debug']) {
        const orig = console[k].bind(console);
        console[k] = (...a) => { said.push(a.map(asText).join(' ')); orig(...a); };
      }
      addEventListener('error', (e) => said.push(e.message + ' ' + asText(e.error)));
      addEventListener('unhandledrejection', (e) => said.push(asText(e.reason)));
    })();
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
      // The clipboard check opens a real tab; its activation must not look like a site change to the popup.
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

export async function startMockServer() {
  const accounts = new Map();

  async function addV1Account(email, password, buildCiphers) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
    const wrappedUserKey = await cryptoHelper.encryptV1(rawUserKey, stretched);
    const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), rawUserKey);
    const ciphers = await buildCiphers(enc);
    accounts.set(email.toLowerCase(), {
      email,
      authHash,
      kdf,
      wrappedUserKey,
      ciphers,
      enc,
      userKey: rawUserKey,
      syncCount: 0,
    });
  }

  async function addV2Account(email, password) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const kid = new Uint8Array(16).fill(0x22);
    const k = new Uint8Array(32).fill(0x33);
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
    const rawKey = new Uint8Array(69);
    rawKey.set(rawCose);
    rawKey.fill(padLen, rawCose.length);
    const wrappedUserKey = await cryptoHelper.encryptV1(rawKey, stretched);

    const encItemKey = crypto.getRandomValues(new Uint8Array(64));
    const contentMap = new Map([
      ['name', 'V2 Vault Login'],
      ['notes', SECRETS.notesExact],
      [
        'typeData',
        new Map([
          ['username', 'v2user@atlas.example'],
          ['password', SECRETS.v2Pass],
          ['totp', SECRETS.totpKey],
          ['uris', [new Map([['uri', 'https://v2.atlas.example/login']])]],
        ]),
      ],
    ]);
    const { envelope, key: cek } = await cryptoHelper.sealV2Item(contentMap);
    const wrappedCek = await cryptoHelper.encryptV1(cek, encItemKey);
    const wrappedKeyBytes = await cryptoHelper.wrapV1KeyWithV2(encItemKey, rawKey);
    const ciphers = [
      {
        id: 'v2-login-1',
        type: 1,
        key: `7.${cryptoHelper.bytesToBase64(wrappedKeyBytes)}`,
        data: JSON.stringify({
          format_version: 1,
          wrapped_cek: wrappedCek,
          envelope: cryptoHelper.bytesToBase64(envelope),
        }),
      },
    ];
    accounts.set(email.toLowerCase(), {
      email,
      authHash,
      kdf,
      wrappedUserKey,
      accountKeys: await cryptoHelper.signedAccountKeys({ userKey: rawKey }),
      ciphers,
      syncCount: 0,
    });
  }

  await addV1Account('v1@example.test', 'Copy2d2-V1-Password!', async (enc) => {
    const orgKey = crypto.getRandomValues(new Uint8Array(64));
    const encOrg = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), orgKey);

    const list = [
      {
        id: 'atlas-1',
        type: 1,
        name: await enc('Atlas Portal'),
        notes: await enc(SECRETS.notesExact),
        login: {
          username: await enc(SECRETS.userExact),
          password: await enc(SECRETS.passExact),
          totp: await enc(SECRETS.totpKey),
          uris: [
            { uri: await enc(SECRETS.uriExact) },
            { uri: await enc('https://portal.atlas.example/account/settings') },
          ],
        },
        fields: [{ type: 1, name: await enc('PIN'), value: await enc(SECRETS.hiddenExact) }],
      },
      {
        id: 'long-user-item',
        type: 1,
        name: await enc('Long Username Portal'),
        login: {
          username: await enc('alexander.bartholomew.henderson-verylongaddress@subdomain.example.test'),
          password: await enc('LongUser-Pass-88!'),
          uris: [
            { uri: await enc('https://accounts.longuser.example/signin/primary') },
            { uri: await enc('https://backup.longuser.example/oauth/callback') },
          ],
        },
      },
      {
        id: 'atlas-2',
        type: 1,
        reprompt: 1,
        name: await enc('Atlas Protected'),
        login: {
          username: await enc('admin@atlas.example'),
          password: await enc(SECRETS.repromptPass),
          totp: await enc(SECRETS.repromptTotpKey),
          uris: [{ uri: await enc('https://atlas.example/admin') }],
        },
      },
      {
        id: 'shared-denied',
        type: 1,
        viewPassword: false,
        name: await enc('Team Console'),
        login: {
          username: await enc('ops@team.example'),
          password: await enc(SECRETS.sharedDeniedPass),
          totp: await enc(SECRETS.totpKey),
          uris: [{ uri: await enc('https://team.example') }],
        },
      },
      {
        id: 'org-unreadable',
        type: 1,
        organizationId: 'org-real-1',
        name: await encOrg('Org Secret'),
        login: { username: await encOrg('secret@org.example'), password: await encOrg('OrgPw!') },
      },
      {
        id: 'damaged-1',
        type: 1,
        name: '2.corrupted|data|mac',
        login: {},
      },
      {
        id: 'multi-1',
        type: 1,
        name: await enc('Multi Alpha'),
        login: {
          username: await enc('alice@multi.example'),
          password: await enc('Multi-Pass-1!'),
          uris: [{ uri: await enc('https://multi.example/login') }],
        },
      },
      {
        id: 'multi-2',
        type: 1,
        reprompt: 1,
        name: await enc('Multi Protected'),
        login: {
          username: await enc('bob@multi.example'),
          password: await enc('Multi-Pass-2!'),
          uris: [{ uri: await enc('https://multi.example/admin') }],
        },
      },
      {
        id: 'multi-3',
        type: 1,
        name: await enc('Multi No User'),
        login: {
          password: await enc('Multi-Pass-3!'),
          uris: [{ uri: await enc('https://multi.example/pin') }],
        },
      },
      {
        id: 'multi-4',
        type: 1,
        name: await enc('Multi Delta'),
        login: {
          username: await enc('carol@multi.example'),
          password: await enc('Multi-Pass-4!'),
          uris: [{ uri: await enc('https://multi.example/app') }],
        },
      },
      {
        id: 'multi-5',
        type: 1,
        name: await enc('Multi Echo'),
        login: {
          username: await enc('dave@multi.example'),
          password: await enc('Multi-Pass-5!'),
          uris: [{ uri: await enc('https://multi.example/app2') }],
        },
      },
      {
        id: 'sync-a',
        type: 1,
        name: await enc('Sync Alpha'),
        login: {
          username: await enc('alpha@syncsite.example'),
          password: await enc('Pass-Sync-A!'),
          uris: [{ uri: await enc('https://syncsite.example/a') }],
        },
      },
      {
        id: 'sync-b',
        type: 1,
        name: await enc('Sync Beta'),
        login: {
          username: await enc('beta@syncsite.example'),
          password: await enc('Pass-Sync-B!'),
          uris: [{ uri: await enc('https://syncsite.example/b') }],
        },
      },
      {
        id: 'sync-c',
        type: 1,
        name: await enc('Sync Gamma'),
        login: {
          username: await enc('gamma@syncsite.example'),
          password: await enc('Pass-Sync-C!'),
          uris: [{ uri: await enc('https://syncsite.example/c') }],
        },
      },
    ];
    // Add 22 non-site logins to test Recent cap of 20 + ordering
    for (let i = 1; i <= 22; i++) {
      list.push({
        id: `extra-${i}`,
        type: 1,
        name: await enc(`Service ${String(i).padStart(2, '0')}`),
        login: {
          username: await enc(`u${i}@svc${i}.example`),
          password: await enc(`Pass-Svc-${i}!`),
          uris: [{ uri: await enc(`https://svc${i}.example`) }],
        },
      });
    }
    return list;
  });

  await addV1Account('tabs@example.test', 'Copy2d2-Tabs-Password!', async (enc) => {
    const list = [];
    for (const [host, id] of [['127.0.0.1', 'one'], ['localhost', 'two']]) {
      for (const n of [1, 2, 3]) {
        list.push({
          id: `${id}-${n}`,
          type: 1,
          name: await enc(`Site ${id} login ${n}`),
          login: {
            username: await enc(`${id}-user-${n}`),
            password: await enc(`Pass-${id}-${n}!`),
            uris: [{ uri: await enc(`http://${host}/login`) }],
          },
        });
      }
    }
    return list;
  });

  await addV2Account('v2@example.test', 'Copy2d2-V2-Password!');

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/paste-probe') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><textarea id="clip" autofocus></textarea></body></html>');
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const json = (code, obj) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (url.pathname === '/identity/accounts/prelogin') {
        const parsed = JSON.parse(body || '{}');
        const acct = accounts.get(String(parsed.email || '').toLowerCase());
        if (!acct) return json(200, { kdf: 0, kdfIterations: 600000 });
        return json(200, { kdf: acct.kdf.kdf, kdfIterations: acct.kdf.iterations });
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
          AccountKeys: acct.accountKeys,
          Kdf: acct.kdf.kdf,
          KdfIterations: acct.kdf.iterations,
        });
      }
      if (url.pathname === '/api/sync') {
        const auth = String(req.headers.authorization || '');
        const email = auth.replace(/^Bearer tok:/, '');
        const acct = accounts.get(email);
        if (!acct) return json(401, { message: 'unauthorized' });
        acct.syncCount++;
        return json(200, { ciphers: acct.ciphers, profile: { ...acct.profile, accountKeys: acct.accountKeys } });
      }
      res.writeHead(404);
      res.end('not found');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    accounts,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

export async function waitFor(fn, label, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return;
    } catch {}
    await sleep(60);
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

/** What the page logged, noted inside the page and read from outside the page. */
async function readConsole(evalJs, outside) {
  await sleep(300); // Console output reaches the outside log a moment later
  const page = await evalJs('window.__nkConsole.join("\\n")');
  return { page, outside: outside.join('') };
}

/** Where a value was logged, as it is or escaped inside a JSON string. */
export function whereLogged(logs, value) {
  const forms = [value, JSON.stringify(value).slice(1, -1)];
  return ['page', 'outside'].filter((k) => forms.some((f) => logs[k].includes(f)));
}

/** Fails when either console log (or Chrome's background worker console) is not being read. */
export async function proveConsoleIsRead(popup, bname) {
  const probe = `__nk-console-probe-${bname}__`;
  await popup.evalJs(`console.log(${JSON.stringify(probe)})`);
  let seen = [];
  await waitFor(async () => {
    seen = whereLogged(await popup.readConsole(), probe);
    return seen.length === 2;
  }, `${bname}: console probe`).catch(() => {
    throw new Error(`${bname}: the console is not being read, probe seen in: ${seen.join(', ') || 'nothing'}`);
  });
  if (popup.probeBackgroundConsole) {
    await popup.probeBackgroundConsole(bname);
  }
  return probe;
}

export async function launchChrome(extDir, profileDir, pasteUrl) {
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
  const bgOutside = [];
  const bgSessions = new Set();
  const bgSessionTargets = new Map();
  const attachedTargets = new Set();
  const attachErrors = [];

  async function attachWorker(targetInfo) {
    if (!targetInfo || targetInfo.type !== 'service_worker') return;
    if (!targetInfo.url || !targetInfo.url.startsWith(`chrome-extension://${extId}/`)) return;
    if (attachedTargets.has(targetInfo.targetId)) return;
    attachedTargets.add(targetInfo.targetId);
    try {
      const { sessionId: swSid } = await cdp.send('Target.attachToTarget', {
        targetId: targetInfo.targetId,
        flatten: true,
      });
      bgSessions.add(swSid);
      bgSessionTargets.set(swSid, targetInfo.targetId);
      await cdp.send('Runtime.enable', {}, swSid);
    } catch (err) {
      attachedTargets.delete(targetInfo.targetId);
      attachErrors.push(String(err?.message || err));
    }
  }

  async function probeBackgroundConsole(bname = 'chrome') {
    if (bgSessions.size === 0) {
      const extra = attachErrors.length ? ` (attach errors: ${attachErrors.join('; ')})` : '';
      throw new Error(`${bname}: no Chrome background service_worker attached${extra}`);
    }
    const bgProbe = `__nk-bg-console-probe-${bname}-${Date.now()}__`;
    const swSid = [...bgSessions][0];
    await cdp.send('Runtime.evaluate', { expression: `console.log(${JSON.stringify(bgProbe)})` }, swSid);
    await waitFor(
      () => bgOutside.some((line) => line.includes(bgProbe)),
      `${bname}: background console probe`,
    ).catch(() => {
      throw new Error(`${bname}: Chrome background console is not being read (probe ${bgProbe} missing)`);
    });
    return bgProbe;
  }

  cdp.ws.addEventListener('message', (ev) => {
    try {
      const m = JSON.parse(ev.data);
      if (m.method === 'Target.targetCreated' || m.method === 'Target.targetInfoChanged') {
        void attachWorker(m.params?.targetInfo);
      } else if (m.method === 'Target.detachedFromTarget' && m.params?.sessionId) {
        const sid = m.params.sessionId;
        bgSessions.delete(sid);
        const tid = bgSessionTargets.get(sid);
        if (tid) {
          bgSessionTargets.delete(sid);
          attachedTargets.delete(tid);
        }
      } else if (
        bgSessions.has(m.sessionId) &&
        (m.method === 'Runtime.consoleAPICalled' || m.method === 'Runtime.exceptionThrown')
      ) {
        bgOutside.push(JSON.stringify(m.params) + '\n');
      }
    } catch {}
  });
  await cdp.send('Target.setDiscoverTargets', { discover: true });

  for (let i = 0; i < 80; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
    if (sw) {
      await attachWorker(sw);
      break;
    }
    await sleep(100);
  }

  // Dedicated paste-probe page (clipboard read strictly via Ctrl+V in test tool)
  const { targetId: pasteTid } = await cdp.send('Target.createTarget', { url: pasteUrl });
  const { sessionId: pasteSid } = await cdp.send('Target.attachToTarget', { targetId: pasteTid, flatten: true });
  await cdp.send('Page.enable', {}, pasteSid);
  await cdp.send('Runtime.enable', {}, pasteSid);
  await sleep(300);

  async function openPopup() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const outside = [];
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    cdp.ws.addEventListener('message', (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.sessionId === sessionId && m.method === 'Runtime.consoleAPICalled') {
          outside.push(JSON.stringify(m.params) + '\n');
        }
      } catch {}
    });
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
      readConsole: () => readConsole(evalJs, [...outside, ...bgOutside]),
      probeBackgroundConsole,
      evalJs,
      async bringToFront() {
        await cdp.send('Page.bringToFront', {}, sessionId);
      },
      async realClick(selector) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: r.x + r.width/2, y: r.y + r.height/2 }; })()`,
        );
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
      },
      async realClickHold(selector, holdMs = 300, releaseOff = false) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: r.x + r.width/2, y: r.y + r.height/2 }; })()`,
        );
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
        await new Promise((r) => setTimeout(r, holdMs));
        const upX = releaseOff ? 2 : box.x;
        const upY = releaseOff ? 2 : box.y;
        if (releaseOff) {
          await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: upX, y: upY, button: 'left' }, sessionId);
        }
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: upX, y: upY, button: 'left', clickCount: 1 }, sessionId);
      },
      async realPointerDown(selector) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: r.x + r.width/2, y: r.y + r.height/2 }; })()`,
        );
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
        return box;
      },
      async realPointerUp(box) {
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 }, sessionId);
      },
      async realKey(key, focusSelector) {
        await cdp.send('Page.bringToFront', {}, sessionId);
        if (focusSelector) {
          await evalJs(`document.querySelector(${JSON.stringify(focusSelector)})?.focus()`);
        }
        const code = key === 'Enter' ? 'Enter' : key === 'Escape' ? 'Escape' : key;
        const vkMap = { Enter: 13, Escape: 27, ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Tab: 9 };
        const vk = vkMap[key] || 0;
        const extra = key === 'Enter' ? { text: '\r', unmodifiedText: '\r' } : {};
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, ...extra }, sessionId);
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk }, sessionId);
      },
      async setTheme(theme) {
        await evalJs(`(() => {
          if (!document.getElementById('__nk-notrans')) {
            const st = document.createElement('style');
            st.id = '__nk-notrans';
            st.textContent = '*,*::before,*::after{transition:none!important}';
            document.head.appendChild(st);
          }
          document.documentElement.dataset.theme = ${JSON.stringify(theme)};
          void document.documentElement.offsetHeight;
        })()`);
        await sleep(50);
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

  async function stopServiceWorker() {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
    if (!sw) return false;
    await cdp.send('Target.closeTarget', { targetId: sw.targetId }).catch(() => {});
    await sleep(200);
    return true;
  }

  return {
    openPopup,
    readClipboard,
    stopServiceWorker,
    /** Like a crash: nothing gets the time to finish. */
    kill() {
      cdp.close();
      proc.kill('SIGKILL');
    },
    async close() {
      await cdp.send('Browser.close').catch(() => {});
      cdp.close();
      proc.kill('SIGKILL');
    },
  };
}

export async function launchFirefox(extDir, profileDir, pasteUrl) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  fs.mkdirSync(profileDir, { recursive: true });
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      'user_pref("extensions.webextensions.uuids", ' + JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID })) + ');',
      'user_pref("xpinstall.signatures.required", false);',
      // Firefox sends no log events for extension pages, so print their console to stdout
      'user_pref("devtools.console.stdout.content", true);',
      'user_pref("devtools.console.stdout.chrome", true);',
      'user_pref("browser.dom.window.dump.enabled", true);',
    ].join('\n') + '\n',
  );

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
  );
  let wsUrl = '';
  let stderr = '';
  const outside = [];
  proc.stdout.setEncoding('utf8').on('data', (d) => outside.push(d));
  proc.stderr.setEncoding('utf8').on('data', (d) => {
    outside.push(d);
    stderr += d;
    const m = stderr.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 25000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) throw new Error('Firefox BiDi did not start');

  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  bidi.onEvent((m) => {
    if (m.method === 'log.entryAdded') outside.push(JSON.stringify(m.params) + '\n');
  });
  await bidi.send('session.subscribe', { events: ['log.entryAdded'] });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });

  async function chromeEval(expr) {
    const { contexts: chromeCtxs } = await bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
    const main = chromeCtxs.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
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

    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context: ctx },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') throw new Error(r.exceptionDetails?.text || 'eval error');
      return unwrapBiDiValue(r.result);
    };
    return {
      readConsole: () => readConsole(evalJs, outside),
      evalJs,
      async bringToFront() {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
      },
      async realClick(selector) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2) }; })()`,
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
      async realClickHold(selector, holdMs = 300, releaseOff = false) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2) }; })()`,
        );
        const actions = [
          { type: 'pointerMove', x: box.x, y: box.y, origin: 'viewport' },
          { type: 'pointerDown', button: 0 },
          { type: 'pause', duration: holdMs },
        ];
        if (releaseOff) actions.push({ type: 'pointerMove', x: 2, y: 2, origin: 'viewport' });
        actions.push({ type: 'pointerUp', button: 0 });
        await bidi.send('input.performActions', {
          context: ctx,
          actions: [{ type: 'pointer', id: 'mouse', parameters: { pointerType: 'mouse' }, actions }],
        });
      },
      async realPointerDown(selector) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        const box = await evalJs(
          `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2) }; })()`,
        );
        await bidi.send('input.performActions', {
          context: ctx,
          actions: [{
            type: 'pointer',
            id: 'mouse',
            parameters: { pointerType: 'mouse' },
            actions: [
              { type: 'pointerMove', x: box.x, y: box.y, origin: 'viewport' },
              { type: 'pointerDown', button: 0 },
            ],
          }],
        });
        return box;
      },
      async realPointerUp() {
        await bidi.send('input.performActions', {
          context: ctx,
          actions: [{
            type: 'pointer',
            id: 'mouse',
            parameters: { pointerType: 'mouse' },
            actions: [{ type: 'pointerUp', button: 0 }],
          }],
        });
      },
      async realKey(key, focusSelector) {
        await bidi.send('browsingContext.activate', { context: ctx }).catch(() => {});
        await chromeEval(`(async () => {
          const tab = gBrowser.tabs.find((t) => t.linkedBrowser.currentURI.spec.endsWith('/popup.html'));
          if (tab) { gBrowser.selectedTab = tab; window.focus(); tab.linkedBrowser.focus(); }
          await new Promise((r) => setTimeout(r, 60));
        })()`);
        if (focusSelector) {
          await evalJs(`document.querySelector(${JSON.stringify(focusSelector)})?.focus()`);
        }
        await chromeEval(`(() => {
          const tip = Cc['@mozilla.org/text-input-processor;1'].createInstance(Ci.nsITextInputProcessor);
          if (!tip.beginInputTransactionForTests(window)) throw new Error('no input transaction');
          const map = { Enter: 13, Escape: 27, Tab: 9, ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39 };
          const ev = new KeyboardEvent('', { key: ${JSON.stringify(key)}, code: ${JSON.stringify(key)}, keyCode: map[${JSON.stringify(key)}] || 0 });
          tip.keydown(ev);
          tip.keyup(ev);
        })()`);
      },
      async setTheme(theme) {
        await evalJs(`(() => {
          if (!document.getElementById('__nk-notrans')) {
            const st = document.createElement('style');
            st.id = '__nk-notrans';
            st.textContent = '*,*::before,*::after{transition:none!important}';
            document.head.appendChild(st);
          }
          document.documentElement.dataset.theme = ${JSON.stringify(theme)};
          void document.documentElement.offsetHeight;
        })()`);
        await sleep(50);
      },
      async screenshot(outPath) {
        const { data } = await bidi.send('browsingContext.captureScreenshot', {
          context: ctx,
          clip: { type: 'box', x: 0, y: 0, width: 400, height: 600 },
        });
        fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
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
    stopServiceWorker: null,
    async close() {
      await bidi.send('session.end', {}).catch(() => {});
      bidi.close();
      proc.kill('SIGKILL');
    },
  };
}

export async function shotBothThemes(popup, prefix) {
  if (!SCREENSHOT_DIR) return;
  await popup.setTheme('light');
  await popup.screenshot(path.join(SCREENSHOT_DIR, `${prefix}-light.png`));
  await popup.setTheme('dark');
  await popup.screenshot(path.join(SCREENSHOT_DIR, `${prefix}-dark.png`));
  await popup.setTheme('light');
}

async function assertNoSecretLeak(popup, secret, label) {
  const dump = await popup.evalJs(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    const loc = await api.storage.local.get(null);
    const ses = await api.storage.session.get(null);
    return {
      html: document.body.innerHTML,
      title: document.title,
      loc: JSON.stringify(loc),
      ses: JSON.stringify(ses),
    };
  })()`);
  assert(!dump.html.includes(secret), `${label}: secret leaked in DOM`);
  assert(!dump.title.includes(secret), `${label}: secret leaked in document.title`);
  assert(!dump.loc.includes(secret), `${label}: secret leaked in storage.local`);
  assert(!dump.ses.includes(secret), `${label}: secret leaked in storage.session`);
  const logged = whereLogged(await popup.readConsole(), secret);
  assert(logged.length === 0, `${label}: secret leaked in console (${logged.join(', ')})`);
}

export async function connectInPopup(popup, serverUrl, email, password) {
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("srv"))'), 'setup screen');
  await popup.evalJs(`(() => {
    document.getElementById('srv').value = ${JSON.stringify(serverUrl)};
    document.getElementById('em').value = ${JSON.stringify(email)};
    document.getElementById('mp').value = ${JSON.stringify(password)};
    document.getElementById('sf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  })()`);
  await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), 'unlocked home screen', 20000);
}

async function runBrowserSuite(bname, server) {
  console.log(`\n=== Step 2d2 real-browser tests (${bname}) ===`);
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  verifyManifestPermissions(distDir, bname);

  const extDir = makeTestExtCopy(distDir, 'https://atlas.example/login');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2d2-prof-${bname}-`));
  const pasteUrl = `${server.url}/paste-probe`;
  const browser =
    bname === 'chrome'
      ? await launchChrome(extDir, profDir, pasteUrl)
      : await launchFirefox(extDir, profDir, pasteUrl);

  try {
    const popup = await browser.openPopup();
    // Prove console capture is wired for real and that assertNoSecretLeak rejects a logged value.
    const logProbe = await proveConsoleIsRead(popup, bname);
    let probeCaught = false;
    try {
      await assertNoSecretLeak(popup, logProbe, `${bname} console probe`);
    } catch (err) {
      probeCaught = String(err?.message || '').includes('leaked in console');
    }
    assert(probeCaught, `${bname}: assertNoSecretLeak must fail when a value is logged`);

    await connectInPopup(popup, server.url, 'v1@example.test', 'Copy2d2-V1-Password!');

    // Wait for site matches on atlas.example
    await waitFor(
      () => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'),
      `${bname}: 2 site logins on atlas.example`,
    );

    // Default tab when Recent is empty must be Logins
    assert(
      (await popup.evalJs('document.getElementById("tab-logins")?.getAttribute("aria-selected")')) === 'true',
      `${bname}: Logins must be default tab when Recent is empty`,
    );

    // Screenshot empty Recent state (nothing used anywhere yet)
    await popup.evalJs('document.getElementById("tab-recent").click()');
    await waitFor(
      () => popup.evalJs('document.body.textContent.includes("No recent logins yet") && document.body.textContent.includes("Copy something from a login or show its password, and it appears here.")'),
      `${bname}: empty Recent state (none used)`,
    );
    await shotBothThemes(popup, `${bname}-recent-empty-all`);
    await popup.evalJs('document.getElementById("tab-logins").click()');

    // 1. Home copy buttons by mouse (Username, Password, 2FA code)
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Username copied")'), `${bname}: home username copied`);
    assert((await browser.readClipboard(popup)) === SECRETS.userExact, `${bname}: home username exact clipboard`);

    // Screenshot second empty Recent state (only current-site login used)
    await popup.evalJs('document.getElementById("tab-recent").click()');
    await waitFor(
      () => popup.evalJs('document.body.textContent.includes("Nothing from other sites yet") && document.body.textContent.includes("The logins for this site are above. Others show up here once you use them.")'),
      `${bname}: empty Recent state (only current site used)`,
    );
    await shotBothThemes(popup, `${bname}-recent-empty-other`);
    await popup.evalJs('document.getElementById("tab-logins").click()');

    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: home password copied`);
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Clears in 30 seconds")')),
      `${bname}: must not mention clearing in 30 seconds`,
    );
    assert((await browser.readClipboard(popup)) === SECRETS.passExact, `${bname}: home password exact clipboard`);
    await assertNoSecretLeak(popup, SECRETS.passExact, `${bname} home password copy`);
    await shotBothThemes(popup, `${bname}-home-copied`);

    // Keyboard Enter on Home 2FA code button
    await popup.realKey('Enter', '[data-act="copyHome"][data-kind="totp"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("2FA code copied")'), `${bname}: home totp copied`);
    const totpClip = await browser.readClipboard(popup);
    assert(/^\d{6}$/.test(totpClip), `${bname}: home totp must be 6 digits without space, got "${totpClip}"`);
    await assertNoSecretLeak(popup, SECRETS.totpKey, `${bname} home totp key`);

    // 2. Choice change while a copy is running must drop the late answer for the first login
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      window.__origSendChoiceTest = api.runtime.sendMessage.bind(api.runtime);
      api.runtime.sendMessage = async (msg) => {
        if (msg?.type === 'copyItemValue') {
          await new Promise((r) => setTimeout(r, 250));
        }
        return window.__origSendChoiceTest(msg);
      };
    })()`);
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await sleep(40);
    await popup.realKey('ArrowDown', '#q');
    await waitFor(
      () => popup.evalJs('document.getElementById("site-opt-1")?.classList.contains("on") && document.querySelector(\'[data-act="copyHome"][data-kind="password"]\')?.dataset.x === "atlas-2"'),
      `${bname}: ArrowDown selects site-opt-1 and updates copy buttons to atlas-2`,
    );
    await sleep(320);
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Username copied")')),
      `${bname}: late copy answer from first login must not show copied after switching to second login`,
    );
    await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origSendChoiceTest; })()');

    // Reprompt gates username copy on atlas-2 as well; opening reprompt clears old footer status banner
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("hrmp"))'), `${bname}: home reprompt opened for atlas-2 username copy`);
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Username copied")')),
      `${bname}: atlas-2 username must not copy before reprompt`,
    );
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("hrmp"))'), `${bname}: home reprompt opened for atlas-2 (did not copy atlas-1)`);
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Username copied")')),
      `${bname}: opening home reprompt must clear previous status banner`,
    );
    await shotBothThemes(popup, `${bname}-home-reprompt`);

    // Type into #hrmp, trigger a sync redraw, verify typed text & focus are preserved
    await popup.evalJs(`(() => {
      const inp = document.getElementById('hrmp');
      inp.focus();
      inp.value = 'partial-secret';
      inp.setSelectionRange(7, 7);
    })()`);
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Synced")'), `${bname}: sync redraw while home reprompt open`);
    const preserved = await popup.evalJs(`(() => {
      const inp = document.getElementById('hrmp');
      return { val: inp?.value, focused: document.activeElement === inp, pos: inp?.selectionStart };
    })()`);
    assert(preserved.val === 'partial-secret', `${bname}: home reprompt lost typed text on sync redraw (${preserved.val})`);
    assert(preserved.focused === true, `${bname}: home reprompt lost focus on sync redraw`);
    assert(preserved.pos === 7, `${bname}: home reprompt lost cursor position on sync redraw (${preserved.pos})`);

    // Wrong password clears input and stays empty after a subsequent sync
    await popup.evalJs('document.getElementById("hrmp").value = "Wrong-Master-Password!"');
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("hrmpe"))'), `${bname}: wrong password error shown`);
    assert((await popup.evalJs('document.getElementById("hrmp")?.value')) === '', `${bname}: wrong password must clear #hrmp`);
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Synced")'), `${bname}: sync after wrong password`);
    assert((await popup.evalJs('document.getElementById("hrmp")?.value')) === '', `${bname}: #hrmp must stay empty after wrong password + sync`);

    // Switching to a site with no logins clears open home reprompt
    await popup.evalJs('window.__nkSetTabUrl("https://empty.example/")');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("No login found for this site.")'), `${bname}: switched to site with no logins`);
    await popup.evalJs('window.__nkSetTabUrl("https://atlas.example/login")');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'), `${bname}: switched back to atlas.example`);
    assert(!(await popup.evalJs('Boolean(document.getElementById("hrmp"))')), `${bname}: home reprompt must be cleared after leaving site`);

    // 4+ logins on HTTP page with warning + reprompt open, and login with no username (disabled button)
    await popup.evalJs('window.__nkSetTabUrl("http://multi.example/login")');
    await waitFor(
      () => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 5 && document.body.textContent.includes("This page isn’t secure.")'),
      `${bname}: 5 logins + HTTP warning on http://multi.example/login`,
    );
    await shotBothThemes(popup, `${bname}-home-http-warn`);

    await popup.evalJs('document.querySelector(\'#site-accts [data-item-id="multi-2"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelector(\'#site-accts [data-item-id="multi-2"]\')?.classList.contains("on")'), `${bname}: selected multi-2`);
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("hrmp"))'), `${bname}: reprompt open with 5 logins + HTTP warning`);
    await shotBothThemes(popup, `${bname}-home-4logins-reprompt`);

    await popup.evalJs('document.querySelector(\'#site-accts [data-item-id="multi-3"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelector(\'#site-accts [data-item-id="multi-3"]\')?.classList.contains("on")'), `${bname}: selected multi-3 (no username)`);
    assert(
      (await popup.evalJs('document.querySelector(\'[data-act="copyHome"][data-kind="username"]\')?.disabled === true')),
      `${bname}: Username button must be disabled when login has no username`,
    );
    await shotBothThemes(popup, `${bname}-home-no-username`);

    // Return to atlas.example and complete reprompt copy on atlas-2
    await popup.evalJs('window.__nkSetTabUrl("https://atlas.example/login")');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'), `${bname}: back on atlas.example`);

    // 2a. Highlight tracking by ID across syncs (removed, added above, reordered, list row when site count changes, search sync)
    const v1SyncAcct = server.accounts.get('v1@example.test');
    const assertOneSiteHighlight = async (expectedId, label) => {
      const info = await popup.evalJs(`(() => {
        const rows = Array.from(document.querySelectorAll('#site-accts [data-item-id]'));
        const hi = rows.filter((r) => r.classList.contains('on') || r.classList.contains('cur'));
        const on = rows.filter((r) => r.classList.contains('on'));
        return { hiIds: hi.map((r) => r.dataset.itemId), onIds: on.map((r) => r.dataset.itemId) };
      })()`);
      assert(
        info.hiIds.length === 1 && info.hiIds[0] === expectedId && info.onIds.length === 1 && info.onIds[0] === expectedId,
        `${bname}: ${label} expected single highlight on ${expectedId}, got ${JSON.stringify(info)}`,
      );
    };

    await popup.evalJs('window.__nkSetTabUrl("https://syncsite.example/a")');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 3'), `${bname}: 3 logins on syncsite.example`);

    // Case 1: 3 logins, 2nd chosen, sync removes it -> 1st is the sole highlight, Copy & Enter both use 1st
    await popup.realKey('ArrowDown', '#q');
    await waitFor(() => popup.evalJs('document.querySelector(\'#site-accts .on\')?.dataset.itemId === "sync-b"'), `${bname}: sync-b chosen`);
    v1SyncAcct.ciphers = v1SyncAcct.ciphers.filter((c) => c.id !== 'sync-b');
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'), `${bname}: sync removed sync-b`);
    await assertOneSiteHighlight('sync-a', 'after removing chosen 2nd login');
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: copy sync-a after removal`);
    assert((await browser.readClipboard(popup)) === 'Pass-Sync-A!', `${bname}: Copy must use sync-a after sync-b removed`);
    await popup.realClick('#site-accts .more');
    await waitFor(() => popup.evalJs('document.querySelector(".ttl h1")?.textContent.includes("Sync Alpha")'), `${bname}: its page must open sync-a after sync-b removed`);
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from sync-a`);

    // Case 2: Login added above chosen login -> highlight, Copy & Enter stay on chosen login (sync-c)
    await popup.realKey('ArrowDown', '#q');
    await waitFor(() => popup.evalJs('document.querySelector(\'#site-accts .on\')?.dataset.itemId === "sync-c"'), `${bname}: sync-c chosen`);
    v1SyncAcct.ciphers.unshift({
      id: 'sync-0',
      type: 1,
      name: await v1SyncAcct.enc('Sync AAA'),
      login: {
        username: await v1SyncAcct.enc('aaa@syncsite.example'),
        password: await v1SyncAcct.enc('Pass-Sync-0!'),
        uris: [{ uri: await v1SyncAcct.enc('https://syncsite.example/0') }],
      },
    });
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 3'), `${bname}: sync added sync-0 above`);
    await assertOneSiteHighlight('sync-c', 'after adding login above chosen');
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: copy sync-c after insert above`);
    assert((await browser.readClipboard(popup)) === 'Pass-Sync-C!', `${bname}: Copy must stay on sync-c after insert above`);
    await popup.realClick('#site-accts .more');
    await waitFor(() => popup.evalJs('document.querySelector(".ttl h1")?.textContent.includes("Sync Gamma")'), `${bname}: its page must stay on sync-c after insert above`);
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from sync-c`);

    // Case 3: Order changed by sync -> highlight, Copy & Enter follow sync-a to its new slot
    await popup.evalJs('document.querySelector(\'#site-accts [data-item-id="sync-a"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelector(\'#site-accts .on\')?.dataset.itemId === "sync-a"'), `${bname}: sync-a chosen before reorder`);
    const syncCCipher = v1SyncAcct.ciphers.find((c) => c.id === 'sync-c');
    syncCCipher.name = await v1SyncAcct.enc('Sync AAB');
    syncCCipher.login.username = await v1SyncAcct.enc('aab@syncsite.example');
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.getElementById("site-opt-2")?.dataset.itemId === "sync-a"'), `${bname}: sync reordered sync-a to slot 2`);
    await assertOneSiteHighlight('sync-a', 'after reorder');
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: copy sync-a after reorder`);
    assert((await browser.readClipboard(popup)) === 'Pass-Sync-A!', `${bname}: Copy must follow sync-a after reorder`);
    await popup.realClick('#site-accts .more');
    await waitFor(() => popup.evalJs('document.querySelector(".ttl h1")?.textContent.includes("Sync Alpha")'), `${bname}: its page must follow sync-a after reorder`);
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from sync-a reorder`);

    // Case 4: Highlighted list row below while site count changes -> Enter still opens same list item
    await popup.evalJs('document.getElementById("tab-logins").click()');
    const firstListRow = await popup.evalJs('document.querySelector("#list .row").dataset.itemId');
    await popup.realKey('ArrowDown', '#q'); // From the chosen login, the last of three
    await waitFor(() => popup.evalJs(`document.querySelector("#list .row.cur")?.dataset.itemId === ${JSON.stringify(firstListRow)}`), `${bname}: first list row highlighted`);
    const listRowBefore = await popup.evalJs(`(() => {
      const r = document.querySelector('#list .row.cur [data-act="open"]');
      const name = document.querySelector('#list .row.cur .n')?.textContent || '';
      return { id: r?.dataset.x || '', name };
    })()`);
    assert(Boolean(listRowBefore.id), `${bname}: captured highlighted list row id`);
    v1SyncAcct.ciphers = v1SyncAcct.ciphers.filter((c) => c.id !== 'sync-0');
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'), `${bname}: site count dropped from 3 to 2`);
    const listRowAfterId = await popup.evalJs('document.querySelector(\'#list .row.cur [data-act="open"]\')?.dataset.x || ""');
    assert(listRowAfterId === listRowBefore.id, `${bname}: list row highlight shifted (before=${listRowBefore.id}, after=${listRowAfterId})`);
    await popup.realKey('Enter', '#q');
    await waitFor(
      () => popup.evalJs(`document.querySelector(".ttl h1")?.textContent.includes(${JSON.stringify(listRowBefore.name)})`),
      `${bname}: Enter must open same list row (${listRowBefore.name}) after site count change`,
    );
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from list row`);

    // Case 5: Sync during search keeps highlight on the same search result
    await popup.evalJs('(() => { const q = document.getElementById("q"); q.value = "Service 0"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#list .row").length >= 3'), `${bname}: search results for Service 0`);
    const searchCurBefore = await popup.evalJs('document.querySelectorAll("#list .row")[1].dataset.itemId');
    await popup.realKey('ArrowDown', '#q');
    await waitFor(() => popup.evalJs(`document.querySelector("#list .row.cur")?.dataset.itemId === ${JSON.stringify(searchCurBefore)}`), `${bname}: 2nd search result highlighted`);
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Synced")'), `${bname}: sync during search`);
    await sleep(150);
    const searchCurAfter = await popup.evalJs('document.querySelector(\'#list .row.cur [data-act="open"]\')?.dataset.x || ""');
    assert(searchCurAfter === searchCurBefore, `${bname}: sync during search lost highlight (before=${searchCurBefore}, after=${searchCurAfter})`);
    await popup.evalJs('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');

    // Back to atlas.example for reprompt submit
    await popup.evalJs('window.__nkSetTabUrl("https://atlas.example/login")');
    await waitFor(() => popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length === 2'), `${bname}: back on atlas.example after syncsite tests`);
    await popup.realClick('#site-opt-1');
    await waitFor(() => popup.evalJs('document.getElementById("site-opt-1")?.classList.contains("on")'), `${bname}: re-selected site-opt-1`);
    await popup.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("hrmp"))'), `${bname}: home reprompt opened for submit`);
    await popup.evalJs(`document.getElementById("hrmp").value = "Copy2d2-V1-Password!"`);
    await popup.realClick('#hrf button[type="submit"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: home reprompt password copied`);
    assert((await browser.readClipboard(popup)) === SECRETS.repromptPass, `${bname}: home reprompt password exact clipboard`);
    await assertNoSecretLeak(popup, SECRETS.repromptPass, `${bname} home reprompt copy`);

    // 2b. Chrome: background stopped before copy -> retry wakes worker and copies cleanly
    if (browser.stopServiceWorker) {
      await popup.realClick('#site-opt-0');
      await waitFor(() => popup.evalJs('document.getElementById("site-opt-0")?.classList.contains("on")'), `${bname}: select atlas-1 before SW stop`);
      const stopped = await browser.stopServiceWorker();
      assert(stopped, `${bname}: service worker stopped`);
      await popup.realClick('[data-act="copyHome"][data-kind="username"]');
      await waitFor(() => popup.evalJs('document.body.textContent.includes("Username copied")'), `${bname}: copy succeeds after background stopped`);
      assert((await browser.readClipboard(popup)) === SECRETS.userExact, `${bname}: exact username after SW wake`);
    }

    // 3. Open Atlas Portal detail page -> test all item copy buttons
    if (!(await popup.evalJs('document.getElementById("site-opt-0")?.classList.contains("on")'))) {
      await popup.realClick('#site-opt-0');
      await waitFor(() => popup.evalJs('document.getElementById("site-opt-0")?.classList.contains("on")'), `${bname}: re-selected site-opt-0`);
    }
    await popup.realClick('#site-accts .more');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("detail-totp-code"))'), `${bname}: detail page loaded`);
    await shotBothThemes(popup, `${bname}-detail-copy`);

    await popup.realClick('[data-act="copyDetail"][data-kind="field"][data-x="0"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Field copied")'), `${bname}: detail hidden field copied`);
    assert((await browser.readClipboard(popup)) === SECRETS.hiddenExact, `${bname}: detail hidden field exact`);
    await assertNoSecretLeak(popup, SECRETS.hiddenExact, `${bname} detail hidden field`);

    await popup.realClick('[data-act="copyDetail"][data-kind="uri"][data-x="0"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Address copied")'), `${bname}: detail uri copied`);
    assert((await browser.readClipboard(popup)) === SECRETS.uriExact, `${bname}: detail uri exact`);

    await popup.realClick('[data-act="copyDetail"][data-kind="notes"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Notes copied")'), `${bname}: detail notes copied`);
    assert((await browser.readClipboard(popup)) === SECRETS.notesExact, `${bname}: detail notes exact`);

    await popup.realClick('[data-act="copyDetail"][data-kind="totp"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("2FA code copied")'), `${bname}: detail totp copied`);
    const detTotpClip = await browser.readClipboard(popup);
    assert(/^\d{6}$/.test(detTotpClip), `${bname}: detail totp 6 digits no space`);
    await shotBothThemes(popup, `${bname}-detail-copied`);

    // 4. Write refused by browser -> says "Not copied. Press copy again." with error styling & role="alert", clears on page change
    await popup.evalJs(`(() => {
      window.__origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = () => Promise.reject(new DOMException('blocked', 'NotAllowedError'));
    })()`);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(
      () => popup.evalJs('Boolean(document.querySelector(".foot .msg.bad[role=alert]")) && document.body.textContent.includes("Not copied. Press copy again.")'),
      `${bname}: write refused error footer`,
    );
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Password copied")')),
      `${bname}: must not claim copied when writeText rejects`,
    );
    await shotBothThemes(popup, `${bname}-footer-error`);
    await popup.evalJs('navigator.clipboard.writeText = window.__origWriteText');

    // 4b. Slow copy answer dropped when user leaves item page before answer returns
    await popup.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      window.__origSendMsg = api.runtime.sendMessage.bind(api.runtime);
      api.runtime.sendMessage = async (msg) => {
        if (msg?.type === 'copyItemValue') {
          await new Promise((r) => setTimeout(r, 350));
        }
        return window.__origSendMsg(msg);
      };
    })()`);
    await popup.realClick('[data-act="copyDetail"][data-kind="notes"]');
    await sleep(60);
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back to home (clears footer error)`);
    assert(
      !(await popup.evalJs('Boolean(document.querySelector(".foot .msg.bad"))')),
      `${bname}: footer error must clear when leaving page`,
    );
    await sleep(450);
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Notes copied")')),
      `${bname}: slow late copy answer must be dropped after navigating away`,
    );
    await popup.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origSendMsg; })()');

    // 5. Real shared organisation item, damaged item, and long-username + two-addresses screenshot
    await popup.evalJs('document.getElementById("tab-logins").click()');
    await popup.evalJs('(() => { const q = document.getElementById("q"); q.value = "Long Username"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="long-user-item"]\'))'), `${bname}: long-user-item search`);
    await popup.evalJs('document.querySelector(\'[data-x="long-user-item"]\').click()');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("alexander.bartholomew")'), `${bname}: long-user-item detail`);
    await shotBothThemes(popup, `${bname}-detail-long-user`);
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from long-user-item`);
    await popup.evalJs('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await popup.evalJs('document.getElementById("tab-logins").click()');

    // Damaged item page
    await popup.evalJs('(() => { const l = document.getElementById("list"); if (l) { l.scrollTop = 0; l.dispatchEvent(new Event("scroll")); } })()');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="damaged-1"]\'))'), `${bname}: damaged-1 in list`);
    await popup.evalJs('document.querySelector(\'[data-x="damaged-1"]\').click()');
    await waitFor(
      () => popup.evalJs('document.body.textContent.includes("It may be damaged") && document.body.textContent.includes("Nothing was changed. Try opening it in your server’s web vault.")'),
      `${bname}: damaged item page text`,
    );
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname}: back from damaged item`);

    // Closed/unreadable shared org items are omitted from the list (never shown as damaged).
    await popup.evalJs('(() => { const l = document.getElementById("list"); if (l) { l.scrollTop = l.scrollHeight; l.dispatchEvent(new Event("scroll")); } })()');
    assert(
      !(await popup.evalJs('Boolean(document.querySelector(\'[data-x="org-unreadable"]\'))')),
      `${bname}: closed shared org item must stay hidden from the list`,
    );
    assert(
      !(await popup.evalJs('document.body.textContent.includes("Shared item")')),
      `${bname}: closed shared placeholder must not appear in the list`,
    );

    // 6. Copy from a non-site login (extra-1) so Recent tab becomes non-empty & default on fresh popup!
    await popup.evalJs('(() => { const q = document.getElementById("q"); q.value = "Service 01"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-x="extra-1"]\'))'), `${bname}: extra-1 search result`);
    await popup.evalJs('document.querySelector(\'[data-x="extra-1"]\').click()');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'[data-act="copyDetail"][data-kind="password"]\'))'), `${bname}: extra-1 detail`);
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: extra-1 password copied`);
    assert((await browser.readClipboard(popup)) === 'Pass-Svc-1!', `${bname}: extra-1 exact password`);

    // 7. Cross-popup sync: open popup 2 on extra-1, update name on server, sync from popup 1 -> popup 2 updates!
    const popup2 = await browser.openPopup();
    await waitFor(
      () => popup2.evalJs('document.getElementById("tab-recent")?.getAttribute("aria-selected") === "true"'),
      `${bname}: fresh popup defaults to Recent tab when non-empty`,
    );
    assert(
      (await popup2.evalJs('document.getElementById("list")?.textContent.includes("Service 01")')),
      `${bname}: Service 01 appears in Recent tab`,
    );
    assert(
      !(await popup2.evalJs('document.getElementById("list")?.textContent.includes("Atlas Portal")')),
      `${bname}: current-site login excluded from Recent tab`,
    );
    await shotBothThemes(popup2, `${bname}-home-recent`);

    // Verify stored LOCAL_RECENT is encrypted (no plaintext item IDs)
    const recentRaw = await popup2.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      return (await api.storage.local.get('recentUsed')).recentUsed || '';
    })()`);
    assert(typeof recentRaw === 'string' && recentRaw.startsWith('v1.') && !recentRaw.includes('extra-1'), `${bname}: LOCAL_RECENT encrypted`);

    // Cross-popup sync check: mutate extra-1 on server, sync from popup1, verify popup2 DOM updates & no loop
    const v1Acct = server.accounts.get('v1@example.test');
    const syncsBefore = v1Acct.syncCount;
    await popup2.evalJs('document.querySelector(\'[data-x="extra-1"]\').click()');
    await waitFor(() => popup2.evalJs('document.body.textContent.includes("Service 01")'), `${bname}: popup2 on extra-1`);
    const extra1Cipher = v1Acct.ciphers.find((c) => c.id === 'extra-1');
    extra1Cipher.name = await v1Acct.enc('Service 01 Updated');
    // Sync from popup1
    await popup.realKey('Escape');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(\'.foot [data-act="sync"]\'))'), `${bname}: popup1 sync btn`);
    await popup.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popup.evalJs('document.body.textContent.includes("Synced")'), `${bname}: popup1 sync finished`);
    await waitFor(
      () => popup2.evalJs('document.body.textContent.includes("Service 01 Updated")'),
      `${bname}: popup2 must refresh open item from cross-popup sync broadcast`,
    );
    await sleep(300);
    assert(v1Acct.syncCount === syncsBefore + 1, `${bname}: cross-popup sync must not loop (got ${v1Acct.syncCount - syncsBefore} syncs)`);
    await popup2.close();

    // 7b. Recent 20-item cap, deleted item pruning, and lock/unlock persistence
    await popup.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      for (let i = 1; i <= 22; i++) {
        await api.runtime.sendMessage({ type: 'recordRecent', itemId: 'extra-' + i });
      }
    })()`);
    const popupRec = await browser.openPopup();
    await waitFor(
      () => popupRec.evalJs('document.getElementById("tab-recent")?.getAttribute("aria-selected") === "true"'),
      `${bname}: popupRec defaults to Recent`,
    );
    const recState = await popupRec.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      const res = await api.runtime.sendMessage({ type: 'getState' });
      return res.state?.recentIds || [];
    })()`);
    assert(recState.length === 20, `${bname}: Recent must cap at 20 (got ${recState.length})`);
    assert(recState[0] === 'extra-22' && !recState.includes('extra-1') && !recState.includes('extra-2'), `${bname}: Recent keeps newest 20`);

    // Delete extra-22 on server -> sync prunes it from Recent
    v1Acct.ciphers = v1Acct.ciphers.filter((c) => c.id !== 'extra-22');
    await popupRec.evalJs('document.querySelector(\'.foot [data-act="sync"]\').click()');
    await waitFor(() => popupRec.evalJs('document.body.textContent.includes("Synced")'), `${bname}: sync after delete`);
    const recAfterDel = await popupRec.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      const res = await api.runtime.sendMessage({ type: 'getState' });
      return res.state?.recentIds || [];
    })()`);
    assert(!recAfterDel.includes('extra-22') && recAfterDel[0] === 'extra-21', `${bname}: deleted item pruned from Recent`);

    // Lock while copying: lock background during copyItemValue -> transitions to locked, clipboard unchanged
    const clipBeforeLock = await browser.readClipboard(popupRec);
    await popupRec.evalJs(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      window.__origSendLockTest = api.runtime.sendMessage.bind(api.runtime);
      api.runtime.sendMessage = async (msg) => {
        if (msg?.type === 'copyItemValue') {
          await window.__origSendLockTest({ type: 'lock' });
        }
        return window.__origSendLockTest(msg);
      };
    })()`);
    await popupRec.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popupRec.evalJs('Boolean(document.getElementById("uf"))'), `${bname}: lock while copying transitions to locked screen`);
    assert((await browser.readClipboard(popupRec)) === clipBeforeLock, `${bname}: lock while copying must not copy secret`);
    await popupRec.evalJs('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origSendLockTest; })()');

    // Unlock again -> Recent persisted across lock/unlock
    await popupRec.evalJs(`(() => {
      document.getElementById('mp').value = 'Copy2d2-V1-Password!';
      document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    })()`);
    await waitFor(() => popupRec.evalJs('Boolean(document.getElementById("q"))'), `${bname}: unlocked again`);
    const recAfterUnlock = await popupRec.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      const res = await api.runtime.sendMessage({ type: 'getState' });
      return res.state?.recentIds || [];
    })()`);
    assert(recAfterUnlock[0] === 'extra-21', `${bname}: Recent persisted across lock/unlock`);
    await popupRec.close();

    // 8. Close popup and verify clipboard STILL holds value after 35 s!
    await popup.close();
    console.log(`  [wait] ${bname}: waiting 35s to verify clipboard is NOT cleared after popup closes...`);
    await sleep(35_200);
    assert((await browser.readClipboard(null)) === 'Pass-Svc-1!', `${bname}: clipboard must still hold value after 35s and popup close`);
    console.log(`  [ok] ${bname}: clipboard persisted after popup close + 35s`);

    // 9. V2 account copy test (sign out -> connect V2 -> copy exact password)
    const popup3 = await browser.openPopup();
    await waitFor(() => popup3.evalJs('Boolean(document.querySelector(\'[data-act="settings"]\'))'), `${bname}: settings btn`);
    await popup3.evalJs('document.querySelector(\'[data-act="settings"]\').click()');
    await waitFor(() => popup3.evalJs('Boolean(document.querySelector(\'[data-act="signOut"]\'))'), `${bname}: signOut btn`);
    await popup3.evalJs('document.querySelector(\'[data-act="signOut"]\').click()');
    await waitFor(() => popup3.evalJs('Boolean(document.querySelector(\'[data-act="out"]\'))'), `${bname}: confirm signOut btn`);
    await popup3.evalJs('document.querySelector(\'[data-act="out"]\').click()');
    await connectInPopup(popup3, server.url, 'v2@example.test', 'Copy2d2-V2-Password!');
    // Second account must start with empty Recent (default Logins)
    assert(
      (await popup3.evalJs('document.getElementById("tab-logins")?.getAttribute("aria-selected")')) === 'true',
      `${bname}: second account starts with empty Recent`,
    );
    await waitFor(() => popup3.evalJs('Boolean(document.querySelector(\'[data-act="copyHome"][data-kind="password"]\'))'), `${bname}: V2 home copy btn`);
    await popup3.realClick('[data-act="copyHome"][data-kind="password"]');
    await waitFor(() => popup3.evalJs('document.body.textContent.includes("Password copied")'), `${bname}: V2 password copied`);
    assert((await browser.readClipboard(popup3)) === SECRETS.v2Pass, `${bname}: V2 exact password on clipboard`);
    await popup3.close();

    console.log(`  [PASS] ${bname} Step 2d2 suite passed!`);
  } finally {
    await browser.close();
    await sleep(150);
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profDir, { recursive: true, force: true }); } catch {}
  }
}

/** Real tabs, real tabs.onActivated: after a switch the highlight, Copy and Enter must mean one login. */
async function runRealTabSwitch(bname, server) {
  console.log(`\n=== Real tab switch (${bname}) ===`);
  const extDir = makeTestExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX, null);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2d2-tabs-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);
  try {
    const popup = await browser.openPopup();
    await connectInPopup(popup, server.url, 'tabs@example.test', 'Copy2d2-Tabs-Password!');
    const port = new URL(server.url).port;
    // The popup stays open in its own tab. Copy and item requests are noted, and copies go no further.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      const send = api.runtime.sendMessage.bind(api.runtime);
      const t = (window.__tabs = { signals: 0, copied: [] });
      api.runtime.sendMessage = async (msg) => {
        if (msg?.type !== 'copyItemValue') return send(msg);
        t.copied.push(msg.itemId);
        return { ok: false, reason: 'value_missing', error: 'Test' };
      };
      api.tabs.onActivated.addListener(() => { t.signals++; });
      t.go = (id) => api.tabs.update(id, { active: true }).then(() => true);
      t.key = (key) => {
        document.getElementById('q').focus();
        document.getElementById('q').dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
      };
      for (const [name, host] of [['one', '127.0.0.1'], ['two', 'localhost']]) {
        t[name] = (await api.tabs.create({ url: 'http://' + host + ':${port}/paste-probe', active: false })).id;
        while ((await api.tabs.get(t[name])).status !== 'complete') await new Promise((r) => setTimeout(r, 50));
      }
    })()`);

    const view = () =>
      popup.evalJs(`({
        signals: window.__tabs.signals,
        on: document.querySelector('#site-accts .on')?.dataset.itemId ?? null,
        copy: document.querySelector('[data-act="copyHome"][data-kind="password"]')?.dataset.x ?? null,
      })`);
    const onSite = (id) =>
      waitFor(async () => {
        const v = await view();
        return v.on?.startsWith(`${id}-`) && v.copy === v.on;
      }, `${bname}: logins of site ${id} after a real tab switch`);
    const check = async (id, label) => {
      const v = await view();
      assert(v.on.startsWith(`${id}-`) && v.copy === v.on, `${bname} ${label}: selected login and Copy differ: ${JSON.stringify(v)}`);
      await popup.evalJs('document.querySelector(\'[data-act="copyHome"][data-kind="password"]\').click()');
      await waitFor(() => popup.evalJs('window.__tabs.copied.length > 0'), `${bname} ${label}: copy request`);
      const copied = await popup.evalJs('window.__tabs.copied.splice(0)');
      assert(copied.length === 1 && copied[0] === v.on, `${bname} ${label}: Copy asked for ${copied}, shown ${v.on}`);
      await popup.evalJs('document.querySelector("#site-accts .more").click()');
      const want = `Site ${id} login ${v.on.split('-')[1]}`;
      await waitFor(
        () => popup.evalJs(`document.querySelector('.ttl h1')?.textContent === ${JSON.stringify(want)}`),
        `${bname} ${label}: its page opens ${want}`,
      );
      await popup.evalJs('document.querySelector(\'[data-act="back"]\').click()');
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), `${bname} ${label}: back home`);
    };

    await popup.evalJs('window.__tabs.go(window.__tabs.one)');
    await onSite('one');
    await popup.evalJs('window.__tabs.key("ArrowDown")');
    assert((await view()).on === 'one-2', `${bname}: arrow keys choose the second login`);
    await check('one', 'highlighted, before the switch');

    const before = (await view()).signals;
    await popup.evalJs('window.__tabs.go(window.__tabs.two)');
    await onSite('two');
    assert((await view()).signals === before + 1, `${bname}: exactly one real tab signal`);
    await check('two', 'after the switch');
    await popup.evalJs('window.__tabs.key("ArrowDown")');
    await popup.evalJs('window.__tabs.key("ArrowDown")');
    await check('two', 'highlighted, after the switch');

    await popup.evalJs('(async () => { for (const id of ["one", "two", "one", "two", "one"]) await window.__tabs.go(window.__tabs[id]); })()');
    await onSite('one');
    await sleep(400);
    await check('one', 'after quick switches');
    console.log(`  [ok] ${bname}: the chosen login, Copy and its page agree after real tab switches`);
  } finally {
    await browser.close();
    await sleep(150);
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profDir, { recursive: true, force: true }); } catch {}
  }
}

async function main() {
  await loadCryptoHelper();
  const server = await startMockServer();
  try {
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'chrome') {
      await runBrowserSuite('chrome', server);
      await runRealTabSwitch('chrome', server);
    }
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === 'firefox') {
      await runBrowserSuite('firefox', server);
      await runRealTabSwitch('firefox', server);
    }
  } finally {
    await server.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
