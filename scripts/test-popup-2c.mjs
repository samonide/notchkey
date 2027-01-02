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
    const popupHtml = fs.readFileSync(path.join(dir, 'popup.html'), 'utf8');
    assert(!popupJs.includes('__test'), `${name}: popup.js contains test hook`);
    const queryReads = popupJs.match(/URLSearchParams/g) ?? [];
    assert(
      queryReads.length === 1 &&
        /new URLSearchParams\(location\.search\)\.get\(["']onboarding["']\)/.test(popupJs),
      `${name}: popup.js reads unexpected URL query params (${queryReads.length})`,
    );
    assert(!popupHtml.includes('test-tab-stub'), `${name}: popup.html references test stub`);
  }
  console.log('  [ok] Shipped builds declare expected permissions/host_permissions (no <all_urls>/content_scripts) and contain zero test hooks or unexpected URL overrides');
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
        'mixed-1',
        'Mixed Secure Account',
        'mira@mixed-http.example',
        'https://mixed-http.example/login',
      ),
      await login(
        'mixed-2',
        'Mixed Plain Account',
        'plain@mixed-http.example',
        'http://mixed-http.example/login',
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

  // 42-login account for 40+ letter-heading proof & screenshots (includes #, E/É, L/Ł, A-Z)
  await addAccount('list40@example.test', 'List40-Password!', async (enc) => {
    const names = [
      '1Password',
      '🔐 Vault',
      'Acme Bank',
      'Alpha Mail',
      'Beta Cloud',
      'Bravo Docs',
      'Cedar Notes',
      'Cobalt Git',
      'Delta Pay',
      'Dune Forum',
      'Echo Music',
      'Étoile Shop',
      'Everest HR',
      'Falcon VPN',
      'Fjord Travel',
      'Gamma Drive',
      'Harbor Chat',
      'Indigo Wiki',
      'Jade Store',
      'Kestrel CI',
      'Lab Portal',
      'Łódź Transit',
      'Linux Mirror',
      'Maple Calendar',
      'Nebula Sync',
      'Opal Health',
      'Pine Budget',
      'Quartz DNS',
      'River News',
      'Solaris Lab',
      'Summit CRM',
      'Timber Logs',
      'Umbra Mail',
      'Vector Maps',
      'Willow Books',
      'Xenon Build',
      'Yarrow Host',
      'Zephyr Cloud',
      'Zeta Admin',
      'Zircon Desk',
      'Zonal Grid',
      'Zuben Panel',
    ];
    return Promise.all(
      names.map(async (name, i) => ({
        id: `l40-${i + 1}`,
        type: 1,
        favorite: false,
        name: await enc(name),
        login: {
          username: await enc(`user${i + 1}@list40.example`),
          password: await enc(`Pass40-${i + 1}`),
          uris: [{ uri: await enc(`https://site${i + 1}.list40.example/login`) }],
        },
        deletedDate: null,
      })),
    );
  });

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
  // Second distinct origin for Stage A cross-origin navigation check.
  const otherSiteServer = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><title>Other Origin</title><h1>${req.url}</h1>`);
  });

  await new Promise((r) => vwServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => siteServer.listen(0, 'localhost', r));
  await new Promise((r) => otherSiteServer.listen(0, '127.0.0.1', r));
  const vwUrl = `http://127.0.0.1:${vwServer.address().port}`;
  const siteUrl = `http://localhost:${siteServer.address().port}/stage-a`;
  const siteUrl2 = `http://localhost:${siteServer.address().port}/other-page`;
  const otherSiteUrl = `http://127.0.0.1:${otherSiteServer.address().port}/other-origin`;

  // Stage A account with a login matching the real localhost test server.
  await addAccount('stagea@example.test', 'StageA-Password!', async (enc) => [
    {
      id: 'stagea-1',
      type: 1,
      favorite: false,
      name: await enc('Stage A Localhost'),
      login: {
        username: await enc('stagea@localhost'),
        password: await enc('Fake-StageA-Pass'),
        uris: [{ uri: await enc(siteUrl) }],
      },
      deletedDate: null,
    },
  ]);

  return { vwServer, siteServer, otherSiteServer, vwUrl, siteUrl, siteUrl2, otherSiteUrl, state };
}

// Create disposable temp extension copy. When stubTabs is true, injects a test-only
// stub script ONLY into the temp copy in os.tmpdir() — never into dist/.
function makeTempExtCopy(srcDir, target, { stubTabs = false, perfProbe = false } = {}) {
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
  let coreOverride = null; // null | { mode: 'hang' | 'stale' | 'failed' | 'locked' | 'dropOnce' | 'holdSearch' }
  let droppedOnce = false;
  let lockFailOnce = false;
  let getStateFailCount = 0;
  let holdNextSyncReply = false;
  let syncReplyWaiters = [];
  let holdNextUnlockReply = false;
  let unlockReplyWaiters = [];
  let holdNextConnectReply = false;
  let connectReplyWaiters = [];
  let holdNextGetStateReply = false;
  let staleGetStateReply = null;
  let getStateReplyWaiters = [];
  let coreWaiters = [];
  let holdQueryUrl = null;
  let queryWaiters = [];
  let failQueryOnce = false;
  const log = [];
  const pushLog = (e) => { log.push(e); if (log.length > 50) log.shift(); };
  window.addEventListener('error', (ev) => pushLog('winErr:' + (ev.message || 'err')));
  window.addEventListener('unhandledrejection', (ev) => pushLog('rej:' + String(ev.reason?.message || ev.reason)));

  globalThis.__nk2c = {
    getLog: () => [...log],
    getTab: () => ({ ...tab, listeners: updatedListeners.length, waiters: queryWaiters.length, sameTabs: api.tabs === stubTabs, sameQuery: api.tabs?.query === stubTabs.query }),
    setTab(url, id = 101) {
      const prevId = tab.id;
      tab = { id, windowId: 1, url };
      pushLog('setTab:' + url);
      if (id !== prevId) {
        for (const fn of activatedListeners) fn({ tabId: id, windowId: 1 });
      } else {
        for (const fn of updatedListeners) fn(id, { url, status: 'complete' }, { ...tab });
      }
    },
    emitLoadingWithoutUrl() {
      tab = { ...tab, url: undefined };
      pushLog('emitLoading');
      for (const fn of updatedListeners) fn(tab.id, { status: 'loading' }, { id: tab.id, windowId: 1 });
    },
    emitCompleteWithoutUrl(url) {
      tab = { ...tab, url };
      const siteNow = document.getElementById('site-slot')?.textContent?.slice(0, 40) || '';
      pushLog('emitComplete:' + url + '|site=' + siteNow + '|lis=' + updatedListeners.length);
      for (const fn of updatedListeners) fn(tab.id, { status: 'complete' }, { id: tab.id, windowId: 1 });
    },
    emitTabRemoved(nextUrl = 'about:blank', nextId = 102) {
      const removedId = tab.id;
      tab = { id: nextId, windowId: 1, url: nextUrl };
      pushLog('remove:' + removedId + '->' + nextId + ':' + nextUrl);
      for (const fn of removedListeners) fn(removedId);
    },
    failNextQuery() {
      failQueryOnce = true;
      pushLog('failQueryOnce');
    },
    holdNextQueryFor(url) {
      const siteNow = document.getElementById('site-slot')?.textContent?.slice(0, 40) || '';
      pushLog('hold:' + url + '|site=' + siteNow);
      holdQueryUrl = url;
    },
    heldQueryCount() {
      return queryWaiters.length;
    },
    releaseHeldQueries() {
      pushLog('release:' + queryWaiters.length);
      const w = queryWaiters;
      queryWaiters = [];
      for (const r of w) r();
    },
    setCoreOverride(o) {
      coreOverride = o;
      droppedOnce = false;
    },
    setLockFailOnce(v) {
      lockFailOnce = Boolean(v);
    },
    setGetStateFailCount(n) {
      getStateFailCount = Number(n) || 0;
    },
    holdNextSyncReply() {
      holdNextSyncReply = true;
    },
    heldSyncCount() {
      return syncReplyWaiters.length;
    },
    releaseSyncReplies() {
      const w = syncReplyWaiters;
      syncReplyWaiters = [];
      for (const r of w) r();
    },
    holdNextUnlockReply() {
      holdNextUnlockReply = true;
    },
    heldUnlockCount() {
      return unlockReplyWaiters.length;
    },
    releaseUnlockReplies() {
      const w = unlockReplyWaiters;
      unlockReplyWaiters = [];
      for (const r of w) r();
    },
    holdNextConnectReply() {
      holdNextConnectReply = true;
    },
    heldConnectCount() {
      return connectReplyWaiters.length;
    },
    releaseConnectReplies() {
      const w = connectReplyWaiters;
      connectReplyWaiters = [];
      for (const r of w) r();
    },
    holdNextGetStateReply(staleReply = null) {
      holdNextGetStateReply = true;
      staleGetStateReply = staleReply;
    },
    heldGetStateCount() {
      return getStateReplyWaiters.length;
    },
    releaseGetStateReplies() {
      const w = getStateReplyWaiters;
      getStateReplyWaiters = [];
      for (const r of w) r();
    },
    releaseCoreWaiters() {
      const w = coreWaiters;
      coreWaiters = [];
      for (const r of w) r();
    },
  };

  const origTabs = api.tabs;
  const stubTabs = Object.freeze({
    query: async () => {
      if (failQueryOnce) {
        failQueryOnce = false;
        pushLog('query:throw');
        throw new Error('tabs query failed');
      }
      const snap = { ...tab };
      pushLog('query:' + snap.url);
      if (holdQueryUrl && snap.url === holdQueryUrl) {
        holdQueryUrl = null;
        pushLog('queryHeld:' + snap.url);
        await new Promise((r) => queryWaiters.push(r));
      }
      return [snap];
    },
    onUpdated: Object.freeze({ addListener: (fn) => updatedListeners.push(fn), removeListener: () => {} }),
    onActivated: Object.freeze({ addListener: (fn) => activatedListeners.push(fn), removeListener: () => {} }),
    onRemoved: Object.freeze({ addListener: (fn) => removedListeners.push(fn), removeListener: () => {} }),
  });
  try {
    Object.defineProperty(api, 'tabs', {
      configurable: false,
      enumerable: true,
      get: () => stubTabs,
    });
  } catch {
    // Fallback if the host rejects non-configurable redefinition.
    Object.defineProperty(api, 'tabs', { configurable: true, enumerable: true, value: stubTabs });
  }
  if (origTabs && typeof origTabs === 'object') {
    try { origTabs.query = stubTabs.query; } catch {}
  }

  api.runtime.sendMessage = async (msg) => {
    const t = msg && typeof msg === 'object' ? msg.type : 'unknown';
    const perfT0 = globalThis.__nk2cPerf ? performance.now() : 0;
    if (msg && msg.type === 'lock' && lockFailOnce) {
      lockFailOnce = false;
      pushLog('send:lock:failOnce');
      return { ok: false, error: 'Could not lock the open session. Close the browser to lock it.' };
    }
    if (msg && msg.type === 'getState' && getStateFailCount > 0) {
      getStateFailCount--;
      pushLog('send:getState:failLeft=' + getStateFailCount);
      throw new Error('Receiving end does not exist.');
    }
    if (t === 'queryCore') {
      pushLog('send:qC:' + (msg.pageUrl ?? 'null').slice(0, 24) + '|q=' + (msg.query ?? '') + '|po=' + Boolean(msg.pageOnly));
    }
    if (msg && msg.type === 'queryCore' && coreOverride) {
      pushLog('send:' + t + ':' + coreOverride.mode);
      if (coreOverride.mode === 'hang') {
        await new Promise((r) => coreWaiters.push(r));
        return origSend(msg);
      }
      if (coreOverride.mode === 'holdSearch' && msg.query && (!coreOverride.query || msg.query === coreOverride.query)) {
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
    const res = await origSend(msg);
    if (t === 'sync' && holdNextSyncReply) {
      holdNextSyncReply = false;
      pushLog('holdSyncReply');
      await new Promise((r) => syncReplyWaiters.push(r));
    }
    if (t === 'unlock' && holdNextUnlockReply) {
      holdNextUnlockReply = false;
      pushLog('holdUnlockReply');
      await new Promise((r) => unlockReplyWaiters.push(r));
    }
    if (t === 'connect' && holdNextConnectReply) {
      holdNextConnectReply = false;
      pushLog('holdConnectReply');
      await new Promise((r) => connectReplyWaiters.push(r));
    }
    if (t === 'getState' && holdNextGetStateReply) {
      holdNextGetStateReply = false;
      const overrideRes = staleGetStateReply;
      staleGetStateReply = null;
      pushLog('holdGetStateReply');
      await new Promise((r) => getStateReplyWaiters.push(r));
      if (overrideRes) return overrideRes;
    }
    if (globalThis.__nk2cPerf) {
      const rtMs = Math.round((performance.now() - perfT0) * 10) / 10;
      if (t === 'getState' && res?.ok && Array.isArray(res.state?.items)) {
        const items = res.state.items;
        const entry = {
          tStart: Math.round(perfT0 * 10) / 10,
          rtMs,
          itemCount: items.length,
          toQMs: null,
          toRafMs: null,
          microIndexMs: null,
          microGroupMs: null,
          microEntriesMs: null,
        };
        globalThis.__nk2cPerf.getStates.push(entry);
        const tAfter = performance.now();
        const mo = new MutationObserver(() => {
          if (document.getElementById('q')) {
            entry.toQMs = Math.round((performance.now() - tAfter) * 10) / 10;
            mo.disconnect();
            requestAnimationFrame(() => {
              entry.toRafMs = Math.round((performance.now() - tAfter) * 10) / 10;
              setTimeout(() => {
                const ti0 = performance.now();
                const map = new Map();
                for (const it of items) map.set(it.id, it);
                entry.microIndexMs = Math.round((performance.now() - ti0) * 10) / 10;
                const tg0 = performance.now();
                const logins = [], fav = [], cards = [], notes = [], other = [];
                for (const it of items) {
                  if (it.favorite) fav.push(it);
                  if (it.type === 1) logins.push(it);
                  else if (it.type === 2) notes.push(it);
                  else if (it.type === 3) cards.push(it);
                  else other.push(it);
                }
                entry.microGroupMs = Math.round((performance.now() - tg0) * 10) / 10;
                const te0 = performance.now();
                const entries = [];
                let y = 0, lastL = '';
                for (let i = 0; i < logins.length; i++) {
                  const it = logins[i];
                  const nm = it.name.trim();
                  const cp = nm ? nm.codePointAt(0) : undefined;
                  const l = cp === undefined ? '#' : String.fromCodePoint(cp).toUpperCase();
                  if (l !== lastL) { lastL = l; entries.push({ kind: 'letter', letter: l, y, h: 28 }); y += 28; }
                  entries.push({ kind: 'row', item: it, index: i, letter: l, y, h: 48 });
                  y += 48;
                }
                entry.microEntriesMs = Math.round((performance.now() - te0) * 10) / 10;
                entry.microCounts = { map: map.size, logins: logins.length, fav: fav.length, cards: cards.length, notes: notes.length, other: other.length, entries: entries.length };
              }, 0);
            });
          }
        });
        mo.observe(document.documentElement, { childList: true, subtree: true });
      } else if (t === 'queryCore') {
        globalThis.__nk2cPerf.queryCores.push({
          tStart: Math.round(perfT0 * 10) / 10,
          rtMs,
          pageUrl: msg.pageUrl ?? null,
          pageOnly: Boolean(msg.pageOnly),
          query: msg.query ?? '',
          coreAvailable: Boolean(res?.coreAvailable),
          matched: res?.matches?.length ?? 0,
        });
      }
    }
    if (t === 'queryCore') {
      pushLog('res:qC:' + (msg.pageUrl ?? 'null').slice(0, 18) + ':' + (res?.coreAvailable ? 'ok:' + (res?.matches?.length ?? 0) : 'na:' + (res?.reason ?? 'none')));
    } else {
      pushLog('res:' + t + ':' + (res?.state?.screen ?? (res?.ok ? 'ok' : 'err')));
    }
    return res;
  };
})();
`;
    const perfInitJs = perfProbe
      ? `globalThis.__nk2cPerf = { initAt: Math.round(performance.now() * 10) / 10, getStates: [], queryCores: [] };\n`
      : '';
    fs.writeFileSync(path.join(tmpDir, 'test-tab-stub.js'), perfInitJs + stubJs);
    const htmlPath = path.join(tmpDir, 'popup.html');
    const html = fs.readFileSync(htmlPath, 'utf8');
    fs.writeFileSync(
      htmlPath,
      html.replace('<script type="module" src="popup.js"></script>', '<script src="test-tab-stub.js"></script>\n  <script type="module" src="popup.js"></script>'),
    );
  }

  if (perfProbe) {
    const bgPath = path.join(tmpDir, 'background.js');
    const bgOrig = fs.readFileSync(bgPath, 'utf8');
    const bgProbe = `(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const p = { decryptCalls: 0, decryptSumMs: 0, decryptWallMs: 0, decryptActive: 0, decryptSpanStart: 0, storageGetCalls: 0, storageGetMs: 0, getStateBg: [], queryCoreBg: [] };
  const reset = () => { p.decryptCalls = 0; p.decryptSumMs = 0; p.decryptWallMs = 0; p.decryptActive = 0; p.decryptSpanStart = 0; p.storageGetCalls = 0; p.storageGetMs = 0; p.getStateBg = []; p.queryCoreBg = []; };
  const origDecrypt = crypto.subtle.decrypt.bind(crypto.subtle);
  crypto.subtle.decrypt = async (...args) => {
    const t0 = performance.now();
    if (p.decryptActive === 0) p.decryptSpanStart = t0;
    p.decryptActive++;
    p.decryptCalls++;
    try {
      return await origDecrypt(...args);
    } finally {
      const t1 = performance.now();
      p.decryptSumMs += t1 - t0;
      p.decryptActive--;
      if (p.decryptActive === 0) p.decryptWallMs += t1 - p.decryptSpanStart;
    }
  };
  try {
    const origGet = api.storage.local.get.bind(api.storage.local);
    api.storage.local.get = async (...args) => {
      const t0 = performance.now();
      p.storageGetCalls++;
      try {
        return await origGet(...args);
      } finally {
        p.storageGetMs += performance.now() - t0;
      }
    };
  } catch {}
  const origAdd = api.runtime.onMessage.addListener.bind(api.runtime.onMessage);
  const wrapListener = (fn) => origAdd((msg, sender, sendResponse) => {
    if (msg && msg.type === '__perfReset') { reset(); sendResponse({ ok: true }); return true; }
    if (msg && msg.type === '__perfRead') {
      sendResponse({
        ok: true,
        stats: {
          decryptCalls: p.decryptCalls,
          decryptSumMs: Math.round(p.decryptSumMs * 10) / 10,
          decryptWallMs: Math.round(p.decryptWallMs * 10) / 10,
          storageGetCalls: p.storageGetCalls,
          storageGetMs: Math.round(p.storageGetMs * 10) / 10,
          getStateBg: p.getStateBg,
          queryCoreBg: p.queryCoreBg,
        },
      });
      return true;
    }
    const t = msg && typeof msg === 'object' ? msg.type : '';
    if (t === 'getState' || t === 'queryCore') {
      const t0 = performance.now();
      const d0 = p.decryptSumMs;
      const dc0 = p.decryptCalls;
      const s0 = p.storageGetMs;
      const wrap = (res) => {
        const entry = {
          ms: Math.round((performance.now() - t0) * 10) / 10,
          decryptSumMs: Math.round((p.decryptSumMs - d0) * 10) / 10,
          decryptCalls: p.decryptCalls - dc0,
          storageGetMs: Math.round((p.storageGetMs - s0) * 10) / 10,
        };
        if (t === 'queryCore') {
          entry.pageUrl = msg.pageUrl ?? null;
          entry.pageOnly = Boolean(msg.pageOnly);
          entry.query = msg.query ?? '';
          p.queryCoreBg.push(entry);
        } else {
          p.getStateBg.push(entry);
        }
        sendResponse(res);
      };
      return fn(msg, sender, wrap);
    }
    return fn(msg, sender, sendResponse);
  });
  try {
    api.runtime.onMessage.addListener = wrapListener;
  } catch {
    try { Object.defineProperty(api.runtime.onMessage, 'addListener', { configurable: true, value: wrapListener }); } catch {}
  }
})();\n`;
    fs.writeFileSync(bgPath, bgProbe + bgOrig);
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
      const map = { ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Enter: 13, Escape: 27, Slash: 191, '/': 191, Home: 36, End: 35, Tab: 9 };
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
    if (!sw) return false;
    await cdp.send('Target.closeTarget', { targetId: sw.targetId });
    await waitUntil(async () => {
      const { targetInfos: now } = await cdp.send('Target.getTargets');
      return !now.some((t) => t.targetId === sw.targetId);
    }, 'Chrome service worker stop', 3000);
    return true;
  }

  async function stop() {
    cdp.close();
    proc.kill('SIGTERM');
    await waitForExit(proc, 300);
    if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL');
  }

  return {
    extId,
    cdp,
    attachTarget,
    openPopupAsTab,
    openSecondPopupAsTab: openPopupAsTab,
    stopServiceWorker,
    stop,
  };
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
        await new Promise((r) => setTimeout(r, 80)); // Intentional IPC focus-commit settle before nsITextInputProcessor key dispatch.
        const tip = Cc['@mozilla.org/text-input-processor;1'].createInstance(Ci.nsITextInputProcessor);
        if (!tip.beginInputTransactionForTests(window)) throw new Error('no input transaction');
        const map = { ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Enter: 13, Escape: 27, '/': 191, Tab: 9 };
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
    const screenshot = async (name) => {
      if (!SCREENSHOT_DIR) return;
      const { data } = await bidi.send('browsingContext.captureScreenshot', { context });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, `${name}.png`), Buffer.from(data, 'base64'));
    };
    const close = async () => {};
    await bidi
      .send('browsingContext.setViewport', {
        context,
        viewport: { width: 400, height: 600 },
        devicePixelRatio: 2,
      })
      .catch(() => {});
    for (let i = 0; i < 60; i++) {
      const len = await evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return { context, evalJs, key, typeText, screenshot, close, consoleErrors };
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

  async function openSecondPopupAsTab() {
    const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.navigate', {
      context,
      url: `moz-extension://${EXT_UUID}/popup.html`,
      wait: 'complete',
    });
    const page = await pageIn(context);
    page.close = async () => {
      await bidi.send('browsingContext.close', { context }).catch(() => {});
    };
    return page;
  }

  async function stopServiceWorker() {
    try {
      const stopped = await chromeEval(`(async () => {
        const policy = WebExtensionPolicy.getByID('notchkey@notchkey.example');
        const ext = policy?.extension;
        if (!ext || typeof ext.terminateBackground !== 'function') return false;
        await ext.terminateBackground({ disableResetIdleForTest: false });
        return true;
      })()`);
      return Boolean(stopped);
    } catch {
      return false;
    }
  }

  async function stop() {
    try {
      await bidi.send('session.end', {});
    } catch {}
    bidi.close();
    proc.kill('SIGTERM');
    await waitForExit(proc, 400);
    if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL');
  }

  return {
    bidi,
    chromeEval,
    openPopupAsTab,
    openSecondPopupAsTab,
    findPopupContext,
    pageIn,
    stopServiceWorker,
    stop,
  };
}

async function waitUntil(fn, desc, timeoutMs = 10000, intervalMs = 30) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${desc}`);
}

function waitForExit(proc, timeoutMs) {
  if (proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const onExit = () => { clearTimeout(t); resolve(); };
    const t = setTimeout(() => { proc.off('exit', onExit); resolve(); }, timeoutMs);
    proc.once('exit', onExit);
  });
}

async function waitFor(evalJs, expr, desc, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await evalJs(`Boolean(${expr})`)) return;
    await sleep(30);
  }
  const diag = await evalJs(`({
    site: document.getElementById('site-slot')?.textContent?.slice(0, 200) || '',
    siteHtml: document.getElementById('site-slot')?.innerHTML?.slice(0, 200) || '',
    plateCls: document.getElementById('home-plate')?.className || '',
    list: document.getElementById('list')?.textContent?.slice(0, 200) || '',
    qVal: document.getElementById('q')?.value ?? null,
    active: document.activeElement?.id || document.activeElement?.tagName || '',
    tab: globalThis.__nk2c?.getTab?.() ?? null,
    log: globalThis.__nk2c?.getLog?.() ?? [],
  })`).catch(() => ({}));
  throw new Error(`Timed out waiting for ${desc}. Diag: ${JSON.stringify(diag)}`);
}

async function waitForSelector(evalJs, sel, timeoutMs = 10000) {
  return waitFor(evalJs, `document.querySelector(${JSON.stringify(sel)})`, sel, timeoutMs);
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
      // Sign in first so the real toolbar popup shows site logins on localhost.
      const setupTab = await inst.openPopupAsTab();
      await waitForSelector(setupTab.evalJs, '#sf');
      await connectViaRuntime(setupTab.evalJs, servers.vwUrl, 'stagea@example.test', 'StageA-Password!');
      await setupTab.close();

      // Open the test website (http://localhost:...) as the active tab in Chrome.
      const { targetId: sitePageTarget } = await inst.cdp.send('Target.createTarget', {
        url: servers.siteUrl,
      });
      // CDP Extensions.triggerAction requires a `type: "tab"` target ID.
      const tabTarget = await waitUntil(async () => {
        const { targetInfos: tabTargets } = await inst.cdp.send('Target.getTargets', {
          filter: [{ type: 'tab' }],
        });
        return tabTargets.find((t) => t.url === servers.siteUrl) ?? null;
      }, `chrome Stage A type="tab" target for ${servers.siteUrl}`);
      await inst.cdp.send('Target.activateTarget', { targetId: sitePageTarget });
      const sitePage = await inst.attachTarget(sitePageTarget);
      await waitUntil(
        () =>
          sitePage
            .evalJs(
              `document.readyState === 'complete' && location.href === ${JSON.stringify(servers.siteUrl)} && document.visibilityState === 'visible'`,
            )
            .catch(() => false),
        `chrome Stage A active tab ready for ${servers.siteUrl}`,
      );

      await inst.cdp.send('Extensions.triggerAction', {
        id: inst.extId,
        targetId: tabTarget.targetId,
      });

      let popupTarget = null;
      for (let i = 0; i < 40 && !popupTarget; i++) {
        const { targetInfos } = await inst.cdp.send('Target.getTargets');
        popupTarget = targetInfos.find(
          (t) => t.url === `chrome-extension://${inst.extId}/popup.html` && t.targetId !== sitePageTarget,
        );
        if (!popupTarget) await sleep(100);
      }
      assert(popupTarget, 'chrome Stage A: Extensions.triggerAction did not open popup.html');

      const pop = await inst.attachTarget(popupTarget.targetId);
      const tabCheck = await pop.evalJs(
        `chrome.tabs.query({}).then((ts) => ts.map((t) => ({ active: t.active, url: t.url ?? null })))`,
      );
      const active = tabCheck.find((t) => t.active);
      const inactive = tabCheck.filter((t) => !t.active);
      console.log(`  [stage-a] chrome: opened via CDP Extensions.triggerAction on type="tab" target -> tabs=${JSON.stringify(tabCheck)}`);
      assert(
        active?.url === servers.siteUrl,
        `chrome Stage A: expected active tab URL ${servers.siteUrl}, got ${JSON.stringify(tabCheck)}`,
      );
      const ownOnboardingUrl = `chrome-extension://${inst.extId}/popup.html?onboarding=1`;
      assert(
        inactive.every((t) => t.url === null || t.url === ownOnboardingUrl),
        `chrome Stage A: expected inactive tabs to have no URL under activeTab only, got ${JSON.stringify(tabCheck)}`,
      );
      await waitFor(
        pop.evalJs,
        `document.querySelectorAll('#site-accts [data-item-id]').length === 1 && (document.getElementById('site-slot')?.textContent || '').includes('Stage A Localhost')`,
        'chrome Stage A toolbar popup shows localhost login',
      );

      // Navigate the active tab to another origin while the toolbar popup is open (real tabs API, no stub).
      await inst.cdp.send('Page.navigate', { url: servers.otherSiteUrl }, sitePage.sessionId);
      let navOutcome = 'timeout';
      const navDeadline = Date.now() + 4000;
      while (Date.now() < navDeadline) {
        const { targetInfos } = await inst.cdp.send('Target.getTargets');
        const stillOpen = targetInfos.some((t) => t.targetId === popupTarget.targetId);
        if (!stillOpen) {
          navOutcome = 'popup-closed';
          break;
        }
        const accts = await pop.evalJs(`document.querySelectorAll('#site-accts [data-item-id]').length`).catch(() => -1);
        if (accts === -1) {
          navOutcome = 'popup-closed';
          break;
        }
        if (accts === 0) {
          navOutcome = 'cleared-in-place';
          break;
        }
        await sleep(50);
      }
      assert(
        navOutcome === 'cleared-in-place' || navOutcome === 'popup-closed',
        `chrome Stage A: old site logins stayed visible after cross-origin navigation (${navOutcome})`,
      );
      console.log(`  [ok] chrome: Stage A PROVEN via CDP Extensions.triggerAction (activeTab only; cross-origin nav while open -> ${navOutcome})`);
    } else {
      inst = await launchFirefox(cleanCopy, profileDir);
      // Sign in first via a temporary popup tab, then close it so only the site tab is active.
      const setupTab = await inst.openSecondPopupAsTab();
      await waitForSelector(setupTab.evalJs, '#sf');
      await connectViaRuntime(setupTab.evalJs, servers.vwUrl, 'stagea@example.test', 'StageA-Password!');
      await setupTab.close();

      // Open localhost test site as the selected tab in Firefox's real browser window.
      await inst.chromeEval(`(async () => {
        const want = ${JSON.stringify(servers.siteUrl)};
        const tab = gBrowser.addTab(want, { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });
        gBrowser.selectedTab = tab;
        const deadline = Date.now() + 10000;
        while (Date.now() < deadline) {
          if (
            gBrowser.selectedTab === tab
            && tab.linkedBrowser.currentURI.spec === want
            && !tab.hasAttribute('busy')
            && !tab.linkedBrowser.webProgress?.isLoadingDocument
          ) {
            return tab.linkedBrowser.currentURI.spec;
          }
          await new Promise((r) => setTimeout(r, 30));
        }
        throw new Error('Timed out waiting for firefox Stage A tab to load ' + want + ' (got ' + tab.linkedBrowser.currentURI.spec + ')');
      })()`);

      // Pin widget to nav-bar and click the real inner toolbarbutton.
      const clickResult = await inst.chromeEval(`(async () => {
        const CUI = window.CustomizableUI
          || ChromeUtils.importESModule('moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs').CustomizableUI;
        const wid = 'notchkey_notchkey_example-browser-action';
        CUI.addWidgetToArea(wid, CUI.AREA_NAVBAR);
        let node = null;
        const widgetDeadline = Date.now() + 5000;
        while (Date.now() < widgetDeadline) {
          const candidate = CUI.getWidget(wid)?.forWindow(window)?.node;
          if (candidate?.isConnected) {
            node = candidate;
            break;
          }
          await new Promise((r) => setTimeout(r, 30));
        }
        if (!node) return { ok: false, reason: 'toolbar widget not found: ' + wid };
        const btn = node.querySelector('toolbarbutton') || node;
        btn.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }));
        btn.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, button: 0 }));
        btn.dispatchEvent(new MouseEvent('click', { bubbles: true, button: 0 }));
        btn.dispatchEvent(new Event('command', { bubbles: true }));
        for (let i = 0; i < 40; i++) {
          const popupCount = document.querySelectorAll('browser[webextension-view-type="popup"]').length;
          if (popupCount > 0) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        const popBrowser = document.querySelector('browser[webextension-view-type="popup"]');
        const policy = WebExtensionPolicy.getByID('notchkey@notchkey.example');
        const ext = policy?.extension;
        const tab = gBrowser.selectedTab;
        const nativeTab = ext?.tabManager?.getWrapper(tab);
        return {
          ok: true,
          method: 'CustomizableUI nav-bar pin + click inner <toolbarbutton>',
          popupCount: document.querySelectorAll('browser[webextension-view-type="popup"]').length,
          popupBcId: popBrowser?.browsingContext?.id ? String(popBrowser.browsingContext.id) : null,
          hasActiveTabGrant: Boolean(nativeTab?.hasActiveTabPermission),
          hasTabsPerm: Boolean(ext?.hasPermission('tabs')),
          hasHostPerm: Boolean(ext?.allowedOrigins?.matches(tab.linkedBrowser.currentURI)),
          activeTabUrl: nativeTab?.url ?? null,
          tabSpec: tab.linkedBrowser.currentURI.spec,
        };
      })()`);
      console.log(`  [stage-a] firefox: ${JSON.stringify(clickResult)}`);
      assert(clickResult?.ok, `firefox Stage A: toolbar click failed: ${JSON.stringify(clickResult)}`);
      assert(clickResult.popupCount > 0, `firefox Stage A: toolbar popup browser did not open: ${JSON.stringify(clickResult)}`);
      assert(clickResult.hasActiveTabGrant === true, `firefox Stage A: activeTab permission was not granted: ${JSON.stringify(clickResult)}`);
      assert(clickResult.hasTabsPerm === false, `firefox Stage A: unexpected tabs permission granted`);
      assert(clickResult.hasHostPerm === false, `firefox Stage A: unexpected host permission granted for localhost`);
      assert(
        clickResult.activeTabUrl === servers.siteUrl,
        `firefox Stage A: expected ${servers.siteUrl}, got ${clickResult.activeTabUrl}`,
      );

      // Try running browser.tabs.query and cross-origin navigation inside Firefox's real toolbar popup.
      let ffPopupNote = 'unproven: no popup browsingContext id';
      if (clickResult.popupBcId) {
        try {
          const popEval = async (expr) => {
            const r = await inst.bidi.send('script.evaluate', {
              expression: expr,
              target: { context: clickResult.popupBcId },
              awaitPromise: true,
              resultOwnership: 'none',
            });
            if (r.type === 'exception') {
              throw new Error(`Firefox popup eval error: ${r.exceptionDetails?.text}`);
            }
            return unwrapBiDiValue(r.result);
          };
          const ffTabs = await popEval(
            `browser.tabs.query({}).then((ts) => ts.map((t) => ({ active: t.active, url: t.url ?? null })))`,
          );
          const ffActive = ffTabs.find((t) => t.active);
          const ffInactive = ffTabs.filter((t) => !t.active);
          assert(
            ffActive?.url === servers.siteUrl,
            `firefox Stage A: popup browser.tabs.query expected ${servers.siteUrl}, got ${JSON.stringify(ffTabs)}`,
          );
          const ffOwnOnboardingUrl = `moz-extension://${EXT_UUID}/popup.html?onboarding=1`;
          assert(
            ffInactive.every((t) => t.url === null || t.url === ffOwnOnboardingUrl),
            `firefox Stage A: popup browser.tabs.query leaked inactive tab URLs: ${JSON.stringify(ffTabs)}`,
          );
          await waitFor(
            popEval,
            `document.querySelectorAll('#site-accts [data-item-id]').length === 1 && (document.getElementById('site-slot')?.textContent || '').includes('Stage A Localhost')`,
            'firefox Stage A toolbar popup shows localhost login',
          );
          // Navigate active tab to another origin while popup is open.
          await inst.chromeEval(`(() => {
            gBrowser.selectedTab.linkedBrowser.loadURI(Services.io.newURI(${JSON.stringify(servers.otherSiteUrl)}), {
              triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal(),
            });
          })()`);
          let ffNav = 'timeout';
          const ffDeadline = Date.now() + 4000;
          while (Date.now() < ffDeadline) {
            const openCount = await inst.chromeEval(`document.querySelectorAll('browser[webextension-view-type="popup"]').length`);
            if (!openCount) {
              ffNav = 'popup-closed';
              break;
            }
            const accts = await popEval(`document.querySelectorAll('#site-accts [data-item-id]').length`).catch(() => -1);
            if (accts === -1) {
              ffNav = 'popup-closed';
              break;
            }
            if (accts === 0) {
              ffNav = 'cleared-in-place';
              break;
            }
            await sleep(50);
          }
          assert(
            ffNav === 'cleared-in-place' || ffNav === 'popup-closed',
            `firefox Stage A: old site logins stayed visible after cross-origin navigation (${ffNav})`,
          );
          ffPopupNote = `popup browser.tabs.query PROVEN; cross-origin nav while open -> ${ffNav}`;
        } catch (err) {
          ffPopupNote = `unproven in BiDi (${err instanceof Error ? err.message : String(err)})`;
        }
      }
      console.log(`  [ok] firefox: Stage A PROVEN via real toolbar button click (activeTab only; ${ffPopupNote})`);
    }
  } finally {
    await inst?.stop().catch(() => {});
    try { fs.rmSync(cleanCopy, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

// --- Full Step 2c suite (uses test-only temp copy stub in os.tmpdir()) ---
async function runPopup2cSuite(browserName, servers) {
  console.log(`\nRunning ${browserName} Step 2c popup home & search suite (synthetic api.tabs stub in temp copy; real tabs API is tested in Stage A)...`);
  const srcDir = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const takeShots = Boolean(SCREENSHOT_DIR);
  const extCopy = makeTempExtCopy(srcDir, browserName, { stubTabs: true });
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-2c-prof-${browserName}-`));
  let inst = null;

  async function shot(popup, name) {
    if (!takeShots) return;
    await popup.evalJs('document.documentElement.dataset.theme = "light"');
    await sleep(180); // Intentional CSS theme transition settle before screenshot.
    await popup.screenshot(`${name}-light`);
    await popup.evalJs('document.documentElement.dataset.theme = "dark"');
    await sleep(180); // Intentional CSS theme transition settle before screenshot.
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

    // Verify search input focused on open, clean ARIA roles (#10), no dead buttons, and wired F11 row-copy controls
    const initCheck = await popup.evalJs(`(() => {
      const copyEls = [...document.querySelectorAll('[aria-label*="Copy"]')];
      const allowedActs = new Set(['rowCopyUser', 'rowCopyPass', 'rowCopyTotp']);
      const badCopyCount = copyEls.filter((el) => {
        if (el.tagName !== 'BUTTON') return true;
        if (!allowedActs.has(el.dataset.act || '')) return true;
        const row = el.closest('#list .row[data-item-id]');
        if (!row || !el.closest('.acts')) return true;
        return !el.dataset.x || el.dataset.x !== row.getAttribute('data-item-id');
      }).length;
      const copyAttrSecretLeak = copyEls.some((el) =>
        [...el.attributes].some((a) =>
          /Fake-Pass-|Popup-2c-Password!|mira@|ops@|plain@|user\\d*@/.test(a.value),
        ),
      );
      const corruptHasCopy = Boolean(
        document.querySelector('#list .row[data-item-id="corrupt-1"] [aria-label*="Copy"]'),
      );
      return {
        focusId: document.activeElement?.id || '',
        placeholder: document.getElementById('q')?.placeholder || '',
        hasCombobox: document.getElementById('q')?.getAttribute('role') === 'combobox',
        hasActiveDesc: Boolean(document.getElementById('q')?.hasAttribute('aria-activedescendant')),
        hasDeadFill: /\\bFill\\b/.test(document.body.innerText),
        hasAdd: Boolean(document.querySelector('[data-act="add"][aria-label="Add a login"]')),
        rowCopyCount: copyEls.length,
        badCopyCount,
        copyAttrSecretLeak,
        corruptHasCopy,
        hasGen: Boolean(document.querySelector('.foot [data-act="gen"][aria-label="Password generator"]')),
        hasOtherTab: Boolean(document.getElementById('tab-other')),
      };
    })()`);
    assert(initCheck.focusId === 'q', `${browserName}: expected focus on #q, got ${initCheck.focusId}`);
    assert(!initCheck.hasCombobox && !initCheck.hasActiveDesc, `${browserName}: invalid combobox/activedescendant on #q`);
    assert(!initCheck.hasDeadFill, `${browserName}: dead Fill button found`);
    assert(initCheck.hasAdd, `${browserName}: live Add button missing`);
    assert(initCheck.rowCopyCount > 0, `${browserName}: expected wired F11 rowCopy buttons`);
    assert(initCheck.badCopyCount === 0, `${browserName}: unexpected or unwired Copy button found`);
    assert(!initCheck.copyAttrSecretLeak, `${browserName}: secret or username leaked in rowCopy button attributes`);
    assert(!initCheck.corruptHasCopy, `${browserName}: corrupt row must not show rowCopy buttons`);
    assert(initCheck.hasGen, `${browserName}: password generator button missing`);
    assert(initCheck.hasOtherTab, `${browserName}: expected Other tab for identity/SSH key`);
    console.log(`  [ok] ${browserName}: #q focused on open, clean ARIA roles, no dead buttons, wired rowCopy controls, Other tab visible`);

    // Not a website (about:blank)
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank')`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site') && !/No login for this site/.test(document.body.innerText)`, 'non-website plain plate');
    await shot(popup, 'not-a-website');

    // 0 logins
    await popup.evalJs(`globalThis.__nk2c.setTab('https://empty.example/')`);
    await waitForSelector(popup.evalJs, '.site-none');
    assert(/No login for this site yet/.test(await popup.evalJs('document.getElementById("site-slot").textContent')));
    await shot(popup, 'site-0-logins');

    // 1 login
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 1 && (document.getElementById('site-slot')?.textContent || '').includes('one.example')`, '1 login for one.example');
    await shot(popup, 'site-1-login');

    // 2 logins + keyboard focus ring on a site login
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2 && (document.getElementById('site-slot')?.textContent || '').includes('two.example')`, '2 logins for two.example');
    await shot(popup, 'site-2-logins');
    await popup.evalJs(`document.getElementById('q')?.focus()`);
    for (let i = 0; i < 5; i++) {
      if (await popup.evalJs(`Boolean(document.activeElement?.matches('#site-accts [data-item-id]'))`)) break;
      await popup.evalJs(`window.__nkPrevFocus = document.activeElement`);
      await popup.key('Tab', 'Tab');
      await waitFor(popup.evalJs, `document.activeElement !== window.__nkPrevFocus`, 'Tab focus move', 1000);
    }
    assert(
      await popup.evalJs(`Boolean(document.activeElement?.matches('#site-accts [data-item-id]'))`),
      `${browserName}: expected Tab to focus a site login`,
    );
    await shot(popup, 'site-focus-ring');
    await popup.evalJs(`document.getElementById('q')?.focus()`);

    // Hostile lookalike site -> 0 logins
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example.evil.test/')`);
    await waitFor(popup.evalJs, `document.querySelector('.site-none') && (document.getElementById('site-slot')?.textContent || '').includes('two.example.evil.test')`, 'lookalike site 0 logins');
    assert((await popup.evalJs('document.querySelectorAll("#site-accts [data-item-id]").length')) === 0, `${browserName}: lookalike site matched!`);
    console.log(`  [ok] ${browserName}: 0, 1, 2 logins + lookalike site rejected`);

    // 8 logins (scroll cap without pushing vault tabs off screen)
    await popup.evalJs(`globalThis.__nk2c.setTab('https://many.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 8`, '8 logins for many.example');
    const manyInfo = await popup.evalJs(`(() => {
      const box = document.getElementById('site-accts');
      const tabs = document.getElementById('tabs-slot')?.getBoundingClientRect();
      return {
        count: box?.querySelectorAll('[data-item-id]').length || 0,
        scrolls: (box?.scrollHeight || 0) > (box?.clientHeight || 0),
        tabsVisible: Boolean(tabs && tabs.bottom <= 560),
      };
    })()`);
    assert(manyInfo.count === 8 && manyInfo.scrolls && manyInfo.tabsVisible, `${browserName}: 8-login cap failed: ${JSON.stringify(manyInfo)}`);
    await shot(popup, 'site-8-logins');

    // HTTP downgrade warning: all-insecure drops redundant row tag; mixed keeps one-line tag on insecure row only.
    await popup.evalJs(`globalThis.__nk2c.setTab('http://secure-login.example/login')`);
    await waitForSelector(popup.evalJs, '.site-warn');
    assert(/This page isn’t secure\. Check the address before you type your password\./.test(await popup.evalJs('document.querySelector(".site-warn").textContent')));
    const allInsecureRow = await popup.evalJs(`(() => {
      const user = document.querySelector('#site-accts .fill .who > .trunc');
      return {
        tagCount: document.querySelectorAll('#site-accts .http-tag').length,
        userFull: user ? user.scrollWidth <= user.clientWidth + 1 : false,
      };
    })()`);
    assert(
      allInsecureRow.tagCount === 0 && allInsecureRow.userFull,
      `${browserName}: all-insecure HTTP site should drop row tag and keep full username: ${JSON.stringify(allInsecureRow)}`,
    );
    await shot(popup, 'site-http-downgrade');

    await popup.evalJs(`globalThis.__nk2c.setTab('http://mixed-http.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2`, '2 logins for mixed-http.example');
    await waitForSelector(popup.evalJs, '.site-warn');
    const mixedHttpRow = await popup.evalJs(`(() => {
      const tags = [...document.querySelectorAll('#site-accts .http-tag')];
      const tag = tags[0] ?? null;
      const btn = tag?.closest('.acct') ?? null;
      const user = btn?.querySelector(':scope > .trunc');
      const range = document.createRange();
      if (tag) range.selectNodeContents(tag);
      const tagLines = tag ? range.getClientRects().length : 0;
      const btnR = btn?.getBoundingClientRect();
      const tagR = tag?.getBoundingClientRect();
      return {
        tagCount: tags.length,
        tagLines,
        tagH: tagR ? Math.round(tagR.height * 10) / 10 : 0,
        userFull: user ? user.scrollWidth <= user.clientWidth + 1 : false,
        fitsBtn: Boolean(btnR && tagR && tagR.right <= btnR.right + 1),
      };
    })()`);
    assert(
      mixedHttpRow.tagCount === 1 && mixedHttpRow.tagLines === 1 && mixedHttpRow.tagH <= 24 && mixedHttpRow.userFull && mixedHttpRow.fitsBtn,
      `${browserName}: mixed HTTP downgrade row failed: ${JSON.stringify(mixedHttpRow)}`,
    );
    console.log(`  [ok] ${browserName}: HTTP downgrade tag hidden on all-insecure, single-line on mixed`);

    // Long host
    await popup.evalJs(`globalThis.__nk2c.setTab('https://anmeldung.serviceportal.verwaltung.digital-staatsmodernisierung.example/auth')`);
    await waitFor(popup.evalJs, `document.querySelector('#site-slot .site.long') && document.querySelectorAll('#site-accts [data-item-id]').length === 1`, 'long host match');
    await shot(popup, 'long-host');

    // #4: Slow older tabs.query must NOT overwrite a newer site URL
    await popup.evalJs(`globalThis.__nk2c.holdNextQueryFor('https://two.example/')`);
    await popup.evalJs(`globalThis.__nk2c.emitCompleteWithoutUrl('https://two.example/')`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldQueryCount() === 1`, 'older tabs.query held in flight');
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitFor(popup.evalJs, `(document.getElementById('site-slot')?.textContent || '').includes('one.example') && document.querySelectorAll('#site-accts [data-item-id]').length === 1`, 'one.example active');
    await popup.evalJs(`globalThis.__nk2c.releaseHeldQueries()`);
    await sleep(120); // Intentional negative absence window: confirm released stale query does not overwrite one.example.
    const afterRace = await popup.evalJs(`document.getElementById('site-slot')?.textContent || ''`);
    assert(afterRace.includes('one.example') && !afterRace.includes('two.example'), `${browserName}: slow older tabs.query overwrote newer site! got: ${afterRace}`);
    console.log(`  [ok] ${browserName}: #4 slow older tabs.query never overwrites newer site`);

    // Tab changes while popup is open (including URL suppressed during cross-origin loading)
    await popup.evalJs(`globalThis.__nk2c.emitLoadingWithoutUrl()`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 0`, 'old logins cleared on loading');
    console.log(`  [ok] ${browserName}: 8-login scroll, HTTP warning, long host, live tab change clears old logins`);

    // Stale selection & wrong row on Enter after page change:
    // 2 -> 0, 2 -> non-website, 0 -> 2, and early returns (no URL, tabs error, tab removed).
    async function selectSecondListRowFromTwoSite(tabId = 101) {
      await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/', ${tabId})`);
      await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2`, 'two.example 2 logins');
      await popup.evalJs(`document.getElementById('q')?.focus()`);
      for (let i = 0; i < 3; i++) await popup.key('ArrowDown', 'ArrowDown');
      await waitFor(
        popup.evalJs,
        `document.querySelector('#list .row.cur')?.getAttribute('data-nav-i') === '3'`,
        'cur on list row 1 (nav index 3) for 2-login site',
      );
    }

    async function assertNoStaleSelectionAndEnterSafe(label) {
      const snap = await popup.evalJs(`({
        firstNavI: document.querySelector('#list [data-nav-i]')?.getAttribute('data-nav-i') ?? null,
        hasCurRow: Boolean(document.querySelector('#list .row.cur')),
        hasSiteCur: Boolean(document.querySelector('#site-accts .cur')),
      })`);
      assert(snap.firstNavI === '0', `${browserName}: ${label} left stale first data-nav-i=${snap.firstNavI}`);
      assert(!snap.hasCurRow && !snap.hasSiteCur, `${browserName}: ${label} left stale .cur selection: ${JSON.stringify(snap)}`);
      await popup.evalJs(`document.getElementById('q')?.focus()`);
      await popup.key('Enter', 'Enter');
      await sleep(100); // Intentional negative absence window: confirm Enter does not navigate away from #q.
      assert(
        Boolean(await popup.evalJs(`document.getElementById('q')`)),
        `${browserName}: ${label} Enter opened wrong item!`,
      );
    }

    // 2 -> 0
    await selectSecondListRowFromTwoSite();
    await popup.evalJs(`globalThis.__nk2c.setTab('https://empty.example/', 101)`);
    await waitForSelector(popup.evalJs, '.site-none');
    await waitFor(popup.evalJs, `!document.querySelector('#list .row.cur')`, '2->0 clears stale .cur', 1500);
    await assertNoStaleSelectionAndEnterSafe('2->0');

    // 2 -> non-website
    await selectSecondListRowFromTwoSite();
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank', 101)`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site')`, '2->non-website plate cleared');
    await waitFor(popup.evalJs, `!document.querySelector('#list .row.cur')`, '2->non-website clears stale .cur', 1500);
    await assertNoStaleSelectionAndEnterSafe('2->non-website');

    // 0 -> 2
    await popup.evalJs(`globalThis.__nk2c.setTab('https://empty.example/', 101)`);
    await waitForSelector(popup.evalJs, '.site-none');
    await popup.evalJs(`document.getElementById('q')?.focus()`);
    await popup.key('ArrowDown', 'ArrowDown');
    await popup.key('ArrowDown', 'ArrowDown');
    await waitFor(popup.evalJs, `document.querySelector('#list .row.cur')?.getAttribute('data-nav-i') === '1'`, 'cur on list row 1 for 0-login site');
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/', 101)`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2`, '0->2 logins loaded');
    await waitFor(
      popup.evalJs,
      `document.querySelector('#list [data-nav-i]')?.getAttribute('data-nav-i') === '2' && !document.querySelector('#site-accts .cur') && !document.querySelector('#list .row.cur')`,
      '0->2 resets selection and shifts nav indices',
      1500,
    );
    await popup.evalJs(`document.getElementById('q')?.focus()`);
    assert((await popup.evalJs(`document.querySelector('#site-accts .fill').dataset.itemId`)) === 'two-1', `${browserName}: 0->2 Fill is for the first site login`);
    await popup.evalJs(`document.querySelector('#site-accts .more').click()`);
    await waitFor(popup.evalJs, `/^Two Site$/.test(document.querySelector('h1')?.textContent?.trim() || '')`, '0->2 the arrow opens the first site login');
    await popup.key('Escape', 'Escape');
    await waitForSelector(popup.evalJs, '#q');

    // Early return: no URL
    await selectSecondListRowFromTwoSite();
    await popup.evalJs(`globalThis.__nk2c.emitCompleteWithoutUrl(undefined)`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site')`, 'no-URL plate cleared');
    await assertNoStaleSelectionAndEnterSafe('no-URL');

    // Early return: tabs.query error
    await selectSecondListRowFromTwoSite();
    await popup.evalJs(`globalThis.__nk2c.failNextQuery()`);
    await popup.evalJs(`globalThis.__nk2c.emitCompleteWithoutUrl('https://empty.example/')`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site')`, 'tabs-error plate cleared');
    await assertNoStaleSelectionAndEnterSafe('tabs-error');

    // Early return: active tab removed (next query returns empty URL/non-website)
    // After tabs.query error cleared activeTabId, simulate activating tab 102 before removing it.
    await selectSecondListRowFromTwoSite(102);
    await popup.evalJs(`globalThis.__nk2c.emitTabRemoved('about:blank', 103)`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site')`, 'tab-removed plate cleared');
    await assertNoStaleSelectionAndEnterSafe('tab-removed');

    // Sync on same page keeps selection and focus intact
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/', 103)`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2`, 'two.example restored');
    await popup.evalJs(`document.getElementById('q')?.focus()`);
    for (let i = 0; i < 3; i++) await popup.key('ArrowDown', 'ArrowDown');
    await waitFor(popup.evalJs, `document.querySelector('#list .row.cur')?.getAttribute('data-nav-i') === '3'`, 'cur=3 before same-page sync');
    await popup.evalJs(`window.__itemIdBeforeSamePageSync = document.querySelector('#list .row.cur')?.getAttribute('data-item-id') ?? null; document.getElementById('q')?.focus(); document.querySelector('[data-act="sync"]')?.click();`);
    await waitFor(
      popup.evalJs,
      `/Up to date/.test(document.body.innerText) && document.querySelectorAll('#site-accts [data-item-id]').length === 2`,
      'same-page sync finished and site logins reloaded',
    );
    const afterSamePageSync = await popup.evalJs(`({
      itemId: document.querySelector('#list .row.cur')?.getAttribute('data-item-id') ?? null,
      navI: document.querySelector('#list .row.cur')?.getAttribute('data-nav-i') ?? null,
      siteCount: document.querySelectorAll('#site-accts [data-item-id]').length,
      focusId: document.activeElement?.id ?? null,
    })`);
    assert(
      afterSamePageSync.itemId === await popup.evalJs(`window.__itemIdBeforeSamePageSync`)
        && afterSamePageSync.navI === '3'
        && afterSamePageSync.siteCount === 2
        && afterSamePageSync.focusId === 'q',
      `${browserName}: same-page sync disturbed selection or focus: ${JSON.stringify(afterSamePageSync)}`,
    );
    console.log(`  [ok] ${browserName}: page-change selection reset & list redraw (2->0, 2->non-site, 0->2, no-URL, tabs error, tab removed, same-page sync)`);

    // Other tab screenshot
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank')`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site')`, 'about:blank');
    await popup.evalJs(`document.getElementById('tab-other').click()`);
    await waitFor(popup.evalJs, `document.getElementById('tab-other')?.getAttribute('aria-selected') === 'true' && (document.getElementById('list')?.textContent || '').includes('Lab SSH Key')`, 'Other tab items');
    await shot(popup, 'tabs-other');

    // XSS check with HTML-like login name (wait for condition, never fixed sleep)
    await popup.evalJs(`globalThis.__nk2c.setTab('https://xss.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 1 && (document.getElementById('site-slot')?.textContent || '').includes('xss.example')`, 'xss.example login rendered');
    const xssRes = await popup.evalJs(`({
      xss: window.__xss ?? null,
      rawText: document.getElementById('site-slot')?.textContent || '',
      innerHtml: (document.getElementById('site-slot')?.innerHTML || '').slice(0, 300),
    })`);
    assert(xssRes.xss === null, `${browserName}: XSS executed! ${JSON.stringify(xssRes)}`);
    assert(xssRes.rawText.includes('<script>'), `${browserName}: escaped script text missing: ${JSON.stringify(xssRes)}`);
    console.log(`  [ok] ${browserName}: HTML-like names escaped, zero XSS`);

    // Capture search input DOM node identity so we prove #q is never rebuilt while typing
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

    // #5: Held results stay visible (no false "Nothing matches") while a newer search is loading,
    // and Enter pressed right after typing opens the NEWEST search's first result.
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'holdSearch', query: 'one site' })`);
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'one site';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitFor(popup.evalJs, `!(document.getElementById('list')?.textContent || '').includes('Nothing matches')`, 'no false Nothing matches while loading');
    const whileLoadingText = await popup.evalJs(`document.getElementById('list')?.textContent || ''`);
    assert(whileLoadingText.includes('Two Site Ops'), `${browserName}: #5 expected held result while loading, got: ${whileLoadingText}`);
    await popup.key('Enter', 'Enter');
    await sleep(80); // Intentional negative absence window: confirm Enter does not open stale result while search is held.
    assert(await popup.evalJs(`Boolean(document.getElementById('q'))`), `${browserName}: #5 Enter opened stale result while new search was loading!`);
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null); globalThis.__nk2c.releaseCoreWaiters();`);
    await waitFor(popup.evalJs, `document.querySelector('.ttl h1')?.textContent?.includes('One Site')`, 'pending Enter opens newest result One Site');
    await popup.key('Escape', 'Escape');
    await waitForSelector(popup.evalJs, '#q');
    console.log(`  [ok] ${browserName}: #5 held results during loading, Enter waits for newest search`);

    // Search Bangla
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'বাংলা';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitFor(popup.evalJs, `(document.getElementById('list')?.textContent || '').includes('বাংলা ব্যাংক')`, 'Bangla search result');

    // Search identity / SSH key so they are never hidden
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'SSH';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitFor(popup.evalJs, `(document.getElementById('list')?.textContent || '').includes('Lab SSH Key')`, 'SSH search result');

    // Nothing found
    await popup.evalJs(`(() => {
      const q = document.getElementById('q');
      q.value = 'zzzz-no-match-999';
      q.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitFor(popup.evalJs, `/Nothing matches/.test(document.querySelector('.empty h2')?.textContent || '')`, 'Nothing matches empty state');
    await shot(popup, 'search-nothing-found');

    // Really stop the background mid-search (or label plainly as dropped message only if unavailable).
    const [, bgStopped] = await Promise.all([
      popup.evalJs(`(() => {
        const q = document.getElementById('q');
        q.value = 'one site';
        q.dispatchEvent(new Event('input', { bubbles: true }));
      })()`),
      inst.stopServiceWorker(),
    ]);
    await waitFor(popup.evalJs, `(document.getElementById('list')?.textContent || '').includes('One Site')`, 'search recovered after background stop', 15000);
    if (bgStopped) {
      console.log(`  [ok] ${browserName}: real background stop mid-search recovered`);
    } else {
      await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'dropOnce' })`);
      await popup.evalJs(`(() => {
        const q = document.getElementById('q');
        q.value = 'two ops';
        q.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await waitFor(popup.evalJs, `(document.getElementById('list')?.textContent || '').includes('Two Site Ops')`, 'search recovered after dropOnce');
      await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null)`);
      await popup.evalJs(`(() => {
        const q = document.getElementById('q');
        q.value = 'one site';
        q.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await waitFor(popup.evalJs, `(document.getElementById('list')?.textContent || '').includes('One Site')`, 'search restored to one site');
      console.log(`  [ok] ${browserName}: dropped message only (real background stop unavailable in ${browserName})`);
    }

    // Sync finishing while user types keeps search text and focus (re-capture #q after returning from item page)
    await popup.evalJs(`window.__origQBeforeSync = document.getElementById('q')`);
    servers.state.extraItem = true;
    await popup.evalJs(`(() => {
      document.getElementById('q').focus();
      document.querySelector('[data-act="sync"]').click();
    })()`);
    await waitFor(popup.evalJs, `(document.querySelector('.foot')?.textContent || '').includes('Up to date')`, 'sync completed while searching');
    const afterSync = await popup.evalJs(`({
      val: document.getElementById('q')?.value || '',
      focusId: document.activeElement?.id || '',
      sameNode: document.getElementById('q') === window.__origQBeforeSync,
    })`);
    assert(afterSync.val === 'one site' && afterSync.focusId === 'q' && afterSync.sameNode, `${browserName}: sync disturbed search: ${JSON.stringify(afterSync)}`);
    servers.state.extraItem = false;
    console.log(`  [ok] ${browserName}: search (multi-word, Bangla, SSH), retry on drop, sync keeps focus`);

    // Failure states: stale, failed (with Try again on BOTH site and search #9), loading
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'stale' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'stale-test'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitFor(popup.evalJs, `/Vault updated/.test(document.getElementById('list')?.textContent || '')`, 'stale search message');
    assert(!/Nothing matches/.test(await popup.evalJs(`document.getElementById('list')?.textContent || ''`)));
    await shot(popup, 'core-stale');

    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'failed' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'fail-test'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitFor(popup.evalJs, `/isn’t working right now/.test(document.getElementById('list')?.textContent || '')`, 'failed search message');
    assert(await popup.evalJs(`Boolean(document.querySelector('#list [data-act="retryCore"]'))`), `${browserName}: #9 search failed state missing Try again button`);
    await shot(popup, 'core-failed');

    // Site failed state also has Try again (#9)
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = ''; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitFor(popup.evalJs, `Boolean(document.querySelector('#site-slot [data-act="retryCore"]'))`, 'site failed Try again button');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null)`);
    await popup.evalJs(`document.querySelector('#site-slot [data-act="retryCore"]').click()`);
    await waitForSelector(popup.evalJs, '#site-accts [data-item-id]');
    console.log(`  [ok] ${browserName}: #9 Try again works on failed site and search states`);

    // #8: Focusing a visible row in the list keeps focus across sync redraw
    await popup.evalJs(`document.getElementById('tab-logins').click()`);
    await waitFor(popup.evalJs, `Boolean(document.querySelector('#list [data-item-id="long-1"] .open'))`, 'long-1 row in Logins');
    await popup.evalJs(`document.querySelector('#list [data-item-id="long-1"] .open').focus()`);
    await popup.evalJs(`document.querySelector('[data-act="sync"]').click()`);
    await waitFor(popup.evalJs, `(document.querySelector('.foot')?.textContent || '').includes('Up to date')`, 'sync completed with row focused');
    const focusedAfterSync = await popup.evalJs(`document.activeElement?.dataset?.x || ''`);
    assert(focusedAfterSync === 'long-1', `${browserName}: #8 focused row lost focus on sync, got: ${focusedAfterSync}`);
    console.log(`  [ok] ${browserName}: #8 focused row keeps focus on sync`);

    // Site loading state screenshot
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'hang' })`);
    await popup.evalJs(`globalThis.__nk2c.setTab('https://two.example/')`);
    await waitForSelector(popup.evalJs, '.site-loading');
    assert(!/No login for this site/.test(await popup.evalJs('document.getElementById("site-slot").textContent')));
    await sleep(300); // Intentional loading-state animation settle and persistence check before screenshot.
    await shot(popup, 'site-loading');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null); globalThis.__nk2c.releaseCoreWaiters();`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 2`, 'two.example restored');

    // Keyboard-only flow: Tab to the arrow -> Enter opens item page -> #7 Sync stays on item page -> Escape returns
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 1 && (document.getElementById('site-slot')?.textContent || '').includes('one.example')`, 'one.example ready for keyboard flow');
    await popup.evalJs(`document.getElementById('q').focus()`);
    for (let i = 0; i < 5 && !(await popup.evalJs(`document.activeElement.matches('#site-accts .more')`)); i++) await popup.key('Tab', 'Tab');
    await popup.key('Enter', 'Enter', '\r');
    await waitForSelector(popup.evalJs, '.ttl h1');
    const itemTitle = await popup.evalJs(`document.querySelector('.ttl h1')?.textContent || ''`);
    assert(itemTitle.includes('One Site'), `${browserName}: expected One Site item page, got ${itemTitle}`);
    // #7: Sync from item page must stay on item page
    await popup.evalJs(`document.querySelector('[data-act="sync"]').click()`);
    await waitFor(popup.evalJs, `(document.querySelector('.foot')?.textContent || '').includes('Up to date')`, 'sync completed on item page');
    assert(await popup.evalJs(`Boolean(document.querySelector('.ttl h1'))`), `${browserName}: #7 sync on item page bounced back to home!`);
    console.log(`  [ok] ${browserName}: #7 sync stays on item page`);
    await shot(popup, 'item-page');
    await popup.key('Escape', 'Escape');
    await waitForSelector(popup.evalJs, '#q');

    // Tab arrow navigation + `/` focuses search
    await popup.evalJs(`document.getElementById('tab-logins').focus()`);
    await popup.key('ArrowRight', 'ArrowRight');
    await waitFor(popup.evalJs, `document.getElementById('tab-fav')?.getAttribute('aria-selected') === 'true'`, 'ArrowRight moves to Favourites');
    await popup.key('/', 'Slash');
    await waitFor(popup.evalJs, `document.activeElement?.id === 'q'`, '/ focuses #q');
    await popup.evalJs(`document.getElementById('tab-logins').click()`);

    // Escape clears search and keeps focus on #q
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'one'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#list mark');
    await popup.key('Escape', 'Escape');
    await waitFor(popup.evalJs, `document.getElementById('q')?.value === '' && document.activeElement?.id === 'q'`, 'Escape clears search and keeps focus');

    // Lock while searching clears everything from DOM (#6)
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'one'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#list mark');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'locked' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'two'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitForSelector(popup.evalJs, '#uf');
    assert((await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0);
    assert(!(await popup.evalJs(`document.body.innerText.includes('One Site')`)));
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null)`);

    // Refused lock keeps error visible, restores site plate, and rows still open.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`globalThis.__nk2c.setTab('https://one.example/login')`);
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 1`, 'one.example ready before refused lock');
    await popup.evalJs(`globalThis.__nk2c.setLockFailOnce(true)`);
    await popup.evalJs(`document.querySelector('[data-act="lock"]').click()`);
    await waitFor(popup.evalJs, `/Could not lock/.test(document.body.innerText)`, 'refused lock error shown');
    await waitFor(popup.evalJs, `document.querySelectorAll('#site-accts [data-item-id]').length === 1`, 'site plate restored after refused lock');
    await popup.evalJs(`document.querySelector('#list [data-item-id="long-1"] .open').click()`);
    await waitFor(popup.evalJs, `(document.querySelector('.ttl h1')?.textContent || '').includes('Digital Portal')`, 'list row opens after refused lock');
    await popup.key('Escape', 'Escape');
    await waitForSelector(popup.evalJs, '#q');
    console.log(`  [ok] ${browserName}: refused lock keeps error, restores site plate, and rows open`);

    // Tab resets to Logins after lock + unlock in the same popup instance.
    await popup.evalJs(`document.getElementById('tab-fav').click()`);
    await waitFor(popup.evalJs, `document.getElementById('tab-fav')?.getAttribute('aria-selected') === 'true'`, 'Favourites tab selected before lock');
    await popup.evalJs(`document.querySelector('[data-act="lock"]').click()`);
    await waitForSelector(popup.evalJs, '#uf');
    await popup.evalJs(`(() => {
      const mp = document.getElementById('mp');
      mp.value = 'Popup-2c-Password!';
      document.getElementById('uf').requestSubmit();
    })()`);
    await waitForSelector(popup.evalJs, '#tab-logins');
    assert(
      (await popup.evalJs(`document.getElementById('tab-logins')?.getAttribute('aria-selected')`)) === 'true',
      `${browserName}: expected Logins tab after in-place lock+unlock`,
    );
    console.log(`  [ok] ${browserName}: ui.tab resets to Logins on lock`);

    // 1b: Two open copies of the popup: manual lock in copy 1 locks copy 2 automatically via stateChanged.
    const popup2 = await inst.openSecondPopupAsTab();
    await waitForSelector(popup2.evalJs, '#list .row');
    await popup.evalJs(`document.querySelector('[data-act="lock"]').click()`);
    await waitForSelector(popup.evalJs, '#uf');
    await waitForSelector(popup2.evalJs, '#uf');
    assert((await popup2.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0, `${browserName}: 1b second popup still had items after lock`);
    assert(!(await popup2.evalJs(`document.body.innerText.includes('Digital Portal')`)), `${browserName}: 1b second popup kept vault text after lock`);
    await popup2.close();
    console.log(`  [ok] ${browserName}: 1b manual lock announces stateChanged to second open popup`);

    // 2a: Real auto-lock while item page is open (real alarm only, no getState or Sync click).
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#list [data-item-id="long-1"] .open');
    await popup.evalJs(`document.querySelector('#list [data-item-id="long-1"] .open').click()`);
    await waitForSelector(popup.evalJs, '.ttl h1');
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 1000 });
      await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
    })()`);
    await waitForSelector(popup.evalJs, '#uf');
    assert(!(await popup.evalJs(`document.body.innerText.includes('Digital Portal')`)), `${browserName}: vault text stayed on screen after real auto-lock on item page!`);
    console.log(`  [ok] ${browserName}: 2a real auto-lock alarm on item page clears vault data`);

    // 2a: Real auto-lock while a search is loading (real alarm only, no manual lock or .catch fallback).
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride({ mode: 'holdSearch', query: 'loading-lock' })`);
    await popup.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'loading-lock'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await waitFor(popup.evalJs, `/Searching/.test(document.getElementById('list')?.textContent || '')`, 'search loading before real auto-lock');
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 1000 });
      await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
    })()`);
    await waitForSelector(popup.evalJs, '#uf');
    await popup.evalJs(`globalThis.__nk2c.setCoreOverride(null); globalThis.__nk2c.releaseCoreWaiters();`);
    assert((await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0);
    assert(!(await popup.evalJs(`document.body.innerText.includes('loading-lock')`)));
    console.log(`  [ok] ${browserName}: 2a real auto-lock alarm during loading search clears vault data`);

    // Lock-gap 1a: Lock announced while popup is ui.busy (unlock reply held in flight).
    await popup.evalJs(`globalThis.__nk2c.holdNextUnlockReply()`);
    await popup.evalJs(`(() => {
      const mp = document.getElementById('mp');
      mp.value = 'Popup-2c-Password!';
      document.getElementById('uf').requestSubmit();
    })()`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldUnlockCount() === 1`, 'unlock reply held while busy');
    // Background locks while popup is still busy, firing stateChanged.
    await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'lock' })`);
    await sleep(80); // Intentional event-delivery window so stateChanged arrives while ui.busy is still true.
    // Release the stale unlocked reply: popup must re-read state once busy ends and land on #uf.
    await popup.evalJs(`globalThis.__nk2c.releaseUnlockReplies()`);
    await waitForSelector(popup.evalJs, '#uf');
    await sleep(120); // Intentional negative absence window: confirm items do not reappear after landing on #uf.
    assert(await popup.evalJs(`Boolean(document.getElementById('uf')) && document.querySelectorAll('[data-item-id]').length === 0`), `${browserName}: lock announced while busy left items on screen`);
    console.log(`  [ok] ${browserName}: lock announced while busy re-reads state and clears items`);

    // Lock-gap 1b: getState fails once after a lock -> retries once -> locks cleanly.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`globalThis.__nk2c.setGetStateFailCount(1)`);
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 1000 });
      await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
    })()`);
    await waitForSelector(popup.evalJs, '#uf');
    assert((await popup.evalJs(`document.querySelectorAll('[data-item-id]').length`)) === 0);
    console.log(`  [ok] ${browserName}: getState failing once after lock retries and locks`);

    // Lock-gap 1c: getState fails twice after a lock -> clears items, shows safe Try again screen without claiming locked.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`globalThis.__nk2c.setGetStateFailCount(2)`);
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 1000 });
      await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
    })()`);
    await waitForSelector(popup.evalJs, '[data-act="retryInit"]');
    const safeCheck = await popup.evalJs(`({
      items: document.querySelectorAll('[data-item-id]').length,
      hasUf: Boolean(document.getElementById('uf')),
      text: document.body.innerText,
    })`);
    assert(
      safeCheck.items === 0 && !safeCheck.hasUf && !/\bLocked\b/i.test(safeCheck.text),
      `${browserName}: double getState failure must clear items and avoid claiming locked: ${JSON.stringify(safeCheck)}`,
    );
    // Clicking Try again recovers to the real locked screen.
    await popup.evalJs(`document.querySelector('[data-act="retryInit"]').click()`);
    await waitForSelector(popup.evalJs, '#uf');
    console.log(`  [ok] ${browserName}: getState failing twice clears items, shows safe Try again screen, recovers on retry`);

    // Lock-gap 2: Old "unlocked" sync reply arriving after a lock must NOT bring items back.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`globalThis.__nk2c.holdNextSyncReply()`);
    await popup.evalJs(`document.querySelector('[data-act="sync"]').click()`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldSyncCount() === 1`, 'sync reply held');
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.storage.session.set({ lockAt: Date.now() - 1000 });
      await api.alarms.create('notchkey-autolock', { when: Date.now() + 50 });
    })()`);
    await waitForSelector(popup.evalJs, '#uf');
    await popup.evalJs(`globalThis.__nk2c.releaseSyncReplies()`);
    await sleep(150); // Intentional negative absence window: confirm stale unlocked sync reply does not resurrect items.
    assert(
      await popup.evalJs(`Boolean(document.getElementById('uf')) && document.querySelectorAll('[data-item-id]').length === 0 && !document.body.innerText.includes('Digital Portal')`),
      `${browserName}: stale unlocked sync reply resurrected items after lock!`,
    );
    console.log(`  [ok] ${browserName}: stale unlocked sync reply after lock ignored (items never return)`);

    // Fault 3b: Double getState failure on locked screen must NOT overwrite half-typed password with unreadable screen.
    await popup.evalJs(`(() => {
      const mp = document.getElementById('mp');
      mp.value = 'half-typed-pw';
    })()`);
    await popup.evalJs(`globalThis.__nk2c.setGetStateFailCount(2)`);
    await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'lock' })`);
    await waitFor(
      popup.evalJs,
      `globalThis.__nk2c.getLog().includes('send:getState:failLeft=0')`,
      'both simulated getState failures consumed',
    );
    await sleep(100); // Intentional negative absence window: confirm locked screen and password survive after both failures reject.
    const lockedPreserved = await popup.evalJs(`({
      hasUf: Boolean(document.getElementById('uf')),
      hasRetry: Boolean(document.querySelector('[data-act="retryInit"]')),
      mpVal: document.getElementById('mp')?.value ?? '',
    })`);
    assert(
      lockedPreserved.hasUf && !lockedPreserved.hasRetry && lockedPreserved.mpVal === 'half-typed-pw',
      `${browserName}: 3b double getState failure overwrote locked screen / password: ${JSON.stringify(lockedPreserved)}`,
    );
    console.log(`  [ok] ${browserName}: 3b double getState failure on locked screen keeps half-typed password`);

    // Fault 3a: Stale "unlocked" getState inside handleStateChanged arriving after a lock must be dropped and re-read.
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'unlock', masterPassword: 'Popup-2c-Password!', stayDuration: '12h' });
    })()`);
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#q');
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      const unlockedSnap = await api.runtime.sendMessage({ type: 'getState' });
      globalThis.__nk2c.holdNextGetStateReply(unlockedSnap);
      await api.runtime.sendMessage({ type: 'lock' });
    })()`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldGetStateCount() === 1`, 'handleStateChanged getState held');
    // Move popup to locked via UI (bumping visit) while handleStateChanged still awaits the stale unlocked reply.
    await popup.evalJs(`document.querySelector('[data-act="lock"]').click()`);
    await waitForSelector(popup.evalJs, '#uf');
    await popup.evalJs(`globalThis.__nk2c.releaseGetStateReplies()`);
    await sleep(150); // Intentional negative absence window: confirm stale unlocked getState reply does not resurrect items.
    assert(
      await popup.evalJs(`Boolean(document.getElementById('uf')) && document.querySelectorAll('[data-item-id]').length === 0 && !document.body.innerText.includes('Digital Portal')`),
      `${browserName}: fault 3a — stale unlocked getState in handleStateChanged resurrected items after lock!`,
    );
    console.log(`  [ok] ${browserName}: fault 3a stale unlocked getState in handleStateChanged dropped and re-read`);

    // Fault 2: Abandoned busy request must NOT clear ui.busy of a newer request.
    await popup.evalJs(`globalThis.__nk2c.holdNextUnlockReply()`);
    await popup.evalJs(`(() => {
      const mp = document.getElementById('mp');
      mp.value = 'Wrong-Password-1!';
      document.getElementById('uf').requestSubmit();
    })()`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldUnlockCount() === 1`, 'abandoned unlock held');
    // Back out to setup while unlock #1 is still in flight, then start connect #2.
    await popup.evalJs(`document.querySelector('[data-act="switchAccount"]').click()`);
    await waitForSelector(popup.evalJs, '[data-act="out"]');
    await popup.evalJs(`document.querySelector('[data-act="out"]').click()`);
    await waitForSelector(popup.evalJs, '#sf');
    await popup.evalJs(`globalThis.__nk2c.holdNextConnectReply()`);
    await popup.evalJs(`(() => {
      document.getElementById('srv').value = ${JSON.stringify(servers.vwUrl)};
      document.getElementById('em').value = 'popup2c@example.test';
      document.getElementById('mp').value = 'Popup-2c-Password!';
      document.getElementById('sf').requestSubmit();
    })()`);
    await waitFor(popup.evalJs, `globalThis.__nk2c.heldConnectCount() === 1`, 'new connect held while busy');
    assert(await popup.evalJs(`Boolean(document.querySelector('#sf button[type="submit"]')?.disabled)`), `${browserName}: connect submit should be disabled while busy`);
    // Now release abandoned unlock #1: connect #2's submit button MUST stay disabled (busy)!
    await popup.evalJs(`globalThis.__nk2c.releaseUnlockReplies()`);
    await sleep(100); // Intentional negative absence window: confirm abandoned unlock does not clear newer connect ui.busy.
    assert(
      await popup.evalJs(`Boolean(document.querySelector('#sf button[type="submit"]')?.disabled)`),
      `${browserName}: fault 2 — abandoned unlock cleared ui.busy while newer connect was still running!`,
    );
    await popup.evalJs(`globalThis.__nk2c.releaseConnectReplies()`);
    await waitForSelector(popup.evalJs, '#q');
    console.log(`  [ok] ${browserName}: fault 2 abandoned request does not clear newer request ui.busy`);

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
    await waitFor(popup.evalJs, `/No favourites yet/.test(document.getElementById('list')?.textContent || '')`, 'empty favourites');
    await shot(popup, 'favourites-empty');

    // 40+ logins list with letter headings (#, A..Z, Ł under L, É under E)
    await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? globalThis.chrome;
      await api.runtime.sendMessage({ type: 'signOut' });
    })()`);
    await connectViaRuntime(popup.evalJs, servers.vwUrl, 'list40@example.test', 'List40-Password!');
    await popup.close();
    popup = await inst.openPopupAsTab();
    await waitForSelector(popup.evalJs, '#list .letter');
    await popup.evalJs(`globalThis.__nk2c.setTab('about:blank')`);
    await waitFor(popup.evalJs, `!document.querySelector('#site-slot .site') && document.querySelectorAll('#list .letter').length > 0`, '40+ list headings visible');
    await shot(popup, 'list-40-headings');

    assert(popup.consoleErrors.length === 0, `${browserName}: console errors: ${popup.consoleErrors.join('; ')}`);
    console.log(`  [ok] ${browserName}: favourites empty, 40+ list headings, zero console errors`);
  } finally {
    await inst?.stop().catch(() => {});
    try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

// --- Timing benchmarks at 1,000 and 10,000 items ---
async function runPopupPerf(browserName, servers) {
  console.log(`\nRunning ${browserName} popup UI timing (1,000 & 10,000 items)...`);
  const srcDir = browserName === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extCopy = makeTempExtCopy(srcDir, browserName, { stubTabs: true, perfProbe: true });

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
      // Reset background probe counters so only the cold reopen is measured.
      await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: '__perfReset' })`);
      await popup.close();

      // Reopen cold popup and measure open + first site match
      const tOpen0 = Date.now();
      popup = await inst.openPopupAsTab();
      await waitForSelector(popup.evalJs, '#q');
      const openMs = Date.now() - tOpen0;
      await waitFor(
        popup.evalJs,
        `(globalThis.__nk2cPerf?.getStates?.length || 0) > 0 && globalThis.__nk2cPerf.getStates[0].microEntriesMs !== null`,
        'open perf micro-timings',
        2000,
      ).catch(() => {});
      const openProbe = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const bg = await api.runtime.sendMessage({ type: '__perfRead' });
        return { popup: globalThis.__nk2cPerf, bg: bg?.stats ?? null };
      })()`);

      const tFirst0 = Date.now();
      await popup.evalJs(`globalThis.__nk2c.setTab(${JSON.stringify(targetUrl)})`);
      await waitForSelector(popup.evalJs, '#site-accts [data-item-id]', 30000);
      const firstResultMs = Date.now() - tFirst0;
      const firstProbe = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const bg = await api.runtime.sendMessage({ type: '__perfRead' });
        return { popup: globalThis.__nk2cPerf?.queryCores ?? [], bg: bg?.stats ?? null };
      })()`);
      console.log(
        `  [perf-2c-breakdown] ${browserName} | ${label} | open=${openMs}ms | openProbe=${JSON.stringify(openProbe)}`,
      );
      console.log(
        `  [perf-2c-breakdown] ${browserName} | ${label} | first_result=${firstResultMs}ms | firstProbe=${JSON.stringify(firstProbe)}`,
      );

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
        await waitFor(
          popup.evalJs,
          `!(document.getElementById('list')?.textContent || '').includes(${JSON.stringify(expectedName)})`,
          'search cleared before next perf sample',
        );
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
      try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    }
  }
  try { fs.rmSync(extCopy, { recursive: true, force: true }); } catch {}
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
  servers.otherSiteServer.close();
}
