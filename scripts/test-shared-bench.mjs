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
const browserIdx = args.indexOf('--browser');
const TARGET_BROWSER = browserIdx >= 0 ? args[browserIdx + 1] : 'chrome';
const SHARED_COUNT = 1000;
const EMAIL = 'bench@example.test';
const PASSWORD = 'bench-master-password-42';
const KDF = { kdf: 0, kdfIterations: 600000 };
const SAMPLE_SECRET = 'shared-bench-pw-777-secret';

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'test-shared-bench-crypto.mjs');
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

  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const wrappedPrivateKey = await c.encryptV1(pkcs8, rawUserKey);

  const orgKeyA = c.randomBytes(64);
  const orgKeyB = c.randomBytes(64);
  const wrapOrg = async (k) => {
    const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pair.publicKey, c.toArrayBuffer(k));
    return `4.${c.bytesToBase64(new Uint8Array(ct))}`;
  };

  const organizations = [
    { id: 'org-a', name: 'Org Alpha', status: 2, enabled: true, key: await wrapOrg(orgKeyA) },
    { id: 'org-b', name: 'Org Beta', status: 2, enabled: true, key: await wrapOrg(orgKeyB) },
  ];

  // Reuse one itemKey per org? No, give each item its own wrapped key to match real Vaultwarden.
  const ciphers = new Array(SHARED_COUNT);
  for (let i = 0; i < SHARED_COUNT; i++) {
    const inA = i % 2 === 0;
    const orgId = inA ? 'org-a' : 'org-b';
    const orgKey = inA ? orgKeyA : orgKeyB;
    const itemKey = c.randomBytes(64);
    const uri = `https://shared-${i}.example.test/login`;
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.toArrayBuffer(c.utf8ToBytes(uri))));
    const pw = i === 777 ? SAMPLE_SECRET : `pw-${i}`;
    ciphers[i] = {
      id: `shared-${i}`,
      type: 1,
      organizationId: orgId,
      reprompt: 0,
      viewPassword: true,
      key: await c.encryptV1(itemKey, orgKey),
      name: await enc(`Shared Login ${i}`, itemKey),
      login: {
        username: await enc(`user-${i}@team.test`, itemKey),
        password: await enc(pw, itemKey),
        uris: [
          {
            uri: await enc(uri, itemKey),
            uriChecksum: await enc(c.bytesToBase64(digest), itemKey),
            match: 1,
          },
        ],
      },
    };
  }

  return {
    wrappedUserKey,
    syncPayload: JSON.stringify({
      profile: { privateKey: wrappedPrivateKey, organizations },
      ciphers,
    }),
  };
}

function startMockServer(fixture) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      res.setHeader('content-type', 'application/json');
      if (url === '/api/accounts/prelogin' || url === '/identity/accounts/prelogin') {
        res.end(JSON.stringify(KDF));
        return;
      }
      if (url === '/identity/connect/token') {
        res.end(
          JSON.stringify({
            access_token: 'bench-access-token',
            refresh_token: 'bench-refresh-token',
            Key: fixture.wrappedUserKey,
          }),
        );
        return;
      }
      if (url === '/api/sync') {
        res.end(fixture.syncPayload);
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function runBenchmarkInPage(evalJs, serverUrl, consoleLogs) {
  const result = await evalJs(`(async () => {
    const send = (msg) => new Promise((res, rej) => {
      const api = globalThis.browser?.runtime ?? globalThis.chrome?.runtime;
      api.sendMessage(msg, (r) => {
        const err = (globalThis.browser?.runtime ?? globalThis.chrome?.runtime)?.lastError;
        if (err) rej(new Error(err.message));
        else res(r);
      });
    });
    const t0 = performance.now();
    const conn = await send({
      type: 'connect',
      serverUrl: ${JSON.stringify(serverUrl)},
      email: ${JSON.stringify(EMAIL)},
      masterPassword: ${JSON.stringify(PASSWORD)},
      stayDuration: '4h',
    });
    if (!conn?.ok) throw new Error('connect failed: ' + JSON.stringify(conn));
    const tSyncStart = performance.now();
    const synced = await send({ type: 'sync' });
    const syncMs = Math.round(performance.now() - tSyncStart);
    if (!synced?.ok) throw new Error('sync failed: ' + JSON.stringify(synced));

    const itemCount = synced.state.items.length;
    const sharedOpen = synced.state.items.filter((i) => i.shared && !i.error).length;

    const tSearch = performance.now();
    const searchRes = await send({ type: 'queryCore', query: 'shared-777', pageUrl: null });
    const searchMs = Math.round(performance.now() - tSearch);

    const tMatch = performance.now();
    const matchRes = await send({ type: 'queryCore', query: '', pageUrl: 'https://shared-420.example.test/login', pageOnly: true });
    const siteMatchMs = Math.round(performance.now() - tMatch);

    const tDetail = performance.now();
    const detailRes = await send({ type: 'getItemDetail', itemId: 'shared-777' });
    const detailMs = Math.round(performance.now() - tDetail);

    const tCopy = performance.now();
    const copyRes = await send({ type: 'copyItemValue', itemId: 'shared-777', target: { kind: 'password' } });
    const copyMs = Math.round(performance.now() - tCopy);

    const locked = await send({ type: 'lock' });
    const afterLockDetail = await send({ type: 'getItemDetail', itemId: 'shared-777' });

    const st = globalThis.browser?.storage ?? globalThis.chrome?.storage;
    const localDump = JSON.stringify(await st.local.get(null));
    const sessionDump = JSON.stringify(await st.session.get(null));

    return {
      totalMs: Math.round(performance.now() - t0),
      syncMs,
      searchMs,
      siteMatchMs,
      detailMs,
      copyMs,
      itemCount,
      sharedOpen,
      searchTopId: searchRes?.matches?.[0]?.id ?? null,
      matchTopId: matchRes?.matches?.[0]?.id ?? null,
      detailOrg: detailRes?.ok ? detailRes.detail.organisation : null,
      copyMatched: copyRes?.ok && copyRes.value === ${JSON.stringify(SAMPLE_SECRET)},
      lockedOk: Boolean(locked?.ok),
      afterLockReason: afterLockDetail?.ok ? 'OPEN' : afterLockDetail?.reason,
      leakInLocal: localDump.includes(${JSON.stringify(SAMPLE_SECRET)}) || localDump.includes('Shared Login 777'),
      leakInSession: sessionDump.includes(${JSON.stringify(SAMPLE_SECRET)}) || sessionDump.includes('Shared Login 777'),
    };
  })()`);

  assert(result.itemCount === SHARED_COUNT, `Expected ${SHARED_COUNT} items, got ${result.itemCount}`);
  assert(result.sharedOpen === SHARED_COUNT, `Expected ${SHARED_COUNT} open shared items, got ${result.sharedOpen}`);
  assert(result.searchTopId === 'shared-777', `Search top id mismatch: ${result.searchTopId}`);
  assert(result.matchTopId === 'shared-420', `Site match top id mismatch: ${result.matchTopId}`);
  assert(result.detailOrg === 'Org Beta', `Detail org mismatch: ${result.detailOrg}`);
  assert(result.copyMatched === true, 'Copied password did not match');
  assert(result.lockedOk === true, 'Lock failed');
  assert(result.afterLockReason === 'locked', `Expected locked after lock, got ${result.afterLockReason}`);
  assert(!result.leakInLocal, 'Secret/name leaked into storage.local after lock');
  assert(!result.leakInSession, 'Secret/name leaked into storage.session after lock');
  const joinedLogs = consoleLogs.join('\n');
  assert(!joinedLogs.includes(SAMPLE_SECRET), 'Secret leaked into console logs');
  assert(!joinedLogs.includes('Shared Login 777'), 'Item name leaked into console logs');
  return result;
}

function makeBenchExtCopy(srcDir) {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-shared-ext-'));
  fs.cpSync(srcDir, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  return copyDir;
}

async function runChrome(serverUrl) {
  const extDir = makeBenchExtCopy(DIST_CHROME);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-shared-chrome-'));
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
  try {
    await cdp.open();
    const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
    for (let i = 0; i < 80; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      if (targetInfos.some((t) => t.type === 'service_worker' && t.url.includes(extId))) break;
      await sleep(100);
    }
    const { targetId } = await cdp.send('Target.createTarget', { url: `chrome-extension://${extId}/popup.html` });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const consoleLogs = [];
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    cdp.ws.addEventListener('message', (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.sessionId === sessionId && m.method === 'Runtime.consoleAPICalled') {
          consoleLogs.push((m.params?.args || []).map((a) => String(a.value ?? a.description ?? '')).join(' '));
        }
      } catch {}
    });
    await sleep(400);
    const evalJs = async (expression) => {
      const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ': ' + (r.result?.description ?? ''));
      return r.result?.value;
    };
    return await runBenchmarkInPage(evalJs, serverUrl, consoleLogs);
  } finally {
    try { cdp.close(); } catch {}
    try { proc.kill('SIGTERM'); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
  }
}

async function runFirefox(serverUrl) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  const extDir = makeBenchExtCopy(DIST_FIREFOX);
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-shared-ff-'));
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
  try {
    await bidi.open();
    await bidi.send('session.new', { capabilities: {} });
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
    const { context: ctx } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.navigate', {
      context: ctx,
      url: `moz-extension://${EXT_UUID}/popup.html`,
      wait: 'complete',
    });
    await sleep(400);
    const consoleLogs = [];
    const evalJs = async (expression) => {
      const r = await bidi.send('script.evaluate', {
        expression,
        target: { context: ctx },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') throw new Error(r.exceptionDetails?.text || 'Firefox eval error');
      return unwrapBiDiValue(r.result);
    };
    return await runBenchmarkInPage(evalJs, serverUrl, consoleLogs);
  } finally {
    try { bidi.close(); } catch {}
    try { proc.kill('SIGTERM'); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
  }
}

async function main() {
  const c = await loadCryptoHelper();
  const fixture = await makeFixture(c);
  const { server, url } = await startMockServer(fixture);
  try {
    const browsers = TARGET_BROWSER === 'all' ? ['chrome', 'firefox'] : [TARGET_BROWSER];
    for (const b of browsers) {
      const res = b === 'chrome' ? await runChrome(url) : await runFirefox(url);
      console.log(`SHARED_BENCH ${b}: ${JSON.stringify(res)}`);
    }
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
