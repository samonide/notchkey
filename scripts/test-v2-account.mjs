// Real accounts, made by official web vaults on a real Vaultwarden 1.38.0, in notchkey in a real browser.
// Then the same server seems to downgrade the V2 account, through a small proxy that changes its answers.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { CDP, CHROME_BIN, sleep } from './test-browsers.mjs';
import {
  assert,
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  makeTestExtCopy,
  shotBothThemes,
  TARGET_BROWSER,
  waitFor,
} from './test-popup-2d2.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
// Must be the server's DOMAIN
const WEB_VAULT = 'https://localhost:8443';
// Unpacked web vault 2026.10.1, the last version that still makes V1 accounts
const OLD_WEB_VAULT = process.env.OLD_WEB_VAULT;
const EMAIL = `web-vault-${Date.now()}@example.test`;
const OLD_EMAIL = `old-${EMAIL}`;
const PASSWORD = `${crypto.randomBytes(16).toString('base64url')}Aa1!`;
const ITEM = 'Made-up V2 login';
const ok = (text) => console.log(`  [ok] ${TARGET_BROWSER}: ${text}`);

async function bundle(contents, format) {
  const out = await esbuild.build({
    stdin: { contents, resolveDir: ROOT, loader: 'ts' },
    bundle: true,
    write: false,
    format,
    globalName: format === 'iife' ? 'nk' : undefined,
    platform: format === 'iife' ? 'browser' : 'node',
    target: 'es2022',
    packages: format === 'iife' ? undefined : 'external',
  });
  return out.outputFiles[0].text;
}

async function loadApp() {
  const file = path.join(ROOT, 'out', 'test-v2-account.mjs');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const modules = ['crypto/bytes', 'crypto/kdf', 'crypto/enc-v1', 'crypto/cose', 'crypto/vault', 'api/client'];
  const lines = modules.map((m) => `export * from './src/${m}.ts';`);
  fs.writeFileSync(file, await bundle([...lines, `export * from './tests/v2-account-keys.ts';`].join('\n'), 'esm'));
  return import(file);
}

/** The web vault only makes accounts over HTTPS: a throwaway certificate, and a browser that accepts it. */
async function startHttps(forward) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-tls-'));
  const [key, cert] = ['key', 'cert'].map((name) => path.join(dir, name));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.wasm': 'application/wasm' };
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
    const { pathname } = new URL(req.url, WEB_VAULT);
    const file = server.pages && path.join(server.pages, pathname === '/' ? 'index.html' : path.normalize(pathname));
    if (!file || !fs.statSync(file, { throwIfNoEntry: false })?.isFile()) return forward(req, res);
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] ?? 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
  });
  fs.rmSync(dir, { recursive: true, force: true });
  const { port } = new URL(WEB_VAULT);
  await new Promise((r) => server.listen(Number(port), '127.0.0.1', r));
  return server;
}

/** Fills in the register form of the official web vault, which Vaultwarden ships. */
async function registerInWebVault(email) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-web-vault-'));
  const proc = spawn(
    CHROME_BIN,
    ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
      '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--window-size=1280,900', 'about:blank'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  proc.stderr.on('data', (d) => (stderr += d));
  let cdp;
  let evalJs;
  try {
    const wsUrl = () => stderr.match(/DevTools listening on (ws:\/\/\S+)/)?.[1];
    await waitFor(wsUrl, 'Chrome for the web vault', 45000);
    cdp = new CDP(wsUrl());
    await cdp.open();
    const { targetId } = await cdp.send('Target.createTarget', { url: `${WEB_VAULT}/#/register` });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    evalJs = async (expression) => {
      const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(`web vault: ${r.exceptionDetails.text}`);
      return r.result?.value;
    };
    const type = async (selector, index, text) => {
      await evalJs(`(() => {
        const el = document.querySelectorAll(${JSON.stringify(selector)})[${index}];
        el.focus();
        el.select();
      })()`);
      await cdp.send('Input.insertText', { text }, sessionId);
    };
    const press = (words) =>
      evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => ${words}.test(x.textContent.trim()) && x.offsetParent);
        b?.click();
        return Boolean(b);
      })()`);
    await waitFor(() => evalJs(`Boolean(document.querySelector('input[type=email]'))`), 'web vault register page', 45000);
    // The page draws itself again while it starts, which drops what was typed. So it can take more than one go.
    const atPasswords = () => evalJs(`document.querySelectorAll('input[type=password]').length >= 2`);
    await waitFor(async () => {
      if (await atPasswords()) return true;
      await type('input[type=email]', 0, email);
      await sleep(300);
      await press('/^continue$/i');
      await sleep(3000);
      return atPasswords();
    }, 'web vault password step', 45000);
    await type('input[type=password]', 0, PASSWORD);
    await type('input[type=password]', 1, PASSWORD);
    await sleep(300);
    assert(await press('/^create account$/i'), 'no Create account button in the web vault');
    await waitFor(
      async () => (await fetch(`${VW_URL}/admin/users/by-mail/${encodeURIComponent(email)}`)).ok,
      'the web vault made the account',
      45000,
    );
  } catch (err) {
    const seen = await evalJs?.(`location.href + ' | ' + document.body.innerText.slice(0, 600) + ' | ' +
      [...document.querySelectorAll('input, button')].map((x) => x.tagName + ':' + (x.type || '') + ':' + x.id + ':' + x.disabled).join(' ')`).catch(() => '');
    throw new Error(`${err.message}\nThe web vault showed: ${seen}`);
  } finally {
    cdp?.close();
    proc.kill('SIGKILL');
    try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  }
}

async function addLogin(app, email, version) {
  const kdf = await app.fetchPrelogin(VW_URL, email);
  const masterKey = await app.deriveMasterKey(PASSWORD, email, kdf);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: await app.hashMasterPassword(masterKey, PASSWORD),
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, await app.stretchMasterKey(masterKey));
  assert(userKey.version === version, `the web vault did not make a V${version} account`);
  const enc = async (text) =>
    version === 1
      ? app.encryptV1(app.utf8ToBytes(text), userKey.rawKey)
      : `7.${app.bytesToBase64(await app.encryptV2Text(text, userKey.rawKey))}`;
  const res = await fetch(`${VW_URL}/api/ciphers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${tok.accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 1, name: await enc(ITEM), login: { username: await enc('alice'), password: await enc('made up'), uris: [] } }),
  });
  assert(res.ok, `adding a login failed: ${res.status}`);
  const { profile } = await app.fetchSync(VW_URL, tok.accessToken);
  // The server sends the private key twice. notchkey refuses an answer with two different ones.
  for (const [where, inside, outside] of [
    ['sign-in', tok.accountKeys, tok.privateKey],
    ['sync', profile.accountKeys, profile.privateKey],
  ]) {
    const key = inside?.publicKeyEncryptionKeyPair?.wrappedPrivateKey;
    console.log(`PRIVATE_KEYS V${version} ${where}: inside ${typeof key} ${String(key).slice(0, 2)}, outside ${typeof outside} ${String(outside).slice(0, 2)}, equal ${key === outside}`);
    assert(typeof key === 'string' && key === outside && key.startsWith(version === 1 ? '2.' : '7.'), `V${version} ${where}: two private keys`);
  }
  // A save checks the account through this smaller answer, so it must carry the same keys and signatures
  const own = await (await fetch(`${VW_URL}/api/accounts/profile`, { headers: { Authorization: `Bearer ${tok.accessToken}` } })).json();
  for (const name of ['id', 'key', 'privateKey', 'accountKeys']) {
    assert(own[name] && JSON.stringify(own[name]) === JSON.stringify(profile[name]), `V${version}: ${name} differs between profile and sync`);
  }
  console.log(`PROFILE V${version}: same key, private key and account keys as in the sync`);
  const size = app.base64ToBytes(tok.wrappedUserKey.split('|')[1]).length;
  console.log(`WRAPPED_USER_KEY V${version}: ${size} bytes`);
  return { accountKeys: profile.accountKeys, userKey: userKey.rawKey };
}

/** Passes everything on to the real server and changes the account keys in its answers. */
async function startProxy(app) {
  const state = { mode: 'good', userKey: null };
  const signed = (k, userKey) =>
    app.signedAccountKeys({
      seed: 9,
      userKey,
      wrappedPrivateKey: k.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      publicKey: app.base64ToBytes(k.publicKeyEncryptionKeyPair.publicKey),
    });
  const change = {
    v1: (k) => ({
      ...k,
      publicKeyEncryptionKeyPair: { ...k.publicKeyEncryptionKeyPair, wrappedPrivateKey: '2.AAAA|AAAA|AAAA', signedPublicKey: null },
      signatureKeyPair: null,
      securityState: null,
    }),
    // Made with the user key, as after a real key change
    'another key': (k) => signed(k, state.userKey),
    // Another user key, as after replacing it elsewhere
    'another user key': (k) => signed(k, app.makeV2UserKey()),
    // Both signatures are valid, but the server doesn't have the user key
    'made by the server': (k) => signed(k, app.makeV2UserKey()),
    'private key as signing key': (k) => ({
      ...k,
      signatureKeyPair: { ...k.signatureKeyPair, wrappedSigningKey: k.publicKeyEncryptionKeyPair.wrappedPrivateKey },
    }),
    'changed signature': (k) => {
      const bytes = app.base64ToBytes(k.securityState.securityState);
      bytes[bytes.length - 100] ^= 1;
      return { ...k, securityState: { ...k.securityState, securityState: app.bytesToBase64(bytes) } };
    },
  };
  const forward = async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const headers = { ...req.headers };
    for (const h of ['host', 'connection', 'content-length', 'accept-encoding']) delete headers[h];
    try {
      const real = await fetch(VW_URL + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined });
      let body = Buffer.from(await real.arrayBuffer());
      const alter = change[state.mode];
      if (alter && real.ok && /connect\/token|api\/sync/.test(req.url)) {
        const data = JSON.parse(body);
        const holder = data.profile ?? data;
        const name = data.profile ? 'accountKeys' : 'AccountKeys';
        if (holder[name]) {
          holder[name] = await alter(holder[name]);
          holder[data.profile ? 'privateKey' : 'PrivateKey'] = holder[name].publicKeyEncryptionKeyPair.wrappedPrivateKey;
        }
        if (state.mode === 'another user key' && data.profile) holder.key = await app.encryptV1(app.makeV2UserKey(), app.randomBytes(64));
        body = Buffer.from(JSON.stringify(data));
      }
      res.writeHead(real.status, { 'Content-Type': real.headers.get('content-type') ?? 'text/plain' });
      res.end(body);
    } catch {
      res.writeHead(502).end();
    }
  };
  const server = http.createServer(forward);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { state, server, forward, url: `http://127.0.0.1:${server.address().port}` };
}

/** A real V1 account notices nothing of all this. */
async function runV1(proxy) {
  const chrome = TARGET_BROWSER === 'chrome';
  const extDir = makeTestExtCopy(chrome ? DIST_CHROME : DIST_FIREFOX, 'https://other.example/');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-v1-prof-'));
  const start = () => (chrome ? launchChrome : launchFirefox)(extDir, profDir, `${proxy.url}/alive`);
  let browser = await start();
  try {
    let popup = await browser.openPopup();
    const calm = async (label) => {
      await waitFor(() => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(ITEM)})`), `V1 login ${label}`);
      await waitFor(() => popup.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), `V1 sync finished ${label}`);
      const seen = JSON.parse(await popup.evalJs(`(async () => {
        const { account } = await (globalThis.browser ?? chrome).storage.local.get('account');
        const files = [];
        try {
          for await (const name of (await navigator.storage.getDirectory()).keys()) files.push(name);
        } catch {}
        return JSON.stringify({ hasNote: 'v2' in account, files, message: document.querySelector('.note')?.textContent ?? null });
      })()`));
      assert(!seen.hasNote && !seen.files.includes('nk-v2') && seen.message === null, `V1 ${label}: ${JSON.stringify(seen)}`);
    };
    await connectInPopup(popup, proxy.url, OLD_EMAIL, PASSWORD);
    await calm('after sign-in');
    await popup.evalJs(`document.querySelector('.foot [data-act=sync]').click()`);
    await sleep(300);
    await calm('after a sync');
    await browser.close();
    await sleep(1000);
    browser = await start();
    popup = await browser.openPopup();
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), 'V1 locked after the restart');
    await popup.evalJs(`(() => {
      document.getElementById('mp').value = ${JSON.stringify(PASSWORD)};
      document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    })()`);
    await calm('after a restart');
    ok('real V1 account from the official web vault: sign-in, sync, restart and unlock, with no note and no message');
  } finally {
    await browser.close();
    for (const dir of [profDir, extDir]) {
      try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    }
  }
}

async function run(app, { accountKeys, userKey }, proxy) {
  const chrome = TARGET_BROWSER === 'chrome';
  const extDir = makeTestExtCopy(chrome ? DIST_CHROME : DIST_FIREFOX, 'https://other.example/');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-v2-prof-'));
  const start = () => (chrome ? launchChrome : launchFirefox)(extDir, profDir, `${proxy.url}/alive`);
  let browser = await start();
  try {
    let popup = await browser.openPopup();
    const text = (part) => popup.evalJs(`document.body.textContent.includes(${JSON.stringify(part)})`);
    const disk = async () => {
      const all = JSON.parse(
        await popup.evalJs(`(globalThis.browser ?? chrome).storage.local.get(null).then((x) => JSON.stringify(x))`),
      );
      return { v2: all.account?.v2, account: all.account, vault: JSON.stringify([all.syncCache, all.syncStamp]) };
    };
    // Waits first: a short message can take the place of the button
    const press = (selector) =>
      waitFor(() => popup.evalJs(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        el?.click();
        return Boolean(el);
      })()`), `button ${selector}`);
    const synced = () =>
      waitFor(() => popup.evalJs(`!document.querySelector('.foot .spin') && Boolean(document.querySelector('.foot [data-act=sync]'))`), 'sync finished');
    const unlock = () =>
      popup.evalJs(`(() => {
        document.getElementById('mp').value = ${JSON.stringify(PASSWORD)};
        document.getElementById('uf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      })()`);
    const STOPPED = 'Sync stopped for your safety';
    const expectStopped = async (before, reason, label) => {
      await waitFor(() => text(STOPPED), `${label}: the note`);
      assert(await text(reason), `${label}: the reason`);
      assert(await text(ITEM), `${label}: the saved login stays`);
      assert(await popup.evalJs(`Boolean(document.querySelector('.note .keep + .btn'))`), `${label}: the button is next to the last line`);
      const now = await disk();
      assert(now.vault === before.vault, `${label}: the saved vault changed`);
      assert(JSON.stringify(now.v2) === JSON.stringify(before.v2), `${label}: the note on disk changed`);
    };
    const NO_MATCH = 'Your account’s keys on the server have changed.';
    const NOT_VALID = 'didn’t pass a safety check, so they weren’t used.';

    // Sign-in
    for (const mode of ['v1', 'changed signature', 'made by the server', 'private key as signing key']) {
      proxy.state.mode = mode;
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("srv"))'), 'setup screen');
      await popup.evalJs(`(() => {
        document.getElementById('srv').value = ${JSON.stringify(proxy.url)};
        document.getElementById('em').value = ${JSON.stringify(EMAIL)};
        document.getElementById('mp').value = ${JSON.stringify(PASSWORD)};
        document.getElementById('sf').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      })()`);
      await waitFor(() => text('Sign-in stopped.'), `sign-in refused: ${mode}`, 20000);
      assert(!(await disk()).account, `${mode}: a refused sign-in saved an account`);
      await shotBothThemes(popup, `${TARGET_BROWSER}-sign-in-stopped`);
      await popup.close();
      popup = await browser.openPopup();
    }
    ok('sign-in refused for V1 parts, a changed signature, keys made by the server and a wrong signing key, nothing saved');

    proxy.state.mode = 'good';
    await connectInPopup(popup, proxy.url, EMAIL, PASSWORD);
    await waitFor(() => text(ITEM), 'the login of the real account');
    let saved = await disk();
    assert(saved.v2?.verifyingKey === accountKeys.signatureKeyPair.verifyingKey, 'verifying key not remembered');
    assert(saved.v2.securityVersion === accountKeys.securityState.securityVersion, 'version not remembered');
    assert(!(await text(STOPPED)), 'a real account must not be refused');
    ok('real V2 account from the official web vault: sign-in, sync, key and version remembered');

    if (chrome) {
      const copy = () =>
        popup.evalJs(`(async () => {
          const root = await navigator.storage.getDirectory();
          const file = await root.getFileHandle('nk-v2').catch(() => null);
          return file ? (await file.getFile()).text() : '';
        })()`);
      // Leaves the write unfinished: the new text is written, the file is not closed
      const startWrite = (end = '') =>
        popup.evalJs(`(async () => {
          const root = await navigator.storage.getDirectory();
          const w = await (await root.getFileHandle('nk-v2')).createWritable();
          await w.write('{"cut off');
          ${end}
          globalThis.unfinished = w;
        })()`);
      const before = await copy();
      assert(before, 'no second copy after the first sign-in');
      // Chrome gives the saved fields back in another order
      const sorted = (o) => JSON.stringify(Object.entries(o).sort());
      assert(
        sorted(JSON.parse(before)) === sorted({ deviceId: saved.account.deviceId, ...saved.v2 }),
        'the second copy differs from the note after the first sign-in',
      );
      ok('the second copy of the note is there after a new sign-in');

      await startWrite('await w.abort();');
      assert((await copy()) === before, 'an aborted write changed the second copy');
      await startWrite();
      assert((await copy()) === before, 'an unfinished write changed the second copy');
      browser.kill();
      await sleep(1000);
      browser = await start();
      popup = await browser.openPopup();
      assert((await copy()) === before, 'a crash during a write changed the second copy');
      ok('an aborted write, and a crash in the middle of a write, leave the second copy as it was');
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), 'locked after the crash');
      await unlock();
      await waitFor(() => text(ITEM), 'open again after the crash');
      saved = await disk();
    }

    // Sync
    for (const [mode, reason] of [['v1', NO_MATCH], ['another key', NO_MATCH], ['another user key', NO_MATCH], ['made by the server', NOT_VALID], ['changed signature', NOT_VALID]]) {
      proxy.state.mode = mode;
      await synced();
      await press('.foot [data-act=sync]');
      await waitFor(() => text(reason), `${mode} at sync`);
      await expectStopped(saved, reason, `${mode} at sync`);
      await shotBothThemes(popup, `${TARGET_BROWSER}-sync-stopped-${mode.replaceAll(' ', '-')}`);
    }
    proxy.state.mode = 'good';
    await press('.foot [data-act=sync]');
    await waitFor(async () => !(await text(STOPPED)), 'the note goes away after a good sync');
    ok('sync refused for V1, another key, another user key, keys made by the server and a changed signature; saved login stays; a good sync clears the note');

    // Unlock, also after the browser was closed
    saved = await disk();
    proxy.state.mode = 'v1';
    await synced();
    await press('[data-act=lock]');
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("mp"))'), 'locked');
    await unlock();
    await expectStopped(saved, NO_MATCH, 'V1 at unlock');
    await browser.close();
    await sleep(1000);
    browser = await start();
    popup = await browser.openPopup();
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), 'locked after the restart');
    await unlock();
    await expectStopped(saved, NO_MATCH, 'V1 at unlock after a restart');
    ok('downgrade refused at unlock, also after closing the browser');

    // As if an older notchkey saved the account
    const dropNote = () =>
      popup.evalJs(`(async () => {
        const { local } = (globalThis.browser ?? chrome).storage;
        const { account } = await local.get('account');
        delete account.v2;
        await local.set({ account });
      })()`);
    await dropNote();
    saved = await disk();
    proxy.state.mode = 'made by the server';
    await synced();
    await press('.foot [data-act=sync]');
    await waitFor(() => text(NOT_VALID), 'keys made by the server at the first sync of an older account');
    await expectStopped(saved, NOT_VALID, 'keys made by the server');
    proxy.state.mode = 'good';
    await synced();
    await press('.foot [data-act=sync]');
    await waitFor(async () => (await disk()).v2, 'an older account gets its note');
    ok('older account: keys made by the server refused at its first sync, noted at a good one');

    if (chrome) {
      // As if Chrome lost the write with the note
      await dropNote();
      await browser.close();
      await sleep(1000);
      browser = await start();
      popup = await browser.openPopup();
      await waitFor(() => popup.evalJs('Boolean(document.getElementById("uf"))'), 'locked after the lost write');
      proxy.state.mode = 'another key';
      await unlock();
      await waitFor(() => text(NO_MATCH), 'another key refused after the lost write');
      assert(!(await disk()).v2, 'another key was trusted after the lost write');
      ok('a note that Chrome loses is still known');
    }

    // Time of one check in this browser, without a warm-up and after one
    const code = await bundle(`export { checkAccountKeys } from './src/crypto/signature.ts';`, 'iife');
    const times = JSON.parse(
      await popup.evalJs(`(async () => {
        ${code}
        const keys = ${JSON.stringify(accountKeys)};
        const userKey = { version: 2, rawKey: Uint8Array.from(${JSON.stringify([...userKey])}) };
        const times = [];
        for (let i = 0; i < 60; i++) {
          const t = performance.now();
          if (!(await nk.checkAccountKeys(keys, null, userKey))) throw new Error('not valid');
          times.push(performance.now() - t);
        }
        return JSON.stringify(times);
      })()`),
    );
    const median = times.slice(10).sort((a, b) => a - b)[25];
    console.log(`V2_CHECK_TIME ${TARGET_BROWSER}: first ${times[0].toFixed(1)} ms, then ${median.toFixed(1)} ms`);

    // Sign-out erases the note; connecting again is the way out after a real key change
    await popup.evalJs(`(globalThis.browser ?? chrome).runtime.sendMessage({ type: 'signOut' })`);
    const left = await popup.evalJs(`(async () => {
      const api = globalThis.browser ?? chrome;
      const files = [];
      try {
        for await (const name of (await navigator.storage.getDirectory()).keys()) files.push(name);
      } catch {}
      return JSON.stringify([await api.storage.local.get(null), await api.storage.session.get(null), files]);
    })()`);
    assert(!left.includes(accountKeys.signatureKeyPair.verifyingKey.slice(40, 90)), 'sign-out left the verifying key');
    assert(!left.includes('nk-v2'), `sign-out left the second copy, or what the crash left of it: ${JSON.parse(left)[2]}`);
    await popup.close();
    popup = await browser.openPopup();
    proxy.state.mode = 'another key';
    await connectInPopup(popup, proxy.url, EMAIL, PASSWORD);
    await waitFor(() => text(ITEM), 'connected again with the new key');
    assert(!(await text(STOPPED)), 'a changed key must be accepted after signing out');
    ok('sign-out erases the note, and connecting again accepts a changed key');
  } finally {
    await browser.close();
    for (const dir of [profDir, extDir]) {
      try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    }
  }
}

const app = await loadApp();
await waitFor(async () => (await fetch(`${VW_URL}/alive`).catch(() => null))?.ok, 'Vaultwarden', 30000);
const proxy = await startProxy(app);
const webVault = await startHttps(proxy.forward);
try {
  assert(OLD_WEB_VAULT, 'OLD_WEB_VAULT is missing');
  webVault.pages = OLD_WEB_VAULT;
  await registerInWebVault(OLD_EMAIL);
  webVault.pages = null;
  await addLogin(app, OLD_EMAIL, 1);
  await registerInWebVault(EMAIL);
  const account = await addLogin(app, EMAIL, 2);
  await runV1(proxy);
  proxy.state.userKey = account.userKey;
  await run(app, account, proxy);
  console.log(`V2 ACCOUNT TESTS PASSED (${TARGET_BROWSER})`);
} finally {
  for (const server of [proxy.server, webVault]) {
    server.closeAllConnections();
    server.close();
  }
}
