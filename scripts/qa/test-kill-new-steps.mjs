/**
 * Real Chrome SIGKILL tests for each new step of the nk-gen/suspect fix.
 * Made-up accounts only.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './browser.mjs';
import { FaultProxy } from './fault-proxy.mjs';
import { KDF, waitForServer } from './seed.mjs';

const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const DIST_DIR = arg('--dist', path.join(process.cwd(), 'dist', 'chrome'));
const REPORT_PATH = arg('--report', 'qa-evidence/kill-new-steps.json');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const PROXY_PORT = 19184;
const ROOT = process.cwd();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if (await fn()) return true; } catch {}
    await sleep(stepMs);
  }
  return false;
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
function log(msg) {
  process.stdout.write(`[KILL-NEW] ${msg}\n`);
}
async function killChrome(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null && proc.signalCode === null; i++) await sleep(50);
  }
  await sleep(300);
}
async function readOpfs(page) {
  return await page.eval(`(async () => {
    const r = await navigator.storage.getDirectory();
    const out = [];
    for await (const [k] of r.entries()) out.push(k);
    out.sort();
    let nkGen = null;
    if (out.includes('nk-gen')) {
      const fh = await r.getFileHandle('nk-gen');
      nkGen = await (await fh.getFile()).text();
    }
    return { files: out, nkGen };
  })()`);
}
function makeFaultExt(logPort, mode) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-killnew-${mode}-`));
  fs.cpSync(DIST_DIR, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  const bgPath = path.join(tmp, 'background.js');
  const prepend = `(() => {
    const L = (ev) => fetch('http://127.0.0.1:${logPort}/?ev=' + encodeURIComponent(ev)).catch(() => {});
    const mode = ${JSON.stringify(mode)};
    let failCount = 0;
    const arm = () => Boolean(globalThis.__nkKillArm);
    const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
    navigator.storage.getDirectory = async () => {
      const dir = await origGetDir();
      return new Proxy(dir, {
        get(t, prop) {
          const v = t[prop];
          if (typeof v !== 'function') return v;
          if (prop === 'removeEntry') {
            return async (name, opts) => {
              if (arm() && name === 'nk-clean') {
                L('REMOVE_CLEAN_START');
                if (mode === 'kill-before-clean-rm') {
                  await new Promise(() => {});
                }
                const r = await v.call(t, name, opts);
                L('REMOVE_CLEAN_DONE');
                return r;
              }
              return v.call(t, name, opts);
            };
          }
          if (prop === 'getFileHandle') {
            return async (name, opts) => {
              const fh = await v.call(t, name, opts);
              if (name !== 'nk-gen' && name !== 'nk-clean') return fh;
              return new Proxy(fh, {
                get(ft, fp) {
                  const fv = ft[fp];
                  if (typeof fv !== 'function') return fv;
                  if (fp === 'createWritable') {
                    return async (copts) => {
                      const w = await fv.call(ft, copts);
                      return new Proxy(w, {
                        get(wt, wp) {
                          const wv = wt[wp];
                          if (typeof wv !== 'function') return wv;
                          if (wp === 'write') {
                            return async (...a) => {
                              if (arm() && name === 'nk-gen') {
                                failCount++;
                                const shouldFail =
                                  mode === 'kill-before-clean-rm' ||
                                  mode === 'kill-after-clean-rm' ||
                                  mode === 'kill-after-signout-markclean-fail' ||
                                  (mode === 'kill-after-suspect-gen-ok' && failCount === 1);
                                if (shouldFail) {
                                  L('GEN_WRITE_FAIL_' + failCount);
                                  throw Object.assign(new Error('disk full'), { name: 'QuotaExceededError' });
                                }
                                L('GEN_WRITE_OK_' + failCount);
                              }
                              return wv.apply(wt, a);
                            };
                          }
                          return wv.bind(wt);
                        },
                      });
                    };
                  }
                  return fv.bind(ft);
                },
              });
            };
          }
          return v.bind(t);
        },
      });
    };
    chrome.runtime.onMessage.addListener((msg, _s, send) => {
      if (msg?.type === '__qaArm') { globalThis.__nkKillArm = Boolean(msg.arm); send({ ok: true }); return true; }
      return false;
    });
  })();\n`;
  fs.writeFileSync(bgPath, prepend + fs.readFileSync(bgPath, 'utf8'));
  return tmp;
}

async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, 'qa-killnew-crypto.mjs');
  await esbuild.build({
    stdin: {
      contents: `export * from './src/crypto/bytes.ts';
export * from './src/crypto/kdf.ts';
export * from './src/crypto/enc-v1.ts';
export * from './src/crypto/cose.ts';
export * from './src/crypto/vault.ts';
export * from './src/api/client.ts';`,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: bundlePath,
  });
  return await import(pathToFileURL(bundlePath).href);
}
async function fetchJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, text, json };
}
async function createAcct(app, tag, n) {
  const email = `qa.kn.${n}.${tag}@example.test`;
  const password = `QaKn-${n}-Pw-2026!`;
  const kdf = KDF.pbkdf2;
  const masterKey = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(masterKey);
  const masterPasswordHash = await app.hashMasterPassword(masterKey, password);
  const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await fetchJson(VW_URL + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA KillNew', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  const tokStr = typeof ver.json === 'string' ? ver.json : (ver.json?.token || ver.text.replace(/^"|"$/g, ''));
  const reg = await fetchJson(VW_URL + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA KillNew',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken: tokStr,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status}`);
  const tok = await app.requestPasswordToken({ serverUrl: VW_URL, email, passwordHash: masterPasswordHash, deviceId: crypto.randomUUID() });
  const r = await fetchJson(VW_URL + '/api/ciphers', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + tok.accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type: 1,
      name: await app.encryptV1(app.utf8ToBytes(`VaultItem${n}`), rawUserKey),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(`u${n}@example.test`), rawUserKey),
        password: await app.encryptV1(app.utf8ToBytes(`pw-${n}!`), rawUserKey),
        uris: [],
      },
    }),
  });
  expect(r.ok, `postCipher failed: ${r.status}`);
  return { email, password, itemName: `VaultItem${n}` };
}
async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await page.eval(`chrome.runtime.sendMessage({ type: 'getState' })`))?.state?.screen === 'unlocked', 45000, 150);
  expect(ok, 'connectViaUi failed');
}

async function main() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  let events = [];
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    events.push(u.searchParams.get('ev') || '');
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*' });
    res.end('ok');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const logPort = srv.address().port;
  const tag = Date.now().toString(36);

  const scenarios = [
    'kill-before-clean-rm',
    'kill-after-clean-rm',
    'kill-after-signout-markclean-fail',
    'kill-after-suspect-gen-ok',
  ];
  const results = [];
  try {
    for (let i = 0; i < scenarios.length; i++) {
      const mode = scenarios[i];
      events = [];
      const acct = await createAcct(app, tag, i + 1);
      const extDir = makeFaultExt(logPort, mode);
      const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-kn-prof-${mode}-`));
      let session = null;
      try {
        const launched = await launchBrowserSession('chrome', { extDir, profileDir, headless: true });
        session = launched.session;
        const p = launched.popup;
        await connectViaUi(p, proxy.url, acct);
        await p.eval(`chrome.runtime.sendMessage({ type: '__qaArm', arm: true })`);

        if (mode === 'kill-before-clean-rm') {
          p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`).catch(() => {});
          const hit = await waitUntil(() => events.includes('REMOVE_CLEAN_START'), 10000, 30);
          expect(hit, 'did not reach REMOVE_CLEAN_START');
          await killChrome(session);
        } else if (mode === 'kill-after-clean-rm') {
          const wr = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
          expect(wr?.ok === true, 'saveLocal should stay ok when nk-gen fails');
          expect(events.includes('REMOVE_CLEAN_DONE'), 'expected REMOVE_CLEAN_DONE');
          await killChrome(session);
        } else if (mode === 'kill-after-signout-markclean-fail') {
          const so = await p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
          expect(so?.ok === true, `signOut failed: ${JSON.stringify(so)}`);
          expect(events.includes('REMOVE_CLEAN_DONE'), 'expected markClean to remove nk-clean on failure');
          await killChrome(session);
        } else if (mode === 'kill-after-suspect-gen-ok') {
          const w1 = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
          expect(w1?.ok === true, 'w1 failed');
          await sleep(1100);
          const w2 = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
          expect(w2?.ok === true, 'w2 failed');
          expect(events.includes('GEN_WRITE_OK_2'), 'expected second nk-gen write to succeed');
          const opfsMid = await readOpfs(p);
          expect(!opfsMid.files.includes('nk-clean'), `nk-clean was recreated while suspect: ${opfsMid.files}`);
          await killChrome(session);
        }

        await session.launch();
        const p2 = await session.openFreshPopup();
        const opfsAfter = await readOpfs(p2);
        const st = (await p2.eval(`chrome.runtime.sendMessage({ type: 'getState' })`))?.state;
        if (mode === 'kill-after-signout-markclean-fail') {
          expect(st?.screen === 'setup', `signed-out account came back: screen=${st?.screen}`);
          const loc = await p2.eval(`chrome.storage.local.get(['account', 'syncCache'])`);
          expect(!loc.account && !loc.syncCache, 'account/syncCache returned after signOut');
          results.push({ mode, status: 'OK', screen: st.screen, opfsAfter, events });
        } else {
          expect(st?.screen === 'locked', `expected locked, got ${st?.screen}`);
          proxy.setConfig({ offline: true });
          const un = await p2.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`);
          proxy.setConfig({ offline: false });
          expect(un?.ok === true && un?.state?.screen === 'unlocked', `vault failed to unlock after kill: ${JSON.stringify(un)}`);
          expect(JSON.stringify(un.state.items).includes(acct.itemName), 'saved vault item missing after kill');
          if (mode === 'kill-after-clean-rm' || mode === 'kill-after-suspect-gen-ok') {
            expect(!opfsAfter.files.includes('nk-clean'), `expected nk-clean absent after restart in ${mode}: ${opfsAfter.files}`);
          }
          results.push({ mode, status: 'OK', screen: un.state.screen, opfsAfter, events });
        }
        log(`${mode}: OK opfsAfter=${JSON.stringify(opfsAfter)} events=${events.join(',')}`);
      } finally {
        try { if (session) await session.stop(); } catch {}
        try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
        try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
      }
    }
  } finally {
    srv.close();
    await proxy.stop().catch(() => {});
  }
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  fs.writeFileSync(REPORT_PATH, JSON.stringify({ results }, null, 2));
  log(`DONE ${results.length}/${scenarios.length} OK`);
}

main().catch((e) => { console.error(e); process.exit(1); });
