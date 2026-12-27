/**
 * Shared helpers for the remaining Chrome storage-recovery verification suite.
 * Made-up accounts only; every wait has an explicit time limit.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './browser.mjs';
import { KDF } from './seed.mjs';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await fn()) return true;
    } catch {}
    await sleep(stepMs);
  }
  return false;
}

export async function withTimeout(label, timeoutMs, fn) {
  let timer;
  try {
    return await Promise.race([
      fn(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timeout (${timeoutMs}ms): ${label}`)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

export function median(arr) {
  const vals = arr.filter((n) => typeof n === 'number' && Number.isFinite(n)).sort((a, b) => a - b);
  if (!vals.length) return null;
  return vals[Math.floor(vals.length / 2)];
}

export function percentile(arr, p) {
  const vals = arr.filter((n) => typeof n === 'number' && Number.isFinite(n)).sort((a, b) => a - b);
  if (!vals.length) return null;
  const idx = Math.min(vals.length - 1, Math.floor((p / 100) * vals.length));
  return vals[idx];
}

let keepFullTimer = null;
let fillerIdx = 0;

export function fillDiskChunk(filePath, maxBytes = Infinity) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  let written = 0;
  try {
    fd = fs.openSync(filePath, 'w');
    while (written < maxBytes) {
      const toWrite = Math.min(chunk.length, maxBytes - written);
      try {
        fs.writeSync(fd, chunk, 0, toWrite);
        written += toWrite;
      } catch {
        break;
      }
    }
    if (maxBytes === Infinity) {
      const small = Buffer.alloc(4096, 0x59);
      for (let i = 0; i < 512; i++) {
        try {
          fs.writeSync(fd, small);
        } catch {
          break;
        }
      }
    }
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

export function topUpSmallDisk(smallDisk) {
  if (!smallDisk) return;
  try {
    if (fs.statfsSync(smallDisk).bfree > 0) {
      fillDiskChunk(path.join(smallDisk, `qa-filler-${fillerIdx++}`));
    }
  } catch {}
}

export function startKeepFull(smallDisk) {
  expect(Boolean(smallDisk), 'SMALL_DISK not set');
  if (!keepFullTimer) {
    keepFullTimer = setInterval(() => topUpSmallDisk(smallDisk), 10);
  }
  topUpSmallDisk(smallDisk);
}

export function freeSmallDisk(smallDisk) {
  if (keepFullTimer) {
    clearInterval(keepFullTimer);
    keepFullTimer = null;
  }
  if (!smallDisk) return;
  try {
    for (const f of fs.readdirSync(smallDisk)) {
      if (f.startsWith('qa-filler-')) {
        try {
          fs.rmSync(path.join(smallDisk, f), { force: true });
        } catch {}
      }
    }
  } catch {}
}

export function leaveFreeBytes(smallDisk, freeBytes) {
  expect(Boolean(smallDisk), 'SMALL_DISK not set');
  freeSmallDisk(smallDisk);
  const st = fs.statfsSync(smallDisk);
  const avail = st.bavail * st.bsize;
  fillDiskChunk(path.join(smallDisk, 'qa-filler-cap'), Math.max(0, avail - freeBytes));
}

export async function fillUntilRefused(page, smallDisk, timeoutMs = 45000) {
  expect(Boolean(smallDisk), 'SMALL_DISK not set');
  startKeepFull(smallDisk);
  const deadline = Date.now() + timeoutMs;
  for (let i = 0, refused = 0; i < 400 && Date.now() < deadline; i++) {
    topUpSmallDisk(smallDisk);
    const ok = await withTimeout(
      'fill-pad-set',
      5000,
      () =>
        page.eval(
          `chrome.storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
        ),
    ).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return i + 1;
    await sleep(25);
  }
  throw new Error('storage.local.set never refused on SMALL_DISK');
}

export async function stopChromeCleanTracked(session, tag) {
  const t0 = Date.now();
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  session.popup = null;
  let cdpStatus = 'no-cdp';
  let cdpCloseMs = 0;
  try {
    if (cdp) {
      const ct0 = Date.now();
      cdpStatus = await Promise.race([
        cdp.send('Browser.close').then(
          () => 'ok',
          (e) => `err:${e?.message || e}`,
        ),
        sleep(3000).then(() => 'timeout-3000ms'),
      ]);
      cdpCloseMs = Date.now() - ct0;
      cdp.close();
    }
  } catch (e) {
    cdpStatus = `throw:${e?.message || e}`;
  }
  let usedSigkill = false;
  let exitCode = null;
  let signalCode = null;
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null && proc.signalCode === null; i++) {
      await sleep(50);
    }
    if (proc.exitCode === null && proc.signalCode === null) {
      usedSigkill = true;
      try {
        proc.kill('SIGKILL');
      } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null && proc.signalCode === null; i++) {
        await sleep(50);
      }
    }
    exitCode = proc.exitCode;
    signalCode = proc.signalCode;
  }
  const totalMs = Date.now() - t0;
  await sleep(300);
  return { tag, cdpStatus, cdpCloseMs, usedSigkill, exitCode, signalCode, totalMs };
}

export async function restartTracked(session, tag) {
  const stopInfo = await stopChromeCleanTracked(session, tag);
  await withTimeout(`launch-${tag}`, 30000, () => session.launch());
  return stopInfo;
}

export async function killChrome(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  session.popup = null;
  try {
    if (cdp) cdp.close();
  } catch {}
  if (proc) {
    try {
      proc.kill('SIGKILL');
    } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null && proc.signalCode === null; i++) {
      await sleep(50);
    }
  }
  await sleep(300);
}

export async function stopServiceWorker(session) {
  const cdp = session.cdp;
  expect(Boolean(cdp), 'CDP not connected');
  const { targetInfos } = await withTimeout('getTargets-before-stop-sw', 5000, () =>
    cdp.send('Target.getTargets'),
  );
  const sw = targetInfos.find(
    (t) => t.type === 'service_worker' && String(t.url || '').startsWith(`chrome-extension://${session.extId}/`),
  );
  if (sw) {
    await withTimeout('closeTarget-sw', 5000, () => cdp.send('Target.closeTarget', { targetId: sw.targetId }));
    await sleep(300);
  }
  const stopped = await waitUntil(async () => {
    const after = await cdp.send('Target.getTargets');
    return !after.targetInfos.some(
      (t) => t.type === 'service_worker' && String(t.url || '').startsWith(`chrome-extension://${session.extId}/`),
    );
  }, 8000, 100);
  return stopped;
}

export async function readProbe(page) {
  return await withTimeout('readProbe', 10000, () =>
    page.eval(`(async () => {
      const loc = await chrome.storage.local.get(['storageGen', 'prefs', 'stateEpoch', 'account', 'syncCache', 'signingOut', 'lockReason']);
      let opfs = [];
      let nkGen = null;
      let hasClean = false;
      let opfsErr = null;
      try {
        const r = await navigator.storage.getDirectory();
        for await (const [k] of r.entries()) opfs.push(k);
        opfs.sort();
        hasClean = opfs.includes('nk-clean');
        if (opfs.includes('nk-gen')) {
          const fh = await r.getFileHandle('nk-gen');
          nkGen = await (await fh.getFile()).text();
        }
      } catch (e) {
        opfsErr = String(e?.message || e);
      }
      return {
        storageGen: loc.storageGen ?? null,
        theme: loc.prefs?.theme ?? null,
        stayDuration: loc.prefs?.stayDuration ?? null,
        stateEpoch: loc.stateEpoch ?? null,
        hasAccount: Boolean(loc.account),
        accountEmail: loc.account?.email ?? null,
        hasSyncCache: Boolean(loc.syncCache),
        signingOut: Boolean(loc.signingOut),
        lockReason: loc.lockReason ?? null,
        opfs,
        hasClean,
        nkGen,
        opfsErr,
      };
    })()`),
  );
}

export function makeExtCopy(srcDir, bgPrepend, prefix = 'nk-rest-') {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (bgPrepend) {
    const bgPath = path.join(tmp, 'background.js');
    fs.writeFileSync(bgPath, bgPrepend + '\n' + fs.readFileSync(bgPath, 'utf8'));
  }
  return tmp;
}

export async function buildCryptoBundle(rootDir, label) {
  const outDir = path.join(rootDir, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa-rest-crypto-${label}.mjs`);
  await esbuild.build({
    stdin: {
      contents: `export * from './src/crypto/bytes.ts';
export * from './src/crypto/kdf.ts';
export * from './src/crypto/enc-v1.ts';
export * from './src/crypto/cose.ts';
export * from './src/crypto/vault.ts';
export * from './src/api/client.ts';`,
      resolveDir: rootDir,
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

export async function fetchJson(url, opts = {}) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 15000);
  try {
    const res = await fetch(url, { ...opts, signal: ac.signal });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {}
    return { ok: res.ok, status: res.status, text, json };
  } finally {
    clearTimeout(timer);
  }
}

export async function postCipher(vwUrl, app, token, userKey, item) {
  const body = {
    type: 1,
    name: await app.encryptV1(app.utf8ToBytes(item.name), userKey.rawKey),
    login: {
      username: await app.encryptV1(app.utf8ToBytes(item.username), userKey.rawKey),
      password: await app.encryptV1(app.utf8ToBytes(item.password), userKey.rawKey),
      uris: item.uri
        ? [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), userKey.rawKey), match: null }]
        : [],
    },
  };
  const r = await fetchJson(vwUrl + '/api/ciphers', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  expect(r.ok, `postCipher failed: ${r.status} ${r.text.slice(0, 180)}`);
  return r.json;
}

export async function createOneAccount(vwUrl, app, { email, password, items }) {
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
  const ver = await fetchJson(vwUrl + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA User', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  let emailVerificationToken = ver.text.replace(/^"|"$/g, '');
  if (ver.json && typeof ver.json === 'string') emailVerificationToken = ver.json;
  else if (ver.json && typeof ver.json.token === 'string') emailVerificationToken = ver.json.token;
  const reg = await fetchJson(vwUrl + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA User',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status} ${reg.text.slice(0, 180)}`);
  const tok = await app.requestPasswordToken({
    serverUrl: vwUrl,
    email,
    passwordHash: masterPasswordHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = { version: 1, rawKey: rawUserKey };
  for (const item of items) {
    await postCipher(vwUrl, app, tok.accessToken, userKey, item);
  }
  return { email, password, kdf, accessToken: tok.accessToken, userKey };
}

export const getState = (page) =>
  withTimeout('getState', 12000, () => page.eval(`chrome.runtime.sendMessage({ type: 'getState' })`)).catch(
    () => null,
  );

export async function sendMsg(page, msg, timeoutMs = 15000) {
  return await withTimeout(`msg:${msg?.type}`, timeoutMs, () =>
    page.eval(`chrome.runtime.sendMessage(${JSON.stringify(msg)})`),
  );
}

export async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await getState(page))?.state?.screen === 'unlocked', 45000, 150);
  expect(ok, `connectViaUi failed for ${acct.email}`);
  await page.waitForSelector('#list', 15000);
}

export async function withBrowser({ extDir, baseTmpDir, smallDisk }, fn) {
  const profileDir = fs.mkdtempSync(path.join(baseTmpDir || os.tmpdir(), 'nk-rest-prof-'));
  let session = null;
  try {
    const launched = await withTimeout('launchBrowserSession', 30000, () =>
      launchBrowserSession('chrome', { extDir, profileDir, headless: true }),
    );
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    if (smallDisk) freeSmallDisk(smallDisk);
    try {
      if (session) await withTimeout('session-stop', 10000, () => session.stop());
    } catch {}
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {}
  }
}
