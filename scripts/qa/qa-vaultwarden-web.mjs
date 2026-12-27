// Real Vaultwarden 1.38.0 WEB VAULT uriChecksum QA test (Item 3).
// Tests BOTH:
//   3a. V2 account created via the real Vaultwarden 1.38.0 web vault UI (2026.11.5),
//       6 logins (plain, accented host/path, trailing/leading spaces, bare accented, Bangla)
//       created via UI, verified via packed Chrome and Firefox queryCore.
//   3b. V1 account registered with a 64-byte symmetric user key, signed into the real
//       Vaultwarden 1.38.0 web vault UI, same 6 logins created via UI, inspects the
//       exact uriChecksum format written by the real web vault, and verifies packed
//       Chrome and Firefox queryCore match every address.
import * as esbuild from 'esbuild';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assert,
  CHROME_BIN,
  FIREFOX_BIN,
  launchChrome,
  launchFirefox,
  makeHeadlessExtCopy,
  sleep,
} from './browser-harness.mjs';

const args = process.argv.slice(2);
const getArg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : def;
};

const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const vwParsed = new URL(VW_URL);
// WebExtension match patterns forbid ports and match all ports on the host.
const VW_ORIGIN_PATTERN = `${vwParsed.protocol}//${vwParsed.hostname}/*`;
const TARGET_ROOT = path.resolve(getArg('--target', process.cwd()));
const OUT_JSON = getArg('--out', null);

const bundlePath = path.join(TARGET_ROOT, 'out', `qa-vw-${process.pid}.mjs`);
fs.mkdirSync(path.dirname(bundlePath), { recursive: true });
await esbuild.build({
  stdin: {
    contents: `
      export * from './src/crypto/bytes.ts';
      export * from './src/crypto/kdf.ts';
      export * from './src/crypto/enc-v1.ts';
      export * from './src/crypto/vault.ts';
      export * from './src/api/client.ts';
    `,
    resolveDir: TARGET_ROOT,
    loader: 'ts',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  packages: 'external',
  outfile: bundlePath,
});
const app = await import(bundlePath);

const report = { checks: [], uriObservations: [], config: null };
function record(id, status, detail) {
  report.checks.push({ id, status, detail });
  console.log(`[${status.toUpperCase()}] ${id}: ${detail}`);
}

async function waitForVw() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${VW_URL}/alive`);
      if (r.ok) return;
    } catch {}
    await sleep(500);
  }
  throw new Error('Vaultwarden did not become ready');
}

async function setInput(page, selectorExpr, value) {
  return page.evalJs(`(() => {
    const el = ${selectorExpr};
    if (!el) return false;
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    el.focus();
    setter.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
    return true;
  })()`);
}

const testItems = [
  {
    name: 'WV Accent Plain',
    username: 'accent1@example.test',
    pw: 'MadeUp-WV-1!',
    uri: 'https://accent-plain.example/login',
    queryPage: 'https://accent-plain.example/home',
  },
  {
    name: 'WV Accented Host And Path',
    username: 'accent2@example.test',
    pw: 'MadeUp-WV-2!',
    uri: 'https://café.example/résumé',
    queryPage: 'https://xn--caf-dma.example/other',
  },
  {
    name: 'WV Trailing Spaces',
    username: 'trail@example.test',
    pw: 'MadeUp-WV-3!',
    uri: 'https://trailing-space.example/path   ',
    queryPage: 'https://trailing-space.example/login',
  },
  {
    name: 'WV Leading And Trailing Spaces',
    username: 'leadtrail@example.test',
    pw: 'MadeUp-WV-4!',
    uri: '  https://lead-trail.example/  ',
    queryPage: 'https://lead-trail.example/home',
  },
  {
    name: 'WV Bare Accented Path',
    username: 'bare@example.test',
    pw: 'MadeUp-WV-5!',
    uri: 'bare-accent.example/página ',
    queryPage: 'https://bare-accent.example/login',
  },
  {
    name: 'WV Bangla Path',
    username: 'bangla@example.test',
    pw: 'MadeUp-WV-6!',
    uri: 'https://bangla-wv.example/বাংলা?q=café',
    queryPage: 'https://bangla-wv.example/dashboard',
  },
];

async function waitForVaultView(page, email, password, tryLogin) {
  for (let i = 0; i < 60; i++) {
    const st = await page.evalJs(`({
      url: location.href,
      hasNew: Boolean(Array.from(document.querySelectorAll('button, a')).find((b) => /^(add item|add|\\+?\\s*new(\\s+item)?)$/i.test((b.textContent || '').trim()))),
      hasSkipModal: Boolean(Array.from(document.querySelectorAll('button, a')).find((b) => /skip to web app/i.test((b.textContent || '').trim()))),
      hasAddLater: Boolean(Array.from(document.querySelectorAll('button, a')).find((b) => /add it later/i.test((b.textContent || '').trim()))),
      hasPw: Boolean(document.querySelector('input[type="password"]')),
      hasEmail: Boolean(document.querySelector('input[type="email"]'))
    })`);
    if (st.hasSkipModal) {
      await page.evalJs(`(() => {
        const btns = Array.from(document.querySelectorAll('button, a')).filter((b) => /skip to web app/i.test((b.textContent || '').trim()));
        if (btns.length) btns[btns.length - 1].click();
      })()`);
      await sleep(1000);
      continue;
    }
    if (st.hasAddLater) {
      await page.evalJs(`(() => {
        const btn = Array.from(document.querySelectorAll('button, a')).find((b) => /add it later/i.test((b.textContent || '').trim()));
        if (btn) btn.click();
      })()`);
      await sleep(800);
      continue;
    }
    if (i === 20 && st.url.includes('setup-extension')) {
      await page.evalJs(`location.hash = '#/vault'`);
      await sleep(1000);
      continue;
    }
    if (st.hasNew || (st.url.includes('/vault') && !st.url.includes('setup-extension'))) {
      return true;
    }
    if (tryLogin && st.hasEmail && !st.hasPw && (i === 1 || i === 10)) {
      await setInput(page, `document.querySelector('input[type="email"]')`, email);
      await page.evalJs(`document.querySelector('button[type="submit"]')?.click()`);
    } else if (tryLogin && st.hasPw && (i === 3 || i === 8 || i === 15)) {
      await setInput(page, `document.querySelector('input[type="password"]')`, password);
      await page.evalJs(`document.querySelector('button[type="submit"]')?.click()`);
    }
    await sleep(500);
  }
  return false;
}

async function createItemsInWebVault(page, label) {
  let created = 0;
  for (const item of testItems) {
    await sleep(400);
    const openedNew = await page.evalJs(`(async () => {
      const existingClose = Array.from(document.querySelectorAll('[role="dialog"] button, bit-dialog button')).find((b) => /cancel|close/i.test((b.getAttribute('aria-label') || b.textContent || '').trim()));
      if (existingClose) {
        existingClose.click();
        await new Promise((r) => setTimeout(r, 500));
      }
      const btns = Array.from(document.querySelectorAll('button, a'));
      const btn = btns.find((b) => /^add item$/i.test((b.textContent || '').trim()))
        || btns.find((b) => /^\\+?\\s*new(\\s+item)?$/i.test((b.textContent || '').trim()))
        || btns.find((b) => /^add$/i.test((b.textContent || '').trim()));
      if (!btn) return { ok: false, reason: 'no_add_btn' };
      const clicked = (btn.textContent || '').trim();
      btn.click();
      await new Promise((r) => setTimeout(r, 600));
      const loginOpt = Array.from(document.querySelectorAll('button, a, [role="menuitem"]')).find((el) => /^login$/i.test((el.textContent || '').trim()) && (el.closest('[role="menu"], .cdk-overlay-pane, [data-radix-menu-content]') || el.getAttribute('role') === 'menuitem'));
      if (loginOpt) {
        loginOpt.click();
        await new Promise((r) => setTimeout(r, 600));
      }
      return { ok: true, clicked, clickedMenu: Boolean(loginOpt) };
    })()`);
    if (!openedNew?.ok) {
      console.log(`[warn] [${label}] Could not open dialog for ${item.name}: ${JSON.stringify(openedNew)}`);
      break;
    }
    await sleep(900);
    const filled = await page.evalJs(`(async () => {
      const setV = (el, val) => {
        if (!el) return false;
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
        el.focus();
        setter.call(el, val);
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        el.dispatchEvent(new Event('blur', { bubbles: true }));
        return true;
      };
      const dialogs = Array.from(document.querySelectorAll('[role="dialog"], bit-dialog, .cdk-overlay-pane'));
      const scope = dialogs.find((d) => d.querySelector('input')) || document;
      const byLabel = (re) => {
        const labels = Array.from(scope.querySelectorAll('label'));
        for (const l of labels) {
          if (re.test((l.textContent || '').trim())) {
            if (l.htmlFor) {
              const target = document.getElementById(l.htmlFor);
              if (target && target.tagName === 'INPUT') return target;
            }
            const inner = l.querySelector('input');
            if (inner) return inner;
          }
        }
        return null;
      };
      const nameInp = scope.querySelector('input[formcontrolname="name"], input#name, input[name="Name"]') || byLabel(/^item name|^name$/i);
      const userInp = scope.querySelector('input[formcontrolname="username"], input#loginUsername, input[name="Username"]') || byLabel(/^username$/i);
      const pwInp = scope.querySelector('input[formcontrolname="password"], input#loginPassword, input[name="Password"]') || byLabel(/^password$/i);
      let uriInp = scope.querySelector('input[formcontrolname="uri"], input#loginUri0, input[name="Uri"], input[id*="uri" i], input[placeholder*="http"]') || byLabel(/^website|^uri/i);
      if (!uriInp) {
        const addUri = Array.from(scope.querySelectorAll('button')).find((b) => /new uri|add website|add uri|website/i.test(b.textContent || ''));
        if (addUri) { addUri.click(); await new Promise((r) => setTimeout(r, 400)); }
        uriInp = scope.querySelector('input[formcontrolname="uri"], input#loginUri0, input[name="Uri"], input[id*="uri" i], input[placeholder*="http"]') || byLabel(/^website|^uri/i);
      }
      const okName = setV(nameInp, ${JSON.stringify(item.name)});
      const okUser = setV(userInp, ${JSON.stringify(item.username)});
      const okPw = setV(pwInp, ${JSON.stringify(item.pw)});
      const okUri = setV(uriInp, ${JSON.stringify(item.uri)});
      await new Promise((r) => setTimeout(r, 400));
      const saveBtn = Array.from(scope.querySelectorAll('button[type="submit"], button')).find((b) => /^save$/i.test((b.textContent || '').trim()) && !b.disabled);
      if (saveBtn) saveBtn.click();
      return { okName, okUser, okPw, okUri, saved: Boolean(saveBtn) };
    })()`);
    console.log(`[info] [${label}] Created item ${item.name}: ${JSON.stringify(filled)}`);
    if (filled.okName && filled.okUri && filled.saved) created++;
    for (let w = 0; w < 20; w++) {
      const open = await page.evalJs(`Boolean(Array.from(document.querySelectorAll('[role="dialog"], bit-dialog')).some((d) => d.querySelector('input')))`).catch(() => false);
      if (!open) break;
      await sleep(250);
    }
    await sleep(400);
  }
  return created;
}

async function registerV1Account(email, password) {
  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);
  const rawUserKey = app.randomBytes(64);
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const rsaPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsaPair.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);

  const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA V1 User', receiveMarketingEmails: false }),
  });
  assert(verRes.ok, `V1 send-verification-email failed: ${verRes.status}`);
  const rawTok = (await verRes.text()).trim();
  const emailVerificationToken = rawTok.startsWith('{') ? JSON.parse(rawTok).token : rawTok.replace(/^"|"$/g, '');

  const finishRes = await fetch(`${VW_URL}/identity/accounts/register/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA V1 User',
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
  assert(finishRes.ok, `V1 register/finish failed: ${finishRes.status} ${await finishRes.text().catch(() => '')}`);
}

async function verifyAccountInBrowsers(label, email, password) {
  const pre = await app.fetchPrelogin(VW_URL, email);
  const mk = await app.deriveMasterKey(password, email, pre);
  const hash = await app.hashMasterPassword(mk, password);
  const tok = await app.requestPasswordToken({
    serverUrl: VW_URL,
    email,
    passwordHash: hash,
    deviceId: crypto.randomUUID(),
  });
  const stretched = await app.stretchMasterKey(mk);
  const userKeyObj = await app.unwrapUserKey(tok.wrappedUserKey, stretched);
  const sync = await app.fetchSync(VW_URL, tok.accessToken);
  const ciphers = Array.isArray(sync.ciphers) ? sync.ciphers : [];
  const coreItems = await app.decryptVaultForCore(ciphers, userKeyObj);
  const failedDecrypts = coreItems.filter((i) => i.failed).length;
  console.log(`[info] [${label}] /api/sync ciphers=${ciphers.length} userKeyV=${userKeyObj.version} failedDecrypts=${failedDecrypts}`);

  let checksumPresent = 0;
  let checksumRawOk = 0;
  let checksumTrimOk = 0;
  let checksumMismatch = 0;
  const obsList = [];

  for (const c of ciphers) {
    let itemKey = userKeyObj.rawKey;
    if (userKeyObj.version === 1 && typeof c.key === 'string' && c.key.startsWith('2.')) {
      itemKey = await app.decryptV1(c.key, userKeyObj.rawKey).catch(() => userKeyObj.rawKey);
    }
    const uris = c.login?.uris ?? [];
    for (const u of uris) {
      const uri = await app.decryptV1String(u.uri, itemKey).catch(() => null);
      const hasCs = typeof u.uriChecksum === 'string' && u.uriChecksum.length > 0;
      let csInfo = { present: hasCs };
      if (hasCs && uri !== null) {
        checksumPresent++;
        const decCs = await app.decryptV1String(u.uriChecksum, itemKey).catch(() => null);
        const shaRaw = crypto.createHash('sha256').update(uri, 'utf8').digest('base64');
        const shaTrim = crypto.createHash('sha256').update(uri.trim(), 'utf8').digest('base64');
        const shaHex = crypto.createHash('sha256').update(uri, 'utf8').digest('hex');
        const matchRaw = decCs === shaRaw;
        const matchTrim = decCs === shaTrim;
        const matchHex = decCs === shaHex;
        if (matchRaw) checksumRawOk++;
        else checksumMismatch++;
        if (matchTrim) checksumTrimOk++;
        csInfo = {
          present: true,
          encPrefix: u.uriChecksum.slice(0, 2),
          decLen: decCs ? decCs.length : -1,
          matchesBase64Sha256Raw: matchRaw,
          matchesBase64Sha256Trimmed: matchTrim,
          matchesHexSha256Raw: matchHex,
        };
      }
      const obs = {
        account: label,
        userKeyV: userKeyObj.version,
        uriLen: uri ? uri.length : -1,
        hasTrailingSpace: uri ? uri !== uri.trim() : null,
        hasNonAscii: uri ? /[^\x00-\x7f]/.test(uri) : null,
        match: u.match ?? null,
        checksum: csInfo,
      };
      obsList.push(obs);
      report.uriObservations.push(obs);
      console.log(`[info] [${label}] uri obs: ${JSON.stringify(obs)}`);
    }
  }

  // Test matching in REAL packed Chrome and Firefox extensions (port stripped in match pattern!)
  const browserResults = [];
  for (const [bName, bBin, lFn] of [['chrome', CHROME_BIN, launchChrome], ['firefox', FIREFOX_BIN, launchFirefox]]) {
    const distDir = path.join(TARGET_ROOT, 'dist', bName);
    if (!bBin || !fs.existsSync(distDir)) continue;
    const extCopy = makeHeadlessExtCopy(distDir, bName, [VW_ORIGIN_PATTERN]);
    const prof = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa-vw-${label}-${bName}-`));
    if (bName === 'firefox' && process.env.QA_CA_CERT) {
      spawnSync('certutil', ['-d', `sql:${prof}`, '-N', '--empty-password'], { stdio: 'ignore' });
      spawnSync('certutil', ['-d', `sql:${prof}`, '-A', '-t', 'C,,', '-n', 'nk-qa-local-ca', '-i', process.env.QA_CA_CERT], { stdio: 'ignore' });
    }
    const inst = await lFn(extCopy, prof);
    try {
      const popup = await inst.openPopup();
      await popup.evalJs(`
        document.getElementById('srv').value = ${JSON.stringify(VW_URL)};
        document.getElementById('em').value = ${JSON.stringify(email)};
        document.getElementById('mp').value = ${JSON.stringify(password)};
        document.getElementById('sf').requestSubmit();
      `);
      let unlocked = false;
      for (let i = 0; i < 60; i++) {
        unlocked = await popup.evalJs(`Boolean(document.querySelector('#list [data-item-id]'))`).catch(() => false);
        if (unlocked) break;
        await sleep(300);
      }
      if (!unlocked) {
        const popDiag = await popup.evalJs(`(async () => {
          const st = await (globalThis.browser ?? globalThis.chrome).storage.local.get(null).catch(() => ({}));
          return { text: (document.body?.innerText || '').slice(0, 600), keys: Object.keys(st) };
        })()`).catch((e) => ({ err: String(e) }));
        console.log(`[warn] [${label}] ${bName} popup unlock diag: ${JSON.stringify(popDiag)}`);
      }
      assert(unlocked, `${label}/${bName}: did not unlock against real Vaultwarden 1.38.0`);
      const missed = [];
      for (const item of testItems) {
        const res = await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage(${JSON.stringify({ type: 'queryCore', pageUrl: item.queryPage, pageOnly: true })})`);
        if (!res?.coreAvailable || res.matches.length === 0) {
          missed.push({ name: item.name, queryPage: item.queryPage, res });
        }
      }
      browserResults.push({ browser: bName, matched: testItems.length - missed.length, total: testItems.length, missed });
    } finally {
      await inst.stop().catch(() => {});
      fs.rmSync(prof, { recursive: true, force: true });
      fs.rmSync(extCopy, { recursive: true, force: true });
    }
  }

  return {
    ciphers: ciphers.length,
    userKeyV: userKeyObj.version,
    hasV2Data: ciphers.some((c) => Boolean(c.data)),
    failedDecrypts,
    checksumPresent,
    checksumRawOk,
    checksumTrimOk,
    checksumMismatch,
    browserResults,
  };
}

await waitForVw();

const cfgRes = await fetch(`${VW_URL}/api/config`).catch(() => null);
if (cfgRes?.ok) {
  const cfg = await cfgRes.json().catch(() => null);
  report.config = { version: cfg?.version, settings: cfg?.settings, featureStates: cfg?.featureStates };
  console.log(`[info] Vaultwarden /api/config version=${cfg?.version} featureStates=${JSON.stringify(cfg?.featureStates || {})}`);
}

// --- 3a: Real V2 account registered through Web Vault 2026.11.5 UI ---
const v2Email = `wv-v2-qa-${Date.now()}@example.test`;
const v2Pw = 'WebVault-MadeUp-V2Pass-1!';
try {
  const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-wv-v2-'));
  let created = 0;
  try {
    const chrome = await launchChrome(null, prof);
    try {
      const page = await chrome.openPage(`${VW_URL}/`);
      let ready = false;
      for (let i = 0; i < 60; i++) {
        ready = await page.evalJs(`Boolean(document.querySelector('input[type="email"], a[href*="register"]'))`).catch(() => false);
        if (ready) break;
        await sleep(250);
      }
      assert(ready, 'Web vault login screen did not render');
      await page.evalJs(`Array.from(document.querySelectorAll('a, button')).find((el) => /create account|register/i.test(el.textContent || ''))?.click()`);
      await sleep(1000);
      await setInput(page, `document.querySelector('input[type="email"], input[formcontrolname="email"]')`, v2Email);
      await page.evalJs(`Array.from(document.querySelectorAll('button[type="submit"], button')).find((b) => /continue|create|next|submit/i.test(b.textContent || ''))?.click()`);
      await sleep(1500);
      const pwCount = await page.evalJs(`document.querySelectorAll('input[type="password"]').length`);
      if (pwCount < 2) {
        const verRes = await fetch(`${VW_URL}/identity/accounts/register/send-verification-email`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: v2Email, name: 'QA V2 User', receiveMarketingEmails: false }),
        });
        const rawTok = (await verRes.text()).trim();
        const token = rawTok.startsWith('{') ? JSON.parse(rawTok).token : rawTok.replace(/^"|"$/g, '');
        await page.evalJs(`location.href = ${JSON.stringify(`${VW_URL}/#/finish-signup?email=${encodeURIComponent(v2Email)}&token=${encodeURIComponent(token)}`)}`);
        await sleep(2500);
      }
      await page.evalJs(`(async () => {
        const setV = (el, val) => {
          if (!el) return;
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
          el.focus(); setter.call(el, val);
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        };
        setV(document.querySelector('input[formcontrolname="name"], input[name="name"]'), 'QA V2 User');
        const pws = Array.from(document.querySelectorAll('input[type="password"]'));
        setV(pws[0], ${JSON.stringify(v2Pw)});
        setV(pws[1], ${JSON.stringify(v2Pw)});
        const chk = document.querySelector('input[type="checkbox"]');
        if (chk && !chk.checked) chk.click();
        await new Promise((r) => setTimeout(r, 300));
        Array.from(document.querySelectorAll('button[type="submit"], button')).find((b) => /create account|register|submit/i.test(b.textContent || '') && !b.disabled)?.click();
      })()`);
      await sleep(2500);
      const onVault = await waitForVaultView(page, v2Email, v2Pw, true);
      assert(onVault, 'V2 did not reach web vault view');
      created = await createItemsInWebVault(page, 'v2');
      await page.close();
    } finally {
      await chrome.stop().catch(() => {});
    }
  } finally {
    fs.rmSync(prof, { recursive: true, force: true });
  }
  assert(created === testItems.length, `V2 created ${created}/${testItems.length} items`);
  const res = await verifyAccountInBrowsers('v2', v2Email, v2Pw);
  const ok = res.failedDecrypts === 0 && res.checksumMismatch === 0 && res.browserResults.every((b) => b.missed.length === 0);
  record(
    '3a.vaultwarden_web_vault_v2',
    ok ? 'pass' : 'fail',
    `userKeyV=${res.userKeyV} hasV2Data=${res.hasV2Data} created=${created}/${testItems.length} failedDecrypts=${res.failedDecrypts} checksumPresent=${res.checksumPresent} rawOk=${res.checksumRawOk} mismatch=${res.checksumMismatch} browsers=${JSON.stringify(res.browserResults.map((b) => `${b.browser}:${b.matched}/${b.total}`))}${ok ? '' : ' missed=' + JSON.stringify(res.browserResults.filter((b) => b.missed.length))}`,
  );
} catch (err) {
  record('3a.vaultwarden_web_vault_v2', 'fail', String(err?.message || err));
}

// --- 3b: V1 account signed into real Web Vault 2026.11.5 UI (proves V1 uriChecksum!) ---
const v1Email = `wv-v1-qa-${Date.now()}@example.test`;
const v1Pw = 'WebVault-MadeUp-V1Pass-1!';
try {
  await registerV1Account(v1Email, v1Pw);
  const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-wv-v1-'));
  let created = 0;
  try {
    const chrome = await launchChrome(null, prof);
    try {
      const page = await chrome.openPage(`${VW_URL}/`);
      let ready = false;
      for (let i = 0; i < 60; i++) {
        ready = await page.evalJs(`Boolean(document.querySelector('input[type="email"]'))`).catch(() => false);
        if (ready) break;
        await sleep(250);
      }
      assert(ready, 'V1 web vault login screen did not render');
      await setInput(page, `document.querySelector('input[type="email"]')`, v1Email);
      await page.evalJs(`document.querySelector('button[type="submit"]')?.click()`);
      await sleep(1000);
      const onVault = await waitForVaultView(page, v1Email, v1Pw, true);
      assert(onVault, 'V1 did not reach web vault view');
      created = await createItemsInWebVault(page, 'v1');
      await page.close();
    } finally {
      await chrome.stop().catch(() => {});
    }
  } finally {
    fs.rmSync(prof, { recursive: true, force: true });
  }
  assert(created === testItems.length, `V1 created ${created}/${testItems.length} items`);
  const res = await verifyAccountInBrowsers('v1', v1Email, v1Pw);
  const ok = res.failedDecrypts === 0 && res.checksumMismatch === 0 && res.browserResults.every((b) => b.missed.length === 0);
  record(
    '3b.vaultwarden_web_vault_v1_checksum',
    ok ? 'pass' : 'fail',
    `userKeyV=${res.userKeyV} hasV2Data=${res.hasV2Data} created=${created}/${testItems.length} failedDecrypts=${res.failedDecrypts} checksumPresent=${res.checksumPresent} rawOk=${res.checksumRawOk} trimOk=${res.checksumTrimOk} mismatch=${res.checksumMismatch} browsers=${JSON.stringify(res.browserResults.map((b) => `${b.browser}:${b.matched}/${b.total}`))}${ok ? '' : ' missed=' + JSON.stringify(res.browserResults.filter((b) => b.missed.length))}`,
  );
} catch (err) {
  record('3b.vaultwarden_web_vault_v1_checksum', 'fail', String(err?.message || err));
}

if (OUT_JSON) {
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2));
}
fs.rmSync(bundlePath, { force: true });
const failed = report.checks.filter((c) => c.status === 'fail');
if (failed.length > 0) process.exit(1);
