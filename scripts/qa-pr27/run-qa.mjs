// Independent QA runner for notchkey PR 27 against REAL throwaway Vaultwarden 1.38.0.
// Tests all 7 points from the QA brief in real Chrome (CDP) and real Firefox (WebDriver BiDi).
// Never edits product code; only writes disposable temp copies of dist/<browser>.
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from '../test-browsers.mjs';

const args = process.argv.slice(2);
const bIdx = args.indexOf('--browser');
const TARGET_BROWSERS = bIdx >= 0 && args[bIdx + 1] ? [args[bIdx + 1]] : ['chrome', 'firefox'];

async function loadRecentHelper() {
  const out = path.join(ROOT, 'out', 'qa-pr27-recent-helper.mjs');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export { decryptRecentList } from './src/background/recent.ts';
        export { base64ToBytes } from './src/crypto/bytes.ts';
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
  return import(out);
}
const RECENT_HELPER = await loadRecentHelper();

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');
const OUT = path.resolve(process.env.OUT_DIR || '/tmp/qa-out');
const CA_CERT = process.env.CA_CERT;
const FIXTURE = JSON.parse(fs.readFileSync(path.join(OUT, 'qa-fixture.json'), 'utf8'));
const VW_URL = 'https://localhost:8443';
const BROKEN_ORG_URL = 'https://localhost:8445';
const BROKEN_ORG_NAME = 'Broken Key Org';
const BROKEN_CIPHER_ID = '88888888-8888-4888-8888-888888888888';

const allSecrets = [];
for (const u of Object.values(FIXTURE.users)) allSecrets.push(u.password);
for (const it of Object.values(FIXTURE.expected)) {
  if (it.password) allSecrets.push(it.password);
  if (it.hiddenFieldValue) allSecrets.push(it.hiddenFieldValue);
  if (it.totpSecret) allSecrets.push(it.totpSecret);
}
for (const it of Object.values(FIXTURE.personal)) {
  if (it.password) allSecrets.push(it.password);
}
const scrub = (s) => {
  let out = String(s ?? '');
  for (const sec of allSecrets) {
    if (sec && sec.length >= 6) out = out.split(sec).join('[REDACTED]');
  }
  return out;
};

function base32Decode(str) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = alpha.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function totpAt(secretB32, unixMs) {
  const key = base32Decode(secretB32);
  const counter = Math.floor(unixMs / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

function makeHeadlessExtCopy(srcDir, target) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-qa27-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['https://localhost/*', 'http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox') {
    const bgPath = path.join(tmpDir, 'background.js');
    const qaHook = `\n;(async()=>{const __qaBootId=Math.random().toString(36).slice(2);browser.runtime.onMessage.addListener((m)=>{if(m&&m.__qaPing===true)return Promise.resolve({bootId:__qaBootId});});try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n`;
    fs.appendFileSync(bgPath, qaHook);
  }
  return tmpDir;
}

function ensureNssDb(dir) {
  const nss = path.join(dir, '.pki', 'nssdb');
  if (!fs.existsSync(path.join(nss, 'cert9.db'))) {
    fs.mkdirSync(nss, { recursive: true });
    execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nss}`]);
    execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA_CERT, '-d', `sql:${nss}`]);
  }
}

function ensureFirefoxCertDb(profileDir) {
  fs.mkdirSync(profileDir, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${profileDir}`]);
  execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA_CERT, '-d', `sql:${profileDir}`]);
}

function containsSensitive(text, extraNeedles = []) {
  const s = String(text ?? '');
  const hits = [];
  for (const needle of [...allSecrets, ...extraNeedles]) {
    if (!needle || needle.length < 4) continue;
    if (s.includes(needle)) hits.push(needle === needle.trim() ? `[len=${needle.length}]` : '[match]');
  }
  return hits;
}

async function openChromeSession() {
  const extDir = makeHeadlessExtCopy(DIST_CHROME, 'chrome');
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27-chrome-prof-'));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27-chrome-home-'));
  ensureNssDb(homeDir);

  const proc = spawn(
    CHROME_BIN,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDir}`,
      'about:blank',
    ],
    { env: { ...process.env, HOME: homeDir }, stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let wsUrl = '';
  proc.stderr.on('data', (d) => {
    const m = d.toString().match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 20000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) throw new Error('Chrome did not start');

  const cdp = new CDP(wsUrl);
  await cdp.open();
  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });

  const pageLogs = [];
  const bgLogs = [];
  let bgSessionId = null;

  const attachBg = async () => {
    for (let i = 0; i < 60; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
      if (sw) {
        const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
        bgSessionId = sessionId;
        await cdp.send('Runtime.enable', {}, sessionId).catch(() => {});
        await cdp.send('Log.enable', {}, sessionId).catch(() => {});
        return sw;
      }
      await sleep(100);
    }
    return null;
  };

  cdp.onEvent = (msg) => {
    const target = msg.sessionId === bgSessionId ? bgLogs : pageLogs;
    if (msg.method === 'Runtime.consoleAPICalled') {
      const text = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
      target.push(`console.${msg.params.type}: ${text}`);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      const text = msg.params.exceptionDetails?.exception?.description || msg.params.exceptionDetails?.text || 'exception';
      target.push(`exception: ${text}`);
    } else if (msg.method === 'Log.entryAdded') {
      target.push(`log.${msg.params.entry?.level}: ${msg.params.entry?.text || ''}`);
    }
  };

  await attachBg();
  const { targetId } = await cdp.send('Target.createTarget', { url: `chrome-extension://${extId}/popup.html` });
  const { sessionId: pageSessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Runtime.enable', {}, pageSessionId);
  await cdp.send('Log.enable', {}, pageSessionId);
  await sleep(600);

  const evalJs = async (expr) => {
    const r = await cdp.send(
      'Runtime.evaluate',
      { expression: expr, awaitPromise: true, returnByValue: true },
      pageSessionId,
    );
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result?.value;
  };

  return {
    browser: 'chrome',
    extId,
    send: (msg) => evalJs(`chrome.runtime.sendMessage(${JSON.stringify(msg)})`),
    sendMany: (msgs) => evalJs(`Promise.all(${JSON.stringify(msgs)}.map(m => chrome.runtime.sendMessage(m).catch(e => ({ ok: false, error: String(e) }))))`),
    readStorage: () =>
      evalJs(`(async () => ({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null) }))()`),
    getLogs: () => ({ page: [...pageLogs], background: [...bgLogs] }),
    clearLogs: () => {
      pageLogs.length = 0;
      bgLogs.length = 0;
    },
    stopBackground: async () => {
      await cdp.send('ServiceWorker.enable', {}, pageSessionId).catch(() => {});
      const { targetInfos } = await cdp.send('Target.getTargets');
      const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(extId));
      if (!sw) return { stopped: false, detail: 'no service_worker target found before stop' };
      const oldId = sw.targetId;
      await cdp.send('Target.closeTarget', { targetId: oldId }).catch(() => {});
      await sleep(800);
      const after = await cdp.send('Target.getTargets');
      const stillSame = after.targetInfos.some((t) => t.targetId === oldId);
      bgSessionId = null;
      return { stopped: !stillSame, detail: stillSame ? 'same targetId still alive' : 'service worker target closed' };
    },
    close: async () => {
      try { cdp.close(); } catch {}
      proc.kill('SIGTERM');
      await sleep(300);
      for (const d of [extDir, userDir, homeDir]) {
        try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
      }
    },
  };
}

async function openFirefoxSession() {
  const extDir = makeHeadlessExtCopy(DIST_FIREFOX, 'firefox');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27-ff-prof-'));
  ensureFirefoxCertDb(profDir);
  fs.writeFileSync(
    path.join(profDir, 'user.js'),
    [
      'user_pref("security.enterprise_roots.enabled", true);',
      'user_pref("dom.webdriver.enabled", false);',
      'user_pref("extensions.background.idle.timeout", 500);',
    ].join('\n') + '\n',
  );

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--remote-debugging-port', '0', '-profile', profDir, 'about:blank'],
    { env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' }, stdio: ['ignore', 'ignore', 'pipe'] },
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

  const pageLogs = [];
  await bidi.send('session.subscribe', { events: ['log.entryAdded'] }).catch(() => {});
  bidi.onEvent = (msg) => {
    if (msg.method === 'log.entryAdded') {
      pageLogs.push(`${msg.params.type || 'log'}.${msg.params.level || ''}: ${msg.params.text || ''}`);
    }
  };

  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
  let popupCtx = null;
  for (let i = 0; i < 60 && !popupCtx; i++) {
    const { contexts } = await bidi.send('browsingContext.getTree', {});
    const found = contexts.find((c) => c.url && c.url.includes('moz-extension://') && c.url.includes('popup.html'));
    if (found) popupCtx = found.context;
    else await sleep(150);
  }
  if (!popupCtx) throw new Error('Firefox popup.html tab did not open');
  await sleep(600);

  const evalJs = async (expr) => {
    const res = await bidi.send('script.evaluate', {
      expression: expr,
      target: { context: popupCtx },
      awaitPromise: true,
      resultOwnership: 'none',
    });
    if (res.type === 'exception') {
      throw new Error(res.exceptionDetails?.text || 'Firefox script exception');
    }
    return unwrapBiDiValue(res.result);
  };

  return {
    browser: 'firefox',
    send: (msg) => evalJs(`browser.runtime.sendMessage(${JSON.stringify(msg)})`),
    sendMany: (msgs) => evalJs(`Promise.all(${JSON.stringify(msgs)}.map(m => browser.runtime.sendMessage(m).catch(e => ({ ok: false, error: String(e) }))))`),
    readStorage: () =>
      evalJs(`(async () => ({ local: await browser.storage.local.get(null), session: await browser.storage.session.get(null) }))()`),
    getLogs: () => ({ page: [...pageLogs], background: [] }),
    clearLogs: () => {
      pageLogs.length = 0;
    },
    stopBackground: async () => {
      const before = await evalJs(`browser.runtime.sendMessage({ __qaPing: true })`).catch(() => null);
      await sleep(3500);
      const after = await evalJs(`browser.runtime.sendMessage({ __qaPing: true })`).catch(() => null);
      if (before?.bootId && after?.bootId && before.bootId !== after.bootId) {
        return { stopped: true, detail: `event page restarted (idle.timeout=500ms, boot changed)` };
      }
      return {
        stopped: false,
        detail: `event page did not stop after 3.5s with extensions.background.idle.timeout=500 (same bootId)`,
      };
    },
    close: async () => {
      try { bidi.close(); } catch {}
      proc.kill('SIGTERM');
      await sleep(300);
      for (const d of [extDir, profDir]) {
        try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
      }
    },
  };
}

const results = {};
function record(browser, check, status, detail) {
  results[browser] ||= {};
  results[browser][check] = { status, detail: scrub(detail) };
  console.log(`[${browser}] ${check}: ${status} - ${scrub(detail)}`);
}

async function connectUser(sess, serverUrl, user) {
  const res = await sess.send({
    type: 'connect',
    serverUrl,
    email: user.email,
    masterPassword: user.password,
    stayDuration: 'browser',
  });
  if (!res?.ok) throw new Error(`connect failed for ${user.email}: ${res?.error || 'unknown'}`);
  const syn = await sess.send({ type: 'sync' });
  if (!syn?.ok) throw new Error(`sync after connect failed for ${user.email}: ${syn?.error || 'unknown'}`);
  return syn.state;
}

async function verifyMemberShared(sess, accountLabel, user) {
  const notes = [];
  const state = await connectUser(sess, VW_URL, user);
  const orgName = FIXTURE.org.name;
  const expNames = Object.keys(FIXTURE.expected);

  // Check organizations summary has no keys
  const orgEntry = (state.organizations || []).find((o) => o.name === orgName);
  if (!orgEntry || orgEntry.state !== 'open') {
    throw new Error(`${accountLabel}: org "${orgName}" missing or not open: ${JSON.stringify(state.organizations)}`);
  }
  if ('key' in orgEntry) throw new Error(`${accountLabel}: org summary leaked key field`);

  // Check shared items listed with org name
  const byName = new Map();
  for (const it of state.items || []) {
    byName.set(it.name, it);
  }
  for (const name of expNames) {
    const it = byName.get(name);
    if (!it) throw new Error(`${accountLabel}: missing shared item "${name}"`);
    if (!it.shared || it.organisation !== orgName) {
      throw new Error(`${accountLabel}: item "${name}" bad shared metadata: shared=${it.shared}, org=${it.organisation}`);
    }
  }

  // Search and site match via queryCore
  for (const name of ['in-view', 'web-shared-login']) {
    const exp = FIXTURE.expected[name];
    const it = byName.get(name);
    const searchRes = await sess.send({ type: 'queryCore', query: name });
    if (!searchRes?.coreAvailable || !searchRes.matches.some((m) => m.id === it.id)) {
      throw new Error(`${accountLabel}: search missed "${name}" (${JSON.stringify(searchRes)})`);
    }
    const siteRes = await sess.send({ type: 'queryCore', pageUrl: exp.uri, pageOnly: true });
    if (!siteRes?.coreAvailable || !siteRes.matches.some((m) => m.id === it.id)) {
      throw new Error(`${accountLabel}: site match missed "${name}" on ${exp.uri} (${JSON.stringify(siteRes)})`);
    }
  }

  // Verify username, password, and 2FA code for in-view and username/password for web-shared-login
  for (const name of ['in-view', 'web-shared-login']) {
    const exp = FIXTURE.expected[name];
    const it = byName.get(name);
    const detailRes = await sess.send({ type: 'getItemDetail', itemId: it.id });
    if (!detailRes?.ok) throw new Error(`${accountLabel}: getItemDetail failed for ${name}: ${detailRes?.reason} ${detailRes?.error}`);
    if (detailRes.detail.username !== exp.username) throw new Error(`${accountLabel}: username mismatch for ${name}`);
    const pwRes = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
    if (!pwRes?.ok || pwRes.value !== exp.password) throw new Error(`${accountLabel}: password mismatch for ${name}`);
    const cpUser = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'username' } });
    if (!cpUser?.ok || cpUser.value !== exp.username) throw new Error(`${accountLabel}: copy username mismatch for ${name}`);
    const cpPw = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'password' } });
    if (!cpPw?.ok || cpPw.value !== exp.password) throw new Error(`${accountLabel}: copy password mismatch for ${name}`);
    if (exp.totpSecret) {
      const tRes = await sess.send({ type: 'getItemTotp', itemId: it.id });
      if (!tRes?.ok) throw new Error(`${accountLabel}: getItemTotp failed for ${name}: ${tRes?.reason} ${tRes?.error}`);
      const wantCode = totpAt(exp.totpSecret, tRes.validUntil - 1000);
      if (tRes.code !== wantCode) throw new Error(`${accountLabel}: TOTP mismatch for ${name}`);
      const cpTotp = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'totp' } });
      if (!cpTotp?.ok || cpTotp.value !== totpAt(exp.totpSecret, cpTotp.validUntil - 1000)) {
        throw new Error(`${accountLabel}: copy TOTP mismatch for ${name}`);
      }
    }
  }
  notes.push(`${accountLabel}(pk=${user.privateKeyPrefix}): ${expNames.length} shared items OK`);
  return { byName, notes: notes.join('; ') };
}

async function runCheck2(sess, byName) {
  for (const name of ['in-nopass', 'in-edit-nopass']) {
    const exp = FIXTURE.expected[name];
    const it = byName.get(name);
    const tRes = await sess.send({ type: 'getItemTotp', itemId: it.id });
    if (!tRes?.ok || tRes.code !== totpAt(exp.totpSecret, tRes.validUntil - 1000)) {
      throw new Error(`${name}: TOTP should be allowed when viewPassword=false, got ${JSON.stringify(tRes)}`);
    }
    const cpTotp = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'totp' } });
    if (!cpTotp?.ok) throw new Error(`${name}: copy TOTP should be allowed, got ${cpTotp?.reason}`);

    const pwRev = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
    if (pwRev?.ok || pwRev?.reason !== 'view_password_denied') {
      throw new Error(`${name}: reveal password should be refused (view_password_denied), got ${JSON.stringify(pwRev)}`);
    }
    const pwCopy = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'password' } });
    if (pwCopy?.ok || pwCopy?.reason !== 'view_password_denied') {
      throw new Error(`${name}: copy password should be refused, got ${JSON.stringify(pwCopy)}`);
    }
    const fRev = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'field', index: 0 } });
    if (fRev?.ok || fRev?.reason !== 'view_password_denied') {
      throw new Error(`${name}: reveal hidden field should be refused, got ${JSON.stringify(fRev)}`);
    }
    const fCopy = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'field', index: 0 } });
    if (fCopy?.ok || fCopy?.reason !== 'view_password_denied') {
      throw new Error(`${name}: copy hidden field should be refused, got ${JSON.stringify(fCopy)}`);
    }
  }
  // Sanity: in-both-view has viewPassword=true so password + hidden field must work
  const both = byName.get('in-both-view');
  const bothExp = FIXTURE.expected['in-both-view'];
  const bp = await sess.send({ type: 'revealItemSecret', itemId: both.id, target: { kind: 'password' } });
  const bf = await sess.send({ type: 'revealItemSecret', itemId: both.id, target: { kind: 'field', index: 0 } });
  if (!bp?.ok || bp.value !== bothExp.password) throw new Error('in-both-view password should be allowed');
  if (!bf?.ok || bf.value !== bothExp.hiddenFieldValue) throw new Error('in-both-view hidden field should be allowed');
  return 'in-nopass & in-edit-nopass refused password/hidden field and allowed TOTP; in-both-view allowed';
}

async function runCheck3(sess, byName, user) {
  const it = byName.get('in-reprompt');
  const exp = FIXTURE.expected['in-reprompt'];
  await sess.send({ type: 'clearReprompt', itemId: it.id });

  const pwBefore = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
  const cpPwBefore = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'password' } });
  const tBefore = await sess.send({ type: 'getItemTotp', itemId: it.id });
  const cpTBefore = await sess.send({ type: 'copyItemValue', itemId: it.id, target: { kind: 'totp' } });
  const fBefore = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'field', index: 0 } });
  for (const [label, r] of [['reveal pw', pwBefore], ['copy pw', cpPwBefore], ['totp', tBefore], ['copy totp', cpTBefore], ['field', fBefore]]) {
    if (r?.ok || r?.reason !== 'reprompt_required') {
      throw new Error(`${label} leaked before reprompt: ${JSON.stringify(r)}`);
    }
  }
  const wrong = await sess.send({ type: 'verifyReprompt', itemId: it.id, masterPassword: 'wrong-password-123' });
  if (wrong?.ok) throw new Error('wrong master password accepted by verifyReprompt');
  if (wrong?.reason === 'rate_limited' || wrong?.retryAfterMs) {
    await sleep((wrong.retryAfterMs || 1000) + 150);
  } else {
    await sleep(1200);
  }

  let ok = await sess.send({ type: 'verifyReprompt', itemId: it.id, masterPassword: user.password });
  if (!ok?.ok && ok?.reason === 'rate_limited') {
    await sleep((ok.retryAfterMs || 1000) + 200);
    ok = await sess.send({ type: 'verifyReprompt', itemId: it.id, masterPassword: user.password });
  }
  if (!ok?.ok) throw new Error(`verifyReprompt failed with right password: ${JSON.stringify(ok)}`);

  const pwAfter = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
  const tAfter = await sess.send({ type: 'getItemTotp', itemId: it.id });
  const fAfter = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'field', index: 0 } });
  if (!pwAfter?.ok || pwAfter.value !== exp.password) throw new Error('password wrong after reprompt');
  if (!tAfter?.ok || tAfter.code !== totpAt(exp.totpSecret, tAfter.validUntil - 1000)) throw new Error('TOTP wrong after reprompt');
  if (!fAfter?.ok || fAfter.value !== exp.hiddenFieldValue) throw new Error('hidden field wrong after reprompt');

  await sess.send({ type: 'clearReprompt', itemId: it.id });
  const afterClear = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
  if (afterClear?.ok || afterClear?.reason !== 'reprompt_required') throw new Error('clearReprompt did not re-lock item');
  return 'blocked before reprompt, wrong password refused, right password unlocked, clearReprompt re-locked';
}

async function runCheck7(sess, byName) {
  const stop = await sess.stopBackground();
  if (sess.browser === 'firefox' && !stop.stopped) {
    return `not tested: ${stop.detail}`;
  }
  if (!stop.stopped) {
    throw new Error(`could not stop background: ${stop.detail}`);
  }
  const it = byName.get('in-view');
  const exp = FIXTURE.expected['in-view'];
  const st = await sess.send({ type: 'getState' });
  if (!st?.ok || st.state.screen !== 'unlocked') throw new Error(`after wake state=${st?.state?.screen}`);
  const q = await sess.send({ type: 'queryCore', query: 'in-view' });
  if (!q?.coreAvailable || !q.matches.some((m) => m.id === it.id)) throw new Error('after wake search missed in-view');
  const pw = await sess.send({ type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } });
  if (!pw?.ok || pw.value !== exp.password) throw new Error('after wake password reveal failed');
  const t = await sess.send({ type: 'getItemTotp', itemId: it.id });
  if (!t?.ok || t.code !== totpAt(exp.totpSecret, t.validUntil - 1000)) throw new Error('after wake TOTP failed');
  return `${stop.detail}; state, search, password and TOTP worked without sync`;
}

function findNamedHits(obj, labeledNeedles) {
  const s = JSON.stringify(obj ?? '');
  const hits = [];
  for (const [label, needle] of labeledNeedles) {
    if (needle && needle.length >= 4 && s.includes(needle)) hits.push(label);
  }
  return hits;
}

async function checkLockedState(sess, itemId, label, labeledNeedles) {
  const det = await sess.send({ type: 'getItemDetail', itemId });
  const rev = await sess.send({ type: 'revealItemSecret', itemId, target: { kind: 'password' } });
  const cp = await sess.send({ type: 'copyItemValue', itemId, target: { kind: 'password' } });
  const totp = await sess.send({ type: 'getItemTotp', itemId });
  const q = await sess.send({ type: 'queryCore', query: 'in-view' });
  for (const [k, r] of [['getItemDetail', det], ['revealItemSecret', rev], ['copyItemValue', cp], ['getItemTotp', totp]]) {
    if (r?.ok || r?.reason !== 'locked') throw new Error(`${label}: ${k} answered while locked: ${JSON.stringify(r)}`);
  }
  if (q?.coreAvailable) throw new Error(`${label}: queryCore available while locked`);

  const storage = await sess.readStorage();
  const localHits = findNamedHits(storage?.local, labeledNeedles);
  const sessionHits = findNamedHits(storage?.session, labeledNeedles);
  const logs = sess.getLogs();
  const pageLogHits = findNamedHits(logs.page, labeledNeedles);
  const bgLogHits = findNamedHits(logs.background, labeledNeedles);
  const secretHits = [
    ...localHits.filter((h) => h !== 'org-name').map((h) => `local:${h}`),
    ...sessionHits.map((h) => `session:${h}`),
    ...pageLogHits.map((h) => `pageLog:${h}`),
    ...bgLogHits.map((h) => `bgLog:${h}`),
  ];
  return {
    secretHits,
    orgNameInLocal: localHits.includes('org-name'),
    bgLogCount: logs.background.length,
    pageLogCount: logs.page.length,
    sessionKeyCount: Object.keys(storage?.session || {}).length,
  };
}

async function runCheck6(sess, byName, user) {
  const it = byName.get('in-view');
  const labeledNeedles = [
    ...allSecrets.map((s, idx) => [`secret#${idx}`, s]),
    ['item-name:in-view', 'in-view'],
    ['item-name:web-shared-login', 'web-shared-login'],
    ['org-name', 'Alpha Org'],
  ];

  // 6a. Lock in the middle of opening
  const inflightLock = await sess.sendMany([
    { type: 'getItemDetail', itemId: it.id },
    { type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } },
    { type: 'getItemTotp', itemId: it.id },
    { type: 'lock' },
  ]);
  const lockRes = inflightLock[3];
  if (!lockRes?.ok || lockRes.state.screen !== 'locked') throw new Error('lock failed');
  const lockCheck = await checkLockedState(sess, it.id, 'lock', labeledNeedles);

  // Unlock back
  const unl = await sess.send({ type: 'unlock', masterPassword: user.password, stayDuration: 'browser' });
  if (!unl?.ok || unl.state.screen !== 'unlocked') throw new Error('unlock after lock failed');

  // 6b. Sign out in the middle of opening
  const inflightOut = await sess.sendMany([
    { type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } },
    { type: 'signOut' },
  ]);
  if (!inflightOut[1]?.ok || inflightOut[1].state.screen !== 'setup') throw new Error('signOut failed');
  const outCheck = await checkLockedState(sess, it.id, 'signOut', labeledNeedles);

  // Reconnect for resetLocal test
  await connectUser(sess, VW_URL, user);

  // 6c. Reset in the middle of opening
  const inflightReset = await sess.sendMany([
    { type: 'revealItemSecret', itemId: it.id, target: { kind: 'password' } },
    { type: 'resetLocal' },
  ]);
  if (!inflightReset[1]?.ok || inflightReset[1].state.screen !== 'setup') throw new Error('resetLocal failed');
  const resetCheck = await checkLockedState(sess, it.id, 'resetLocal', labeledNeedles);

  const badHits = [
    ...lockCheck.secretHits.map((x) => `lock(${x})`),
    ...outCheck.secretHits.map((x) => `signOut(${x})`),
    ...resetCheck.secretHits.map((x) => `reset(${x})`),
  ];
  if (outCheck.orgNameInLocal) badHits.push('signOut(local:org-name)');
  if (resetCheck.orgNameInLocal) badHits.push('reset(local:org-name)');
  if (resetCheck.sessionKeyCount > 0) badHits.push(`reset(sessionKeys=${resetCheck.sessionKeyCount})`);
  if (badHits.length > 0) {
    throw new Error(`leaks found: ${badHits.join(', ')}`);
  }
  return `lock/signOut/resetLocal (incl. mid-open) OK; no key/item-name/password in storage or console (pageLogs=${resetCheck.pageLogCount}, bgLogs=${resetCheck.bgLogCount})`;
}

async function runCheck5(browserName, user, personalExp) {
  const sess = browserName === 'chrome' ? await openChromeSession() : await openFirefoxSession();
  try {
    const state = await connectUser(sess, BROKEN_ORG_URL, user);
    const alpha = (state.organizations || []).find((o) => o.name === FIXTURE.org.name);
    const broken = (state.organizations || []).find((o) => o.name === BROKEN_ORG_NAME);
    if (!alpha || alpha.state !== 'open') throw new Error(`good org not open: ${JSON.stringify(alpha)}`);
    if (!broken || broken.state !== 'closed') throw new Error(`broken org not closed: ${JSON.stringify(broken)}`);
    const expectedMsgSub = `Can`;
    if (!broken.message || !broken.message.includes(BROKEN_ORG_NAME) || !broken.message.includes(expectedMsgSub)) {
      throw new Error(`broken org message unexpected: ${JSON.stringify(broken.message)}`);
    }

    const alphaItem = state.items.find((i) => i.name === 'in-view');
    const personalItem = state.items.find((i) => i.name === personalExp.name);
    const brokenItem = state.items.find((i) => i.id === BROKEN_CIPHER_ID);
    if (!alphaItem) throw new Error('good org item missing');
    if (!personalItem) throw new Error('personal item missing');
    if (!brokenItem || brokenItem.sharedState !== 'closed') throw new Error(`broken item not marked closed: ${JSON.stringify(brokenItem)}`);

    const aPw = await sess.send({ type: 'revealItemSecret', itemId: alphaItem.id, target: { kind: 'password' } });
    if (!aPw?.ok || aPw.value !== FIXTURE.expected['in-view'].password) throw new Error('good org password failed');
    const pPw = await sess.send({ type: 'revealItemSecret', itemId: personalItem.id, target: { kind: 'password' } });
    if (!pPw?.ok || pPw.value !== personalExp.password) throw new Error('personal password failed');

    const bDet = await sess.send({ type: 'getItemDetail', itemId: BROKEN_CIPHER_ID });
    if (bDet?.ok) throw new Error('broken org item unexpectedly opened');
    return `good org & personal OK; broken org closed with "${broken.message}"`;
  } finally {
    await sess.close();
  }
}

async function testBrowser(browserName) {
  console.log(`\n=== Testing ${browserName} ===`);

  // Check 1, 2, 3, 7, 6 on member-new (V2 account)
  const sNew = browserName === 'chrome' ? await openChromeSession() : await openFirefoxSession();
  let newByName;
  try {
    const r1New = await verifyMemberShared(sNew, 'member-new', FIXTURE.users['member-new']);
    newByName = r1New.byName;

    // Also test member-old (V1 account) in a separate session for Check 1
    const sOld1 = browserName === 'chrome' ? await openChromeSession() : await openFirefoxSession();
    let r1Old;
    try {
      r1Old = await verifyMemberShared(sOld1, 'member-old', FIXTURE.users['member-old']);
    } finally {
      await sOld1.close();
    }
    record(browserName, '1-member-list-search-match-values', 'PASS', `${r1New.notes} | ${r1Old.notes}`);

    try {
      const d2 = await runCheck2(sNew, newByName);
      record(browserName, '2-viewPassword-false', 'PASS', d2);
    } catch (e) {
      record(browserName, '2-viewPassword-false', 'FAIL', e.message);
    }

    try {
      const d3 = await runCheck3(sNew, newByName, FIXTURE.users['member-new']);
      record(browserName, '3-reprompt', 'PASS', d3);
    } catch (e) {
      record(browserName, '3-reprompt', 'FAIL', e.message);
    }

    try {
      const d7 = await runCheck7(sNew, newByName);
      record(browserName, '7-bg-stop-wake', d7.startsWith('not tested') ? 'NOT TESTED' : 'PASS', d7);
    } catch (e) {
      record(browserName, '7-bg-stop-wake', 'FAIL', e.message);
    }

    try {
      const d6 = await runCheck6(sNew, newByName, FIXTURE.users['member-new']);
      record(browserName, '6-lock-signout-reset', 'PASS', d6);
    } catch (e) {
      record(browserName, '6-lock-signout-reset', 'FAIL', e.message);
    }
  } catch (e) {
    record(browserName, '1-member-list-search-match-values', 'FAIL', e.message);
  } finally {
    await sNew.close();
  }

  // Check 5 (two orgs, one broken key)
  try {
    const d5 = await runCheck5(browserName, FIXTURE.users['member-new'], FIXTURE.personal['member-new']);
    record(browserName, '5-broken-org-key', 'PASS', d5);
  } catch (e) {
    record(browserName, '5-broken-org-key', 'FAIL', e.message);
  }
}

// Keep two live browser sessions open for Check 4 (revoke member-new, remove member-old)
async function readDecryptedRecentOnDisk(sess) {
  const st = await sess.readStorage();
  const rawRecent = st?.local?.recentUsed;
  if (rawRecent === undefined) return { present: false, ids: [] };
  const acct = st?.local?.account;
  const keyB64 = st?.session?.userKeyB64;
  const keyVer = st?.session?.userKeyVersion;
  if (!acct || !keyB64 || !keyVer) throw new Error('missing account/session key to decrypt recentUsed');
  const decoded = await RECENT_HELPER.decryptRecentList(
    rawRecent,
    { version: keyVer, rawKey: RECENT_HELPER.base64ToBytes(keyB64) },
    { serverUrl: acct.serverUrl, email: acct.email, deviceId: acct.deviceId },
  );
  return { present: true, ids: decoded.map((e) => e.id) };
}

async function prepareForCheck4(browserName, userKey) {
  const sess = browserName === 'chrome' ? await openChromeSession() : await openFirefoxSession();
  const st = await connectUser(sess, VW_URL, FIXTURE.users[userKey]);
  const it = st.items.find((i) => i.name === 'in-view');
  if (!it) throw new Error(`${browserName}/${userKey}: in-view not found before removal`);
  await sess.send({ type: 'recordRecent', itemId: it.id });
  const after = await sess.send({ type: 'getState' });
  if (!(after.state.recentIds || []).includes(it.id)) {
    throw new Error(`${browserName}/${userKey}: recentIds did not record in-view`);
  }
  const diskBefore = await readDecryptedRecentOnDisk(sess);
  if (!diskBefore.ids.includes(it.id)) {
    throw new Error(`${browserName}/${userKey}: decrypted recentUsed on disk did not contain in-view before removal`);
  }
  return { sess, itemId: it.id, uri: FIXTURE.expected['in-view'].uri, diskBeforeCount: diskBefore.ids.length };
}

async function verifyGoneAfterSync(handle, browserName, label) {
  const { sess, itemId, uri, diskBeforeCount } = handle;
  const syn = await sess.send({ type: 'sync' });
  if (!syn?.ok) throw new Error(`${label}: sync failed: ${syn?.error}`);
  const st = syn.state;
  const remainingShared = (st.items || []).filter((i) => i.shared);
  if (remainingShared.length > 0) throw new Error(`${label}: ${remainingShared.length} shared items remained`);
  if ((st.recentIds || []).includes(itemId)) throw new Error(`${label}: shared item still in recentIds`);
  const diskAfter = await readDecryptedRecentOnDisk(sess);
  if (diskAfter.ids.includes(itemId)) {
    throw new Error(`${label}: removed shared item ID still present in decrypted storage.local.recentUsed on disk`);
  }
  const q = await sess.send({ type: 'queryCore', query: 'in-view' });
  if (q.matches?.some((m) => m.id === itemId)) throw new Error(`${label}: shared item still in search results`);
  const s = await sess.send({ type: 'queryCore', pageUrl: uri, pageOnly: true });
  if (s.matches?.some((m) => m.id === itemId)) throw new Error(`${label}: shared item still in site matches`);
  const det = await sess.send({ type: 'getItemDetail', itemId });
  if (det?.ok) throw new Error(`${label}: removed shared item still opened`);
  return `${label}: items, search, site match, recentIds, and decrypted recentUsed on disk gone (${diskBeforeCount} -> ${diskAfter.ids.length})`;
}

for (const b of TARGET_BROWSERS) {
  await testBrowser(b);
}

console.log('\n=== Check 4: revoke member-new & remove member-old ===');
const c4Handles = {};
for (const b of TARGET_BROWSERS) {
  c4Handles[`${b}-new`] = await prepareForCheck4(b, 'member-new');
  c4Handles[`${b}-old`] = await prepareForCheck4(b, 'member-old');
}

execFileSync('node', [path.join(import.meta.dirname, 'setup-vw.mjs')], {
  env: { ...process.env, MODE: 'revoke-new', OUT_DIR: OUT },
  stdio: 'inherit',
});
for (const b of TARGET_BROWSERS) {
  try {
    const d = await verifyGoneAfterSync(c4Handles[`${b}-new`], b, 'revoked(member-new)');
    results[b]['4-revoke-member'] = { status: 'PASS', detail: d };
    console.log(`[${b}] 4-revoke-member: PASS - ${d}`);
  } catch (e) {
    results[b]['4-revoke-member'] = { status: 'FAIL', detail: scrub(e.message) };
    console.log(`[${b}] 4-revoke-member: FAIL - ${scrub(e.message)}`);
  } finally {
    await c4Handles[`${b}-new`].sess.close();
  }
}

execFileSync('node', [path.join(import.meta.dirname, 'setup-vw.mjs')], {
  env: { ...process.env, MODE: 'remove-old', OUT_DIR: OUT },
  stdio: 'inherit',
});
for (const b of TARGET_BROWSERS) {
  try {
    const d = await verifyGoneAfterSync(c4Handles[`${b}-old`], b, 'removed(member-old)');
    results[b]['4-remove-member'] = { status: 'PASS', detail: d };
    console.log(`[${b}] 4-remove-member: PASS - ${d}`);
  } catch (e) {
    results[b]['4-remove-member'] = { status: 'FAIL', detail: scrub(e.message) };
    console.log(`[${b}] 4-remove-member: FAIL - ${scrub(e.message)}`);
  } finally {
    await c4Handles[`${b}-old`].sess.close();
  }
}

fs.writeFileSync(path.join(OUT, 'qa-report.json'), JSON.stringify(results, null, 2) + '\n');
console.log('\n=== SUMMARY ===');
console.log(JSON.stringify(results, null, 2));

const anyFail = Object.values(results).some((b) => Object.values(b).some((c) => c.status === 'FAIL'));
process.exit(anyFail ? 1 : 0);
