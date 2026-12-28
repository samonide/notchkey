// Delta QA runner for notchkey PR 27 on 8f25a33 against real Vaultwarden 1.38.0 via delta-proxy.mjs.
// Covers:
//   - Check 2: sync during opening, copying, and 2FA code (with held-back sync answer):
//              member/item removed, viewPassword turned off, reprompt turned on.
//              New rules win; NEVER says "Vault is locked".
//   - Check 3: incomplete sync ({} or missing ciphers) preserves saved logins & Recent with plain message;
//              ciphers: [] is treated as a really empty vault.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from '../test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const DIST_FIREFOX = path.join(ROOT, 'dist', 'firefox');
const OUT = path.resolve(process.env.OUT_DIR || '/tmp/qa-out');
const CA_CERT = process.env.CA_CERT;
const FIXTURE = JSON.parse(fs.readFileSync(path.join(OUT, 'qa-fixture.json'), 'utf8'));
const PROXY_URL = 'https://localhost:8446';
const CONTROL_URL = 'http://127.0.0.1:8447';

const args = process.argv.slice(2);
const bIdx = args.indexOf('--browser');
const BROWSER = bIdx >= 0 && args[bIdx + 1] ? args[bIdx + 1] : 'chrome';

async function setProxyMode(mode, targetItemId = null, holdMs = 0) {
  const r = await fetch(`${CONTROL_URL}/mode`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ mode, targetItemId, holdMs }),
  });
  if (!r.ok) throw new Error(`setProxyMode failed: ${r.status}`);
}

async function releaseProxy() {
  await fetch(`${CONTROL_URL}/release`, { method: 'POST' }).catch(() => {});
}

function makeHeadlessExtCopy(srcDir, target) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `notchkey-qa27d-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['https://localhost/*', 'http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox') {
    const bgPath = path.join(tmpDir, 'background.js');
    const opener = `\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n`;
    fs.appendFileSync(bgPath, opener);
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

async function openChromeSession() {
  const extDir = makeHeadlessExtCopy(DIST_CHROME, 'chrome');
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27d-chrome-prof-'));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27d-chrome-home-'));
  ensureNssDb(homeDir);
  const proc = spawn(
    CHROME_BIN,
    ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--remote-debugging-port=0', `--user-data-dir=${userDir}`, 'about:blank'],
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
  for (let i = 0; i < 60; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    if (targetInfos.some((t) => t.type === 'service_worker' && t.url.includes(extId))) break;
    await sleep(100);
  }
  const { targetId } = await cdp.send('Target.createTarget', { url: `chrome-extension://${extId}/popup.html` });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Runtime.enable', {}, sessionId);
  await sleep(500);
  const evalJs = async (expr) => {
    const r = await cdp.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result?.value;
  };
  return {
    send: (msg) => evalJs(`chrome.runtime.sendMessage(${JSON.stringify(msg)})`),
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
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-qa27d-ff-prof-'));
  ensureFirefoxCertDb(profDir);
  fs.writeFileSync(
    path.join(profDir, 'user.js'),
    ['user_pref("security.enterprise_roots.enabled", true);', 'user_pref("dom.webdriver.enabled", false);'].join('\n') + '\n',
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
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
  let popupCtx = null;
  for (let i = 0; i < 60 && !popupCtx; i++) {
    const { contexts } = await bidi.send('browsingContext.getTree', {});
    const found = contexts.find((c) => c.url && c.url.includes('moz-extension://') && c.url.includes('popup.html'));
    if (found) popupCtx = found.context;
    else await sleep(150);
  }
  if (!popupCtx) throw new Error('Firefox popup.html tab did not open');
  await sleep(500);
  const evalJs = async (expr) => {
    const res = await bidi.send('script.evaluate', { expression: expr, target: { context: popupCtx }, awaitPromise: true, resultOwnership: 'none' });
    if (res.type === 'exception') throw new Error(res.exceptionDetails?.text || 'Firefox script exception');
    return unwrapBiDiValue(res.result);
  };
  return {
    send: (msg) => evalJs(`browser.runtime.sendMessage(${JSON.stringify(msg)})`),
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

function assertNotLocked(res, label) {
  if (!res) return;
  if (res.reason === 'locked' || /vault is locked/i.test(String(res.error || ''))) {
    throw new Error(`${label} wrongly said Vault is locked: ${JSON.stringify(res)}`);
  }
}

const results = { [BROWSER]: {} };
function record(check, status, detail) {
  results[BROWSER][check] = { status, detail };
  console.log(`[${BROWSER}] ${check}: ${status} - ${detail}`);
}

const user = FIXTURE.users['member-new'];
const sess = BROWSER === 'chrome' ? await openChromeSession() : await openFirefoxSession();

try {
  await setProxyMode('normal');
  const cRes = await sess.send({ type: 'connect', serverUrl: PROXY_URL, email: user.email, masterPassword: user.password, stayDuration: 'browser' });
  if (!cRes?.ok) throw new Error(`connect failed: ${cRes?.error}`);
  const sRes = await sess.send({ type: 'sync' });
  if (!sRes?.ok) throw new Error(`initial sync failed: ${sRes?.error}`);
  const target = sRes.state.items.find((i) => i.name === 'in-view');
  if (!target) throw new Error('in-view not found after initial sync');
  const itemCountNormal = sRes.state.items.length;
  await sess.send({ type: 'recordRecent', itemId: target.id });

  // Check 2: sync during open, copy, and 2FA code with held-back reply
  for (const [label, mode, checkAfter] of [
    [
      '2a-sync-during-read-removed',
      'remove-item',
      async (itemId) => {
        const d = await sess.send({ type: 'getItemDetail', itemId });
        const cp = await sess.send({ type: 'copyItemValue', itemId, target: { kind: 'password' } });
        const t = await sess.send({ type: 'getItemTotp', itemId });
        for (const [k, r] of [['detail', d], ['copyPw', cp], ['totp', t]]) {
          assertNotLocked(r, `after remove-item ${k}`);
          if (r?.ok || r?.reason !== 'not_found') throw new Error(`after remove-item ${k} expected not_found, got ${JSON.stringify(r)}`);
        }
        return 'detail/copy/totp all not_found, never locked';
      },
    ],
    [
      '2b-sync-during-read-viewPassword-off',
      'hide-password',
      async (itemId) => {
        const rev = await sess.send({ type: 'revealItemSecret', itemId, target: { kind: 'password' } });
        const cp = await sess.send({ type: 'copyItemValue', itemId, target: { kind: 'password' } });
        const t = await sess.send({ type: 'getItemTotp', itemId });
        assertNotLocked(rev, 'after hide-password reveal');
        assertNotLocked(cp, 'after hide-password copyPw');
        assertNotLocked(t, 'after hide-password totp');
        if (rev?.ok || rev?.reason !== 'view_password_denied') throw new Error(`expected view_password_denied on reveal, got ${JSON.stringify(rev)}`);
        if (cp?.ok || cp?.reason !== 'view_password_denied') throw new Error(`expected view_password_denied on copy, got ${JSON.stringify(cp)}`);
        if (!t?.ok) throw new Error(`TOTP should remain allowed when viewPassword=false, got ${JSON.stringify(t)}`);
        return 'reveal/copy password denied (view_password_denied), TOTP allowed, never locked';
      },
    ],
    [
      '2c-sync-during-read-reprompt-on',
      'add-reprompt',
      async (itemId) => {
        await sess.send({ type: 'clearReprompt', itemId });
        const rev = await sess.send({ type: 'revealItemSecret', itemId, target: { kind: 'password' } });
        const cp = await sess.send({ type: 'copyItemValue', itemId, target: { kind: 'password' } });
        const t = await sess.send({ type: 'getItemTotp', itemId });
        for (const [k, r] of [['reveal', rev], ['copyPw', cp], ['totp', t]]) {
          assertNotLocked(r, `after add-reprompt ${k}`);
          if (r?.ok || r?.reason !== 'reprompt_required') throw new Error(`expected reprompt_required on ${k}, got ${JSON.stringify(r)}`);
        }
        return 'reveal/copy/totp all reprompt_required, never locked';
      },
    ],
  ]) {
    try {
      // Restore normal state first
      await setProxyMode('normal');
      const rNorm = await sess.send({ type: 'sync' });
      if (!rNorm?.ok) throw new Error(`reset normal sync failed: ${rNorm?.error}`);

      await setProxyMode(mode, target.id, 600);
      const syncPromise = sess.send({ type: 'sync' });
      await sleep(30);
      const [detRes, copyRes, totpRes] = await Promise.all([
        sess.send({ type: 'getItemDetail', itemId: target.id }),
        sess.send({ type: 'copyItemValue', itemId: target.id, target: { kind: 'password' } }),
        sess.send({ type: 'getItemTotp', itemId: target.id }),
      ]);
      await sleep(100);
      await releaseProxy();
      const syncRes = await syncPromise;
      if (!syncRes?.ok) throw new Error(`held sync failed: ${syncRes?.error}`);

      assertNotLocked(detRes, `${label} inflight detail`);
      assertNotLocked(copyRes, `${label} inflight copyPw`);
      assertNotLocked(totpRes, `${label} inflight totp`);

      const afterDetail = await checkAfter(target.id);
      record(
        label,
        'PASS',
        `inflight(detail=${detRes?.ok ? 'ok' : detRes?.reason}, copy=${copyRes?.ok ? 'ok' : copyRes?.reason}, totp=${totpRes?.ok ? 'ok' : totpRes?.reason}); after: ${afterDetail}`,
      );
    } catch (e) {
      await releaseProxy();
      record(label, 'FAIL', e.message);
    }
  }

  // Check 3: incomplete sync ({} or missing ciphers) vs empty list (ciphers: [])
  try {
    await setProxyMode('normal');
    const rNorm = await sess.send({ type: 'sync' });
    if (!rNorm?.ok || rNorm.state.items.length !== itemCountNormal) {
      throw new Error(`normal restore mismatch: ok=${rNorm?.ok} count=${rNorm?.state?.items?.length} want=${itemCountNormal}`);
    }
    await sess.send({ type: 'recordRecent', itemId: target.id });

    // 3a: {}
    await setProxyMode('empty-obj');
    const rEmptyObj = await sess.send({ type: 'sync' });
    const stAfterEmptyObj = await sess.send({ type: 'getState' });
    if (!stAfterEmptyObj?.ok) throw new Error('getState failed after empty-obj sync');
    if (stAfterEmptyObj.state.items.length !== itemCountNormal) {
      throw new Error(`empty-obj wiped items: ${stAfterEmptyObj.state.items.length} != ${itemCountNormal}`);
    }
    if (!(stAfterEmptyObj.state.recentIds || []).includes(target.id)) {
      throw new Error('empty-obj wiped Recent');
    }
    const emptyObjNote = rEmptyObj?.state?.serverNote?.message || rEmptyObj?.error || '';
    if (!emptyObjNote) throw new Error(`empty-obj gave no plain message: ${JSON.stringify(rEmptyObj)}`);

    // 3b: missing ciphers field
    await setProxyMode('missing-ciphers');
    const rMissing = await sess.send({ type: 'sync' });
    const stAfterMissing = await sess.send({ type: 'getState' });
    if (stAfterMissing.state.items.length !== itemCountNormal) {
      throw new Error(`missing-ciphers wiped items: ${stAfterMissing.state.items.length} != ${itemCountNormal}`);
    }
    if (!(stAfterMissing.state.recentIds || []).includes(target.id)) {
      throw new Error('missing-ciphers wiped Recent');
    }
    const missingNote = rMissing?.state?.serverNote?.message || rMissing?.error || '';
    if (!missingNote) throw new Error(`missing-ciphers gave no plain message: ${JSON.stringify(rMissing)}`);

    // 3c: ciphers: [] is a really empty vault
    await setProxyMode('empty-ciphers');
    const rEmptyList = await sess.send({ type: 'sync' });
    if (!rEmptyList?.ok) throw new Error(`empty-ciphers sync failed: ${rEmptyList?.error}`);
    if (rEmptyList.state.items.length !== 0) {
      throw new Error(`empty-ciphers did not empty vault: ${rEmptyList.state.items.length}`);
    }
    if ((rEmptyList.state.recentIds || []).length !== 0) {
      throw new Error(`empty-ciphers did not clear Recent: ${rEmptyList.state.recentIds.length}`);
    }
    record(
      '3-incomplete-sync-vs-empty',
      'PASS',
      `{} kept ${itemCountNormal} items & Recent (msg="${emptyObjNote}"); missing ciphers kept ${itemCountNormal} items & Recent (msg="${missingNote}"); ciphers:[] cleared to 0`,
    );
  } catch (e) {
    record('3-incomplete-sync-vs-empty', 'FAIL', e.message);
  }
} finally {
  await setProxyMode('normal').catch(() => {});
  await sess.close();
}

fs.writeFileSync(path.join(OUT, `qa-delta-${BROWSER}.json`), JSON.stringify(results, null, 2) + '\n');
console.log('\n=== DELTA SUMMARY ===');
console.log(JSON.stringify(results, null, 2));
const anyFail = Object.values(results[BROWSER]).some((c) => c.status === 'FAIL');
process.exit(anyFail ? 1 : 0);
