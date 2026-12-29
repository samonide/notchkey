import * as esbuild from 'esbuild';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  connectInPopup,
  DIST_FIREFOX,
  launchFirefox,
  makeTestExtCopy,
  waitFor,
} from './test-popup-2d2.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const EMAIL = 'shared2f@example.test';
const PASSWORD = 'Shared2f-Master-Password!';
const KDF = { kdf: 0, kdfIterations: 600000 };
const HOST = 'github.com';

async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'spike-forced-crypto.mjs');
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
  const wrapOrg = async (k) => {
    const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pair.publicKey, c.toArrayBuffer(k));
    return `4.${c.bytesToBase64(new Uint8Array(ct))}`;
  };
  const orgLab = c.randomBytes(64);
  const makeUri = async (uri, key) => {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.toArrayBuffer(c.utf8ToBytes(uri))));
    return { uri: await enc(uri, key), uriChecksum: await enc(c.bytesToBase64(digest), key), match: 1 };
  };
  const makeSharedLogin = async (orgId, orgKey, id, name, username, password, uri, extra = {}) => ({
    id,
    type: 1,
    organizationId: orgId,
    reprompt: 0,
    viewPassword: true,
    name: await enc(name, orgKey),
    login: {
      username: await enc(username, orgKey),
      password: await enc(password, orgKey),
      uris: uri ? [await makeUri(uri, orgKey)] : [],
      ...(extra.totp ? { totp: await enc(extra.totp, orgKey) } : {}),
    },
  });
  const sharedGh = await makeSharedLogin(
    'org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', 'Shared-Lab-Pass-2f!',
    `https://${HOST}/login`, { totp: 'JBSWY3DPEHPK3PXP' },
  );
  const sharedGrafana = await makeSharedLogin(
    'org-lab', orgLab, 's-grafana', 'Grafana', 'ops@holt.example', 'Shared-Lab-Pass-2f!',
    'https://grafana.holt.internal',
  );
  const orgs = [{ id: 'org-lab', name: 'Holt Homelab', status: 2, enabled: true, key: await wrapOrg(orgLab) }];
  return {
    wrappedUserKey,
    syncOpen: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGh, sharedGrafana] },
    syncRemoved: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGrafana] },
  };
}

function startMockServer(fixture) {
  let currentSync = fixture.syncOpen;
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      if (url === '/paste-probe') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!doctype html><input id="clip" autofocus>');
        return;
      }
      if (url === '/identity/accounts/prelogin') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(KDF));
        return;
      }
      if (url === '/identity/connect/token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          access_token: 'mock-access', refresh_token: 'mock-refresh', expires_in: 3600,
          token_type: 'Bearer', Key: fixture.wrappedUserKey, Kdf: KDF.kdf, KdfIterations: KDF.kdfIterations,
        }));
        return;
      }
      if (url === '/api/sync') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(currentSync));
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        setSync(payload) { currentSync = payload; },
        close() { return new Promise((r) => server.close(r)); },
      });
    });
  });
}

const INSTALL_HOOKS = `(() => {
  if (window.__spikeHooks) return;
  const api = globalThis.browser || globalThis.chrome;
  const origSend = api.runtime.sendMessage.bind(api.runtime);
  window.__spikeOrigSend = origSend;
  window.__spikeHold = null; // { match: (msg) => bool, release: () => void, armed: bool, released: bool, held: bool }
  window.__spikeLog = null;

  const desc = (el) => {
    if (!el) return null;
    if (el === window) return 'window';
    if (el === document) return 'document';
    const act = el.closest?.('[data-act]')?.dataset?.act;
    return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\\s+/).slice(0,2).join('.') : '') + (act ? '[act=' + act + ']' : '');
  };

  window.__spikeStartLog = (selector) => {
    const target0 = document.querySelector(selector);
    const log = { t0: performance.now(), selector, target0Connected: Boolean(target0?.isConnected), events: [], mutations: [], releasedAt: null, sameElAtUp: null, sameElAfter: null };
    window.__spikeLog = log;
    window.__spikeTarget0 = target0;
    const obs = new MutationObserver((recs) => {
      const now = +(performance.now() - log.t0).toFixed(2);
      for (const r of recs) {
        const added = [...r.addedNodes].filter((n) => n.nodeType === 1).map((n) => n.id || n.className?.toString().split(' ')[0] || n.tagName);
        const removed = [...r.removedNodes].filter((n) => n.nodeType === 1).map((n) => n.id || n.className?.toString().split(' ')[0] || n.tagName);
        if (added.length || removed.length) {
          log.mutations.push({ t: now, target: desc(r.target), added: added.slice(0, 5), removed: removed.slice(0, 5), target0Connected: Boolean(window.__spikeTarget0?.isConnected), sameNow: document.querySelector(selector) === window.__spikeTarget0 });
        }
      }
    });
    obs.observe(document.getElementById('app'), { childList: true, subtree: true });
    log._obs = obs;
  };

  window.__spikeStopLog = () => {
    const log = window.__spikeLog;
    if (!log) return null;
    log._obs?.disconnect();
    log.sameElAfter = document.querySelector(log.selector) === window.__spikeTarget0;
    log.target0ConnectedAfter = Boolean(window.__spikeTarget0?.isConnected);
    return {
      selector: log.selector,
      events: log.events,
      mutationsCount: log.mutations.length,
      mutations: log.mutations.slice(0, 20),
      releasedAt: log.releasedAt,
      sameElAtUp: log.sameElAtUp,
      sameElAfter: log.sameElAfter,
      target0ConnectedAfter: log.target0ConnectedAfter,
    };
  };

  for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
    window.addEventListener(type, (e) => {
      const log = window.__spikeLog;
      if (log) {
        const now = +(performance.now() - log.t0).toFixed(2);
        const cur = document.querySelector(log.selector);
        const sameTarget = e.target === window.__spikeTarget0 || window.__spikeTarget0?.contains?.(e.target);
        if (type === 'pointerup' || type === 'mouseup') log.sameElAtUp = cur === window.__spikeTarget0;
        log.events.push({ t: now, type, target: desc(e.target), sameTarget, target0Connected: Boolean(window.__spikeTarget0?.isConnected), curEqTarget0: cur === window.__spikeTarget0 });
      }
      if (type === 'pointerdown' && window.__spikeHold?.armed && !window.__spikeHold.released) {
        const h = window.__spikeHold;
        const matchedTarget = e.target?.closest?.(h.selector);
        if (matchedTarget) {
          h.downFired = true;
          // Release held redraw shortly after pointerdown so it lands strictly before pointerup
          setTimeout(() => {
            if (!h.released) {
              h.released = true;
              if (window.__spikeLog) window.__spikeLog.releasedAt = +(performance.now() - window.__spikeLog.t0).toFixed(2);
              h.release?.();
            }
          }, 15);
        }
      }
    }, true);
  }

  api.runtime.sendMessage = (msg) => {
    const h = window.__spikeHold;
    if (h && h.armed && !h.held && h.msgType === msg?.type) {
      h.held = true;
      return new Promise((resolve, reject) => {
        const p = origSend(msg);
        let done = false;
        let result = null;
        let isErr = false;
        let released = false;
        const tryFinish = () => {
          if (done && released) {
            if (isErr) reject(result);
            else resolve(result);
          }
        };
        h.release = () => { released = true; tryFinish(); };
        p.then((v) => { done = true; result = v; tryFinish(); }, (err) => { done = true; isErr = true; result = err; tryFinish(); });
        // Safety fallback so a test can never deadlock
        setTimeout(() => { if (!released) { released = true; tryFinish(); } }, 3000);
      });
    }
    return origSend(msg);
  };

  window.__spikeHooks = true;
})()`;

async function runCase(name, fn) {
  try {
    const result = await fn();
    console.log(JSON.stringify({ case: name, ...result }));
    return result;
  } catch (err) {
    console.log(JSON.stringify({ case: name, error: String(err) }));
    return { error: String(err) };
  }
}

async function main() {
  const cryptoHelper = await loadCryptoHelper();
  const fixture = await makeFixture(cryptoHelper);
  const server = await startMockServer(fixture);
  const extDir = makeTestExtCopy(DIST_FIREFOX, `https://${HOST}/login`);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-forced-prof-'));
  const browser = await launchFirefox(extDir, profDir, `${server.url}/paste-probe`);

  const results = [];
  try {
    const popup = await browser.openPopup();
    const js = (e) => popup.evalJs(e);
    const until = (e, label, ms = 10000) => waitFor(() => js(e), label, ms);

    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 1', 'site login loaded');
    await js(INSTALL_HOOKS);

    // Case 1: Back button on item page while late getItemDetail redraws after sync
    results.push(await runCase('back-during-getItemDetail', async () => {
      server.setSync(fixture.syncOpen);
      await popup.realClick('#site-accts .more');
      await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded');
      server.setSync(fixture.syncRemoved);
      await popup.realClick('.foot [data-act="sync"]');
      await until('document.body.textContent.includes("Item not available")', 'removed shown');
      await js('window.__spikeHold = { armed: true, held: false, released: false, downFired: false, msgType: "getItemDetail", selector: "[data-act=back]", release: null }');
      server.setSync(fixture.syncOpen);
      await popup.realClick('.foot [data-act="sync"]');
      await until('document.querySelector(".ttl h1")?.textContent.includes("GitHub deploys")', 'title drawn');
      await until('window.__spikeHold.held === true', 'getItemDetail held');
      await js('window.__spikeStartLog("[data-act=back]")');
      await popup.realClickHold('[data-act="back"]', 350);
      await new Promise((r) => setTimeout(r, 400));
      const log = await js('window.__spikeStopLog()');
      const onHome = await js('Boolean(document.getElementById("q"))');
      const clickFired = log.events.some((e) => e.type === 'click');
      const holdState = await js('({ held: window.__spikeHold.held, downFired: window.__spikeHold.downFired, released: window.__spikeHold.released })');
      await js('window.__spikeHold = null');
      if (!onHome) {
        await popup.realClick('[data-act="back"]');
        await until('Boolean(document.getElementById("q"))', 'recover home');
      }
      return { lostClick: !onHome, onHome, clickFired, holdState, log };
    }));

    // Case 2: Back button on item page while late getItemTotp redraws
    results.push(await runCase('back-during-getItemTotp', async () => {
      await popup.realClick('#site-accts .more');
      await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded');
      server.setSync(fixture.syncRemoved);
      await popup.realClick('.foot [data-act="sync"]');
      await until('document.body.textContent.includes("Item not available")', 'removed shown');
      await js('window.__spikeHold = { armed: true, held: false, released: false, downFired: false, msgType: "getItemTotp", selector: "[data-act=back]", release: null }');
      server.setSync(fixture.syncOpen);
      await popup.realClick('.foot [data-act="sync"]');
      await until('window.__spikeHold.held === true', 'getItemTotp held');
      await js('window.__spikeStartLog("[data-act=back]")');
      await popup.realClickHold('[data-act="back"]', 350);
      await new Promise((r) => setTimeout(r, 400));
      const log = await js('window.__spikeStopLog()');
      const onHome = await js('Boolean(document.getElementById("q"))');
      const clickFired = log.events.some((e) => e.type === 'click');
      const holdState = await js('({ held: window.__spikeHold.held, downFired: window.__spikeHold.downFired, released: window.__spikeHold.released })');
      await js('window.__spikeHold = null');
      if (!onHome) {
        await popup.realClick('[data-act="back"]');
        await until('Boolean(document.getElementById("q"))', 'recover home');
      }
      return { lostClick: !onHome, onHome, clickFired, holdState, log };
    }));

    // Case 3: Grafana row .open on home list while sync redraws vlist-slice
    results.push(await runCase('grafana-row-during-sync', async () => {
      await popup.realClick('#tab-logins');
      await until('Boolean(document.querySelector(\'[data-item-id="s-grafana"] .open\'))', 'grafana visible');
      await js('window.__spikeHold = { armed: true, held: false, released: false, downFired: false, msgType: "sync", selector: "[data-item-id=s-grafana] .open", release: null }');
      await popup.realClick('.foot [data-act="sync"]');
      await until('window.__spikeHold.held === true', 'sync held');
      await js('window.__spikeStartLog(\'[data-item-id="s-grafana"] .open\')');
      await popup.realClickHold('[data-item-id="s-grafana"] .open', 350);
      await new Promise((r) => setTimeout(r, 400));
      const log = await js('window.__spikeStopLog()');
      const onDetail = await js('Boolean(document.getElementById("detail-scroll"))');
      const clickFired = log.events.some((e) => e.type === 'click');
      const holdState = await js('({ held: window.__spikeHold.held, downFired: window.__spikeHold.downFired, released: window.__spikeHold.released })');
      await js('window.__spikeHold = null');
      if (onDetail) {
        await popup.realClick('[data-act="back"]');
        await until('Boolean(document.getElementById("q"))', 'recover home');
      }
      return { lostClick: !onDetail, onDetail, clickFired, holdState, log };
    }));

    // Case 4: Site plate .more button while queryCore redraws site-slot
    results.push(await runCase('site-more-during-queryCore', async () => {
      await js('window.__spikeHold = { armed: true, held: false, released: false, downFired: false, msgType: "queryCore", selector: "#site-accts .more", release: null }');
      await popup.realClick('.foot [data-act="sync"]');
      await until('window.__spikeHold.held === true', 'queryCore held');
      await js('window.__spikeStartLog("#site-accts .more")');
      await popup.realClickHold('#site-accts .more', 350);
      await new Promise((r) => setTimeout(r, 400));
      const log = await js('window.__spikeStopLog()');
      const onDetail = await js('Boolean(document.getElementById("detail-scroll"))');
      const clickFired = log.events.some((e) => e.type === 'click');
      const holdState = await js('({ held: window.__spikeHold.held, downFired: window.__spikeHold.downFired, released: window.__spikeHold.released })');
      await js('window.__spikeHold = null');
      if (onDetail) {
        await popup.realClick('[data-act="back"]');
        await until('Boolean(document.getElementById("q"))', 'recover home');
      }
      return { lostClick: !onDetail, onDetail, clickFired, holdState, log };
    }));

    // Case 5: Footer Settings button while sync redraws foot-slot
    results.push(await runCase('footer-settings-during-sync', async () => {
      await js('window.__spikeHold = { armed: true, held: false, released: false, downFired: false, msgType: "sync", selector: ".foot [data-act=settings]", release: null }');
      await popup.realClick('.foot [data-act="sync"]');
      await until('window.__spikeHold.held === true', 'sync held');
      await js('window.__spikeStartLog(".foot [data-act=settings]")');
      await popup.realClickHold('.foot [data-act="settings"]', 350);
      await new Promise((r) => setTimeout(r, 400));
      const log = await js('window.__spikeStopLog()');
      const onSettings = await js('Boolean(document.getElementById("theme"))');
      const clickFired = log.events.some((e) => e.type === 'click');
      const holdState = await js('({ held: window.__spikeHold.held, downFired: window.__spikeHold.downFired, released: window.__spikeHold.released })');
      await js('window.__spikeHold = null');
      return { lostClick: !onSettings, onSettings, clickFired, holdState, log };
    }));

    console.log('\n=== SUMMARY ===');
    for (const r of results) {
      console.log(`  ${r.case}: lostClick=${r.lostClick} clickFired=${r.clickFired} sameElAtUp=${r.log?.sameElAtUp} sameElAfter=${r.log?.sameElAfter} error=${r.error || 'none'}`);
    }
    const anyLost = results.some((r) => r.lostClick);
    if (anyLost) process.exitCode = 1;
  } finally {
    await browser.close();
    try { fs.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
