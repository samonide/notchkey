import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';

let connectInPopup;
let DIST_CHROME;
let DIST_FIREFOX;
let launchChrome;
let launchFirefox;
let makeTestExtCopy;
let TARGET_BROWSER;
let waitFor;

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

const ROOT = path.resolve(import.meta.dirname, '..');
const EMAIL = 'lostclick@example.test';
const PASSWORD = 'LostClick-Master-Password!';
const KDF = { kdf: 0, kdfIterations: 600000 };
const HOST = 'github.com';
const SHARED_PASS = 'LostClick-Shared-Pass!';
const SHARED_PASS_NEXT = 'LostClick-Shared-Pass-Next!';
const SHARED_FIELD = 'LostClick-Hidden-Field!';
const SHARED_NOTES = 'LostClick-Private-Notes!';

async function loadCryptoHelper() {
  const esbuild = await import('esbuild');
  const helperOut = path.join(ROOT, 'out', 'test-popup-lost-click-crypto.mjs');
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
    reprompt: extra.reprompt ?? 0,
    viewPassword: extra.viewPassword ?? true,
    name: await enc(name, orgKey),
    ...(extra.notes ? { notes: await enc(extra.notes, orgKey) } : {}),
    ...(extra.fields
      ? {
          fields: await Promise.all(
            extra.fields.map(async (f) => ({
              type: f.type,
              name: await enc(f.name, orgKey),
              value: await enc(f.value, orgKey),
            })),
          ),
        }
      : {}),
    login: {
      username: await enc(username, orgKey),
      password: await enc(password, orgKey),
      uris: uri ? [await makeUri(uri, orgKey)] : [],
      ...(extra.totp ? { totp: await enc(extra.totp, orgKey) } : {}),
    },
  });
  const ghExtra = {
    totp: 'JBSWY3DPEHPK3PXP',
    notes: SHARED_NOTES,
    fields: [{ type: 1, name: 'API token', value: SHARED_FIELD }],
  };
  const sharedGh = await makeSharedLogin(
    'org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', SHARED_PASS,
    `https://${HOST}/login`, ghExtra,
  );
  const sharedGhNewPass = await makeSharedLogin(
    'org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', SHARED_PASS_NEXT,
    `https://${HOST}/login`, ghExtra,
  );
  const sharedGhNoView = await makeSharedLogin(
    'org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', SHARED_PASS,
    `https://${HOST}/login`, { ...ghExtra, viewPassword: false },
  );
  const sharedGhReprompt = await makeSharedLogin(
    'org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', SHARED_PASS,
    `https://${HOST}/login`, { ...ghExtra, reprompt: 1 },
  );
  const sharedGh2 = await makeSharedLogin(
    'org-lab', orgLab, 's-gh-2', 'GitHub alt', 'alt-deploy', SHARED_PASS,
    `https://${HOST}/login`,
  );
  const sharedGrafana = await makeSharedLogin(
    'org-lab', orgLab, 's-grafana', 'Grafana', 'ops@holt.example', SHARED_PASS,
    'https://grafana.holt.internal',
  );
  const sharedGrafanaUpdated = await makeSharedLogin(
    'org-lab', orgLab, 's-grafana', 'Grafana updated', 'ops@holt.example', SHARED_PASS_NEXT,
    'https://grafana.holt.internal',
  );
  const wrappedOrgLab = await wrapOrg(orgLab);
  const orgs = [{ id: 'org-lab', name: 'Holt Homelab', status: 2, enabled: true, key: wrappedOrgLab }];
  const orgsClosed = [{ id: 'org-lab', name: 'Holt Homelab', status: 2, enabled: false, key: wrappedOrgLab }];
  return {
    wrappedUserKey,
    syncOpen: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGh, sharedGrafana] },
    syncOtherChanged: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGh, sharedGrafanaUpdated] },
    syncPasswordChanged: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGhNewPass, sharedGrafana] },
    syncNoViewPass: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGhNoView, sharedGrafana] },
    syncRepromptOn: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGhReprompt, sharedGrafana] },
    syncOrgClosed: { profile: { privateKey: wrappedPrivateKey, organizations: orgsClosed }, ciphers: [sharedGh, sharedGrafana] },
    syncDamaged: {
      profile: { privateKey: wrappedPrivateKey, organizations: orgs },
      ciphers: [{ id: 's-gh', type: 1, organizationId: 'org-lab', reprompt: 0, viewPassword: true, name: '2.bad', login: {} }, sharedGrafana],
    },
    syncAddedSite: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGh, sharedGh2, sharedGrafana] },
    syncRemoved: { profile: { privateKey: wrappedPrivateKey, organizations: orgs }, ciphers: [sharedGrafana] },
  };
}

function startMockServer(fixture) {
  let currentSync = fixture.syncOpen;
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      if (url === '/paste-probe' || url === '/other') {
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

const INSTALL_HOLD_HOOK = `(() => {
  if (window.__lcHooks) return;
  const api = globalThis.browser || globalThis.chrome;
  const origSend = api.runtime.sendMessage.bind(api.runtime);
  const origConnect = api.runtime.connect?.bind(api.runtime);
  window.__lcHold = null;
  window.__lcHoldQuery = null;
  window.__lcOverride = null;
  window.__lcFastAutohide = false;
  window.__lcSwallowPointerUp = false;
  window.__lcDownTarget = null;
  window.__lcSameBtn = false;
  window.__lcClicks = 0;
  window.__lcFillPresses = [];
  window.__lcFillMode = 'pass'; // 'pass' | 'warn'
  window.__lcQueryCoreDone = 0;
  window.__lcQueryCoreDoneAt = 0;
  window.__lcQueryCoreInFlight = 0;
  window.__lcSyncDone = 0;
  window.__lcSyncInFlight = 0;
  window.__lcPointerUpAt = 0;

  const origSetTimeout = window.setTimeout.bind(window);
  window.setTimeout = (fn, delay, ...args) => {
    const ms = window.__lcFastAutohide && delay === 30000 ? 400 : delay;
    return origSetTimeout(fn, ms, ...args);
  };

  if (origConnect) {
    api.runtime.connect = (info) => {
      const port = origConnect(info);
      if (info?.name === 'fill') {
        const listeners = [];
        const origPost = port.postMessage.bind(port);
        const origAdd = port.onMessage.addListener.bind(port.onMessage);
        port.onMessage.addListener = (fn) => {
          listeners.push(fn);
          return origAdd(fn);
        };
        port.postMessage = (msg) => {
          if (msg?.type === 'press') {
            window.__lcFillPresses.push({ itemId: msg.itemId, repeat: msg.repeat });
            if (window.__lcFillMode === 'warn') {
              setTimeout(() => {
                for (const fn of listeners) {
                  fn({ id: msg.id, result: { kind: 'warn', warn: [{ k: 'http' }], again: false, ask: false } });
                }
              }, 0);
              return;
            }
          }
          return origPost(msg);
        };
      }
      return port;
    };
  }

  window.addEventListener('pointerdown', (e) => {
    const h = window.__lcHold;
    if (!h) return;
    const hit = e.target?.closest?.(h.selector) || null;
    if (hit) {
      window.__lcDownTarget = hit;
      window.__lcSameBtn = false;
    }
    if (!h.armed || h.released) return;
    if (hit) {
      setTimeout(() => {
        if (!h.released) {
          h.released = true;
          h.release?.();
        }
      }, 15);
    }
  }, true);

  window.addEventListener('pointerup', (e) => {
    window.__lcPointerUpAt = performance.now();
    if (window.__lcSwallowPointerUp) {
      window.__lcSwallowPointerUp = false;
      e.stopImmediatePropagation();
    }
  }, true);

  window.addEventListener('click', (e) => {
    const h = window.__lcHold;
    if (h) {
      const hit = e.target?.closest?.(h.selector) || null;
      if (hit) {
        window.__lcClicks++;
        if (window.__lcDownTarget && hit === window.__lcDownTarget) window.__lcSameBtn = true;
      }
    }
  }, true);

  api.runtime.sendMessage = (msg) => {
    const hq = window.__lcHoldQuery;
    if (hq && hq.armed && !hq.held && msg?.type === 'queryCore') {
      hq.held = true;
      window.__lcQueryCoreInFlight++;
      return new Promise((resolve, reject) => {
        const p = origSend(msg);
        let done = false;
        let result = null;
        let isErr = false;
        let released = false;
        const tryFinish = () => {
          if (done && released) {
            window.__lcQueryCoreInFlight = Math.max(0, window.__lcQueryCoreInFlight - 1);
            window.__lcQueryCoreDone++;
            window.__lcQueryCoreDoneAt = performance.now();
            if (isErr) reject(result);
            else resolve(result);
          }
        };
        hq.release = () => { released = true; tryFinish(); };
        p.then((v) => { done = true; result = v; tryFinish(); }, (err) => { done = true; isErr = true; result = err; tryFinish(); });
        origSetTimeout(() => { if (!released) { released = true; tryFinish(); } }, 3000);
      });
    }
    const isAutoSync = msg?.type === 'sync' && typeof msg?.ifStaleMs === 'number';
    const ov = window.__lcOverride;
    const h = window.__lcHold;
    const sendRealOrOverride = () => {
      if (ov && ov.msgType === msg?.type) return Promise.resolve(ov.response);
      return origSend(msg);
    };
    const trackSync = (prom) => {
      window.__lcSyncInFlight++;
      prom.finally(() => {
        window.__lcSyncInFlight = Math.max(0, window.__lcSyncInFlight - 1);
        if (!isAutoSync) origSetTimeout(() => { window.__lcSyncDone++; }, 0);
      }).catch(() => {});
      return prom;
    };
    if (h && h.armed && !h.held && h.msgType === msg?.type && !isAutoSync) {
      h.held = true;
      const heldProm = new Promise((resolve, reject) => {
        const p = sendRealOrOverride();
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
        origSetTimeout(() => { if (!released) { released = true; tryFinish(); } }, 3000);
      });
      return msg?.type === 'sync' ? trackSync(heldProm) : heldProm;
    }
    const p = sendRealOrOverride();
    if (msg?.type === 'sync') return trackSync(p);
    if (msg?.type === 'queryCore') {
      window.__lcQueryCoreInFlight++;
      p.finally(() => {
        window.__lcQueryCoreInFlight = Math.max(0, window.__lcQueryCoreInFlight - 1);
        window.__lcQueryCoreDone++;
        window.__lcQueryCoreDoneAt = performance.now();
      }).catch(() => {});
    }
    return p;
  };
  window.__lcHooks = true;
})()`;

function injectBeforePopup(extDir, script) {
  const hookPath = path.join(extDir, 'lost-click-hook.js');
  fs.writeFileSync(hookPath, script);
  const htmlPath = path.join(extDir, 'popup.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  if (!html.includes('lost-click-hook.js')) {
    fs.writeFileSync(
      htmlPath,
      html.replace('<script type="module"', '<script src="lost-click-hook.js"></script>\n  <script type="module"'),
    );
  }
}

async function runSuite(bname, server, fixture) {
  console.log(`\n=== Popup lost-click regression tests (${bname}) ===`);
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extDir = makeTestExtCopy(distDir, `https://${HOST}/login`);
  injectBeforePopup(extDir, INSTALL_HOLD_HOOK);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-lc-prof-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);

  try {
    const popup = await browser.openPopup();
    const js = (e) => popup.evalJs(e);
    const until = (e, label, ms = 10000) => waitFor(() => js(e), `${bname}: ${label}`, ms);
    const ok = (label) => console.log(`  [ok] ${bname}: ${label}`);

    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 1', 'site login loaded');

    // 1. Back button while getItemDetail redraws between pointerdown and pointerup
    server.setSync(fixture.syncOpen);
    await popup.realClick('#site-accts .more');
    await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded');
    server.setSync(fixture.syncRemoved);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.body.textContent.includes("Item not available")', 'removed shown');
    await js('window.__lcClicks = 0; window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemDetail", selector: "[data-act=back]", release: null }');
    server.setSync(fixture.syncOpen);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.querySelector(".ttl h1")?.textContent.includes("GitHub deploys") && window.__lcHold.held === true', 'title drawn and getItemDetail held');
    await popup.realClickHold('[data-act="back"]', 250);
    await until('Boolean(document.getElementById("q"))', 'back to home after held getItemDetail');
    assert((await js('window.__lcClicks')) >= 1 && (await js('window.__lcSameBtn')), 'Back click event must fire on the same button during held getItemDetail');
    await js('window.__lcHold = null');
    ok('Back button keeps its click when getItemDetail arrives during press');

    // 2. Back button while getItemTotp redraws between pointerdown and pointerup
    await until('Boolean(document.querySelector("#site-accts .more"))', 'site more ready');
    await popup.realClick('#site-accts .more');
    await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded for totp');
    server.setSync(fixture.syncRemoved);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.body.textContent.includes("Item not available")', 'removed shown for totp');
    await js('window.__lcClicks = 0; window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemTotp", selector: "[data-act=back]", release: null }');
    server.setSync(fixture.syncOpen);
    await popup.realClick('.foot [data-act="sync"]');
    await until('window.__lcHold.held === true', 'getItemTotp held');
    await popup.realClickHold('[data-act="back"]', 250);
    await until('Boolean(document.getElementById("q"))', 'back to home after held getItemTotp');
    assert((await js('window.__lcClicks')) >= 1 && (await js('window.__lcSameBtn')), 'Back click event must fire on the same button during held getItemTotp');
    await js('window.__lcHold = null');
    ok('Back button keeps its click when getItemTotp arrives during press');

    // 3. Home list row (.open, Grafana) while sync redraws between pointerdown and pointerup
    await popup.realClick('#tab-logins');
    await until('Boolean(document.querySelector(\'[data-item-id="s-grafana"] .open\'))', 'grafana visible');
    await js('window.__lcClicks = 0; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "[data-item-id=s-grafana] .open", release: null }');
    await popup.realClick('.foot [data-act="sync"]');
    await until('window.__lcHold.held === true', 'sync held for grafana');
    await popup.realClickHold('[data-item-id="s-grafana"] .open', 250);
    await until('Boolean(document.getElementById("detail-scroll")) && document.querySelector(".ttl h1")?.textContent.includes("Grafana")', 'grafana detail opened');
    assert((await js('window.__lcClicks')) >= 1 && (await js('window.__lcSameBtn')), 'Grafana row click must fire on the same button during held sync');
    await js('window.__lcHold = null');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from grafana');
    ok('home list row keeps its click when sync arrives during press');

    // 4. Site plate .more while sync + querySiteMatches try to replace #site-accts between pointerdown and pointerup
    await until('Boolean(document.querySelector("#site-accts .more"))', 'site more ready for sync');
    await js('window.__lcClicks = 0; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "#site-accts .more", release: null }');
    await popup.realClick('.foot [data-act="sync"]');
    await until('window.__lcHold.held === true', 'sync held for site more');
    await popup.realClickHold('#site-accts .more', 250);
    await until('Boolean(document.getElementById("detail-scroll"))', 's-gh detail opened during held sync');
    assert((await js('window.__lcClicks')) >= 1 && (await js('window.__lcSameBtn')), 'site more click must fire on the same button during held sync');
    await js('window.__lcHold = null');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from s-gh');
    ok('site plate .more keeps its click when sync starts querySiteMatches during press');

    // 5. Footer Settings button while sync redraws between pointerdown and pointerup
    await js('window.__lcClicks = 0; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: ".foot [data-act=settings]", release: null }');
    await popup.realClick('.foot [data-act="sync"]');
    await until('window.__lcHold.held === true', 'sync held for footer settings');
    await popup.realClickHold('.foot [data-act="settings"]', 250);
    await until('Boolean(document.getElementById("theme"))', 'settings opened during held sync');
    assert((await js('window.__lcClicks')) >= 1 && (await js('window.__lcSameBtn')), 'footer settings click must fire on the same button during held sync');
    await js('window.__lcHold = null');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from settings');
    ok('footer Settings keeps its click when sync arrives during press');

    // 6. Dragging off Back flushes the deferred getItemDetail after pointerup
    await until('Boolean(document.querySelector("#site-accts .more"))', 'site more ready for drag-off');
    await popup.realClick('#site-accts .more');
    await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded for drag-off');
    server.setSync(fixture.syncRemoved);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.body.textContent.includes("Item not available")', 'removed shown for drag-off');
    await js('window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemDetail", selector: "[data-act=back]", release: null }');
    server.setSync(fixture.syncOpen);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.querySelector(".ttl h1")?.textContent.includes("GitHub deploys") && window.__lcHold.held === true', 'getItemDetail held for drag-off');
    await popup.realClickHold('[data-act="back"]', 250, true);
    await until('Boolean(document.getElementById("detail-totp-code"))', 'deferred detail flushed after release off button');
    await js('window.__lcHold = null');
    ok('deferred redraw flushes cleanly when pointer releases off the button');

    // 7. Security (P0 1+2, P1 6): every safety redraw clears secrets BEFORE a real press held on Back is released
    const safetyFailures = [];
    const checkGone = async (p, label, forbidden) => {
      const pjs = (e) => p.evalJs(e);
      const list = forbidden.filter(Boolean);
      const cond = list.map((s) => `!document.body.textContent.includes(${JSON.stringify(s)})`).join(' && ');
      try {
        await waitFor(() => pjs(cond), `${bname}: ${label} cleared before release`, 2500);
        ok(`safety redraw clears secrets before release: ${label}`);
      } catch {
        const text = await pjs('document.body.textContent || ""');
        const leaked = list.filter((s) => text.includes(s));
        safetyFailures.push(`${label}: still visible [${leaked.join(', ')}]`);
        console.log(`  [FAIL] ${bname}: safety redraw clears secrets before release: ${label} (leaked: ${leaked.join(', ')})`);
      }
    };
    const waitIdle = (p, label) =>
      waitFor(
        () => p.evalJs('(window.__lcSyncInFlight || 0) === 0 && (window.__lcQueryCoreInFlight || 0) === 0'),
        `${bname}: sync + queryCore idle (${label})`,
      );
    const syncAndWait = async (p, label) => {
      const pjs = (e) => p.evalJs(e);
      await waitFor(() => pjs('Boolean(document.querySelector(".foot [data-act=sync]:not(:disabled)"))'), `${bname}: footer sync ready (${label})`);
      await waitIdle(p, `before ${label}`);
      const before = await pjs('window.__lcSyncDone || 0');
      await p.realClick('.foot [data-act="sync"]');
      await waitFor(() => pjs(`(window.__lcSyncDone || 0) > ${before}`), `${bname}: sync finished (${label})`);
      await waitIdle(p, `after ${label}`);
    };
    const openFullGhDetail = async (p, fastAutohide = false) => {
      const pjs = (e) => p.evalJs(e);
      server.setSync(fixture.syncOpen);
      await pjs(`window.__lcOverride = null; window.__lcFastAutohide = ${fastAutohide}; window.__lcHold = null;`);
      if (await pjs('Boolean(document.getElementById("detail-scroll"))')) {
        await p.realClick('[data-act="back"]');
        await waitFor(() => pjs('Boolean(document.getElementById("q"))'), `${bname}: home before reopen`);
      }
      await syncAndWait(p, 'open detail');
      await waitFor(() => pjs('Boolean(document.querySelector("#site-accts .more"))'), `${bname}: site more ready`);
      await p.realClick('#site-accts .more');
      await waitFor(() => pjs('Boolean(document.getElementById("detail-totp-code"))'), `${bname}: totp ready`);
      await p.realClick('[data-act="togglePassword"]');
      await waitFor(() => pjs(`document.getElementById("detail-pw-val")?.textContent.includes(${JSON.stringify(SHARED_PASS)})`), `${bname}: password revealed`);
      await p.realClick('[data-act="toggleField"][data-x="0"]');
      await waitFor(() => pjs(`document.body.textContent.includes(${JSON.stringify(SHARED_FIELD)})`), `${bname}: hidden field revealed`);
      await waitFor(() => pjs(`document.body.textContent.includes(${JSON.stringify(SHARED_NOTES)})`), `${bname}: notes visible`);
      return pjs('document.getElementById("detail-totp-code")?.textContent?.trim() || ""');
    };
    const totpList = (t) => (t ? [t, t.replace(/\s+/g, '')] : []);

    for (const [label, payload, forbiddenFn] of [
      ['syncRemoved', fixture.syncRemoved, (t) => [SHARED_PASS, SHARED_FIELD, SHARED_NOTES, ...totpList(t)]],
      ['syncOrgClosed', fixture.syncOrgClosed, (t) => [SHARED_PASS, SHARED_FIELD, SHARED_NOTES, ...totpList(t)]],
      ['syncDamaged', fixture.syncDamaged, (t) => [SHARED_PASS, SHARED_FIELD, SHARED_NOTES, ...totpList(t)]],
      ['syncNoViewPass', fixture.syncNoViewPass, () => [SHARED_PASS, SHARED_FIELD]],
      ['syncRepromptOn', fixture.syncRepromptOn, (t) => [SHARED_PASS, SHARED_FIELD, ...totpList(t)]],
    ]) {
      const p = await browser.openPopup();
      try {
        const totp = await openFullGhDetail(p);
        server.setSync(payload);
        const syncBefore = await p.evalJs('window.__lcSyncDone || 0');
        const box = await p.realPointerDown('[data-act="back"]');
        await p.evalJs('document.querySelector(".foot [data-act=sync]").click()');
        await checkGone(p, label, forbiddenFn(totp));
        await p.realPointerUp(box);
        await waitFor(() => p.evalJs(`(window.__lcSyncDone || 0) > ${syncBefore}`), `${bname}: sync finished (${label})`);
        await p.evalJs('window.__lcHold = null; window.__lcOverride = null;');
        server.setSync(fixture.syncOpen);
      } finally {
        await p.close();
      }
    }

    // 7d2. syncRepromptOn with no revealed password/field (only live TOTP visible)
    {
      const p = await browser.openPopup();
      try {
        const pjs = (e) => p.evalJs(e);
        server.setSync(fixture.syncOpen);
        await pjs('window.__lcOverride = null; window.__lcFastAutohide = false; window.__lcHold = null;');
        await syncAndWait(p, 'reprompt TOTP');
        await waitFor(() => pjs('Boolean(document.querySelector("#site-accts .more"))'), `${bname}: site more ready (reprompt TOTP)`);
        await p.realClick('#site-accts .more');
        await waitFor(() => pjs('Boolean(document.getElementById("detail-totp-code"))'), `${bname}: totp ready (reprompt TOTP)`);
        const totp = await pjs('document.getElementById("detail-totp-code")?.textContent?.trim() || ""');
        server.setSync(fixture.syncRepromptOn);
        const syncBefore = await pjs('window.__lcSyncDone || 0');
        const box = await p.realPointerDown('[data-act="back"]');
        await pjs('document.querySelector(".foot [data-act=sync]").click()');
        await checkGone(p, 'syncRepromptOn (TOTP only)', totpList(totp));
        await p.realPointerUp(box);
        await waitFor(() => pjs(`(window.__lcSyncDone || 0) > ${syncBefore}`), `${bname}: sync finished (reprompt TOTP)`);
        server.setSync(fixture.syncOpen);
      } finally {
        await p.close();
      }
    }

    // 7d3. Benign sync on already-locked reprompt: 1 item must preserve a held click on Back
    {
      const p = await browser.openPopup();
      try {
        const pjs = (e) => p.evalJs(e);
        server.setSync(fixture.syncRepromptOn);
        await pjs('window.__lcOverride = null; window.__lcFastAutohide = false; window.__lcHold = null; window.__lcClicks = 0; window.__lcSameBtn = false;');
        await syncAndWait(p, 'locked reprompt');
        await waitFor(() => pjs('Boolean(document.querySelector("#site-accts .more"))'), `${bname}: site more ready (locked reprompt)`);
        await p.realClick('#site-accts .more');
        await waitFor(() => pjs('Boolean(document.getElementById("rmp")) && !document.querySelector("[data-act=unlockTotp]")'), `${bname}: locked reprompt item shown`);
        await pjs('window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemDetail", selector: "[data-act=back]", release: null };');
        await pjs('document.querySelector(".foot [data-act=sync]").click()');
        await waitFor(() => pjs('window.__lcHold.held === true'), `${bname}: getItemDetail held for locked reprompt benign sync`);
        await p.realClickHold('[data-act="back"]', 250);
        await waitFor(() => pjs('Boolean(document.getElementById("q"))'), `${bname}: back to home after benign sync on locked reprompt item`);
        assert((await pjs('window.__lcClicks')) >= 1 && (await pjs('window.__lcSameBtn')), 'Back click must fire on the same button during benign sync on locked reprompt item');
        await pjs('window.__lcHold = null;');
        server.setSync(fixture.syncOpen);
        ok('benign sync on already-locked reprompt item keeps held Back click');
      } finally {
        await p.close();
      }
    }

    // 7e. Timed hide (PASSWORD_AUTOHIDE_MS accelerated to 120 ms)
    {
      const p = await browser.openPopup();
      try {
        await openFullGhDetail(p, true);
        const box = await p.realPointerDown('[data-act="back"]');
        await checkGone(p, 'timed hide', [SHARED_PASS, SHARED_FIELD]);
        await p.realPointerUp(box);
        await p.evalJs('window.__lcFastAutohide = false;');
      } finally {
        await p.close();
      }
    }

    // 7f. getItemTotp refused (reprompt_required) arriving while Back is held
    {
      const p = await browser.openPopup();
      try {
        const totp = await openFullGhDetail(p);
        await p.evalJs('window.__lcOverride = { msgType: "getItemTotp", response: { ok: false, reason: "reprompt_required", error: "Master password required." } }; window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemTotp", selector: "[data-act=back]", release: null };');
        await p.evalJs('document.querySelector(".foot [data-act=sync]").click()');
        await waitFor(() => p.evalJs('window.__lcHold.held === true'), `${bname}: getItemTotp held for reprompt test`);
        const box = await p.realPointerDown('[data-act="back"]');
        await checkGone(p, 'getItemTotp reprompt_required', totpList(totp));
        await p.realPointerUp(box);
        await p.evalJs('window.__lcOverride = null; window.__lcHold = null;');
      } finally {
        await p.close();
      }
    }

    // 7g. getItemDetail refused (not_found) arriving while Back is held
    {
      const p = await browser.openPopup();
      try {
        const totp = await openFullGhDetail(p);
        await p.evalJs('window.__lcOverride = { msgType: "getItemDetail", response: { ok: false, reason: "not_found", error: "Item not available." } }; window.__lcHold = { armed: true, held: false, released: false, msgType: "getItemDetail", selector: "[data-act=back]", release: null };');
        await p.evalJs('document.querySelector(".foot [data-act=sync]").click()');
        await waitFor(() => p.evalJs('window.__lcHold.held === true'), `${bname}: getItemDetail held for refusal test`);
        const box = await p.realPointerDown('[data-act="back"]');
        await checkGone(p, 'getItemDetail refused', [SHARED_NOTES, ...totpList(totp)]);
        await p.realPointerUp(box);
        await p.evalJs('window.__lcOverride = null; window.__lcHold = null;');
      } finally {
        await p.close();
      }
    }

    // Return main popup to home with syncOpen
    server.setSync(fixture.syncOpen);
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back home for safety-net tests');
    await syncAndWait(popup, 'safety-net reset');
    await until('Boolean(document.querySelector("#site-accts [data-act=fill]"))', 'fill button restored');

    // 8. Safety net (1b): real held press with ONLY pointerup swallowed must unstick on pointermove(buttons=0), pointerover(buttons=0), and keydown
    await js('window.__lcHold = null; window.__lcOverride = null;');
    for (const [label, evtJs] of [
      ['pointermove (buttons=0)', 'window.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, buttons: 0 }))'],
      ['pointerover (buttons=0)', 'window.dispatchEvent(new PointerEvent("pointerover", { bubbles: true, buttons: 0 }))'],
      ['keydown', 'window.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }))'],
    ]) {
      const box = await popup.realPointerDown('#home-plate h1');
      await js('window.__oldFoot = document.querySelector("footer.foot"); document.querySelector(".foot [data-act=sync]").click();');
      await new Promise((r) => setTimeout(r, 150));
      const stuckWhileDown = await js('document.querySelector("footer.foot") === window.__oldFoot');
      assert(stuckWhileDown, `${label}: footer should still be held while real mouse button is down`);
      await js('window.__lcSwallowPointerUp = true;');
      await popup.realPointerUp(box);
      await new Promise((r) => setTimeout(r, 50));
      const stuckAfterSwallow = await js('document.querySelector("footer.foot") === window.__oldFoot');
      assert(stuckAfterSwallow, `${label}: footer should still be held after swallowed pointerup`);
      await js(evtJs);
      await until('document.querySelector("footer.foot") !== window.__oldFoot', `footer flushed after ${label}`, 3000);
      await until('Boolean(document.querySelector(".foot [data-act=sync]:not(:disabled)"))', `footer sync enabled after ${label}`, 5000);
      await waitIdle(popup, `after ${label}`);
      ok(`swallowed pointerup unsticks on ${label}`);
    }

    // 9a. Held press on Fill while site's logins change (sync adds a second login) -> click must do nothing
    await until('Boolean(document.querySelector("#site-accts [data-act=fill]"))', 'fill ready before 9a');
    await waitIdle(popup, 'before 9a');
    await js('window.__lcFillPresses = []; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "[data-act=fill]", release: null }');
    server.setSync(fixture.syncAddedSite);
    await popup.realClick('.foot [data-act="sync"]');
    await until('window.__lcHold.held === true', 'sync held for Fill login-change check');
    await js('window.__lcQueryCoreDoneBefore = window.__lcQueryCoreDone;');
    {
      const box = await popup.realPointerDown('[data-act="fill"]');
      await until('window.__lcQueryCoreDone > window.__lcQueryCoreDoneBefore', 'sync + queryCore finished during held Fill press');
      await popup.realPointerUp(box);
    }
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 2', 'site logins updated after release');
    assert((await js('window.__lcFillPresses.length')) === 0, 'Fill must not fire when site logins changed during held press');
    await js('window.__lcHold = null');
    await popup.close();
    ok('held press on Fill does nothing when site logins change during press');

    // 9b. Held press on "Fill anyway" while warning clears on sync -> never counts as second press
    const popup2 = await browser.openPopup();
    try {
      await waitFor(() => popup2.evalJs('Boolean(document.querySelector("#site-accts [data-act=fill]"))'), `${bname}: popup2 fill ready`);
      await waitIdle(popup2, 'before 9b');
      await popup2.evalJs('window.__lcFillMode = "warn"; window.__lcFillPresses = [];');
      await popup2.realClick('#site-accts [data-act="fill"]');
      await waitFor(() => popup2.evalJs('document.querySelector("[data-act=fill]")?.textContent.includes("Fill anyway")'), `${bname}: Fill anyway warning shown`);
      assert((await popup2.evalJs('window.__lcFillPresses.length')) === 1, 'initial Fill press recorded');
      await popup2.evalJs('window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "[data-act=fill]", release: null }');
      server.setSync(fixture.syncOpen);
      await popup2.realClick('.foot [data-act="sync"]');
      await waitFor(() => popup2.evalJs('window.__lcHold.held === true'), `${bname}: sync held for warning check`);
      await popup2.evalJs('window.__lcQueryCoreDoneBefore = window.__lcQueryCoreDone;');
      {
        const box = await popup2.realPointerDown('#site-accts [data-act="fill"]');
        await waitFor(() => popup2.evalJs('window.__lcQueryCoreDone > window.__lcQueryCoreDoneBefore'), `${bname}: sync + queryCore finished during warning press`);
        await popup2.realPointerUp(box);
      }
      await waitFor(() => popup2.evalJs('!document.querySelector("[data-act=fill]")?.textContent.includes("Fill anyway")'), `${bname}: warning cleared after release`);
      assert((await popup2.evalJs('window.__lcFillPresses.length')) === 1, 'held click on stale Fill anyway must not send a second press');
      await popup2.evalJs('window.__lcHold = null');
      ok('held press on Fill anyway never counts as a second press after sync clears warning');

      // 9c. Held press on Fill while active tab URL changes to another site -> must do nothing
      await popup2.evalJs('window.__lcFillMode = "pass"; window.__lcFillPresses = [];');
      await popup2.evalJs(`(() => {
        window.__lcTabSwitch = false;
        window.addEventListener('pointerdown', (e) => {
          if (!window.__lcTabSwitch && e.target?.closest?.('[data-act=fill]')) {
            window.__lcTabSwitch = true;
            setTimeout(() => window.__nkSetTabUrl('https://grafana.holt.internal/login'), 15);
          }
        }, true);
      })()`);
      await popup2.realClickHold('#site-accts [data-act="fill"]', 300);
      await waitFor(() => popup2.evalJs('document.querySelector("#home-plate h1")?.textContent.includes("grafana.holt.internal")'), `${bname}: switched to grafana after release`);
      assert((await popup2.evalJs('window.__lcFillPresses.length')) === 0, 'held click on Fill must not fire after active tab URL changed');
      ok('held press on Fill does nothing when active tab URL changes during press');
    } finally {
      await popup2.close();
    }

    // 9d-f. Held press on Fill while a sync changes nothing here, only another login, or this login's password -> fills once
    const fillSyncFailures = [];
    for (const [label, syncPayload] of [
      ['changes nothing here', fixture.syncOpen],
      ['only changes another login', fixture.syncOtherChanged],
      ["changes this login's password", fixture.syncPasswordChanged],
    ]) {
      server.setSync(syncPayload);
      const p = await browser.openPopup();
      try {
        const pjs = (e) => p.evalJs(e);
        await waitFor(() => pjs('Boolean(document.querySelector("#site-accts [data-act=fill]"))'), `${bname}: popup ready (${label})`);
        await waitIdle(p, `before ${label}`);
        await pjs('window.__lcFillMode = "pass"; window.__lcFillPresses = []; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "[data-act=fill]", release: null }');
        await p.realClick('.foot [data-act="sync"]');
        await waitFor(() => pjs('window.__lcHold.held === true'), `${bname}: sync held (${label})`);
        await pjs('window.__lcQueryCoreDoneBefore = window.__lcQueryCoreDone; window.__lcQueryCoreDoneAt = 0; window.__lcPointerUpAt = 0;');
        await p.realClickHold('#site-accts [data-act="fill"]', 300);
        await waitFor(() => pjs('window.__lcQueryCoreDone > window.__lcQueryCoreDoneBefore'), `${bname}: queryCore finished (${label})`);
        const presses = await pjs('window.__lcFillPresses');
        const qAt = await pjs('Math.round(window.__lcQueryCoreDoneAt)');
        const upAt = await pjs('Math.round(window.__lcPointerUpAt)');
        await pjs('window.__lcHold = null');
        if (presses.length === 1 && presses[0].itemId === 's-gh') {
          ok(`held press on Fill fires once when sync ${label} (qDoneAt=${qAt}, upAt=${upAt})`);
        } else {
          const msg = `${label}: got ${JSON.stringify(presses)} (qDoneAt=${qAt}, upAt=${upAt})`;
          fillSyncFailures.push(msg);
          console.log(`  [FAIL] ${bname}: held press on Fill fires once when sync ${msg}`);
        }
      } finally {
        await p.close();
      }
    }
    // 9g. Held press on Fill released while queryCore is still held (siteCoreStatus === 'loading') -> fills once
    {
      server.setSync(fixture.syncOpen);
      const p = await browser.openPopup();
      try {
        const pjs = (e) => p.evalJs(e);
        await waitFor(() => pjs('Boolean(document.querySelector("#site-accts [data-act=fill]"))'), `${bname}: popup ready (queryCore loading)`);
        await waitIdle(p, 'before queryCore loading');
        await pjs('window.__lcFillMode = "pass"; window.__lcFillPresses = []; window.__lcHold = { armed: true, held: false, released: false, msgType: "sync", selector: "[data-act=fill]", release: null }; window.__lcHoldQuery = { armed: true, held: false, release: null };');
        await p.realClick('.foot [data-act="sync"]');
        await waitFor(() => pjs('window.__lcHold.held === true'), `${bname}: sync held (queryCore loading)`);
        const box = await p.realPointerDown('#site-accts [data-act="fill"]');
        await waitFor(() => pjs('window.__lcHoldQuery.held === true'), `${bname}: queryCore held (siteCoreStatus=loading)`);
        await p.realPointerUp(box);
        const presses = await pjs('window.__lcFillPresses');
        await pjs('window.__lcHoldQuery.release?.(); window.__lcHoldQuery = null; window.__lcHold = null;');
        await waitIdle(p, 'after queryCore loading');
        if (presses.length === 1 && presses[0].itemId === 's-gh') {
          ok('held press on Fill fires once when released while queryCore is loading');
        } else {
          const msg = `released while queryCore loading: got ${JSON.stringify(presses)}`;
          fillSyncFailures.push(msg);
          console.log(`  [FAIL] ${bname}: ${msg}`);
        }
      } finally {
        await p.evalJs('window.__lcHoldQuery?.release?.(); window.__lcHoldQuery = null; window.__lcHold = null;').catch(() => {});
        await p.close();
      }
    }
    // 7h. Lock while Back is held (run last so earlier tests stay unlocked)
    {
      const p = await browser.openPopup();
      try {
        const totp = await openFullGhDetail(p);
        const box = await p.realPointerDown('[data-act="back"]');
        await p.evalJs('(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: "lock" })');
        await checkGone(p, 'lock', [SHARED_PASS, SHARED_FIELD, SHARED_NOTES, ...totpList(totp)]);
        await p.realPointerUp(box);
      } finally {
        await p.close();
      }
    }
    assert(safetyFailures.length === 0, `Safety redraw leaked secrets before release: ${safetyFailures.join('; ')}`);
    assert(fillSyncFailures.length === 0, `Fill dropped during held sync: ${fillSyncFailures.join('; ')}`);
  } finally {
    await browser.close();
    try { fs.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  }
}

async function runHookSelfCheck() {
  const pending = [];
  const timers = [];
  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  const win = {
    setTimeout(fn, ms = 0, ...args) {
      timers.push({ fn, ms, args });
      return timers.length;
    },
    addEventListener() {},
    performance: { now: () => Date.now() },
    chrome: {
      runtime: {
        sendMessage(msg) {
          return new Promise((resolve, reject) => {
            pending.push({
              msg,
              resolve: () => resolve({ ok: true }),
              reject: (err) => reject(err),
            });
          });
        },
      },
    },
  };
  win.window = win;
  vm.runInNewContext(INSTALL_HOLD_HOOK, win);
  const send = win.chrome.runtime.sendMessage;

  const flushMicrotasks = async (turns = 6) => {
    for (let i = 0; i < turns; i++) await Promise.resolve();
  };
  const drainZeroTimers = async () => {
    await flushMicrotasks();
    for (let i = 0; i < timers.length; i++) {
      if (timers[i].ms !== 0) continue;
      const [{ fn, args }] = timers.splice(i--, 1);
      fn(...args);
      await flushMicrotasks();
    }
  };

  process.on('unhandledRejection', onUnhandled);
  try {
    // Automatic sync-on-open must not steal __lcHold or increment __lcSyncDone.
    win.__lcHold = { armed: true, held: false, released: false, msgType: 'sync', selector: '#x', release: null };
    const autoP = send({ type: 'sync', ifStaleMs: 300000 });
    assert(win.__lcSyncInFlight === 1, 'auto sync increments __lcSyncInFlight');
    assert(win.__lcHold.held === false, 'auto sync must not be held by __lcHold');
    const manualP = send({ type: 'sync' });
    assert(win.__lcSyncInFlight === 2, 'manual sync increments __lcSyncInFlight');
    assert(win.__lcHold.held === true, 'manual sync is held by __lcHold');
    pending.shift().resolve();
    await autoP;
    await drainZeroTimers();
    assert(win.__lcSyncInFlight === 1, 'auto sync decrements __lcSyncInFlight');
    assert(win.__lcSyncDone === 0, 'auto sync must not increment __lcSyncDone');
    pending.shift().resolve();
    win.__lcHold.release();
    await manualP;
    await drainZeroTimers();
    assert(win.__lcSyncInFlight === 0, 'manual sync decrements __lcSyncInFlight');
    assert(win.__lcSyncDone === 1, 'manual sync increments __lcSyncDone');

    // queryCore tracks __lcQueryCoreInFlight across both unheld and held paths.
    const q1 = send({ type: 'queryCore' });
    assert(win.__lcQueryCoreInFlight === 1, 'unheld queryCore increments in-flight');
    pending.shift().resolve();
    await q1;
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 0 && win.__lcQueryCoreDone === 1, 'unheld queryCore settles cleanly');

    win.__lcHoldQuery = { armed: true, held: false, release: null };
    const q2 = send({ type: 'queryCore' });
    assert(win.__lcHoldQuery.held === true && win.__lcQueryCoreInFlight === 1, 'held queryCore stays in-flight');
    pending.shift().resolve();
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 1 && win.__lcQueryCoreDone === 1, 'held queryCore waits for release');
    win.__lcHoldQuery.release();
    await q2;
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 0 && win.__lcQueryCoreDone === 2, 'released queryCore settles cleanly');

    // Rejected sync and queryCore promises (unheld and held) return in-flight counters to 0 with no unhandled rejections.
    win.__lcHold = null;
    win.__lcHoldQuery = null;
    const sErr1 = send({ type: 'sync' }).then(() => null, (err) => err);
    assert(win.__lcSyncInFlight === 1, 'unheld rejected sync increments __lcSyncInFlight');
    pending.shift().reject(new Error('sync boom 1'));
    assert((await sErr1)?.message === 'sync boom 1', 'unheld rejected sync propagates error');
    await drainZeroTimers();
    assert(win.__lcSyncInFlight === 0, 'unheld rejected sync returns __lcSyncInFlight to 0');

    win.__lcHold = { armed: true, held: false, released: false, msgType: 'sync', selector: '#x', release: null };
    const sErr2 = send({ type: 'sync' }).then(() => null, (err) => err);
    assert(win.__lcHold.held === true && win.__lcSyncInFlight === 1, 'held rejected sync increments __lcSyncInFlight');
    pending.shift().reject(new Error('sync boom 2'));
    await drainZeroTimers();
    assert(win.__lcSyncInFlight === 1, 'held rejected sync waits for release');
    win.__lcHold.release();
    assert((await sErr2)?.message === 'sync boom 2', 'held rejected sync propagates error');
    await drainZeroTimers();
    assert(win.__lcSyncInFlight === 0, 'held rejected sync returns __lcSyncInFlight to 0');

    const qErr1 = send({ type: 'queryCore' }).then(() => null, (err) => err);
    assert(win.__lcQueryCoreInFlight === 1, 'unheld rejected queryCore increments __lcQueryCoreInFlight');
    pending.shift().reject(new Error('query boom 1'));
    assert((await qErr1)?.message === 'query boom 1', 'unheld rejected queryCore propagates error');
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 0, 'unheld rejected queryCore returns __lcQueryCoreInFlight to 0');

    win.__lcHoldQuery = { armed: true, held: false, release: null };
    const qErr2 = send({ type: 'queryCore' }).then(() => null, (err) => err);
    assert(win.__lcHoldQuery.held === true && win.__lcQueryCoreInFlight === 1, 'held rejected queryCore increments __lcQueryCoreInFlight');
    pending.shift().reject(new Error('query boom 2'));
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 1, 'held rejected queryCore waits for release');
    win.__lcHoldQuery.release();
    assert((await qErr2)?.message === 'query boom 2', 'held rejected queryCore propagates error');
    await drainZeroTimers();
    assert(win.__lcQueryCoreInFlight === 0, 'held rejected queryCore returns __lcQueryCoreInFlight to 0');

    await flushMicrotasks();
    assert(unhandled.length === 0, `unexpected unhandledRejection: ${unhandled.join('; ')}`);
    assert(timers.every((t) => t.ms > 0), 'all ms===0 fake timers drained');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
  console.log('[ok] lost-click hook self-check');
}

async function main() {
  if (process.argv.includes('--self-check')) {
    await runHookSelfCheck();
    return;
  }
  ({
    connectInPopup,
    DIST_CHROME,
    DIST_FIREFOX,
    launchChrome,
    launchFirefox,
    makeTestExtCopy,
    TARGET_BROWSER,
    waitFor,
  } = await import('./test-popup-2d2.mjs'));
  const cryptoHelper = await loadCryptoHelper();
  const fixture = await makeFixture(cryptoHelper);
  const server = await startMockServer(fixture);
  try {
    const browsers = TARGET_BROWSER === 'all' ? ['chrome', 'firefox'] : [TARGET_BROWSER];
    for (const b of browsers) {
      await runSuite(b, server, fixture);
    }
  } finally {
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
