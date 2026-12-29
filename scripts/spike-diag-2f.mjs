import * as esbuild from 'esbuild';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  assert,
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  makeTestExtCopy,
  proveConsoleIsRead,
  shotBothThemes,
  TARGET_BROWSER,
  verifyManifestPermissions,
  waitFor,
  whereLogged,
} from './test-popup-2d2.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

async function loadCryptoHelper() {
  const helperOut = path.join(ROOT, 'out', 'test-popup-2f-crypto.mjs');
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

const EMAIL = 'shared2f@example.test';
const PASSWORD = 'Shared2f-Master-Password!';
const KDF = { kdf: 0, kdfIterations: 600000 };
const HOST = 'github.com';

const LAB = 'Holt Homelab';
const STUDIO = 'Tidewater Studio';
const LONG_ORG = 'Förderverein der Freunde & Ehemaligen <Musikschule> Langenhagen e. V.';
const BROKEN_ORG = 'Broken Lab';
const BROKEN_ORG_2 = 'Broken Studio';

const SECRETS = {
  sharedPass: 'Shared-Lab-Pass-2f!',
  sharedPassUpdated: 'Shared-Lab-Pass-Updated-2f!',
  deniedPass: 'Denied-Org-Pass-2f!',
  deniedHidden: 'Hidden-Recovery-Word-2f!',
  repromptPass: 'Reprompt-Shared-Pass-2f!',
  repromptPass2: 'Reprompt-Shared-Pass-2-2f!',
  longOrgPass: 'Long-Org-Pass-2f!',
  longSitePass: 'Long-Site-Pass-2f!',
  totpKey: 'JBSWY3DPEHPK3PXP',
  personalPass: 'Personal-GitHub-Pass-2f!',
};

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
  const orgStudio = c.randomBytes(64);
  const orgLong = c.randomBytes(64);

  const makeUri = async (uri, key) => {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.toArrayBuffer(c.utf8ToBytes(uri))));
    return {
      uri: await enc(uri, key),
      uriChecksum: await enc(c.bytesToBase64(digest), key),
      match: 1,
    };
  };

  const makePersonalLogin = async (id, name, username, password, uri, extra = {}) => ({
    id,
    type: 1,
    organizationId: null,
    reprompt: 0,
    viewPassword: true,
    name: await enc(name, rawUserKey),
    login: {
      username: await enc(username, rawUserKey),
      password: await enc(password, rawUserKey),
      uris: uri ? [await makeUri(uri, rawUserKey)] : [],
      ...(extra.totp ? { totp: await enc(extra.totp, rawUserKey) } : {}),
    },
  });

  const makeSharedLogin = async (orgId, orgKey, id, name, username, password, uri, extra = {}) => {
    const itemKey = c.randomBytes(64);
    const fields = [];
    for (const f of extra.fields || []) {
      fields.push({
        type: f.type,
        name: await enc(f.name, itemKey),
        value: await enc(f.value, itemKey),
      });
    }
    return {
      id,
      type: 1,
      organizationId: orgId,
      reprompt: extra.reprompt ?? 0,
      viewPassword: extra.viewPassword ?? true,
      key: await c.encryptV1(itemKey, orgKey),
      name: await enc(name, itemKey),
      ...(extra.notes ? { notes: await enc(extra.notes, itemKey) } : {}),
      ...(fields.length ? { fields } : {}),
      login: {
        username: await enc(username, itemKey),
        password: await enc(password, itemKey),
        uris: uri ? [await makeUri(uri, itemKey)] : [],
        ...(extra.totp ? { totp: await enc(extra.totp, itemKey) } : {}),
      },
    };
  };

  const baseOrgs = [
    { id: 'org-lab', name: LAB, status: 2, enabled: true, key: await wrapOrg(orgLab) },
    { id: 'org-studio', name: STUDIO, status: 2, enabled: true, key: await wrapOrg(orgStudio) },
    { id: 'org-long', name: LONG_ORG, status: 2, enabled: true, key: await wrapOrg(orgLong) },
  ];

  const personalGh = await makePersonalLogin('p-gh', 'GitHub', 'mira@holt.example', SECRETS.personalPass, `https://${HOST}/login`, { totp: SECRETS.totpKey });
  const personalFast = await makePersonalLogin('p-fast', 'Fastmail', 'mira@holt.example', 'Fastmail-Pass-2f!', 'https://fastmail.com');
  const sharedGh = await makeSharedLogin('org-lab', orgLab, 's-gh', 'GitHub deploys', 'holt-deploy', SECRETS.sharedPass, `https://${HOST}/login`, { totp: SECRETS.totpKey });
  const sharedStudioDenied = await makeSharedLogin('org-studio', orgStudio, 's-denied', 'Studio billing', 'tidewater-billing', SECRETS.deniedPass, `https://${HOST}/login`, {
    viewPassword: false,
    totp: SECRETS.totpKey,
    notes: 'Invoices arrive on the 3rd.',
    fields: [{ type: 1, name: 'Recovery word', value: SECRETS.deniedHidden }],
  });
  const sharedGrafana = await makeSharedLogin('org-lab', orgLab, 's-grafana', 'Grafana', 'admin', SECRETS.sharedPass, 'https://grafana.lab.holt.example/login', { totp: SECRETS.totpKey });
  const sharedReprompt = await makeSharedLogin('org-lab', orgLab, 's-reprompt', 'Vault Ops', 'ops@holt.example', SECRETS.repromptPass, 'https://ops.lab.holt.example', { reprompt: 1 });
  const sharedReprompt2 = await makeSharedLogin('org-lab', orgLab, 's-reprompt-2', 'Vault Ops 2', 'ops2@holt.example', SECRETS.repromptPass2, 'https://ops2.lab.holt.example', { reprompt: 1 });
  const sharedLong = await makeSharedLogin('org-long', orgLong, 's-long', 'Instrumentenverleih und Notenarchiv', 'ausleihe@musikschule.example', SECRETS.longOrgPass, 'https://verleih.musikschule.example');

  const syncOpen = {
    profile: { privateKey: wrappedPrivateKey, organizations: baseOrgs },
    ciphers: [personalGh, personalFast, sharedGh, sharedStudioDenied, sharedGrafana, sharedReprompt, sharedReprompt2, sharedLong],
  };

  const sharedGhUpdated = await makeSharedLogin('org-lab', orgLab, 's-gh', 'GitHub deploys (updated)', 'holt-deploy', SECRETS.sharedPassUpdated, `https://${HOST}/login`, { totp: SECRETS.totpKey });
  const syncRefreshed = {
    profile: { privateKey: wrappedPrivateKey, organizations: baseOrgs },
    ciphers: [personalGh, personalFast, sharedGhUpdated, sharedStudioDenied, sharedGrafana, sharedReprompt, sharedReprompt2, sharedLong],
  };

  const sharedGhViewOff = await makeSharedLogin('org-lab', orgLab, 's-gh', 'GitHub deploys (updated)', 'holt-deploy', SECRETS.sharedPassUpdated, `https://${HOST}/login`, { viewPassword: false, totp: SECRETS.totpKey });
  const syncViewOff = {
    profile: { privateKey: wrappedPrivateKey, organizations: baseOrgs },
    ciphers: [personalGh, personalFast, sharedGhViewOff, sharedStudioDenied, sharedGrafana, sharedReprompt, sharedReprompt2, sharedLong],
  };

  const syncLabClosed = {
    profile: {
      privateKey: wrappedPrivateKey,
      organizations: [
        { id: 'org-lab', name: LAB, status: 2, enabled: true, key: '9.bad-lab-key' },
        { id: 'org-studio', name: STUDIO, status: 2, enabled: true, key: await wrapOrg(orgStudio) },
        { id: 'org-long', name: LONG_ORG, status: 2, enabled: true, key: await wrapOrg(orgLong) },
      ],
    },
    ciphers: [personalGh, personalFast, sharedGhViewOff, sharedStudioDenied, sharedGrafana, sharedReprompt, sharedReprompt2, sharedLong],
  };

  const syncRemoved = {
    profile: { privateKey: wrappedPrivateKey, organizations: baseOrgs },
    ciphers: [personalGh, personalFast, sharedStudioDenied, sharedGrafana, sharedReprompt, sharedReprompt2, sharedLong],
  };

  const sharedLongSite = await makeSharedLogin(
    'org-long',
    orgLong,
    's-long-site',
    'Mitgliederverwaltung und Raumbuchung',
    'vorstand-kassenfuehrung+raumbuchung@musikschule.example',
    SECRETS.longSitePass,
    `https://${HOST}/login`,
    { viewPassword: false, totp: SECRETS.totpKey },
  );

  const syncLong = {
    profile: { privateKey: wrappedPrivateKey, organizations: baseOrgs },
    ciphers: [personalGh, personalFast, sharedGh, sharedLongSite, sharedGrafana, sharedReprompt, sharedLong],
  };

  const syncClosed = {
    profile: {
      privateKey: wrappedPrivateKey,
      organizations: [
        ...baseOrgs,
        { id: 'org-broken', name: BROKEN_ORG, status: 2, enabled: true, key: '9.bad-key-type' },
      ],
    },
    ciphers: [
      personalGh,
      personalFast,
      sharedGh,
      sharedStudioDenied,
      sharedGrafana,
      sharedReprompt,
      sharedLong,
      { id: 's-broken', type: 1, organizationId: 'org-broken', reprompt: 0, viewPassword: true, name: '2.bad', login: {} },
    ],
  };

  const syncClosedTwo = {
    profile: {
      privateKey: wrappedPrivateKey,
      organizations: [
        ...baseOrgs,
        { id: 'org-broken', name: BROKEN_ORG, status: 2, enabled: true, key: '9.bad-key-type' },
        { id: 'org-broken-2', name: BROKEN_ORG_2, status: 2, enabled: true, key: '9.bad-key-type-2' },
      ],
    },
    ciphers: [
      personalGh,
      personalFast,
      sharedGh,
      sharedStudioDenied,
      sharedGrafana,
      sharedReprompt,
      sharedLong,
      { id: 's-broken', type: 1, organizationId: 'org-broken', reprompt: 0, viewPassword: true, name: '2.bad', login: {} },
      { id: 's-broken-2', type: 1, organizationId: 'org-broken-2', reprompt: 0, viewPassword: true, name: '2.bad', login: {} },
    ],
  };

  return { wrappedUserKey, syncOpen, syncRefreshed, syncViewOff, syncLabClosed, syncRemoved, syncLong, syncClosed, syncClosedTwo };
}

function startMockServer(fixture) {
  let currentSync = fixture.syncOpen;
  let syncStatus = 200;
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
        res.end(
          JSON.stringify({
            access_token: 'mock-access',
            refresh_token: 'mock-refresh',
            expires_in: 3600,
            token_type: 'Bearer',
            Key: fixture.wrappedUserKey,
            Kdf: KDF.kdf,
            KdfIterations: KDF.kdfIterations,
          }),
        );
        return;
      }
      if (url === '/api/sync') {
        if (syncStatus !== 200) {
          res.writeHead(syncStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'Temporary error' }));
          return;
        }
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
        setSync(payload) {
          currentSync = payload;
        },
        setSyncStatus(code) {
          syncStatus = code;
        },
        close() {
          return new Promise((r) => server.close(r));
        },
      });
    });
  });
}

function assertUniqueShots(bname) {
  const ssIdx = process.argv.indexOf('--screenshots');
  if (ssIdx < 0) return;
  const dir = path.resolve(process.argv[ssIdx + 1]);
  for (const theme of ['light', 'dark']) {
    const suffix = `-${theme}.png`;
    const prefix = `${bname}-`;
    const files = fs
      .readdirSync(dir)
      .filter((f) => f.startsWith(prefix) && f.endsWith(suffix))
      .sort();
    const byHash = new Map();
    for (const file of files) {
      const hash = createHash('sha256').update(fs.readFileSync(path.join(dir, file))).digest('hex');
      if (byHash.has(hash)) {
        throw new Error(`Duplicate screenshot bytes: ${file} matches ${byHash.get(hash)}`);
      }
      byHash.set(hash, file);
    }
    console.log(`  [ok] ${bname}: ${files.length} ${theme} screenshots are all unique`);
  }
}

async function runBrowserSuite(bname, server, fixture) {
  console.log(`\n=== Step 2f shared logins popup tests (${bname}) ===`);
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  verifyManifestPermissions(distDir, bname);
  const extDir = makeTestExtCopy(distDir, `https://${HOST}/login`);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2f-prof-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);

  let popup;
  try {
    popup = await browser.openPopup();
    const js = (expr) => popup.evalJs(expr);
    const until = (expr, label) => waitFor(() => js(expr), `${bname}: ${label}`);
    const ok = (label) => console.log(`  [ok] ${bname}: ${label}`);

    await proveConsoleIsRead(popup, bname);

    await js(`(() => {
      if (window.__nkDiag) return;
      const d = { t0: performance.now(), events: [], muts: [], downTarget: null, downBack: null, downRow: null };
      window.__nkDiag = d;
      const desc = (el) => {
        if (!el || !el.tagName) return String(el);
        const act = el.closest?.('[data-act]')?.dataset?.act;
        const item = el.closest?.('[data-item-id]')?.dataset?.itemId;
        return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (act ? '[act=' + act + ']' : '') + (item ? '[item=' + item + ']' : '');
      };
      const push = (arr, item, max = 120) => { arr.push(item); if (arr.length > max) arr.shift(); };
      for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
        window.addEventListener(type, (e) => {
          const t = +(performance.now() - d.t0).toFixed(2);
          if (type === 'pointerdown') {
            d.downTarget = e.target;
            d.downBack = document.querySelector('[data-act="back"]');
            d.downRow = e.target?.closest?.('[data-item-id] .open') || null;
          }
          const curBack = document.querySelector('[data-act="back"]');
          push(d.events, {
            t, type, target: desc(e.target),
            sameTargetAsDown: e.target === d.downTarget,
            sameBack: d.downBack ? curBack === d.downBack : null,
            downBackConnected: d.downBack ? d.downBack.isConnected : null,
            downRowConnected: d.downRow ? d.downRow.isConnected : null,
          });
        }, true);
      }
      const startObs = () => {
        const app = document.getElementById('app');
        if (!app) return setTimeout(startObs, 5);
        new MutationObserver((recs) => {
          const t = +(performance.now() - d.t0).toFixed(2);
          for (const r of recs) {
            const tg = desc(r.target);
            const hasBack = [...r.removedNodes, ...r.addedNodes].some((n) => n.nodeType === 1 && (n.matches?.('[data-act=back]') || n.querySelector?.('[data-act=back]')));
            const hasList = tg.includes('vlist-slice') || tg.includes('#list') || tg.includes('site-accts') || tg.includes('site-slot') || tg.includes('detail-scroll');
            if (hasBack || hasList || r.target === app) {
              push(d.muts, {
                t, target: tg, added: r.addedNodes.length, removed: r.removedNodes.length,
                backReplaced: hasBack,
                sameBack: d.downBack ? document.querySelector('[data-act="back"]') === d.downBack : null,
                downBackConnected: d.downBack ? d.downBack.isConnected : null,
                downRowConnected: d.downRow ? d.downRow.isConnected : null,
              }, 160);
            }
          }
        }).observe(app, { childList: true, subtree: true });
      };
      startObs();
    })()`);

    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 3', 'site logins loaded');

    // 1. Site list with personal + shared + viewPassword:false
    await shotBothThemes(popup, `${bname}-s-home`);
    assert(await js('document.querySelector("#site-accts").textContent.includes("Holt Homelab")'), 'org name shown on site row');
    ok('site list shows shared logins with organisation');

    // 2. Logins tab shows shared logins with their own letter & org name
    await popup.realClick('#tab-logins');
    await until('document.querySelectorAll("#list .row").length >= 6', 'logins tab populated');
    assert(await js('document.querySelector("#list").textContent.includes("Förderverein")'), 'long org name shown');
    assert(!(await js('document.querySelector("#list").innerHTML.includes("<musikschule>")')), 'angle brackets escaped');
    await shotBothThemes(popup, `${bname}-s-list`);
    ok('logins tab keeps shared logins and escapes long organisation name');

    // 2b. Dedicated s-long state: long org name in BOTH site rows and home list
    server.setSync(fixture.syncLong);
    await popup.realClick('.foot [data-act="sync"]');
    await until('Boolean(document.querySelector(\'#site-accts [data-item-id="s-long-site"]\'))', 'long org site row loaded');
    const longRowCheck = await js(`(() => {
      const btn = document.querySelector('#site-accts [data-item-id="s-long-site"]');
      const trunc = btn?.querySelector('.trunc');
      const meta = btn?.querySelector('.meta');
      const org = btn?.querySelector('.meta .org');
      const sub = btn?.querySelector('.meta .sub');
      const tr = trunc?.getBoundingClientRect();
      const mr = meta?.getBoundingClientRect();
      const or = org?.getBoundingClientRect();
      const ghSub = document.querySelector('#site-accts [data-item-id="s-gh"] .meta .sub');
      return {
        hasSub: Boolean(sub),
        hidden: sub ? sub.hidden : null,
        subWidth: sub ? sub.getBoundingClientRect().width : 0,
        aria: btn?.getAttribute('aria-label') ?? '',
        truncWidth: tr ? tr.width : 0,
        truncRight: tr ? tr.right : 0,
        metaLeft: mr ? mr.left : 0,
        orgLeft: or ? or.left : 0,
        ghSubVisible: Boolean(ghSub && !ghSub.hidden && ghSub.getBoundingClientRect().width >= 48),
      };
    })()`);
    assert(longRowCheck.hidden === false && longRowCheck.subWidth >= 48, `s-long-site .sub should have room next to a long org name (${JSON.stringify(longRowCheck)})`);
    assert(longRowCheck.aria.includes('Mitgliederverwaltung und Raumbuchung'), `s-long-site aria-label should keep full login name (${longRowCheck.aria})`);
    assert(longRowCheck.truncWidth > 0, `s-long-site .trunc width must be > 0 (${JSON.stringify(longRowCheck)})`);
    assert(longRowCheck.truncRight <= longRowCheck.metaLeft, `s-long-site .trunc overlaps .meta (${JSON.stringify(longRowCheck)})`);
    assert(longRowCheck.orgLeft >= longRowCheck.metaLeft, `s-long-site .org overflows left of .meta (${JSON.stringify(longRowCheck)})`);
    assert(longRowCheck.ghSubVisible, `holt-deploy .sub should stay visible on s-long (${JSON.stringify(longRowCheck)})`);
    await js('(() => { const r = document.querySelector(\'[data-item-id="s-long"]\'); if (r) r.scrollIntoView({ block: "center" }); })()');
    await shotBothThemes(popup, `${bname}-s-long`);
    // With less room than the popup has now, the name must go away instead of shrinking to a few letters
    await js(`(() => {
      const tight = new CSSStyleSheet();
      tight.replaceSync('#site-accts .acct .meta:has(.org){max-width:44%}');
      document.adoptedStyleSheets = [tight];
    })()`);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.querySelector(\'#site-accts [data-item-id="s-long-site"] .meta .sub\')?.hidden === true', 'cramped .sub (<48px) hides');
    await js('void (document.adoptedStyleSheets = [])');
    server.setSync(fixture.syncOpen);
    await popup.realClick('.foot [data-act="sync"]');
    await until('Boolean(document.querySelector(\'#site-accts [data-item-id="s-denied"]\'))', 'restored open fixture');
    const openSubCheck = await js(`(() => {
      const sub = document.querySelector('#site-accts [data-item-id="s-gh"] .meta .sub');
      if (!sub) return { hasSub: false, hidden: null, width: 0 };
      return { hasSub: true, hidden: sub.hidden, width: sub.getBoundingClientRect().width };
    })()`);
    assert(openSubCheck.hasSub && openSubCheck.hidden === false && openSubCheck.width >= 48, `s-gh .sub should stay visible when >= 48px (${JSON.stringify(openSubCheck)})`);
    ok('s-long keeps aria-label, shows roomy .sub (>=48px) and hides cramped .sub (<48px)');

    // 3. Search shows org tag
    await js('(() => { const q = document.getElementById("q"); q.value = "st"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await until('document.querySelector("#list").textContent.includes("Studio billing")', 'search results');
    await shotBothThemes(popup, `${bname}-s-search`);
    await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 3', 'search cleared');
    ok('search shows shared logins with organisation');

    // 4. viewPassword:false on home plate
    await popup.realClick('#site-accts [data-item-id="s-denied"]');
    await until('Boolean(document.getElementById("nosee"))', 'nosee hint visible');
    const noseeText = await js('document.getElementById("nosee").textContent');
    assert(noseeText === `You can fill this password, but ${STUDIO} doesn’t let you see or copy it.`, `unexpected nosee text: ${noseeText}`);
    assert(await js('document.querySelector(\'.trio button[aria-disabled="true"]\')?.textContent.includes("Password")'), 'password button disabled');
    await shotBothThemes(popup, `${bname}-s-nosee`);
    ok('viewPassword:false disables Password button with designed text on home');

    // 5. viewPassword:false item page: no eye/copy for password or hidden field, 2FA code live
    await popup.realClick('#site-accts .more');
    await until('Boolean(document.getElementById("detail-totp-code"))', 'denied shared item detail loaded');
    assert(!(await js('Boolean(document.querySelector("[data-act=togglePassword]"))')), 'no password reveal button');
    assert(!(await js('Boolean(document.querySelector("[data-act=toggleField]"))')), 'no hidden field reveal button');
    const bodyText = await js('document.body.textContent');
    assert(bodyText.includes(`Shared from ${STUDIO}`), 'Shared from shown on denied item page');
    assert(bodyText.includes(`You can fill this password, but ${STUDIO} doesn’t let you see or copy it.`), 'password hidden text shown');
    assert(bodyText.includes(`${STUDIO} doesn’t let you see this.`), 'hidden field text shown');
    assert(!bodyText.includes(SECRETS.deniedPass), 'denied password not in DOM');
    assert(!bodyText.includes(SECRETS.deniedHidden), 'denied hidden field not in DOM');
    await shotBothThemes(popup, `${bname}-s-nosee-page`);
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back to home');
    ok('viewPassword:false item page hides password and hidden field while showing 2FA');

    // 6. Long organisation item page
    await popup.realClick('#tab-logins');
    await until('Boolean(document.querySelector(\'[data-item-id="s-long"] .open\'))', 'long org row visible');
    await popup.realClick('[data-item-id="s-long"] .open');
    await until('document.body.textContent.includes("Shared from Förderverein")', 'long org page loaded');
    await shotBothThemes(popup, `${bname}-s-long-page`);
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from long org');
    ok('long organisation name rendered cleanly on item page');

    // 7. Open shared login item page + reveal password + copy + Recent
    await popup.realClick('#site-accts [data-item-id="s-gh"]');
    await until('Boolean(document.querySelector("#site-accts [data-item-id=\\"s-gh\\"].on"))', 's-gh selected');
    await popup.realClick('#site-accts .more');
    await until('Boolean(document.getElementById("detail-totp-code"))', 's-gh detail loaded');
    assert(await js('document.body.textContent.includes("Shared from Holt Homelab")'), 'org name on item page');
    await shotBothThemes(popup, `${bname}-s-page`);
    await popup.realClick('[data-act="togglePassword"]');
    await until(`document.getElementById("detail-pw-val")?.textContent.includes(${JSON.stringify(SECRETS.sharedPass)})`, 'shared password revealed');
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await until('document.querySelector(".foot .msg.ok")?.textContent === "Password copied"', 'shared password copied');
    assert((await browser.readClipboard(popup)) === SECRETS.sharedPass, 'shared password in clipboard');
    ok('shared login detail reveals, copies password, and shows 2FA code');

    // 8. Sync while shared login is open: updates in place, viewPassword:false hides revealed secret,
    // closing the org closes the open login cleanly, and removing closes cleanly.
    server.setSync(fixture.syncRefreshed);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.querySelector(".ttl h1")?.textContent.includes("(updated)")', 'open shared item refreshed on sync');
    ok('sync refreshes open shared login in place');

    await popup.realClick('[data-act="togglePassword"]');
    await until(`document.getElementById("detail-pw-val")?.textContent.includes(${JSON.stringify(SECRETS.sharedPassUpdated)})`, 'updated shared password revealed');
    server.setSync(fixture.syncViewOff);
    await popup.realClick('.foot [data-act="sync"]');
    await until(`document.body.textContent.includes("You can fill this password, but ${LAB} doesn’t let you see or copy it.")`, 'sync turned viewPassword off on open item');
    assert(!(await js(`document.body.textContent.includes(${JSON.stringify(SECRETS.sharedPassUpdated)})`)), 'revealed password must leave screen when viewPassword turns off');
    ok('sync turning viewPassword off clears revealed password immediately');

    server.setSync(fixture.syncLabClosed);
    await popup.realClick('.foot [data-act="sync"]');
    await until(`document.getElementById("detail-scroll")?.textContent.includes("Can’t open shared logins from ${LAB}.")`, 'sync closed org of open login');
    assert(!(await js('Boolean(document.getElementById("detail-totp-code"))')), '2FA removed when org closes');
    ok('sync closing the org of an open shared login closes it cleanly');

    server.setSync(fixture.syncRemoved);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.body.textContent.includes("Item not available")', 'removed shared item closed cleanly');
    ok('sync closes removed shared login cleanly');

    server.setSync(fixture.syncOpen);
    await popup.realClick('.foot [data-act="sync"]');
    await until('document.querySelector(".ttl h1")?.textContent.includes("GitHub deploys")', 'synced back to open fixture');

    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back to home after removal');

    // 9. Recent tab includes shared logins
    await popup.realClick('#tab-logins');
    await until('Boolean(document.querySelector(\'[data-item-id="s-grafana"] .open\'))', 'grafana visible');
    await popup.realClick('[data-item-id="s-grafana"] .open');
    await until('Boolean(document.querySelector("[data-act=togglePassword]"))', 'grafana detail');
    await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
    await until('document.querySelector(".foot .msg.ok")?.textContent === "Password copied"', 'grafana copied');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("tab-recent"))', 'back to home with recent tab');
    await popup.realClick('#tab-recent');
    await until('document.querySelector("#list").textContent.includes("Grafana")', 'shared login in Recent');
    ok('Recent tab shows used shared login');

    // 10. Reprompt on shared login
    await popup.realClick('#tab-logins');
    await until('Boolean(document.querySelector(\'[data-item-id="s-reprompt"] .open\'))', 'reprompt row visible');
    await popup.realClick('[data-item-id="s-reprompt"] .open');
    await until('Boolean(document.querySelector("[data-act=togglePassword]"))', 'reprompt detail loaded');
    await popup.realClick('[data-act="togglePassword"]');
    await until('Boolean(document.getElementById("rmp"))', 'reprompt form opened');
    await shotBothThemes(popup, `${bname}-s-reprompt`);
    await js(`(() => { const el = document.getElementById("rmp"); el.value = ${JSON.stringify(PASSWORD)}; document.getElementById("rf").requestSubmit(); })()`);
    await until(`document.getElementById("detail-pw-val")?.textContent.includes(${JSON.stringify(SECRETS.repromptPass)})`, 'reprompt unlocked shared password');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from reprompt');
    await popup.realClick('#tab-logins');
    await until('Boolean(document.querySelector(\'[data-item-id="s-reprompt-2"] .open\'))', 'second reprompt row visible');
    await popup.realClick('[data-item-id="s-reprompt-2"] .open');
    await until('Boolean(document.querySelector("[data-act=togglePassword]"))', 'second reprompt detail loaded');
    await popup.realClick('[data-act="togglePassword"]');
    await until('Boolean(document.getElementById("rmp"))', 'second reprompt form must appear (first entry did not carry over)');
    assert(!(await js('document.body.textContent.includes("Reprompt-Shared-Pass-2-2f!")')), 'second reprompt secret hidden before entry');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'back from second reprompt');
    ok('master password prompt unlocks shared login and does not carry over to a second login');

    // 11. "Your vault just changed. Try again." stays a normal message, never lock screen
    await js(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      const orig = api.runtime.sendMessage.bind(api.runtime);
      window.__origSend2f = orig;
      api.runtime.sendMessage = async (msg) => {
        if (msg?.type === 'copyItemValue') return { ok: false, reason: 'failed', error: 'Your vault just changed. Try again.' };
        return orig(msg);
      };
    })()`);
    await popup.realClick('[data-act="copyHome"][data-kind="username"]');
    await until('document.querySelector(".foot .msg")?.textContent.includes("Your vault just changed. Try again.")', 'stale vault message shown');
    assert(await js('Boolean(document.getElementById("q"))'), 'must stay unlocked, never lock screen');
    await js('(() => { const api = globalThis.browser || globalThis.chrome; api.runtime.sendMessage = window.__origSend2f; })()');
    ok('"Your vault just changed. Try again." shown as normal message, never lock screen');

    // 12. Closed organisation notice: failed sync (503) keeps "Try\u00a0syncing." + button;
    // successful notice Sync says "Synced" and moves focus to footer Sync.
    server.setSync(fixture.syncClosed);
    await popup.realClick('.foot [data-act="sync"]');
    await until(`document.getElementById("notes-slot").textContent.includes(${JSON.stringify(BROKEN_ORG)})`, 'closed org notice after sync');
    assert(await js('document.querySelector(".foot .msg.ok")?.textContent === "Synced"'), 'footer says Synced when org stays closed');
    assert(!(await js('document.querySelector("#list").textContent.includes("Shared item")')), 'closed placeholder hidden from list');
    assert(await js('document.querySelector("#site-accts").textContent.includes("mira@holt.example")'), 'personal login unaffected');
    await shotBothThemes(popup, `${bname}-s-closed-still`);

    // Reopen popup so we see the fresh pre-sync closed notice with non-breaking space
    const popup2 = await browser.openPopup();
    await waitFor(() => popup2.evalJs(`document.getElementById("notes-slot")?.textContent.includes("Try\\u00a0syncing.")`), 'closed org notice before sync');
    await shotBothThemes(popup2, `${bname}-s-closed`);

    // Failed sync (503) MUST keep "Try\u00a0syncing." and the Sync button in the notice
    server.setSyncStatus(503);
    await popup2.realClick('#notes-slot [data-act="sync"]');
    await waitFor(() => popup2.evalJs('document.getElementById("notes-slot")?.textContent.includes("503") || document.getElementById("notes-slot")?.querySelectorAll(".note").length >= 2'), '503 server note shown');
    assert(await popup2.evalJs('document.getElementById("notes-slot").textContent.includes("Try\\u00a0syncing.")'), '503 must keep Try\\u00a0syncing. notice');
    assert(await popup2.evalJs('Boolean(document.querySelector("#notes-slot [data-act=sync]"))'), '503 must keep Sync button in notice');
    server.setSyncStatus(200);
    ok('503 sync keeps Try\\u00a0syncing. and Sync button');

    // Search with one closed org
    await popup2.evalJs('(() => { const q = document.getElementById("q"); q.value = "zzzznohit"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await waitFor(() => popup2.evalJs('document.querySelector("#list")?.textContent.includes("aren’t included")'), 'closed org search message');
    await shotBothThemes(popup2, `${bname}-s-closed-search`);
    await popup2.evalJs('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await waitFor(() => popup2.evalJs('Boolean(document.querySelector("#notes-slot [data-act=sync]"))'), 'notice sync button back');

    // Click Sync in the notice: focus must move to footer Sync button once notice button disappears
    await popup2.realClick('#notes-slot [data-act="sync"]');
    await waitFor(() => popup2.evalJs('document.getElementById("notes-slot")?.textContent.includes("Syncing didn’t help")'), 'notice switched to after-sync');
    await waitFor(() => popup2.evalJs('document.querySelector(".foot .msg.ok")?.textContent === "Synced"'), 'footer says Synced after notice sync');
    assert(await popup2.evalJs('document.activeElement?.matches(".foot [data-act=sync]")'), 'focus moved to footer Sync button');
    ok('notice Sync shows Synced and moves focus to footer Sync button');

    // Two closed organisations notice
    server.setSync(fixture.syncClosedTwo);
    await popup2.realClick('.foot [data-act="sync"]');
    await waitFor(() => popup2.evalJs(`document.getElementById("notes-slot")?.textContent.includes("${BROKEN_ORG} and ${BROKEN_ORG_2}")`), 'two closed orgs notice');
    await shotBothThemes(popup2, `${bname}-s-closed-two`);
    ok('closed organisation notice before/after sync, two closed, and in search, personal logins unaffected');

    // 13. Lock and verify console leak check (including Chrome background console)
    await waitFor(() => popup2.evalJs('Boolean(document.querySelector("[data-act=lock]"))'), 'lock button visible after Synced toast');
    await popup2.evalJs('document.querySelector("[data-act=lock]").click()');
    await waitFor(() => popup2.evalJs('Boolean(document.getElementById("mp"))'), 'locked');
    const logs = await popup2.readConsole();
    for (const [k, v] of Object.entries(SECRETS)) {
      const seenIn = whereLogged(logs, v);
      assert(seenIn.length === 0, `${bname}: ${k} leaked in console (${seenIn.join(', ')})`);
    }
    assertUniqueShots(bname);
    ok('no secrets leaked in page or background console after lock');
  } catch (err) {
    try {
      const diag = await popup.evalJs(`(() => {
        const d = window.__nkDiag;
        if (!d) return { noDiag: true };
        return {
          now: +(performance.now() - d.t0).toFixed(2),
          hasQ: Boolean(document.getElementById('q')),
          hasDetail: Boolean(document.getElementById('detail-scroll')),
          h1: document.querySelector('.ttl h1')?.textContent || null,
          backExists: Boolean(document.querySelector('[data-act="back"]')),
          sameBackAtFail: d.downBack ? document.querySelector('[data-act="back"]') === d.downBack : null,
          downBackConnectedAtFail: d.downBack ? d.downBack.isConnected : null,
          downRowConnectedAtFail: d.downRow ? d.downRow.isConnected : null,
          events: d.events.slice(-40),
          muts: d.muts.slice(-60),
        };
      })()`);
      console.log('DIAG_DUMP ' + JSON.stringify(diag));
    } catch (de) {
      console.log('DIAG_DUMP_ERR ' + String(de));
    }
    throw err;
  } finally {
    await browser.close();
    try { fs.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  }
}

async function main() {
  const cryptoHelper = await loadCryptoHelper();
  const fixture = await makeFixture(cryptoHelper);
  const server = await startMockServer(fixture);
  try {
    const browsers = TARGET_BROWSER === 'all' ? ['chrome', 'firefox'] : [TARGET_BROWSER];
    for (const b of browsers) {
      await runBrowserSuite(b, server, fixture);
    }
  } finally {
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
