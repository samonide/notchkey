// Independent QA walkthrough for notchkey PR 32 popup shared logins
// against real throwaway Vaultwarden 1.38.0 (via proxy.mjs).
// Runs in Chrome, Firefox, or Firefox 140 ESR (via FIREFOX_BIN env).
// Captures screenshots on failure and outputs sanitized JSON report.
import crypto from 'node:crypto';
import fs from 'node:fs';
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
  waitFor,
  whereLogged,
} from '../test-popup-2d2.mjs';

const args = process.argv.slice(2);
const opt = (k, d) => {
  const i = args.indexOf(`--${k}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};
const LABEL = opt('label', opt('browser', 'chrome'));
const ENGINE = LABEL.startsWith('firefox') ? 'firefox' : 'chrome';
const PROXY_URL = opt('proxy', 'http://127.0.0.1:8090');
const CONTROL_URL = opt('control', 'http://127.0.0.1:8091');
const OUT_DIR = path.resolve(opt('out', path.join(import.meta.dirname, '..', '..', 'out', 'qa-pr32')));
const SS_DIR = path.join(OUT_DIR, `screenshots-${LABEL}`);
fs.mkdirSync(SS_DIR, { recursive: true });

const FIXTURE = JSON.parse(fs.readFileSync(path.join(OUT_DIR, 'qa-fixture.json'), 'utf8'));
const { member, org1, org2, items, host, vwUrl } = FIXTURE;

const SECRET_LIST = [
  member.password,
  items.personal.password,
  items.sharedView.password,
  items.sharedHidden.password,
  items.sharedHidden.fields[0].value,
  items.sharedReprompt1.password,
  items.sharedReprompt2.password,
  items.sharedLongList.password,
  items.sharedLongSite.password,
  items.sharedView.totp,
  items.sharedHidden.totp,
  items.sharedLongList.totp,
].filter(Boolean);

const scrub = (s) => {
  let out = String(s ?? '');
  for (const sec of SECRET_LIST) {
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
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

function matchesTotpNow(code, secretB32) {
  const now = Date.now();
  return [-30000, 0, 30000].some((d) => totpAt(secretB32, now + d) === code);
}

async function setProxyMode(mode) {
  const res = await fetch(`${CONTROL_URL}/mode`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(mode),
  });
  if (!res.ok) throw new Error(`proxy /mode failed: ${res.status}`);
  return res.json();
}

async function removeMemberFromOrg1OnServer() {
  const res = await fetch(`${vwUrl}/api/organizations/${org1.id}/users/${org1.memberOrgUserId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${FIXTURE.ownerToken}` },
  });
  if (!res.ok) throw new Error(`Vaultwarden remove member from org1 failed: ${res.status}`);
}

const results = [];
let activePopup = null;

async function failShot(stepId) {
  try {
    if (!activePopup) return null;
    const p = path.join(SS_DIR, `FAIL-${LABEL}-${stepId}.png`);
    await activePopup.screenshot(p);
    return path.basename(p);
  } catch (e) {
    console.warn(`  [warn] failShot(${stepId}) error: ${e?.message || e}`);
    return null;
  }
}

async function ensureHome(popup) {
  const onHome = await popup.evalJs('Boolean(document.getElementById("q"))');
  if (onHome) return;
  await popup.evalJs('document.querySelector("[data-act=back]")?.click()');
  try {
    await waitFor(() => popup.evalJs('Boolean(document.getElementById("q"))'), 'ensureHome back', 4000);
    return;
  } catch {}
  await popup.evalJs('(() => { const q = document.getElementById("q"); if (q) { q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); } })()');
  const nowHome = await popup.evalJs('Boolean(document.getElementById("q"))');
  if (!nowHome) {
    const reopen = await activePopup.evalJs('location.href');
    await activePopup.evalJs(`location.href = ${JSON.stringify(reopen)}`);
    await waitFor(() => activePopup.evalJs('Boolean(document.getElementById("q"))'), 'ensureHome reload', 10000);
  }
}

async function runStep(id, title, fn) {
  console.log(`\n[${LABEL}] Step ${id}: ${title}`);
  const started = Date.now();
  try {
    const detail = await fn();
    results.push({ id, title, status: 'PASS', ms: Date.now() - started, detail: scrub(detail || '') });
    console.log(`  [PASS] ${id}: ${scrub(detail || 'ok')}`);
  } catch (err) {
    const shot = await failShot(id);
    const msg = scrub(err?.message || String(err));
    results.push({ id, title, status: 'FAIL', ms: Date.now() - started, error: msg, screenshot: shot });
    console.error(`  [FAIL] ${id}: ${msg}${shot ? ` (screenshot: ${shot})` : ''}`);
    if (activePopup && id !== '7') await ensureHome(activePopup).catch(() => {});
  }
}

async function readStorageText(popup) {
  return popup.evalJs(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    const out = {};
    try { out.local = await api.storage.local.get(null); } catch (e) { out.localErr = String(e); }
    try { out.session = await api.storage.session.get(null); } catch (e) { out.sessionErr = String(e); }
    return JSON.stringify(out);
  })()`);
}

function findLeaksInText(text, label, includeOrgNames = true) {
  const needles = [
    ...(includeOrgNames ? [['org1 name', org1.name], ['org2 name', org2.name]] : []),
    ['sharedView name', items.sharedView.name],
    ['sharedHidden name', items.sharedHidden.name],
    ['sharedLongList name', items.sharedLongList.name],
    ['sharedView password', items.sharedView.password],
    ['sharedHidden password', items.sharedHidden.password],
    ['sharedHidden field', items.sharedHidden.fields[0].value],
    ['sharedReprompt1 password', items.sharedReprompt1.password],
    ['sharedReprompt2 password', items.sharedReprompt2.password],
    ['sharedView totp', items.sharedView.totp],
    ['sharedHidden totp', items.sharedHidden.totp],
  ];
  const hits = [];
  for (const [k, v] of needles) {
    if (v && text.includes(v)) hits.push(`${label}:${k}`);
  }
  return hits;
}

async function main() {
  await setProxyMode({ corruptOrgId: null, delaySyncMs: 0, blockSync: null });
  const distDir = ENGINE === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extDir = makeTestExtCopy(distDir, `https://${host}/login`);
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa32-${LABEL}-`));
  const launch = ENGINE === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${PROXY_URL}/paste-probe`);

  try {
    const popup = await browser.openPopup();
    activePopup = popup;
    const js = (expr) => popup.evalJs(expr);
    const until = (expr, label, timeout = 15000) => waitFor(() => js(expr), `${LABEL}: ${label}`, timeout);

    await proveConsoleIsRead(popup, ENGINE);
    await connectInPopup(popup, PROXY_URL, member.email, member.password);
    await until('document.querySelectorAll("#site-accts .acct").length === 4', 'site matches loaded (1 personal + 3 shared)');

    // Step 1: Member with 1 personal login + logins from 2 orgs (home, site match, search, item page, long org name)
    await runStep('1', 'Personal + 2 orgs across home, site match, search, item page (incl. very long org name)', async () => {
      const siteText = await js('document.querySelector("#site-accts").textContent');
      assert(siteText.includes(org1.name), `missing org1 name on site match`);
      assert(siteText.includes('Förderverein'), `missing long org2 name on site match`);
      assert(siteText.includes(items.personal.username), `missing personal login on site match`);

      // Check long org row geometry in site match
      const geom = await js(`(() => {
        const btn = document.querySelector('#site-accts [data-item-id="${items.sharedLongSite.id}"]');
        const trunc = btn?.querySelector('.trunc');
        const meta = btn?.querySelector('.meta');
        const org = btn?.querySelector('.meta .org');
        const sub = btn?.querySelector('.meta .sub');
        const tr = trunc?.getBoundingClientRect();
        const mr = meta?.getBoundingClientRect();
        const or = org?.getBoundingClientRect();
        return {
          found: Boolean(btn),
          hasSub: Boolean(sub),
          subHidden: sub ? sub.hidden : null,
          truncWidth: tr ? tr.width : 0,
          truncRight: tr ? tr.right : 0,
          metaLeft: mr ? mr.left : 0,
          orgLeft: or ? or.left : 0,
        };
      })()`);
      assert(geom.found, 'sharedLongSite row not found on site match');
      assert(geom.truncWidth > 0 && geom.truncRight <= geom.metaLeft + 0.5, `long row trunc overlaps meta: ${JSON.stringify(geom)}`);
      assert(geom.orgLeft >= geom.metaLeft - 0.5, `long row org overflows left: ${JSON.stringify(geom)}`);

      // Logins tab
      await popup.realClick('#tab-logins');
      await until('document.querySelectorAll("#list .row").length >= 7', 'all 7 logins in Logins tab');
      const listHtml = await js('document.querySelector("#list").innerHTML');
      const listText = await js('document.querySelector("#list").textContent');
      assert(listText.includes(org1.name), 'org1 missing in Logins tab');
      assert(listText.includes(org2.name), 'full long org2 missing in Logins tab');
      assert(!listHtml.includes('<Musikschule>') && !listHtml.includes('<musikschule>'), 'angle brackets in org2 name were not escaped');

      // Search
      await js('(() => { const q = document.getElementById("q"); q.value = "Instrumentenverleih"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await until(`document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedLongList.name)})`, 'search hit for long org item');
      assert(await js(`document.querySelector("#list").textContent.includes(${JSON.stringify(org2.name)})`), 'full long org2 missing in search');
      await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await until('document.querySelectorAll("#site-accts .acct").length === 4', 'search cleared');

      // Item page (long org)
      await popup.realClick('#tab-logins');
      await until(`Boolean(document.querySelector('[data-item-id="${items.sharedLongList.id}"] .open'))`, 'long org row clickable');
      await popup.realClick(`[data-item-id="${items.sharedLongList.id}"] .open`);
      await until(`document.body.textContent.includes(${JSON.stringify('Shared from ' + org2.name)})`, 'long org name on item page');
      await until('Boolean(document.getElementById("detail-totp-code"))', 'long org item page fully loaded');
      const detailHtml = await js('document.body.innerHTML');
      assert(!detailHtml.includes('<Musikschule>') && !detailHtml.includes('<musikschule>'), 'angle brackets not escaped on item page');
      await popup.realClick('[data-act="back"]');
      await until('Boolean(document.getElementById("q"))', 'back to home');
      return `4 site matches, 7 logins, long org (${org2.name.length} chars) exact & escaped everywhere, geom=${JSON.stringify(geom)}`;
    });

    // Step 2: Copy username, password, and 2FA code from a shared login; check exact pasted value
    await runStep('2', 'Copy username, password, and 2FA code from shared login (exact paste)', async () => {
      await popup.realClick(`#site-accts [data-item-id="${items.sharedView.id}"]`);
      await until(`Boolean(document.querySelector('#site-accts [data-item-id="${items.sharedView.id}"].on'))`, 'sharedView selected');
      await popup.realClick(`#site-accts [data-item-id="${items.sharedView.id}"]`);
      await until('Boolean(document.getElementById("detail-totp-code"))', 'sharedView item page loaded');

      await popup.realClick('[data-act="copyDetail"][data-kind="username"]');
      await until('document.querySelector(".foot .msg.ok")?.textContent === "Username copied"', 'username copied');
      const pastedUser = await browser.readClipboard(popup);
      assert(pastedUser === items.sharedView.username, `username mismatch: got ${JSON.stringify(pastedUser)}`);

      await popup.realClick('[data-act="copyDetail"][data-kind="password"]');
      await until('document.querySelector(".foot .msg.ok")?.textContent === "Password copied"', 'password copied');
      const pastedPass = await browser.readClipboard(popup);
      assert(pastedPass === items.sharedView.password, `password mismatch`);

      await popup.realClick('[data-act="copyDetail"][data-kind="totp"]');
      await until('document.querySelector(".foot .msg.ok")?.textContent === "2FA code copied"', '2FA copied');
      const pastedTotp = (await browser.readClipboard(popup)).replace(/\s+/g, '');
      assert(/^\d{6}$/.test(pastedTotp), `2FA code not 6 digits: ${JSON.stringify(pastedTotp)}`);
      assert(matchesTotpNow(pastedTotp, items.sharedView.totp), `2FA code did not match expected TOTP for current window`);

      await popup.realClick('[data-act="back"]');
      await until('Boolean(document.getElementById("q"))', 'back to home');
      return 'username, password, and 6-digit TOTP matched exact pasted values';
    });

    // Step 3: Password hidden by org (viewPassword false) across home, item page, search, Recent; 2FA still works
    await runStep('3', 'viewPassword:false hidden on home, item page, search, Recent; 2FA works', async () => {
      // Home site match
      await popup.realClick(`#site-accts [data-item-id="${items.sharedHidden.id}"]`);
      await until('Boolean(document.getElementById("nosee"))', 'nosee hint visible on home');
      const nosee = await js('document.getElementById("nosee").textContent');
      assert(nosee.includes(org1.name) && nosee.includes('doesn’t let you see or copy this password'), `unexpected nosee text: ${nosee}`);
      assert(await js('document.querySelector(\'.trio button[aria-disabled="true"]\')?.textContent.includes("Password")'), 'Password button not disabled on home');
      assert(!(await js(`document.body.textContent.includes(${JSON.stringify(items.sharedHidden.password)})`)), 'hidden password leaked on home');

      // Search
      await js('(() => { const q = document.getElementById("q"); q.value = "Billing"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await until(`document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedHidden.name)})`, 'hidden item found in search');
      assert(!(await js(`document.body.textContent.includes(${JSON.stringify(items.sharedHidden.password)})`)), 'hidden password leaked in search');
      await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await until('document.querySelectorAll("#site-accts .acct").length === 4', 'search cleared');

      // Item page
      await popup.realClick(`#site-accts [data-item-id="${items.sharedHidden.id}"]`);
      await until('Boolean(document.getElementById("detail-totp-code"))', 'hidden item detail loaded');
      assert(!(await js('Boolean(document.querySelector("[data-act=togglePassword]"))')), 'togglePassword button should be absent');
      assert(!(await js('Boolean(document.querySelector("[data-act=toggleField]"))')), 'toggleField button should be absent');
      assert(!(await js('Boolean(document.querySelector("[data-act=copyDetail][data-kind=password]"))')), 'copyDetail password should be absent');
      const body = await js('document.body.textContent');
      assert(!body.includes(items.sharedHidden.password), 'hidden password in item page DOM');
      assert(!body.includes(items.sharedHidden.fields[0].value), 'hidden field value in item page DOM');

      // 2FA still works & adds to Recent
      await popup.realClick('[data-act="copyDetail"][data-kind="totp"]');
      await until('document.querySelector(".foot .msg.ok")?.textContent === "2FA code copied"', 'hidden item 2FA copied');
      const pastedTotp = (await browser.readClipboard(popup)).replace(/\s+/g, '');
      assert(matchesTotpNow(pastedTotp, items.sharedHidden.totp), 'hidden item 2FA mismatch');

      // Recent (switch active tab away from github.com because Recent hides logins already shown in site match above)
      await popup.realClick('[data-act="back"]');
      await until('Boolean(document.getElementById("tab-recent"))', 'back to home');
      await js('window.__nkSetTabUrl("https://other-site.example/")');
      await new Promise((r) => setTimeout(r, 250));
      await popup.realClick('#tab-recent');
      await until(`document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedHidden.name)})`, 'hidden item in Recent');
      assert(!(await js(`document.body.textContent.includes(${JSON.stringify(items.sharedHidden.password)})`)), 'hidden password leaked in Recent');
      await js(`window.__nkSetTabUrl(${JSON.stringify('https://' + host + '/login')})`);
      await until('document.querySelectorAll("#site-accts .acct").length === 4', 'restored github.com site match');
      return 'hidden password & field blocked on home/search/item/Recent; 2FA copied exact code';
    });

    // Step 4: Shared login with master password prompt (wrong -> right; second one must ask again)
    await runStep('4', 'Master password prompt: wrong then right; second shared login asks again', async () => {
      await popup.realClick('#tab-logins');
      await until(`Boolean(document.querySelector('[data-item-id="${items.sharedReprompt1.id}"] .open'))`, 'reprompt1 row visible');
      await popup.realClick(`[data-item-id="${items.sharedReprompt1.id}"] .open`);
      await until('Boolean(document.querySelector("[data-act=togglePassword]"))', 'reprompt1 detail loaded');
      await popup.realClick('[data-act="togglePassword"]');
      await until('Boolean(document.getElementById("rmp"))', 'reprompt1 form shown');

      // Wrong password
      await js('(() => { const el = document.getElementById("rmp"); el.value = "Wrong-Password-123!"; document.getElementById("rf").requestSubmit(); })()');
      await until('document.body.textContent.includes("That master password didn’t match.") || document.body.textContent.includes("That master password didn\'t match.")', 'wrong password feedback');
      assert(!(await js(`document.body.textContent.includes(${JSON.stringify(items.sharedReprompt1.password)})`)), 'secret revealed on wrong password');

      // Wait for rate-limit backoff after wrong master password, then submit right password
      await new Promise((r) => setTimeout(r, 2500));
      await js(`(() => { const el = document.getElementById("rmp"); el.value = ${JSON.stringify(member.password)}; document.getElementById("rf").requestSubmit(); })()`);
      await until(`document.getElementById("detail-pw-val")?.textContent.includes(${JSON.stringify(items.sharedReprompt1.password)})`, 'reprompt1 unlocked with right password');

      // Second shared login must ask again
      await popup.realClick('[data-act="back"]');
      await until('Boolean(document.getElementById("q"))', 'back from reprompt1');
      await popup.realClick('#tab-logins');
      await until(`Boolean(document.querySelector('[data-item-id="${items.sharedReprompt2.id}"] .open'))`, 'reprompt2 row visible');
      await popup.realClick(`[data-item-id="${items.sharedReprompt2.id}"] .open`);
      await until('Boolean(document.querySelector("[data-act=togglePassword]"))', 'reprompt2 detail loaded');
      await popup.realClick('[data-act="togglePassword"]');
      await until('Boolean(document.getElementById("rmp"))', 'reprompt2 must prompt again');
      assert(!(await js(`document.body.textContent.includes(${JSON.stringify(items.sharedReprompt2.password)})`)), 'reprompt2 secret leaked before entry');
      await popup.realClick('[data-act="back"]');
      await until('Boolean(document.getElementById("q"))', 'back from reprompt2');
      return 'wrong password refused, right unlocked, second login prompted again';
    });

    // Step 5: Unreadable org warning, not in lists/search, no "Up to date", personal works,
    // sync from notice, type in master password box (#rmp) during sync -> text & cursor stay
    await runStep('5', 'Broken org warning, hidden from lists/search, notice Sync, typing in master password box during sync', async () => {
      await setProxyMode({ corruptOrgId: org2.id, delaySyncMs: 0, blockSync: null });
      await popup.realClick('.foot [data-act="sync"]');
      await until(`document.getElementById("notes-slot").textContent.includes(${JSON.stringify(org2.name)})`, 'broken org2 warning shown');

      // Must NOT show "Up to date"
      const footText = await js('document.querySelector(".foot").textContent');
      assert(!/up to date/i.test(footText), `footer should not say Up to date when org is closed: ${footText}`);

      // Logins from org2 must NOT be in Logins list or search
      await popup.realClick('#tab-logins');
      await until('document.querySelectorAll("#list .row").length >= 4', 'logins list rendered');
      const listText = await js('document.querySelector("#list").textContent');
      assert(!listText.includes(items.sharedLongList.name), 'closed org login leaked into Logins list');
      assert(!listText.includes(items.sharedLongSite.name), 'closed org site login leaked into Logins list');

      await js('(() => { const q = document.getElementById("q"); q.value = "Instrumentenverleih"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await until('document.querySelector("#list").textContent.includes("aren’t included")', 'search notes closed org items not included');
      assert(!(await js(`document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedLongList.name)})`)), 'closed org login leaked into search');
      await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');

      // Personal login still works
      assert(await js(`document.querySelector("#site-accts").textContent.includes(${JSON.stringify(items.personal.username)})`), 'personal login missing during broken org');

      // Reopen popup to get pre-sync closed notice with Sync button, then click Sync from notice
      const popup2 = await browser.openPopup();
      activePopup = popup2;
      await waitFor(() => popup2.evalJs('Boolean(document.querySelector("#notes-slot [data-act=sync]"))'), 'pre-sync notice Sync button');
      await popup2.realClick('#notes-slot [data-act="sync"]');
      await waitFor(() => popup2.evalJs('document.getElementById("notes-slot")?.textContent.includes("Syncing didn’t help")'), 'notice switched after sync');
      assert(await popup2.evalJs('document.activeElement?.matches(".foot [data-act=sync]")'), 'focus moved to footer Sync button');

      // Restore org2 and trigger a delayed sync while typing in the reprompt master password box (#rmp)
      await setProxyMode({ corruptOrgId: null, delaySyncMs: 1200, blockSync: null });
      await popup2.realClick('#tab-logins');
      await waitFor(() => popup2.evalJs(`Boolean(document.querySelector('[data-item-id="${items.sharedReprompt1.id}"] .open'))`), 'reprompt1 row ready');
      await popup2.realClick(`[data-item-id="${items.sharedReprompt1.id}"] .open`);
      await waitFor(() => popup2.evalJs('Boolean(document.querySelector("[data-act=togglePassword]"))'), 'reprompt1 detail ready');
      await popup2.realClick('[data-act="togglePassword"]');
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("rmp"))'), 'rmp box ready');

      // Start sync in background, then type in #rmp and place cursor in the middle while sync resolves
      await popup2.evalJs(`(() => {
        const api = globalThis.browser || globalThis.chrome;
        window.__syncDone = false;
        api.runtime.sendMessage({ type: 'sync' }).then(() => { window.__syncDone = true; });
        const el = document.getElementById('rmp');
        el.focus();
        el.value = 'abcdef';
        el.setSelectionRange(3, 3);
      })()`);
      await waitFor(() => popup2.evalJs('window.__syncDone === true'), 'delayed sync finished', 10000);
      const rmpState = await popup2.evalJs(`(() => {
        const el = document.getElementById('rmp');
        return {
          exists: Boolean(el),
          value: el?.value ?? null,
          start: el?.selectionStart ?? null,
          end: el?.selectionEnd ?? null,
          focused: document.activeElement?.id === 'rmp',
        };
      })()`);
      await setProxyMode({ corruptOrgId: null, delaySyncMs: 0, blockSync: null });
      assert(rmpState.exists && rmpState.value === 'abcdef' && rmpState.start === 3 && rmpState.end === 3 && rmpState.focused, `rmp text/cursor lost during sync: ${JSON.stringify(rmpState)}`);
      await popup2.realClick('[data-act="back"]');
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("q"))'), 'back to home');
      return `broken org hidden & warned, no Up to date, notice Sync focused footer, #rmp kept text+cursor (${JSON.stringify(rmpState)})`;
    });

    // Step 6: Remove member from org1 on real Vaultwarden while popup is open, then sync
    await runStep('6', 'Remove member from org1 on server while popup is open, sync clears lists, search & Recent', async () => {
      // Ensure sharedView is in Recent (switch active tab away so github.com site match doesn't suppress it from Recent)
      const popup2 = activePopup;
      await popup2.evalJs('window.__nkSetTabUrl("https://other-site.example/")');
      await new Promise((r) => setTimeout(r, 250));
      await popup2.realClick('#tab-recent');
      await waitFor(() => popup2.evalJs(`document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedView.name)})`), 'sharedView in Recent before removal');

      // Remove member from org1 on real Vaultwarden 1.38.0
      await removeMemberFromOrg1OnServer();
      await popup2.realClick('.foot [data-act="sync"]');
      await waitFor(() => popup2.evalJs(`!document.querySelector("#list").textContent.includes(${JSON.stringify(items.sharedView.name)})`), 'org1 login removed from Recent', 15000);

      // Check Recent
      await popup2.realClick('#tab-recent');
      const recentText = await popup2.evalJs('document.querySelector("#list").textContent');
      assert(!recentText.includes(items.sharedView.name), 'removed org1 login stayed in Recent');
      assert(!recentText.includes(items.sharedHidden.name), 'removed org1 hidden login stayed in Recent');

      // Check Logins list
      await popup2.realClick('#tab-logins');
      const listText = await popup2.evalJs('document.querySelector("#list").textContent');
      assert(!listText.includes(items.sharedView.name), 'removed org1 login stayed in Logins');
      assert(!listText.includes(org1.name), 'removed org1 name stayed in Logins');

      // Check Search
      await popup2.evalJs('(() => { const q = document.getElementById("q"); q.value = "Northwind"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
      await new Promise((r) => setTimeout(r, 400));
      const searchText = await popup2.evalJs('document.querySelector("#list").textContent');
      assert(!searchText.includes(items.sharedView.name), 'removed org1 login stayed in search');
      await popup2.evalJs('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); })()');

      // Check site match on github.com
      await popup2.evalJs(`window.__nkSetTabUrl(${JSON.stringify('https://' + host + '/login')})`);
      await waitFor(() => popup2.evalJs(`Boolean(document.querySelector('#site-accts [data-item-id="${items.personal.id}"]'))`), 'personal github.com site match back');
      const siteText = await popup2.evalJs('document.querySelector("#site-accts").textContent');
      assert(!siteText.includes(org1.name), 'removed org1 stayed in site match');
      return 'org1 logins removed from site match, Logins, search, and Recent after live Vaultwarden removal + sync';
    });

    // Step 8 (part A): Personal copy & generator regression before lock/sign-out
    await runStep('8a', 'Regression: personal copy and password generator', async () => {
      const popup2 = activePopup;
      await waitFor(() => popup2.evalJs(`Boolean(document.querySelector('#site-accts [data-item-id="${items.personal.id}"]'))`), 'personal site match visible');
      await popup2.realClick(`#site-accts [data-item-id="${items.personal.id}"]`);
      await waitFor(() => popup2.evalJs(`Boolean(document.querySelector('#site-accts [data-item-id="${items.personal.id}"].on'))`), 'personal selected');
      await popup2.realClick('[data-act="copyHome"][data-kind="password"]');
      await waitFor(() => popup2.evalJs('document.querySelector(".foot .msg.ok")?.textContent === "Password copied"'), 'personal password copied');
      const pasted = await browser.readClipboard(popup2);
      assert(pasted === items.personal.password, 'personal password paste mismatch');

      // Generator
      await popup2.realClick('.foot [data-act="gen"]');
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("gout"))'), 'generator output rendered');
      const pw = await popup2.evalJs('(document.getElementById("gout")?.textContent || "").trim()');
      assert(pw.length >= 8, `generator output too short: ${pw.length}`);
      await popup2.realClick('[data-act="back"]');
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("q"))'), 'back from generator');
      return `personal password exact copy ok; generator produced ${pw.length}-char password`;
    });

    // Step 7: Lock and Sign out — no shared name, password or key left on page, in storage, or in console
    await runStep('7', 'Lock and Sign out leave no shared name, password, or key in DOM, storage, or console', async () => {
      const popup2 = activePopup;
      await waitFor(() => popup2.evalJs('Boolean(document.querySelector("[data-act=lock]"))'), 'lock button visible');
      await popup2.evalJs('document.querySelector("[data-act=lock]").click()');
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("mp"))'), 'locked screen shown');

      const domLock = await popup2.evalJs('document.documentElement.innerHTML');
      const storeLock = await readStorageText(popup2);
      const logsLock = await popup2.readConsole();
      const orgNamesInLockStorage = findLeaksInText(storeLock, 'lock-storage', true).filter((h) => h.includes('org'));
      const lockLeaks = [
        ...findLeaksInText(domLock, 'lock-dom', true),
        ...findLeaksInText(storeLock, 'lock-storage', false),
        ...SECRET_LIST.flatMap((s) => whereLogged(logsLock, s).map((w) => `lock-console:${w}`)),
      ];
      assert(lockLeaks.length === 0, `Leaks after lock: ${lockLeaks.join(', ')}`);

      // Unlock and sign out
      await popup2.evalJs(`(() => { const el = document.getElementById("mp"); el.value = ${JSON.stringify(member.password)}; document.querySelector("form").requestSubmit(); })()`);
      await waitFor(() => popup2.evalJs('Boolean(document.getElementById("q"))'), 'unlocked again');
      await popup2.evalJs(`(async () => { const api = globalThis.browser || globalThis.chrome; return api.runtime.sendMessage({ type: 'signOut' }); })()`);
      await new Promise((r) => setTimeout(r, 800));
      const domOut = await popup2.evalJs('document.documentElement.innerHTML');
      const storeOut = await readStorageText(popup2);
      const logsOut = await popup2.readConsole();
      const outLeaks = [
        ...findLeaksInText(domOut, 'signout-dom', true),
        ...findLeaksInText(storeOut, 'signout-storage', true),
        ...SECRET_LIST.flatMap((s) => whereLogged(logsOut, s).map((w) => `signout-console:${w}`)),
      ];
      assert(outLeaks.length === 0, `Leaks after sign-out: ${outLeaks.join(', ')}`);
      const note = orgNamesInLockStorage.length
        ? ` (NOTE: raw syncCache keeps org names in storage.local while locked: ${orgNamesInLockStorage.join(', ')}; wiped on sign-out)`
        : '';
      const logCount = Array.isArray(logsOut)
        ? logsOut.length
        : Object.values(logsOut || {}).reduce((a, v) => a + (Array.isArray(v) ? v.length : 0), 0);
      return `zero leaks in DOM, storage, and console after lock and sign-out (console entries checked: ${logCount})${note}`;
    });
  } finally {
    await browser.close();
    try { fs.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
    try { fs.rmSync(extDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  }

  const failed = results.filter((r) => r.status === 'FAIL');
  const report = { browser: LABEL, engine: ENGINE, overall: failed.length === 0 ? 'PASS' : 'FAIL', results };
  fs.writeFileSync(path.join(OUT_DIR, `qa-pr32-${LABEL}.json`), JSON.stringify(report, null, 2) + '\n');
  console.log(`\n[${LABEL}] OVERALL: ${report.overall} (${results.length - failed.length}/${results.length} passed)`);
  if (failed.length > 0) process.exit(1);
}

main().catch(async (err) => {
  console.error(`[${LABEL}] FATAL:`, scrub(err?.stack || err));
  await failShot('fatal');
  process.exit(1);
});
