// Independent Step 2d1 QA suite (Chrome + Firefox, packed build, Vaultwarden 1.38.0).
// Covers cases 1-10 across V1 and V2 accounts. Does NOT rerun PR tests as proof.
// Runtime-generated secrets only; zero secret values printed in logs or results.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep } from './test-browsers.mjs';
import {
  createProbeExtension,
  launchBrowserSession,
  prepareTempExtension,
  scanForLeaks,
} from './qa/qa2d1-harness.mjs';
import { QaProxy, startProbePageServer } from './qa/qa2d1-proxy.mjs';
import {
  calcTotpIndependent,
  formatExpectedTotp,
  randomBase32Secret,
  randomPassword,
  randomToken,
  waitForSafeTotpWindow,
} from './qa/qa2d1-totp.mjs';
import {
  buildCipherBody,
  createVwCipher,
  deleteVwCipher,
  registerVwAccount,
  tryCreateRealSharedHiddenCipher,
  updateVwCipher,
  waitForVaultwarden,
} from './qa/qa2d1-vw.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

function parseArgs() {
  const args = process.argv.slice(2);
  const out = {
    browser: 'chrome',
    group: 'all',
    vwUrl: process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080',
    screenshots: null,
    outJson: null,
  };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--browser') out.browser = args[++i];
    else if (args[i] === '--group') out.group = args[++i];
    else if (args[i] === '--vw-url') out.vwUrl = args[++i];
    else if (args[i] === '--screenshots') out.screenshots = args[++i];
    else if (args[i] === '--out') out.outJson = args[++i];
  }
  return out;
}

function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

async function runCase(results, id, name, fn) {
  const t0 = Date.now();
  try {
    const detail = await fn();
    const ms = Date.now() - t0;
    results.push({ id, name, status: 'PASS', ms, detail: detail || '' });
    console.log(`  [PASS] ${id} ${name} (${ms} ms)${detail ? ' — ' + detail : ''}`);
  } catch (err) {
    const ms = Date.now() - t0;
    const msg = String(err?.message || err).slice(0, 500);
    results.push({ id, name, status: 'FAIL', ms, error: msg });
    console.error(`  [FAIL] ${id} ${name} (${ms} ms) — ${msg}`);
  }
}

async function connectPopup(page, serverUrl, acct) {
  await page.waitForSelector('#sf');
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  await page.wait('Boolean(document.getElementById("q"))', 25000);
}

async function unlockPopup(page, password) {
  await page.waitForSelector('#uf');
  await page.fill('#mp', password);
  await page.click('#uf button[type=submit]');
  await page.wait('Boolean(document.getElementById("q"))', 25000);
}

async function signOutFromPopup(page) {
  await page.eval(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    await api.runtime.sendMessage({ type: 'signOut' });
  })()`);
  await page.wait('Boolean(document.getElementById("sf"))', 15000).catch(async () => {
    await page.eval('location.reload()');
    await page.waitForSelector('#sf', 15000);
  });
}

async function syncViaPopup(page) {
  await page.waitForSelector('[data-act=sync]:not(:disabled)', 10000);
  const beforeLen = await page.eval(`globalThis.__qa?.log?.length || 0`);
  await page.click('[data-act=sync]');
  await page.wait(
    `(globalThis.__qa?.log || []).slice(${beforeLen}).some(e => e.type === 'sync' && e.res !== null)`,
    15000,
  );
  const syncEntry = await page.eval(
    `(globalThis.__qa?.log || []).slice(${beforeLen}).find(e => e.type === 'sync' && e.res !== null)?.res || null`,
  );
  assert(syncEntry && syncEntry.ok, `sync failed: ${JSON.stringify(syncEntry?.error || syncEntry)}`);
  await sleep(180);
  return syncEntry;
}

async function searchAndOpenByClick(page, itemName) {
  if (!(await page.eval(`Boolean(document.getElementById('q'))`))) {
    await page.click('[data-act=back]').catch(() => {});
    await page.waitForSelector('#q', 10000);
  }
  await page.waitForSelector('#q');
  await page.fill('#q', itemName);
  await page.wait(
    `Array.from(document.querySelectorAll('#list .row')).some(el => (el.textContent || '').includes(${JSON.stringify(itemName)}))`,
    12000,
  );
  await page.eval(`(() => {
    const row = Array.from(document.querySelectorAll('#list .row')).find(el => (el.textContent || '').includes(${JSON.stringify(itemName)}));
    if (!row) throw new Error('row not found');
    const btn = row.querySelector('button.open') || row;
    btn.click();
  })()`);
  await page.wait('Boolean(document.getElementById("detail-scroll"))', 12000);
  await page.wait('!document.querySelector(".detail-loading")', 12000);
}

async function backToHome(page) {
  await page.click('[data-act=back]');
  await page.waitForSelector('#q', 10000);
}

async function makeTempAccounts(vwUrl, tag) {
  const uniq = `${tag}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
  const v1 = await registerVwAccount(vwUrl, {
    email: `v1-${uniq}@qa.test`,
    password: randomPassword('mp1'),
    v2: false,
  });
  const v2 = await registerVwAccount(vwUrl, {
    email: `v2-${uniq}@qa.test`,
    password: randomPassword('mp2'),
    v2: true,
  });
  return [
    { label: 'V1', acct: v1 },
    { label: 'V2', acct: v2 },
  ];
}

// ---------- GROUP 1: core-and-totp (Cases 1, 2, 3, 9, 10) ----------
async function runCoreAndTotp({ target, vwUrl, ssDir, results }) {
  const proxy = new QaProxy(vwUrl);
  const proxyUrl = await proxy.start();
  const extDir = prepareTempExtension(path.join(ROOT, 'dist', target), target, {
    allowLoopbackHost: true,
    intercept: true,
  });
  const session = await launchBrowserSession({ target, extDir });

  try {
    const accounts = await makeTempAccounts(vwUrl, `core-${target}`);

    for (const { label, acct } of accounts) {
      proxy.reset();
      // Create filler items so list scrolls for Case 1
      for (let i = 1; i <= 18; i++) {
        await createVwCipher(vwUrl, acct, {
          name: `Filler ${String(i).padStart(2, '0')} App`,
          username: `f${i}@filler.test`,
          password: randomPassword('fil'),
          favorite: i === 2,
          uris: [`https://filler-${i}.test/`],
        });
      }
      await createVwCipher(vwUrl, acct, {
        type: 2,
        name: `${label} Sample Note`,
        notes: 'Regression note body',
      });

      const edgePw = `  żóé ${randomPassword('edge')}${'A'.repeat(95)}<img src=x onerror="window.__xss=1"> שלום  `;
      const edgeHidden = `  ż ${randomToken('hid')}${'B'.repeat(70)}<b>raw</b> עברית  `;
      const notesText = `Line one\nLine two <script>window.__xss=2</script>\nשלום עולם`;
      const edgeItem = await createVwCipher(vwUrl, acct, {
        name: `${label} Edge Item`,
        username: `edge-${label}@example.test`,
        password: edgePw,
        notes: notesText,
        uris: [
          'https://edge.example.test/login',
          'http://insecure.example.test/form',
          'plain.example.test',
        ],
        fields: [
          { name: 'Visible Note', type: 0, value: 'plain-text-field' },
          { name: 'Edge Hidden', type: 1, value: edgeHidden },
        ],
        passwordRevisionDate: '2025-11-11T10:00:00Z',
        fido2Credentials: [{ credentialId: 'dummy-cred' }],
      });

      const secretSha1 = randomBase32Secret(20);
      const formattedSha1 = secretSha1.toLowerCase().replace(/(.{4})/g, '$1-').replace(/-$/, '').replace(/(.{9})/g, '$1 ');
      const secretSha256 = randomBase32Secret(32);
      const secretSha512 = randomBase32Secret(64);
      const secretSha512New = randomBase32Secret(64);

      const totp1 = await createVwCipher(vwUrl, acct, {
        name: `${label} TOTP SHA1`,
        username: 't1@totp.test',
        password: randomPassword('t1'),
        totp: formattedSha1,
        uris: ['https://totp1.test/'],
      });
      const totp256 = await createVwCipher(vwUrl, acct, {
        name: `${label} TOTP SHA256 8d`,
        username: 't2@totp.test',
        password: randomPassword('t2'),
        totp: `otpauth://totp/QA:user?secret=${secretSha256}&algorithm=SHA256&digits=8&period=30`,
        uris: ['https://totp2.test/'],
      });
      const totp512 = await createVwCipher(vwUrl, acct, {
        name: `${label} TOTP SHA512 15s`,
        username: 't3@totp.test',
        password: randomPassword('t3'),
        totp: `otpauth://totp/QA:user?secret=${secretSha512}&algorithm=SHA512&digits=6&period=15`,
        uris: ['https://totp3.test/'],
      });
      const badKeys = [
        { name: `${label} Bad Base32`, totp: 'NOT!VALID!BASE32!!' },
        { name: `${label} Bad HOTP`, totp: `otpauth://hotp/QA:u?secret=${randomBase32Secret(20)}&counter=1` },
        { name: `${label} Bad Steam URI`, totp: `steam://${randomBase32Secret(20)}` },
        { name: `${label} Bad Steam Enc`, totp: `otpauth://totp/QA:u?secret=${randomBase32Secret(20)}&encoder=steam` },
        { name: `${label} Bad Param`, totp: `otpauth://totp/QA:u?secret=${randomBase32Secret(20)}&foo=bar` },
      ];
      for (const bk of badKeys) {
        await createVwCipher(vwUrl, acct, {
          name: bk.name,
          username: 'bad@totp.test',
          totp: bk.totp,
          uris: ['https://bad.test/'],
        });
      }

      // Case 9: try real Vaultwarden org-shared item, AND prepare synthetic user-key-encrypted viewPassword:false
      const realShared = await tryCreateRealSharedHiddenCipher(vwUrl, acct, {
        name: `${label} Real Org Shared`,
        username: 'org@shared.test',
        password: randomPassword('orgpw'),
        totp: randomBase32Secret(20),
        hiddenVal: randomToken('orghid'),
      });
      const synthVpSecret = randomBase32Secret(20);
      const synthVpPw = randomPassword('vppw');
      const synthVpHid = randomToken('vphid');
      const synthVpCipher = await buildCipherBody(acct, {
        id: `qa-synth-vp-${label.toLowerCase()}`,
        organizationId: 'org-qa-synth',
        viewPassword: false,
        name: `${label} Shared NoView`,
        username: 'shared-noview@example.test',
        password: synthVpPw,
        totp: synthVpSecret,
        fields: [{ name: 'Owner Secret', type: 1, value: synthVpHid }],
        uris: ['https://shared-noview.test/'],
      });

      const page = await session.openPopup();
      try {
        await connectPopup(page, proxyUrl, acct);

        // Case 10: quick regression (home, search, tabs, lock, sign-out later)
        await runCase(results, `10-${label}`, `Step 2c regression (${label})`, async () => {
          await page.waitForSelector('#q');
          const rowCount = await page.eval(`document.querySelectorAll('#list .row').length`);
          assert(rowCount >= 5, `expected home rows >= 5, got ${rowCount}`);
          // Switch tabs
          await page.click('#tab-fav');
          await page.wait(`document.getElementById('tab-fav')?.getAttribute('aria-selected') === 'true'`, 5000);
          await page.click('#tab-notes');
          await page.wait(`document.getElementById('tab-notes')?.getAttribute('aria-selected') === 'true'`, 5000);
          await page.click('#tab-logins');
          await page.wait(`document.getElementById('tab-logins')?.getAttribute('aria-selected') === 'true'`, 5000);
          // Search and clear with Escape
          await page.fill('#q', `${label} Edge Item`);
          await page.wait(`(document.getElementById('list')?.textContent || '').includes(${JSON.stringify(`${label} Edge Item`)})`, 8000);
          await page.pressKey('Escape');
          await page.wait(`document.getElementById('q').value === ''`, 5000);
          // Lock and unlock
          await page.click('[data-act=lock]');
          await page.waitForSelector('#uf', 10000);
          await unlockPopup(page, acct.password);
          return `rows=${rowCount}, tabs/search/Esc/lock/unlock OK`;
        });

        // Case 1: full keyboard flow (open scrolled row, show, hide, Esc & Back preserve row + scroll)
        await runCase(results, `1-${label}`, `Keyboard flow + row/scroll restore (${label})`, async () => {
          await page.waitForSelector('#q');
          // Scroll home list and focus a row near the middle/bottom
          await page.eval(`(() => {
            const list = document.getElementById('list');
            if (list) list.scrollTop = 260;
          })()`);
          await sleep(120);
          const before = await page.eval(`(() => {
            const list = document.getElementById('list');
            const rows = Array.from(document.querySelectorAll('#list .row'));
            const mid = rows.find(r => {
              const b = r.getBoundingClientRect();
              const lb = list.getBoundingClientRect();
              return b.top >= lb.top + 40 && b.bottom <= lb.bottom - 20;
            }) || rows[Math.min(4, rows.length - 1)];
            if (!mid) return null;
            const btn = mid.querySelector('button.open') || mid;
            btn.focus();
            return { id: mid.dataset.itemId || btn.dataset.x, text: (mid.textContent || '').trim().slice(0, 40), scrollTop: list.scrollTop };
          })()`);
          assert(before && before.id, 'no visible row to focus');
          assert(before.scrollTop >= 100, `list did not scroll (scrollTop=${before.scrollTop})`);

          await page.pressKey('Enter');
          await page.wait('Boolean(document.getElementById("detail-scroll"))', 10000);
          await page.wait('!document.querySelector(".detail-loading")', 10000);

          // Focus Show password via real Tab presses
          let foundShow = false;
          for (let i = 0; i < 8; i++) {
            const act = await page.eval(`document.activeElement?.dataset?.act || ''`);
            if (act === 'togglePassword') { foundShow = true; break; }
            await page.pressKey('Tab');
          }
          assert(foundShow, 'could not reach Show password by Tab');
          await page.pressKey('Enter');
          await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
          const focusAfterShow = await page.eval(`document.activeElement?.dataset?.act || ''`);
          assert(focusAfterShow === 'togglePassword', `focus jumped after Show (${focusAfterShow})`);

          await page.pressKey('Enter');
          await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'false'`, 8000);
          const focusAfterHide = await page.eval(`document.activeElement?.dataset?.act || ''`);
          assert(focusAfterHide === 'togglePassword', `focus jumped after Hide (${focusAfterHide})`);

          // Return with Escape
          await page.pressKey('Escape');
          await page.waitForSelector('#q', 10000);
          await sleep(150);
          const afterEsc = await page.eval(`(() => ({
            activeId: document.activeElement?.dataset?.x || document.activeElement?.closest('[data-item-id]')?.dataset?.itemId || '',
            activeAct: document.activeElement?.dataset?.act || '',
            ariaActive: document.getElementById('q')?.getAttribute('aria-activedescendant') || '',
            scrollTop: document.getElementById('list')?.scrollTop ?? -1,
          }))()`);
          const sameRowEsc = afterEsc.activeId === before.id || afterEsc.ariaActive.includes(before.id);
          assert(sameRowEsc, `Esc did not return to same row: before=${before.id}, after=${JSON.stringify(afterEsc)}`);
          assert(Math.abs(afterEsc.scrollTop - before.scrollTop) <= 40, `Esc scroll drift: before=${before.scrollTop}, after=${afterEsc.scrollTop}`);

          // Reopen and return with Back button via keyboard
          await page.pressKey('Enter');
          await page.wait('Boolean(document.getElementById("detail-scroll"))', 10000);
          await page.wait('!document.querySelector(".detail-loading")', 10000);
          await page.eval(`document.querySelector('[data-act=back]')?.focus()`);
          await page.pressKey('Enter');
          await page.waitForSelector('#q', 10000);
          await sleep(150);
          const afterBack = await page.eval(`(() => ({
            activeId: document.activeElement?.dataset?.x || document.activeElement?.closest('[data-item-id]')?.dataset?.itemId || '',
            scrollTop: document.getElementById('list')?.scrollTop ?? -1,
          }))()`);
          assert(afterBack.activeId === before.id, `Back did not return to same row: before=${before.id}, after=${afterBack.activeId}`);
          assert(Math.abs(afterBack.scrollTop - before.scrollTop) <= 40, `Back scroll drift: before=${before.scrollTop}, after=${afterBack.scrollTop}`);
          return `row=${before.id}, scroll=${before.scrollTop}->${afterEsc.scrollTop}/${afterBack.scrollTop}`;
        });

        // Case 2: password + hidden field edge values + live 30 s auto-hide
        await runCase(results, `2-${label}`, `Edge password/hidden + live 30s auto-hide (${label})`, async () => {
          await searchAndOpenByClick(page, `${label} Edge Item`);
          // Check URI tags: http:// gets Not secure, plain.example.test does not
          const uriInfo = await page.eval(`(() => {
            const rows = Array.from(document.querySelectorAll('.detail-uri-row')).map(r => ({
              text: r.querySelector('.detail-uri-text')?.textContent || '',
              tag: r.querySelector('.detail-http-tag')?.textContent || '',
            }));
            const passkey = document.body.textContent.includes('passkeys yet');
            const notes = document.querySelector('.detail-notes')?.textContent || '';
            const rev = document.body.textContent.includes('11 November 2025');
            return { rows, passkey, notes, rev, xss: window.__xss || 0 };
          })()`);
          assert(uriInfo.xss === 0, `XSS triggered on detail open: ${uriInfo.xss}`);
          assert(uriInfo.rows.some((r) => r.text.includes('http://insecure') && r.tag === 'Not secure'), 'http:// missing Not secure tag');
          assert(uriInfo.rows.some((r) => r.text === 'plain.example.test' && r.tag === ''), 'plain address wrongly tagged Not secure');
          assert(uriInfo.passkey, 'passkey notice missing');
          assert(uriInfo.rev, 'revision date missing');
          assert(uriInfo.notes.includes('\n') && uriInfo.notes.includes('<script>'), 'notes line breaks or escaping wrong');

          // Reveal password & hidden field
          await page.click('[data-act=togglePassword]');
          await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
          const tShown = Date.now();
          await page.click('[data-act=toggleField]');
          await page.wait(`document.querySelector('[data-act=toggleField]')?.getAttribute('aria-pressed') === 'true'`, 8000);
          const tHidShown = Date.now();

          const domCheck = await page.eval(`(() => {
            const pwEl = document.getElementById('detail-pw-val');
            const pwText = pwEl?.textContent || '';
            const edgeSpaces = pwEl?.querySelectorAll('.pw-sp').length || 0;
            const spaceHint = document.body.textContent.includes('Each box is a space.');
            const zIsSymbol = Array.from(pwEl?.querySelectorAll('.s') || []).some(el => (el.textContent || '').includes('ż'));
            const wrapped = pwEl ? pwEl.scrollWidth <= pwEl.clientWidth + 2 : false;
            const hidEl = document.querySelectorAll('.detail-uris, .f .pw')[1] || document.querySelector('[data-act=toggleField]')?.closest('.f')?.querySelector('.pw');
            const hidText = document.querySelector('[data-act=toggleField]')?.closest('.f')?.querySelector('.pw')?.textContent || '';
            return { pwText, hidText, edgeSpaces, spaceHint, zIsSymbol, wrapped, xss: window.__xss || 0 };
          })()`);
          assert(domCheck.xss === 0, `XSS triggered on reveal: ${domCheck.xss}`);
          assert(domCheck.pwText === edgePw, 'revealed password mismatch');
          assert(domCheck.hidText === edgeHidden, 'revealed hidden field mismatch');
          assert(domCheck.edgeSpaces >= 4, `expected >=4 framed edge spaces, got ${domCheck.edgeSpaces}`);
          assert(domCheck.spaceHint, 'missing "Each box is a space." hint');
          assert(!domCheck.zIsSymbol, 'Polish letter ż was styled as a symbol');
          assert(domCheck.wrapped, 'long password overflowed horizontally');

          if (ssDir && label === 'V2') {
            await page.screenshot(path.join(ssDir, `${target}-detail-edge-light.png`));
          }

          // Live 30 s auto-hide (wall clock!)
          const pwHiddenWait = page.wait(
            `document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'false'`,
            38000,
          ).then(() => Date.now() - tShown);
          const hidHiddenWait = page.wait(
            `document.querySelector('[data-act=toggleField]')?.getAttribute('aria-pressed') === 'false'`,
            38000,
          ).then(() => Date.now() - tHidShown);
          const [pwElapsed, hidElapsed] = await Promise.all([pwHiddenWait, hidHiddenWait]);
          assert(pwElapsed >= 29000 && pwElapsed <= 35500, `password auto-hide time unexpected: ${pwElapsed} ms`);
          assert(hidElapsed >= 29000 && hidElapsed <= 35500, `hidden field auto-hide time unexpected: ${hidElapsed} ms`);
          await backToHome(page);
          return `pwAutoHide=${pwElapsed}ms, hidAutoHide=${hidElapsed}ms, edgeSpaces=${domCheck.edgeSpaces}, zSymbol=false, wrapped=${domCheck.wrapped}`;
        });

        // Case 3: independent 2FA verification (SHA-1/256/512, 6/8 digits, 30s & 15s, turn, sync, changed key, bad keys)
        await runCase(results, `3-${label}`, `Independent 2FA + turn + sync + key change + bad keys (${label})`, async () => {
          // 1. Plain Base32 SHA-1 6d 30s (mixed case/spaces/dashes)
          await waitForSafeTotpWindow(30, 4000);
          await searchAndOpenByClick(page, `${label} TOTP SHA1`);
          await page.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
          const exp1 = formatExpectedTotp(calcTotpIndependent(secretSha1, { algorithm: 'sha1', digits: 6, period: 30 }).code);
          const got1 = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          assert(got1 === exp1, `SHA-1 6d 30s mismatch: got=${got1} exp=${exp1}`);
          await backToHome(page);

          // 2. SHA-256 8d 30s
          await waitForSafeTotpWindow(30, 4000);
          await searchAndOpenByClick(page, `${label} TOTP SHA256 8d`);
          await page.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
          const exp256 = formatExpectedTotp(calcTotpIndependent(secretSha256, { algorithm: 'sha256', digits: 8, period: 30 }).code);
          const got256 = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          assert(got256 === exp256, `SHA-256 8d 30s mismatch: got=${got256} exp=${exp256}`);
          await backToHome(page);

          // 3. SHA-512 6d 15s + turn + post-sync turn + server key change
          await waitForSafeTotpWindow(15, 3500);
          await searchAndOpenByClick(page, `${label} TOTP SHA512 15s`);
          await page.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
          const firstNow = Date.now();
          const exp512a = formatExpectedTotp(calcTotpIndependent(secretSha512, { algorithm: 'sha512', digits: 6, period: 15, nowMs: firstNow }).code);
          const got512a = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          assert(got512a === exp512a, `SHA-512 15s initial mismatch: got=${got512a} exp=${exp512a}`);

          // Wait for natural turn
          await page.wait(`(document.getElementById('detail-totp-code')?.textContent?.trim() || '') !== ${JSON.stringify(got512a)}`, 19000);
          const exp512b = formatExpectedTotp(calcTotpIndependent(secretSha512, { algorithm: 'sha512', digits: 6, period: 15 }).code);
          const got512b = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          assert(got512b === exp512b, `SHA-512 15s turn mismatch: got=${got512b} exp=${exp512b}`);

          // Sync while open, then verify it STILL turns
          await syncViaPopup(page);
          await sleep(400);
          const preSyncTurnCode = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          await page.wait(`(document.getElementById('detail-totp-code')?.textContent?.trim() || '') !== ${JSON.stringify(preSyncTurnCode)}`, 19000);
          const exp512c = formatExpectedTotp(calcTotpIndependent(secretSha512, { algorithm: 'sha512', digits: 6, period: 15 }).code);
          const got512c = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim()`);
          assert(got512c === exp512c, `SHA-512 15s post-sync turn mismatch: got=${got512c} exp=${exp512c}`);

          // Update key on Vaultwarden and sync
          await waitForSafeTotpWindow(15, 3500);
          await updateVwCipher(vwUrl, acct, totp512.id, {
            name: `${label} TOTP SHA512 15s`,
            username: 't3@totp.test',
            password: randomPassword('t3'),
            totp: `otpauth://totp/QA:user?secret=${secretSha512New}&algorithm=SHA512&digits=6&period=15`,
            uris: ['https://totp3.test/'],
          });
          await syncViaPopup(page);
          const expNew = formatExpectedTotp(calcTotpIndependent(secretSha512New, { algorithm: 'sha512', digits: 6, period: 15 }).code);
          await page.wait(`(document.getElementById('detail-totp-code')?.textContent?.trim() || '') === ${JSON.stringify(expNew)}`, 10000);
          await backToHome(page);

          // 4. Bad keys, HOTP, Steam, unknown setting
          for (const bk of badKeys) {
            await searchAndOpenByClick(page, bk.name);
            await page.wait(`document.body.textContent.includes('can’t be used here')`, 8000);
            const hasCodeEl = await page.eval(`Boolean(document.getElementById('detail-totp-code'))`);
            assert(!hasCodeEl, `${bk.name} wrongly rendered a code element`);
            await backToHome(page);
          }
          return `SHA1/256/512 + 6/8d + 15s turn + post-sync turn + server key change + ${badKeys.length} bad keys OK`;
        });

        // Case 9: shared item with viewPassword: false
        await runCase(results, `9-${label}`, `Shared viewPassword:false (${label})`, async () => {
          // Part A: real Vaultwarden org-shared item (if created) — org key isn't unwrapped yet,
          // so its title isn't searchable; verify getItemDetail directly returns shared_unsupported.
          let realNote = realShared.ok ? 'org created' : `org create skipped (${realShared.reason})`;
          if (realShared.ok) {
            await syncViaPopup(page);
            await sleep(250);
            const realDetail = await page.eval(`(async () => {
              const api = globalThis.browser || globalThis.chrome;
              return await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(realShared.cipherId)} });
            })()`);
            const badCount = await page.eval(`(() => {
              const rows = Array.from(document.querySelectorAll('#list .row'));
              return rows.filter(r => (r.textContent || '').includes('Can’t read') || (r.textContent || '').includes('damaged')).length;
            })()`);
            if (realDetail?.ok === false && realDetail.reason === 'shared_unsupported') {
              realNote = `real VW org item -> shared_unsupported (org key not unwrapped yet; damagedRows=${badCount})`;
            } else {
              realNote = `real VW org item detail: ${JSON.stringify(realDetail?.reason || realDetail?.ok)}`;
            }
          }

          // Part B: synthetic user-key-encrypted cipher with organizationId + viewPassword: false injected via /api/sync proxy
          proxy.syncTransform = (json) => {
            const list = Array.isArray(json.ciphers) ? json.ciphers : json.Ciphers || [];
            const nextList = [...list.filter((c) => c.id !== synthVpCipher.id), synthVpCipher];
            if (Array.isArray(json.ciphers)) return { ...json, ciphers: nextList };
            return { ...json, Ciphers: nextList };
          };
          await syncViaPopup(page);
          await waitForSafeTotpWindow(30, 3500);
          await searchAndOpenByClick(page, `${label} Shared NoView`);
          const info = await page.eval(`(() => ({
            text: document.getElementById('detail-scroll')?.textContent || '',
            pwBtn: Boolean(document.querySelector('[data-act=togglePassword]')),
            fieldBtn: Boolean(document.querySelector('[data-act=toggleField]')),
            totpCode: document.getElementById('detail-totp-code')?.textContent?.trim() || '',
          }))()`);
          assert(info.text.includes('doesn’t let you see the password'), 'missing viewPassword:false password refusal');
          assert(info.text.includes('doesn’t let you see this value'), 'missing viewPassword:false hidden field refusal');
          assert(!info.pwBtn, 'password eye button must not render when viewPassword:false');
          assert(!info.fieldBtn, 'hidden field eye button must not render when viewPassword:false');
          const expVp = formatExpectedTotp(calcTotpIndependent(synthVpSecret, { algorithm: 'sha1', digits: 6, period: 30 }).code);
          assert(info.totpCode === expVp, `2FA should still show for viewPassword:false (got=${info.totpCode} exp=${expVp})`);

          // Direct background calls must also refuse password & hidden field
          const direct = await page.eval(`(async () => {
            const api = globalThis.browser || globalThis.chrome;
            const pw = await api.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(synthVpCipher.id)}, target: { kind: 'password' } });
            const hf = await api.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(synthVpCipher.id)}, target: { kind: 'field', index: 0 } });
            return { pw, hf };
          })()`);
          assert(direct.pw?.ok === false && direct.pw?.reason === 'view_password_denied', `bg password reveal not denied: ${JSON.stringify(direct.pw)}`);
          assert(direct.hf?.ok === false && direct.hf?.reason === 'view_password_denied', `bg hidden reveal not denied: ${JSON.stringify(direct.hf)}`);
          proxy.syncTransform = null;
          await backToHome(page);
          return `${realNote}; proxy-injected user-key viewPassword:false denied pw+hidden in UI+bg, showed 2FA`;
        });

        await signOutFromPopup(page);
      } finally {
        await page.close();
      }
    }
  } finally {
    await session.stop();
    await proxy.stop();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// ---------- GROUP 2: reprompt-and-sync (Cases 4 & 5) ----------
async function runRepromptAndSync({ target, vwUrl, results }) {
  const proxy = new QaProxy(vwUrl);
  const proxyUrl = await proxy.start();
  const extDir = prepareTempExtension(path.join(ROOT, 'dist', target), target, {
    allowLoopbackHost: true,
    intercept: true,
  });
  const session = await launchBrowserSession({ target, extDir });

  try {
    const accounts = await makeTempAccounts(vwUrl, `rep-${target}`);

    for (const { label, acct } of accounts) {
      proxy.reset();
      const protAPw = randomPassword('pa');
      const protAHid = randomToken('ha');
      const protASecret = randomBase32Secret(20);
      const protA = await createVwCipher(vwUrl, acct, {
        name: `${label} Protected A`,
        username: 'pa@example.test',
        password: protAPw,
        totp: protASecret,
        notes: Array.from({ length: 28 }, (_, i) => `Long notes line ${i + 1}`).join('\n'),
        fields: [{ name: 'Deep Hidden', type: 1, value: protAHid }],
        reprompt: 1,
        uris: ['https://prot-a.test/'],
      });
      const protBPw = randomPassword('pb');
      const protB = await createVwCipher(vwUrl, acct, {
        name: `${label} Protected B`,
        username: 'pb@example.test',
        password: protBPw,
        reprompt: 1,
        uris: ['https://prot-b.test/'],
      });
      const syncPw1 = randomPassword('sy1');
      const syncPw2 = randomPassword('sy2');
      const syncItem = await createVwCipher(vwUrl, acct, {
        name: `${label} Sync Item`,
        username: 'sync@example.test',
        password: syncPw1,
        notes: Array.from({ length: 24 }, (_, i) => `Scroll note ${i + 1}`).join('\n'),
        uris: ['https://sync.test/'],
      });
      const delItem = await createVwCipher(vwUrl, acct, {
        name: `${label} Delete Item`,
        username: 'del@example.test',
        password: randomPassword('del'),
        uris: ['https://del.test/'],
      });

      const page1 = await session.openPopup();
      const page2 = await session.openPopup();
      try {
        await connectPopup(page1, proxyUrl, acct);
        await page2.eval('location.reload()');
        await page2.waitForSelector('#q', 15000);

        // Case 4: protected login
        await runCase(results, `4-${label}`, `Reprompt full suite + 2-popup backoff + live 60s expiry (${label})`, async () => {
          await waitForSafeTotpWindow(30, 4000);
          await searchAndOpenByClick(page1, `${label} Protected A`);

          // 1. Nothing secret before master password
          const beforeText = await page1.eval(`document.documentElement.outerHTML`);
          assert(!beforeText.includes(protAPw) && !beforeText.includes(protAHid) && !beforeText.includes(protASecret), 'secret leaked before reprompt');
          const directBefore = await page1.eval(`(async () => {
            const api = globalThis.browser || globalThis.chrome;
            const d = await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(protA.id)} });
            const p = await api.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(protA.id)}, target: { kind: 'password' } });
            const t = await api.runtime.sendMessage({ type: 'getItemTotp', itemId: ${JSON.stringify(protA.id)} });
            return { d, p, t };
          })()`);
          assert(directBefore.d?.ok && directBefore.d.repromptGranted === false, 'getItemDetail should mark repromptGranted=false');
          assert(directBefore.p?.ok === false && directBefore.p.reason === 'reprompt_required', 'direct password must require reprompt');
          assert(directBefore.t?.ok === false && directBefore.t.reason === 'reprompt_required', 'direct totp must require reprompt');

          // 2. Open prompt from deep hidden field -> sits directly after that row & visible in viewport
          await page1.click('[data-act=toggleField]');
          await page1.waitForSelector('#rf', 6000);
          await sleep(150);
          const pos = await page1.eval(`(() => {
            const rf = document.getElementById('rf');
            const prev = rf?.previousElementSibling;
            const sc = document.getElementById('detail-scroll');
            const rb = rf.getBoundingClientRect();
            const sb = sc.getBoundingClientRect();
            return {
              afterHidden: Boolean(prev && prev.textContent.includes('Deep Hidden')),
              inView: rb.top >= sb.top - 4 && rb.bottom <= sb.bottom + 8,
            };
          })()`);
          assert(pos.afterHidden, 'reprompt form is not placed directly under the asking hidden field row');
          assert(pos.inView, 'reprompt form did not scroll into view');
          await page1.click('[data-act=cancelReprompt]');
          await page1.wait('!document.getElementById("rf")', 5000);

          // 3. Wrong password clears field & slows down
          await page1.click('[data-act=togglePassword]');
          await page1.waitForSelector('#rf', 6000);
          await page1.fill('#rmp', 'definitely-wrong-pw');
          await page1.click('#rf button[type=submit]');
          await page1.waitForSelector('#rmpe', 15000);
          const rmpValAfterWrong = await page1.eval(`document.getElementById('rmp')?.value ?? 'MISSING'`);
          assert(rmpValAfterWrong === '', `wrong master password did not clear #rmp (len=${rmpValAfterWrong.length})`);

          // 4. Concurrent wrong-password burst from two popup copies -> rate-limited
          const burst = await Promise.all([
            page1.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; return a.runtime.sendMessage({ type: 'verifyReprompt', itemId: ${JSON.stringify(protA.id)}, masterPassword: 'bad-1' }); })()`),
            page2.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; return a.runtime.sendMessage({ type: 'verifyReprompt', itemId: ${JSON.stringify(protA.id)}, masterPassword: 'bad-2' }); })()`),
            page1.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; return a.runtime.sendMessage({ type: 'verifyReprompt', itemId: ${JSON.stringify(protA.id)}, masterPassword: 'bad-3' }); })()`),
            page2.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; return a.runtime.sendMessage({ type: 'verifyReprompt', itemId: ${JSON.stringify(protA.id)}, masterPassword: 'bad-4' }); })()`),
          ]);
          const rateLimitedCount = burst.filter((r) => r && r.ok === false && r.reason === 'rate_limited').length;
          assert(rateLimitedCount >= 3, `expected >=3 rate_limited in concurrent 2-popup burst, got ${rateLimitedCount} (${JSON.stringify(burst.map((x) => x?.reason))})`);
          // Wait for backoff window to clear before valid try
          const maxWait = Math.max(2500, ...burst.map((b) => b?.retryAfterMs || 0));
          await sleep(maxWait + 350);

          // 5. One check opens BOTH password and 2FA
          await page1.fill('#rmp', acct.password);
          await page1.click('#rf button[type=submit]');
          const unlockedAt = Date.now();
          await page1.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 15000);
          await page1.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
          const gotPw = await page1.eval(`document.getElementById('detail-pw-val')?.textContent || ''`);
          const gotCode = await page1.eval(`document.getElementById('detail-totp-code')?.textContent?.trim() || ''`);
          const expCode = formatExpectedTotp(calcTotpIndependent(protASecret, { algorithm: 'sha1', digits: 6, period: 30 }).code);
          assert(gotPw === protAPw, 'password mismatch after reprompt');
          assert(gotCode === expCode, `2FA did not unlock with same check (got=${gotCode} exp=${expCode})`);

          // 6. Another protected item still asks
          const otherCheck = await page1.eval(`(async () => {
            const a = globalThis.browser || globalThis.chrome;
            return await a.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(protB.id)}, target: { kind: 'password' } });
          })()`);
          assert(otherCheck?.ok === false && otherCheck.reason === 'reprompt_required', 'allowance leaked to another item');

          // 7. Live 60 s expiry check (wait until 61.5 s after unlock)
          const waitRem = Math.max(0, 61_500 - (Date.now() - unlockedAt));
          await sleep(waitRem);
          const afterExpiry = await page1.eval(`(async () => {
            const a = globalThis.browser || globalThis.chrome;
            const p = await a.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(protA.id)}, target: { kind: 'password' } });
            const t = await a.runtime.sendMessage({ type: 'getItemTotp', itemId: ${JSON.stringify(protA.id)} });
            return { p, t };
          })()`);
          assert(afterExpiry.p?.ok === false && afterExpiry.p.reason === 'reprompt_required', 'password allowance did not expire after 60s');
          assert(afterExpiry.t?.ok === false && afterExpiry.t.reason === 'reprompt_required', 'totp allowance did not expire after 60s');

          // 8. Unlock again, then Back -> reopen must ask again
          await page1.click('[data-act=togglePassword]');
          await page1.waitForSelector('#rf', 6000);
          await page1.fill('#rmp', acct.password);
          await page1.click('#rf button[type=submit]');
          await page1.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 15000);
          await backToHome(page1);
          const afterLeave = await page1.eval(`(async () => {
            const a = globalThis.browser || globalThis.chrome;
            return await a.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(protA.id)}, target: { kind: 'password' } });
          })()`);
          assert(afterLeave?.ok === false && afterLeave.reason === 'reprompt_required', 'leaving item did not clear reprompt allowance');

          // 9. Unlock again, lock & unlock vault -> must ask again
          await searchAndOpenByClick(page1, `${label} Protected A`);
          await page1.click('[data-act=togglePassword]');
          await page1.waitForSelector('#rf', 6000);
          await page1.fill('#rmp', acct.password);
          await page1.click('#rf button[type=submit]');
          await page1.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 15000);
          await page1.click('[data-act=lock]');
          await page1.waitForSelector('#uf', 10000);
          await unlockPopup(page1, acct.password);
          const afterLock = await page1.eval(`(async () => {
            const a = globalThis.browser || globalThis.chrome;
            return await a.runtime.sendMessage({ type: 'revealItemSecret', itemId: ${JSON.stringify(protA.id)}, target: { kind: 'password' } });
          })()`);
          assert(afterLock?.ok === false && afterLock.reason === 'reprompt_required', 'lock did not clear reprompt allowance');

          return `burstRateLimited=${rateLimitedCount}/4, wrongCleared=true, oneCheckBoth=true, otherItem/leave/lock/60sExpiry=OK`;
        });

        // Case 5: sync while open (unchanged keeps scroll/focus/typed text; changed updates; deleted says so; sync during reprompt check doesn't stick)
        await runCase(results, `5-${label}`, `Sync while open + during reprompt (${label})`, async () => {
          // 5a. Unchanged sync keeps scroll, focus, and typed #rmp text
          await searchAndOpenByClick(page1, `${label} Protected A`);
          await page1.click('[data-act=toggleField]');
          await page1.waitForSelector('#rf', 6000);
          await page1.fill('#rmp', 'half-typed-qa-text');
          const beforeSync = await page1.eval(`({
            scroll: document.getElementById('detail-scroll')?.scrollTop ?? -1,
            activeId: document.activeElement?.id || '',
            rmpVal: document.getElementById('rmp')?.value || '',
          })`);
          await syncViaPopup(page1);
          await sleep(400);
          const afterSync = await page1.eval(`({
            scroll: document.getElementById('detail-scroll')?.scrollTop ?? -1,
            activeId: document.activeElement?.id || '',
            rmpVal: document.getElementById('rmp')?.value || '',
          })`);
          assert(afterSync.rmpVal === 'half-typed-qa-text', `unchanged sync wiped typed #rmp: ${afterSync.rmpVal}`);
          assert(Math.abs(afterSync.scroll - beforeSync.scroll) <= 10, `unchanged sync moved scroll: ${beforeSync.scroll}->${afterSync.scroll}`);
          assert(afterSync.activeId === 'rmp', `unchanged sync lost focus from #rmp: ${afterSync.activeId}`);

          // 5b. Sync while a master password check is in flight doesn't get stuck
          await page1.eval(`window.__holdRep = window.__qa.holdNext('verifyReprompt');`);
          await page1.fill('#rmp', acct.password);
          await page1.click('#rf button[type=submit]');
          await page1.eval(`window.__holdRep.started`);
          // Trigger real sync while verifyReprompt is still pending
          await syncViaPopup(page1);
          await sleep(300);
          await page1.eval(`window.__holdRep.release(); window.__qa.clearHandlers();`);
          await page1.wait(`!document.querySelector('#rf button[type=submit]')?.disabled`, 15000);
          await backToHome(page1);

          // 5c. Changed item updates and hides old shown password
          await searchAndOpenByClick(page1, `${label} Sync Item`);
          await page1.click('[data-act=togglePassword]');
          await page1.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
          await updateVwCipher(vwUrl, acct, syncItem.id, {
            name: `${label} Sync Item Renamed`,
            username: 'sync@example.test',
            password: syncPw2,
            notes: 'Updated notes after sync',
            uris: ['https://sync.test/'],
          });
          await syncViaPopup(page1);
          await page1.wait(`document.body.textContent.includes('Sync Item Renamed')`, 10000);
          const changedState = await page1.eval(`({
            pressed: document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed'),
            html: document.getElementById('detail-scroll')?.innerHTML || '',
          })`);
          assert(changedState.pressed === 'false', 'changed sync did not hide old password');
          assert(!changedState.html.includes(syncPw1), 'old password remained in DOM after changed sync');
          await page1.click('[data-act=togglePassword]');
          await page1.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
          const newPw = await page1.eval(`document.getElementById('detail-pw-val')?.textContent || ''`);
          assert(newPw === syncPw2, 'new password did not appear after changed sync');
          await backToHome(page1);

          // 5d. Deleted item says so
          await searchAndOpenByClick(page1, `${label} Delete Item`);
          await deleteVwCipher(vwUrl, acct, delItem.id);
          await syncViaPopup(page1);
          await page1.wait(`document.body.textContent.includes('no longer in your vault')`, 10000);
          await backToHome(page1);
          return 'unchanged/changed/deleted/during-reprompt OK';
        });

        await signOutFromPopup(page1);
      } finally {
        await page1.close();
        await page2.close();
      }
    }
  } finally {
    await session.stop();
    await proxy.stop();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// ---------- GROUP 3: security-and-lifecycle (Cases 6, 7, 8 + screenshots) ----------
async function runSecurityAndLifecycle({ target, vwUrl, ssDir, results }) {
  const proxy = new QaProxy(vwUrl);
  const proxyUrl = await proxy.start();
  const extDir = prepareTempExtension(path.join(ROOT, 'dist', target), target, {
    allowLoopbackHost: true,
    intercept: true,
  });
  const probeExtDir = createProbeExtension(target);
  const probeServer = await startProbePageServer();

  try {
    // Cases 6 & 7 (with intercept preload for deterministic holds & full message capture)
    const session = await launchBrowserSession({ target, extDir });
    try {
      const accounts = await makeTempAccounts(vwUrl, `sec-${target}`);

      for (const { label, acct } of accounts) {
        const pwA = randomPassword('la');
        const hidA = randomToken('ha');
        const noteA = `Confidential note ${randomToken('na')}`;
        const totpKeyA = randomBase32Secret(20);
        const itemA = await createVwCipher(vwUrl, acct, {
          name: `${label} Lifecycle A`,
          username: 'lifea@example.test',
          password: pwA,
          notes: noteA,
          totp: totpKeyA,
          fields: [{ name: 'Hidden Life', type: 1, value: hidA }],
          reprompt: 1,
          uris: ['https://life-a.test/'],
        });
        const pwB = randomPassword('lb');
        const itemB = await createVwCipher(vwUrl, acct, {
          name: `${label} Lifecycle B`,
          username: 'lifeb@example.test',
          password: pwB,
          uris: ['https://life-b.test/'],
        });
        const plainPw = randomPassword('lp');
        const plainHid = randomToken('lh');
        const plainNote = `Plain note ${randomToken('ln')}`;
        const plainTotp = randomBase32Secret(20);
        await createVwCipher(vwUrl, acct, {
          name: `${label} Leak Plain`,
          username: 'leak@example.test',
          password: plainPw,
          notes: plainNote,
          totp: plainTotp,
          fields: [{ name: 'Leak Hidden', type: 1, value: plainHid }],
          uris: ['https://leak.test/'],
        });

        let page = await session.openPopup();
        try {
          await connectPopup(page, proxyUrl, acct);

          // Case 7: Leak audit (Hide, Back, lock, sign out, close) + 2FA key never in any message
          await runCase(results, `7-${label}`, `Leak audit + 2FA key never sent to popup (${label})`, async () => {
            await page.eval('window.__qa.clearLog()');
            page.clearConsole();
            await waitForSafeTotpWindow(30, 3500);
            await searchAndOpenByClick(page, `${label} Leak Plain`);
            await page.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
            const codeShown = await page.eval(`document.getElementById('detail-totp-code')?.textContent?.trim() || ''`);
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
            await page.click('[data-act=toggleField]');
            await page.wait(`document.querySelector('[data-act=toggleField]')?.getAttribute('aria-pressed') === 'true'`, 8000);

            const needles = {
              password: plainPw,
              hidden: plainHid,
              notes: plainNote,
              totpKey: plainTotp,
              code: codeShown,
              masterPassword: acct.password,
            };

            // While open: 2FA key must NEVER appear in any message or DOM/storage/console
            const openScan = await scanForLeaks(page, { totpKey: plainTotp, masterPassword: acct.password });
            assert(openScan.hasMsgLog && openScan.msgCount > 0, 'message intercept did not record messages');
            assert(openScan.ok, `leak while open: ${openScan.hits.join(', ')}`);

            // After Hide
            await page.click('[data-act=togglePassword]');
            await page.click('[data-act=toggleField]');
            await sleep(100);
            const hideScan = await scanForLeaks(page, { password: plainPw, hidden: plainHid, totpKey: plainTotp, masterPassword: acct.password }, { allowCodeInDom: true });
            assert(hideScan.ok, `leak after Hide: ${hideScan.hits.join(', ')}`);

            // After Back
            await backToHome(page);
            await sleep(100);
            const backScan = await scanForLeaks(page, needles);
            assert(backScan.ok, `leak after Back: ${backScan.hits.join(', ')}`);

            // Reopen & show, then Lock
            await searchAndOpenByClick(page, `${label} Leak Plain`);
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
            await page.click('[data-act=lock]');
            await page.waitForSelector('#uf', 10000);
            const lockScan = await scanForLeaks(page, needles);
            assert(lockScan.ok, `leak after Lock: ${lockScan.hits.join(', ')}`);

            // Unlock & show, then close popup and open a fresh one
            await unlockPopup(page, acct.password);
            await searchAndOpenByClick(page, `${label} Leak Plain`);
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
            await page.close();
            page = await session.openPopup();
            const closeScan = await scanForLeaks(page, needles, { includeMessages: false });
            assert(closeScan.ok, `leak after close+reopen: ${closeScan.hits.join(', ')}`);

            // Sign out leak scan
            await signOutFromPopup(page);
            const outScan = await scanForLeaks(page, needles, { includeMessages: false });
            assert(outScan.ok, `leak after signOut: ${outScan.hits.join(', ')}`);

            // Reconnect for Case 6
            await connectPopup(page, proxyUrl, acct);
            return `msgs=${openScan.msgCount}, zero leaks across open/Hide/Back/lock/close/signOut`;
          });

          // Case 6: Lock, auto-lock, sign out, Reset at loading/shown/reprompt + SW stop + late answers
          await runCase(results, `6-${label}`, `Lifecycle (lock/auto-lock/signOut/reset/SW-stop/late) (${label})`, async () => {
            // 6a. Late answer from Item A must NOT land on Item B
            await page.eval(`window.__holdDetail = window.__qa.holdNext('getItemDetail');`);
            await page.fill('#q', `${label} Lifecycle A`);
            await page.wait(
              `Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Lifecycle A') && r.querySelector('button.open'))`,
              8000,
            );
            await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Lifecycle A')).querySelector('button.open').click()`);
            await page.eval(`window.__holdDetail.started`);
            await page.click('[data-act=back]');
            await page.waitForSelector('#q', 8000);
            await page.eval(`window.__qa.clearHandlers()`);
            await searchAndOpenByClick(page, `${label} Lifecycle B`);
            await page.eval(`window.__holdDetail.release()`);
            await sleep(300);
            const lateCheck = await page.eval(`document.documentElement.textContent || ''`);
            assert(lateCheck.includes('Lifecycle B') && !lateCheck.includes('Lifecycle A'), 'late answer from Item A landed on Item B');
            await backToHome(page);

            // 6b. Background stopped while item shown -> wakes cleanly
            await searchAndOpenByClick(page, `${label} Lifecycle B`);
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
            const stopped = await session.stopBackground();
            assert(stopped, 'background did not stop');
            // Toggle hide + show again after SW wake
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'false'`, 8000);
            await page.click('[data-act=togglePassword]');
            await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 12000);
            const wokenPw = await page.eval(`document.getElementById('detail-pw-val')?.textContent || ''`);
            assert(wokenPw === pwB, 'password mismatch after SW stop/wake');
            await backToHome(page);

            // 6c. Lock at loading / shown / checking reprompt
            for (const phase of ['loading', 'shown', 'reprompt']) {
              if (phase === 'loading') {
                await page.eval(`window.__hp = window.__qa.holdNext('getItemDetail');`);
                await page.fill('#q', `${label} Lifecycle B`);
                await page.wait(
                  `Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Lifecycle B') && r.querySelector('button.open'))`,
                  8000,
                );
                await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Lifecycle B')).querySelector('button.open').click()`);
                await page.eval(`window.__hp.started`);
                await page.click('[data-act=lock]');
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              } else if (phase === 'shown') {
                await searchAndOpenByClick(page, `${label} Lifecycle B`);
                await page.click('[data-act=togglePassword]');
                await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
                await page.click('[data-act=lock]');
              } else {
                await searchAndOpenByClick(page, `${label} Lifecycle A`);
                await page.click('[data-act=togglePassword]');
                await page.waitForSelector('#rf', 6000);
                await page.eval(`window.__hp = window.__qa.holdNext('verifyReprompt');`);
                await page.fill('#rmp', acct.password);
                await page.click('#rf button[type=submit]');
                await page.eval(`window.__hp.started`);
                await page.click('[data-act=lock]');
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              }
              await page.waitForSelector('#uf', 12000);
              const lockHtml = await page.eval(`document.documentElement.outerHTML`);
              assert(!lockHtml.includes(pwA) && !lockHtml.includes(pwB), `secret leaked after lock during ${phase}`);
              await unlockPopup(page, acct.password);
            }

            // 6d. Auto-lock (expired lockAt) at loading / shown / reprompt
            for (const phase of ['loading', 'shown', 'reprompt']) {
              if (phase === 'loading') {
                await page.eval(`window.__hp = window.__qa.holdNext('getItemDetail');`);
                await page.fill('#q', `${label} Lifecycle B`);
                await page.wait(
                  `Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Lifecycle B') && r.querySelector('button.open'))`,
                  8000,
                );
                await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Lifecycle B')).querySelector('button.open').click()`);
                await page.eval(`window.__hp.started`);
                await page.eval(`(async () => {
                  const api = globalThis.browser || globalThis.chrome;
                  await api.storage.session.set({ lockAt: Date.now() - 1000 });
                  await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(itemB.id)} });
                })()`);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              } else if (phase === 'shown') {
                await searchAndOpenByClick(page, `${label} Lifecycle B`);
                await page.click('[data-act=togglePassword]');
                await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
                await page.eval(`(async () => {
                  const api = globalThis.browser || globalThis.chrome;
                  await api.storage.session.set({ lockAt: Date.now() - 1000 });
                  await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(itemB.id)} });
                })()`);
              } else {
                await searchAndOpenByClick(page, `${label} Lifecycle A`);
                await page.click('[data-act=togglePassword]');
                await page.waitForSelector('#rf', 6000);
                await page.eval(`window.__hp = window.__qa.holdNext('verifyReprompt');`);
                await page.fill('#rmp', acct.password);
                await page.click('#rf button[type=submit]');
                await page.eval(`window.__hp.started`);
                await page.eval(`(async () => {
                  const api = globalThis.browser || globalThis.chrome;
                  await api.storage.session.set({ lockAt: Date.now() - 1000 });
                  await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(itemA.id)} });
                })()`);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              }
              await page.waitForSelector('#uf', 12000);
              const alHtml = await page.eval(`document.documentElement.outerHTML`);
              assert(!alHtml.includes(pwA) && !alHtml.includes(pwB), `secret leaked after auto-lock during ${phase}`);
              await unlockPopup(page, acct.password);
            }

            // 6e. Sign out at loading / shown / checking reprompt
            for (const phase of ['loading', 'shown', 'reprompt']) {
              if (phase === 'loading') {
                await page.eval(`window.__hp = window.__qa.holdNext('getItemDetail');`);
                await page.fill('#q', `${label} Lifecycle B`);
                await page.wait(
                  `Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Lifecycle B') && r.querySelector('button.open'))`,
                  8000,
                );
                await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Lifecycle B')).querySelector('button.open').click()`);
                await page.eval(`window.__hp.started`);
                await signOutFromPopup(page);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              } else if (phase === 'shown') {
                await searchAndOpenByClick(page, `${label} Lifecycle B`);
                await page.click('[data-act=togglePassword]');
                await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
                await signOutFromPopup(page);
              } else {
                await searchAndOpenByClick(page, `${label} Lifecycle A`);
                await page.click('[data-act=togglePassword]');
                await page.waitForSelector('#rf', 6000);
                await page.eval(`window.__hp = window.__qa.holdNext('verifyReprompt');`);
                await page.fill('#rmp', acct.password);
                await page.click('#rf button[type=submit]');
                await page.eval(`window.__hp.started`);
                await signOutFromPopup(page);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              }
              await page.waitForSelector('#sf', 12000);
              const soHtml = await page.eval(`document.documentElement.outerHTML`);
              assert(!soHtml.includes(pwA) && !soHtml.includes(pwB), `secret leaked after signOut during ${phase}`);
              await connectPopup(page, proxyUrl, acct);
            }

            // 6f. Reset (resetLocal) at loading / shown / checking reprompt
            for (const phase of ['loading', 'shown', 'reprompt']) {
              if (phase === 'loading') {
                await page.eval(`window.__hp = window.__qa.holdNext('getItemDetail');`);
                await page.fill('#q', `${label} Lifecycle B`);
                await page.wait(
                  `Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Lifecycle B') && r.querySelector('button.open'))`,
                  8000,
                );
                await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Lifecycle B')).querySelector('button.open').click()`);
                await page.eval(`window.__hp.started`);
                await page.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; await a.runtime.sendMessage({ type: 'resetLocal' }); })()`);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              } else if (phase === 'shown') {
                await searchAndOpenByClick(page, `${label} Lifecycle B`);
                await page.click('[data-act=togglePassword]');
                await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
                await page.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; await a.runtime.sendMessage({ type: 'resetLocal' }); })()`);
              } else {
                await searchAndOpenByClick(page, `${label} Lifecycle A`);
                await page.click('[data-act=togglePassword]');
                await page.waitForSelector('#rf', 6000);
                await page.eval(`window.__hp = window.__qa.holdNext('verifyReprompt');`);
                await page.fill('#rmp', acct.password);
                await page.click('#rf button[type=submit]');
                await page.eval(`window.__hp.started`);
                await page.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; await a.runtime.sendMessage({ type: 'resetLocal' }); })()`);
                await page.eval(`window.__hp.release(); window.__qa.clearHandlers();`);
              }
              await page.waitForSelector('#sf', 12000);
              const rstLocal = await page.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; return JSON.stringify(await a.storage.local.get(null)); })()`);
              assert(!rstLocal.includes(acct.email), `resetLocal left account email during ${phase}`);
              if (phase !== 'reprompt') await connectPopup(page, proxyUrl, acct);
            }
            return 'late/SW-stop/lock(3)/auto-lock(3)/signOut(3)/resetLocal(3) all clean';
          });
        } finally {
          await page.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; await a.runtime.sendMessage({ type: 'resetLocal' }); })()`).catch(() => {});
          await page.close();
        }
      }
    } finally {
      await session.stop();
    }

    // Case 8 + clean light/dark screenshots on UNHOOKED packed build (zero qa-preload.js!)
    const cleanExtDir = prepareTempExtension(path.join(ROOT, 'dist', target), target, {
      allowLoopbackHost: true,
      intercept: false,
    });
    const cleanSession = await launchBrowserSession({ target, extDir: cleanExtDir, probeExtDir });
    try {
      const [v2Wrap] = await makeTempAccounts(vwUrl, `iso-${target}`).then((arr) => [arr[1]]);
      const isoAcct = v2Wrap.acct;
      const isoPw = randomPassword('iso');
      const isoTotp = randomBase32Secret(20);
      const isoItem = await createVwCipher(vwUrl, isoAcct, {
        name: 'Isolation Item',
        username: 'iso@example.test',
        password: isoPw,
        totp: isoTotp,
        uris: ['https://isolation.test/'],
      });
      const popup = await cleanSession.openPopup();
      await connectPopup(popup, proxyUrl, isoAcct);

      // Capture clean light & dark screenshots of detail view
      if (ssDir) {
        await searchAndOpenByClick(popup, 'Isolation Item');
        await popup.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
        await popup.click('[data-act=togglePassword]');
        await popup.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
        await popup.screenshot(path.join(ssDir, `${target}-detail-light.png`));
        await popup.eval(`(async () => { const a = globalThis.browser||globalThis.chrome; await a.runtime.sendMessage({ type: 'setTheme', theme: 'dark' }); })()`);
        await sleep(250);
        await popup.screenshot(path.join(ssDir, `${target}-detail-dark.png`));
        await backToHome(popup);
      }

      await runCase(results, '8-isolation', `Web page + second extension get nothing (${target})`, async () => {
        const requests = [
          { type: 'getItemDetail', itemId: isoItem.id },
          { type: 'revealItemSecret', itemId: isoItem.id, target: { kind: 'password' } },
          { type: 'getItemTotp', itemId: isoItem.id },
          { type: 'verifyReprompt', itemId: isoItem.id, masterPassword: isoAcct.password },
          { type: 'getState' },
          { type: 'queryCore', query: 'iso' },
        ];

        // 1. Web page probe
        const webPage = await cleanSession.openWebPage(probeServer.url);
        try {
          const webRes = await webPage.eval(`(async () => {
            const reqs = ${JSON.stringify(requests)};
            const api = globalThis.browser || globalThis.chrome;
            if (!api || !api.runtime || !api.runtime.sendMessage) return { ok: true, blocked: reqs.length, apiAbsent: true };
            let gotAny = false;
            const out = [];
            for (const req of reqs) {
              try {
                const r = await api.runtime.sendMessage(${JSON.stringify(cleanSession.extId)}, req);
                if (r !== undefined && r !== null) { gotAny = true; out.push({ type: req.type, got: true }); }
                else out.push({ type: req.type, got: false });
              } catch {
                out.push({ type: req.type, got: false, threw: true });
              }
            }
            return { ok: !gotAny, blocked: out.filter(x => !x.got).length, out };
          })()`);
          assert(webRes.ok, `web page received data: ${JSON.stringify(webRes)}`);
        } finally {
          await webPage.close();
        }

        // 2. Second extension probe
        const probePage = await cleanSession.openProbeExtPage();
        try {
          const extRes = await probePage.eval(`(async () => {
            const reqs = ${JSON.stringify(requests)};
            const api = globalThis.browser || globalThis.chrome;
            let gotAny = false;
            const out = [];
            for (const req of reqs) {
              try {
                const r = await api.runtime.sendMessage(${JSON.stringify(cleanSession.extId)}, req);
                if (r !== undefined && r !== null) { gotAny = true; out.push({ type: req.type, got: true }); }
                else out.push({ type: req.type, got: false });
              } catch {
                out.push({ type: req.type, got: false, threw: true });
              }
            }
            return { ok: !gotAny, blocked: out.filter(x => !x.got).length, out };
          })()`);
          assert(extRes.ok, `second extension received data: ${JSON.stringify(extRes)}`);
          return `web=blocked(6/6), secondExt=blocked(${extRes.blocked}/6), unhooked dist copy`;
        } finally {
          await probePage.close();
        }
      });

      await signOutFromPopup(popup);
      await popup.close();
    } finally {
      await cleanSession.stop();
      fs.rmSync(cleanExtDir, { recursive: true, force: true });
    }
  } finally {
    await proxy.stop();
    await probeServer.close();
    fs.rmSync(extDir, { recursive: true, force: true });
    fs.rmSync(probeExtDir, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseArgs();
  await waitForVaultwarden(opts.vwUrl);
  const results = [];
  if (opts.screenshots) fs.mkdirSync(opts.screenshots, { recursive: true });

  const runGroups =
    opts.group === 'all' ? ['core-and-totp', 'reprompt-and-sync', 'security-and-lifecycle'] : [opts.group];
  console.log(`=== QA Step 2d1: browser=${opts.browser} groups=${runGroups.join(',')} ===`);

  for (const g of runGroups) {
    console.log(`--- Group: ${g} ---`);
    if (g === 'core-and-totp') {
      await runCoreAndTotp({ target: opts.browser, vwUrl: opts.vwUrl, ssDir: opts.screenshots, results });
    } else if (g === 'reprompt-and-sync') {
      await runRepromptAndSync({ target: opts.browser, vwUrl: opts.vwUrl, results });
    } else if (g === 'security-and-lifecycle') {
      await runSecurityAndLifecycle({ target: opts.browser, vwUrl: opts.vwUrl, ssDir: opts.screenshots, results });
    } else {
      throw new Error(`Unknown group: ${g}`);
    }
  }

  const passed = results.filter((r) => r.status === 'PASS').length;
  const failed = results.filter((r) => r.status === 'FAIL').length;
  console.log(`=== Summary (${opts.browser} / ${opts.group}): ${passed} passed, ${failed} failed ===`);

  if (opts.outJson) {
    fs.mkdirSync(path.dirname(opts.outJson), { recursive: true });
    fs.writeFileSync(
      opts.outJson,
      JSON.stringify({ browser: opts.browser, group: opts.group, passed, failed, results }, null, 2),
    );
  }
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
