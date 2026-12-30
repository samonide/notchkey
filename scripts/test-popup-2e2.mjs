import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep } from './test-browsers.mjs';
import {
  assert,
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  loadCryptoHelper,
  makeTestExtCopy,
  proveConsoleIsRead,
  shotBothThemes,
  startMockServer,
  TARGET_BROWSER,
  verifyManifestPermissions,
  waitFor,
  whereLogged,
} from './test-popup-2d2.mjs';

const EMAIL = 'v1@example.test';
const PASSWORD = 'Copy2d2-V1-Password!';

// Sits between the popup and the background: can slow down or break the generator, and notes each result.
const HOOK_JS = `(() => {
  const api = globalThis.browser || globalThis.chrome;
  const send = api.runtime.sendMessage.bind(api.runtime);
  window.__gen = { send, made: [], delay: () => 0, fail: false };
  api.runtime.sendMessage = async (msg) => {
    if (msg?.type !== 'generatePassword') return send(msg);
    if (window.__gen.fail) return { ok: false, reason: 'core_failed', error: 'Generator failed' };
    const res = await send(msg);
    if (res?.ok) window.__gen.made.push(res.value);
    await new Promise((r) => setTimeout(r, window.__gen.delay(msg.options)));
    return res;
  };
})()`;

async function runBrowserSuite(bname, server) {
  console.log(`\n=== Step 2e2 password generator tests (${bname}) ===`);
  const distDir = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  verifyManifestPermissions(distDir, bname);
  const extDir = makeTestExtCopy(distDir, 'https://atlas.example/login');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2e2-prof-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);
  const made = new Set();

  try {
    let popup = await browser.openPopup();
    const js = (expr) => popup.evalJs(expr);
    const until = (expr, label) => waitFor(() => js(expr), `${bname}: ${label}`);
    const ok = (label) => console.log(`  [ok] ${bname}: ${label}`);
    const text = () => js('document.getElementById("gout").textContent');
    const ready = (label) =>
      until('document.querySelector(\'[data-act="copyGen"]\')?.disabled === false', label);
    const setLen = (n) =>
      js(`(() => { const el = document.getElementById('len'); el.value = ${n}; el.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    const collect = async () => {
      for (const v of await js('window.__gen.made')) made.add(v);
    };
    const copyMatches = async (message, label) => {
      const shown = await text();
      await popup.realClick('[data-act="copyGen"]');
      await until(`document.querySelector('.foot .msg.ok')?.textContent === ${JSON.stringify(message)}`, `${label}: ${message}`);
      // Exclude the generated value itself so Diceware words like "clear" or "nuclear" never trip this check.
      const uiText = await js(`(() => {
        const body = document.body.cloneNode(true);
        for (const el of body.querySelectorAll('#gout, #gen-sr')) el.remove();
        return body.textContent;
      })()`);
      assert(!/clear/i.test(uiText), `${bname}: nothing may promise that the clipboard is cleared`);
      assert((await browser.readClipboard(popup)) === shown, `${bname} ${label}: copied text differs from the text on screen`);
      return shown;
    };
    const notCutOff = async (label) => {
      const m = await js(`(() => {
        const out = document.getElementById('gout'), plate = document.querySelector('.gen');
        const range = document.createRange();
        range.selectNodeContents(out);
        const t = range.getBoundingClientRect(), o = out.getBoundingClientRect();
        const foot = document.querySelector('.foot').getBoundingClientRect();
        return { inside: t.left >= o.left - 1 && t.right <= o.right + 1 && t.top >= o.top - 1 && t.bottom <= o.bottom + 1,
          wide: document.documentElement.scrollWidth > innerWidth, foot: foot.bottom <= innerHeight + 1, height: plate.offsetHeight };
      })()`);
      assert(m.inside && !m.wide && m.foot, `${bname} ${label}: result is cut off: ${JSON.stringify(m)}`);
      return m.height;
    };

    await proveConsoleIsRead(popup, bname);
    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await js(HOOK_JS);

    // Opens from the footer during a search, and Esc brings the search back as it was
    await js('(() => { const q = document.getElementById("q"); q.value = "Service"; q.dispatchEvent(new Event("input", { bubbles: true })); })()');
    await until('document.querySelectorAll("#list .row").length > 4', 'search results');
    await popup.realKey('ArrowDown', '#q');
    await popup.realKey('ArrowDown');
    const place = '(() => ({ q: document.getElementById("q")?.value, cur: document.querySelector("#list .row.cur .open")?.dataset.x, focus: document.activeElement?.id }))()';
    const before = await js(place);
    assert(before.cur, `${bname}: a search result is highlighted`);
    await popup.realClick('.foot [data-act="gen"]');
    await ready('first result');
    assert((await text()).length === 20, `${bname}: starts with 20 characters`);
    assert((await js('document.activeElement?.dataset.act')) === 'copyGen', `${bname}: focus starts on Copy`);
    await popup.realKey('Escape');
    await until('Boolean(document.getElementById("q"))', 'Esc goes back');
    assert(JSON.stringify(await js(place)) === JSON.stringify(before), `${bname}: search, highlight and focus kept (${JSON.stringify(before)} -> ${JSON.stringify(await js(place))})`);
    assert(!(await js('document.body.textContent.includes(window.__gen.made.at(-1))')), `${bname}: result gone after Back`);
    ok('opens from the footer; Esc returns to the same search and highlight');

    // Random, 20
    await popup.realClick('.foot [data-act="gen"]');
    await ready('random 20');
    await notCutOff('random 20');
    await shotBothThemes(popup, `${bname}-random-20`);
    const first = await text();
    await popup.realClick('[data-act="copyGen"]');
    await until('document.querySelector(\'[data-act="copyGen"]\').textContent === "Copied"', 'Copied button');
    await shotBothThemes(popup, `${bname}-copied`);
    assert((await browser.readClipboard(popup)) === first, `${bname}: copied text equals the first result`);
    await popup.realClick('[data-act="again"]');
    await until(`!document.querySelector('[data-act="copyGen"]').disabled && document.getElementById("gout").textContent !== ${JSON.stringify(first)}`, 'Another makes a new one');
    assert((await js('document.querySelector(\'[data-act="copyGen"]\').textContent')) === 'Copy', `${bname}: Copied mark belongs to the result before`);
    await until('document.getElementById("gen-sr").textContent === document.getElementById("gout").textContent', 'result is announced');
    ok('random 20: Copy copies what is on screen, Another makes a new one');

    // Slider by keyboard, then a fast drag where older answers arrive last
    await popup.realKey('ArrowRight', '#len');
    await until('document.getElementById("gout").textContent.length === 21 && document.getElementById("lenv").textContent === "21"', 'arrow key moves the slider');
    assert((await js('document.activeElement?.id')) === 'len', `${bname}: slider keeps focus`);
    const drag = await js(`(async () => {
      const el = document.getElementById('len'), out = document.getElementById('gout'), sr = document.getElementById('gen-sr');
      const copy = document.querySelector('[data-act="copyGen"]');
      const shown = [], said = [];
      let copyOn = 0;
      await new Promise((r) => setTimeout(r, 900));
      window.__gen.delay = (o) => (64 - o.length) * 8;
      const a = new MutationObserver(() => { if (!copy.disabled) shown.push(out.textContent); });
      const b = new MutationObserver(() => { if (sr.textContent) said.push(sr.textContent); });
      a.observe(out, { childList: true, subtree: true, characterData: true });
      b.observe(sr, { childList: true, subtree: true, characterData: true });
      for (let n = 8; n <= 64; n++) {
        el.value = n;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        if (!copy.disabled) copyOn++;
        await new Promise((r) => setTimeout(r, 4));
      }
      await new Promise((r) => setTimeout(r, 1600));
      a.disconnect(); b.disconnect();
      window.__gen.delay = () => 0;
      return { copyOn, shown: [...new Set(shown)].map((v) => v.length), said: said.map((v) => v.length), final: out.textContent.length };
    })()`);
    assert(drag.copyOn === 0, `${bname}: Copy is off while a new one is on its way`);
    assert(drag.final === 64 && drag.shown.every((n) => n === 64), `${bname}: older results showed during a drag: ${JSON.stringify(drag)}`);
    assert(JSON.stringify(drag.said) === '[64]', `${bname}: only the last result is announced: ${JSON.stringify(drag.said)}`);
    ok('fast slider drag shows, copies and announces only the last result');

    // Shortest and longest in both kinds
    const h64 = await notCutOff('random 64');
    await shotBothThemes(popup, `${bname}-random-64`);
    assert((await copyMatches('Password copied', 'random 64')).length === 64, `${bname}: 64 characters`);
    await setLen(44);
    await ready('random 44');
    assert((await notCutOff('random 44')) === h64, `${bname}: the page must not jump between lengths`);
    await shotBothThemes(popup, `${bname}-random-44`);
    await setLen(8);
    await ready('random 8');
    assert((await notCutOff('random 8')) === h64, `${bname}: the page must not jump between lengths`);
    assert((await copyMatches('Password copied', 'random 8')).length === 8, `${bname}: 8 characters`);

    for (const key of ['caps', 'num', 'sym']) {
      await popup.realClick(`[data-g="${key}"]`);
      await ready(`${key} off`);
    }
    await setLen(64);
    await ready('only small letters');
    assert(/^[a-z]{64}$/.test(await text()), `${bname}: switched-off kinds must not appear`);
    for (const key of ['caps', 'num', 'sym']) await js(`document.querySelector('[data-g="${key}"]').click()`);

    await popup.realKey('ArrowRight', '[role="radio"][aria-checked="true"]');
    await until('document.getElementById("len").max === "8"', 'arrow key changes to Words');
    await ready('words 5');
    assert((await js('document.getElementById("lenv").textContent')) === '5', `${bname}: starts with 5 words`);
    assert(/-\d{2}$/.test(await text()), `${bname}: ends with a number`);
    await notCutOff('words 5');
    await shotBothThemes(popup, `${bname}-words-5`);
    await copyMatches('Words copied', 'words 5');
    for (const n of [3, 8]) {
      await setLen(n);
      await ready(`words ${n}`);
      await notCutOff(`words ${n}`);
      if (n === 8) await shotBothThemes(popup, `${bname}-words-8`);
      await copyMatches('Words copied', `words ${n}`);
    }
    ok('shortest and longest results in both kinds fit and copy exactly');

    // Engine failure, then Try again
    await js('window.__gen.fail = true');
    const old = await text();
    await popup.realClick('[data-act="again"]');
    await until('document.querySelector(\'[data-act="again"]\').textContent === "Try again"', 'error state');
    const failed = await js('({ text: document.getElementById("gout").textContent, off: document.querySelector(\'[data-act="copyGen"]\').disabled })');
    assert(failed.off && failed.text.includes('couldn’t make a new one') && !failed.text.includes(old), `${bname}: error shows a message and no result`);
    await shotBothThemes(popup, `${bname}-error`);
    await js('window.__gen.fail = false');
    await popup.realClick('[data-act="again"]');
    await ready('Try again works');
    ok('engine failure shows a message, and Try again works');

    // Refused clipboard
    await js('Object.defineProperty(navigator.clipboard, "writeText", { configurable: true, value: () => Promise.reject(new Error("refused")) })');
    const kept = await text();
    await popup.realClick('[data-act="copyGen"]');
    await until('document.querySelector(".foot .msg.bad")?.textContent === "Not copied. Press copy again."', 'refused clipboard message');
    assert((await text()) === kept, `${bname}: result stays after a refused copy`);
    await js('delete navigator.clipboard.writeText');
    ok('refused clipboard says so and keeps the result');

    // Back during a request; options stay
    await js('window.__gen.delay = () => 400');
    await popup.realClick('[data-act="again"]');
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.getElementById("q"))', 'Back during a request');
    await sleep(700);
    assert(
      await js('Boolean(document.getElementById("q")) && !window.__gen.made.some((v) => (document.documentElement.outerHTML + document.documentElement.textContent).includes(v))'),
      `${bname}: a late answer must not come back after Back`,
    );
    await js('window.__gen.delay = () => 0');
    ok('Back during a request leaves nothing behind');

    // From a site with no login (now shows "Add a login"; generator is in the bottom bar), from an item and from Settings
    await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); window.__nkSetTabUrl("https://nothing-here.example/"); })()');
    await until('Boolean(document.querySelector(\'#site-slot [data-act="add"]\'))', 'Add a login button');
    await shotBothThemes(popup, `${bname}-new-password`);
    await popup.realClick('.foot [data-act="gen"]');
    await ready('from empty site');
    assert((await js('document.getElementById("lenv").textContent')) === '8', `${bname}: options stay while the popup is open`);
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.querySelector(\'#site-slot [data-act="add"]\'))', 'back to the same site');
    await js('window.__nkSetTabUrl("https://atlas.example/login")');
    await until('document.querySelectorAll("#site-accts [data-item-id]").length === 2', 'site logins');
    await js('document.querySelector("#site-accts .more").click()');
    await until('Boolean(document.querySelector(\'[data-act="copyDetail"]\')) && !document.querySelector(\'.detail-wait\')', 'item page');
    const title = await js('document.querySelector(".ttl h1").textContent');
    await popup.realClick('.foot [data-act="gen"]');
    await ready('from an item');
    await popup.realKey('Escape');
    await until(`Boolean(document.querySelector('[data-act="copyDetail"]')) && !document.querySelector('.detail-wait') && document.querySelector(".ttl h1")?.textContent === ${JSON.stringify(title)}`, 'back to the item');
    await popup.realClick('.foot [data-act="settings"]');
    await until('Boolean(document.getElementById("stay"))', 'Settings');
    await popup.realClick('.foot [data-act="gen"]');
    await ready('from Settings');
    await popup.realKey('Escape');
    await until('Boolean(document.getElementById("stay"))', 'back to Settings');
    ok('New password, an item and Settings: Back returns to each');

    await popup.realClick('.foot [data-act="gen"]');
    await ready('before the background stops');
    if (browser.stopServiceWorker) {
      const prev = await text();
      assert(await browser.stopServiceWorker(), `${bname}: background stopped`);
      await popup.realClick('[data-act="again"]');
      await until(`!document.querySelector('[data-act="copyGen"]').disabled && document.getElementById("gout").textContent !== ${JSON.stringify(prev)}`, 'works after the background stopped');
      ok('works after the background was stopped');
    }

    // Lock during a request
    await js('window.__gen.delay = () => 500');
    await popup.realClick('[data-act="again"]');
    await js('window.__gen.send({ type: "lock" }).then(() => true)');
    await until('Boolean(document.getElementById("uf"))', 'Locked screen');
    await sleep(800);
    assert(
      await js('Boolean(document.getElementById("uf")) && !window.__gen.made.some((v) => (document.documentElement.outerHTML + document.documentElement.textContent).includes(v))'),
      `${bname}: result gone after lock`,
    );
    ok('lock during a request shows the Locked screen without the result');

    // Nothing is left anywhere after the popup closes
    await collect();
    const page = await js('({ title: document.title, url: location.href })');
    const logs = await popup.readConsole();
    await popup.close();
    popup = await browser.openPopup();
    await until('Boolean(document.getElementById("uf"))', 'fresh popup');
    const stored = await js(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      return JSON.stringify([await api.storage.local.get(null), await api.storage.session.get(null), { ...localStorage }, { ...sessionStorage }]);
    })()`);
    assert(made.size > 60, `${bname}: expected many results, got ${made.size}`);
    for (const v of made) {
      assert(!stored.includes(v), `${bname}: a result was left in storage`);
      assert(whereLogged(logs, v).length === 0 && !page.title.includes(v) && !page.url.includes(v), `${bname}: a result was left in logs, title or address`);
    }
    await popup.close();
    ok(`none of ${made.size} results left in storage, logs, title or address`);
    console.log(`  [PASS] ${bname} Step 2e2 suite passed!`);
  } finally {
    await browser.close();
    await sleep(150);
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profDir, { recursive: true, force: true }); } catch {}
  }
}

/** A sync behind another screen must not change which login is chosen, and the plate must keep its height. */
async function runScreensOnTop(bname, server) {
  console.log(`\n=== Screens on top of home (${bname}) ===`);
  const extDir = makeTestExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX, 'https://syncsite.example/a');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2e2-top-${bname}-`));
  const launch = bname === 'chrome' ? launchChrome : launchFirefox;
  const browser = await launch(extDir, profDir, `${server.url}/paste-probe`);
  const acct = server.accounts.get(EMAIL);
  const original = acct.ciphers;
  const problems = [];

  try {
    const popup = await browser.openPopup();
    const js = (expr) => popup.evalJs(expr);
    const until = (expr, label, ms) => waitFor(() => js(expr), `${bname}: ${label}`, ms);
    const step = async (label, run) => {
      try {
        await run();
        console.log(`  [ok] ${bname}: ${label}`);
      } catch (err) {
        problems.push(`${label}: ${err.message}`);
        console.log(`  [FAIL] ${bname}: ${label}: ${err.message}`);
      }
    };
    const siteRows = (ids) =>
      `JSON.stringify([...document.querySelectorAll('#site-accts [data-item-id]')].map((r) => r.dataset.itemId)) === ${JSON.stringify(JSON.stringify(ids))}`;
    const goHome = async () => {
      if (!(await js('Boolean(document.getElementById("q"))'))) {
        await until('!document.querySelector(".detail-loading, .detail-wait")', 'item loaded');
        await popup.realClick('[data-act="back"]');
      }
      await until('Boolean(document.getElementById("q"))', 'home');
    };

    await connectInPopup(popup, server.url, EMAIL, PASSWORD);
    await until(siteRows(['sync-a', 'sync-b', 'sync-c']), 'three logins for this site');

    const footerSync = () => popup.realClick('.foot [data-act="sync"]');
    const syncIdle = (label) =>
      until('!document.querySelector(\'.foot [data-act="sync"]\')?.disabled', label);
    const syncDone = async (label) => {
      await syncIdle(`${label} ready`);
      const count = acct.syncCount;
      await footerSync();
      await waitFor(() => acct.syncCount > count, `${bname}: ${label}`);
      await syncIdle(`${label} finished`);
    };
    const otherPopupSync = () =>
      js('(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: "sync", syncOriginId: "another-popup" }).then(() => true)');
    const screens = [
      ['item', () => popup.realClick('#site-accts .more'), '[data-act="copyDetail"]', footerSync],
      ['settings', () => popup.realClick('.foot [data-act="settings"]'), '#stay', otherPopupSync],
      ['generator', () => popup.realClick('.foot [data-act="gen"]'), '#gout', footerSync],
    ];
    for (const [screen, open, marker, sync] of screens) {
      await step(`${screen}: a login above the chosen one is removed`, async () => {
        for (const id of ['sync-a', 'sync-b']) {
          await js(`document.querySelector('#site-accts [data-act="selectSiteAcct"][data-item-id="${id}"]')?.click()`);
        }
        await until('document.querySelector("#site-accts .on")?.dataset.itemId === "sync-b"', 'second login chosen');
        await open();
        await until(`Boolean(document.querySelector(${JSON.stringify(marker)}))`, `${screen} is open`);
        acct.ciphers = original.filter((c) => c.id !== 'sync-a');
        const count = acct.syncCount;
        await sync();
        await waitFor(() => acct.syncCount > count, `${bname}: sync behind ${screen}`);
        await until('!document.querySelector(\'.foot [data-act="sync"]\').disabled', 'sync finished');
        await popup.realClick('[data-act="back"]');
        const want = JSON.stringify({ rows: ['sync-b', 'sync-c'], on: 'sync-b', copy: 'sync-b' });
        const seen = `JSON.stringify({
          rows: [...document.querySelectorAll('#site-accts [data-item-id]')].map((r) => r.dataset.itemId),
          on: document.querySelector('#site-accts .on')?.dataset.itemId,
          copy: document.querySelector('[data-act="copyHome"][data-kind="password"]')?.dataset.x,
        })`;
        await until(`${seen} === ${JSON.stringify(want)}`, 'same login', 5000).catch(async () => {
          throw new Error(`another login after Back: ${await js(seen)}`);
        });
        await popup.realClick('[data-act="copyHome"][data-kind="password"]');
        await until('document.body.textContent.includes("Password copied")', 'copied');
        assert((await browser.readClipboard(popup)) === 'Pass-Sync-B!', `${bname}: Copy took another login`);
        await popup.realClick('#site-accts .more');
        await until('Boolean(document.querySelector(\'[data-act="copyDetail"]\')) && document.querySelector(".ttl h1")?.textContent.includes("Sync Beta")', 'its page opens the same login', 5000);
      });
      acct.ciphers = original;
      await goHome();
      await syncDone('restore logins');
      await until(siteRows(['sync-a', 'sync-b', 'sync-c']), 'logins are back');
    }

    // Enter while a search is still loading. The hook holds each search answer back until it is released.
    await js(`(() => {
      const api = globalThis.browser || globalThis.chrome;
      const send = api.runtime.sendMessage.bind(api.runtime);
      const hold = (window.__hold = { on: false, waiting: [], enters: 0 });
      api.runtime.sendMessage = async (msg) => {
        const res = await send(msg);
        if (hold.on && msg?.type === 'queryCore' && msg.query) await new Promise((r) => hold.waiting.push(r));
        return res;
      };
      addEventListener('keyup', (e) => { if (e.key === 'Enter') hold.enters++; }, true);
    })()`);
    const type = (text) =>
      js(`(() => { const q = document.getElementById('q'); q.value = ${JSON.stringify(text)}; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    const found = '[...document.querySelectorAll("#list .row .open")].map((r) => r.dataset.x).join()';
    const lit = 'document.querySelector("#list .row.cur .open")?.dataset.x';
    const held = (n) => until(`window.__hold.waiting.length === ${n}`, `${n} search answers held back`);
    const release = () => js('(() => { window.__hold.on = false; for (const r of window.__hold.waiting.splice(0)) r(); })()');
    const pressEnter = async () => {
      const n = await js('window.__hold.enters');
      await popup.realKey('Enter', '#q');
      await until(`window.__hold.enters === ${n + 1}`, 'Enter arrived');
      assert(await js('Boolean(document.getElementById("q"))'), 'Enter must wait for the answer');
    };
    const opened = (name) =>
      until(`document.querySelector('.ttl h1')?.textContent.includes(${JSON.stringify(name)})`, `${name} opens`, 5000).catch(async (err) => {
        throw new Error(`${err.message}, on screen: ${await js('document.querySelector(".ttl h1")?.textContent ?? "home"')}`);
      });
    const searchCase = async (label, row, run) => {
      await step(label, async () => {
        await type('Sync');
        await until(`${found} === 'sync-a,sync-b,sync-c' && ${lit} === 'sync-a'`, 'three results');
        for (let i = 0; i < row; i++) await popup.realKey('ArrowDown', '#q');
        await until(`${lit} === ${JSON.stringify(['sync-a', 'sync-b', 'sync-c'][row])}`, 'the row is highlighted');
        await js('window.__hold.on = true');
        await run();
      });
      await release();
      acct.ciphers = original;
      await goHome();
      await type('');
      await syncDone('restore logins');
      await until(siteRows(['sync-a', 'sync-b', 'sync-c']), 'logins are back');
    };
    const syncWithout = async (id) => {
      acct.ciphers = original.filter((c) => c.id !== id);
      await footerSync();
    };

    await searchCase('Enter during a refresh opens the highlighted login, which moved up', 2, async () => {
      await syncWithout('sync-a');
      await held(1);
      await pressEnter();
      await release();
      await opened('Sync Gamma');
    });
    await searchCase('Enter during a refresh opens nothing when the sync deleted the highlighted login', 1, async () => {
      await syncWithout('sync-b');
      await held(1);
      await pressEnter();
      await release();
      await until(`${found} === 'sync-a,sync-c' || Boolean(document.querySelector('.ttl h1'))`, 'refreshed results');
      await sleep(400);
      assert(await js(`${found} === 'sync-a,sync-c'`), `${bname}: opened ${await js('document.querySelector(".ttl h1")?.textContent')}`);
    });
    await searchCase('Arrow keys during a refresh change what Enter opens', 1, async () => {
      await syncWithout('sync-b');
      await held(1);
      await popup.realKey('ArrowDown', '#q');
      await until(`${lit} === 'sync-c'`, 'next login highlighted');
      await pressEnter();
      await release();
      await opened('Sync Gamma');
    });
    await searchCase('Enter during a new search opens its first result', 2, async () => {
      await type('Syn');
      await held(1);
      await pressEnter();
      await release();
      await opened('Sync Alpha');
    });
    await searchCase('Enter during a new search that a sync restarts opens its first result', 2, async () => {
      await type('Syn');
      await held(1);
      await syncWithout('sync-a');
      await held(2);
      await pressEnter();
      await release();
      await opened('Sync Beta');
    });

    await step('Enter during a refresh opens nothing when nothing was highlighted', async () => {
      await syncWithout('sync-c');
      await until(siteRows(['sync-a', 'sync-b']), 'one login less');
      await type('Gamma');
      await until(`/Nothing matches/.test(document.querySelector('.empty h2')?.textContent ?? '')`, 'no results');
      await js('window.__hold.on = true');
      acct.ciphers = original;
      await footerSync();
      await held(1);
      await pressEnter();
      await release();
      await until(`${lit} === 'sync-c' || Boolean(document.querySelector('.ttl h1'))`, 'the new match');
      await sleep(400);
      assert(await js(`${lit} === 'sync-c'`), `${bname}: opened ${await js('document.querySelector(".ttl h1")?.textContent')}`);
      await popup.realKey('Enter', '#q');
      await opened('Sync Gamma');
    });
    await release();
    acct.ciphers = original;
    await goHome();
    await type('');
    await syncDone('restore logins');
    await until(siteRows(['sync-a', 'sync-b', 'sync-c']), 'logins are back');

    await step('the site plate goes away when a sync empties the vault', async () => {
      acct.ciphers = [];
      await footerSync();
      await until('document.querySelector("#list .empty") || document.querySelector(".empty")', 'empty vault');
      await until('!document.querySelector("#site-accts") && document.getElementById("site-slot")?.childElementCount === 0', 'no site plate', 5000);
    });
    acct.ciphers = original;
    await footerSync();
    await until(siteRows(['sync-a', 'sync-b', 'sync-c']), 'logins are back');

    const diceMark = 'document.querySelector(\'.foot [data-act="gen"]\').getAttribute("aria-current")';
    assert((await js(diceMark)) === null, `${bname}: dice button is not marked on home`);
    await popup.realClick('.foot [data-act="gen"]');
    await until('document.querySelector(\'[data-act="copyGen"]\')?.disabled === false', 'generator');
    await step('the dice button is marked as the current page', async () => {
      assert((await js(diceMark)) === 'page', 'not marked');
    });
    await step('the plate keeps its height at every length', async () => {
      const heights = await js(`(async () => {
        const len = document.getElementById('len'), copy = document.querySelector('[data-act="copyGen"]');
        const out = {};
        for (const n of [26, 40, 44]) {
          len.value = n;
          len.dispatchEvent(new Event('input', { bubbles: true }));
          const seen = {};
          for (let i = 0; i < 80; i++) {
            while (copy.disabled) await new Promise((r) => setTimeout(r, 2));
            const h = document.querySelector('.gen').offsetHeight;
            seen[h] = (seen[h] ?? 0) + 1;
            document.querySelector('[data-act="again"]').click();
          }
          while (copy.disabled) await new Promise((r) => setTimeout(r, 2));
          out[n] = seen;
        }
        return JSON.stringify(out);
      })()`);
      assert(heights === '{"26":{"178":80},"40":{"178":80},"44":{"178":80}}', `heights ${heights}`);
    });
    await popup.close();
  } finally {
    acct.ciphers = original;
    await browser.close();
    await sleep(150);
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(profDir, { recursive: true, force: true }); } catch {}
  }
  assert(problems.length === 0, `${bname}:\n${problems.join('\n')}`);
}

await loadCryptoHelper();
const server = await startMockServer();
try {
  for (const bname of ['chrome', 'firefox']) {
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === bname) {
      await runScreensOnTop(bname, server);
      await runBrowserSuite(bname, server);
    }
  }
} finally {
  await server.close();
}
