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
  shotBothThemes,
  startMockServer,
  TARGET_BROWSER,
  verifyManifestPermissions,
  waitFor,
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
      assert(!/clear/i.test(await js('document.body.innerText')), `${bname}: nothing may promise that the clipboard is cleared`);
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

    // From "New password" on a site with no login, from an item and from Settings
    await js('(() => { const q = document.getElementById("q"); q.value = ""; q.dispatchEvent(new Event("input", { bubbles: true })); window.__nkSetTabUrl("https://nothing-here.example/"); })()');
    await until('Boolean(document.querySelector(\'#site-slot [data-act="gen"]\'))', 'New password button');
    await shotBothThemes(popup, `${bname}-new-password`);
    await popup.realClick('#site-slot [data-act="gen"]');
    await ready('from New password');
    assert((await js('document.getElementById("lenv").textContent')) === '8', `${bname}: options stay while the popup is open`);
    await popup.realClick('[data-act="back"]');
    await until('Boolean(document.querySelector(\'#site-slot [data-act="gen"]\'))', 'back to the same site');
    await js('window.__nkSetTabUrl("https://atlas.example/login")');
    await until('document.querySelectorAll("#site-accts .acct").length === 2', 'site logins');
    await js('document.querySelector("#site-accts .acct.on").click()');
    await until('Boolean(document.querySelector(\'[data-act="copyDetail"]\'))', 'item page');
    const title = await js('document.querySelector(".ttl h1").textContent');
    await popup.realClick('.foot [data-act="gen"]');
    await ready('from an item');
    await popup.realKey('Escape');
    await until(`document.querySelector(".ttl h1")?.textContent === ${JSON.stringify(title)}`, 'back to the item');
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
    const logs = popup.consoleLogs.join('\n');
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
      assert(!logs.includes(v) && !page.title.includes(v) && !page.url.includes(v), `${bname}: a result was left in logs, title or address`);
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

await loadCryptoHelper();
const server = await startMockServer();
try {
  for (const bname of ['chrome', 'firefox']) {
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === bname) await runBrowserSuite(bname, server);
  }
} finally {
  await server.close();
}
