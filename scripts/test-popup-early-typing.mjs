// Real extension popup tests for letters typed before the first getState answer returns (400 ms hold).
// Verifies home (#q), Locked (#mp), Backspace, Enter/Tab/Esc/shortcuts ignored, click drops, setup drops,
// IME drops, dropped first focus (Firefox focusWish), and zero leakage to storage, messages, or console.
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
  loadCryptoHelper,
  makeTestExtCopy,
  startMockServer,
  TARGET_BROWSER,
  waitFor,
} from './test-popup-2d2.mjs';

function makeHoldHook(delayMs, opts = {}) {
  return `(() => {
    const api = globalThis.browser || globalThis.chrome;
    const sent = (window.__nkSent = []);
    const origSend = api.runtime.sendMessage.bind(api.runtime);
    let held = false;
    window.__nkGetStateDone = false;
    window.__nkDropFocus = ${Boolean(opts.dropFocus)};
    const origFocus = HTMLElement.prototype.focus;
    if (window.__nkDropFocus) {
      HTMLElement.prototype.focus = () => {};
    }
    window.__nkReleaseFocus = () => {
      HTMLElement.prototype.focus = origFocus;
      window.dispatchEvent(new Event('focus'));
    };
    api.runtime.sendMessage = (msg, ...rest) => {
      sent.push(msg);
      if (!held && msg?.type === 'getState' && rest.length === 0) {
        held = true;
        window.__nkHoldStarted = true;
        const p = Promise.resolve(origSend(msg));
        return Promise.all([p, new Promise((r) => setTimeout(r, ${delayMs}))]).then(([res]) => {
          window.__nkGetStateDone = true;
          return res;
        });
      }
      return origSend(msg, ...rest);
    };
  })();`;
}

function injectBeforePopup(extDir, script) {
  const hookPath = path.join(extDir, 'early-typing-hook.js');
  fs.writeFileSync(hookPath, script);
  const htmlPath = path.join(extDir, 'popup.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const next = html.includes('early-typing-hook.js')
    ? html.replace('<script src="early-typing-hook.js"></script>\n  ', '')
    : html;
  fs.writeFileSync(
    htmlPath,
    next.replace('<script type="module"', '<script src="early-typing-hook.js"></script>\n  <script type="module"'),
  );
}

const KEY_CODES = { Backspace: 8, Tab: 9, Enter: 13, Escape: 27 };

async function fireKeys(js, keys) {
  await js(`(() => {
    const codes = ${JSON.stringify(KEY_CODES)};
    for (const k of ${JSON.stringify(keys)}) {
      const spec = typeof k === 'string' ? { key: k } : k;
      const ev = new KeyboardEvent('keydown', {
        key: spec.key,
        code: spec.key.length === 1 ? 'Key' + spec.key.toUpperCase() : spec.key,
        ctrlKey: Boolean(spec.ctrlKey),
        metaKey: Boolean(spec.metaKey),
        altKey: Boolean(spec.altKey),
        isComposing: Boolean(spec.isComposing),
        keyCode: spec.keyCode ?? codes[spec.key] ?? spec.key.charCodeAt(0),
        bubbles: true,
        cancelable: true,
      });
      document.body.dispatchEvent(ev);
    }
    return true;
  })()`);
}

async function runCase(browser, label, fn) {
  await fn();
  console.log(`  [ok] ${label}`);
}

async function run(bname, server) {
  const src = bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX;
  const extDir = makeTestExtCopy(src, 'https://atlas.example/login');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-early-typing-${bname}-`));
  const problems = [];
  let browser;
  const check = (label, fn) => runCase(browser, `${bname}: ${label}`, fn).catch((e) => {
    console.error(`  [FAIL] ${bname}: ${label}: ${e.message}`);
    problems.push(`${label}: ${e.message}`);
  });

  try {
    // 1. Setup screen: kept text must be dropped and never placed into #srv, #em, or #mp
    injectBeforePopup(extDir, makeHoldHook(400));
    browser = await (bname === 'chrome' ? launchChrome : launchFirefox)(extDir, profDir, `${server.url}/paste-probe`);
    await check('first screen is setup -> dropped', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['s', 'e', 't', 'u', 'p', 'p', 'w']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("srv"))'), 'setup drawn');
      const vals = await js('({ srv: document.getElementById("srv")?.value, em: document.getElementById("em")?.value, mp: document.getElementById("mp")?.value })');
      assert(vals.srv === '' && vals.em === '' && vals.mp === '', `expected empty setup fields, got ${JSON.stringify(vals)}`);
      await p.close();
    });

    // Sign in for unlocked home tests (disable hook first during connect)
    injectBeforePopup(extDir, 'window.__nkHookOff = true;');
    const first = await browser.openPopup();
    await connectInPopup(first, server.url, 'v1@example.test', 'Copy2d2-V1-Password!');
    await first.close();

    // 2. Home screen (#q): 400 ms hold + Backspace + Enter/Tab/Esc/shortcut ignored
    injectBeforePopup(extDir, makeHoldHook(400));
    await check('home 400ms hold + Backspace + non-chars ignored', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, [
        'a', 't', 'x', 'Backspace', 'l', 'a', 's', '7',
        'Enter', 'Tab', 'Escape', { key: 'c', ctrlKey: true }, { key: 'w', metaKey: true },
      ]);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("q"))'), 'home drawn');
      const state = await js(`(async () => {
        const api = globalThis.browser || globalThis.chrome;
        const local = JSON.stringify(await api.storage.local.get(null));
        const session = JSON.stringify(await api.storage.session.get(null));
        const logs = JSON.stringify(window.__nkConsole || []);
        return {
          val: document.getElementById('q')?.value,
          clearShown: document.getElementById('q-clear')?.hidden === false,
          active: document.activeElement?.id,
          sel: [document.getElementById('q')?.selectionStart, document.getElementById('q')?.selectionEnd],
          itemOpen: Boolean(document.getElementById('detail-scroll')),
          hasFillPort: window.__nkSent.some((m) => m?.type === 'press'),
          leakLocal: local.includes('atlas7'),
          leakSession: session.includes('atlas7'),
          leakConsole: logs.includes('atlas7'),
        };
      })()`);
      assert(state.val === 'atlas7', `expected #q="atlas7", got ${JSON.stringify(state)}`);
      assert(state.clearShown, `expected #q-clear visible after handleSearchInput, got ${JSON.stringify(state)}`);
      assert(state.active === 'q', `expected focus on #q, got ${state.active}`);
      assert(state.sel[0] === 6 && state.sel[1] === 6, `expected caret at end, got ${JSON.stringify(state.sel)}`);
      assert(!state.itemOpen, 'Enter must not have opened an item');
      assert(!state.hasFillPort, 'Enter must not have triggered Fill');
      assert(!state.leakLocal && !state.leakSession && !state.leakConsole, `text leaked: ${JSON.stringify(state)}`);
      await p.close();
    });

    // 3. Click drops kept text (home)
    await check('home click drops kept text', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['d', 'r', 'o', 'p']);
      await js('document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, isPrimary: true, button: 0 }))');
      await fireKeys(js, ['m', 'e']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("q"))'), 'home drawn');
      const val = await js('document.getElementById("q")?.value');
      assert(val === '', `expected empty #q after click, got ${JSON.stringify(val)}`);
      await p.close();
    });

    // 4. IME composition drops kept text (home)
    await check('home IME composition drops kept text', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['a']);
      await js('window.dispatchEvent(new CompositionEvent("compositionstart"))');
      await fireKeys(js, ['b']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("q"))'), 'home drawn');
      const val = await js('document.getElementById("q")?.value');
      assert(val === '', `expected empty #q after compositionstart, got ${JSON.stringify(val)}`);
      await p.close();
    });

    // 4b. Each dropping key/shortcut in its own check
    for (const [label, killer] of [
      ['Ctrl+Z', { key: 'z', ctrlKey: true }],
      ['Ctrl+V', { key: 'v', ctrlKey: true }],
      ['Alt+Q', { key: 'q', altKey: true }],
      ['Ctrl+Backspace', { key: 'Backspace', ctrlKey: true }],
    ]) {
      await check(`home ${label} drops kept text`, async () => {
        const p = await browser.openPopup();
        const js = (e) => p.evalJs(e);
        await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
        await fireKeys(js, ['a', killer, 'b']);
        await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("q"))'), 'home drawn');
        const val = await js('document.getElementById("q")?.value');
        assert(val === '', `expected empty #q after ${label}, got ${JSON.stringify(val)}`);
        await p.close();
      });
    }

    // 5. Dropped first focus (Firefox focusWish) drains once when window gets focus
    injectBeforePopup(extDir, makeHoldHook(400, { dropFocus: true }));
    await check('home dropped first focus drains on window focus', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['a', 'b']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("q"))'), 'home drawn');
      assert((await js('document.getElementById("q")?.value')) === '', 'must wait until #q actually has focus');
      await fireKeys(js, ['c']);
      await js('window.__nkReleaseFocus()');
      const got = await js('({ active: document.activeElement?.id, val: document.getElementById("q")?.value })');
      assert(got.active === 'q' && got.val === 'abc', `expected abc in #q after focus, got ${JSON.stringify(got)}`);
      await p.close();
    });

    // Lock vault for Locked screen tests
    injectBeforePopup(extDir, 'window.__nkHookOff = true;');
    const locker = await browser.openPopup();
    const locked = await locker.evalJs('(async () => { const api = globalThis.browser || globalThis.chrome; return (await api.runtime.sendMessage({ type: "lock" })).ok; })()');
    assert(locked, 'lock failed');
    await locker.close();

    // 6. Locked screen (#mp): 400 ms hold + Backspace + Enter ignored + zero leak to storage/messages/console
    injectBeforePopup(extDir, makeHoldHook(400));
    await check('locked 400ms hold + Backspace + Enter ignored + no leak', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['E', 'a', 'r', 'l', 'y', 'P', 'a', 's', 's', 'Backspace', '7', '!', 'Enter', 'Tab', 'Escape']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("mp"))'), 'locked drawn');
      const secret = 'EarlyPas7!';
      const res = await js(`(async () => {
        const api = globalThis.browser || globalThis.chrome;
        const local = await api.storage.local.get(null);
        const session = await api.storage.session.get(null);
        const sent = JSON.stringify(window.__nkSent);
        const logs = JSON.stringify(window.__nkConsole || []);
        const mp = document.getElementById('mp');
        return {
          val: mp?.value,
          active: document.activeElement?.id,
          sel: [mp?.selectionStart, mp?.selectionEnd],
          unlocked: Boolean(document.getElementById('q')),
          leakLocal: JSON.stringify(local).includes(${JSON.stringify(secret)}),
          leakSession: JSON.stringify(session).includes(${JSON.stringify(secret)}),
          leakSent: sent.includes(${JSON.stringify(secret)}) || window.__nkSent.some((m) => m?.type === 'unlock' || m?.type === 'queryCore'),
          leakConsole: logs.includes(${JSON.stringify(secret)}),
        };
      })()`);
      assert(res.val === secret, `expected #mp="${secret}", got ${JSON.stringify(res)}`);
      assert(res.active === 'mp', `expected focus on #mp, got ${res.active}`);
      assert(res.sel[0] === secret.length && res.sel[1] === secret.length, `expected caret at end, got ${JSON.stringify(res.sel)}`);
      assert(!res.unlocked, 'Enter must not have unlocked the vault');
      assert(!res.leakLocal && !res.leakSession && !res.leakSent && !res.leakConsole, `secret leaked: ${JSON.stringify(res)}`);
      await p.close();
    });

    // 7. Locked click drops kept text
    await check('locked click drops kept text', async () => {
      const p = await browser.openPopup();
      const js = (e) => p.evalJs(e);
      await waitFor(() => js('Boolean(window.__nkHoldStarted)'), 'hold started');
      await fireKeys(js, ['s', 'e', 'c']);
      await js('document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }))');
      await fireKeys(js, ['r', 'e', 't']);
      await waitFor(() => js('window.__nkGetStateDone && Boolean(document.getElementById("mp"))'), 'locked drawn');
      const val = await js('document.getElementById("mp")?.value');
      assert(val === '', `expected empty #mp after click, got ${JSON.stringify(val)}`);
      await p.close();
    });
  } finally {
    await browser?.close();
    for (const dir of [extDir, profDir]) {
      try {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {}
    }
  }
  assert(!problems.length, `${bname}: ${problems.join('; ')}`);
}

await loadCryptoHelper();
const server = await startMockServer();
const failed = [];
try {
  for (const bname of ['chrome', 'firefox']) {
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === bname) await run(bname, server).catch((e) => failed.push(e.message));
  }
} finally {
  await server.close();
}
if (failed.length) {
  console.error(`FAILED\n${failed.join('\n')}`);
  process.exit(1);
}
