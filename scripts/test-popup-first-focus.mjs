// Firefox can drop the first focus() of a popup that is not on screen yet. The popup then tries again when the window
// gets the keyboard. Here every focus() is dropped until then, while the popup draws more than one screen:
// the cursor must go to what the newest drawing wanted. (The real toolbar popup: test-toolbar-popup.mjs.)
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

// The next answers to "lock" bring the popup to any screen, with the real vault state
const HOOK = `(async () => {
  const api = globalThis.browser || globalThis.chrome;
  const send = api.runtime.sendMessage.bind(api.runtime);
  const { state } = await send({ type: 'getState' });
  api.runtime.sendMessage = async (msg) => msg?.type === 'lock' ? { ok: true, state: { ...state, ...window.__next } } : send(msg);
  const focus = HTMLElement.prototype.focus;
  HTMLElement.prototype.focus = () => {};
  document.activeElement?.blur();
  window.__windowFocus = () => {
    HTMLElement.prototype.focus = focus;
    const before = document.activeElement === document.body;
    window.dispatchEvent(new Event('focus'));
    const a = document.activeElement;
    return (before ? '' : 'too early: ') + (a.id || a.dataset.act || a.tagName);
  };
  return true;
})()`;

async function run(bname, server) {
  const extDir = makeTestExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX, 'https://atlas.example/login');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-first-focus-${bname}-`));
  const browser = await (bname === 'chrome' ? launchChrome : launchFirefox)(extDir, profDir, `${server.url}/paste-probe`);
  const problems = [];
  try {
    const first = await browser.openPopup();
    await connectInPopup(first, server.url, 'v1@example.test', 'Copy2d2-V1-Password!');
    await first.close();

    const check = async (label, want, draw) => {
      const popup = await browser.openPopup();
      const js = (expr) => popup.evalJs(expr);
      const until = (expr, what) => waitFor(() => js(expr), `${bname}, ${label}: ${what}`);
      await until('Boolean(document.querySelector("#list .row"))', 'home');
      await js(HOOK);
      const show = async (next, sel) => {
        await js(`window.__next = ${JSON.stringify(next)}; document.querySelector('[data-act=lock]').click()`);
        await until(`Boolean(document.querySelector(${JSON.stringify(sel)}))`, sel);
      };
      await draw({ js, until, show });
      const got = await js('window.__windowFocus()');
      console.log(`  [${got === want ? 'ok' : 'WRONG'}] ${bname}: ${label}: cursor in ${got}, wanted ${want}`);
      if (got !== want) problems.push(label);
      await popup.close();
    };
    const syncing = [{ screen: 'syncing', syncing: true }, '[role=status]'];

    await check('two drawings, the newest wins', 'q', async ({ show }) => {
      await show(...syncing);
      await show({}, '#q');
    });
    await check('locked while waiting', 'mp', async ({ show }) => {
      await show(...syncing);
      await show({ screen: 'locked', items: [] }, '#mp');
    });
    await check('same screen drawn again without a focus wish', 'fill', async ({ js, until }) => {
      await js(`document.querySelector('#list .row .open').click()`);
      await until(`Boolean(document.querySelector('[data-act=togglePassword]'))`, 'item');
      await js(`window.__back = document.querySelector('[data-act=back]'); document.querySelector('[data-act=togglePassword]').click()`);
      await until('!window.__back.isConnected', 'item drawn again');
    });
  } finally {
    await browser.close();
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
