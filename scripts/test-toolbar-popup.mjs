// The REAL toolbar popup: is the cursor in the search box (or the password field) when it opens, and is it tall enough?
// The other popup tests open popup.html in a tab, where the browser never has to choose a size.
// Clicks the toolbar icon with a real mouse in a headed browser on a virtual screen, then types on a real keyboard.
// No debugger is attached to the popup. Needs Xvfb, openbox, xdotool and ImageMagick: use test-toolbar-popup.sh.
// --browser chrome|firefox --screen home|locked --start warm|fresh --type shown --opens 20 --out dir
//   warm: one browser, opened again and again. fresh: a new browser and profile for every opening.
//   --chosen (Firefox): drops the first focus every time, then something else takes the cursor as the popup opens.
//     It must keep it. In Chrome the popup has the keyboard before anything is drawn, so this cannot happen there.
//   shown: types a word once the popup is on screen.
// --type size: opens every screen and reads the popup's height from the screen.
//   --case zoom: Chrome at 200% page zoom (or --zoom 1.1), where the popup really is short. Firefox popups do not follow page zoom.
//   --case small: a browser window of 420 px.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';
import { connectInPopup, DIST_CHROME, DIST_FIREFOX, loadCryptoHelper, makeTestExtCopy, startMockServer, waitFor } from './test-popup-2d2.mjs';

const SELF_TEST = process.argv.includes('--self-test');

/**
 * Classifies one "shown" mode open. Letters missing only from the leading prefix
 * when typing began before hasFocus (with nothing leaked to the page and no key
 * delivered to the wrong element after hasFocus) are counted separately.
 */
function classifyShownOpen({ sent, value, typedAt, cursorReady, missed, keysInPage }) {
  const missedAfterFocus = missed.filter((e) => e.hasFocus !== false);
  const allMissedBeforeField = missed.length > 0 && missed.every((e) => e.active === 'BODY' && e.field === false);
  const fullMatch = value.length > 0 && (!missed.length || allMissedBeforeField) && keysInPage === '' && value === sent;
  if (fullMatch) return { ok: true, preFocusLoss: false, preFocusLostLetters: '' };
  const sentBeforeFocus = cursorReady !== null && typedAt < cursorReady;
  const onlyLeadingDrop = value.length > 0 && sent.endsWith(value);
  const preFocusLoss = sentBeforeFocus && onlyLeadingDrop && missedAfterFocus.length === 0 && keysInPage === '';
  return {
    ok: false,
    preFocusLoss,
    preFocusLostLetters: preFocusLoss ? sent.slice(0, sent.length - value.length) : '',
  };
}

function shownRunOk({ opens, maxPreFocusLost, leakedToPage, failure }) {
  if (failure || leakedToPage) return false;
  const bad = opens.filter((o) => !o.ok);
  const postFocusBad = bad.filter((o) => !o.preFocusLoss);
  const preFocusLost = bad.filter((o) => o.preFocusLoss).length;
  return postFocusBad.length === 0 && preFocusLost <= maxPreFocusLost;
}

if (SELF_TEST) {
  const eq = (actual, expected, msg) => {
    if (actual !== expected) throw new Error(`${msg}: expected ${expected}, got ${actual}`);
  };
  const preAs7 = classifyShownOpen({ sent: 'atlas7', value: 'as7', typedAt: 143, cursorReady: 184, missed: [], keysInPage: '' });
  eq(preAs7.ok, false, 'pre-focus as7 ok');
  eq(preAs7.preFocusLoss, true, 'pre-focus as7 preFocusLoss');
  eq(preAs7.preFocusLostLetters, 'atl', 'pre-focus as7 letters');

  const preTlas7 = classifyShownOpen({ sent: 'atlas7', value: 'tlas7', typedAt: 143, cursorReady: 184, missed: [], keysInPage: '' });
  eq(preTlas7.preFocusLoss, true, 'pre-focus tlas7 preFocusLoss');
  eq(preTlas7.preFocusLostLetters, 'a', 'pre-focus tlas7 letters');

  const postLoss = classifyShownOpen({ sent: 'atlas7', value: 'as7', typedAt: 143, cursorReady: 120, missed: [], keysInPage: '' });
  eq(postLoss.ok, false, 'post-focus loss ok');
  eq(postLoss.preFocusLoss, false, 'post-focus loss must not be preFocusLoss');

  const noFocus = classifyShownOpen({ sent: 'atlas7', value: 'as7', typedAt: 143, cursorReady: null, missed: [], keysInPage: '' });
  eq(noFocus.preFocusLoss, false, 'missing cursorReady must not be preFocusLoss');

  const midLoss = classifyShownOpen({ sent: 'atlas7', value: 'atls7', typedAt: 143, cursorReady: 184, missed: [], keysInPage: '' });
  eq(midLoss.preFocusLoss, false, 'middle drop must not be preFocusLoss');

  const wrongElAfterFocus = classifyShownOpen({
    sent: 'atlas7', value: 'tlas7', typedAt: 143, cursorReady: 184,
    missed: [{ key: 'a', active: 'BODY', hasFocus: true }], keysInPage: '',
  });
  eq(wrongElAfterFocus.preFocusLoss, false, 'wrong element after hasFocus must fail');

  const leaked = classifyShownOpen({ sent: 'atlas7', value: 'tlas7', typedAt: 143, cursorReady: 184, missed: [], keysInPage: 'a' });
  eq(leaked.preFocusLoss, false, 'key leaked to page must fail');

  const bodyBeforeFieldAllCaptured = classifyShownOpen({
    sent: 'atlas7', value: 'atlas7', typedAt: 157, cursorReady: 264,
    missed: ['a', 't', 'l', 'a', 's', '7'].map((key) => ({ key, active: 'BODY', hasFocus: true, field: false })),
    keysInPage: '',
  });
  eq(bodyBeforeFieldAllCaptured.ok, true, 'slow-paint BODY keys fully captured before field mount pass');

  const bodyAfterFieldMustFail = classifyShownOpen({
    sent: 'atlas7', value: 'atlas7', typedAt: 157, cursorReady: 264,
    missed: [{ key: 'a', active: 'BODY', hasFocus: true, field: true }],
    keysInPage: '',
  });
  eq(bodyAfterFieldMustFail.ok, false, 'BODY key after field mount must fail');

  const bodyBeforeFieldDroppedMustFail = classifyShownOpen({
    sent: 'atlas7', value: '', typedAt: 157, cursorReady: 264,
    missed: [{ key: 'a', active: 'BODY', hasFocus: true, field: false }],
    keysInPage: '',
  });
  eq(bodyBeforeFieldDroppedMustFail.ok, false, 'slow-paint BODY keys actually dropped must fail');

  const good = { ok: true, preFocusLoss: false };
  const ok19 = [...Array(19).fill(good), preAs7];
  const ok18 = [...Array(18).fill(good), preAs7, preTlas7];
  const bad17 = [...Array(17).fill(good), preAs7, preTlas7, preAs7];
  eq(shownRunOk({ opens: ok19, maxPreFocusLost: 2, leakedToPage: '', failure: null }), true, '1/20 pre-focus passes');
  eq(shownRunOk({ opens: ok18, maxPreFocusLost: 2, leakedToPage: '', failure: null }), true, '2/20 pre-focus passes');
  eq(shownRunOk({ opens: bad17, maxPreFocusLost: 2, leakedToPage: '', failure: null }), false, '3/20 pre-focus fails');
  eq(shownRunOk({ opens: [...Array(19).fill(good), postLoss], maxPreFocusLost: 2, leakedToPage: '', failure: null }), false, 'post-focus loss fails immediately');
  eq(shownRunOk({ opens: ok19, maxPreFocusLost: 2, leakedToPage: 'a', failure: null }), false, 'page leak fails immediately');
  console.log('toolbar-popup self-test passed (all 12 forced cases)');
  process.exit(0);
}

const opt = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1]; };
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const SCREEN = opt('screen', 'home');
const START = opt('start', 'warm');
const TYPE = opt('type', 'shown');
const CASE = opt('case', 'normal');
const [WIDTH, HEIGHT] = CASE === 'small' ? [1100, 420] : [1100, 800]; // of the browser window
const ZOOM = Number(opt('zoom', '2'));
const CHOSEN = process.argv.includes('--chosen');
const DELAY_GET_STATE = Number(opt('delay-get-state', '0'));
const OPENS = Number(opt('opens', '20'));
const OUT = path.resolve(opt('out', 'out/toolbar-popup'));
const FIELD = SCREEN === 'home' ? 'q' : 'mp';
const WORD = 'atlas7';
const EXT_ID = 'notchkey@notchkey.example';
const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
fs.mkdirSync(OUT, { recursive: true });
const NAME = TYPE === 'size' ? `${LABEL}-size-${CASE}${opt('zoom', '')}` : TYPE === 'shared' ? `${LABEL}-shared-${CASE}` : TYPE === 'esc' ? `${LABEL}-esc` : `${LABEL}-${SCREEN}-${START}-${TYPE}${DELAY_GET_STATE ? `-delay${DELAY_GET_STATE}` : ''}${opt('part', '')}`;

// ---------- notes from the popup and the page ----------
const events = [], orders = []; // orders go to the popup in the answer to its notes
const notes = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    const list = JSON.parse(body);
    events.push(...list);
    return res.end(JSON.stringify(orders.filter((o) => o.to === req.url.slice(1) && !o.sent).map((o) => { o.sent = true; return o; })));
  }
  res.setHeader('Content-Type', 'text/html');
  // Green, so the popup is easy to see on it. Its field has the cursor, like a login page.
  res.end(`<!doctype html><title>page</title><style>body{margin:0}textarea{width:100vw;height:100vh;border:0;outline:0;background:#00c000;color:#00c000;caret-color:#00c000}</style>
<textarea id=t autofocus spellcheck=false></textarea><script>t.oninput=(e)=>fetch('/',{method:'POST',body:JSON.stringify([{from:'page',type:'key',at:Date.now(),key:e.data}])})</script>`);
});
await new Promise((r) => notes.listen(0, '127.0.0.1', r));
const NOTES = `http://127.0.0.1:${notes.address().port}/`;

// What the popup does on request, only in the size runs
const OPS = String.raw`
  const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  const name = (el) => (el.id && '#' + el.id) || (el.dataset?.act && '[' + el.dataset.act + ']') || el.tagName + ' ' + el.textContent.trim().slice(0, 30);
  const ops = {
    has: (sel) => Boolean(document.querySelector(sel)),
    text: (sel) => document.querySelector(sel)?.textContent ?? '',
    active: () => { const a = document.activeElement; return a?.id || a?.dataset?.act || a?.tagName || ''; },
    activeInFootSync: () => Boolean(document.activeElement?.matches('.foot [data-act=sync]')),
    click: (sel) => { const el = document.querySelector(sel); el?.click(); return Boolean(el); },
    clickText: ({ sel, text }) => { const el = [...document.querySelectorAll(sel)].find((e) => e.textContent?.includes(text)); el?.click(); return Boolean(el); },
    setVal: ({ sel, val }) => { const el = document.querySelector(sel); if (!el) return false; el.value = val; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; },
    val: (sel) => document.querySelector(sel)?.value ?? null,
    attr: ({ sel, name }) => document.querySelector(sel)?.getAttribute(name) ?? null,
    installEscCapture: () => {
      for (const phase of ['keydown', 'keypress', 'keyup']) {
        window.addEventListener(phase, (e) => {
          if (e.key === 'Escape' || e.keyCode === 27) {
            e.preventDefault();
            e.stopImmediatePropagation();
            navigator.sendBeacon(notesUrl + from, JSON.stringify([{ from, type: 'escEvent', at: Date.now(), phase }]));
          }
        }, true);
      }
      return true;
    },
    focusClick: (sel) => { const el = document.querySelector(sel); if (!el) return false; el.focus(); el.click(); return true; },
    theme: async (theme) => { document.documentElement.dataset.theme = theme; await frame(); return true; },
    end: async (bottom) => { for (const el of document.querySelectorAll('#app, #app *')) if (/auto|scroll/.test(getComputedStyle(el).overflowY)) el.scrollTop = bottom ? 1e6 : 0; await frame(); return true; },
    page: () => ({ height: innerHeight, width: innerWidth, dpr: devicePixelRatio, bars: innerWidth - document.documentElement.clientWidth + innerHeight - document.documentElement.clientHeight }),
    // Brings every control and text into view like a scrolling person, and reports what stays hidden or cut off
    async scan() {
      const wrong = [], app = document.getElementById('app'), foot = app.querySelector('.foot');
      const root = document.scrollingElement;
      const footStays = (when) => {
        if (!foot) return;
        const b = foot.getBoundingClientRect();
        const hit = document.elementFromPoint(b.x + 8, b.y + b.height / 2);
        if (Math.abs(b.bottom - innerHeight) > 1 || !foot.contains(hit)) wrong.push('bottom bar ' + when + ': ' + Math.round(b.bottom) + ' of ' + innerHeight);
      };
      await ops.end(false); footStays('at the top');
      if (innerWidth > root.clientWidth || innerHeight > root.clientHeight) wrong.push('the page itself has scrollbars');
      let seen = 0;
      const row = (n) => app.querySelector('[data-nav-i="' + n + '"]');
      for (const el of app.querySelectorAll('button,input,select,textarea,h1,h2,p,b')) {
        if (!el.isConnected || el.closest('#list') || el.classList.contains('nk-sel-native')) continue;
        const s = getComputedStyle(el);
        const size = el.getBoundingClientRect();
        if (size.width < 3 || size.height < 3 || s.visibility === 'hidden' || s.opacity === '0') continue;
        seen++;
        el.scrollIntoView({ block: 'center' });
        if (root.scrollTop || document.body.scrollTop) { wrong.push('page itself scrolled for ' + name(el)); root.scrollTop = 0; document.body.scrollTop = 0; }
        const b = el.getBoundingClientRect();
        const hit = document.elementFromPoint(b.x + b.width / 2, b.y + Math.min(b.height / 2, 20));
        const cut = b.left < -1 || b.right > app.clientWidth + 1 || b.top < -1 || (b.bottom > innerHeight + 1 && b.height < innerHeight / 2);
        if (cut || !hit || !(el.contains(hit) || hit.contains(el) && hit !== app)) wrong.push(name(el) + ' at ' + [b.left, b.top, b.right, b.bottom].map(Math.round) + ' under ' + (hit ? name(hit) : 'nothing'));
      }
      await ops.end(true); await frame(); footStays('at the end');
      const rows = [...app.querySelectorAll('#list .row')], last = rows.at(-1)?.getBoundingClientRect();
      if (last && last.bottom > (foot?.getBoundingClientRect().top ?? innerHeight) + 1) wrong.push('last login under the bottom bar');
      const out = { seen, wrong, lastRow: rows.at(-1)?.textContent ?? null };
      await ops.end(false);
      return out;
    },
  };`;

const PROBE = `(() => { // Only watches
  const from = Math.random().toString(36).slice(2), out = [], notesUrl = ${JSON.stringify(NOTES)};
  const say = (type, x) => out.push({ from, type, at: Date.now(), ...x });
  const active = () => { const a = document.activeElement; return a?.id || a?.dataset?.act || a?.tagName || ''; };
  say('start');
  ${TYPE === 'size' || TYPE === 'shared' || TYPE === 'esc' ? OPS : 'const ops = {};'}
  const realFocus = HTMLElement.prototype.focus;
  if (${CHOSEN}) HTMLElement.prototype.focus = () => {};
  if (${CHOSEN}) addEventListener('focus', () => { HTMLElement.prototype.focus = realFocus; document.querySelector('#app button:not([hidden]):not(:disabled)')?.focus(); say('chose', { active: active() }); }, { once: true });
  (async function send() {
    const batch = out.splice(0);
    if (batch.length || ${TYPE === 'size' || TYPE === 'shared' || TYPE === 'esc'}) await fetch(${JSON.stringify(NOTES)} + from, { method: 'POST', body: JSON.stringify(batch) })
      .then(async (res) => { for (const o of await res.json()) say('done', { id: o.id, answer: await ops[o.op](o.arg) }); })
      .catch(() => out.unshift(...batch));
    setTimeout(send, 50);
  })();
  const api = globalThis.browser || globalThis.chrome;
  if (${DELAY_GET_STATE} > 0 && api?.runtime?.sendMessage) {
    let held = false;
    const origSend = api.runtime.sendMessage.bind(api.runtime);
    api.runtime.sendMessage = (msg, ...rest) => {
      if (!held && msg?.type === 'getState' && rest.length === 0) {
        held = true;
        say('holdStart', { ms: ${DELAY_GET_STATE} });
        const real = Promise.resolve(origSend(msg));
        return Promise.all([real, new Promise((r) => setTimeout(r, ${DELAY_GET_STATE}))]).then(([res]) => {
          say('holdEnd');
          return res;
        });
      }
      return origSend(msg, ...rest);
    };
  }
  let last = '', lastVal = null;
  setInterval(() => {
    const fieldEl = document.getElementById('${FIELD}');
    const now = { active: active(), hasFocus: document.hasFocus(), field: Boolean(fieldEl) };
    if (JSON.stringify(now) !== last) { last = JSON.stringify(now); say('state', now); }
    if (${DELAY_GET_STATE} > 0 && fieldEl && fieldEl.value !== lastVal) { lastVal = fieldEl.value; say('fieldVal', { value: lastVal }); }
  }, 10);
  addEventListener('keydown', (e) => { if (e.key.length === 1) say('key', { key: e.key, active: active(), hasFocus: document.hasFocus(), field: Boolean(document.getElementById('${FIELD}')) }); }, true);
  addEventListener('input', (e) => say('input', { id: e.target.id, value: e.target.value }), true);
})();`;

// ---------- extension copy with an icon that can be found by its colour ----------
function solidPng(size, rgb) {
  const raw = Buffer.alloc((size * 3 + 1) * size);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) raw.set(rgb, y * (size * 3 + 1) + 1 + x * 3);
  const chunk = (t, d) => {
    const td = Buffer.concat([Buffer.from(t), d]);
    const o = Buffer.alloc(td.length + 8);
    o.writeUInt32BE(d.length);
    td.copy(o, 4);
    o.writeUInt32BE(zlib.crc32(td), td.length + 4);
    return o;
  };
  const h = Buffer.alloc(13);
  h.writeUInt32BE(size, 0);
  h.writeUInt32BE(size, 4);
  h[8] = 8;
  h[9] = 2;
  return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', h), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const EXT = makeTestExtCopy(BROWSER === 'chrome' ? DIST_CHROME : DIST_FIREFOX);
for (const s of [16, 32, 48, 128]) fs.writeFileSync(path.join(EXT, `icons/icon-${s}.png`), solidPng(s, [255, 0, 255]));
fs.writeFileSync(path.join(EXT, 'probe.js'), PROBE);
const html = path.join(EXT, 'popup.html');
fs.writeFileSync(html, fs.readFileSync(html, 'utf8').replace('<script type="module"', '<script src="probe.js"></script>\n  <script type="module"'));
if (BROWSER === 'firefox') {
  const f = path.join(EXT, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(f, 'utf8'));
  m.action.default_area = 'navbar';
  fs.writeFileSync(f, JSON.stringify(m));
}

// ---------- browser ----------
async function start(server, beforeSignIn) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-focus-prof-'));
  let args;
  if (BROWSER === 'chrome') {
    args = ['--no-sandbox', '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--password-store=basic', '--remote-debugging-port=0', '--enable-unsafe-extension-debugging', `--user-data-dir=${profile}`, `--window-size=${WIDTH},${HEIGHT}`, '--window-position=0,0', 'about:blank'];
  } else {
    fs.writeFileSync(path.join(profile, 'user.js'), Object.entries({
      'remote.prefs.recommended': false, // these would switch on focusmanager.testmode and fake the focus answers
      'extensions.webextensions.uuids': JSON.stringify({ [EXT_ID]: EXT_UUID }),
      'xpinstall.signatures.required': false, 'browser.aboutwelcome.enabled': false, 'browser.shell.checkDefaultBrowser': false,
      'termsofuse.bypassNotification': true, 'datareporting.policy.dataSubmissionEnabled': false,
      'browser.startup.homepage_override.mstone': 'ignore', 'trailhead.firstrun.didSeeAboutWelcome': true,
    }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
    args = ['--no-remote', '--profile', profile, '--width', String(WIDTH), '--height', String(HEIGHT), '--remote-debugging-port=0', 'about:blank'];
  }
  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } });
  const stop = async () => {
    proc.kill('SIGKILL');
    await sleep(500);
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  };
  try {
    let err = '', ws = '';
    proc.stderr.on('data', (d) => { err += d; ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? ''; });
    await waitFor(() => ws, 'browser start', 45000);
    const secret = `(async () => { const api = globalThis.browser ?? chrome; return (await api.runtime.sendMessage({ type: 'lock' })).ok; })()`;
    const signIn = async (evalJs) => {
      await connectInPopup({ evalJs }, server.url, 'v1@example.test', 'Copy2d2-V1-Password!');
      if (SCREEN === 'locked' && !(await evalJs(secret))) throw new Error('lock failed');
    };
    if (BROWSER === 'chrome') {
      const cdp = new CDP(ws);
      await cdp.open();
      const { id } = await cdp.send('Extensions.loadUnpacked', { path: EXT });
      const inTab = async (url, fn) => {
        const { targetId } = await cdp.send('Target.createTarget', { url });
        const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
        await sleep(800);
        await fn(async (expression) => {
          const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
          if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
          return r.result.value;
        });
        await cdp.send('Target.closeTarget', { targetId });
      };
      const { targetId: notesId } = await cdp.send('Target.createTarget', { url: NOTES });
      await inTab(`chrome://extensions/?id=${id}`, (js) => js(`chrome.developerPrivate.updateExtensionConfiguration({ extensionId: ${JSON.stringify(id)}, pinnedToToolbar: true })`));
      // The browser's own setting "Page zoom", which popups follow too
      if (CASE === 'zoom') await inTab('chrome://settings/', (js) => js(`new Promise((done) => chrome.settingsPrivate.setDefaultZoom(${ZOOM}, done))`));
      const closeOnboarding = async () => {
        const { targetInfos } = await cdp.send('Target.getTargets');
        for (const t of targetInfos) {
          if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
            await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
          }
        }
        await cdp.send('Target.activateTarget', { targetId: notesId }).catch(() => {});
      };
      await sleep(500);
      await closeOnboarding();
      await beforeSignIn?.();
      await inTab(`chrome-extension://${id}/popup.html`, signIn);
      await closeOnboarding();
    } else {
      const bidi = new BiDi(`${ws}/session`);
      await bidi.open();
      await bidi.send('session.new', { capabilities: {} });
      await bidi.send('webExtension.install', { extensionData: { type: 'path', path: EXT } });
      const page = (await bidi.send('browsingContext.getTree', {})).contexts[0].context;
      await bidi.send('browsingContext.navigate', { context: page, url: NOTES, wait: 'complete' });
      const inTab = async (fn) => {
        const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
        await bidi.send('browsingContext.navigate', { context, url: `moz-extension://${EXT_UUID}/popup.html`, wait: 'complete' });
        await fn(async (expression) => {
          const r = await bidi.send('script.evaluate', { expression, awaitPromise: true, target: { context } });
          if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
          return unwrapBiDiValue(r.result);
        });
        await bidi.send('browsingContext.close', { context });
        await bidi.send('browsingContext.activate', { context: page });
      };
      x('search', '--onlyvisible', '--name', 'Mozilla Firefox', 'windowmove', 0, 0); // the window manager puts it in the middle
      const closeOnboarding = async () => {
        const tree = await bidi.send('browsingContext.getTree', {});
        for (const c of tree.contexts) {
          if (c.url?.endsWith('/popup.html?onboarding=1')) {
            await bidi.send('browsingContext.close', { context: c.context }).catch(() => {});
          }
        }
        await bidi.send('browsingContext.activate', { context: page }).catch(() => {});
      };
      await sleep(500);
      await closeOnboarding();
      await beforeSignIn?.();
      await inTab(signIn);
      await closeOnboarding();
    }
    await sleep(1000);
    return stop;
  } catch (e) {
    shot('failed-start');
    await stop();
    throw e;
  }
}

// ---------- real mouse, keyboard and screen ----------
const x = (...a) => execFileSync('xdotool', a.map(String));
const shot = (name) => { try { execFileSync('import', ['-window', 'root', path.join(OUT, `${NAME}-${name}.png`)]); } catch {} };
function pixels(w, h, left, top) {
  return execFileSync('import', ['-window', 'root', '-crop', `${w}x${h}+${left}+${top}`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
}
function findIcon() {
  const W = 1280, px = pixels(W, 200, 0, 0);
  let n = 0, sx = 0, sy = 0;
  for (let i = 0; i < px.length; i += 3) if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) { const k = i / 3; n++; sx += k % W; sy += Math.floor(k / W); }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}
// The page is pure green until the popup covers it. Reads one strip of the page, just left of the icon's middle.
let strip; // { left, top }
const isGreen = (px, i) => px[i] < 12 && px[i + 1] > 180 && px[i + 2] < 12;
function findPageTop([ix, iy]) {
  const px = pixels(1, 400, ix - 10, iy);
  for (let y = 0; y < 400; y++) if (isGreen(px, y * 3)) return { left: ix - 10, top: iy + y };
  shot('page-not-found');
  throw new Error('page not found below the icon');
}
function popupHeight() { // 0 while the popup is not on screen
  const px = pixels(1, 620, strip.left, strip.top);
  let h = 0;
  while (h < 620 && !isGreen(px, h * 3)) h++;
  return h;
}

async function aimAtIcon() {
  // Closes an open popup and puts the cursor in the page, like a person
  x('mousemove', ...(CASE === 'zoom' ? [1040, 710] : [60, 330]), 'click', 1);
  await sleep(500);
  let icon;
  await waitFor(async () => { icon = findIcon(); await sleep(120); return icon && String(icon) === String(findIcon()); }, 'icon standing still');
  strip = findPageTop(icon);
  x('mousemove', ...icon);
  await sleep(100);
}

async function openAndType(mode) {
  for (let clicks = 1; clicks <= 3; clicks++) {
    await aimAtIcon();
    const t0 = Date.now();
    let shown = null;
    x('click', 1);
    const maxShownWait = DELAY_GET_STATE > 0 ? Math.max(150, DELAY_GET_STATE - 200) : 6000;
    while (shown === null && Date.now() - t0 < maxShownWait) if (popupHeight()) shown = Date.now() - t0;
    const typedAt = Date.now() - t0;
    if (mode === 'shown' && (shown !== null || DELAY_GET_STATE > 0)) x('type', '--delay', '25', WORD);
    if (shown === null && DELAY_GET_STATE > 0) {
      while (shown === null && Date.now() - t0 < 6000) if (popupHeight()) shown = Date.now() - t0;
    }
    const sent = WORD;
    // Until every key is accounted for, so a late note is not taken for a lost letter
    await waitFor(() => events.filter((e) => e.at >= t0 && e.type === 'key').length >= sent.length, 'all keys', 3000).catch(() => {});
    if (DELAY_GET_STATE > 0) {
      await waitFor(() => events.some((e) => e.at >= t0 && e.type === 'state' && e.field), 'field drawn after delay', 3000).catch(() => {});
    }
    await sleep(200);
    const mine = events.filter((e) => e.at >= t0);
    const from = mine.findLast((e) => e.type === 'start')?.from;
    const height = popupHeight(), stillOpen = height > 0;
    if (!from || shown === null || !stillOpen) { dropped.push({ mode, clicks, started: Boolean(from), shown, stillOpen }); shot(`dropped-${dropped.length}`); continue; }
    const popup = mine.filter((e) => e.from === from);
    const when = (e) => (e ? e.at - t0 : null);
    const inputs = popup.filter((e) => e.type === 'input' && e.id === FIELD);
    const fieldVals = popup.filter((e) => e.type === 'fieldVal');
    const value = (DELAY_GET_STATE > 0 ? fieldVals.at(-1)?.value : undefined) ?? inputs.at(-1)?.value ?? '';
    const missed = popup.filter((e) => e.type === 'key' && e.active !== FIELD);
    const keysInPage = mine.filter((e) => e.from === 'page').map((e) => e.key).join('');
    if (CHOSEN) {
      const chose = popup.find((e) => e.type === 'chose')?.active, last = popup.findLast((e) => e.type === 'state')?.active;
      if (chose === 'BODY') continue; // The popup got the keyboard before it had anything to choose: open it again
      return { mode, clicks, ok: Boolean(chose) && chose !== 'BODY' && chose !== FIELD && last === chose && value === '' && keysInPage === '', chose, last, value, keysInPage, height, shown };
    }
    const cursorReady = when(popup.find((e) => e.type === 'state' && e.active === FIELD && e.hasFocus));
    const shownCheck = DELAY_GET_STATE > 0
      ? { ok: value === sent && keysInPage === '', preFocusLoss: false, preFocusLostLetters: '' }
      : classifyShownOpen({ sent, value, typedAt, cursorReady, missed, keysInPage });
    return {
      mode, clicks,
      // Delayed getState: keys are expected to arrive on BODY first and must all land in the first field once drawn.
      ok: shownCheck.ok,
      ...(shownCheck.preFocusLoss ? { preFocusLoss: true, preFocusLostLetters: shownCheck.preFocusLostLetters } : {}),
      popupStart: when(popup[0]), fieldDrawn: when(popup.find((e) => e.field)), shown, ...(DELAY_GET_STATE > 0 ? { typedAt, holdStart: when(popup.find((e) => e.type === 'holdStart')), holdEnd: when(popup.find((e) => e.type === 'holdEnd')) } : {}), height,
      cursorReady,
      firstLetter: when(inputs[0]), value,
      keysInPopupButNotInField: missed.map((e) => `${e.key}>${e.active}@${when(e)}`),
      keysInPage,
      states: popup.filter((e) => e.type === 'state').map((e) => `${when(e)}:${e.active}${e.hasFocus ? '' : ' (window not focused)'}${e.field ? '' : ' (no field yet)'}`),
    };
  }
  throw new Error('popup did not stay open in 3 clicks');
}

// ---------- height of the popup, screen by screen ----------
const sizes = [];
let popupId;
async function ask(op, arg) {
  const o = { to: popupId, id: orders.length + 1, op, arg };
  orders.push(o);
  let done;
  await waitFor(() => (done = events.find((e) => e.type === 'done' && e.id === o.id)), `popup answers ${op} ${arg ?? ''}`, 8000);
  return done.answer;
}
async function openReal() {
  for (let clicks = 1; clicks <= 3; clicks++) {
    await aimAtIcon();
    const t0 = Date.now();
    x('click', 1);
    await waitFor(() => popupHeight(), 'popup on screen', 4000).catch(() => {});
    await sleep(400);
    popupId = events.findLast((e) => e.type === 'start' && e.at >= t0)?.from;
    if (popupId && popupHeight()) return;
  }
  throw new Error('popup did not open in 3 clicks');
}
async function measure(screen, sel) {
  await waitFor(() => ask('has', sel), `${screen}: ${sel}`);
  let height = -1;
  await waitFor(async () => { const before = height; await sleep(150); return (height = popupHeight()) === before; }, `${screen}: size stands still`);
  const page = await ask('page');
  const shotFirst = !/again|after/.test(screen);
  const scan = await ask('scan');
  if (shotFirst) for (const theme of ['light', 'dark']) {
    await ask('theme', theme);
    shot(`${screen}-${theme}`);
    if (CASE !== 'normal') { await ask('end', true); await sleep(100); shot(`${screen}-${theme}-end`); await ask('end', false); }
  }
  if (shotFirst) await ask('theme', 'light');
  const m = { screen, height, page, ...scan };
  sizes.push(m);
  console.log(`${NAME} ${screen}: ${JSON.stringify(m)}`);
}
async function sizeRun(server) {
  const go = async (sel, screen, wait) => { if (!(await ask('click', sel))) throw new Error(`no ${sel}`); await measure(screen, wait); };
  const stop = await start(server, async () => {
    await openReal();
    await measure('setup', '#srv');
    await openReal();
    await measure('setup again', '#srv');
  });
  try {
    await openReal();
    await measure('home', '#list .row');
    await go('#list .row .open', 'item', '#detail-scroll');
    await go('[data-act=back]', 'home after item', '#list .row');
    await go('[data-act=settings]', 'settings', '#theme, [data-act=signOut]');
    await go('[data-act=back]', 'home after settings', '#list .row');
    await go('.foot [data-act=gen]', 'generator', '[data-act=copyGen]:not(:disabled)');
    await openReal();
    await measure('home again', '#list .row');
    await go('[data-act=lock]', 'locked', '#mp');
    await openReal();
    await measure('locked again', '#mp');
  } finally {
    await stop();
  }
}

async function makeSharedToolbarServer(pageUrl) {
  const esbuild = await import('esbuild');
  const rootDir = path.resolve(import.meta.dirname, '..');
  const helperOut = path.join(rootDir, 'out', `nk-toolbar-shared-crypto-${process.pid}.mjs`);
  fs.mkdirSync(path.dirname(helperOut), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
      `,
      resolveDir: rootDir,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: helperOut,
  });
  const c = await import(helperOut);
  const enc = (text, key) => c.encryptV1(c.utf8ToBytes(text), key);
  const email = 'v1@example.test';
  const password = 'Copy2d2-V1-Password!';
  const kdf = { kdf: 0, kdfIterations: 600000 };
  const masterKey = await c.deriveMasterKey(password, email, { kdf: 0, iterations: kdf.kdfIterations });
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
  const makeUri = async (uri, key) => {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.toArrayBuffer(c.utf8ToBytes(uri))));
    return { uri: await enc(uri, key), uriChecksum: await enc(c.bytesToBase64(digest), key), match: 1 };
  };
  const orgLab = c.randomBytes(64);
  const orgLong = c.randomBytes(64);
  const longOrgName = 'Förderverein der Freunde & Ehemaligen <Musikschule> Langenhagen e. V.';
  const makeShared = async (orgId, orgKey, id, name, username, pw, uri, extra = {}) => {
    const itemKey = c.randomBytes(64);
    return {
      id,
      type: 1,
      organizationId: orgId,
      reprompt: 0,
      viewPassword: extra.viewPassword ?? true,
      key: await c.encryptV1(itemKey, orgKey),
      name: await enc(name, itemKey),
      login: {
        username: await enc(username, itemKey),
        password: await enc(pw, itemKey),
        uris: uri ? [await makeUri(uri, itemKey)] : [],
        ...(extra.totp ? { totp: await enc(extra.totp, itemKey) } : {}),
      },
    };
  };
  const syncPayload = {
    profile: {
      privateKey: wrappedPrivateKey,
      organizations: [
        { id: 'org-lab', name: 'Holt Homelab', status: 2, enabled: true, key: await wrapOrg(orgLab) },
        { id: 'org-long', name: longOrgName, status: 2, enabled: true, key: await wrapOrg(orgLong) },
        { id: 'org-broken', name: 'Broken Lab', status: 2, enabled: true, key: '9.bad-key-type' },
      ],
    },
    ciphers: [
      {
        id: 'p-1',
        type: 1,
        organizationId: null,
        reprompt: 0,
        viewPassword: true,
        name: await enc('Personal Site', rawUserKey),
        login: { username: await enc('mira@holt.example', rawUserKey), password: await enc('p-pass', rawUserKey), uris: [await makeUri(pageUrl, rawUserKey)] },
      },
      await makeShared('org-lab', orgLab, 's-site', 'Holt deploys', 'holt-deploy', 's-pass', pageUrl, { totp: 'JBSWY3DPEHPK3PXP' }),
      await makeShared('org-long', orgLong, 's-long-site', 'Mitgliederverwaltung und Raumbuchung', 'vorstand-kassenfuehrung+raumbuchung@musikschule.example', 'l-pass', pageUrl, { viewPassword: false, totp: 'JBSWY3DPEHPK3PXP' }),
      await makeShared('org-lab', orgLab, 's-grafana', 'Grafana', 'admin', 'g-pass', 'https://grafana.lab.holt.example'),
      await makeShared('org-long', orgLong, 's-long', 'Instrumentenverleih und Notenarchiv', 'ausleihe@musikschule.example', 'i-pass', 'https://verleih.musikschule.example'),
      { id: 's-broken', type: 1, organizationId: 'org-broken', reprompt: 0, viewPassword: true, name: '2.bad', login: {} },
    ],
  };
  const srv = http.createServer((req, res) => {
    const url = (req.url || '').split('?')[0];
    if (url === '/identity/accounts/prelogin') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(kdf));
    }
    if (url === '/identity/connect/token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ access_token: 'a', refresh_token: 'r', expires_in: 3600, token_type: 'Bearer', Key: wrappedUserKey, Kdf: kdf.kdf, KdfIterations: kdf.kdfIterations }));
    }
    if (url === '/api/sync') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(syncPayload));
    }
    res.writeHead(404);
    res.end('Not found');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return {
    url: `http://127.0.0.1:${srv.address().port}`,
    close: () => new Promise((r) => srv.close(r)),
  };
}

async function sharedRun(server) {
  const stop = await start(server);
  try {
    await openReal();
    await waitFor(() => ask('has', '#site-accts [data-item-id]'), 'matching site logins loaded');
    await waitFor(() => ask('has', '#notes-slot [data-act="sync"]'), 'closed-org notice loaded');
    await measure('shared-home', '#site-accts [data-item-id]');
    await ask('click', '#tab-logins');
    await waitFor(() => ask('has', '#list [data-item-id="s-long"]'), 's-long row in home list');
    await measure('shared-long', '#site-accts [data-item-id="s-long-site"]');
    // Sync from the closed-org notice: focus MUST move to the bottom Sync button.
    await ask('focusClick', '#notes-slot [data-act="sync"]');
    await waitFor(async () => (await ask('text', '#notes-slot')).includes('Syncing didn’t help'), 'closed-org notice switched after sync');
    const focusedFootSync = await ask('activeInFootSync');
    if (!focusedFootSync) throw new Error(`Expected focus on .foot [data-act=sync] after notice Sync, got: ${await ask('active')}`);
    await measure('shared-closed-still', '#notes-slot .note');
    // Shared item page
    await ask('click', '#site-accts [data-item-id="s-site"]');
    await ask('click', '#site-accts .more');
    await waitFor(() => ask('has', '#detail-totp-code'), 'shared item page loaded');
    await measure('shared-item', '#detail-scroll');
  } finally {
    await stop();
  }
}

async function makeEscAuthServer(mode) {
  const srv = http.createServer((req, res) => {
    const url = (req.url || '').split('?')[0];
    res.setHeader('Content-Type', 'application/json');
    if (url === '/identity/accounts/prelogin') {
      res.writeHead(200);
      return res.end(JSON.stringify({ kdf: 0, kdfIterations: mode === 'weak' ? 10000 : 600000 }));
    }
    if (url === '/identity/connect/token' && mode === '2fa') {
      res.writeHead(400);
      return res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'Two factor required.', TwoFactorProviders: [0] }));
    }
    res.writeHead(404);
    res.end('{}');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)) };
}

const escResults = [];
const escIsFirefox = BROWSER === 'firefox';
const wantBackLabel = escIsFirefox ? 'Back' : 'Back (Esc)';

async function checkEsc(screen, expectFn, note) {
  if (!(popupHeight() > 0)) throw new Error(`${screen}: popup was not open before Esc`);
  x('key', 'Escape');
  await sleep(600);
  const height = popupHeight();
  const closedPopup = height === 0;
  let stayed = false;
  if (!closedPopup) {
    stayed = await waitFor(expectFn, `${screen} after Esc`, 4000).then(() => true).catch(() => false);
  }
  const ok = escIsFirefox ? closedPopup : !closedPopup && stayed;
  const r = { screen, closedPopup, stayed, ok, ...(note ? { note } : {}) };
  escResults.push(r);
  console.log(`${NAME} esc:${screen}: ${JSON.stringify(r)}`);
  return r;
}

function checkBackLabel(screen, ariaLabel, title) {
  const ok = ariaLabel === wantBackLabel && title === wantBackLabel;
  const r = { screen: `${screen}-back-label`, closedPopup: false, stayed: ok, ok, note: `aria=${ariaLabel} title=${title} want=${wantBackLabel}` };
  escResults.push(r);
  console.log(`${NAME} esc:${r.screen}: ${JSON.stringify(r)}`);
}

async function checkReopen(screen, expectFn, note) {
  await openReal();
  const ok = await waitFor(expectFn, `${screen} reopen`, 5000).then(() => true).catch(() => false);
  const r = { screen: `${screen}-reopen`, closedPopup: false, stayed: ok, ok, ...(note ? { note } : {}) };
  escResults.push(r);
  console.log(`${NAME} esc:${r.screen}: ${JSON.stringify(r)}`);
  return r;
}

async function escRun(server) {
  const v1 = server.accounts.get('v1@example.test');
  v1.ciphers.push({
    id: 'esc-home-reprompt',
    type: 1,
    reprompt: 1,
    name: await v1.enc('Esc Home Protected'),
    login: {
      username: await v1.enc('home@esc.example'),
      password: await v1.enc('Home-Reprompt-Pass!'),
      uris: [{ uri: await v1.enc(NOTES), match: 1 }],
    },
  });
  const weakSrv = await makeEscAuthServer('weak');
  const tfaSrv = await makeEscAuthServer('2fa');
  const submitSetup = async (url) => {
    await waitFor(() => ask('has', '#srv'), 'setup #srv');
    await ask('setVal', { sel: '#srv', val: url });
    await ask('setVal', { sel: '#em', val: 'esc@example.test' });
    await ask('setVal', { sel: '#mp', val: 'Esc-Test-Pass-1!' });
    await ask('click', '#sf button[type=submit]');
  };
  let stop = null;
  try {
    stop = await start(server, async () => {
      // 1. Weak protection screen
      await openReal();
      await submitSetup(weakSrv.url);
      await waitFor(() => ask('has', '[data-act=weakback]'), 'weak protection screen');
      await checkEsc('weak', () => ask('has', '#srv'));
      if (escIsFirefox) await checkReopen('weak', async () => (await ask('has', '#srv')) && !(await ask('has', '[data-act=weakback]')) && (await ask('val', '#mp')) === '');

      // 2. 2FA screen
      if (!popupHeight()) await openReal();
      await submitSetup(tfaSrv.url);
      await waitFor(() => ask('has', '#totp'), '2FA screen');
      await ask('setVal', { sel: '#totp', val: '123456' });
      await checkEsc('2fa', () => ask('has', '#srv'));
      if (escIsFirefox) await checkReopen('2fa', async () => (await ask('has', '#srv')) && !(await ask('has', '#totp')) && (await ask('val', '#mp')) === '');
    });

    // 3. Home search clear
    await openReal();
    await waitFor(() => ask('has', '#q'), 'home #q');
    await ask('click', '#q');
    x('type', '--delay', '20', 'atlas');
    await waitFor(async () => (await ask('val', '#q')) === 'atlas', 'search typed');
    await checkEsc('search', async () => (await ask('val', '#q')) === '');
    if (escIsFirefox) await checkReopen('search', async () => (await ask('has', '#list .row')) && (await ask('val', '#q')) === '');

    // 3b. Home master password prompt (#hrmp)
    if (!popupHeight()) await openReal();
    await waitFor(() => ask('has', '[data-act=copyHome][data-kind=password]'), 'home reprompt copy password button');
    await ask('click', '[data-act=copyHome][data-kind=password]');
    await waitFor(() => ask('has', '#hrmp'), 'home reprompt #hrmp');
    await ask('setVal', { sel: '#hrmp', val: 'partial-home-secret' });
    await checkEsc('home-reprompt', async () => !(await ask('has', '#hrmp')) && (await ask('has', '#site-accts [data-item-id]')));
    if (!popupHeight()) {
      await checkReopen('home-reprompt', async () => (await ask('has', '#site-accts [data-item-id]')) && !(await ask('has', '#hrmp')));
      await ask('click', '[data-act=copyHome][data-kind=password]');
      await waitFor(() => ask('has', '#hrmp'), 'home reprompt reopened');
      const hrmpCleared = (await ask('val', '#hrmp')) === '';
      escResults.push({ screen: 'home-reprompt-cleared', closedPopup: false, stayed: hrmpCleared, ok: hrmpCleared, note: `cleared=${hrmpCleared}` });
      console.log(`${NAME} esc:home-reprompt-cleared: ${JSON.stringify(escResults.at(-1))}`);
      await openReal();
      await waitFor(() => ask('has', '#list .row'), 'home list after home reprompt');
    }

    // 4. Item master password prompt (#rmp)
    if (!popupHeight()) await openReal();
    await waitFor(() => ask('has', '#list .row'), 'home list');
    await ask('clickText', { sel: '#list .row .open', text: 'Atlas Protected' });
    await waitFor(() => ask('has', '[data-act=togglePassword]'), 'Atlas Protected detail');
    checkBackLabel('item', await ask('attr', { sel: '[data-act=back]', name: 'aria-label' }), await ask('attr', { sel: '[data-act=back]', name: 'title' }));
    await ask('click', '[data-act=togglePassword]');
    await waitFor(() => ask('has', '#rmp'), 'item reprompt #rmp');
    await ask('setVal', { sel: '#rmp', val: 'partial-esc-secret' });
    await checkEsc('item-reprompt', async () => !(await ask('has', '#rmp')) && (await ask('has', '#detail-scroll')));

    // 5. Item page (and verify reprompt prompt + typed text did NOT survive reopen in Firefox)
    if (!popupHeight()) {
      await checkReopen('item-reprompt', async () => (await ask('has', '#list .row')) && !(await ask('has', '#rmp')));
      await ask('clickText', { sel: '#list .row .open', text: 'Atlas Protected' });
      await waitFor(() => ask('has', '[data-act=togglePassword]'), 'item page reopened');
      const rmpAbsentOnItem = !(await ask('has', '#rmp'));
      await ask('click', '[data-act=togglePassword]');
      await waitFor(() => ask('has', '#rmp'), 'item reprompt reopened');
      const rmpCleared = (await ask('val', '#rmp')) === '';
      const ok = rmpAbsentOnItem && rmpCleared;
      escResults.push({ screen: 'item-reprompt-cleared', closedPopup: false, stayed: ok, ok, note: `absent=${rmpAbsentOnItem} cleared=${rmpCleared}` });
      console.log(`${NAME} esc:item-reprompt-cleared: ${JSON.stringify(escResults.at(-1))}`);
      // Close reprompt via Esc or reopen cleanly so item page Esc is tested without prompt open
      await openReal();
      await waitFor(() => ask('has', '#list .row'), 'home list for item Esc');
      await ask('clickText', { sel: '#list .row .open', text: 'Atlas Protected' });
      await waitFor(() => ask('has', '#detail-scroll'), 'item page for Esc');
    }
    await checkEsc('item', () => ask('has', '#list .row'));
    if (escIsFirefox) await checkReopen('item', () => ask('has', '#list .row'));

    // 6. Settings
    if (!popupHeight()) await openReal();
    await waitFor(() => ask('has', '[data-act=settings]'), 'settings button');
    await ask('click', '[data-act=settings]');
    await waitFor(() => ask('has', '#theme, [data-act=signOut]'), 'settings screen');
    checkBackLabel('settings', await ask('attr', { sel: '[data-act=back]', name: 'aria-label' }), await ask('attr', { sel: '[data-act=back]', name: 'title' }));
    await checkEsc('settings', () => ask('has', '#list .row'));
    if (escIsFirefox) await checkReopen('settings', () => ask('has', '#list .row'));

    // 7. Generator
    if (!popupHeight()) await openReal();
    await waitFor(() => ask('has', '.foot [data-act=gen]'), 'generator button');
    await ask('click', '.foot [data-act=gen]');
    await waitFor(() => ask('has', '[data-act=copyGen]:not(:disabled)'), 'generator screen');
    checkBackLabel('generator', await ask('attr', { sel: '[data-act=back]', name: 'aria-label' }), await ask('attr', { sel: '[data-act=back]', name: 'title' }));
    await checkEsc('generator', () => ask('has', '#list .row'));
    if (escIsFirefox) await checkReopen('generator', () => ask('has', '#list .row'));

    // 8. Capture-phase intercept probe: window keydown + keypress + keyup with preventDefault & stopImmediatePropagation
    if (!popupHeight()) await openReal();
    await waitFor(() => ask('has', '[data-act=settings]'), 'settings for capture probe');
    await ask('click', '[data-act=settings]');
    await waitFor(() => ask('has', '#theme, [data-act=signOut]'), 'settings open for capture probe');
    await ask('installEscCapture');
    if (!(popupHeight() > 0)) throw new Error('capture-probe: popup was not open before Esc');
    const tProbe = Date.now();
    x('key', 'Escape');
    await sleep(700);
    const probeClosed = popupHeight() === 0;
    const probeEvents = events.filter((e) => e.at >= tProbe && e.type === 'escEvent').map((e) => e.phase);
    const probeOk = escIsFirefox ? probeClosed : !probeClosed;
    escResults.push({ screen: 'capture-probe', closedPopup: probeClosed, stayed: !probeClosed, ok: probeOk, note: `events=[${probeEvents.join(',')}]` });
    console.log(`${NAME} esc:capture-probe: ${JSON.stringify(escResults.at(-1))}`);
  } finally {
    await stop?.();
    await weakSrv.close();
    await tfaSrv.close();
  }
}

const dropped = [], opens = [];
let failure = null, stop = null;
await loadCryptoHelper();
const server = TYPE === 'shared' ? await makeSharedToolbarServer(NOTES) : await startMockServer();
try {
  if (TYPE === 'size') await sizeRun(server);
  else if (TYPE === 'shared') await sharedRun(server);
  else if (TYPE === 'esc') await escRun(server);
  else for (let i = 1; i <= OPENS; i++) {
    if (START === 'fresh' || !stop) { await stop?.(); stop = null; stop = await start(server); }
    const r = await openAndType(TYPE);
    opens.push(r);
    console.log(`${NAME} ${i}: ${JSON.stringify(r)}`);
    if (i === 1 || !r.ok) shot(`${i}${r.ok ? '' : '-FAILED'}`);
  }
} catch (e) {
  failure = e.stack;
  shot('failed-run');
} finally {
  await stop?.();
  notes.closeAllConnections();
  notes.close();
  await server.close();
  fs.rmSync(EXT, { recursive: true, force: true });
}
const keysInPageAll = () => events.filter((e) => e.from === 'page' && e.type === 'key').map((e) => e.key).join('');
const leakedToPage = keysInPageAll();
if (leakedToPage) console.error(`KEYS REACHED PAGE in ${NAME}: ${JSON.stringify(leakedToPage)}`);
if (TYPE === 'esc') {
  fs.writeFileSync(path.join(OUT, `${NAME}.json`), JSON.stringify({ name: NAME, failure, keysInPage: leakedToPage, escResults }, null, 2));
  const bad = escResults.filter((r) => !r.ok);
  console.log(`SUMMARY ${NAME} ${escResults.map((r) => `${r.screen}=${r.closedPopup ? 'CLOSED' : r.stayed ? 'OK' : 'WRONG'}`).join(', ')}`);
  for (const r of bad) console.error(`ESC FAIL ${r.screen}: closedPopup=${r.closedPopup} stayed=${r.stayed}${r.note ? ` (${r.note})` : ''}`);
  if (failure) console.error(failure);
  process.exit(failure || leakedToPage || bad.length ? 1 : 0);
}
if (TYPE === 'size' || TYPE === 'shared') {
  fs.writeFileSync(path.join(OUT, `${NAME}.json`), JSON.stringify({ name: NAME, failure, keysInPage: leakedToPage, sizes }, null, 2));
  // 600 px, less the few that lie over the toolbar. At 200% Chrome stops at 570. A small window: down to its lower edge.
  // (On Linux, Chrome draws popups inside its window and cuts off the rest, also for a bare page. No CSS can see that.)
  const want = CASE === 'small' ? Math.min(590, HEIGHT - strip.top - 10) : CASE === 'zoom' ? 560 : 590;
  const bad = sizes.filter((m) => m.height < want || m.wrong.length);
  console.log(`SUMMARY ${NAME} ${sizes.map((m) => `${m.screen} ${m.height}`).join(', ')}`);
  for (const m of bad) console.error(`WRONG ${m.screen}: ${m.height} px, ${m.wrong.join('; ')}`);
  if (failure) console.error(failure);
  process.exit(failure || leakedToPage || bad.length ? 1 : 0);
}
const spread = (list) => { const s = list.filter((n) => n !== null).sort((a, b) => a - b); return s.length ? { min: s[0], median: s[Math.floor(s.length / 2)], max: s.at(-1) } : null; };
const maxPreFocusLost = Math.floor((OPENS * 2) / 20);
const preFocusLost = opens.filter((o) => o.preFocusLoss).length;
const summary = {
  landed: `${opens.filter((o) => o.ok).length}/${opens.length}`,
  preFocusLost: `${preFocusLost}/${opens.length}`,
  ...Object.fromEntries(['popupStart', 'fieldDrawn', 'shown', 'cursorReady', 'firstLetter', 'height'].map((k) => [k, spread(opens.map((o) => o[k] ?? null))])),
  cursorAfterShown: spread(opens.map((o) => (o.cursorReady == null ? null : o.cursorReady - o.shown))),
};
const version = execFileSync(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, ['--version'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
fs.writeFileSync(path.join(OUT, `${NAME}.json`), JSON.stringify({ name: NAME, version, summary, keysInPage: leakedToPage, dropped, failure, opens }, null, 2));
console.log(`SUMMARY ${NAME} (${version}) ${JSON.stringify({ summary, dropped: dropped.length })}`);
if (failure) console.error(failure);
process.exit(shownRunOk({ opens, maxPreFocusLost, leakedToPage, failure }) ? 0 : 1);
