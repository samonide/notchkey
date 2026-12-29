// Independent real-toolbar-popup QA for notchkey PR 37 (early typing).
// Uses real X11 mouse clicks + keyboard typing (xdotool) with NO debugger attached to the popup.
// Usage: node scripts/qa-pr37/run-pr37-qa.mjs --browser chrome|firefox --label chrome|firefox|firefox-esr --out dir
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from '../test-browsers.mjs';
import { connectInPopup, DIST_CHROME, DIST_FIREFOX, loadCryptoHelper, makeTestExtCopy, startMockServer, waitFor } from '../test-popup-2d2.mjs';

const opt = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1]; };
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const OUT = path.resolve(opt('out', `out/qa-pr37-${LABEL}`));
const SHOTS = path.join(OUT, `screenshots-${LABEL}`);
fs.mkdirSync(SHOTS, { recursive: true });

const WIDTH = 1100, HEIGHT = 800;
const EXT_ID = 'notchkey@notchkey.example';
const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
const V1_EMAIL = 'v1@example.test';
const V1_PASS = 'Copy2d2-V1-Password!';
const HOLD_MS = 400;

// ---------- note & target page server ----------
const events = [];
const orders = [];
const pageMode = { kind: 'green' }; // 'green' | 'login'

const notes = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method === 'GET' && req.url === '/hold') {
    const ms = nextHoldMs;
    nextHoldMs = 0;
    return res.end(JSON.stringify({ ms }));
  }
  if (req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    const urlPath = req.url.slice(1);
    try {
      const list = JSON.parse(body);
      events.push(...list);
    } catch {}
    const out = orders.filter((o) => o.to === urlPath && !o.sent).map((o) => { o.sent = true; return o; });
    return res.end(JSON.stringify(out));
  }
  res.setHeader('Content-Type', 'text/html');
  if (req.url === '/login') {
    res.end(`<!doctype html><title>QA Login Page</title>
<style>body{margin:0;background:#00c000;font-family:sans-serif;padding:40px}input{display:block;margin:10px 0;padding:8px;width:260px}</style>
<form id="f" onsubmit="return false">
  <input id="user" name="username" type="text" autocomplete="username" placeholder="Username">
  <input id="pass" name="password" type="password" autocomplete="current-password" placeholder="Password">
  <button type="submit">Log in</button>
</form>
<script>
for (const el of [document.getElementById('user'), document.getElementById('pass')]) {
  el.addEventListener('input', () => {
    fetch('/', { method: 'POST', body: JSON.stringify([{ from: 'page', type: 'fillInput', at: Date.now(), id: el.id, value: el.value }]) });
  });
}
</script>`);
    return;
  }
  res.end(`<!doctype html><title>page</title>
<style>body{margin:0}textarea{width:100vw;height:100vh;border:0;outline:0;background:#00c000;color:#00c000;caret-color:#00c000}</style>
<textarea id="t" autofocus spellcheck="false"></textarea>
<script>
const post = (ev) => fetch('/', { method: 'POST', body: JSON.stringify([{ from: 'page', at: Date.now(), ...ev }]) }).catch(() => {});
t.addEventListener('keydown', (e) => post({ type: 'pageKey', key: e.key }));
t.addEventListener('input', (e) => post({ type: 'pageInput', data: e.data, value: t.value }));
</script>`);
});
let nextHoldMs = 0;
await new Promise((r) => notes.listen(0, '127.0.0.1', r));
const NOTES_PORT = notes.address().port;
const NOTES = `http://127.0.0.1:${NOTES_PORT}/`;
const LOGIN_URL = `http://127.0.0.1:${NOTES_PORT}/login`;

// ---------- solid magenta icon helper ----------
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

function makeProbeScript() {
  return `(() => {
    const from = Math.random().toString(36).slice(2);
    const notesUrl = ${JSON.stringify(NOTES)};
    const out = [];
    const say = (type, extra) => out.push({ from, type, at: Date.now(), ...extra });
    const active = () => { const a = document.activeElement; return a?.id || a?.dataset?.act || a?.tagName || ''; };
    const api = globalThis.browser || globalThis.chrome;
    const cfg = { holdMs: 0, held: false, sent: [], consoleLogs: [] };

    // Read current holdMs from storage.local key _qa_hold_ms if set? No, we don't want to touch storage.
    // Instead, holdMs is baked into a tiny config endpoint on the local test server via sync XHR? No, fetch.
    // Wait: synchronous XHR blocks the main thread, so we patch sendMessage to await the config fetch first!
    window.addEventListener('error', (e) => say('winErr', { msg: e.message || String(e.error) }));
    window.addEventListener('unhandledrejection', (e) => say('rejErr', { msg: String(e.reason) }));
    if (api?.runtime?.sendMessage) {
      const origSend = api.runtime.sendMessage.bind(api.runtime);
      api.runtime.sendMessage = (msg, ...rest) => {
        cfg.sent.push(msg);
        say('sendCall', { type: msg?.type, restLen: rest.length });
        if (!cfg.held && msg?.type === 'getState' && rest.length === 0) {
          cfg.held = true;
          const configP = fetch(notesUrl + 'hold')
            .then((r) => r.json())
            .catch((e) => { say('holdErr', { msg: String(e) }); return { ms: 0 }; });
          return configP.then((c) => {
            const ms = Number(c?.ms ?? 0);
            cfg.holdMs = ms;
            say('holdResp', { ms });
            const real = Promise.resolve(origSend(msg));
            if (ms > 0) {
              say('holdStart', { ms });
              return Promise.all([real, new Promise((r) => setTimeout(r, ms))]).then(([res]) => {
                say('holdEnd', { ms });
                return res;
              });
            }
            say('noHold');
            return real;
          });
        }
        return origSend(msg, ...rest);
      };
    } else {
      say('noSendMessage');
    }

    for (const lvl of ['log', 'info', 'warn', 'error', 'debug']) {
      const orig = console[lvl]?.bind(console);
      if (!orig) continue;
      console[lvl] = (...args) => {
        try { cfg.consoleLogs.push({ lvl, text: args.map((a) => typeof a === 'string' ? a : JSON.stringify(a)).join(' ') }); } catch { cfg.consoleLogs.push({ lvl, text: String(args[0]) }); }
        return orig(...args);
      };
    }

    say('start');

    const ops = {
      active: () => active(),
      has: (sel) => Boolean(document.querySelector(sel)),
      val: (sel) => document.querySelector(sel)?.value ?? null,
      text: (sel) => document.querySelector(sel)?.textContent ?? '',
      click: (sel) => { const el = document.querySelector(sel); el?.click(); return Boolean(el); },
      clickText: ({ sel, text }) => { const el = [...document.querySelectorAll(sel)].find((e) => e.textContent?.includes(text)); el?.click(); return Boolean(el); },
      setVal: ({ sel, val }) => { const el = document.querySelector(sel); if (!el) return false; el.value = val; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; },
      sentMessages: () => cfg.sent.map((m) => ({ type: m?.type, raw: JSON.stringify(m) })),
      consoleLogs: () => cfg.consoleLogs.slice(),
      storageDump: async () => {
        const res = {};
        try { res.local = JSON.stringify(await api.storage.local.get(null)); } catch (e) { res.localErr = String(e); }
        try { res.session = api.storage.session ? JSON.stringify(await api.storage.session.get(null)) : null; } catch (e) { res.sessionErr = String(e); }
        return res;
      },
      fireKeys: (keys) => {
        const codes = { Backspace: 8, Tab: 9, Enter: 13, Escape: 27, ArrowLeft: 37, ArrowRight: 39, Home: 36, End: 35, Delete: 46, Process: 229 };
        for (const k of keys) {
          const spec = typeof k === 'string' ? { key: k } : k;
          const ev = new KeyboardEvent('keydown', {
            key: spec.key,
            code: spec.code ?? (spec.key.length === 1 ? 'Key' + spec.key.toUpperCase() : spec.key),
            ctrlKey: Boolean(spec.ctrlKey),
            metaKey: Boolean(spec.metaKey),
            altKey: Boolean(spec.altKey),
            isComposing: Boolean(spec.isComposing),
            keyCode: spec.keyCode ?? codes[spec.key] ?? spec.key.charCodeAt(0),
            bubbles: true,
            cancelable: true,
          });
          if (spec.altGraph) {
            Object.defineProperty(ev, 'getModifierState', {
              value: (mod) => mod === 'AltGraph',
            });
          }
          document.body.dispatchEvent(ev);
          if (spec.compositionStart) {
            document.body.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, cancelable: true, data: spec.key }));
          }
        }
        return true;
      },
    };

    (async function send() {
      const batch = out.splice(0);
      try {
        const res = await fetch(notesUrl + from, { method: 'POST', body: JSON.stringify(batch) });
        const list = await res.json();
        for (const o of list) {
          if (o.op && ops[o.op]) {
            const answer = await ops[o.op](o.arg);
            say('done', { id: o.id, answer });
          }
        }
      } catch {
        out.unshift(...batch);
      }
      setTimeout(send, 30);
    })();

    let last = '';
    const lastVals = {};
    setInterval(() => {
      const q = document.getElementById('q');
      const mp = document.getElementById('mp');
      const srv = document.getElementById('srv');
      const now = {
        active: active(),
        hasFocus: document.hasFocus(),
        hasQ: Boolean(q),
        hasMp: Boolean(mp),
        hasSrv: Boolean(srv),
        hasGen: Boolean(document.querySelector('[data-act=copyGen]')),
        listRows: document.querySelectorAll('#list .row').length,
      };
      const s = JSON.stringify(now);
      if (s !== last) { last = s; say('state', now); }
      for (const [id, el] of [['q', q], ['mp', mp], ['srv', srv]]) {
        if (el && el.value !== lastVals[id]) {
          lastVals[id] = el.value;
          say('fieldVal', { id, value: el.value });
        }
      }
    }, 10);

    addEventListener('keydown', (e) => {
      say('key', {
        key: e.key,
        ctrlKey: e.ctrlKey,
        metaKey: e.metaKey,
        altKey: e.altKey,
        altGraph: Boolean(e.getModifierState?.('AltGraph')),
        isComposing: e.isComposing,
        keyCode: e.keyCode,
        active: active(),
      });
    }, true);
    addEventListener('input', (e) => say('input', { id: e.target?.id || '', value: e.target?.value ?? '' }), true);
  })();`;
}

// (request handler defined above)

// ---------- X11 helpers ----------
const x = (...a) => execFileSync('xdotool', a.map(String));
const shot = (name) => { try { execFileSync('import', ['-window', 'root', path.join(SHOTS, `${name}.png`)]); } catch {} };
function pixels(w, h, left, top) {
  return execFileSync('import', ['-window', 'root', '-crop', `${w}x${h}+${left}+${top}`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
}
function findIcon() {
  const W = 1280, px = pixels(W, 200, 0, 0);
  let n = 0, sx = 0, sy = 0;
  for (let i = 0; i < px.length; i += 3) if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) { const k = i / 3; n++; sx += k % W; sy += Math.floor(k / W); }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}
let strip = null;
const isGreen = (px, i) => px[i] < 12 && px[i + 1] > 180 && px[i + 2] < 12;
function findPageTop([ix, iy]) {
  const px = pixels(1, 400, ix - 10, iy);
  for (let y = 0; y < 400; y++) if (isGreen(px, y * 3)) return { left: ix - 10, top: iy + y };
  shot('page-not-found');
  throw new Error('page not found below the icon');
}
function popupHeight() {
  const px = pixels(1, 620, strip.left, strip.top);
  let h = 0;
  while (h < 620 && !isGreen(px, h * 3)) h++;
  return h;
}
async function aimAtIcon() {
  x('mousemove', 60, 330, 'click', 1);
  await sleep(400);
  let icon;
  await waitFor(async () => { icon = findIcon(); await sleep(120); return icon && String(icon) === String(findIcon()); }, 'icon standing still', 15000);
  strip = findPageTop(icon);
  x('mousemove', ...icon);
  await sleep(100);
  return icon;
}

async function waitForValue(fn, label, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {}
    await sleep(30);
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

let orderId = 0;
async function ask(from, op, arg) {
  const id = ++orderId;
  orders.push({ to: from, id, op, arg });
  const r = await waitForValue(() => events.find((e) => e.from === from && e.type === 'done' && e.id === id), `op ${op}`, 8000);
  return r.answer;
}

// ---------- extension build copy ----------
const EXT = makeTestExtCopy(BROWSER === 'chrome' ? DIST_CHROME : DIST_FIREFOX);
for (const s of [16, 32, 48, 128]) fs.writeFileSync(path.join(EXT, `icons/icon-${s}.png`), solidPng(s, [255, 0, 255]));
fs.writeFileSync(path.join(EXT, 'qa-probe.js'), makeProbeScript());
const htmlPath = path.join(EXT, 'popup.html');
fs.writeFileSync(htmlPath, fs.readFileSync(htmlPath, 'utf8').replace('<script type="module"', '<script src="qa-probe.js"></script>\n  <script type="module"'));
if (BROWSER === 'firefox') {
  const mf = path.join(EXT, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  m.action.default_area = 'navbar';
  fs.writeFileSync(mf, JSON.stringify(m));
}

// ---------- browser start ----------
async function startBrowser(server, { signedIn = true, locked = false, url = NOTES } = {}) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa37-${LABEL}-`));
  let args;
  if (BROWSER === 'chrome') {
    args = ['--no-sandbox', '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--password-store=basic', '--remote-debugging-port=0', '--enable-unsafe-extension-debugging', `--user-data-dir=${profile}`, `--window-size=${WIDTH},${HEIGHT}`, '--window-position=0,0', 'about:blank'];
  } else {
    fs.writeFileSync(path.join(profile, 'user.js'), Object.entries({
      'remote.prefs.recommended': false,
      'extensions.webextensions.uuids': JSON.stringify({ [EXT_ID]: EXT_UUID }),
      'xpinstall.signatures.required': false,
      'browser.aboutwelcome.enabled': false,
      'browser.shell.checkDefaultBrowser': false,
      'termsofuse.bypassNotification': true,
      'datareporting.policy.dataSubmissionEnabled': false,
      'browser.startup.homepage_override.mstone': 'ignore',
      'trailhead.firstrun.didSeeAboutWelcome': true,
    }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
    args = ['--no-remote', '--profile', profile, '--width', String(WIDTH), '--height', String(HEIGHT), '--remote-debugging-port=0', 'about:blank'];
  }
  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } });
  const stop = async () => {
    proc.kill('SIGKILL');
    await sleep(500);
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  };
  let navPage = null;
  let extExec = null;
  try {
    let err = '', ws = '';
    proc.stderr.on('data', (d) => { err += d; ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? ''; });
    await waitFor(() => ws, 'browser start', 45000);
    if (BROWSER === 'chrome') {
      const cdp = new CDP(ws);
      await cdp.open();
      const { id } = await cdp.send('Extensions.loadUnpacked', { path: EXT });
      const { targetId: pageTarget } = await cdp.send('Target.createTarget', { url });
      const inTab = async (tabUrl, fn) => {
        const { targetId } = await cdp.send('Target.createTarget', { url: tabUrl });
        const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
        await sleep(800);
        const res = await fn(async (expression) => {
          const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
          if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
          return r.result.value;
        });
        await cdp.send('Target.closeTarget', { targetId });
        return res;
      };
      await inTab(`chrome://extensions/?id=${id}`, (js) => js(`chrome.developerPrivate.updateExtensionConfiguration({ extensionId: ${JSON.stringify(id)}, pinnedToToolbar: true })`));
      await sleep(400);
      extExec = (fn) => inTab(`chrome-extension://${id}/popup.html`, fn);
      navPage = async (nextUrl) => {
        const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: pageTarget, flatten: true });
        await cdp.send('Page.navigate', { url: nextUrl }, sessionId);
        await sleep(700);
      };
      if (signedIn) {
        await extExec(async (js) => {
          await connectInPopup({ evalJs: js }, server.url, V1_EMAIL, V1_PASS);
          if (locked) await js(`(async () => (await chrome.runtime.sendMessage({ type: 'lock' })).ok)()`);
        });
      }
      // Make sure the page tab is active
      await cdp.send('Target.activateTarget', { targetId: pageTarget });
    } else {
      const bidi = new BiDi(`${ws}/session`);
      await bidi.open();
      await bidi.send('session.new', { capabilities: {} });
      await bidi.send('webExtension.install', { extensionData: { type: 'path', path: EXT } });
      const page = (await bidi.send('browsingContext.getTree', {})).contexts[0].context;
      await bidi.send('browsingContext.navigate', { context: page, url, wait: 'complete' });
      const inTab = async (fn) => {
        const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
        await bidi.send('browsingContext.navigate', { context, url: `moz-extension://${EXT_UUID}/popup.html`, wait: 'complete' });
        const res = await fn(async (expression) => {
          const r = await bidi.send('script.evaluate', { expression, awaitPromise: true, target: { context } });
          if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
          return unwrapBiDiValue(r.result);
        });
        await bidi.send('browsingContext.close', { context });
        await bidi.send('browsingContext.activate', { context: page });
        return res;
      };
      x('search', '--onlyvisible', '--name', 'Mozilla Firefox', 'windowmove', 0, 0);
      await sleep(500);
      extExec = inTab;
      navPage = async (nextUrl) => {
        await bidi.send('browsingContext.navigate', { context: page, url: nextUrl, wait: 'complete' });
        await bidi.send('browsingContext.activate', { context: page });
        await sleep(500);
      };
      if (signedIn) {
        await inTab(async (js) => {
          await connectInPopup({ evalJs: js }, server.url, V1_EMAIL, V1_PASS);
          if (locked) await js(`(async () => (await browser.runtime.sendMessage({ type: 'lock' })).ok)()`);
        });
      }
    }
    await sleep(600);
    return { stop, extExec, navPage };
  } catch (e) {
    shot('failed-start');
    await stop();
    throw e;
  }
}

async function openPopup(holdMs = 0) {
  const icon = await aimAtIcon();
  nextHoldMs = holdMs;
  const t0 = Date.now();
  x('click', 1);
  // Wait for popup probe to report start
  const startEv = await waitForValue(() => events.find((e) => e.at >= t0 && e.type === 'start'), 'popup start', 8000);
  if (holdMs > 0) {
    try {
      await waitForValue(() => events.find((e) => e.from === startEv.from && e.type === 'holdStart'), 'holdStart', 4000);
    } catch (e) {
      const seen = events.filter((ev) => ev.at >= t0).map((ev) => ({ from: ev.from, type: ev.type, msg: ev.msg, ms: ev.ms, restLen: ev.restLen }));
      throw new Error(`${e.message}; seen=${JSON.stringify(seen.slice(0, 20))}`);
    }
  }
  return { from: startEv.from, t0, icon };
}

async function waitForField(from, field, timeoutMs = 6000) {
  const key = field === 'q' ? 'hasQ' : field === 'mp' ? 'hasMp' : field === 'srv' ? 'hasSrv' : 'hasGen';
  await waitFor(() => events.find((e) => e.from === from && e.type === 'state' && e.at >= 0 && e[key]), `field ${field}`, timeoutMs);
  await sleep(150);
}

const results = [];
function record(id, status, expected, actual, extra = {}) {
  const row = { id, status, expected, actual, ...extra };
  results.push(row);
  console.log(`[${status}] ${LABEL} | ${id} | expected=${expected} | actual=${actual}${extra.note ? ` | ${extra.note}` : ''}`);
}

await loadCryptoHelper();
const server = await startMockServer();
// Add a login matching our /login test page for Fill regression
const v1 = server.accounts.get(V1_EMAIL);
v1.ciphers.push({
  id: 'qa-pr37-fill-login',
  type: 1,
  reprompt: 0,
  name: await v1.enc('QA Fill Target'),
  login: {
    username: await v1.enc('akane@qa.example'),
    password: await v1.enc('FillTest-Pass-37!'),
    uris: [{ uri: await v1.enc(LOGIN_URL), match: 1 }],
  },
});

let b = null;
try {
  // === Point 4 (Setup first screen) & Point 6 (Setup cursor) ===
  b = await startBrowser(server, { signedIn: false });
  {
    const { from, t0 } = await openPopup(HOLD_MS);
    x('type', '--delay', '25', 'setupsecret');
    await waitForField(from, 'srv');
    const srvVal = await ask(from, 'val', '#srv');
    const active = await ask(from, 'active');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && (e.type === 'pageInput' || e.type === 'pageKey'));
    const ok = srvVal === '' && pageLeaks.length === 0;
    record('4-setup-drops', ok ? 'PASS' : 'FAIL', 'srv empty, no page leak', `srv=${JSON.stringify(srvVal)}, pageLeaks=${pageLeaks.length}`);
    record('6-cursor-setup', active === 'srv' ? 'PASS' : 'FAIL', 'active=srv', `active=${active}`);
    shot('setup-first-screen');
  }
  await b.stop(); b = null;

  // === Point 1, 2, 3, 4, 6 on HOME (unlocked) ===
  b = await startBrowser(server, { signedIn: true, locked: false });

  // 1a. Home with 400ms hold
  {
    const secret = 'atlas7';
    const { from, t0 } = await openPopup(HOLD_MS);
    x('type', '--delay', '25', secret);
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    const active = await ask(from, 'active');
    const holdEv = events.find((e) => e.from === from && e.type === 'holdEnd');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && (e.type === 'pageInput' || e.type === 'pageKey'));
    const sentMsgs = await ask(from, 'sentMessages');
    const storage = await ask(from, 'storageDump');
    const consoleLogs = await ask(from, 'consoleLogs');
    const leakMsgs = sentMsgs.filter((m) => m.raw?.includes(secret));
    const unexpectedLeakMsg = leakMsgs.some((m) => m.type !== 'queryCore');
    const leakStorage = JSON.stringify(storage).includes(secret);
    const leakConsole = JSON.stringify(consoleLogs).includes(secret);
    const ok = val === secret && Boolean(holdEv) && pageLeaks.length === 0 && !unexpectedLeakMsg && !leakStorage && !leakConsole;
    record('1-home-hold400', ok ? 'PASS' : 'FAIL', `q=${secret}, no unexpected leaks (queryCore allowed after render)`, `q=${JSON.stringify(val)}, holdEnd=${Boolean(holdEv)}, pageLeaks=${pageLeaks.length}, msgTypes=${JSON.stringify(leakMsgs.map((m) => m.type))}, leakStorage=${leakStorage}, leakConsole=${leakConsole}`);
    record('6-cursor-home', active === 'q' ? 'PASS' : 'FAIL', 'active=q', `active=${active}`);
    shot('home-hold400');
  }

  // 1b. Home WITHOUT hold (0ms)
  {
    const secret = 'nova42';
    const { from, t0 } = await openPopup(0);
    x('type', '--delay', '20', secret);
    await waitForField(from, 'q');
    await sleep(300);
    const val = await ask(from, 'val', '#q');
    const noHold = events.some((e) => e.from === from && e.type === 'noHold');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && (e.type === 'pageInput' || e.type === 'pageKey'));
    record('1-home-nohold', val === secret && noHold && pageLeaks.length === 0 ? 'PASS' : 'FAIL', `q=${secret}, noHold=true, no page leaks`, `q=${JSON.stringify(val)}, noHold=${noHold}, pageLeaks=${pageLeaks.length}`);
  }

  // 2a. Backspace takes one off (real X11 keys)
  {
    const { from } = await openPopup(HOLD_MS);
    x('type', '--delay', '20', 'abc');
    x('key', 'BackSpace');
    x('type', '--delay', '20', 'd');
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    record('2-backspace', val === 'abd' ? 'PASS' : 'FAIL', 'q=abd', `q=${JSON.stringify(val)}`);
  }

  // 2b. Real X11 drop cases: Alt+a, Ctrl+v, Ctrl+a, Ctrl+z, Left, Right, Home, End, Delete
  for (const [name, keyArgs] of [
    ['alt-char', ['key', 'alt+a']],
    ['paste-ctrl-v', ['key', 'ctrl+v']],
    ['select-all-ctrl-a', ['key', 'ctrl+a']],
    ['undo-ctrl-z', ['key', 'ctrl+z']],
    ['arrow-left', ['key', 'Left']],
    ['arrow-right', ['key', 'Right']],
    ['home-key', ['key', 'Home']],
    ['end-key', ['key', 'End']],
    ['delete-key', ['key', 'Delete']],
  ]) {
    const { from } = await openPopup(HOLD_MS);
    x('type', '--delay', '15', 'ab');
    x(...keyArgs);
    x('type', '--delay', '15', 'z');
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    record(`2-drop-${name}`, val === '' ? 'PASS' : 'FAIL', 'q="" (dropped)', `q=${JSON.stringify(val)}`);
  }

  // 2c. Dead key, IME, and AltGr (@, €) via KeyboardEvent dispatch during 400ms hold
  for (const [name, keys, want] of [
    ['dead-key', ['a', { key: 'Dead' }, 'e'], ''],
    ['ime-process', ['a', { key: 'Process' }, 'b'], ''],
    ['ime-composing', ['a', { key: 'x', isComposing: true }, 'b'], ''],
    ['ime-keycode229', ['a', { key: 'x', keyCode: 229 }, 'b'], ''],
    ['ime-compositionstart', ['a', { key: 'x', compositionStart: true }, 'b'], ''],
    ['altgr-at-euro', ['p', { key: '@', ctrlKey: true, altKey: true, altGraph: true }, { key: '€', ctrlKey: true, altKey: true, altGraph: true }, 'q'], 'p@€q'],
  ]) {
    const { from } = await openPopup(HOLD_MS);
    await ask(from, 'fireKeys', keys);
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    record(`2-${name}`, val === want ? 'PASS' : 'FAIL', `q=${JSON.stringify(want)}`, `q=${JSON.stringify(val)}`, { note: 'synthetic DOM event during real toolbar hold' });
  }

  // 3a. Enter typed early on home never opens item or fills anything
  {
    const { from, t0 } = await openPopup(HOLD_MS);
    x('type', '--delay', '20', 'atlas');
    x('key', 'Return');
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    const hasDetail = await ask(from, 'has', '#detail-scroll');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && e.type === 'fillInput');
    record('3-home-early-enter', val === 'atlas' && !hasDetail && pageLeaks.length === 0 ? 'PASS' : 'FAIL', 'stays on home, q=atlas, no detail/fill', `q=${JSON.stringify(val)}, hasDetail=${hasDetail}, fillLeaks=${pageLeaks.length}`);
  }

  // 4b. Click inside popup while held drops early typing
  {
    const { from, icon } = await openPopup(HOLD_MS);
    x('type', '--delay', '15', 'dropme');
    // Click near the top-left area inside the open popup (just below icon)
    x('mousemove', strip.left - 30, strip.top + 30, 'click', 1);
    await waitForField(from, 'q');
    const val = await ask(from, 'val', '#q');
    record('4-click-drops', val === '' ? 'PASS' : 'FAIL', 'q="" after click during hold', `q=${JSON.stringify(val)}`);
  }

  // 6. Search regression + Generator cursor + Fill regression
  {
    const { from } = await openPopup(0);
    await waitForField(from, 'q');
    await ask(from, 'setVal', { sel: '#q', val: 'QA Fill Target' });
    await sleep(250);
    const listText = await ask(from, 'text', '#list');
    const searchOk = listText.includes('QA Fill Target');
    record('6-search', searchOk ? 'PASS' : 'FAIL', 'list contains QA Fill Target', `found=${searchOk}`);

    // Generator (opened from home)
    await ask(from, 'click', '.foot [data-act=gen]');
    await sleep(300);
    const genOpen = await ask(from, 'has', '[data-act=copyGen]');
    const genActive = await ask(from, 'active');
    record('6-generator-cursor', genOpen ? 'PASS' : 'FAIL', 'generator opens cleanly', `open=${genOpen}, active=${genActive}`);
    shot('generator-screen');
  }

  // Fill regression on /login page
  await b.navPage(LOGIN_URL);
  {
    const t0 = Date.now();
    const { from } = await openPopup(0);
    await waitForField(from, 'q');
    await sleep(400);
    const fillClicked = await ask(from, 'click', '[data-act="fill"]');
    let warnedHttp = false;
    let filled = false;
    if (fillClicked) {
      await sleep(300);
      const bodyText = await ask(from, 'text', '#app');
      if (bodyText.includes('Fill anyway')) {
        warnedHttp = true;
        await ask(from, 'click', '[data-act="fill"]');
      }
      filled = await waitFor(() => {
        const u = events.find((e) => e.at >= t0 && e.from === 'page' && e.type === 'fillInput' && e.id === 'user');
        const p = events.find((e) => e.at >= t0 && e.from === 'page' && e.type === 'fillInput' && e.id === 'pass');
        return u?.value === 'akane@qa.example' && p?.value === 'FillTest-Pass-37!';
      }, 'fill inputs', 5000).then(() => true).catch(() => false);
    }
    record('6-fill', filled ? 'PASS' : 'FAIL', 'user+pass filled on /login (after HTTP confirm)', `clicked=${fillClicked}, warnedHttp=${warnedHttp}, filled=${filled}`);
    shot('fill-after');
  }

  await b.stop(); b = null;

  // === Point 1, 3, 5, 6 on LOCKED ===
  b = await startBrowser(server, { signedIn: true, locked: true });

  // 1c. Locked with 400ms hold + leak checks
  {
    const secret = 'pwDraft99';
    const { from, t0 } = await openPopup(HOLD_MS);
    x('type', '--delay', '25', secret);
    await waitForField(from, 'mp');
    const val = await ask(from, 'val', '#mp');
    const active = await ask(from, 'active');
    const holdEv = events.find((e) => e.from === from && e.type === 'holdEnd');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && (e.type === 'pageInput' || e.type === 'pageKey'));
    const sentMsgs = await ask(from, 'sentMessages');
    const storage = await ask(from, 'storageDump');
    const consoleLogs = await ask(from, 'consoleLogs');
    const leakMsg = sentMsgs.some((m) => m.raw?.includes(secret));
    const leakStorage = JSON.stringify(storage).includes(secret);
    const leakConsole = JSON.stringify(consoleLogs).includes(secret);
    const ok = val === secret && Boolean(holdEv) && pageLeaks.length === 0 && !leakMsg && !leakStorage && !leakConsole;
    record('1-locked-hold400', ok ? 'PASS' : 'FAIL', `mp=${secret}, no leaks`, `mpLen=${val?.length}, eq=${val === secret}, holdEnd=${Boolean(holdEv)}, pageLeaks=${pageLeaks.length}, leakMsg=${leakMsg}, leakStorage=${leakStorage}, leakConsole=${leakConsole}`);
    record('6-cursor-locked', active === 'mp' ? 'PASS' : 'FAIL', 'active=mp', `active=${active}`);
    shot('locked-hold400');
  }

  // 1d. Locked WITHOUT hold (0ms)
  {
    const secret = 'fastMp7';
    const { from, t0 } = await openPopup(0);
    x('type', '--delay', '20', secret);
    await waitForField(from, 'mp');
    await sleep(300);
    const val = await ask(from, 'val', '#mp');
    const pageLeaks = events.filter((e) => e.at >= t0 && e.from === 'page' && (e.type === 'pageInput' || e.type === 'pageKey'));
    record('1-locked-nohold', val === secret && pageLeaks.length === 0 ? 'PASS' : 'FAIL', `mp=${secret}, no page leaks`, `mpLen=${val?.length}, eq=${val === secret}, pageLeaks=${pageLeaks.length}`);
  }

  // 3b. Enter typed early on Locked with real master password must NOT unlock
  {
    const { from } = await openPopup(HOLD_MS);
    x('type', '--delay', '20', V1_PASS);
    x('key', 'Return');
    await waitForField(from, 'mp');
    await sleep(400);
    const stillLocked = await ask(from, 'has', '#mp');
    const unlocked = await ask(from, 'has', '#q');
    const val = await ask(from, 'val', '#mp');
    record('3-locked-early-enter', stillLocked && !unlocked && val === V1_PASS ? 'PASS' : 'FAIL', 'stays Locked, mp holds password', `stillLocked=${stillLocked}, unlocked=${unlocked}, eq=${val === V1_PASS}`);
  }

  // 5. Type master password early on Locked (400ms hold), then Enter ONCE #mp is drawn -> unlocks normally
  {
    const { from } = await openPopup(HOLD_MS);
    x('type', '--delay', '20', V1_PASS);
    await waitForField(from, 'mp');
    await sleep(150);
    x('key', 'Return');
    const unlocked = await waitFor(() => events.find((e) => e.from === from && e.type === 'state' && e.hasQ), 'unlocked #q', 8000).then(() => true).catch(() => false);
    record('5-locked-early-type-then-enter', unlocked ? 'PASS' : 'FAIL', 'unlocks to home #q', `unlocked=${unlocked}`);
    shot('unlocked-after-early-mp');
  }
} catch (e) {
  record('fatal', 'FAIL', 'no fatal error', e.stack || String(e));
  shot('fatal');
} finally {
  await b?.stop().catch(() => {});
  notes.closeAllConnections();
  notes.close();
  server.close();
}

const summary = {
  label: LABEL,
  browser: BROWSER,
  passed: results.filter((r) => r.status === 'PASS').length,
  failed: results.filter((r) => r.status === 'FAIL').length,
  results,
};
fs.writeFileSync(path.join(OUT, `qa-pr37-${LABEL}.json`), JSON.stringify(summary, null, 2));
console.log(`\nSUMMARY ${LABEL}: ${summary.passed} PASS, ${summary.failed} FAIL`);
process.exit(summary.failed > 0 ? 1 : 0);
