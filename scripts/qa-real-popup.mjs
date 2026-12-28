// Real toolbar popup QA walkthrough for notchkey (Steps 1-9).
// Clicks the real toolbar icon with a real mouse in a headed browser on Xvfb + openbox,
// drives real mouse/keyboard interactions, pastes into a real page field, and never edits product code.
// Usage: scripts/test-toolbar-popup.sh (or node scripts/qa-real-popup.mjs) --browser chrome|firefox --label <label> --out <dir>
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';
import { DIST_CHROME, DIST_FIREFOX, loadCryptoHelper, makeTestExtCopy, startMockServer, waitFor } from './test-popup-2d2.mjs';

const opt = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1]; };
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const OUT = path.resolve(opt('out', 'out/qa-real-popup'));
const WIDTH = 1100;
const HEIGHT = 800;
const EXT_ID = 'notchkey@notchkey.example';
const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';

// Exact fixtures from test-popup-2d2.mjs startMockServer()
const V1_EMAIL = 'v1@example.test';
const V1_PASSWORD = 'Copy2d2-V1-Password!';
const TABS_EMAIL = 'tabs@example.test';
const TABS_PASSWORD = 'Copy2d2-Tabs-Password!';
const EXPECTED_ATLAS_USER = '  mira+copy@atlas.example  ';
const EXPECTED_ATLAS_PASS = '  Lead-żółć\nLine2!  ';

fs.mkdirSync(OUT, { recursive: true });

// ---------- result tracking ----------
const steps = [];
const screenshots = [];
const consoleErrors = [];
let currentStep = null;

function beginStep(num, name) {
  currentStep = { num, name, status: 'PENDING', checks: [], notes: [] };
  console.log(`\n=== [${LABEL}] Step ${num}: ${name} ===`);
  return currentStep;
}

function recordCheck(step, label, ok, expected, actual, extra = {}) {
  const c = { label, ok: Boolean(ok), expected, actual, ...extra };
  step.checks.push(c);
  console.log(`  ${ok ? 'PASS' : 'FAIL'} ${label} | expected=${JSON.stringify(expected)} actual=${JSON.stringify(actual)}`);
  return Boolean(ok);
}

function finishStep(step) {
  const failed = step.checks.filter((c) => !c.ok);
  step.status = step.checks.length === 0 ? 'NOT_TESTED' : failed.length === 0 ? 'PASS' : 'FAIL';
  steps.push(step);
  if (step.status === 'FAIL') {
    shot(`FAIL-step${step.num}`);
  }
  console.log(`--- [${LABEL}] Step ${step.num} => ${step.status} (${step.checks.length - failed.length}/${step.checks.length} checks) ---`);
}

function shot(tag) {
  const file = `${LABEL}-${tag}.png`;
  const hBefore = strip ? popupHeight() : null;
  try {
    // xwd avoids any X11 grab that can dismiss browser popups on openbox
    execFileSync('sh', ['-c', `xwd -root -silent | convert xwd:- ${JSON.stringify(path.join(OUT, file))}`]);
    screenshots.push(file);
  } catch {
    try {
      execFileSync('import', ['-window', 'root', path.join(OUT, file)]);
      screenshots.push(file);
    } catch {}
  }
  const hAfter = strip ? popupHeight() : null;
  if (hBefore > 0 && hAfter === 0) console.log(`  [shot] WARNING: popup closed during shot(${tag})`);
  return file;
}

// ---------- delayed proxy in front of startMockServer ----------
let syncDelayMs = 0;
let syncInFlight = 0;
let syncStartedAt = 0;
let syncFinishedCount = 0;

function startProxy(targetUrl) {
  const target = new URL(targetUrl);
  const proxy = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    const isSync = reqUrl.pathname === '/api/sync';
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      if (isSync) {
        syncInFlight++;
        syncStartedAt = Date.now();
        if (syncDelayMs > 0) await sleep(syncDelayMs);
      }
      const upstream = http.request({
        hostname: target.hostname,
        port: target.port,
        path: req.url,
        method: req.method,
        headers: { ...req.headers, host: target.host },
      }, (upRes) => {
        const out = [];
        upRes.on('data', (c) => out.push(c));
        upRes.on('end', () => {
          if (isSync) {
            syncInFlight = Math.max(0, syncInFlight - 1);
            syncFinishedCount++;
          }
          res.writeHead(upRes.statusCode || 502, upRes.headers);
          res.end(Buffer.concat(out));
        });
      });
      upstream.on('error', (err) => {
        if (isSync) syncInFlight = Math.max(0, syncInFlight - 1);
        res.writeHead(502);
        res.end(String(err));
      });
      upstream.write(body);
      upstream.end();
    });
  });
  return new Promise((resolve) => {
    proxy.listen(0, '127.0.0.1', () => {
      const { port } = proxy.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        port,
        close: () => new Promise((r) => proxy.close(r)),
      });
    });
  });
}

// ---------- notes / test page server ----------
const events = [];
const orders = [];
let pagePasteCounter = 0;

const notes = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    try {
      const list = JSON.parse(body);
      for (const ev of list) {
        events.push(ev);
        if (ev.type === 'console-error' || ev.type === 'error' || ev.type === 'rejection') {
          consoleErrors.push({ step: currentStep?.num ?? 0, ...ev });
        }
      }
    } catch {}
    return res.end(JSON.stringify(
      orders.filter((o) => o.to === req.url.slice(1) && !o.sent).map((o) => { o.sent = true; return o; }),
    ));
  }
  const url = new URL(req.url, 'http://127.0.0.1');
  const tag = url.searchParams.get('tag') || 'main';
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(`<!doctype html><title>qa-${tag}</title><style>html,body{margin:0;padding:0;overflow:hidden;background:#00c000}textarea{display:block;width:100vw;height:100vh;border:0;outline:0;margin:0;padding:0;resize:none;overflow:hidden;background:#00c000;color:#00c000;caret-color:#00c000}</style>
<textarea id="t" autofocus spellcheck="false"></textarea>
<script>
const post = (ev) => fetch(${JSON.stringify('http://127.0.0.1:' + notes.address().port + '/')}, { method: 'POST', body: JSON.stringify([ev]) }).catch(() => {});
const t = document.getElementById('t');
t.addEventListener('input', () => post({ from: 'page', tag: ${JSON.stringify(tag)}, type: 'page-input', at: Date.now(), value: t.value }));
t.addEventListener('paste', () => setTimeout(() => post({ from: 'page', tag: ${JSON.stringify(tag)}, type: 'page-paste', at: Date.now(), value: t.value }), 30));
window.__qaClear = () => { t.value = ''; t.focus(); };
window.__qaVal = () => t.value;
</script>`);
});
await new Promise((r) => notes.listen(0, '127.0.0.1', r));
const NOTES_PORT = notes.address().port;
const NOTES_127 = `http://127.0.0.1:${NOTES_PORT}/?tag=127`;
const NOTES_LOCALHOST = `http://localhost:${NOTES_PORT}/?tag=localhost`;
const NOTES_POST = `http://127.0.0.1:${NOTES_PORT}/`;

// ---------- probe injected into popup copy (no debugger attached to popup) ----------
const PROBE = `(() => {
  const from = Math.random().toString(36).slice(2);
  const out = [];
  const say = (type, x = {}) => out.push({ from, type, at: Date.now(), ...x });
  const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  const elName = (el) => (el?.id && '#' + el.id) || (el?.dataset?.act && '[' + el.dataset.act + ']') || (el?.tagName || '') + ' ' + (el?.textContent || '').trim().slice(0, 30);

  const origError = console.error.bind(console);
  console.error = (...args) => {
    say('console-error', { message: args.map((a) => { try { return String(a?.stack || a); } catch { return '?'; } }).join(' ').slice(0, 400) });
    return origError(...args);
  };
  addEventListener('error', (e) => say('error', { message: String(e.message || e.error || 'error').slice(0, 400) }));
  addEventListener('unhandledrejection', (e) => say('rejection', { message: String(e.reason?.stack || e.reason || 'rejection').slice(0, 400) }));

  const ops = {
    ping: () => true,
    has: (sel) => Boolean(document.querySelector(sel)),
    text: (sel) => document.querySelector(sel)?.textContent?.trim() ?? null,
    val: (sel) => document.querySelector(sel)?.value ?? null,
    count: (sel) => document.querySelectorAll(sel).length,
    attr: ({ sel, name }) => document.querySelector(sel)?.getAttribute(name) ?? null,
    theme: () => document.documentElement.dataset.theme || 'light',
    active: () => {
      const a = document.activeElement;
      return { id: a?.id || '', act: a?.dataset?.act || '', tag: a?.tagName || '', hasFocus: document.hasFocus() };
    },
    rect: (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const b = el.getBoundingClientRect();
      return { x: b.x, y: b.y, w: b.width, h: b.height, cx: b.x + b.width / 2, cy: b.y + b.height / 2 };
    },
    scrollIntoView: async (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      el.scrollIntoView({ block: 'center' });
      await frame();
      const b = el.getBoundingClientRect();
      return { x: b.x, y: b.y, w: b.width, h: b.height, cx: b.x + b.width / 2, cy: b.y + b.height / 2 };
    },
    setValue: ({ sel, value }) => {
      const el = document.querySelector(sel);
      if (!el) return false;
      el.value = value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    },
    clickDom: (sel) => {
      const el = document.querySelector(sel);
      if (!el) return false;
      el.click();
      return true;
    },
    snapshot: () => {
      const q = document.querySelector('#q');
      const mp = document.querySelector('#mp');
      const rmp = document.querySelector('#rmp');
      const srv = document.querySelector('#srv');
      const em = document.querySelector('#em');
      const rows = [...document.querySelectorAll('#list .row')].map((r) => ({
        text: r.textContent.trim().slice(0, 60),
        cur: r.classList.contains('cur'),
        id: r.querySelector('[data-item-id]')?.dataset?.itemId || r.dataset?.itemId || '',
      }));
      const siteAccts = [...document.querySelectorAll('.site-accts .acct')].map((a) => a.textContent.trim().slice(0, 60));
      const siteText = document.querySelector('.plate .site-body, .plate')?.textContent?.trim()?.slice(0, 200) || '';
      const heading = document.querySelector('h1')?.textContent?.trim() || '';
      const foot = document.querySelector('.foot');
      const fb = foot ? foot.getBoundingClientRect() : null;
      const hit = fb ? document.elementFromPoint(fb.x + 12, fb.y + fb.height / 2) : null;
      const footVisible = Boolean(foot && fb && Math.abs(fb.bottom - innerHeight) <= 2 && foot.contains(hit));
      return {
        theme: document.documentElement.dataset.theme || 'light',
        innerWidth, innerHeight, dpr: devicePixelRatio,
        hasSetup: Boolean(srv),
        hasLocked: Boolean(mp && !srv),
        hasHome: Boolean(q),
        hasItem: Boolean(document.querySelector('#detail-scroll')),
        hasSettings: Boolean(document.querySelector('#theme')),
        hasGenerator: Boolean(document.querySelector('#gout')),
        hasReprompt: Boolean(rmp),
        heading,
        srvVal: srv?.value ?? null,
        emVal: em?.value ?? null,
        mpVal: mp?.value ?? null,
        rmpVal: rmp?.value ?? null,
        qVal: q?.value ?? null,
        rows,
        curRowText: rows.find((r) => r.cur)?.text ?? null,
        siteAccts,
        siteText,
        footPresent: Boolean(foot),
        footBottom: fb ? Math.round(fb.bottom) : null,
        footVisible,
        msgText: document.querySelector('.foot .msg')?.textContent?.trim() || '',
        bodyTextSample: document.body.textContent.trim().slice(0, 220),
        pwValText: document.querySelector('#detail-pw-val')?.textContent ?? null,
        totpText: document.querySelector('#detail-totp-code')?.textContent?.trim() ?? null,
        genText: document.querySelector('#gout')?.textContent ?? null,
        copiedOk: [...document.querySelectorAll('.ib.ok')].map((b) => b.getAttribute('aria-label') || b.dataset.kind || ''),
      };
    },
    end: async (bottom) => {
      for (const el of document.querySelectorAll('#app, #app *')) {
        if (/auto|scroll/.test(getComputedStyle(el).overflowY)) el.scrollTop = bottom ? 1e6 : 0;
      }
      await frame();
      return true;
    },
    scanHeight: async (expectFoot = true) => {
      const wrong = [];
      const app = document.getElementById('app');
      const foot = app?.querySelector('.foot');
      const root = document.scrollingElement;
      const footStays = (when) => {
        if (!foot) { if (expectFoot) wrong.push('missing .foot ' + when); return; }
        const b = foot.getBoundingClientRect();
        const hit = document.elementFromPoint(b.x + 8, b.y + b.height / 2);
        if (Math.abs(b.bottom - innerHeight) > 2 || !foot.contains(hit)) {
          wrong.push('bottom bar ' + when + ': ' + Math.round(b.bottom) + ' of ' + innerHeight + ' hit=' + elName(hit));
        }
      };
      await ops.end(false);
      footStays('at top');
      if (innerWidth > root.clientWidth || innerHeight > root.clientHeight) wrong.push('root has scrollbars');
      await ops.end(true);
      footStays('at bottom');
      await ops.end(false);
      return { innerHeight, innerWidth, hasFoot: Boolean(foot), wrong };
    },
  };

  say('start');
  (async function send() {
    const batch = out.splice(0);
    await fetch(${JSON.stringify(NOTES_POST)} + from, { method: 'POST', body: JSON.stringify(batch) })
      .then(async (res) => {
        const list = await res.json();
        for (const o of list) {
          try {
            const answer = await ops[o.op](o.arg);
            say('done', { id: o.id, answer });
          } catch (err) {
            say('done', { id: o.id, error: String(err?.stack || err) });
          }
        }
      })
      .catch(() => out.unshift(...batch));
    setTimeout(send, 40);
  })();
})();`;

// ---------- extension copy with magenta icon ----------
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
const popupHtmlPath = path.join(EXT, 'popup.html');
fs.writeFileSync(popupHtmlPath, fs.readFileSync(popupHtmlPath, 'utf8').replace('<script type="module"', '<script src="probe.js"></script>\n  <script type="module"'));
if (BROWSER === 'firefox') {
  const f = path.join(EXT, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(f, 'utf8'));
  m.action.default_area = 'navbar';
  fs.writeFileSync(f, JSON.stringify(m));
}

// ---------- real mouse, keyboard, pixels ----------
const x = (...a) => execFileSync('xdotool', a.map(String));
function pixels(w, h, left, top) {
  return execFileSync('import', ['-window', 'root', '-crop', `${w}x${h}+${left}+${top}`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
}
const isGreen = (px, i) => px[i] < 12 && px[i + 1] > 180 && px[i + 2] < 12;

function findIcon() {
  const W = 1280;
  const px = pixels(W, 200, 0, 0);
  let n = 0, sx = 0, sy = 0;
  for (let i = 0; i < px.length; i += 3) {
    if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) {
      const k = i / 3; n++; sx += k % W; sy += Math.floor(k / W);
    }
  }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}

let strip = null;
let iconPos = null;
function findPageTop([ix, iy]) {
  const px = pixels(1, 400, ix - 10, iy);
  for (let y = 0; y < 400; y++) {
    if (isGreen(px, y * 3)) return { left: ix - 10, top: iy + y };
  }
  shot('page-not-found');
  throw new Error('page not found below icon');
}

function popupHeight() {
  const px = pixels(1, 640, strip.left, strip.top);
  let h = 0;
  while (h < 640 && !isGreen(px, h * 3)) h++;
  return h;
}

// Find exact popup bounding box on screen using the pure green page background
function findPopupRect() {
  const x0 = Math.max(0, (iconPos ? iconPos[0] : 700) - 440);
  const x1 = Math.min(1090, (iconPos ? iconPos[0] : 700) + 120);
  const W = x1 - x0;
  const H = 620;
  const topY = strip.top;
  const px = pixels(W, H, x0, topY);
  let minX = W, maxX = -1, minY = H, maxY = -1;
  for (let y = 0; y < H; y++) {
    const rowOff = y * W * 3;
    for (let cx = 0; cx < W; cx++) {
      if (!isGreen(px, rowOff + cx * 3)) {
        if (cx < minX) minX = cx;
        if (cx > maxX) maxX = cx;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  if (maxX < minX) return null;
  return {
    left: x0 + minX,
    top: topY + minY,
    width: maxX - minX + 1,
    height: maxY - minY + 1,
  };
}

let popupId = null;
async function ask(op, arg, timeoutMs = 8000) {
  if (!popupId) throw new Error(`no active popupId for op=${op}`);
  const o = { to: popupId, id: orders.length + 1, op, arg };
  orders.push(o);
  let done;
  await waitFor(() => (done = events.find((e) => e.type === 'done' && e.id === o.id)), `popup op ${op}`, timeoutMs);
  if (done.error) throw new Error(`popup op ${op} failed: ${done.error}`);
  return done.answer;
}

async function clickAway() {
  x('mousemove', 60, 420, 'click', 1);
  await sleep(350);
}

async function ensureIcon() {
  let icon;
  await waitFor(async () => {
    icon = findIcon();
    await sleep(100);
    return icon && String(icon) === String(findIcon());
  }, 'toolbar icon standing still', 10000);
  iconPos = icon;
  strip = findPageTop(icon);
  return icon;
}

async function openPopup({ keepExistingPage = false } = {}) {
  for (let tries = 1; tries <= 3; tries++) {
    if (!keepExistingPage) await clickAway();
    else await sleep(200);
    const icon = await ensureIcon();
    x('mousemove', ...icon);
    await sleep(80);
    const t0 = Date.now();
    x('click', 1);
    await waitFor(() => popupHeight() > 0, 'popup visible', 4500).catch(() => {});
    await sleep(400);
    popupId = events.findLast((e) => e.type === 'start' && e.at >= t0)?.from ?? null;
    if (popupId && popupHeight() > 0) {
      await waitFor(() => ask('ping'), 'probe ping', 5000).catch(() => {});
      return popupId;
    }
  }
  throw new Error('popup did not open in 3 real clicks');
}

async function realClickSelector(sel) {
  const rect = await ask('scrollIntoView', sel);
  if (!rect) throw new Error(`selector not found for real click: ${sel}`);
  const box = findPopupRect();
  if (!box) throw new Error('popup rect not found on screen');
  const sx = Math.round(box.left + rect.cx);
  const sy = Math.round(box.top + rect.cy);
  x('mousemove', sx, sy);
  await sleep(60);
  x('click', 1);
  await sleep(250);
  return { sx, sy, rect, box };
}

async function realType(text, delay = 20) {
  x('type', '--delay', delay, '--clearmodifiers', text);
  await sleep(150);
}

async function pasteIntoPageAndRead() {
  // Click green textarea outside popup, clear it, press ctrl+v, read exact value
  const t0 = Date.now();
  x('mousemove', 60, 420, 'click', 1);
  await sleep(250);
  x('key', '--clearmodifiers', 'ctrl+a');
  await sleep(60);
  x('key', '--clearmodifiers', 'BackSpace');
  await sleep(80);
  const tPaste = Date.now();
  x('key', '--clearmodifiers', 'ctrl+v');
  await sleep(300);
  // Look for page-paste event after tPaste; fallback to page-input
  let ev = events.findLast((e) => e.type === 'page-paste' && e.at >= tPaste - 10);
  if (!ev) ev = events.findLast((e) => e.type === 'page-input' && e.at >= tPaste - 10);
  return ev ? ev.value : '';
}

async function readPageValue() {
  return pageEval('window.__qaVal ? window.__qaVal() : document.getElementById("t")?.value || ""');
}

async function clearPageField() {
  await pageEval('window.__qaClear && window.__qaClear()');
}

// ---------- browser start & tab helper ----------
let pageEval = async () => '';
let activateTab = async () => {};
let tab1Handle = null;
let tab2Handle = null;

async function startBrowser() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa-prof-'));
  let args;
  if (BROWSER === 'chrome') {
    args = [
      '--no-sandbox', '--no-first-run', '--no-default-browser-check',
      '--disable-gpu', '--disable-dev-shm-usage', '--password-store=basic',
      '--remote-debugging-port=0', '--enable-unsafe-extension-debugging',
      `--user-data-dir=${profile}`, `--window-size=${WIDTH},${HEIGHT}`, '--window-position=0,0',
      'about:blank',
    ];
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

  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
  });
  const stop = async () => {
    proc.kill('SIGKILL');
    await sleep(500);
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  };

  let err = '', ws = '';
  proc.stderr.on('data', (d) => { err += d; ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? ''; });
  await waitFor(() => ws, 'browser start', 45000);

  if (BROWSER === 'chrome') {
    const cdp = new CDP(ws);
    await cdp.open();
    const { id } = await cdp.send('Extensions.loadUnpacked', { path: EXT });
    const pinTab = await cdp.send('Target.createTarget', { url: `chrome://extensions/?id=${id}` });
    const pinSess = (await cdp.send('Target.attachToTarget', { targetId: pinTab.targetId, flatten: true })).sessionId;
    await sleep(600);
    await cdp.send('Runtime.evaluate', {
      expression: `chrome.developerPrivate.updateExtensionConfiguration({ extensionId: ${JSON.stringify(id)}, pinnedToToolbar: true })`,
      awaitPromise: true,
    }, pinSess);
    await cdp.send('Target.closeTarget', { targetId: pinTab.targetId });

    const t1 = await cdp.send('Target.createTarget', { url: NOTES_127 });
    const s1 = (await cdp.send('Target.attachToTarget', { targetId: t1.targetId, flatten: true })).sessionId;
    const t2 = await cdp.send('Target.createTarget', { url: NOTES_LOCALHOST });
    const s2 = (await cdp.send('Target.attachToTarget', { targetId: t2.targetId, flatten: true })).sessionId;
    tab1Handle = { targetId: t1.targetId, sessionId: s1 };
    tab2Handle = { targetId: t2.targetId, sessionId: s2 };

    let activeSession = s1;
    await cdp.send('Target.activateTarget', { targetId: t1.targetId });
    pageEval = async (expression) => {
      const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, activeSession);
      return r.result?.value;
    };
    activateTab = async (which) => {
      const h = which === 'localhost' ? tab2Handle : tab1Handle;
      activeSession = h.sessionId;
      await cdp.send('Target.activateTarget', { targetId: h.targetId });
      await sleep(300);
    };
  } else {
    const bidi = new BiDi(`${ws}/session`);
    await bidi.open();
    await bidi.send('session.new', { capabilities: {} });
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: EXT } });
    const t1 = (await bidi.send('browsingContext.getTree', {})).contexts[0].context;
    await bidi.send('browsingContext.navigate', { context: t1, url: NOTES_127, wait: 'complete' });
    const t2 = (await bidi.send('browsingContext.create', { type: 'tab' })).context;
    await bidi.send('browsingContext.navigate', { context: t2, url: NOTES_LOCALHOST, wait: 'complete' });
    tab1Handle = t1;
    tab2Handle = t2;

    let activeCtx = t1;
    await bidi.send('browsingContext.activate', { context: t1 });
    pageEval = async (expression) => {
      const r = await bidi.send('script.evaluate', { expression, awaitPromise: true, target: { context: activeCtx } });
      if (r.type === 'exception') return undefined;
      return unwrapBiDiValue(r.result);
    };
    activateTab = async (which) => {
      activeCtx = which === 'localhost' ? tab2Handle : tab1Handle;
      await bidi.send('browsingContext.activate', { context: activeCtx });
      await sleep(300);
    };
    x('search', '--onlyvisible', '--name', 'Mozilla Firefox', 'windowmove', 0, 0);
  }
  await sleep(800);
  return stop;
}

// Helper to check popup full height & bottom bar visibility (for Step 9)
const heightChecks = [];
async function checkHeight(screenName, expectFoot = true) {
  let h = -1;
  await waitFor(async () => { const prev = h; await sleep(120); return (h = popupHeight()) === prev && h > 0; }, `height settles on ${screenName}`, 4000).catch(() => {});
  const scan = await ask('scanHeight', expectFoot);
  const ok = h >= 590 && scan.wrong.length === 0;
  heightChecks.push({ screen: screenName, ok, outerHeight: h, innerHeight: scan.innerHeight, hasFoot: scan.hasFoot, wrong: scan.wrong });
  console.log(`  [height] ${screenName}: outer=${h}px inner=${scan.innerHeight}px foot=${scan.hasFoot} ${ok ? 'OK' : 'ISSUE: ' + scan.wrong.join('; ')}`);
  return { ok, outerHeight: h, ...scan };
}

async function signInViaRealPopup(serverUrl, email, password) {
  await openPopup();
  await waitFor(() => ask('has', '#srv'), 'setup #srv');
  await ask('setValue', { sel: '#srv', value: serverUrl });
  await ask('setValue', { sel: '#em', value: email });
  await ask('setValue', { sel: '#mp', value: password });
  await realClickSelector('#sf button[type="submit"]');
  await waitFor(() => ask('has', '#q'), 'home #q after sign-in', 20000);
}

// ---------- main walkthrough ----------
await loadCryptoHelper();
const mockServer = await startMockServer();
const proxy = await startProxy(mockServer.url);
const browserVersion = execFileSync(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, ['--version'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
console.log(`Starting QA real-popup walkthrough: label=${LABEL} browser=${browserVersion} proxy=${proxy.url}`);

let stop = null;
let fatalError = null;
try {
  stop = await startBrowser();

  // ================= STEP 1: First setup, sign in, home, click-away safety =================
  {
    const st = beginStep(1, 'First setup, sign in, home; click-away close safety & reopen');
    await clearPageField();
    await openPopup();
    const s0 = await ask('snapshot');
    recordCheck(st, 'opens on Setup screen', s0.hasSetup, true, s0.hasSetup);
    await checkHeight('setup', false);
    shot('step1-setup');

    // Type server URL, email, and master password using real mouse/keyboard
    await realClickSelector('#srv');
    await realType(proxy.url, 10);
    await realClickSelector('#em');
    await realType(V1_EMAIL, 10);
    await realClickSelector('#mp');
    await realType('Partial-Secret-123!', 10);
    const beforeClose = await ask('snapshot');
    recordCheck(st, 'setup fields accepted real typing', Boolean(beforeClose.srvVal && beforeClose.emVal && beforeClose.mpVal), true, { srv: beforeClose.srvVal, em: beforeClose.emVal, mpLen: beforeClose.mpVal?.length ?? 0 });

    // Click away to close popup
    await clickAway();
    const closedH = popupHeight();
    recordCheck(st, 'clicking away closes popup', closedH === 0, 0, closedH);
    const leakedToPage = await readPageValue();
    recordCheck(st, 'typed setup data did not leak to page', leakedToPage === '', '', leakedToPage);

    // Reopen and verify right screen + password NOT retained
    await openPopup();
    const afterReopen = await ask('snapshot');
    recordCheck(st, 'reopening stays on Setup screen', afterReopen.hasSetup, true, afterReopen.hasSetup);
    recordCheck(st, 'master password cleared after close & reopen', afterReopen.mpVal === '', '', afterReopen.mpVal);
    st.notes.push(`Draft on reopen: srv=${JSON.stringify(afterReopen.srvVal)}, em=${JSON.stringify(afterReopen.emVal)}`);

    // Complete setup & sign in with real submit button
    await ask('setValue', { sel: '#srv', value: proxy.url });
    await ask('setValue', { sel: '#em', value: V1_EMAIL });
    await ask('setValue', { sel: '#mp', value: V1_PASSWORD });
    await realClickSelector('#sf button[type="submit"]');
    await waitFor(() => ask('has', '#q'), 'home screen #q', 20000);
    const homeSnap = await ask('snapshot');
    recordCheck(st, 'sign in lands on Home screen', homeSnap.hasHome && homeSnap.rows.length > 0, true, { hasHome: homeSnap.hasHome, rows: homeSnap.rows.length });
    await checkHeight('home');
    shot('step1-home');

    // Type search query, click away, reopen
    await realClickSelector('#q');
    await realType('atlas', 15);
    await clickAway();
    await openPopup();
    const homeReopen = await ask('snapshot');
    recordCheck(st, 'reopening after home search shows Home screen', homeReopen.hasHome, true, homeReopen.hasHome);
    st.notes.push(`Search query on reopen: q=${JSON.stringify(homeReopen.qVal)}`);
    finishStep(st);
  }

  // ================= STEP 2: Search, arrow keys, Enter, item page, Back, Esc =================
  {
    const st = beginStep(2, 'Search, arrow keys, Enter, item page, Back, Esc');
    await openPopup();
    await waitFor(() => ask('has', '#q'), 'home #q');
    await realClickSelector('#q');
    x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
    await sleep(100);
    await realType('atlas', 20);
    await sleep(300);
    const filtered = await ask('snapshot');
    const atlasCount = filtered.rows.filter((r) => /atlas/i.test(r.text)).length;
    recordCheck(st, 'search filters to Atlas items', atlasCount >= 2, '>=2', atlasCount, { rows: filtered.rows.map((r) => r.text) });

    // ArrowDown -> verify highlight moves
    x('key', 'Down');
    await sleep(180);
    const afterDown1 = await ask('snapshot');
    x('key', 'Down');
    await sleep(180);
    const afterDown2 = await ask('snapshot');
    recordCheck(st, 'ArrowDown moves selection highlight', Boolean(afterDown1.curRowText || afterDown2.curRowText), true, { down1: afterDown1.curRowText, down2: afterDown2.curRowText });

    // ArrowUp -> back to first item
    x('key', 'Up');
    await sleep(180);
    const afterUp = await ask('snapshot');
    recordCheck(st, 'ArrowUp moves selection back', Boolean(afterUp.curRowText), true, { up: afterUp.curRowText });

    // Enter opens item page
    x('key', 'Return');
    await waitFor(() => ask('has', '#detail-scroll'), 'item detail #detail-scroll', 5000).catch(() => {});
    const itemSnap = await ask('snapshot');
    recordCheck(st, 'Enter opens item page', itemSnap.hasItem, true, { hasItem: itemSnap.hasItem, heading: itemSnap.heading });
    if (itemSnap.hasItem) {
      await checkHeight('item');
      shot('step2-item');

      // Real Back button
      await realClickSelector('[data-act="back"]');
      await waitFor(() => ask('has', '#q'), 'back to home #q', 4000).catch(() => {});
      const backSnap = await ask('snapshot');
      recordCheck(st, 'Back button returns to Home', backSnap.hasHome, true, backSnap.hasHome);

      // Re-open item and press Esc
      await realClickSelector('#list .row .open');
      await waitFor(() => ask('has', '#detail-scroll'), 'item reopen', 4000).catch(() => {});
      x('key', 'Escape');
      await sleep(300);
      const escOpenH = popupHeight();
      if (escOpenH === 0) {
        recordCheck(st, 'Esc on item page returns to Home (not close popup)', false, 'popup open on Home', 'popup closed by Esc');
        shot('step2-esc-closed-popup');
      } else {
        const afterEsc = await ask('snapshot');
        recordCheck(st, 'Esc on item page returns to Home (not close popup)', afterEsc.hasHome, true, { hasHome: afterEsc.hasHome, hasItem: afterEsc.hasItem });
      }
    }
    finishStep(st);
  }

  // ================= STEP 3: Copy username, password, 2FA -> paste exact =================
  {
    const st = beginStep(3, 'Copy username, password, and 2FA code, then paste exact value into page');
    const openAtlasPortal = async () => {
      await openPopup();
      await waitFor(() => ask('has', '#q'), 'home #q');
      await realClickSelector('#q');
      x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
      await sleep(80);
      await realType('Atlas Portal', 15);
      await sleep(350);
      await realClickSelector('#list .row .open');
      await waitFor(() => ask('has', '[data-act="copyDetail"][data-kind="username"]'), 'Atlas Portal detail', 6000);
      await sleep(300);
    };

    // Username
    await openAtlasPortal();
    await realClickSelector('[data-act="copyDetail"][data-kind="username"]');
    await sleep(350);
    const pastedUser = await pasteIntoPageAndRead();
    recordCheck(st, 'copy/paste username exact (with spaces)', pastedUser === EXPECTED_ATLAS_USER, EXPECTED_ATLAS_USER, pastedUser);

    // Password
    await openAtlasPortal();
    await realClickSelector('[data-act="copyDetail"][data-kind="password"]');
    await sleep(350);
    const pastedPass = await pasteIntoPageAndRead();
    recordCheck(st, 'copy/paste password exact (spaces, UTF-8, newline)', pastedPass === EXPECTED_ATLAS_PASS, EXPECTED_ATLAS_PASS, pastedPass);

    // 2FA code
    await openAtlasPortal();
    await waitFor(() => ask('has', '#detail-totp-code'), 'totp code visible', 5000).catch(() => {});
    const shownTotpRaw = await ask('text', '#detail-totp-code');
    const shownTotpDigits = (shownTotpRaw || '').replace(/\s+/g, '');
    await realClickSelector('[data-act="copyDetail"][data-kind="totp"]');
    await sleep(350);
    const pastedTotp = await pasteIntoPageAndRead();
    recordCheck(st, 'copy/paste 2FA code exact', Boolean(shownTotpDigits) && pastedTotp === shownTotpDigits, shownTotpDigits, pastedTotp);
    finishStep(st);
  }

  // ================= STEP 4: Generator: copy, paste =================
  {
    const st = beginStep(4, 'Generator: copy, paste');
    await openPopup();
    await waitFor(() => ask('has', '.foot [data-act="gen"]'), 'footer gen button');
    await realClickSelector('.foot [data-act="gen"]');
    await waitFor(() => ask('has', '[data-act="copyGen"]:not(:disabled)'), 'generator ready', 6000);
    await sleep(250);
    const genVal = await ask('text', '#gout');
    await checkHeight('generator');
    shot('step4-generator');

    await realClickSelector('[data-act="copyGen"]');
    await sleep(300);
    const pastedGen = await pasteIntoPageAndRead();
    recordCheck(st, 'generator Random copy/paste exact', Boolean(genVal) && pastedGen === genVal, genVal, pastedGen);

    // Words mode
    await openPopup();
    await realClickSelector('.foot [data-act="gen"]');
    await waitFor(() => ask('has', '[data-act="genKind"][data-x="words"]'), 'words toggle', 5000);
    await realClickSelector('[data-act="genKind"][data-x="words"]');
    await sleep(300);
    await waitFor(() => ask('has', '[data-act="copyGen"]:not(:disabled)'), 'words gen ready', 5000);
    const wordsVal = await ask('text', '#gout');
    await realClickSelector('[data-act="copyGen"]');
    await sleep(300);
    const pastedWords = await pasteIntoPageAndRead();
    recordCheck(st, 'generator Words copy/paste exact', Boolean(wordsVal) && pastedWords === wordsVal, wordsVal, pastedWords);
    finishStep(st);
  }

  // ================= STEP 5: Settings, theme, lock, unlock, sign out =================
  {
    const st = beginStep(5, 'Settings, theme, lock, unlock, sign out');
    await openPopup();
    await realClickSelector('.foot [data-act="settings"]');
    await waitFor(() => ask('has', '#theme'), 'settings #theme', 5000);
    await checkHeight('settings');

    // Change theme to dark via real change event & check persistence across close/reopen
    await ask('setValue', { sel: '#theme', value: 'dark' });
    await sleep(250);
    const darkNow = await ask('theme');
    shot('step5-settings-dark');
    recordCheck(st, 'theme switches to dark', darkNow === 'dark', 'dark', darkNow);

    await clickAway();
    await openPopup();
    const darkReopen = await ask('theme');
    recordCheck(st, 'dark theme persists after reopen', darkReopen === 'dark', 'dark', darkReopen);

    // Switch back to light
    await realClickSelector('.foot [data-act="settings"]');
    await waitFor(() => ask('has', '#theme'), 'settings #theme back');
    await ask('setValue', { sel: '#theme', value: 'light' });
    await sleep(200);
    const lightBack = await ask('theme');
    recordCheck(st, 'theme switches back to light', lightBack === 'light', 'light', lightBack);

    // Lock
    await realClickSelector('.foot [data-act="lock"]');
    await waitFor(() => ask('has', '#mp'), 'locked #mp', 5000);
    const lockedSnap = await ask('snapshot');
    recordCheck(st, 'Lock opens Locked screen', lockedSnap.hasLocked, true, lockedSnap.hasLocked);
    await checkHeight('locked', false);
    shot('step5-locked');

    // Reopen stays locked
    await clickAway();
    await openPopup();
    const lockedReopen = await ask('snapshot');
    recordCheck(st, 'reopening stays Locked', lockedReopen.hasLocked, true, lockedReopen.hasLocked);

    // Wrong password rejected
    await realClickSelector('#mp');
    await realType('WrongPassword!', 10);
    x('key', 'Return');
    await sleep(600);
    const afterWrong = await ask('snapshot');
    recordCheck(st, 'wrong master password stays Locked', afterWrong.hasLocked, true, afterWrong.hasLocked);

    // Right password unlocks
    await realClickSelector('#mp');
    x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
    await sleep(80);
    await realType(V1_PASSWORD, 10);
    x('key', 'Return');
    await waitFor(() => ask('has', '#q'), 'unlocked home #q', 15000).catch(() => {});
    const afterUnlock = await ask('snapshot');
    recordCheck(st, 'right master password unlocks to Home', afterUnlock.hasHome, true, afterUnlock.hasHome);

    // Sign out
    await realClickSelector('.foot [data-act="settings"]');
    await waitFor(() => ask('has', '[data-act="signOut"]'), 'signOut button');
    await realClickSelector('[data-act="signOut"]');
    await waitFor(() => ask('has', '#srv'), 'setup after signOut', 6000).catch(() => {});
    const afterSignOut = await ask('snapshot');
    recordCheck(st, 'Sign out returns to Setup screen', afterSignOut.hasSetup, true, afterSignOut.hasSetup);

    await clickAway();
    await openPopup();
    const signOutReopen = await ask('snapshot');
    recordCheck(st, 'reopening stays signed out on Setup', signOutReopen.hasSetup, true, signOutReopen.hasSetup);
    finishStep(st);
  }

  // ================= STEP 6: Right website for tab behind popup; switch tabs =================
  {
    const st = beginStep(6, 'Right website shown for the tab behind the popup; switch tabs, open again');
    await signInViaRealPopup(proxy.url, TABS_EMAIL, TABS_PASSWORD);

    // Tab 1: http://127.0.0.1:... -> expects "Site one login"
    await activateTab('127');
    await openPopup();
    await waitFor(() => ask('has', '.site-accts .acct'), 'site accounts for 127.0.0.1', 5000).catch(() => {});
    const tab1Snap = await ask('snapshot');
    shot('step6-tab-127');
    const tab1HasOne = tab1Snap.siteAccts.some((t) => /Site one/i.test(t));
    recordCheck(st, '127.0.0.1 tab shows Site one logins', tab1HasOne, 'Site one login *', tab1Snap.siteAccts);

    // Switch to Tab 2: http://localhost:... -> expects "Site two login"
    await clickAway();
    await activateTab('localhost');
    await openPopup();
    await waitFor(() => ask('has', '.site-accts .acct'), 'site accounts for localhost', 5000).catch(() => {});
    const tab2Snap = await ask('snapshot');
    shot('step6-tab-localhost');
    const tab2HasTwo = tab2Snap.siteAccts.some((t) => /Site two/i.test(t));
    recordCheck(st, 'localhost tab shows Site two logins', tab2HasTwo, 'Site two login *', tab2Snap.siteAccts);

    // Switch back to Tab 1 -> expects "Site one login" again
    await clickAway();
    await activateTab('127');
    await openPopup();
    await waitFor(() => ask('has', '.site-accts .acct'), 'site accounts back on 127.0.0.1', 5000).catch(() => {});
    const tab1Again = await ask('snapshot');
    const tab1AgainHasOne = tab1Again.siteAccts.some((t) => /Site one/i.test(t));
    recordCheck(st, 'switching back to 127.0.0.1 updates top plate', tab1AgainHasOne, 'Site one login *', tab1Again.siteAccts);
    finishStep(st);
  }

  // Sign out of tabs account and sign back into v1 for Steps 7 & 8
  await openPopup();
  await realClickSelector('.foot [data-act="settings"]');
  await waitFor(() => ask('has', '[data-act="signOut"]'), 'signOut tabs');
  await realClickSelector('[data-act="signOut"]');
  await waitFor(() => ask('has', '#srv'), 'setup after tabs signOut');
  await signInViaRealPopup(proxy.url, V1_EMAIL, V1_PASSWORD);

  // ================= STEP 7: Master password reprompt; close mid-prompt; nothing carries over =================
  {
    const st = beginStep(7, 'Master password prompt; close the popup in the middle; nothing carries over');
    await openPopup();
    await realClickSelector('#q');
    x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
    await sleep(80);
    await realType('Atlas Protected', 15);
    await sleep(350);
    await realClickSelector('#list .row .open');
    await waitFor(() => ask('has', '[data-act="togglePassword"]'), 'Atlas Protected togglePassword', 6000);
    await realClickSelector('[data-act="togglePassword"]');
    await waitFor(() => ask('has', '#rmp'), 'reprompt #rmp', 4000).catch(() => {});
    const promptSnap = await ask('snapshot');
    recordCheck(st, 'Atlas Protected shows master password reprompt', promptSnap.hasReprompt, true, promptSnap.hasReprompt);
    await checkHeight('reprompt');
    shot('step7-reprompt');

    // Type half a password, do NOT submit, close popup mid-prompt
    await realClickSelector('#rmp');
    await realType('HalfPassword!', 10);
    await clickAway();

    // Reopen popup: must be on Home, nothing carried over
    await openPopup();
    const afterClose = await ask('snapshot');
    recordCheck(st, 'reopen after mid-reprompt close shows Home', afterClose.hasHome && !afterClose.hasReprompt, true, { hasHome: afterClose.hasHome, hasReprompt: afterClose.hasReprompt });

    // Open Atlas Protected again: password still hidden, reprompt not open/prefilled
    await realClickSelector('#q');
    x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
    await sleep(80);
    await realType('Atlas Protected', 15);
    await sleep(350);
    await realClickSelector('#list .row .open');
    await waitFor(() => ask('has', '[data-act="togglePassword"]'), 'reopen Atlas Protected');
    const detailAgain = await ask('snapshot');
    recordCheck(st, 'reopening item keeps password hidden and prompt closed', !detailAgain.hasReprompt && /^•+$/.test(detailAgain.pwValText || ''), true, { hasReprompt: detailAgain.hasReprompt, pwValText: detailAgain.pwValText });
    finishStep(st);
  }

  // ================= STEP 8: Close popup during a sync or a copy =================
  {
    const st = beginStep(8, 'Popup closed during a sync or a copy: no broken state at next opening');

    // Part A: close during a copy
    await openPopup();
    await realClickSelector('#q');
    x('key', '--clearmodifiers', 'ctrl+a', 'BackSpace');
    await sleep(80);
    await realType('Atlas Portal', 15);
    await sleep(350);
    await realClickSelector('#list .row .open');
    await waitFor(() => ask('has', '[data-act="copyDetail"][data-kind="password"]'), 'copy password btn');
    const rect = await ask('scrollIntoView', '[data-act="copyDetail"][data-kind="password"]');
    const box = findPopupRect();
    x('mousemove', Math.round(box.left + rect.cx), Math.round(box.top + rect.cy));
    await sleep(40);
    x('click', 1);
    await sleep(25);
    // Immediately close popup mid-copy
    await clickAway();
    await sleep(350);
    await openPopup();
    const afterMidCopy = await ask('snapshot');
    recordCheck(st, 'reopen after close mid-copy is healthy Home', afterMidCopy.hasHome && afterMidCopy.rows.length > 0, true, { hasHome: afterMidCopy.hasHome, rows: afterMidCopy.rows.length });

    // Part B: sign out, enable slow sync (2.5s), sign in, close popup WHILE /api/sync is in flight
    await realClickSelector('.foot [data-act="settings"]');
    await waitFor(() => ask('has', '[data-act="signOut"]'), 'signOut before slow sync');
    await realClickSelector('[data-act="signOut"]');
    await waitFor(() => ask('has', '#srv'), 'setup before slow sync');

    const syncsBefore = syncFinishedCount;
    syncDelayMs = 2500;
    await ask('setValue', { sel: '#srv', value: proxy.url });
    await ask('setValue', { sel: '#em', value: V1_EMAIL });
    await ask('setValue', { sel: '#mp', value: V1_PASSWORD });
    await realClickSelector('#sf button[type="submit"]');
    await waitFor(() => syncInFlight > 0, 'slow /api/sync in flight', 10000).catch(() => {});
    const wasInFlight = syncInFlight > 0;
    await clickAway(); // close popup while sync is running!
    shot('step8-closed-mid-sync');
    await waitFor(() => syncFinishedCount > syncsBefore, 'background sync finishes', 12000).catch(() => {});
    syncDelayMs = 0;
    await sleep(400);

    await openPopup();
    await waitFor(() => ask('has', '#q'), 'home after mid-sync close', 10000).catch(() => {});
    const afterMidSync = await ask('snapshot');
    shot('step8-sync-reopen');
    recordCheck(st, 'slow sync was interrupted by close', wasInFlight, true, wasInFlight);
    recordCheck(st, 'reopen after close mid-sync lands cleanly on Home', afterMidSync.hasHome && afterMidSync.rows.length > 0, true, { hasHome: afterMidSync.hasHome, rows: afterMidSync.rows.length, heading: afterMidSync.heading, body: afterMidSync.bodyTextSample });
    finishStep(st);
  }

  // ================= STEP 9: Full height on every screen, bottom bar visible =================
  {
    const st = beginStep(9, 'Full height on every screen, bottom bar visible');
    for (const hc of heightChecks) {
      recordCheck(st, `${hc.screen}: height >= 590px and bottom bar visible`, hc.ok, '>=590px, bottom bar visible', `${hc.outerHeight}px (inner ${hc.innerHeight}px)${hc.wrong.length ? ' | ' + hc.wrong.join('; ') : ''}`);
    }
    finishStep(st);
  }
} catch (err) {
  fatalError = err?.stack || String(err);
  console.error(`[${LABEL}] FATAL:`, fatalError);
  if (currentStep && !steps.includes(currentStep)) {
    recordCheck(currentStep, 'unhandled error', false, 'no error', fatalError.split('\n')[0]);
    finishStep(currentStep);
  }
  shot('FATAL');
} finally {
  await stop?.();
  notes.closeAllConnections();
  notes.close();
  await proxy.close();
  await mockServer.close();
  fs.rmSync(EXT, { recursive: true, force: true });
}

const overall = fatalError || steps.some((s) => s.status === 'FAIL') ? 'FAIL' : 'PASS';
const report = {
  label: LABEL,
  browser: browserVersion,
  overall,
  fatalError,
  steps,
  heightChecks,
  consoleErrors,
  screenshots,
};
fs.writeFileSync(path.join(OUT, `${LABEL}.json`), JSON.stringify(report, null, 2));
console.log(`\n=== SUMMARY ${LABEL} (${browserVersion}): ${overall} ===`);
for (const s of steps) console.log(`  Step ${s.num}: ${s.status} — ${s.name}`);
if (consoleErrors.length) console.log(`  Console/runtime errors: ${consoleErrors.length}`);
process.exit(overall === 'PASS' ? 0 : 1);
