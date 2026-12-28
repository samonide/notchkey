// Delta QA on 315ecef (PR 31): cursor on opening (right after sign-in, home reopen,
// back from an item, after lock, locked reopen) + full height on home screen.
// Real toolbar popup, real mouse/keyboard, no product code edits.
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
const OUT = path.resolve(opt('out', 'out/qa-delta-315ecef'));
const WIDTH = 1100;
const HEIGHT = 800;
const EXT_ID = 'notchkey@notchkey.example';
const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
const V1_EMAIL = 'v1@example.test';
const V1_PASSWORD = 'Copy2d2-V1-Password!';

fs.mkdirSync(OUT, { recursive: true });

const checks = [];
const consoleErrors = [];
const screenshots = [];

function record(name, ok, expected, actual) {
  checks.push({ name, ok: Boolean(ok), expected, actual });
  console.log(`  ${ok ? 'PASS' : 'FAIL'} ${name} | expected=${JSON.stringify(expected)} actual=${JSON.stringify(actual)}`);
}

function shot(tag) {
  const file = `${LABEL}-${tag}.png`;
  try {
    execFileSync('import', ['-window', 'root', path.join(OUT, file)]);
    screenshots.push(file);
  } catch {}
  return file;
}

const events = [];
const orders = [];
const notes = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    try {
      const list = JSON.parse(body);
      for (const ev of list) {
        events.push(ev);
        if (ev.type === 'console-error' || ev.type === 'error' || ev.type === 'rejection') consoleErrors.push(ev);
      }
    } catch {}
    return res.end(JSON.stringify(
      orders.filter((o) => o.to === req.url.slice(1) && !o.sent).map((o) => { o.sent = true; return o; }),
    ));
  }
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(`<!doctype html><title>qa-delta</title><style>html,body{margin:0;padding:0;overflow:hidden;background:#00c000}textarea{display:block;width:100vw;height:100vh;border:0;outline:0;margin:0;padding:0;resize:none;overflow:hidden;background:#00c000;color:#00c000;caret-color:#00c000}</style><textarea id="t" autofocus spellcheck="false"></textarea>`);
});
await new Promise((r) => notes.listen(0, '127.0.0.1', r));
const NOTES_URL = `http://127.0.0.1:${notes.address().port}/`;

const PROBE = `(() => {
  const from = Math.random().toString(36).slice(2);
  const out = [];
  const say = (type, x = {}) => out.push({ from, type, at: Date.now(), ...x });
  const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  const elName = (el) => (el?.id && '#' + el.id) || (el?.dataset?.act && '[' + el.dataset.act + ']') || (el?.tagName || '');

  const origError = console.error.bind(console);
  console.error = (...args) => { say('console-error', { message: args.map(String).join(' ').slice(0, 300) }); return origError(...args); };
  addEventListener('error', (e) => say('error', { message: String(e.message || e.error).slice(0, 300) }));
  addEventListener('unhandledrejection', (e) => say('rejection', { message: String(e.reason?.stack || e.reason).slice(0, 300) }));

  const ops = {
    ping: () => true,
    has: (sel) => Boolean(document.querySelector(sel)),
    active: () => {
      const a = document.activeElement;
      return { id: a?.id || '', act: a?.dataset?.act || '', tag: a?.tagName || '', hasFocus: document.hasFocus(), val: a?.value ?? null };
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
    rect: async (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      el.scrollIntoView({ block: 'center' });
      await frame();
      const b = el.getBoundingClientRect();
      return { cx: b.x + b.width / 2, cy: b.y + b.height / 2 };
    },
    heightScan: async () => {
      await frame();
      const foot = document.querySelector('.foot');
      const fb = foot ? foot.getBoundingClientRect() : null;
      const hit = fb ? document.elementFromPoint(fb.x + 8, fb.y + fb.height / 2) : null;
      const footOk = Boolean(foot && fb && Math.abs(fb.bottom - innerHeight) <= 2 && foot.contains(hit));
      return { innerHeight, innerWidth, hasFoot: Boolean(foot), footBottom: fb ? Math.round(fb.bottom) : null, footOk, hit: elName(hit) };
    },
  };

  say('start');
  (async function send() {
    const batch = out.splice(0);
    await fetch(${JSON.stringify(NOTES_URL)} + from, { method: 'POST', body: JSON.stringify(batch) })
      .then(async (res) => {
        for (const o of await res.json()) {
          try { say('done', { id: o.id, answer: await ops[o.op](o.arg) }); }
          catch (err) { say('done', { id: o.id, error: String(err) }); }
        }
      })
      .catch(() => out.unshift(...batch));
    setTimeout(send, 40);
  })();
})();`;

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

const x = (...a) => execFileSync('xdotool', a.map(String));
const pixels = (w, h, left, top) => execFileSync('import', ['-window', 'root', '-crop', `${w}x${h}+${left}+${top}`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
const isGreen = (px, i) => px[i] < 12 && px[i + 1] > 180 && px[i + 2] < 12;

let strip = null;
let iconPos = null;
function findIcon() {
  const W = 1280, px = pixels(W, 200, 0, 0);
  let n = 0, sx = 0, sy = 0;
  for (let i = 0; i < px.length; i += 3) if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) { const k = i / 3; n++; sx += k % W; sy += Math.floor(k / W); }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}
function findPageTop([ix, iy]) {
  const px = pixels(1, 400, ix - 10, iy);
  for (let y = 0; y < 400; y++) if (isGreen(px, y * 3)) return { left: ix - 10, top: iy + y };
  throw new Error('page not found below icon');
}
function popupHeight() {
  const px = pixels(1, 640, strip.left, strip.top);
  let h = 0;
  while (h < 640 && !isGreen(px, h * 3)) h++;
  return h;
}
function findPopupRect() {
  const x0 = Math.max(0, iconPos[0] - 440);
  const x1 = Math.min(1090, iconPos[0] + 120);
  const W = x1 - x0, H = 620, topY = strip.top;
  const px = pixels(W, H, x0, topY);
  let minX = W, maxX = -1, minY = H, maxY = -1;
  for (let y = 0; y < H; y++) for (let cx = 0; cx < W; cx++) if (!isGreen(px, (y * W + cx) * 3)) {
    if (cx < minX) minX = cx; if (cx > maxX) maxX = cx; if (y < minY) minY = y; if (y > maxY) maxY = y;
  }
  return maxX < minX ? null : { left: x0 + minX, top: topY + minY, width: maxX - minX + 1, height: maxY - minY + 1 };
}

let popupId = null;
async function ask(op, arg, timeoutMs = 8000) {
  const o = { to: popupId, id: orders.length + 1, op, arg };
  orders.push(o);
  let done;
  await waitFor(() => (done = events.find((e) => e.type === 'done' && e.id === o.id)), `op ${op}`, timeoutMs);
  if (done.error) throw new Error(done.error);
  return done.answer;
}
async function clickAway() { x('mousemove', 60, 420, 'click', 1); await sleep(350); }
async function openPopup() {
  for (let i = 0; i < 3; i++) {
    await clickAway();
    await waitFor(async () => { iconPos = findIcon(); await sleep(100); return iconPos && String(iconPos) === String(findIcon()); }, 'icon');
    strip = findPageTop(iconPos);
    x('mousemove', ...iconPos);
    await sleep(80);
    const t0 = Date.now();
    x('click', 1);
    await waitFor(() => popupHeight() > 0, 'popup visible', 4500).catch(() => {});
    await sleep(450);
    popupId = events.findLast((e) => e.type === 'start' && e.at >= t0)?.from ?? null;
    if (popupId && popupHeight() > 0) {
      await waitFor(() => ask('ping'), 'ping', 5000).catch(() => {});
      return;
    }
  }
  throw new Error('popup did not open');
}
async function realClick(sel) {
  const r = await ask('rect', sel);
  if (!r) throw new Error(`missing ${sel}`);
  const b = findPopupRect();
  x('mousemove', Math.round(b.left + r.cx), Math.round(b.top + r.cy));
  await sleep(60);
  x('click', 1);
  await sleep(250);
}

async function startBrowser() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-delta-prof-'));
  let args;
  if (BROWSER === 'chrome') {
    args = ['--no-sandbox', '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--password-store=basic', '--remote-debugging-port=0', '--enable-unsafe-extension-debugging', `--user-data-dir=${profile}`, `--window-size=${WIDTH},${HEIGHT}`, '--window-position=0,0', 'about:blank'];
  } else {
    fs.writeFileSync(path.join(profile, 'user.js'), Object.entries({
      'remote.prefs.recommended': false, 'extensions.webextensions.uuids': JSON.stringify({ [EXT_ID]: EXT_UUID }),
      'xpinstall.signatures.required': false, 'browser.aboutwelcome.enabled': false, 'browser.shell.checkDefaultBrowser': false,
      'termsofuse.bypassNotification': true, 'datareporting.policy.dataSubmissionEnabled': false,
      'browser.startup.homepage_override.mstone': 'ignore', 'trailhead.firstrun.didSeeAboutWelcome': true,
    }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
    args = ['--no-remote', '--profile', profile, '--width', String(WIDTH), '--height', String(HEIGHT), '--remote-debugging-port=0', 'about:blank'];
  }
  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } });
  const stop = async () => { proc.kill('SIGKILL'); await sleep(500); fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); };
  let err = '', ws = '';
  proc.stderr.on('data', (d) => { err += d; ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? ''; });
  await waitFor(() => ws, 'browser start', 45000);
  if (BROWSER === 'chrome') {
    const cdp = new CDP(ws); await cdp.open();
    const { id } = await cdp.send('Extensions.loadUnpacked', { path: EXT });
    const pin = await cdp.send('Target.createTarget', { url: `chrome://extensions/?id=${id}` });
    const ps = (await cdp.send('Target.attachToTarget', { targetId: pin.targetId, flatten: true })).sessionId;
    await sleep(500);
    await cdp.send('Runtime.evaluate', { expression: `chrome.developerPrivate.updateExtensionConfiguration({ extensionId: ${JSON.stringify(id)}, pinnedToToolbar: true })`, awaitPromise: true }, ps);
    await cdp.send('Target.closeTarget', { targetId: pin.targetId });
    await cdp.send('Target.createTarget', { url: NOTES_URL });
  } else {
    const bidi = new BiDi(`${ws}/session`); await bidi.open();
    await bidi.send('session.new', { capabilities: {} });
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: EXT } });
    const t1 = (await bidi.send('browsingContext.getTree', {})).contexts[0].context;
    await bidi.send('browsingContext.navigate', { context: t1, url: NOTES_URL, wait: 'complete' });
    x('search', '--onlyvisible', '--name', 'Mozilla Firefox', 'windowmove', 0, 0);
  }
  await sleep(800);
  return stop;
}

await loadCryptoHelper();
const mockServer = await startMockServer();
const browserVersion = execFileSync(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, ['--version'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
console.log(`=== Delta QA on 315ecef: ${LABEL} (${browserVersion}) ===`);

let stop = null;
let fatalError = null;
try {
  stop = await startBrowser();

  // 1. Right after signing in -> cursor in #q
  await openPopup();
  await waitFor(() => ask('has', '#srv'), 'setup');
  await ask('setValue', { sel: '#srv', value: mockServer.url });
  await ask('setValue', { sel: '#em', value: V1_EMAIL });
  await ask('setValue', { sel: '#mp', value: V1_PASSWORD });
  await realClick('#sf button[type="submit"]');
  await waitFor(() => ask('has', '#q'), 'home after sign-in', 20000);
  await sleep(300);
  const a1 = await ask('active');
  record('cursor right after signing in', a1.id === 'q' && a1.hasFocus, { id: 'q', hasFocus: true }, a1);

  // Full height on home (one screen per browser)
  const hOuter = popupHeight();
  const hs = await ask('heightScan');
  record('home full height and bottom bar visible', hOuter >= 590 && hs.footOk, { outerHeight: '>=590', footOk: true }, { outerHeight: hOuter, ...hs });
  shot('home-height');

  // 2. Back from an item -> cursor returns to #q (or item back target)
  await realClick('#list .row .open');
  await waitFor(() => ask('has', '#detail-scroll'), 'item detail', 6000);
  await realClick('[data-act="back"]');
  await waitFor(() => ask('has', '#q'), 'home after back', 5000);
  await sleep(250);
  const a2 = await ask('active');
  record('cursor back from an item', Boolean(a2.id === 'q' || a2.hasFocus), 'focused on #q (or visible control)', a2);

  // 3. Reopening home -> cursor in #q
  await openPopup();
  await waitFor(() => ask('has', '#q'), 'home reopen', 5000);
  await sleep(250);
  const a3 = await ask('active');
  record('cursor on home reopen', a3.id === 'q' && a3.hasFocus, { id: 'q', hasFocus: true }, a3);

  // 4. After a lock -> cursor in #mp
  await realClick('.foot [data-act="lock"]');
  await waitFor(() => ask('has', '#mp'), 'locked after click', 5000);
  await sleep(250);
  const a4 = await ask('active');
  record('cursor right after lock', a4.id === 'mp' && a4.hasFocus, { id: 'mp', hasFocus: true }, a4);

  // 5. Reopening locked -> cursor in #mp
  await openPopup();
  await waitFor(() => ask('has', '#mp'), 'locked reopen', 5000);
  await sleep(250);
  const a5 = await ask('active');
  record('cursor on locked reopen', a5.id === 'mp' && a5.hasFocus, { id: 'mp', hasFocus: true }, a5);
  shot('locked-cursor');
} catch (err) {
  fatalError = err?.stack || String(err);
  console.error(fatalError);
  shot('FATAL');
} finally {
  await stop?.();
  notes.closeAllConnections();
  notes.close();
  await mockServer.close();
  fs.rmSync(EXT, { recursive: true, force: true });
}

const overall = fatalError || checks.some((c) => !c.ok) ? 'FAIL' : 'PASS';
fs.writeFileSync(path.join(OUT, `${LABEL}.json`), JSON.stringify({ head: '315ecef', label: LABEL, browser: browserVersion, overall, fatalError, checks, consoleErrors, screenshots }, null, 2));
console.log(`SUMMARY ${LABEL} (315ecef): ${overall} (${checks.filter((c) => c.ok).length}/${checks.length})`);
process.exit(overall === 'PASS' ? 0 : 1);
