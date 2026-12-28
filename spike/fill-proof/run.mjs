// Throwaway proof: opens the REAL toolbar popup with a real mouse click (xdotool) in a headed browser
// on a virtual screen. Usage: node run.mjs --browser chrome|firefox --group focus|access|forms --out dir
import { execFileSync, spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import * as esbuild from 'esbuild';

const HERE = import.meta.dirname;
const opt = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1]; };
const BROWSER = opt('browser', 'chrome');
const GROUP = opt('group', 'focus');
const OUT = path.resolve(opt('out', 'out'));
const BIN = opt('bin', BROWSER === 'chrome' ? process.env.CHROME_BIN || '/usr/bin/google-chrome' : process.env.FIREFOX_BIN || '/usr/bin/firefox');
const LABEL = opt('label', BROWSER);
fs.mkdirSync(OUT, { recursive: true });
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'fill-proof-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { browser: LABEL, group: GROUP, version: execFileSync(BIN, ['--version'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(), results: {} };
const failures = [];
const note = (key, value) => { report.results[key] = value; console.log(`${LABEL}/${GROUP} ${key}: ${JSON.stringify(value)}`); };

// ---------- test server: pages plus an order queue for popup, background and pages ----------
const bundle = (await esbuild.build({ entryPoints: [path.join(HERE, 'pages/apps.js')], bundle: true, write: false, format: 'iife', define: { 'process.env.NODE_ENV': '"production"', __VUE_OPTIONS_API__: 'true', __VUE_PROD_DEVTOOLS__: 'false', __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false' } })).outputFiles[0].text;
const FORM = `<!doctype html><meta charset=utf-8><title>form</title><body style="background:#fff">
<form id=one><input id=u autocomplete=off><input id=p type=password><button>Go</button></form>
<form id=two><input id=2u><input id=2p type=password><button>Go</button></form><script src=/agent.js></script>`;
const APPS = `<!doctype html><meta charset=utf-8><title>apps</title><form id=plain><input id=u><input id=p type=password></form>
<div id=react-root></div><div id=vue-root></div><script src=/apps.js></script><script src=/agent.js></script>`;
const PDF = '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF';
const queues = {}, waiters = {}, pending = new Map();
let nextId = 1;
const pump = (who) => {
  while (waiters[who] && queues[who]?.length) {
    const res = waiters[who];
    delete waiters[who];
    res.end(JSON.stringify(queues[who].shift()));
  }
};
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  res.setHeader('Cache-Control', 'no-cache');
  const send = (type, body) => { res.setHeader('Content-Type', type); res.end(body); };
  if (url.pathname === '/next') {
    const who = url.searchParams.get('who');
    waiters[who] = res;
    res.on('close', () => { if (waiters[who] === res) delete waiters[who]; });
    return pump(who);
  }
  if (url.pathname === '/res') {
    let body = '';
    for await (const c of req) body += c;
    pending.get(Number(url.searchParams.get('id')))?.(JSON.parse(body));
    return res.end();
  }
  if (url.pathname === '/agent.js') return send('text/javascript', fs.readFileSync(path.join(HERE, 'pages/agent.js')));
  if (url.pathname === '/apps.js') return send('text/javascript', bundle);
  if (url.pathname === '/form') return send('text/html', FORM);
  if (url.pathname === '/apps') return send('text/html', APPS);
  if (url.pathname === '/doc.pdf') return send('application/pdf', PDF);
  if (url.pathname === '/sandboxed') { res.setHeader('Content-Security-Policy', 'sandbox'); return send('text/html', FORM); }
  res.statusCode = 404;
  res.end();
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const PORT = server.address().port;
const A = `http://localhost:${PORT}`, B = `http://127.0.0.1:${PORT}`; // two different sites

async function ask(who, op, args, ms = 8000) {
  const id = nextId++;
  const p = new Promise((r) => pending.set(id, r));
  (queues[who] ??= []).push({ id, op, args });
  pump(who);
  const out = await Promise.race([p, sleep(ms).then(() => ({ timeout: true }))]);
  pending.delete(id);
  if (out.timeout) queues[who] = queues[who].filter((c) => c.id !== id);
  return out;
}
const page = async (name, js) => {
  const r = await ask(`page:${name}`, 'eval', { js });
  if (!('ok' in r)) throw new Error(`page ${name}: ${JSON.stringify(r)}`);
  return r.ok;
};
async function until(fn, what, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(50); }
  if (what) throw new Error(`timed out: ${what}`);
  return false;
}
const up = (who) => until(() => waiters[who], `${who} did not connect`);

// ---------- extension ----------
function solidPng(size, [r, g, b]) {
  const raw = Buffer.alloc((size * 3 + 1) * size);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) raw.set([r, g, b], y * (size * 3 + 1) + 1 + x * 3);
  const chunk = (t, d) => { const b2 = Buffer.concat([Buffer.from(t), d]); const o = Buffer.alloc(8 + d.length + 4); o.writeUInt32BE(d.length); b2.copy(o, 4); o.writeUInt32BE(zlib.crc32(b2), 8 + d.length); return o; };
  const h = Buffer.alloc(13); h.writeUInt32BE(size, 0); h.writeUInt32BE(size, 4); h[8] = 8; h[9] = 2;
  return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', h), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const EXT = path.join(TMP, 'ext');
fs.mkdirSync(EXT);
for (const f of ['popup.html', 'popup.js']) fs.copyFileSync(path.join(HERE, 'ext', f), path.join(EXT, f));
fs.copyFileSync(path.join(HERE, `ext/background-${BROWSER}.js`), path.join(EXT, 'background.js'));
fs.writeFileSync(path.join(EXT, 'ops.js'), fs.readFileSync(path.join(HERE, 'ext/ops.js'), 'utf8').replace('__SERVER__', B));
fs.writeFileSync(path.join(EXT, 'icon.png'), solidPng(32, [255, 0, 255])); // solid magenta: found by colour on screen
const manifest = {
  manifest_version: 3, name: 'fill proof', version: '1',
  permissions: ['activeTab', 'scripting'], // and NO host permissions: that is the point
  action: { default_popup: 'popup.html', default_icon: { 32: 'icon.png' }, ...(BROWSER === 'firefox' && { default_area: 'navbar' }) },
  content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'" },
  background: BROWSER === 'chrome' ? { service_worker: 'background.js' } : { scripts: ['ops.js', 'background.js'] },
  ...(BROWSER === 'firefox' && { browser_specific_settings: { gecko: { id: 'fill-proof@notchkey.example' } } }),
};
fs.writeFileSync(path.join(EXT, 'manifest.json'), JSON.stringify(manifest));

// ---------- browser start ----------
class Socket {
  constructor(url) { this.ws = new WebSocket(url); this.n = 0; this.wait = new Map();
    this.ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); const w = this.wait.get(m.id); if (!w) return; this.wait.delete(m.id); (m.error ? w[1](new Error(JSON.stringify(m.message ?? m.error))) : w[0](m.result)); }); }
  open() { return new Promise((r, j) => { this.ws.addEventListener('open', r); this.ws.addEventListener('error', j); }); }
  send(method, params = {}, sessionId) { const id = ++this.n; this.ws.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) })); return new Promise((r, j) => this.wait.set(id, [r, j])); }
}
const PROFILE = path.join(TMP, 'profile');
fs.mkdirSync(path.join(PROFILE, 'Default'), { recursive: true });
let args;
if (BROWSER === 'chrome') {
  args = ['--no-sandbox', '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--password-store=basic', '--remote-debugging-port=0', '--enable-unsafe-extension-debugging', `--user-data-dir=${PROFILE}`, '--window-size=1100,800', '--window-position=0,0', ...(opt('bfcache') === 'off' ? ['--disable-features=BackForwardCache'] : []), 'about:blank'];
} else {
  fs.writeFileSync(path.join(PROFILE, 'user.js'), Object.entries({
    'remote.prefs.recommended': false, // these would switch on focusmanager.testmode and fake the focus answers
    'xpinstall.signatures.required': false, 'extensions.background.idle.timeout': 600000,
    'browser.aboutwelcome.enabled': false, 'browser.shell.checkDefaultBrowser': false, 'termsofuse.bypassNotification': true,
    'datareporting.policy.dataSubmissionEnabled': false, 'browser.startup.homepage_override.mstone': 'ignore', 'trailhead.firstrun.didSeeAboutWelcome': true,
  }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));
  args = ['--no-remote', '--profile', PROFILE, '--width', '1100', '--height', '800', '--remote-debugging-port=0', 'about:blank'];
}
const proc = spawn(BIN, args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } });
let err = '', ws = '';
proc.stderr.on('data', (d) => { err += d; ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? ''; });
await until(() => ws, `browser start: ${err.slice(-500)}`, 45000);
const sock = new Socket(BROWSER === 'chrome' ? ws : ws + '/session');
await sock.open();
async function chromeScript(expression) { // Firefox browser window, only for opening about: pages and reading settings
  const { contexts } = await sock.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
  const r = await sock.send('script.evaluate', { expression, awaitPromise: true, target: { context: contexts.find((c) => c.url.endsWith('browser.xhtml')).context } });
  if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
  return r.result.value;
}
if (BROWSER === 'chrome') await sock.send('Extensions.loadUnpacked', { path: EXT });
else { await sock.send('session.new', { capabilities: {} }); await sock.send('webExtension.install', { extensionData: { type: 'path', path: EXT } }); }
await up('bg');

// ---------- real mouse and keyboard ----------
const x = (...a) => execFileSync('xdotool', a.map(String)).toString().trim();
const shot = (name) => execFileSync('import', ['-window', 'root', path.join(OUT, `${LABEL}-${GROUP}-${name.replace(/[^\w-]+/g, "-")}.png`)]);
function findIcon() {
  const W = 1280, H = 200;
  const px = execFileSync('import', ['-window', 'root', '-crop', `${W}x${H}+0+0`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
  let n = 0, sx = 0, sy = 0;
  for (let i = 0; i < px.length; i += 3) if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) { const k = i / 3; n++; sx += k % W; sy += Math.floor(k / W); }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}
const clickAt = (px, py) => x('mousemove', px, py, 'click', 1);
let icon;
async function setupIcon() {
  if (!findIcon() && BROWSER === 'chrome') {
    // Pin through the browser's own puzzle menu would need coordinates; the settings page has a switch for it
    await pinInChrome();
  }
  await until(() => (icon = findIcon()), 'toolbar icon not on screen');
}
async function pinInChrome() {
  const id = (await sock.send('Target.getTargets')).targetInfos.find((t) => t.type === 'service_worker' && t.url.endsWith('/background.js')).url.split('/')[2];
  const { targetId } = await sock.send('Target.createTarget', { url: `chrome://extensions/?id=${id}` });
  const { sessionId } = await sock.send('Target.attachToTarget', { targetId, flatten: true });
  await sleep(1000);
  const r = await sock.send('Runtime.evaluate', { awaitPromise: true, returnByValue: true, expression: `chrome.developerPrivate.updateExtensionConfiguration({ extensionId: ${JSON.stringify(id)}, pinnedToToolbar: true }).then(() => 'pinned')` }, sessionId);
  if (r.result?.value !== 'pinned') throw new Error('pin: ' + JSON.stringify(r));
  await sock.send('Target.closeTarget', { targetId });
}
async function openPopup() {
  x('mousemove', 500, 600); // off the button first, like a person
  await sleep(150);
  for (let tries = 1; tries <= 3; tries++) {
    // The toolbar moves while buttons animate, so look again each time and wait until it stands still
    await until(async () => { icon = findIcon(); await sleep(120); return icon && String(icon) === String(findIcon()); }, 'icon standing still', 4000);
    clickAt(...icon);
    await until(() => waiters.popup, null, 3000);
    await sleep(300);
    if ((await ask('popup', 'self', {}, 1000)).ok) return tries;
    // In Firefox the click after a window.close() can start the popup and drop it again; a second real click opens it
    report.extraClicks = (report.extraClicks ?? 0) + 1;
    await sleep(300);
  }
  throw new Error('popup did not open after 3 clicks');
}
const popupOpen = () => until(() => waiters.popup, null, 700);
async function closed(what) { await until(() => !waiters.popup, `popup did not close: ${what}`); await sleep(400); }
async function escape() { x('key', 'Escape'); await closed('Escape'); }
let count = 0;
const opened = []; // closed after each scenario: a browser only allows six open connections per host
async function openPage(kind = 'form', origin = A) {
  const name = `${kind}${++count}`;
  const { ok } = await ask('bg', 'open', { url: `${origin}/${kind}?name=${name}` });
  opened.push(ok.id);
  await up(`page:${name}`);
  await sleep(200);
  return { name, tabId: ok.id };
}
// A real click into a field, so focus is what a person would get
async function clickField(name, id) {
  const [cx, cy] = await page(name, `(() => { const r = document.getElementById(${JSON.stringify(id)}).getBoundingClientRect();
    const left = window.mozInnerScreenX ?? screenX, top = window.mozInnerScreenY ?? screenY + outerHeight - innerHeight;
    return [Math.round(left + r.x + r.width / 2), Math.round(top + r.y + r.height / 2)]; })()`);
  clickAt(cx, cy);
  await sleep(200);
}
const inj = (who, a) => ask(who, 'inject', a);
const short = (r) => r.error ? { error: r.error.message } : r.ok ? { ...r.ok[0].result, documentId: r.ok[0].documentId, ...(r.ok[0].error && { error: r.ok[0].error }) } : r;
const ONLY = new RegExp(opt('only', ''));
async function scenario(key, fn) {
  if (!ONLY.test(key)) return;
  try { note(key, await fn()); } catch (e) { failures.push(key); note(key, { SCENARIO_FAILED: e.message }); try { shot(`failed-${key}`); } catch {} }
  if (waiters.popup) { await ask('popup', 'close', {}, 2000); await until(() => !waiters.popup, null, 1500); await sleep(300); }
  if (opened.length) await ask('bg', 'closeTabs', { ids: opened.splice(0) });
}

// ---------- groups ----------
const groups = {
  async focus() {
    if (BROWSER === 'firefox') await scenario('focus-testmode-pref', () => chromeScript(`Services.prefs.getBoolPref('focusmanager.testmode', false)`));
    for (const [key, field] of [['q1-field-focused', '2u'], ['q1-nothing-focused', null]]) await scenario(key, async () => {
      const { name, tabId } = await openPage();
      if (field) await clickField(name, field);
      const before = await page(name, 'state()');
      await openPopup();
      await sleep(1000); // Chrome shows the popup a moment after its script starts: read only once it is on screen
      shot(field ? 'popup-open' : 'popup-open-nothing-focused');
      return { before, pageSaysWhileOpen: await page(name, 'state()'), popupScriptReads: short(await inj('popup', { tabId, func: 'probe' })), backgroundScriptReads: short(await inj('bg', { tabId, func: 'probe' })) };
    });
    const after = async (name) => {
      const state = await page(name, 'state()');
      x('type', 'x');
      await sleep(200);
      const typed = await page(name, `({ u: document.getElementById('u').value, p: document.getElementById('p').value, u2: document.getElementById('2u').value })`);
      x('key', 'Return');
      await sleep(300);
      return { state, valuesAfterTypingX: typed, enterSends: (await page(name, 'log')).filter((l) => l.startsWith('submit')) };
    };
    for (const [key, who, how, start, focus] of [
      ['q2-popup-fills-window.close', 'popup', 'close', 'u', true],
      ['q2-popup-fills-Escape', 'popup', 'esc', 'u', true],
      ['q2-background-fills-window.close', 'bg', 'close', 'u', true],
      ['q2-nothing-focused-before', 'bg', 'close', null, true],
      ['q2-fill-without-focus-call', 'bg', 'close', 'u', false],
    ]) await scenario(key, async () => {
      const { name, tabId } = await openPage();
      if (start) await clickField(name, start);
      await openPopup();
      const fill = short(await inj(who, { tabId, func: 'fill', arg: { focus } }));
      await sleep(1200); // the "Filled" moment of the design
      if (key.endsWith('Escape')) shot('after-fill-popup-still-open');
      const popupStillOpen = await popupOpen();
      const popupSelf = (await ask('popup', 'self')).ok;
      if (how === 'close') { await ask('popup', 'close'); await closed('window.close'); } else await escape();
      return { fill, popupStillOpen, popupSelf, ...(await after(name)) };
    });
    // How many real clicks until the popup is open again, by how it was closed before
    await scenario('extra-clicks-to-reopen', async () => {
      const out = {};
      for (const how of ['window.close', 'Escape']) for (const then of ['same tab', 'new tab', 'new tab after 3 s']) {
        const { name } = await openPage();
        await clickField(name, 'u');
        await openPopup();
        if (how === 'Escape') x('key', 'Escape'); else await ask('popup', 'close');
        await sleep(600);
        if (then.endsWith('3 s')) await sleep(3000);
        if (then !== 'same tab') await openPage();
        out[`${how}, ${then}`] = await openPopup();
        await escape();
        await ask('bg', 'closeTabs', { ids: opened.splice(0) });
      }
      return out;
    });
  },

  async access() {
    await scenario('q3-permissions', async () => (await ask('bg', 'permissions')).ok);
    await scenario('q3-before-any-click', async () => { const { tabId } = await openPage(); return { background: short(await inj('bg', { tabId, func: 'probe' })), tab: (await ask('bg', 'tab')).ok }; });
    await scenario('q3-popup-open-and-after-close', async () => {
      const other = await openPage();
      const { name, tabId } = await openPage();
      await openPopup();
      const r = { tab: (await ask('popup', 'tab')).ok, popup: short(await inj('popup', { tabId, func: 'probe' })), background: short(await inj('bg', { tabId, func: 'probe' })), otherTabSameSite: short(await inj('bg', { tabId: other.tabId, func: 'probe' })) };
      await ask('popup', 'close'); await closed('window.close');
      r.backgroundAfterPopupClosed = short(await inj('bg', { tabId, func: 'probe' }));
      return r;
    });
    const moves = { 'same-site': (n) => [`location.href='${A}/form?name=${n}'`, n], 'other-site': (n) => [`location.href='${B}/form?name=${n}'`, n], reload: (n, old) => [`location.reload()`, old], pushState: (n, old) => [`history.pushState(0,'','/moved?name=${old}')`, null] };
    for (const [key, move] of Object.entries(moves)) await scenario(`q3-q4-while-open-${key}`, async () => {
      const { name, tabId } = await openPage();
      await openPopup();
      const old = short(await inj('popup', { tabId, func: 'probe' }));
      await inj('popup', { tabId, func: 'mark', arg: 'token-1' });
      const [js, next] = move(`${name}n`, name);
      await page(name, `(setTimeout(() => { ${js} }, 50), true)`);
      await sleep(500);
      if (next) await up(`page:${next}`);
      const popupStillOpen = await popupOpen();
      const who = popupStillOpen ? 'popup' : 'bg';
      const popupSelf = popupStillOpen ? (await ask('popup', 'self')).ok : null;
      return { oldDocument: old.documentId ?? old, popupStillOpen, popupSelf, tab: (await ask(who, 'tab')).ok, byTabOnly: short(await inj(who, { tabId, func: 'probe' })), byTabOnlyFromBackground: short(await inj('bg', { tabId, func: 'probe' })),
        ...(old.documentId && { fillOldDocumentId: short(await inj(who, { tabId, documentIds: [old.documentId], func: 'fill', arg: {} })),
          fillOldDocumentIdWithMark: short(await inj(who, { tabId, documentIds: [old.documentId], func: 'fill', arg: { token: 'token-1' } })) }),
        fillWithMark: short(await inj(who, { tabId, func: 'fill', arg: { token: 'token-1' } })) };
    });
    await scenario('q4-back-button', async () => {
      const { name, tabId } = await openPage();
      await openPopup();
      const old = short(await inj('popup', { tabId, func: 'mark', arg: 'token-1' }));
      await ask('popup', 'close'); await closed('window.close');
      // A real click on a link, so the browser makes a history entry
      await page(name, `(document.body.insertAdjacentHTML('beforeend', '<p><a id=go onmousedown="leave()" href="/form?name=${name}n">next page</a>'), true)`);
      await clickField(name, 'go');
      await up(`page:${name}n`);
      const byOldId = async (func, arg) => old.documentId ? short(await inj('bg', { tabId, documentIds: [old.documentId], func, arg })) : 'no documentId';
      const r = { oldDocument: old.documentId, awayOldDocumentId: await byOldId('fill', {}), awayTabOnly: short(await inj('bg', { tabId, func: 'probe' })), awayNewPageHolds: await page(`${name}n`, `document.getElementById('p').value`) };
      await ask('bg', 'back', { tabId });
      await sleep(300); await up(`page:${name}`);
      return { ...r, backPageWasKeptAlive: await page(name, `!!document.getElementById('go')`), backOldDocumentId: await byOldId('probe'), backTabOnlyWithMark: short(await inj('bg', { tabId, func: 'fill', arg: { token: 'token-1' } })) };
    });
    // Fill and navigation fired together, many times: the new page must never hold a value
    for (const [key, token] of [['documentId-only', null], ['documentId-and-mark', 'race']]) await scenario(`q4-race-${key}`, async () => {
      const tally = { rounds: 0, filledOldPage: 0, nothingFilled: 0, newPageGotValue: 0, answers: {} };
      let { name, tabId } = await openPage();
      const base = name;
      if (BROWSER === 'chrome') await openPopup();
      for (let i = 0; i < (BROWSER === 'chrome' ? 30 : 10); i++) {
        if (BROWSER === 'firefox') await openPopup(); // its access ends with every page change
        const p = short(await inj('bg', { tabId, func: 'mark', arg: 'race' }));
        if (!p.documentId) { tally.stopped = p; break; }
        const next = `${base}_${i}`;
        const seen = page(next, `document.getElementById('u').value + document.getElementById('p').value`);
        await page(name, `(setTimeout(() => { location.href='/form?name=${next}' }, 5), true)`);
        await sleep((i % 10) * 6);
        const r = short(await inj('bg', { tabId, documentIds: [p.documentId], func: 'fill', arg: { token } }));
        await seen;
        const got = await page(next, `document.getElementById('u').value + document.getElementById('p').value`);
        tally.rounds++;
        if (got) tally.newPageGotValue++; else if (r.filled) tally.filledOldPage++; else tally.nothingFilled++;
        const m = r.filled ? 'filled' : (r.why ?? r.error?.message ?? r.error ?? JSON.stringify(r)).replace(/[0-9A-Fa-f-]{32,}/g, '<id>').replace(/tab with id \d+/, 'tab <id>');
        tally.answers[m] = (tally.answers[m] ?? 0) + 1;
        if (BROWSER === 'firefox') { await ask('popup', 'close', {}, 2000); await closed('window.close'); }
        name = next;
      }
      return tally;
    });
  },

  async forms() {
    for (const [key, a] of [
      ['value+events', { arg: {} }],
      ['value-only', { arg: { events: false } }],
      ['page-world-value+events', { arg: {}, world: 'MAIN' }],
    ]) await scenario(`q5-${key}`, async () => {
      const { name, tabId } = await openPage('apps');
      await openPopup();
      const out = {};
      for (const [app, form] of [['plain', ''], ['react', 'r'], ['vue', 'v']]) {
        const r = short(await inj('bg', { tabId, func: 'fill', ...a, arg: { ...a.arg, form } }));
        if (!r.filled) { out[app] = r; continue; }
        await sleep(100);
        out[app] = await page(name, `(async () => { const v = () => [${JSON.stringify(form)} + 'u', ${JSON.stringify(form)} + 'p'].map((i) => document.getElementById(i).value);
          const now = v(); document.getElementById('rerender').click(); vueAgain(); await new Promise((r) => setTimeout(r, 100));
          return { fields: now, afterRedraw: v(), appState: ${app === 'plain' ? 'null' : `${app}State()`} }; })()`);
      }
      return out;
    });
    const special = {
      pdf: `${A}/doc.pdf`, 'sandboxed-page': `${A}/sandboxed`, 'about:blank': 'about:blank', 'view-source': `view-source:${A}/form`, 'file': `file://${path.join(HERE, 'package.json')}`, 'connection-refused': 'http://127.0.0.1:9/',
      ...(BROWSER === 'chrome'
        ? { 'chrome://version': 'chrome://version/', 'chrome://settings': 'chrome://settings/', newtab: 'chrome://newtab/', 'chrome-web-store': 'https://chromewebstore.google.com/' }
        : { 'about:config': 'about:config', 'about:addons': 'about:addons', 'about:newtab': 'about:newtab', 'addons.mozilla.org': 'https://addons.mozilla.org/en-US/firefox/' }),
    };
    for (const [key, url] of Object.entries(special)) await scenario(`q6-${key}`, async () => {
      if (BROWSER === 'chrome') await sock.send('Target.createTarget', { url });
      else await chromeScript(`(() => { gBrowser.selectedTab = gBrowser.addTrustedTab(${JSON.stringify(url)}); return true; })()`);
      await sleep(url.startsWith('https') ? 5000 : 1200);
      await openPopup();
      const asked = await ask('popup', 'tab');
      if (!asked.ok) throw new Error('tab: ' + JSON.stringify(asked));
      const tab = asked.ok;
      const res = await inj('popup', { tabId: tab.id, func: 'probe' });
      if (key === 'pdf' || key.includes('store') || key.includes('mozilla.org')) shot(key.replace(/\W/g, '-'));
      return { tabUrl: tab.url, answer: short(res), errorName: res.error?.name };
    });
    await scenario('install-warnings', async () => {
      const permissions = ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting'];
      if (BROWSER === 'firefox') return chromeScript(`(() => { const { ExtensionData } = ChromeUtils.importESModule('resource://gre/modules/Extension.sys.mjs');
        return JSON.stringify(ExtensionData.formatPermissionStrings({ permissions: { permissions: ${JSON.stringify(permissions)}, origins: [], data_collection: [] }, type: 'update' }).msgs); })()`);
      const dir = path.join(TMP, 'helper'); fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({ manifest_version: 3, name: 'helper', version: '1', permissions: ['management'] }));
      fs.writeFileSync(path.join(dir, 'page.html'), '<!doctype html>');
      const { id } = await sock.send('Extensions.loadUnpacked', { path: dir });
      const { targetId } = await sock.send('Target.createTarget', { url: `chrome-extension://${id}/page.html` });
      const { sessionId } = await sock.send('Target.attachToTarget', { targetId, flatten: true });
      await sleep(500);
      const m = JSON.stringify({ manifest_version: 3, name: 'x', version: '1', permissions });
      const r = await sock.send('Runtime.evaluate', { expression: `chrome.management.getPermissionWarningsByManifest(${JSON.stringify(m)}).then(JSON.stringify)`, awaitPromise: true, returnByValue: true }, sessionId);
      return r.result.value;
    });
  },
};

try {
  await sleep(1000);
  await setupIcon();
  report.openedBy = 'real mouse click on the toolbar icon';
  await groups[GROUP]();
} catch (e) {
  failures.push('run');
  note('run', { SCENARIO_FAILED: e.message });
  try { shot('failed-run'); } catch {}
} finally {
  report.failures = failures;
  fs.writeFileSync(path.join(OUT, `${LABEL}-${GROUP}.json`), JSON.stringify(report, null, 2) + '\n');
  proc.kill('SIGKILL');
  server.closeAllConnections(); server.close();
  await sleep(300);
  fs.rmSync(TMP, { recursive: true, force: true, maxRetries: 5 });
}
console.log(failures.length ? `FAILED scenarios: ${failures.join(', ')}` : 'all scenarios answered');
process.exit(failures.length ? 1 : 0);
