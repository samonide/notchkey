// Independent end-to-end checks for the password generator screen, in real Chrome and Firefox.
// Every case starts from a fresh popup and reports on its own; one run lists all failures.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import * as esbuild from 'esbuild';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const argOf = (name, dflt) => {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : dflt;
};
const BNAME = argOf('--browser', 'chrome');
const ONLY = argOf('--only', '');
// Cases do not depend on each other, so parts can run at the same time: --shard 2/6
const [SHARD, SHARDS] = argOf('--shard', '1/1').split('/').map(Number);
const SHOTS = path.resolve(argOf('--screenshots', 'qa-shots'));
fs.mkdirSync(SHOTS, { recursive: true });

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

let cryptoHelper = null;
async function loadCryptoHelper() {
  const out = path.join(ROOT, 'out', 'generator-e2e-crypto.mjs');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/totp.ts';
      `,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: out,
  });
  cryptoHelper = await import(out);
}

function base32Encode(buf) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let val = 0;
  let out = '';
  for (const b of buf) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alpha[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alpha[(val << (5 - bits)) & 31];
  return out;
}

const SITE_URL = 'https://shop.example/signin';

const DATA = {
  acct1Email: 'first-user@shop.example',
  acct1Pass: 'First-Master-Pass-1!',
  acct2Email: 'second-user@shop.example',
  acct2Pass: 'Second-Master-Pass-2!',
  site0: {
    id: 'site-login-0',
    name: 'Shop 0 Alpha',
    username: 'zero@shop.example',
    password: 'Zero-Pass-0!',
    uri: 'https://shop.example/signin?account=zero',
  },
  siteA: {
    id: 'site-login-a',
    name: 'Shop 1 Primary',
    username: '  alpha@shop.example  ',
    password: '  Alpha-Pass-1!\nLine2  ',
    totp: base32Encode(Buffer.from('12345678901234567890')),
    notes: 'Alpha notes\nLine 2 - café',
    uri: 'https://shop.example/signin?account=alpha',
  },
  siteB: {
    id: 'site-login-b',
    name: 'Shop 2 Secondary',
    username: 'beta@shop.example',
    password: 'Beta-Pass-2!',
    totp: base32Encode(Buffer.from('ABCDEFGHIJKLMNOPQRST')),
    notes: 'Beta notes',
    uri: 'https://shop.example/signin?account=beta',
  },
  siteC: {
    id: 'site-login-c',
    name: 'Shop 3 Protected',
    username: 'gamma@shop.example',
    password: 'Gamma-Reprompt-3!',
    totp: base32Encode(Buffer.from('ZYXWVUTSRQPONMLKJIHG')),
    notes: 'Protected notes',
    uri: 'https://shop.example/signin?account=gamma',
  },
};


async function startMockServer() {
  const accounts = new Map();
  let syncCalls = 0;

  async function makeAccount(email, password, buildCiphers) {
    const kdf = { kdf: 0, iterations: 600000 };
    const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
    const stretched = await cryptoHelper.stretchMasterKey(mk);
    const authHash = await cryptoHelper.hashMasterPassword(mk, password);
    const rawUserKey = crypto.randomBytes(64);
    const wrappedUserKey = await cryptoHelper.encryptV1(rawUserKey, stretched);
    const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), rawUserKey);
    const ciphers = await buildCiphers(enc);
    const rec = { email, password, kdf, authHash, wrappedUserKey, enc, ciphers };
    accounts.set(email.toLowerCase(), rec);
    return rec;
  }

  async function buildLoginCipher(enc, spec, reprompt = 0) {
    return {
      id: spec.id,
      type: 1,
      name: await enc(spec.name),
      notes: spec.notes ? await enc(spec.notes) : null,
      login: {
        username: await enc(spec.username),
        password: await enc(spec.password),
        totp: spec.totp ? await enc(spec.totp) : null,
        uris: [{ uri: await enc(spec.uri), match: null }],
      },
      favorite: false,
      reprompt,
      revisionDate: '2026-01-01T00:00:00Z',
    };
  }

  const acct1 = await makeAccount(DATA.acct1Email, DATA.acct1Pass, async (enc) => {
    const list = [
      await buildLoginCipher(enc, DATA.siteA, 0),
      await buildLoginCipher(enc, DATA.siteB, 0),
      await buildLoginCipher(enc, DATA.siteC, 1),
    ];
    for (let i = 1; i <= 22; i++) {
      const n = String(i).padStart(2, '0');
      list.push({
        id: `other-${n}`,
        type: 1,
        name: await enc(`Service ${n}`),
        login: {
          username: await enc(`u${n}@svc${n}.example`),
          password: await enc(`Pass-Svc-${n}!`),
          uris: [{ uri: await enc(`https://svc${n}.example/login`), match: null }],
        },
        favorite: false,
        reprompt: 0,
        revisionDate: '2026-01-01T00:00:00Z',
      });
    }
    return list;
  });

  await makeAccount(DATA.acct2Email, DATA.acct2Pass, async (enc) => [
    {
      id: 'acct2-only-1',
      type: 1,
      name: await enc('Second Vault Login'),
      login: {
        username: await enc('second@other.example'),
        password: await enc('Second-Secret-1!'),
        uris: [{ uri: await enc('https://other.example/login'), match: null }],
      },
      favorite: false,
      reprompt: 0,
      revisionDate: '2026-01-01T00:00:00Z',
    },
  ]);

  const tokenToEmail = new Map();

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const u = new URL(req.url, 'http://127.0.0.1');
      if (u.pathname === '/paste-probe') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><textarea id="clip" rows="8" cols="60"></textarea></body></html>');
        return;
      }
      const json = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (u.pathname === '/identity/accounts/prelogin') {
        const parsed = JSON.parse(body || '{}');
        const acct = accounts.get(String(parsed.email || '').toLowerCase());
        return json(200, { kdf: acct?.kdf.kdf ?? 0, kdfIterations: acct?.kdf.iterations ?? 600000 });
      }
      if (u.pathname === '/identity/connect/token') {
        const params = new URLSearchParams(body);
        const email = String(params.get('username') || '').toLowerCase();
        const acct = accounts.get(email);
        if (!acct) return json(400, { error: 'invalid_grant', error_description: 'Unknown account.' });
        if (params.get('grant_type') === 'password' && params.get('password') !== acct.authHash) {
          return json(400, { error: 'invalid_grant', error_description: 'Invalid username or password.' });
        }
        const tok = `tok-${email}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        tokenToEmail.set(tok, email);
        return json(200, {
          access_token: tok,
          refresh_token: `ref-${email}`,
          expires_in: 3600,
          token_type: 'Bearer',
          Key: acct.wrappedUserKey,
          Kdf: acct.kdf.kdf,
          KdfIterations: acct.kdf.iterations,
        });
      }
      if (u.pathname === '/api/sync') {
        syncCalls++;
        const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        const email = tokenToEmail.get(auth);
        const acct = email ? accounts.get(email) : null;
        if (!acct) return json(401, { message: 'Unauthorized' });
        return json(200, {
          profile: {
            id: `uid-${email}`,
            email: acct.email,
            key: acct.wrappedUserKey,
            organizations: [],
          },
          folders: [],
          ciphers: acct.ciphers,
        });
      }
      return json(404, { message: 'not found' });
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    url: baseUrl,
    pasteUrl: `${baseUrl}/paste-probe`,
    acct1,
    buildLoginCipher: (spec, reprompt = 0) => buildLoginCipher(acct1.enc, spec, reprompt),
    getSyncCalls: () => syncCalls,
    resetSyncCalls: () => {
      syncCalls = 0;
    },
    close: () => new Promise((r) => server.close(r)),
  };
}


// ---------- Extension copy with a watcher between the popup and the background ----------
const STUB = `(() => {
  const api = globalThis.browser || globalThis.chrome;
  const qa = (window.__qa = { log: [], delay: 0, searchDelay: 0, searchCalls: 0, mode: 'real', trace: [], bad: [], sr: [], foot: [], lastInput: performance.now(), repeats: 0 });
  let url = ${JSON.stringify(SITE_URL)};
  const updated = [];
  api.tabs.query = async () => [{ id: 101, windowId: 1, url, active: true }];
  api.tabs.onUpdated.addListener = (fn) => { updated.push(fn); };
  api.tabs.onActivated.addListener = () => {};
  qa.setUrl = (u) => { url = u; for (const fn of updated) fn(101, { url: u }, { id: 101, windowId: 1, url: u, active: true }); };
  const send = api.runtime.sendMessage.bind(api.runtime);
  qa.send = send;
  api.runtime.sendMessage = async (msg) => {
    if (msg?.type === 'queryCore') {
      qa.searchCalls++;
      const sd = qa.searchDelay;
      const res = await send(msg);
      if (sd) await new Promise((r) => setTimeout(r, sd));
      return res;
    }
    if (msg?.type !== 'generatePassword') return send(msg);
    const e = { options: { ...msg.options }, at: performance.now(), value: null, done: false };
    qa.log.push(e);
    const d = typeof qa.delay === 'function' ? qa.delay() : qa.delay;
    if (qa.mode === 'reject') { e.done = true; throw new Error('Could not establish connection. Receiving end does not exist.'); }
    if (qa.mode === 'empty') { e.done = true; return undefined; }
    if (qa.mode === 'error') { e.done = true; return { ok: false, reason: 'core_failed', error: 'Generator failed' }; }
    const res = await send(msg);
    if (res?.ok) e.value = res.value;
    e.res = res?.ok ?? null;
    if (d) await new Promise((r) => setTimeout(r, d));
    e.done = true;
    return res;
  };
  qa.console = [];
  for (const k of ['log', 'info', 'warn', 'error', 'debug']) {
    const orig = console[k].bind(console);
    console[k] = (...a) => { qa.console.push(a.map((x) => (x instanceof Error ? x.stack + x.message : typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); orig(...a); };
  }
  addEventListener('error', (e) => qa.console.push(String(e.message)));
  addEventListener('unhandledrejection', (e) => qa.console.push(String(e.reason?.stack || e.reason)));
  addEventListener('input', () => { qa.lastInput = performance.now(); }, true);
  addEventListener('pointerdown', () => { qa.lastInput = performance.now(); }, true);
  addEventListener('keydown', (e) => { if (e.repeat) qa.repeats++; }, true);
  let last = '', lastSr = null, lastFoot = null;
  const look = () => {
    const now = performance.now();
    const out = document.getElementById('gout');
    const copy = document.querySelector('[data-act=copyGen]');
    const len = document.getElementById('len');
    const latest = qa.log[qa.log.length - 1];
    const text = out ? out.textContent : null;
    const on = Boolean(copy && !copy.disabled);
    const key = [on, text, len?.value].join('|');
    if (key !== last) {
      last = key;
      qa.trace.push({ t: Math.round(now), on, text, len: len?.value });
      if (on && (!latest || latest.value !== text)) qa.bad.push('Copy is on while the text is not the newest result: ' + key);
      if (text && qa.log.some((e) => e !== latest && e.value && text.includes(e.value))) qa.bad.push('an older result is on screen: ' + key);
    }
    for (const e of qa.log) if (e.value && (document.title.includes(e.value) || location.href.includes(encodeURIComponent(e.value)) || location.href.includes(e.value))) qa.bad.push('result in title or address');
    const sr = document.getElementById('gen-sr');
    const srText = sr ? sr.textContent : null;
    if (srText !== lastSr) { lastSr = srText; qa.sr.push({ t: Math.round(now), after: Math.round(now - qa.lastInput), text: srText }); }
    const f = document.querySelector('.foot .msg');
    const footText = f ? (f.getAttribute('role') || '-') + ':' + f.textContent : null;
    if (footText !== lastFoot) { lastFoot = footText; qa.foot.push(footText); }
  };
  new MutationObserver(look).observe(document, { subtree: true, childList: true, characterData: true, attributes: true });
  // Where on the page or in stored data does any of these texts still exist?
  qa.find = async (values) => {
    const hay = {};
    const parts = [document.documentElement.textContent];
    for (const el of document.querySelectorAll('*')) {
      for (const a of el.attributes) parts.push(a.value);
      if ('value' in el && typeof el.value === 'string') parts.push(el.value);
    }
    hay.page = parts.join('\\n');
    hay.title = document.title;
    hay.address = location.href + decodeURIComponent(location.href) + JSON.stringify(history.state) + performance.getEntries().map((e) => e.name).join('\\n');
    for (const area of ['local', 'session', 'sync']) {
      try { hay['storage.' + area] = JSON.stringify(await api.storage[area].get(null)); } catch {}
    }
    hay.localStorage = JSON.stringify({ ...localStorage });
    hay.sessionStorage = JSON.stringify({ ...sessionStorage });
    hay.cookies = document.cookie;
    const files = async (dir) => {
      let s = '';
      for await (const [n, h] of dir.entries()) {
        s += n + '\\n';
        s += h.kind === 'file' ? new TextDecoder('latin1').decode(await (await h.getFile()).arrayBuffer()) : await files(h);
      }
      return s;
    };
    try { hay.privateFiles = await files(await navigator.storage.getDirectory()); } catch {}
    try {
      let s = '';
      for (const { name } of await indexedDB.databases()) {
        const db = await new Promise((ok, no) => { const r = indexedDB.open(name); r.onsuccess = () => ok(r.result); r.onerror = no; });
        for (const st of db.objectStoreNames) s += JSON.stringify(await new Promise((ok, no) => { const r = db.transaction(st).objectStore(st).getAll(); r.onsuccess = () => ok(r.result); r.onerror = no; }));
        db.close();
      }
      hay.indexedDB = s;
    } catch {}
    const hits = [];
    for (const [where, text] of Object.entries(hay)) for (const v of values) if (v && String(text).includes(v)) hits.push(where);
    return { hits: [...new Set(hits)], looked: Object.keys(hay) };
  };
})();`;

function makeExt(breakWordlist = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-gen-ext-'));
  fs.cpSync(path.join(ROOT, 'dist', BNAME), dir, { recursive: true });
  const mPath = path.join(dir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  fs.writeFileSync(path.join(dir, 'qa-stub.js'), STUB);
  const hPath = path.join(dir, 'popup.html');
  const tag = '<script type="module" src="popup.js"></script>';
  const html = fs.readFileSync(hPath, 'utf8');
  assert(html.includes(tag), 'popup.html has the expected script tag');
  fs.writeFileSync(hPath, html.replace(tag, `<script src="qa-stub.js"></script>\n${tag}`));
  if (breakWordlist) breakGenerator(dir);
  return dir;
}
const goodWordlist = () => fs.readFileSync(path.join(ROOT, 'dist', BNAME, 'wordlist.bin'));
function breakGenerator(dir) {
  const b = goodWordlist();
  b.fill(0xff, 0, 4096);
  fs.writeFileSync(path.join(dir, 'wordlist.bin'), b);
}
const repairGenerator = (dir) => fs.writeFileSync(path.join(dir, 'wordlist.bin'), goodWordlist());

const boxJs = (sel) => `(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) throw new Error('missing ' + ${JSON.stringify(sel)}); el.scrollIntoView({ block: 'nearest' }); const r = el.getBoundingClientRect(); return { x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2) }; })()`;

// ---------- Browser drivers: real mouse and real keys ----------
async function startProc(bin, argv, env, re, ms) {
  const proc = spawn(bin, argv, { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } });
  let err = '';
  let url = '';
  proc.stderr.on('data', (d) => {
    err += d;
    url ||= err.match(re)?.[1] || '';
  });
  const end = Date.now() + ms;
  while (!url && Date.now() < end) await sleep(50);
  if (!url) throw new Error(`browser did not start: ${err.slice(-300)}`);
  return { proc, url };
}

async function launchChrome(extDir, prof, pasteUrl) {
  const { proc, url } = await startProc(
    CHROME_BIN,
    ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=0', `--user-data-dir=${prof}`, '--enable-unsafe-extension-debugging', '--window-size=400,600', 'about:blank'],
    {},
    /DevTools listening on (ws:\/\/\S+)/,
    40000,
  );
  const cdp = new CDP(url);
  await cdp.open();
  const logs = [];
  cdp.ws.addEventListener('message', (ev) => {
    const m = JSON.parse(ev.data);
    if (['Runtime.consoleAPICalled', 'Runtime.exceptionThrown', 'Log.entryAdded'].includes(m.method)) logs.push(JSON.stringify(m.params));
  });
  const { id } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  const swTarget = async () => (await cdp.send('Target.getTargets')).targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(id));
  for (let i = 0; i < 80 && !(await swTarget()); i++) await sleep(100);

  async function openTab(u) {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId: s } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    for (const d of ['Page', 'Runtime', 'Log']) await cdp.send(`${d}.enable`, {}, s);
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 400, height: 600, deviceScaleFactor: 1, mobile: false }, s);
    const loaded = cdp.waitForEvent('Page.loadEventFired', s, 15000);
    await cdp.send('Page.navigate', { url: u }, s);
    await loaded;
    const front = () => cdp.send('Page.bringToFront', {}, s);
    await front();
    const evalJs = async (expression) => {
      const r = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, s);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result?.value;
    };
    const mouse = (type, x, y, extra = {}) => cdp.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1, ...extra }, s);
    const VK = { Enter: 13, Escape: 27, Tab: 9, ' ': 32, End: 35, Home: 36, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40 };
    const keyEv = (type, key, { shift = false, repeat = false } = {}) => {
      const t = key === 'Enter' ? '\r' : key === ' ' ? ' ' : '';
      return cdp.send('Input.dispatchKeyEvent', { type, key, code: key === ' ' ? 'Space' : key, windowsVirtualKeyCode: VK[key], nativeVirtualKeyCode: VK[key], modifiers: shift ? 8 : 0, autoRepeat: repeat, ...(type === 'keyDown' && t ? { text: t, unmodifiedText: t } : {}) }, s);
    };
    return {
      evalJs,
      front,
      async click(sel) {
        const b = await evalJs(boxJs(sel));
        await mouse('mousePressed', b.x, b.y);
        await mouse('mouseReleased', b.x, b.y);
      },
      async drag(points, stepMs) {
        await mouse('mousePressed', points[0].x, points[0].y);
        for (const p of points.slice(1)) {
          await mouse('mouseMoved', p.x, p.y, { buttons: 1 });
          if (stepMs) await sleep(stepMs);
        }
        const l = points.at(-1);
        await mouse('mouseReleased', l.x, l.y);
      },
      async key(key, opts = {}) {
        await keyEv('keyDown', key, opts);
        await keyEv('keyUp', key, opts);
      },
      async hold(key, times, gap) {
        await keyEv('keyDown', key);
        for (let i = 0; i < times; i++) {
          await sleep(gap);
          await keyEv('keyDown', key, { repeat: true });
        }
        await keyEv('keyUp', key);
      },
      async combo(ch, command) {
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: ch, code: `Key${ch.toUpperCase()}`, modifiers: 2, commands: [command] }, s);
        await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: ch, code: `Key${ch.toUpperCase()}`, modifiers: 2 }, s);
      },
      async shot(name) {
        const r = await cdp.send('Page.captureScreenshot', { format: 'png' }, s);
        fs.writeFileSync(path.join(SHOTS, `${BNAME}-${name}.png`), Buffer.from(r.data, 'base64'));
      },
      async axTree() {
        const { nodes } = await cdp.send('Accessibility.getFullAXTree', {}, s);
        return nodes.filter((n) => !n.ignored).map((n) => ({ role: n.role?.value, name: n.name?.value || '', value: n.value?.value, checked: n.properties?.find((p) => p.name === 'checked')?.value?.value }));
      },
      close: () => cdp.send('Target.closeTarget', { targetId }).catch(() => {}),
    };
  }
  const paste = await openTab(pasteUrl);
  return {
    logs,
    paste,
    openPopup: () => openTab(`chrome-extension://${id}/popup.html`),
    async stopBackground() {
      const t = await swTarget();
      assert(t, 'a running background to stop');
      await cdp.send('Target.closeTarget', { targetId: t.targetId });
      for (let i = 0; i < 60; i++) {
        const now = await swTarget();
        if (!now || now.targetId !== t.targetId) return;
        await sleep(50);
      }
      throw new Error('the background did not stop');
    },
    async backgroundLogs() {
      const t = await swTarget();
      if (!t) return 'not running';
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: t.targetId, flatten: true });
      await cdp.send('Runtime.enable', {}, sessionId);
      await sleep(300);
      return 'read';
    },
    async close() {
      await cdp.send('Browser.close').catch(() => {});
      await sleep(800);
      cdp.close();
      proc.kill('SIGKILL');
    },
  };
}

async function launchFirefox(extDir, prof, pasteUrl) {
  const UUID = '44445555-6666-7777-8888-9999aaaabbbb';
  fs.writeFileSync(
    path.join(prof, 'user.js'),
    `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ 'notchkey@notchkey.example': UUID }))});\nuser_pref("xpinstall.signatures.required", false);\nuser_pref("devtools.console.stdout.content", true);\nuser_pref("devtools.console.stdout.chrome", true);\nuser_pref("browser.dom.window.dump.enabled", true);\n`,
  );
  const { proc, url } = await startProc(FIREFOX_BIN, ['--headless', '--no-remote', '--profile', prof, '--remote-debugging-port=0', 'about:blank'], { MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1', MOZ_HEADLESS_WIDTH: '460', MOZ_HEADLESS_HEIGHT: '760' }, /WebDriver BiDi listening on (ws:\/\/\S+)/, 40000);
  const bidi = new BiDi(`${url}/session`);
  await bidi.open();
  const logs = [];
  proc.stdout.on('data', (d) => logs.push(String(d)));
  proc.stderr.on('data', (d) => logs.push(String(d)));
  bidi.ws.addEventListener('message', (ev) => {
    const m = JSON.parse(ev.data);
    if (m.method === 'log.entryAdded') logs.push(JSON.stringify(m.params));
  });
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('session.subscribe', { events: ['log.entryAdded'] });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
  const K = { Enter: '\uE007', Escape: '\uE00C', Tab: '\uE004', End: '\uE010', Home: '\uE011', ArrowLeft: '\uE012', ArrowUp: '\uE013', ArrowRight: '\uE014', ArrowDown: '\uE015' };

  async function openTab(u) {
    const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.setViewport', { context, viewport: { width: 400, height: 600 } }).catch(() => {}); // Firefox refuses this on extension pages
    await bidi.send('browsingContext.navigate', { context, url: u, wait: 'complete' });
    const evalJs = async (expression) => {
      const r = await bidi.send('script.evaluate', { expression, target: { context }, awaitPromise: true, resultOwnership: 'none', serializationOptions: { maxObjectDepth: 12 } });
      if (r.type === 'exception') throw new Error(r.exceptionDetails?.text || 'eval error');
      return unwrapBiDiValue(r.result);
    };
    // Firefox refuses to activate extension pages from outside, so the page brings itself to the front.
    const front = async () => {
      if (!u.startsWith('moz-extension:')) return void (await bidi.send('browsingContext.activate', { context }));
      await evalJs('browser.tabs.getCurrent().then((t) => browser.tabs.update(t.id, { active: true })).then(() => true)');
      for (let i = 0; i < 60; i++) {
        if (await evalJs(`document.visibilityState === 'visible' && document.hasFocus()`)) return;
        await sleep(30);
      }
      throw new Error('the popup page did not come to the front');
    };
    await front();
    const keys = (actions) => bidi.send('input.performActions', { context, actions: [{ type: 'key', id: 'kbd', actions }] });
    const pointer = (actions) => bidi.send('input.performActions', { context, actions: [{ type: 'pointer', id: 'mouse', parameters: { pointerType: 'mouse' }, actions }] });
    const move = (p, duration = 0) => ({ type: 'pointerMove', x: Math.round(p.x), y: Math.round(p.y), origin: 'viewport', duration });
    return {
      evalJs,
      front,
      async click(sel) {
        const b = await evalJs(boxJs(sel));
        await pointer([move(b), { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }]);
      },
      drag: (points, stepMs) => pointer([move(points[0]), { type: 'pointerDown', button: 0 }, ...points.slice(1).map((p) => move(p, stepMs)), { type: 'pointerUp', button: 0 }]),
      async key(key, { shift = false } = {}) {
        const v = K[key] || key;
        await keys([...(shift ? [{ type: 'keyDown', value: '\uE008' }] : []), { type: 'keyDown', value: v }, { type: 'keyUp', value: v }, ...(shift ? [{ type: 'keyUp', value: '\uE008' }] : [])]);
      },
      async hold(key, times, gap) {
        const v = K[key] || key;
        const a = [{ type: 'keyDown', value: v }];
        for (let i = 0; i < times; i++) a.push({ type: 'pause', duration: gap }, { type: 'keyDown', value: v });
        await keys([...a, { type: 'keyUp', value: v }]);
      },
      combo: (ch) => keys([{ type: 'keyDown', value: '\uE009' }, { type: 'keyDown', value: ch }, { type: 'keyUp', value: ch }, { type: 'keyUp', value: '\uE009' }]),
      async shot(name) {
        const r = await bidi.send('browsingContext.captureScreenshot', { context }).catch((e) => void console.log(`      (no picture ${name}: ${e.message})`));
        if (r) fs.writeFileSync(path.join(SHOTS, `${BNAME}-${name}.png`), Buffer.from(r.data, 'base64'));
      },
      close: () => bidi.send('browsingContext.close', { context }).catch(() => {}),
    };
  }
  const paste = await openTab(pasteUrl);
  return {
    logs,
    paste,
    openPopup: () => openTab(`moz-extension://${UUID}/popup.html`),
    async close() {
      await bidi.send('browser.close', {}).catch(() => {});
      await sleep(1500);
      bidi.close();
      proc.kill('SIGKILL');
    },
  };
}

// ---------- What is allowed, taken from the written rules and the word list, not from the code ----------
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const DIGITS = '23456789';
const SYMBOLS = '!#$%&*+-=?@_';
const WORDS = new Set(
  fs.readFileSync(path.join(ROOT, 'core/wordlist/eff_large_wordlist.txt'), 'utf8').split('\n').map((l) => l.trim().split(/\s+/)[1]).filter(Boolean),
);
function checkRandom(v, len, on) {
  if (v.length !== len) return `length ${v.length}, expected ${len}`;
  const kinds = [[LOWER, true, 'small letters'], [UPPER, on.caps, 'capitals'], [DIGITS, on.num, 'numbers'], [SYMBOLS, on.sym, 'symbols']];
  const allowed = kinds.filter((k) => k[1]).map((k) => k[0]).join('');
  const strange = [...v].filter((c) => !allowed.includes(c));
  if (strange.length) return `characters that are not allowed: ${strange.join(' ')}`;
  const missing = kinds.filter((k) => k[1] && ![...v].some((c) => k[0].includes(c))).map((k) => k[2]);
  return missing.length ? `missing ${missing.join(', ')}` : '';
}
function checkWords(v, n, on) {
  let rest = v;
  if (on.num) {
    if (!/-[1-9][0-9]$/.test(v)) return 'no two-digit number at the end';
    rest = v.slice(0, -3);
  } else if (/\d/.test(v)) return 'a number, but numbers are off';
  // Some listed words hold a hyphen themselves, so try every way to join the parts.
  const parts = rest.split('-');
  const isWord = (w) => (on.caps ? /^[A-Z]/.test(w) && WORDS.has(w[0].toLowerCase() + w.slice(1)) : WORDS.has(w));
  const fits = (i, left) => {
    if (left === 0) return i === parts.length;
    for (let j = i + 1; j <= Math.min(parts.length, i + 3); j++) if (isWord(parts.slice(i, j).join('-')) && fits(j, left - 1)) return true;
    return false;
  };
  return fits(0, n) ? '' : `not ${n} listed words with capitals ${on.caps ? 'on' : 'off'}`;
}

// ---------- Cases ----------
const results = [];
const made = new Set();
const pasted = new Set();
const pageConsole = [];
const SEL = { copy: '[data-act="copyGen"]', again: '[data-act="again"]', back: '[data-act="back"]', dice: '.foot [data-act="gen"]' };
const FAILED = 'notchkey couldn’t make a new one. Try again.';

async function until(p, expr, label, ms = 12000) {
  const end = Date.now() + ms;
  let lastErr = '';
  while (Date.now() < end) {
    try {
      if (await p.evalJs(expr)) return;
      lastErr = '';
    } catch (e) {
      lastErr = ` (${e.message})`;
    }
    await sleep(40);
  }
  throw new Error(`waited in vain for: ${label}${lastErr}`);
}
const ready = (p, label = 'a result with Copy on') => until(p, `(() => { const c = document.querySelector('[data-act="copyGen"]'); return Boolean(c && !c.disabled); })()`, label);
const shown = (p) => p.evalJs(`document.getElementById('gout').textContent`);
const sliderValue = (p) => p.evalJs(`Number(document.getElementById('len').value)`);

async function setClipboard(b, text) {
  await b.paste.front();
  await b.paste.evalJs(`(() => { const e = document.getElementById('clip'); e.value = ${JSON.stringify(text)}; e.focus(); e.select(); })()`);
  await b.paste.combo('c', 'copy');
  await sleep(60);
}
async function readClipboard(b, p) {
  await b.paste.front();
  await b.paste.evalJs(`(() => { const e = document.getElementById('clip'); e.value = ''; e.focus(); })()`);
  await b.paste.combo('v', 'paste');
  await sleep(80);
  const v = await b.paste.evalJs(`document.getElementById('clip').value`);
  pasted.add(v);
  if (p) await p.front();
  return v;
}
async function openGen(p) {
  await p.click(SEL.dice);
  await ready(p, 'the first result');
}
const footSays = (p, text) => until(p, `document.querySelector('.foot .msg')?.textContent === ${JSON.stringify(text)}`, `footer says "${text}"`);
/** Real click on Copy, then a real paste on another page. */
async function copyAndPaste(b, p, words = false) {
  const text = await shown(p);
  await p.click(SEL.copy);
  await footSays(p, words ? 'Words copied' : 'Password copied');
  const after = await shown(p);
  assert(after === text, `the text changed by copying: ${text} -> ${after}`);
  const got = await readClipboard(b, p);
  assert(got === text, `pasted ${JSON.stringify(got)}, on screen ${JSON.stringify(text)}`);
  return text;
}
async function ensureHome(b, server) {
  let p = await b.openPopup();
  await until(p, `Boolean(document.querySelector('#q, #uf, #sf'))`, 'the first screen');
  if (await p.evalJs(`Boolean(document.getElementById('sf'))`)) {
    await p.evalJs(`(() => { const s = (i, v) => { document.getElementById(i).value = v; }; s('srv', ${JSON.stringify(server.url)}); s('em', ${JSON.stringify(DATA.acct1Email)}); s('mp', ${JSON.stringify(DATA.acct1Pass)}); s('stay', '12h'); document.getElementById('sf').requestSubmit(); })()`);
  } else if (await p.evalJs(`Boolean(document.getElementById('uf'))`)) {
    await p.evalJs(`(() => { document.getElementById('mp').value = ${JSON.stringify(DATA.acct1Pass)}; document.getElementById('uf').requestSubmit(); })()`);
  }
  await until(p, `Boolean(document.getElementById('q'))`, 'the vault', 25000);
  if (server.dirty) {
    server.acct1.ciphers = [...server.base];
    await p.evalJs(`window.__qa.send({ type: 'sync' }).then(() => true)`);
    server.dirty = false;
    await p.close();
    p = await b.openPopup();
  }
  await until(p, `document.querySelectorAll('#site-accts .acct').length === 3`, 'three logins for this site');
  return p;
}
async function takeResults(p) {
  const vals = await p.evalJs(`window.__qa.log.map((e) => e.value).filter(Boolean)`).catch(() => []);
  for (const v of vals) made.add(v);
  const said = await p.evalJs('window.__qa.console').catch(() => []);
  pageConsole.push(...said);
  return vals;
}
async function noTrace(p, values, label) {
  const r = await p.evalJs(`window.__qa.find(${JSON.stringify(values)})`);
  assert(r.hits.length === 0, `${label}: a result is still in ${r.hits.join(', ')}`);
  return r.looked;
}

function buildCases(b, server, extDir) {
  const list = [];
  const add = (name, fn, opts = {}) => list.push({ name, fn, ...opts });

  // Proof that the search for leftovers finds something when it is there
  add('leftover search finds a planted text in every place', async (p) => {
    const c = 'QaCanary7731xyz';
    await p.evalJs(`(async () => { const a = globalThis.browser || globalThis.chrome; await a.storage.local.set({ qaCanary: '${c}' }); await a.storage.session.set({ qaCanary: '${c}' }); localStorage.setItem('q', '${c}'); sessionStorage.setItem('q', '${c}'); document.title = '${c}'; history.replaceState(null, '', '#${c}'); document.body.setAttribute('data-q', '${c}'); console.log('${c}'); return true; })()`);
    const r = await p.evalJs(`window.__qa.find(['${c}'])`);
    await p.evalJs(`(async () => { const a = globalThis.browser || globalThis.chrome; await a.storage.local.remove('qaCanary'); await a.storage.session.remove('qaCanary'); localStorage.clear(); sessionStorage.clear(); history.replaceState(null, '', location.pathname); return true; })()`);
    for (const w of ['page', 'title', 'address', 'storage.local', 'storage.session', 'localStorage', 'sessionStorage']) assert(r.hits.includes(w), `not found in ${w}: ${JSON.stringify(r)}`);
    await sleep(300);
    const own = (await p.evalJs('window.__qa.console')).some((l) => l.includes(c));
    const outside = b.logs.some((l) => l.includes(c));
    assert(own && outside, `the console is not being read: in the page ${own}, from outside ${outside}`);
    return `looked in: ${r.looked.join(', ')}, console`;
  });

  // 1. Copy equals the screen, for every length and switch
  const setSlider = async (p, n) => {
    const { min, max, id } = await p.evalJs(`(() => { const e = document.getElementById('len'); e.focus(); return { min: Number(e.min), max: Number(e.max), id: e.id }; })()`);
    assert(id === 'len', 'slider');
    if (n === max) await p.key('End');
    else {
      await p.key('Home');
      for (let i = min; i < n; i++) await p.key('ArrowRight');
    }
    await until(p, `document.getElementById('lenv').textContent === '${n}'`, `slider at ${n}`);
    await ready(p);
  };
  const setSwitches = async (p, want) => {
    for (const [k, v] of Object.entries(want)) {
      if ((await p.evalJs(`document.querySelector('[data-g="${k}"]').checked`)) !== v) {
        await p.click(`[data-g="${k}"]`);
        await until(p, `document.querySelector('[data-g="${k}"]').checked === ${v}`, `${k} ${v}`);
        await ready(p);
      }
    }
  };
  for (const n of [8, 20, 64]) {
    add(`random ${n}: pasted text equals the screen, all 8 switch settings`, async (p) => {
      await openGen(p);
      assert((await shown(p)).length === 20, 'starts with 20 characters');
      await setSlider(p, n);
      const seen = [];
      for (let m = 0; m < 8; m++) {
        const on = { caps: Boolean(m & 1), num: Boolean(m & 2), sym: Boolean(m & 4) };
        await setSwitches(p, on);
        const v = await copyAndPaste(b, p);
        const wrong = checkRandom(v, n, on);
        assert(!wrong, `${JSON.stringify(on)} ${v}: ${wrong}`);
        for (let i = 0; i < 6; i++) {
          await p.click(SEL.again);
          await ready(p);
          const w = await shown(p);
          const bad = checkRandom(w, n, on);
          assert(!bad, `${JSON.stringify(on)} ${w}: ${bad}`);
        }
        seen.push(v);
      }
      if (n === 64) await p.shot('random-64');
      return seen.at(-1);
    });
  }
  for (const n of [3, 5, 8]) {
    add(`words ${n}: pasted text equals the screen, all 4 switch settings`, async (p) => {
      await openGen(p);
      await p.click('[data-x="words"]');
      await until(p, `document.getElementById('len').max === '8'`, 'Words chosen');
      await ready(p);
      assert((await sliderValue(p)) === 5, 'starts with 5 words');
      await setSlider(p, n);
      let v = '';
      for (let m = 0; m < 4; m++) {
        const on = { caps: Boolean(m & 1), num: Boolean(m & 2) };
        await setSwitches(p, on);
        v = await copyAndPaste(b, p, true);
        const wrong = checkWords(v, n, on);
        assert(!wrong, `${JSON.stringify(on)} ${v}: ${wrong}`);
      }
      if (n === 8) await p.shot('words-8');
      return v;
    });
  }

  // 2. Fast changes
  const jitter = `window.__qa.delay = () => Math.random() * 350`;
  const newestAfter = async (p, words) => {
    // Press Copy at once, while newer answers are still on their way
    await p.click(SEL.copy);
    const early = await readClipboard(b, p);
    await ready(p, 'the newest result');
    const v = await shown(p);
    assert(early === 'QA-MARKER' || early === v, `an early Copy gave ${JSON.stringify(early)}, the newest is ${JSON.stringify(v)}`);
    const n = await sliderValue(p);
    const wrong = words ? checkWords(v, n, { caps: true, num: true }) : checkRandom(v, n, { caps: true, num: true, sym: true });
    assert(!wrong, `slider at ${n}, result ${v}: ${wrong}`);
    await copyAndPaste(b, p, words);
    return { n, early: early === 'QA-MARKER' ? 'nothing copied' : 'newest copied' };
  };
  for (const words of [false, true]) {
    add(`fast mouse drag then Copy, ${words ? 'words' : 'random'}`, async (p) => {
      await openGen(p);
      if (words) {
        await p.click('[data-x="words"]');
        await until(p, `document.getElementById('len').max === '8'`, 'Words chosen');
        await ready(p);
      }
      await p.evalJs(jitter);
      const info = [];
      for (const stop of [0.8, 0.15, 0.5, 1, 0]) {
        await setClipboard(b, 'QA-MARKER');
        await p.front();
        const r = await p.evalJs(`(() => { const e = document.getElementById('len'); e.scrollIntoView({ block: 'nearest' }); const r = e.getBoundingClientRect(); return { x: r.x, y: r.y + r.height / 2, w: r.width, f: (e.value - e.min) / (e.max - e.min), reqs: window.__qa.log.length }; })()`);
        const at = (f) => ({ x: r.x + 10 + (r.w - 20) * f, y: r.y });
        const pts = [at(r.f)];
        let f = r.f;
        for (const target of [1, 0, stop]) {
          const from = f;
          for (let i = 1; i <= 14; i++) pts.push(at(from + ((target - from) * i) / 14));
          f = target;
        }
        await p.drag(pts, 6);
        const moved = await p.evalJs(`new Set(window.__qa.log.slice(${r.reqs}).map((e) => e.options.length ?? e.options.words)).size`);
        assert(moved >= (words ? 4 : 10), `the drag moved through only ${moved} values`);
        const res = await newestAfter(p, words);
        info.push(`${res.n} (${moved} values, ${res.early})`);
      }
      return info.join('; ');
    });
  }
  add('held arrow key on the slider then Copy', async (p) => {
    await openGen(p);
    await p.evalJs(jitter);
    const info = [];
    for (const [key, times] of [['ArrowRight', 30], ['ArrowLeft', 17], ['ArrowRight', 60], ['ArrowLeft', 60]]) {
      await setClipboard(b, 'QA-MARKER');
      await p.front();
      await p.evalJs(`document.getElementById('len').focus()`);
      for (let i = 0; i < times; i++) await p.key(key);
      const res = await newestAfter(p, false);
      info.push(`${key} x${times}: ${res.n}, ${res.early}`);
    }
    assert((await sliderValue(p)) === 8, 'slider stops at 8');
    return info.join('; ');
  });
  add('40 presses on Another give 40 different results, also when pressed fast', async (p) => {
    await openGen(p);
    const seen = new Set([await shown(p)]);
    for (let i = 0; i < 40; i++) {
      await p.click(SEL.again);
      await ready(p);
      seen.add(await shown(p));
    }
    assert(seen.size === 41, `only ${seen.size} different results of 41`);
    await p.evalJs(jitter);
    const n = await p.evalJs('window.__qa.log.length');
    for (let i = 0; i < 15; i++) await p.click(SEL.again);
    await sleep(700);
    await ready(p);
    const vals = await p.evalJs(`window.__qa.log.slice(${n}).map((e) => e.value)`);
    assert(vals.length === 15 && new Set(vals).size === 15, `15 fast presses gave ${new Set(vals).size} different results from ${vals.length} requests`);
    assert((await shown(p)) === vals.at(-1), 'the newest is not on screen');
    await copyAndPaste(b, p);
  });
  add('switching kind and switches fast ends on the newest', async (p) => {
    await openGen(p);
    await p.evalJs(jitter);
    for (const s of ['[data-x="words"]', '[data-g="caps"]', '[data-x="random"]', '[data-g="sym"]', '[data-x="words"]', '[data-g="num"]', '[data-x="random"]']) await p.click(s);
    await sleep(800);
    await ready(p);
    const on = { caps: false, num: false, sym: false };
    const v = await shown(p);
    const wrong = checkRandom(v, 20, on);
    assert(!wrong, `${v}: ${wrong}`);
    await copyAndPaste(b, p);
  });

  // 3. Leaving while a new one is being made
  const settled = async (p) => {
    await until(p, `window.__qa.log.at(-1).done && Boolean(window.__qa.log.at(-1).value)`, 'the late answer to arrive');
    await sleep(900);
  };
  const leave = (name, act, screen, label) =>
    add(`${name} while a new one is being made: nothing is left`, async (p) => {
      await openGen(p);
      const title = await p.evalJs('document.title + location.href');
      await p.evalJs('window.__qa.delay = 900');
      await p.click(SEL.again);
      assert(await p.evalJs(`document.querySelector('[data-act="copyGen"]').disabled`), 'Copy is on while making a new one');
      await act(p);
      await until(p, screen, label);
      assert(!(await p.evalJs('window.__qa.log.at(-1).done')), 'the answer came too early to test this');
      await settled(p);
      await until(p, screen, `${label} after the late answer`);
      const vals = await takeResults(p);
      assert(vals.length >= 2, 'two results to look for');
      const looked = await noTrace(p, vals, name);
      assert((await p.evalJs('document.title + location.href')) === title, 'title or address changed');
      return `looked in ${looked.length} places`;
    });
  const HOME = `Boolean(document.getElementById('q')) && !document.getElementById('gout')`;
  const LOCKED = `Boolean(document.getElementById('uf')) && !document.getElementById('gout')`;
  const SETUP = `Boolean(document.getElementById('sf')) && !document.getElementById('gout')`;
  leave('Back', (p) => p.click(SEL.back), HOME, 'home');
  leave('Esc', (p) => p.key('Escape'), HOME, 'home');
  leave('Settings', (p) => p.click('[data-act="settings"]'), `Boolean(document.getElementById('theme')) && !document.getElementById('gout')`, 'Settings');
  leave('Lock button', (p) => p.click('[data-act="lock"]'), LOCKED, 'Locked');
  const otherPopup = async (p, act) => {
    const p2 = await b.openPopup();
    try {
      await until(p2, `Boolean(document.getElementById('q'))`, 'second popup');
      // The first popup asks for a new one only now, so that its answer is still on its way
      await p.evalJs(`(() => { window.__qa.delay = 4000; document.querySelector('[data-act="again"]').click(); })()`);
      await act(p2);
    } finally {
      await p2.close();
      await p.front();
    }
  };
  leave('Lock from another popup', (p) => otherPopup(p, async (p2) => {
    await p2.click('[data-act="lock"]');
    await until(p2, LOCKED, 'second popup Locked');
  }), LOCKED, 'Locked');
  leave('Sign-out from another popup', (p) => otherPopup(p, async (p2) => {
    await p2.click('[data-act="settings"]');
    await until(p2, `Boolean(document.querySelector('[data-act="signOut"]'))`, 'Settings in second popup');
    await p2.click('[data-act="signOut"]');
    await until(p2, SETUP, 'second popup signed out');
  }), SETUP, 'the sign-in screen');
  leave('Settings then Sign out', async (p) => {
    await p.click('[data-act="settings"]');
    await until(p, `Boolean(document.querySelector('[data-act="signOut"]'))`, 'Settings');
    await p.click('[data-act="signOut"]');
  }, SETUP, 'the sign-in screen');
  add('closing while a new one is being made: nothing is left', async (p) => {
    await openGen(p);
    await p.evalJs('window.__qa.delay = 700');
    await p.click(SEL.again);
    await until(p, 'Boolean(window.__qa.log.at(-1).value)', 'an answer on its way');
    const vals = await takeResults(p);
    await p.close();
    await sleep(1000);
    const p2 = await b.openPopup();
    try {
      await until(p2, HOME, 'a fresh popup on home');
      const looked = await noTrace(p2, vals, 'closing');
      await openGen(p2);
      assert(!vals.includes(await shown(p2)), 'the old result came back');
      assert((await sliderValue(p2)) === 20, 'starts at 20 again');
      return `looked in ${looked.length} places`;
    } finally {
      await takeResults(p2);
      await p2.close();
    }
  });

  // 4. Return to where you were
  const place = (p) => p.evalJs(`(() => ({ q: document.getElementById('q')?.value, on: document.querySelector('#site-accts .acct.on')?.dataset.itemId ?? null, siteCur: document.querySelector('#site-accts .acct.cur')?.dataset.itemId ?? null, row: document.querySelector('#list .row.cur')?.dataset.itemId ?? null, tab: document.querySelector('[role=tab][aria-selected=true]')?.id ?? null, top: document.getElementById('list')?.scrollTop, focus: document.activeElement?.id }))()`);
  const same = (a, z, label) => assert(JSON.stringify(a) === JSON.stringify(z), `${label}: before ${JSON.stringify(a)}, after ${JSON.stringify(z)}`);
  const search = async (p, text) => {
    await p.click('#q');
    await p.evalJs(`(() => { const q = document.getElementById('q'); q.value = ${JSON.stringify(text)}; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await until(p, `document.querySelectorAll('#list .row').length >= 5 && Boolean(document.querySelector('#list .row.cur')) && !document.querySelector('#site-accts')`, 'search results');
  };
  const syncNow = async (p) => {
    const n = server.getSyncCalls();
    await p.click('[data-act="sync"]');
    await footSays(p, 'Up to date');
    assert(server.getSyncCalls() > n, 'no sync reached the server');
  };
  const addLogin = async (id, name, uri) => {
    server.dirty = true;
    const c = await server.buildLoginCipher({ id, name, username: `${id}@made-up.example`, password: `Pw-${id}!`, uri });
    server.acct1.ciphers = [...server.acct1.ciphers, c];
  };
  const dropLogin = (id) => {
    server.dirty = true;
    server.acct1.ciphers = server.acct1.ciphers.filter((c) => c.id !== id);
  };
  const nameOf = (p) => p.evalJs(`document.querySelector('.ttl h1')?.textContent ?? null`);

  for (const how of ['Esc', 'Back']) {
    const go = (p) => (how === 'Esc' ? p.key('Escape') : p.click(SEL.back));
    add(`${how} returns to the search and its highlighted login`, async (p) => {
      await search(p, 'Service');
      for (let i = 0; i < 3; i++) await p.key('ArrowDown');
      const a = await place(p);
      assert(a.row && a.q === 'Service', JSON.stringify(a));
      await openGen(p);
      await go(p);
      await until(p, HOME, 'home');
      await sleep(400);
      same(a, await place(p), 'place');
      await p.key('Enter');
      await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'the login opens with Enter');
      assert((await nameOf(p)) === `Service ${a.row.slice(-2)}`, `Enter opened ${await nameOf(p)}, highlighted was ${a.row}`);
    });
    add(`${how} returns to the highlighted login for this site`, async (p) => {
      await p.click('#q');
      await p.key('ArrowDown');
      await p.key('ArrowDown');
      const a = await place(p);
      assert(a.on === DATA.siteB.id, JSON.stringify(a));
      await openGen(p);
      await go(p);
      await until(p, HOME, 'home');
      await sleep(400);
      same(a, await place(p), 'place');
      await p.click('[data-act="copyHome"][data-kind="password"]');
      await sleep(300);
      assert((await readClipboard(b, p)) === DATA.siteB.password, 'home Copy gave another login');
    });
    add(`${how} returns to the open item`, async (p) => {
      await p.click(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
      await until(p, `document.querySelector('.ttl h1')?.textContent === ${JSON.stringify(DATA.siteA.name)} && Boolean(document.querySelector('[data-act="copyDetail"]')) && /\\d{3} \\d{3}/.test(document.getElementById('detail-totp-code')?.textContent ?? '')`, 'the item with its 2FA code');
      await openGen(p);
      await go(p);
      await until(p, `document.querySelector('.ttl h1')?.textContent === ${JSON.stringify(DATA.siteA.name)} && Boolean(document.querySelector('[data-act="copyDetail"]'))`, 'the same item with its fields');
      assert(!(await p.evalJs(`Boolean(document.getElementById('gout'))`)), 'generator is gone');
    });
  }
  add('Back returns to the tab and scroll position of the list, and to Settings', async (p) => {
    await p.click('#tab-logins');
    await p.evalJs(`document.getElementById('list').scrollTop = 500`);
    await sleep(250);
    const a = await place(p);
    assert(a.top > 100, JSON.stringify(a));
    await openGen(p);
    await p.click(SEL.back);
    await until(p, HOME, 'home');
    await sleep(300);
    const z = await place(p);
    assert(a.tab === z.tab && Math.abs(a.top - z.top) < 3, `before ${JSON.stringify(a)}, after ${JSON.stringify(z)}`);
    await p.click('[data-act="settings"]');
    await until(p, `Boolean(document.getElementById('theme'))`, 'Settings');
    await openGen(p);
    await p.key('Escape');
    await until(p, `Boolean(document.getElementById('theme'))`, 'Settings again');
  });
  add('"New password" on a site without a login opens the screen, and Back returns there', async (p) => {
    await p.evalJs(`window.__qa.setUrl('https://nothing-saved.example/')`);
    await until(p, `Boolean(document.querySelector('#site-slot [data-act="gen"]'))`, 'the New password button');
    await p.click('#site-slot [data-act="gen"]');
    await ready(p);
    await copyAndPaste(b, p);
    await p.click(SEL.back);
    await until(p, `Boolean(document.querySelector('#site-slot [data-act="gen"]'))`, 'the same site');
  });

  // With a sync while the generator is open
  add('sync keeps the result on screen, with no new request, and Copy works', async (p) => {
    await openGen(p);
    const v = await shown(p);
    const n = await p.evalJs('window.__qa.log.length');
    await syncNow(p);
    assert((await shown(p)) === v && (await p.evalJs('window.__qa.log.length')) === n, 'the result changed');
    await copyAndPaste(b, p);
    const p2 = await b.openPopup();
    await until(p2, HOME, 'second popup');
    await syncNow(p2);
    await p2.close();
    await p.front();
    await sleep(600);
    assert((await shown(p)) === v && (await p.evalJs('window.__qa.log.length')) === n, 'a sync from another popup changed the result');
  });
  add('sync while a new one is being made still ends on the newest', async (p) => {
    await openGen(p);
    await p.evalJs('window.__qa.delay = 1200');
    await p.click(SEL.again);
    await syncNow(p);
    await ready(p);
    await copyAndPaste(b, p);
  });
  const viaGen = { open: openGen, leave: (p) => p.click(SEL.back) };
  const viaSettings = {
    open: async (p) => {
      await p.click('[data-act="settings"]');
      await until(p, `Boolean(document.getElementById('theme'))`, 'Settings');
    },
    leave: (p) => p.click(SEL.back),
  };
  const viaItem = {
    open: async (p) => {
      await p.key('Enter');
      await until(p, `Boolean(document.querySelector('[data-act="copyDetail"]'))`, 'an open item');
    },
    leave: (p) => p.click(SEL.back),
  };
  const syncElsewhere = async (p) => {
    const p2 = await b.openPopup();
    await until(p2, HOME, 'second popup');
    await syncNow(p2);
    await p2.close();
    await p.front();
    await sleep(700);
  };
  const setups = {
    search: async (p) => {
      await search(p, 'Service');
      for (let i = 0; i < 3; i++) await p.key('ArrowDown');
    },
    list: async (p) => {
      await p.click('#tab-logins');
      await p.click('#q');
      for (let i = 0; i < 6; i++) await p.key('ArrowDown');
    },
    'site logins': async (p) => {
      await p.click('#q');
      await p.key('ArrowDown');
      await p.key('ArrowDown');
    },
  };
  const added = {
    search: ['other-00', 'Service 00', 'https://svc00.example/login'],
    list: ['other-aa', 'Aardvark Club', 'https://aardvark.example/login'],
    'site logins': [DATA.site0.id, DATA.site0.name, DATA.site0.uri],
  };
  const NAMES = { [DATA.siteA.id]: DATA.siteA.name, [DATA.siteB.id]: DATA.siteB.name, [DATA.siteC.id]: DATA.siteC.name, 'other-00': 'Service 00', 'other-aa': 'Aardvark Club' };
  const nameFor = (id) => NAMES[id] ?? `Service ${id.slice(-2)}`;
  // Settings and an open item run the same steps as a comparison: they show whether a problem is new with the generator.
  for (const [tag, via, sync, info] of [
    ['generator, own sync', viaGen, syncNow, false],
    ['generator, sync from another popup', viaGen, syncElsewhere, false],
    ['COMPARISON Settings, own sync', viaSettings, syncNow, true],
    ['COMPARISON open item, own sync', viaItem, syncNow, true],
  ]) {
    for (const spot of Object.keys(setups)) {
      add(`${tag}: a login added above the highlighted one in ${spot}`, async (p) => {
        await setups[spot](p);
        const a = await place(p);
        const mark = (x) => (spot === 'site logins' ? x.on : x.row);
        assert(mark(a), `something is highlighted: ${JSON.stringify(a)}`);
        await via.open(p);
        await addLogin(...added[spot]);
        await sync(p);
        await via.leave(p);
        await until(p, HOME, 'home');
        await sleep(3000);
        const z = await place(p);
        const ids = await p.evalJs(`[...document.querySelectorAll('#site-accts .acct, #list .row')].map((r) => r.dataset.itemId)`);
        await p.shot(`${tag}-${spot}`.replace(/\W+/g, '-'));
        const wrong = [];
        if (z.q !== a.q) wrong.push(`search text "${a.q}" became "${z.q}"`);
        if (mark(z) !== mark(a)) wrong.push(`highlight moved from "${nameFor(mark(a))}" to "${mark(z) ? nameFor(mark(z)) : 'nothing'}"`);
        if (z.siteCur && z.siteCur !== z.on) wrong.push('two site logins are highlighted');
        if (!ids.includes(added[spot][0])) wrong.push(`the new login "${added[spot][1]}" is still missing after 3 s`);
        await p.click('#q');
        await p.key('Enter');
        await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
        const n = await nameOf(p);
        if (n !== nameFor(mark(a))) wrong.push(`Enter opens "${n}" instead of "${nameFor(mark(a))}"`);
        assert(wrong.length === 0, wrong.join('; '));
      }, { info });
    }
    if (via === viaItem) continue;
    add(`${tag}: the highlighted site login is removed`, async (p) => {
      await setups['site logins'](p);
      await via.open(p);
      dropLogin(DATA.siteB.id);
      await sync(p);
      await via.leave(p);
      await until(p, HOME, 'home');
      await sleep(900);
      const z = await place(p);
      assert(z.on && z.on !== DATA.siteB.id, `highlight after: ${JSON.stringify(z)}`);
      assert(!z.siteCur || z.siteCur === z.on, `two highlights: ${nameFor(z.on)} and ${nameFor(z.siteCur ?? '')}`);
      const curCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct.cur, #list .row.cur').length`);
      assert(curCount <= 1, `more than one highlight: ${curCount}`);
      await p.click('#q');
      await p.key('Enter');
      await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
      const n = await nameOf(p);
      assert(n === nameFor(z.on), `Enter opened "${n}", highlighted was "${nameFor(z.on)}"`);
    }, { info });
    if (via === viaGen) {
      add(`${tag}: the highlighted login in list is deleted`, async (p) => {
        await setups.list(p);
        const a = await place(p);
        assert(a.row, `something is highlighted: ${JSON.stringify(a)}`);
        const neighbourIds = await p.evalJs(`(() => { const ids = [...document.querySelectorAll('#list .row')].map((r) => r.dataset.itemId); const i = ids.indexOf(${JSON.stringify(a.row)}); return [ids[i - 1], ids[i + 1]].filter(Boolean); })()`);
        await via.open(p);
        dropLogin(a.row);
        await sync(p);
        await via.leave(p);
        await until(p, HOME, 'home');
        await sleep(900);
        const z = await place(p);
        const curCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct.cur, #list .row.cur').length`);
        assert(curCount <= 1, `more than one highlight: ${curCount}`);
        assert(z.row !== a.row, `deleted login ${a.row} is still highlighted`);
        assert(!neighbourIds.includes(z.row), `highlight moved to neighbour ${z.row}`);
        await p.click('#q');
        await p.key('Enter');
        await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
        const n = await nameOf(p);
        assert(n !== nameFor(a.row), `Enter opened deleted login "${n}"`);
        for (const nid of neighbourIds) assert(n !== nameFor(nid), `Enter opened neighbour "${n}" (${nid})`);
      }, { info });
      add(`${tag}: the highlighted login in search is deleted`, async (p) => {
        await setups.search(p);
        const a = await place(p);
        assert(a.row && a.row !== 'other-01', `something past the first result is highlighted: ${JSON.stringify(a)}`);
        const neighbourIds = await p.evalJs(`(() => { const ids = [...document.querySelectorAll('#list .row')].map((r) => r.dataset.itemId); const i = ids.indexOf(${JSON.stringify(a.row)}); return [ids[i - 1], ids[i + 1]].filter(Boolean); })()`);
        await via.open(p);
        dropLogin(a.row);
        await sync(p);
        await via.leave(p);
        await until(p, HOME, 'home');
        await sleep(900);
        const z = await place(p);
        const curCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct.cur, #list .row.cur').length`);
        assert(curCount <= 1, `more than one highlight: ${curCount}`);
        assert(z.row === 'other-01', `expected search highlight to fall back to first result "other-01", got ${JSON.stringify(z.row)}`);
        await p.click('#q');
        await p.key('Enter');
        await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
        const n = await nameOf(p);
        assert(n === 'Service 01', `Enter opened "${n}", expected "Service 01"`);
        for (const nid of neighbourIds) assert(n !== nameFor(nid), `Enter opened neighbour "${n}" (${nid})`);
      }, { info });
    }
  }
  add('sync while a search is open: keeps search and highlight, shows new row', async (p) => {
    await setups.search(p);
    const a = await place(p);
    assert(a.row && a.q === 'Service', JSON.stringify(a));
    await addLogin(...added.search);
    await syncNow(p);
    await sleep(600);
    const z = await place(p);
    const ids = await p.evalJs(`[...document.querySelectorAll('#list .row')].map((r) => r.dataset.itemId)`);
    const curCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct.cur, #list .row.cur').length`);
    assert(z.q === 'Service', `search text became "${z.q}"`);
    assert(ids.includes('other-00'), 'new login "Service 00" is missing after sync');
    assert(z.row === a.row, `highlight moved from ${a.row} to ${z.row}`);
    assert(curCount <= 1, `more than one highlight: ${curCount}`);
    await p.click('#q');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
    assert((await nameOf(p)) === nameFor(a.row), `Enter opened "${await nameOf(p)}" instead of "${nameFor(a.row)}"`);
  });
  add('generator, own sync: highlighted login moves from site section to list', async (p) => {
    await p.click('#tab-logins');
    await p.click('#q');
    await p.key('ArrowDown');
    await p.key('ArrowDown');
    const a = await place(p);
    assert(a.on === DATA.siteB.id, `expected siteB highlighted: ${JSON.stringify(a)}`);
    await openGen(p);
    dropLogin(DATA.siteB.id);
    server.acct1.ciphers.push(await server.buildLoginCipher({ ...DATA.siteB, uri: 'https://moved-away.example/login' }));
    await syncNow(p);
    await p.click(SEL.back);
    await until(p, HOME, 'home');
    await sleep(900);
    const z = await place(p);
    const siteIds = await p.evalJs(`[...document.querySelectorAll('#site-accts .acct')].map((r) => r.dataset.itemId)`);
    const listIds = await p.evalJs(`[...document.querySelectorAll('#list .row')].map((r) => r.dataset.itemId)`);
    const curCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct.cur, #list .row.cur').length`);
    assert(!siteIds.includes(DATA.siteB.id), 'moved login is still in site section');
    assert(listIds.includes(DATA.siteB.id), 'moved login is missing from list');
    assert(z.row === DATA.siteB.id, `highlight did not follow moved login to list: ${JSON.stringify(z)}`);
    assert(curCount <= 1, `more than one highlight: ${curCount}`);
    await p.click('#q');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens a login');
    assert((await nameOf(p)) === DATA.siteB.name, `Enter opened "${await nameOf(p)}", expected "${DATA.siteB.name}"`);
  });
  add('master password prompt open while a sync changes the rows', async (p) => {
    await p.click(`#site-accts [data-item-id="${DATA.siteC.id}"]`);
    await until(p, `document.querySelector('#site-accts .acct.on')?.dataset.itemId === ${JSON.stringify(DATA.siteC.id)}`, 'siteC selected');
    await p.click('[data-act="copyHome"][data-kind="password"]');
    await until(p, `Boolean(document.getElementById('hrf'))`, 'master password prompt');
    await addLogin(...added['site logins']);
    await syncNow(p);
    await sleep(600);
    assert(await p.evalJs(`Boolean(document.getElementById('hrf'))`), 'master password prompt closed on sync');
    const z = await place(p);
    assert(z.on === DATA.siteC.id, `selected login changed during prompt: ${JSON.stringify(z)}`);
    const siteIds = await p.evalJs(`[...document.querySelectorAll('#site-accts .acct')].map((r) => r.dataset.itemId)`);
    assert(siteIds.includes(DATA.site0.id), 'new site login missing after sync');
    await p.evalJs(`(() => { document.getElementById('hrmp').value = ${JSON.stringify(DATA.acct1Pass)}; document.getElementById('hrf').requestSubmit(); })()`);
    await sleep(400);
    assert((await readClipboard(b, p)) === DATA.siteC.password, 'master password prompt copied the wrong login');
  });
  add('search open, sync refreshes search, Enter while search answer is held back', async (p) => {
    await setups.search(p);
    const a = await place(p);
    assert(a.row && a.row !== 'other-01' && a.q === 'Service', `expected non-first search result highlighted: ${JSON.stringify(a)}`);
    await addLogin(...added.search);
    const before = await p.evalJs('window.__qa.searchCalls');
    await p.evalJs('window.__qa.searchDelay = 1200');
    await syncNow(p);
    await until(p, `window.__qa.searchCalls > ${before}`, 'the search refresh request to be sent');
    await p.click('#q');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens the highlighted login', 8000);
    const n = await nameOf(p);
    assert(n === nameFor(a.row), `Enter opened "${n}" instead of highlighted "${nameFor(a.row)}"`);
  });
  add('search open, sync deletes highlighted login, Enter while search answer is held back opens nothing', async (p) => {
    await setups.search(p);
    const a = await place(p);
    assert(a.row && a.row !== 'other-01' && a.q === 'Service', `expected non-first search result highlighted: ${JSON.stringify(a)}`);
    dropLogin(a.row);
    const before = await p.evalJs('window.__qa.searchCalls');
    await p.evalJs('window.__qa.searchDelay = 1200');
    await syncNow(p);
    await until(p, `window.__qa.searchCalls > ${before}`, 'the search refresh request to be sent');
    await p.click('#q');
    await p.key('Enter');
    await sleep(2000);
    const opened = await nameOf(p);
    assert(!opened, `Enter opened "${opened}" after the highlighted login was deleted`);
  });
  add('new search typed and Enter before answer with a sync in between opens first result', async (p) => {
    await addLogin(...added.search);
    const before = await p.evalJs('window.__qa.searchCalls');
    await p.evalJs('window.__qa.searchDelay = 1200');
    await p.click('#q');
    await p.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'Service'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await until(p, `window.__qa.searchCalls > ${before}`, 'initial search request');
    await syncNow(p);
    await p.click('#q');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens the first result after sync', 8000);
    const n = await nameOf(p);
    assert(n === 'Service 00', `Enter opened "${n}" instead of first result "Service 00"`);
  });
  add('search open, arrow key then Enter during sync refresh opens the newly highlighted login', async (p) => {
    await setups.search(p);
    const a = await place(p);
    assert(a.row && a.q === 'Service', `expected search result highlighted: ${JSON.stringify(a)}`);
    const nextRow = await p.evalJs(`(() => { const ids = [...document.querySelectorAll('#list .row')].map((r) => r.dataset.itemId); return ids[ids.indexOf(${JSON.stringify(a.row)}) + 1] ?? null; })()`);
    assert(nextRow, 'a row below the highlighted one');
    await addLogin(...added.search);
    const before = await p.evalJs('window.__qa.searchCalls');
    await p.evalJs('window.__qa.searchDelay = 1500');
    await syncNow(p);
    await until(p, `window.__qa.searchCalls > ${before}`, 'the search refresh request to be sent');
    await p.click('#q');
    await p.key('ArrowDown');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter opens the newly highlighted login', 8000);
    const n = await nameOf(p);
    assert(n === nameFor(nextRow), `Enter opened "${n}" instead of newly highlighted "${nameFor(nextRow)}"`);
  });
  add('sync removes the last login while site section is showing: nothing left to copy or open', async (p) => {
    await until(p, `document.querySelectorAll('#site-accts .acct').length === 3`, 'three site logins');
    server.dirty = true;
    server.acct1.ciphers = [];
    await syncNow(p);
    await sleep(900);
    const siteCount = await p.evalJs(`document.querySelectorAll('#site-accts .acct').length`);
    const copyButtons = await p.evalJs(`document.querySelectorAll('[data-act="copyHome"]').length`);
    const bodyText = await p.evalJs(`document.body.textContent`);
    assert(siteCount === 0, `expected 0 site logins, found ${siteCount}`);
    assert(copyButtons === 0, `expected 0 copy buttons, found ${copyButtons}`);
    for (const oldName of [DATA.siteA.name, DATA.siteB.name, DATA.siteC.name]) {
      assert(!bodyText.includes(oldName), `old site login "${oldName}" is still on screen`);
    }
    await p.click('#q');
    await p.key('Enter');
    await sleep(400);
    const opened = await nameOf(p);
    assert(!opened, `Enter opened "${opened}" on an empty vault`);
  });
  add('search with 0 results, sync adds matching login: Enter while held back opens nothing, then Enter opens it', async (p) => {
    await p.click('#q');
    await p.evalJs(`(() => { const q = document.getElementById('q'); q.value = 'Zebra'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await until(p, `document.querySelectorAll('#list .row').length === 0 && !document.querySelector('#site-accts')`, '0 search results');
    await sleep(300);
    await addLogin('other-zebra', 'Zebra Vault', 'https://zebra.example/login');
    const before = await p.evalJs('window.__qa.searchCalls');
    await p.evalJs('window.__qa.searchDelay = 1200');
    await syncNow(p);
    await until(p, `window.__qa.searchCalls > ${before}`, 'the search refresh request to be sent');
    await p.click('#q');
    await p.key('Enter');
    await sleep(2000);
    const early = await nameOf(p);
    assert(!early, `Enter while search answer was held back opened "${early}" instead of nothing`);
    await until(p, `document.querySelector('#list .row.cur')?.dataset.itemId === 'other-zebra'`, 'Zebra Vault highlighted after answer arrives');
    await p.click('#q');
    await p.key('Enter');
    await until(p, `Boolean(document.querySelector('.ttl h1'))`, 'Enter after answer opens the highlighted result');
    const n = await nameOf(p);
    assert(n === 'Zebra Vault', `Enter opened "${n}", expected "Zebra Vault"`);
  });
  add('open item renamed by a sync: Back shows the new name', async (p) => {
    await p.click(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
    await until(p, `Boolean(document.querySelector('[data-act="copyDetail"]'))`, 'the item');
    await openGen(p);
    dropLogin(DATA.siteA.id);
    server.acct1.ciphers.push(await server.buildLoginCipher({ ...DATA.siteA, name: 'Shop 1 Renamed' }));
    await syncNow(p);
    await p.click(SEL.back);
    await until(p, `document.querySelector('.ttl h1')?.textContent === 'Shop 1 Renamed' && Boolean(document.querySelector('[data-act="copyDetail"]'))`, 'the renamed item');
  });
  add('open item removed by a sync: Back says so', async (p) => {
    await p.click(`#site-accts [data-item-id="${DATA.siteA.id}"]`);
    await until(p, `Boolean(document.querySelector('[data-act="copyDetail"]'))`, 'the item');
    await openGen(p);
    dropLogin(DATA.siteA.id);
    await syncNow(p);
    await p.click(SEL.back);
    await until(p, `document.body.textContent.includes('Item not available')`, 'a clear message');
    await p.shot('item-removed');
  });

  // 5. Things that go wrong
  const refuse = `Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: () => Promise.reject(new DOMException('Write permission denied.', 'NotAllowedError')) })`;
  add('refused clipboard: clear message, clipboard unchanged, next Copy works', async (p) => {
    await openGen(p);
    await setClipboard(b, 'QA-MARKER');
    await p.front();
    await p.evalJs(refuse);
    const v = await shown(p);
    await p.click(SEL.copy);
    await footSays(p, 'Not copied. Press copy again.');
    assert(await p.evalJs(`document.querySelector('.foot .msg').getAttribute('role') === 'alert' && document.querySelector('[data-act="copyGen"]').textContent === 'Copy'`), 'shown as an alert, button does not say Copied');
    await p.shot('refused');
    assert((await readClipboard(b, p)) === 'QA-MARKER', 'the clipboard changed');
    assert((await shown(p)) === v, 'the result changed');
    await p.evalJs('delete navigator.clipboard.writeText');
    await copyAndPaste(b, p);
  });
  add('slow clipboard, then Another: no "copied" for the new result', async (p) => {
    await openGen(p);
    await p.evalJs(`(() => { const w = navigator.clipboard.writeText.bind(navigator.clipboard); Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async (t) => { await new Promise((r) => setTimeout(r, 500)); return w(t); } }); })()`);
    await p.click(SEL.copy);
    await p.click(SEL.again);
    await sleep(1000);
    assert(await p.evalJs(`document.querySelector('[data-act="copyGen"]').textContent === 'Copy' && !/copied/i.test(document.querySelector('.foot').textContent)`), 'the new result is marked as copied');
  });
  for (const mode of ['error', 'reject', 'empty']) {
    add(`generator answers with ${mode}: message, no old password, Try again works`, async (p) => {
      await openGen(p);
      const old = await shown(p);
      await setClipboard(b, 'QA-MARKER');
      await p.front();
      await p.evalJs(`window.__qa.mode = '${mode}'`);
      await p.click(SEL.again);
      await until(p, `document.getElementById('gout').textContent === ${JSON.stringify(FAILED)}`, 'the message');
      assert(await p.evalJs(`document.querySelector('[data-act="copyGen"]').disabled && document.querySelector('[data-act="again"]').textContent === 'Try again'`), 'Copy off and Try again shown');
      await p.click(SEL.copy);
      assert((await readClipboard(b, p)) === 'QA-MARKER', 'Copy still did something');
      await noTrace(p, [old], 'error screen');
      await sleep(900);
      assert((await p.evalJs(`document.getElementById('gen-sr').textContent`)) === FAILED, 'the message is not announced');
      if (mode === 'error') await p.shot('error');
      await p.evalJs(`window.__qa.mode = 'real'`);
      await p.click(SEL.again);
      await ready(p);
      assert((await copyAndPaste(b, p)) !== old, 'the old password came back');
    });
  }
  if (b.stopBackground) {
    add('background stopped, then Another, a switch and a drag: new results', async (p) => {
      await openGen(p);
      const seen = [await shown(p)];
      for (const act of [() => p.click(SEL.again), () => p.click('[data-g="sym"]'), () => p.key('ArrowRight')]) {
        if (seen.length === 3) await p.evalJs(`document.getElementById('len').focus()`);
        await b.stopBackground();
        await act();
        await sleep(50);
        await ready(p, 'a new result after the background stopped');
        const v = await copyAndPaste(b, p);
        assert(!seen.includes(v), 'an old result');
        seen.push(v);
      }
    });
    add('really broken word list after a stop: message, no old password, repair and Try again', async (p) => {
      await openGen(p);
      const old = await shown(p);
      try {
        breakGenerator(extDir);
        await b.stopBackground();
        await p.click(SEL.again);
        await until(p, `document.getElementById('gout').textContent === ${JSON.stringify(FAILED)}`, 'the message');
        assert(await p.evalJs(`document.querySelector('[data-act="copyGen"]').disabled`), 'Copy is off');
        await noTrace(p, [old], 'error screen');
      } finally {
        repairGenerator(extDir);
      }
      await p.click(SEL.again);
      await ready(p, 'a result after the repair');
      assert((await copyAndPaste(b, p)) !== old, 'old password');
    });
    add('real clipboard refusal (page not in front)', async (p) => {
      await openGen(p);
      await b.paste.front();
      await p.evalJs(`document.querySelector('[data-act="copyGen"]').click()`);
      await sleep(600);
      const says = await p.evalJs(`document.querySelector('.foot .msg').textContent`);
      await p.front();
      return `footer: ${says}`;
    }, { info: true });
  }

  // 6. Keyboard and screen reader
  const where = (p) => p.evalJs(`(() => { const e = document.activeElement; if (!e || e === document.body) return null; const c = getComputedStyle(e); return { id: e.id || e.dataset.act && (e.dataset.act + (e.dataset.x ? ':' + e.dataset.x : '')) || e.dataset.g || e.className || e.tagName, foot: Boolean(e.closest('.foot')), ring: (c.outlineStyle !== 'none' && parseFloat(c.outlineWidth) > 0) || c.boxShadow !== 'none', visible: e.matches(':focus-visible') }; })()`);
  add('keyboard only, from opening the popup to a pasted copy', async (p) => {
    let w = await where(p);
    assert(w?.id === 'q', `focus starts at ${JSON.stringify(w)}`);
    let tabs = 0;
    while (!(w?.id === 'gen' && w.foot) && tabs < 60) {
      await p.key('Tab');
      tabs++;
      w = await where(p);
    }
    assert(w?.id === 'gen', `the dice was not reached in ${tabs} Tab presses`);
    await p.key('Enter');
    await ready(p);
    assert((await where(p))?.id === 'copyGen', `focus after opening: ${JSON.stringify(await where(p))}`);
    await p.key('Enter');
    await footSays(p, 'Password copied');
    let v = await shown(p);
    assert((await readClipboard(b, p)) === v, 'first copy differs');
    const stops = [];
    for (let i = 0; i < 14; i++) {
      await p.key('Tab');
      const s = await where(p);
      if (!s) break;
      stops.push(s);
      if (i < 9) await p.shot(`focus-${i}-${s.id.replace(/\W/g, '')}`);
      if (s.id === 'settings') break;
    }
    const ids = stops.map((s) => s.id);
    for (const id of ['again', 'genKind:random', 'len', 'caps', 'num', 'sym', 'sync', 'gen', 'settings']) assert(ids.includes(id), `Tab does not reach ${id}: ${ids.join(' > ')}`);
    const noRing = stops.filter((s) => !s.ring).map((s) => s.id);
    assert(noRing.length === 0, `no visible focus mark on: ${noRing.join(', ')}`);
    const goTo = async (id) => {
      for (let i = 0; i < 16; i++) {
        if ((await where(p))?.id === id) return;
        await p.key('Tab', { shift: true });
      }
      throw new Error(`Shift+Tab does not reach ${id}`);
    };
    await goTo('sym');
    await p.key(' ');
    await until(p, `!document.querySelector('[data-g="sym"]').checked`, 'Space turns symbols off');
    await goTo('len');
    await p.key('End');
    await until(p, `document.getElementById('lenv').textContent === '64'`, 'End goes to 64');
    await p.key('ArrowLeft');
    await until(p, `document.getElementById('lenv').textContent === '63'`, 'arrow goes to 63');
    await goTo('genKind:random');
    await p.key('ArrowRight');
    await until(p, `document.getElementById('len').max === '8'`, 'arrow changes to Words');
    assert((await where(p))?.id === 'genKind:words', 'focus follows to Words');
    await p.key('ArrowLeft');
    await until(p, `document.getElementById('len').max === '64'`, 'arrow changes back');
    await ready(p);
    await goTo('copyGen');
    v = await shown(p);
    const wrong = checkRandom(v, 63, { caps: true, num: true, sym: false });
    assert(!wrong, wrong);
    await p.key(' ');
    await footSays(p, 'Password copied');
    assert((await readClipboard(b, p)) === v, 'second copy differs');
    await goTo('back');
    await p.key('Enter');
    await until(p, HOME, 'home');
    return `${tabs} Tab presses to the dice; then ${ids.join(' > ')}`;
  });
  add('held Enter on the dice does not copy on arrival', async (p) => {
    await setClipboard(b, 'QA-MARKER');
    await p.front();
    await p.evalJs(`document.querySelector('.foot [data-act="gen"]').focus()`);
    await p.hold('Enter', 25, 40);
    await ready(p);
    await sleep(300);
    const reps = await p.evalJs('window.__qa.repeats');
    assert(reps > 5, `the browser sent only ${reps} repeated keys, so this proves nothing`);
    assert((await readClipboard(b, p)) === 'QA-MARKER', 'a held Enter copied a password');
    return `${reps} repeated keys`;
  });
  add('screen reader text: what it holds, and when', async (p) => {
    await openGen(p);
    await sleep(1100);
    const v1 = await shown(p);
    let sr = await p.evalJs('window.__qa.sr');
    const said = (l) => l.filter((x) => x.text);
    assert(said(sr).length === 1 && said(sr)[0].text === v1, `after opening: ${JSON.stringify(sr)}`);
    assert(await p.evalJs(`document.getElementById('gen-sr').getAttribute('role') === 'status' && !document.getElementById('gout').hasAttribute('aria-live')`), 'one live region');
    const openAfter = said(sr)[0].after;
    // A slow drag: 14 steps with 120 ms between, all under the announcement delay
    await p.evalJs(`window.__qa.sr.length = 0`);
    const r = await p.evalJs(`(() => { const e = document.getElementById('len'); const r = e.getBoundingClientRect(); return { x: r.x, y: r.y + r.height / 2, w: r.width, f: (e.value - e.min) / (e.max - e.min) }; })()`);
    const at = (f) => ({ x: r.x + 10 + (r.w - 20) * f, y: r.y });
    await p.drag(Array.from({ length: 15 }, (_, i) => at(r.f + ((0.95 - r.f) * i) / 14)), 120);
    await sleep(1300);
    const v2 = await shown(p);
    sr = await p.evalJs('window.__qa.sr');
    assert(said(sr).length === 1 && said(sr)[0].text === v2, `during a drag: ${JSON.stringify(sr)}`);
    assert(said(sr)[0].after >= 500, `announced only ${said(sr)[0].after} ms after the last step`);
    const dragAfter = said(sr)[0].after;
    await p.evalJs(`window.__qa.sr.length = 0; window.__qa.delay = 500`);
    await p.click(SEL.again);
    assert((await p.evalJs(`document.getElementById('gen-sr').textContent`)) === '', 'the old result stays in the screen reader text while a new one is made');
    await ready(p);
    await sleep(3000);
    const still = (await p.evalJs(`document.getElementById('gen-sr').textContent`)) === (await shown(p));
    await p.click(SEL.copy);
    await footSays(p, 'Password copied');
    assert(await p.evalJs(`document.querySelector('.foot .msg').getAttribute('role') === 'status'`), 'copied message is a status');
    const inAttr = await p.evalJs(`(() => { const v = document.getElementById('gout').textContent; return [...document.querySelectorAll('*')].flatMap((e) => [...e.attributes]).filter((a) => a.value.includes(v)).map((a) => a.name); })()`);
    assert(inAttr.length === 0, `the result is in attributes: ${inAttr}`);
    let ax = `; page ${await p.evalJs('innerWidth + "x" + innerHeight')}`;
    if (p.axTree) {
      const t = await p.axTree();
      const has = (role, name) => t.find((n) => n.role === role && n.name === name);
      assert(has('slider', 'Length'), 'slider is called Length');
      for (const n of ['Capital letters', 'Numbers', 'Symbols']) assert(t.some((x) => ['checkbox', 'switch'].includes(x.role) && x.name === n), `switch ${n} has a name`);
      assert(has('radio', 'Random') && has('radio', 'Words') && has('radiogroup', 'Kind'), 'kinds have names');
      assert(t.some((x) => x.role === 'button' && x.name === 'Password generator') && t.some((x) => x.role === 'button' && /^Back/.test(x.name)), 'buttons have names');
      ax += `; slider value ${has('slider', 'Length').value}`;
    }
    return `announced ${openAfter} ms after opening, ${dragAfter} ms after the last drag step; ${still ? 'keeps the result until it is replaced or you leave' : 'empty again after 3 s'}${ax}`;
  });
  return list;
}

function filesWith(dir, values) {
  const hits = [];
  const needles = values.flatMap((v) => [Buffer.from(v, 'latin1'), Buffer.from(v, 'utf16le')]);
  let files = 0;
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) walk(f);
      else if (e.isFile()) {
        files++;
        const buf = fs.readFileSync(f);
        if (needles.some((n) => buf.includes(n))) hits.push(path.relative(dir, f));
      }
    }
  };
  walk(dir);
  return { files, hits };
}

async function runCase(c, b, server) {
  const t0 = Date.now();
  let p = null;
  let timer;
  try {
    p = await ensureHome(b, server);
    const note = await Promise.race([
      c.fn(p),
      new Promise((_, no) => {
        timer = setTimeout(() => no(new Error('case took longer than 100 s')), 100000);
      }),
    ]);
    const bad = await p.evalJs('window.__qa.bad').catch(() => []);
    assert(bad.length === 0, `while running: ${bad.slice(0, 3).join(' / ')}`);
    results.push({ name: c.name, status: 'PASS', info: c.info, note });
    console.log(`PASS  ${c.name}${note ? `\n      ${note}` : ''} [${Date.now() - t0} ms]`);
  } catch (e) {
    const page = p ? await p.evalJs(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 400)`).catch(() => '(page gone)') : '(no popup)';
    results.push({ name: c.name, status: 'FAIL', info: c.info, note: e.message });
    console.log(`FAIL  ${c.name}\n      ${e.message}\n      page: ${page}`);
    if (p) await p.shot(`FAIL-${results.length}`).catch(() => {});
  } finally {
    clearTimeout(timer);
    if (p) {
      await takeResults(p);
      await p.close();
    }
  }
}

async function main() {
  await loadCryptoHelper();
  const server = await startMockServer();
  server.base = [...server.acct1.ciphers];
  const launch = BNAME === 'chrome' ? launchChrome : launchFirefox;
  const tmp = (n) => fs.mkdtempSync(path.join(os.tmpdir(), `nk-gen-${n}-`));
  const extDir = makeExt();
  const prof = tmp('prof');
  let b = await launch(extDir, prof, server.pasteUrl);
  const only = (c) => !ONLY || c.name.includes(ONLY);
  const cases = buildCases(b, server, extDir);
  const mine = cases.filter((c, i) => i % SHARDS === SHARD - 1 && only(c));
  console.log(`part ${SHARD} of ${SHARDS}: ${mine.length} of ${cases.length} cases`);
  for (const c of mine) await runCase(c, b, server);

  await runCase({
    name: 'at the end: no result in stored data or console',
    fn: async (p) => {
      const all = [...made];
      const looked = await noTrace(p, all, 'at the end');
      const bg = b.backgroundLogs ? await b.backgroundLogs() : 'not read';
      const inLogs = all.filter((v) => [...b.logs, ...pageConsole].some((l) => l.includes(v) || l.includes(JSON.stringify(v).slice(1, -1))));
      assert(inLogs.length === 0, `${inLogs.length} results in the console`);
      return `${all.length} results; ${looked.join(', ')}; ${b.logs.length} console lines (${b.logs.filter((l) => !l.includes('QaCanary')).slice(0, 2).map((l) => l.slice(0, 160)).join(' | ')}); background console ${bg}`;
    },
  }, b, server);
  const plant = 'QaDiskCanary5519';
  const p = await b.openPopup();
  await p.evalJs(`(globalThis.browser || globalThis.chrome).storage.local.set({ qaDisk: '${plant}' }).then(() => true)`);
  await sleep(500);
  await b.close();
  await sleep(500);
  const unpasted = [...made].filter((v) => !pasted.has(v));
  const disk = filesWith(prof, unpasted);
  const planted = filesWith(prof, [plant]).hits.length;
  const r = { name: 'after closing the browser: no result in its files on disk', status: disk.hits.length ? 'FAIL' : 'PASS', note: `${unpasted.length} results that were never pasted, ${disk.files} files; planted text ${planted ? 'found' : 'NOT found, so this search proves little'}; ${disk.hits.join(', ')}` };
  results.push(r);
  console.log(`${r.status}  ${r.name}\n      ${r.note}`);

  if (SHARD === SHARDS) {
    // A browser in which the generator is broken from the start
    const ext2 = makeExt(true);
    b = await launch(ext2, tmp('prof2'), server.pasteUrl);
    await runCase({
      name: 'really broken word list from the start: message in both kinds, search still works, repair helps',
      fn: async (p2) => {
        await p2.click(SEL.dice);
        await until(p2, `document.getElementById('gout')?.textContent === ${JSON.stringify(FAILED)}`, 'the message');
        assert(await p2.evalJs(`document.querySelector('[data-act="copyGen"]').disabled && document.activeElement.dataset.act === 'again'`), 'Copy off, focus on Try again');
        await p2.shot('broken');
        await p2.click('[data-x="words"]');
        await until(p2, `document.getElementById('len').max === '8' && document.getElementById('gout').textContent === ${JSON.stringify(FAILED)}`, 'the message for words');
        await p2.click(SEL.back);
        await until(p2, `document.querySelectorAll('#site-accts .acct').length === 3`, 'site logins still work');
        repairGenerator(ext2);
        await p2.click(SEL.dice);
        await ready(p2, 'a result after the repair');
        await copyAndPaste(b, p2, true);
      },
    }, b, server);
    await b.close();
  }
  await server.close();

  const real = results.filter((x) => !x.info);
  const failed = real.filter((x) => x.status === 'FAIL');
  console.log(`\n==== ${BNAME} part ${SHARD}/${SHARDS}: ${real.length - failed.length} of ${real.length} passed ====`);
  for (const f of failed) console.log(`FAIL  ${f.name}\n      ${f.note}`);
  for (const f of results.filter((x) => x.info)) console.log(`(comparison only) ${f.status}  ${f.name}\n      ${f.note ?? ''}`);
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## ${BNAME} part ${SHARD}/${SHARDS}: ${real.length - failed.length} of ${real.length} passed\n\n${results.map((x) => `- ${x.status}${x.info ? ' (comparison only)' : ''}: ${x.name}`).join('\n')}\n`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
