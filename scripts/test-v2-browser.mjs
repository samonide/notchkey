// Cloud browser QA suite for notchkey v2 + v2.5 flows (Chrome + Firefox):
// - Inline autofill (opt-in via host_permissions fallback on already-open tab without reload,
//   standard login + autofocused input, CAPTCHA sibling, autocomplete="off", form-less 2-column
//   no-bleed, per-site pause, click-to-fill, zero secret plaintext in DOM / closed shadow / messages)
// - Auto-save & update prompts (login save, signup save, password-change update, Never for this
//   site suppression, autofill-unchanged suppression, zero secret echoed to page / shadow / messages)
// - Custom PIN unlock (6+ char set, wrong PIN decrement, default restart-lock ON across restart,
//   PIN unlock with restart-lock OFF, 5th wrong PIN wipes PIN wrap/meta + writes OPFS tombstone
//   so restoring old storage across restart cannot resurrect the wiped PIN; vault remains intact)
//
// Usage: node scripts/test-v2-browser.mjs --browser chrome|firefox
// Runs in GitHub Actions cloud CI (not locally).

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import * as esbuild from 'esbuild';
import { registerRealAccount } from './qa/real-accounts.mjs';
import { KDF, waitForServer } from './qa/seed.mjs';
import { BiDi, CDP, CHROME_BIN, FIREFOX_BIN, sleep, unwrapBiDiValue } from './test-browsers.mjs';

const { browser } = parseArgs({ options: { browser: { type: 'string', default: 'chrome' } } }).values;
assert(browser === 'chrome' || browser === 'firefox', `Unsupported --browser: ${browser}`);

const ROOT = path.resolve(import.meta.dirname, '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OPFS_PIN_WIPE_FILE = 'nk-pin-wipe';
const EXT_ID_FF = 'notchkey@notchkey.example';
const EXT_UUID_FF = '44445555-6666-7777-8888-9999aaaabbbb';

// Made-up demo secrets only. Never logged.
const INLINE_USER = 'mira.inline@example.test';
const INLINE_PASS = 'DemoPw-Inline-9x!';
const AS_LOGIN_USER = 'nova.login@example.test';
const AS_LOGIN_PASS = 'DemoPw-Login-7k!';
const AS_SIGNUP_USER = 'ren.signup@example.test';
const AS_SIGNUP_PASS = 'DemoPw-Signup-5q!';
const AS_CHANGED_PASS = 'DemoPw-Changed-3m!';
const AS_NEVER_USER = 'ivy.never@example.test';
const AS_NEVER_PASS = 'DemoPw-Never-2w!';
const DEMO_PIN = '482917';
const WRONG_PIN = '999991';
const ALL_SECRET_PASSWORDS = [
  INLINE_PASS,
  AS_LOGIN_PASS,
  AS_SIGNUP_PASS,
  AS_CHANGED_PASS,
  AS_NEVER_PASS,
];
const ALL_FULL_USERNAMES = [
  INLINE_USER,
  AS_LOGIN_USER,
  AS_SIGNUP_USER,
  AS_NEVER_USER,
];

const bundleOut = path.join(ROOT, 'out', 'test-v2-browser-bundle.mjs');
const CRYPTO_MODS = ['src/crypto/bytes', 'src/crypto/kdf', 'src/crypto/enc-v1', 'src/crypto/cose', 'tests/v2-account-keys'];
await esbuild.build({
  stdin: { contents: CRYPTO_MODS.map((m) => `export * from './${m}.ts';`).join('\n'), resolveDir: ROOT, loader: 'ts' },
  bundle: true,
  format: 'esm',
  platform: 'node',
  packages: 'external',
  outfile: bundleOut,
});
const app = await import(bundleOut);
await waitForServer(VW_URL);

// Local HTTPS fixture pages (inline fill requires HTTPS to avoid the plain-HTTP popup warning gate).
function pageHtml(title, body, script = '') {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${title}</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 40px; background: #fafaf8; color: #1e1d19; }
  .card { max-width: 340px; padding: 20px; border: 1px solid #d4d1c9; border-radius: 8px; background: #fff; }
  .cols { display: flex; gap: 36px; align-items: flex-start; }
  label { display: block; font-size: 13px; margin: 10px 0 4px; }
  input { display: block; width: 280px; height: 38px; padding: 0 36px 0 10px; box-sizing: border-box; font-size: 14px; border: 1px solid #bdbab2; border-radius: 6px; }
  button { margin-top: 14px; height: 38px; padding: 0 18px; font-size: 14px; border-radius: 6px; border: 1px solid #1e1d19; background: #1e1d19; color: #fff; cursor: pointer; }
  .captcha { margin-top: 10px; padding: 8px; border: 1px dashed #9a968e; font-size: 12px; color: #555; }
</style>
</head>
<body>
<h1>${title}</h1>
${body}
${script ? `<script>${script}</script>` : ''}
</body>
</html>`;
}

function makeFixtures() {
  const spaTransition = (formId) => `
    document.getElementById(${JSON.stringify(formId)}).addEventListener('submit', (e) => {
      e.preventDefault();
      window.__submitted = {
        u: (document.querySelector('[data-role="u"]')?.value || ''),
        p: (document.querySelector('[data-role="p"]')?.value || ''),
      };
      e.target.remove();
      const d = document.createElement('div');
      d.id = 'done';
      d.textContent = 'Signed in';
      document.body.appendChild(d);
      history.pushState({}, '', '/dashboard');
    });
  `;
  return {
    '/login': pageHtml(
      'Standard Login',
      `<form id="f" class="card">
        <label for="u">Email</label>
        <input id="u" name="username" type="email" autocomplete="username" autofocus>
        <label for="p">Password</label>
        <input id="p" name="password" type="password" autocomplete="current-password">
        <button id="submit-btn" type="submit">Sign in</button>
      </form>`,
      `document.getElementById('f').addEventListener('submit', (e) => {
        e.preventDefault();
        window.__submitted = { u: u.value, p: p.value };
        e.target.remove();
        const d = document.createElement('div');
        d.id = 'done';
        d.textContent = 'Signed in';
        document.body.appendChild(d);
        history.pushState({}, '', '/dashboard');
      });`,
    ),
    '/captcha': pageHtml(
      'Captcha Sibling Login',
      `<form id="f" class="card">
        <label for="u">Email</label>
        <input id="u" name="username" type="email" autocomplete="username">
        <label for="p">Password</label>
        <input id="p" name="password" type="password" autocomplete="current-password">
        <div class="g-recaptcha captcha" data-sitekey="demo-sitekey">reCAPTCHA placeholder</div>
        <div class="cf-turnstile captcha" data-sitekey="demo-turnstile">Turnstile placeholder</div>
        <button id="submit-btn" type="submit">Log in</button>
      </form>`,
    ),
    '/ac-off': pageHtml(
      'Autocomplete Off Login',
      `<form id="f" class="card">
        <label for="u">User</label>
        <input id="u" name="user" type="text" autocomplete="off">
        <label for="p">Password</label>
        <input id="p" name="password" type="password" autocomplete="off">
        <button id="submit-btn" type="submit">Continue</button>
      </form>`,
    ),
    '/two-col': pageHtml(
      'Form-less Two Column',
      `<div class="cols">
        <div id="login-col" class="card">
          <h2>Login</h2>
          <label for="lu">Email</label>
          <input id="lu" name="login_email" type="email" autocomplete="username">
          <label for="lp">Password</label>
          <input id="lp" name="login_password" type="password" autocomplete="current-password">
          <button id="login-btn" type="button">Sign in</button>
        </div>
        <div id="signup-col" class="card">
          <h2>Create account</h2>
          <label for="su">Email</label>
          <input id="su" name="signup_email" type="email" autocomplete="email">
          <label for="sp1">New password</label>
          <input id="sp1" name="new_password" type="password" autocomplete="new-password">
          <label for="sp2">Confirm password</label>
          <input id="sp2" name="confirm_password" type="password" autocomplete="new-password">
          <button id="signup-btn" type="button">Create</button>
        </div>
      </div>`,
    ),
    '/autosave-login': pageHtml(
      'Autosave Login',
      `<form id="f" class="card">
        <label for="u">Email</label>
        <input id="u" data-role="u" name="username" type="email" autocomplete="username">
        <label for="p">Password</label>
        <input id="p" data-role="p" name="password" type="password" autocomplete="current-password">
        <button id="submit-btn" type="submit">Sign in</button>
      </form>`,
      spaTransition('f'),
    ),
    '/autosave-signup': pageHtml(
      'Autosave Signup',
      `<form id="f" class="card">
        <label for="u">Email</label>
        <input id="u" data-role="u" name="email" type="email" autocomplete="email">
        <label for="p1">New password</label>
        <input id="p1" data-role="p" name="new_password" type="password" autocomplete="new-password">
        <label for="p2">Confirm password</label>
        <input id="p2" name="confirm_password" type="password" autocomplete="new-password">
        <button id="submit-btn" type="submit">Create account</button>
      </form>`,
      spaTransition('f'),
    ),
    '/autosave-change': pageHtml(
      'Autosave Password Change',
      `<form id="f" class="card">
        <label for="cp">Current password</label>
        <input id="cp" name="current_password" type="password" autocomplete="current-password">
        <label for="np1">New password</label>
        <input id="np1" data-role="p" name="new_password" type="password" autocomplete="new-password">
        <label for="np2">Confirm new password</label>
        <input id="np2" name="confirm_new_password" type="password" autocomplete="new-password">
        <button id="submit-btn" type="submit">Update password</button>
      </form>`,
      spaTransition('f'),
    ),
    '/dashboard': pageHtml('Dashboard', '<div id="done">Welcome back</div>'),
  };
}

function startFixtureServer(dir) {
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
      '-keyout', key, '-out', cert,
    ],
    { stdio: 'ignore' },
  );
  const fixtures = makeFixtures();
  const server = https.createServer(
    { key: fs.readFileSync(key), cert: fs.readFileSync(cert) },
    (req, res) => {
      const pathname = new URL(req.url || '/', 'https://127.0.0.1').pathname;
      const body = fixtures[pathname];
      if (!body) {
        res.writeHead(404).end('Not found');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(body);
    },
  );
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        origin: `https://127.0.0.1:${port}`,
        close: () => {
          server.closeAllConnections?.();
          server.close();
        },
      });
    });
  });
}

// Temp-copy-only spy shims (never committed to src/ or dist/).
// - Captures every real background -> content wire message on nk-inline & nk-autosave.
// - Reports closed Shadow DOM text & button rects from isolated world (attachShadow still uses mode:'closed').
// - Routes tabs.query({ active: true }) to the open https://127.0.0.1 fixture tab when popup.html is open as a tab.
const BG_SPY_PREFIX = `
(() => {
  const _api = globalThis.browser ?? globalThis.chrome;
  if (!_api?.runtime) return;
  const _rt = _api.runtime;
  const _captured = [];
  const _inbound = [];
  const _shadows = { inline: null, autosave: null };
  const _extBase = _rt.getURL('');
  const _isExt = (s) => typeof s?.url === 'string' && s.url.startsWith(_extBase);

  if (_rt.onConnect?.addListener) {
    const _origOnConnect = _rt.onConnect.addListener.bind(_rt.onConnect);
    _rt.onConnect.addListener = (cb) => _origOnConnect((port) => {
      if (port && (port.name === 'nk-inline' || port.name === 'nk-autosave')) {
        if (typeof port.postMessage === 'function') {
          const origPost = port.postMessage.bind(port);
          port.postMessage = (msg) => {
            try { _captured.push({ port: port.name, msg: JSON.parse(JSON.stringify(msg)) }); } catch {}
            return origPost(msg);
          };
        }
        if (port.onMessage?.addListener) {
          const origOnMsg = port.onMessage.addListener.bind(port.onMessage);
          port.onMessage.addListener = (msgCb) => origOnMsg((msg) => {
            try {
              if (msg && typeof msg === 'object' && typeof msg.t === 'string') {
                _inbound.push({ port: port.name, t: msg.t });
              }
            } catch {}
            return msgCb(msg);
          });
        }
      }
      return cb(port);
    });
  }

  const _origOnMessage = _rt.onMessage.addListener.bind(_rt.onMessage);
  _rt.onMessage.addListener = (cb) => _origOnMessage((msg, sender, sendResponse) => {
    if (msg && typeof msg === 'object' && typeof msg.type === 'string' && msg.type.startsWith('__qa')) {
      if (msg.type === '__qaShadowReport' && sender?.frameId === 0 && typeof sender?.tab?.url === 'string') {
        if (msg.kind === 'inline' || msg.kind === 'autosave') {
          _shadows[msg.kind] = {
            tag: msg.tag,
            text: msg.text,
            styleDisplay: msg.styleDisplay || '',
            stack: msg.stack ?? null,
            buttons: msg.buttons,
            at: Date.now(),
          };
        }
        sendResponse({ ok: true });
        return true;
      }
      if (!_isExt(sender)) return false;
      if (msg.type === '__qaGetCaptured') {
        sendResponse({ ok: true, msgs: _captured.slice(), inbound: _inbound.slice(), shadows: { ..._shadows } });
        return true;
      }
      if (msg.type === '__qaClearCaptured') {
        _captured.length = 0;
        _inbound.length = 0;
        _shadows.inline = null;
        _shadows.autosave = null;
        sendResponse({ ok: true });
        return true;
      }
      sendResponse({ ok: false });
      return true;
    }
    return cb(msg, sender, sendResponse);
  });

  if (_api.tabs?.query) {
    const _origQuery = _api.tabs.query.bind(_api.tabs);
    _api.tabs.query = async (queryInfo) => {
      const res = await _origQuery(queryInfo);
      if (queryInfo?.active) {
        const nonExt = res.filter((t) => typeof t?.url === 'string' && /^https?:\\/\\//i.test(t.url));
        if (nonExt.length === 0) {
          const all = await _origQuery({});
          const fix = all.find((t) => typeof t?.url === 'string' && t.url.startsWith('https://127.0.0.1:'));
          if (fix) return [fix];
        }
      }
      return res;
    };
  }
})();
`;

function makeContentSpy(kind) {
  return `
(() => {
  const _api = globalThis.browser ?? globalThis.chrome;
  if (!_api?.runtime?.sendMessage) return;
  const _origAttach = Element.prototype.attachShadow;
  let _timer = null;
  let _obs = null;
  const _report = (el, sr) => {
    try {
      const btns = [...sr.querySelectorAll('button')].map((b) => {
        const r = b.getBoundingClientRect();
        const hr = el.getBoundingClientRect();
        const card = b.closest('[data-dwell]');
        return {
          text: (b.textContent || '').trim(),
          ariaLabel: b.getAttribute('aria-label') || '',
          cls: b.className || '',
          x: Math.round(r.left + r.width / 2),
          y: Math.round(r.top + r.height / 2),
          w: Math.round(r.width),
          h: Math.round(r.height),
          hostRect: { l: Math.round(hr.left), t: Math.round(hr.top), w: Math.round(hr.width), h: Math.round(hr.height) },
          hostCss: el.getAttribute('style') || '',
          vw: window.innerWidth,
          vh: window.innerHeight,
          sy: Math.round(window.scrollY || 0),
          dwell: Boolean(card),
          inert: b.hasAttribute('inert') || Boolean(b.closest('[inert]')),
        };
      });
      const stackEl = sr.querySelector('.nk-stack');
      const styleEl = sr.querySelector('style');
      const stackRect = stackEl ? stackEl.getBoundingClientRect() : null;
      const stack = stackEl ? {
        role: stackEl.getAttribute('role') || '',
        ariaLive: stackEl.getAttribute('aria-live') || '',
        cardCount: stackEl.querySelectorAll('.nk-card').length,
        width: stackRect ? Math.round(stackRect.width) : 0,
        maxWidth: getComputedStyle(stackEl).maxWidth || '',
      } : null;
      _api.runtime.sendMessage({
        type: '__qaShadowReport',
        kind: ${JSON.stringify(kind)},
        tag: el.tagName.toLowerCase(),
        text: (sr.textContent || '').trim(),
        styleDisplay: styleEl ? getComputedStyle(styleEl).display : '',
        stack,
        buttons: btns,
      }).catch(() => {});
    } catch {}
  };
  const _schedule = (el, sr) => {
    if (_timer) clearTimeout(_timer);
    _timer = setTimeout(() => { _timer = null; _report(el, sr); }, 40);
  };
  Element.prototype.attachShadow = function(init) {
    const sr = _origAttach.call(this, init);
    if (this.tagName && this.tagName.toLowerCase().startsWith('nk-ui-')) {
      _obs?.disconnect();
      _obs = new MutationObserver(() => _schedule(this, sr));
      _obs.observe(sr, { childList: true, subtree: true, characterData: true, attributes: true });
      _schedule(this, sr);
    }
    return sr;
  };
})();
`;
}

const POPUP_TABS_SHIM = `
(() => {
  const _api = globalThis.browser ?? globalThis.chrome;
  if (!_api?.tabs?.query) return;
  const _origQuery = _api.tabs.query.bind(_api.tabs);
  _api.tabs.query = async (queryInfo) => {
    const res = await _origQuery(queryInfo);
    if (queryInfo?.active) {
      const nonExt = res.filter((t) => typeof t?.url === 'string' && /^https?:\\/\\//i.test(t.url));
      if (nonExt.length === 0) {
        const all = await _origQuery({});
        const fix = all.find((t) => typeof t?.url === 'string' && t.url.startsWith('https://127.0.0.1:'));
        if (fix) return [fix];
      }
    }
    return res;
  };
})();
`;

function prepareExtensionCopy(extDir) {
  fs.cpSync(path.join(ROOT, 'dist', browser), extDir, { recursive: true });
  // Keep manifest.json host_permissions untouched so PR #70's host_permissions fallback is tested verbatim.
  const bgPath = path.join(extDir, 'background.js');
  const ffOpenPopup =
    browser === 'firefox'
      ? "\n;(async()=>{const u=browser.runtime.getURL('popup.html');const t=await browser.tabs.query({});if(!t.some((x)=>x.url===u))await browser.tabs.create({url:u});})().catch(()=>{});\n"
      : '';
  fs.writeFileSync(bgPath, BG_SPY_PREFIX + fs.readFileSync(bgPath, 'utf8') + ffOpenPopup);
  const inlinePath = path.join(extDir, 'content-inline.js');
  fs.writeFileSync(inlinePath, makeContentSpy('inline') + fs.readFileSync(inlinePath, 'utf8'));
  const autosavePath = path.join(extDir, 'content-autosave.js');
  fs.writeFileSync(autosavePath, makeContentSpy('autosave') + fs.readFileSync(autosavePath, 'utf8'));
  const popupPath = path.join(extDir, 'popup.js');
  fs.writeFileSync(popupPath, POPUP_TABS_SHIM + fs.readFileSync(popupPath, 'utf8'));
}

function makePageHelpers(evalJs, clickAtImpl, activateImpl, navigateImpl) {
  const page = {
    eval: evalJs,
    clickAt: clickAtImpl,
    activate: activateImpl,
    navigate: navigateImpl,
    async wait(expr, timeoutMs = 10000) {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        try {
          if (await evalJs('Boolean(' + expr + ')')) return true;
        } catch {}
        await sleep(60);
      }
      throw new Error('Timed out waiting for: ' + expr);
    },
    async waitForSelector(selector, timeoutMs = 10000) {
      await page.wait('document.querySelector(' + JSON.stringify(selector) + ')', timeoutMs);
    },
    async fill(selector, value) {
      await page.waitForSelector(selector);
      await evalJs(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        el.focus();
        el.value = ${JSON.stringify(value)};
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
    },
    async click(selector) {
      await page.waitForSelector(selector);
      await evalJs(`document.querySelector(${JSON.stringify(selector)}).click()`);
    },
    async trustedClick(selector) {
      await page.waitForSelector(selector);
      const pt = await evalJs(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        el.scrollIntoView({ block: 'center', inline: 'center' });
        const r = el.getBoundingClientRect();
        return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), vw: window.innerWidth, vh: window.innerHeight };
      })()`);
      await clickAtImpl(pt.x, pt.y);
    },
  };
  return page;
}

class ChromeHarness {
  constructor(extDir, profileDir) {
    this.extDir = extDir;
    this.profileDir = profileDir;
    this.proc = null;
    this.cdp = null;
    this.extId = null;
    this.popup = null;
    this.fixture = null;
  }

  async launch() {
    if (!CHROME_BIN) throw new Error('Chromium binary not found');
    const proc = spawn(
      CHROME_BIN,
      [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--no-first-run',
        '--no-default-browser-check',
        '--ignore-certificate-errors',
        '--remote-debugging-port=0',
        `--user-data-dir=${this.profileDir}`,
        '--enable-unsafe-extension-debugging',
        '--window-size=1280,900',
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const deadline = Date.now() + 20_000;
    while (!wsUrl && Date.now() < deadline) await sleep(50);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Chromium did not start');
    }
    this.cdp = new CDP(wsUrl);
    await this.cdp.open();
    const { id: extId } = await this.cdp.send('Extensions.loadUnpacked', { path: this.extDir });
    this.extId = extId;
    let sw = null;
    for (let i = 0; i < 100 && !sw; i++) {
      const { targetInfos } = await this.cdp.send('Target.getTargets');
      sw = targetInfos.find((t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`);
      if (!sw) await sleep(100);
    }
    assert(sw, 'Chrome extension service worker did not register');
    await this.closeOnboarding();
    this.popup = await this.attachPage(`chrome-extension://${extId}/popup.html`, { width: 400, height: 600 }, true);
    await this.popup.waitForSelector('#app');
    await this.popup.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
    return this.popup;
  }

  async closeOnboarding() {
    const { targetInfos } = await this.cdp.send('Target.getTargets').catch(() => ({ targetInfos: [] }));
    for (const t of targetInfos) {
      if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
        await this.cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
      }
    }
  }

  async attachPage(url, viewport = { width: 1280, height: 900 }, newWindow = false) {
    const { targetId } = await this.cdp.send('Target.createTarget', { url: 'about:blank', ...(newWindow ? { newWindow: true } : {}) });
    const { sessionId } = await this.cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await this.cdp.send('Page.enable', {}, sessionId);
    await this.cdp.send('Runtime.enable', {}, sessionId);
    await this.cdp.send('DOM.enable', {}, sessionId);
    await this.cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: viewport.width, height: viewport.height, deviceScaleFactor: 1, mobile: false },
      sessionId,
    );
    const navigate = async (nextUrl) => {
      await this.cdp.send('Target.activateTarget', { targetId }).catch(() => {});
      const loaded = this.cdp.waitForEvent('Page.loadEventFired', sessionId, 15_000);
      await this.cdp.send('Page.navigate', { url: nextUrl }, sessionId);
      await loaded;
      await sleep(150);
    };
    await navigate(url);
    const evalJs = async (expr) => {
      const r = await this.cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error((r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'eval error').slice(0, 400));
      }
      return r.result?.value;
    };
    const clickAt = async (x, y) => {
      await this.cdp.send('Target.activateTarget', { targetId }).catch(() => {});
      await this.cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y }, sessionId);
      await this.cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 }, sessionId);
      await this.cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 }, sessionId);
    };
    const page = makePageHelpers(evalJs, clickAt, () => this.cdp.send('Target.activateTarget', { targetId }).catch(() => {}), navigate);
    page.targetId = targetId;
    page.sessionId = sessionId;
    return page;
  }

  async openFixture(url) {
    if (!this.fixture) {
      this.fixture = await this.attachPage(url, { width: 1280, height: 900 });
    } else {
      await this.fixture.navigate(url);
    }
    return this.fixture;
  }

  async openFreshPopup() {
    if (this.popup) {
      await this.cdp.send('Target.closeTarget', { targetId: this.popup.targetId }).catch(() => {});
    }
    this.popup = await this.attachPage(`chrome-extension://${this.extId}/popup.html`, { width: 400, height: 600 }, true);
    await this.popup.waitForSelector('#app');
    await this.popup.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
    return this.popup;
  }

  async readPiercedShadowTexts() {
    if (!this.fixture) return [];
    const { root } = await this.cdp.send('DOM.getDocument', { depth: -1, pierce: true }, this.fixture.sessionId);
    const out = [];
    const walk = (node) => {
      if (!node) return;
      if (node.nodeName && node.nodeName.toLowerCase().startsWith('nk-ui-') && Array.isArray(node.shadowRoots)) {
        for (const sr of node.shadowRoots) {
          const texts = [];
          const collect = (n) => {
            if (n.nodeType === 3 && n.nodeValue) texts.push(n.nodeValue);
            for (const c of n.children || []) collect(c);
          };
          collect(sr);
          out.push({ tag: node.nodeName.toLowerCase(), type: sr.shadowRootType, text: texts.join(' ') });
        }
      }
      for (const c of node.children || []) walk(c);
      for (const sr of node.shadowRoots || []) walk(sr);
    };
    walk(root);
    return out;
  }

  async stop() {
    if (this.cdp) {
      await this.cdp.send('Browser.close').catch(() => {});
      this.cdp.close();
      this.cdp = null;
    }
    if (this.proc) {
      const p = this.proc;
      this.proc = null;
      for (let i = 0; i < 40 && p.exitCode === null; i++) await sleep(50);
      if (p.exitCode === null) p.kill('SIGKILL');
      await sleep(200);
    }
    this.popup = null;
    this.fixture = null;
  }

  async restart() {
    await this.stop();
    await sleep(300);
    return this.launch();
  }
}

class FirefoxHarness {
  constructor(extDir, profileDir) {
    this.extDir = extDir;
    this.profileDir = profileDir;
    this.proc = null;
    this.bidi = null;
    this.popup = null;
    this.fixture = null;
  }

  async launch() {
    if (!FIREFOX_BIN) throw new Error('Firefox binary not found');
    const userJs = path.join(this.profileDir, 'user.js');
    if (!fs.existsSync(userJs)) {
      fs.writeFileSync(
        userJs,
        [
          `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID_FF]: EXT_UUID_FF }))});`,
          'user_pref("extensions.background.idle.timeout", 30000);',
          'user_pref("extensions.eventPages.enabled", true);',
          'user_pref("xpinstall.signatures.required", false);',
        ].join('\n') + '\n',
      );
    }
    const proc = spawn(
      FIREFOX_BIN,
      ['--headless', '--no-remote', '--profile', this.profileDir, '--remote-debugging-port=0', 'about:blank'],
      { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
    );
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const deadline = Date.now() + 25_000;
    while (!wsUrl && Date.now() < deadline) await sleep(100);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Firefox BiDi did not start');
    }
    this.bidi = new BiDi(wsUrl + '/session');
    await this.bidi.open();
    await this.bidi.send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
    await this.bidi.send('webExtension.install', { extensionData: { type: 'path', path: this.extDir } });

    let found = null;
    for (let i = 0; i < 80 && !found; i++) {
      const { contexts } = await this.bidi.send('browsingContext.getTree', {}).catch(() => ({ contexts: [] }));
      found = contexts.find((c) => c.url?.startsWith('moz-extension://') && c.url.endsWith('/popup.html'));
      if (!found) await sleep(150);
    }
    assert(found, 'Firefox popup context not found');
    const { contexts } = await this.bidi.send('browsingContext.getTree', {}).catch(() => ({ contexts: [] }));
    for (const c of contexts) {
      if (c.url?.endsWith('/popup.html?onboarding=1')) {
        await this.bidi.send('browsingContext.close', { context: c.context }).catch(() => {});
      }
    }
    this.popup = await this.wrapContext(found.context, { width: 400, height: 600 });
    await this.popup.waitForSelector('#app');
    await this.popup.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
    return this.popup;
  }

  async wrapContext(context, viewport) {
    await this.bidi.send('browsingContext.setViewport', { context, viewport }).catch(() => {});
    const evalJs = async (expr) => {
      const r = await this.bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error((r.exceptionDetails?.exception?.description || r.exceptionDetails?.text || 'eval error').slice(0, 400));
      }
      return unwrapBiDiValue(r.result);
    };
    const activate = () => this.bidi.send('browsingContext.activate', { context }).catch(() => {});
    const navigate = async (nextUrl) => {
      await activate();
      await this.bidi.send('browsingContext.navigate', { context, url: nextUrl, wait: 'complete' });
      await sleep(150);
    };
    const clickAt = async (x, y) => {
      await activate();
      await this.bidi.send('input.performActions', {
        context,
        actions: [
          {
            type: 'pointer',
            id: 'mouse',
            parameters: { pointerType: 'mouse' },
            actions: [
              { type: 'pointerMove', x: Math.round(x), y: Math.round(y), origin: 'viewport' },
              { type: 'pointerDown', button: 0 },
              { type: 'pointerUp', button: 0 },
            ],
          },
        ],
      });
    };
    const page = makePageHelpers(evalJs, clickAt, activate, navigate);
    page.context = context;
    return page;
  }

  async openFixture(url) {
    if (!this.fixture) {
      const { context } = await this.bidi.send('browsingContext.create', { type: 'window' });
      this.fixture = await this.wrapContext(context, { width: 1280, height: 900 });
    }
    await this.fixture.navigate(url);
    return this.fixture;
  }

  async openFreshPopup() {
    await this.bidi.send('browsingContext.reload', { context: this.popup.context, wait: 'complete' });
    await this.popup.waitForSelector('#app');
    await this.popup.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
    return this.popup;
  }

  async readPiercedShadowTexts() {
    return [];
  }

  async stop() {
    if (this.bidi) {
      await this.bidi.send('session.end', {}).catch(() => {});
      this.bidi.close();
      this.bidi = null;
    }
    if (this.proc) {
      const p = this.proc;
      this.proc = null;
      p.kill('SIGTERM');
      for (let i = 0; i < 40 && p.exitCode === null; i++) await sleep(50);
      if (p.exitCode === null) p.kill('SIGKILL');
      await sleep(250);
    }
    this.popup = null;
    this.fixture = null;
  }

  async restart() {
    await this.stop();
    await sleep(400);
    return this.launch();
  }
}

const API = '(globalThis.browser ?? globalThis.chrome)';

function assertNoSecrets(label, text) {
  for (const s of ALL_SECRET_PASSWORDS) {
    assert.equal(text.includes(s), false, `${label} leaked password plaintext`);
  }
  for (const u of ALL_FULL_USERNAMES) {
    assert.equal(text.includes(u), false, `${label} leaked full username plaintext`);
  }
}

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-v2-qa-'));
const extDir = path.join(temp, 'ext');
const profileDir = path.join(temp, 'profile');
const tlsDir = path.join(temp, 'tls');
fs.mkdirSync(profileDir);
fs.mkdirSync(tlsDir);
prepareExtensionCopy(extDir);

const fixtureSrv = await startFixtureServer(tlsDir);
const ORIGIN = fixtureSrv.origin;
const HOST = new URL(ORIGIN).hostname;
const h = browser === 'chrome' ? new ChromeHarness(extDir, profileDir) : new FirefoxHarness(extDir, profileDir);

const ok = (msg) => console.log(`  [ok] ${browser}: ${msg}`);

try {
  let popup = await h.launch();
  const ask = async (req) =>
    JSON.parse(await popup.eval(`${API}.runtime.sendMessage(${JSON.stringify(req)}).then((r) => JSON.stringify(r ?? null))`));
  const clearCaptured = () => ask({ type: '__qaClearCaptured' });
  const getCaptured = () => ask({ type: '__qaGetCaptured' });

  const assertWireAndDomClean = async (label, fixture, { checkShadow = true } = {}) => {
    const html = await fixture.eval('document.documentElement.outerHTML');
    assertNoSecrets(`${label} page DOM`, html);
    const cap = await getCaptured();
    assert(cap?.ok, `${label} capture failed`);
    assertNoSecrets(`${label} bg->content wire`, JSON.stringify(cap.msgs));
    if (checkShadow) {
      if (cap.shadows?.inline) {
        assertNoSecrets(`${label} inline shadow`, JSON.stringify(cap.shadows.inline));
      }
      if (cap.shadows?.autosave) {
        assertNoSecrets(`${label} autosave shadow`, JSON.stringify(cap.shadows.autosave));
      }
      for (const s of await h.readPiercedShadowTexts()) {
        assert.equal(s.type, 'closed', `${label} shadow root must be closed`);
        assertNoSecrets(`${label} CDP pierced shadow`, s.text);
      }
    }
    return cap;
  };

  const dumpDiag = async (label, fixture, extra = {}) => {
    const [cap, inlineState, fixInfo] = await Promise.all([
      getCaptured().catch(() => null),
      ask({ type: 'getInlineState', pageUrl: `${ORIGIN}/` }).catch(() => null),
      fixture
        ? fixture
            .eval(`(() => {
              const hosts = [...document.documentElement.children]
                .filter((e) => e.tagName.toLowerCase().startsWith('nk-ui-'))
                .map((e) => ({ tag: e.tagName.toLowerCase(), rect: e.getBoundingClientRect().toJSON(), style: e.getAttribute('style') || '' }));
              const ae = document.activeElement;
              return {
                url: location.href,
                hidden: document.hidden,
                visibilityState: document.visibilityState,
                activeEl: ae ? { tag: ae.tagName, id: ae.id, type: ae.type || '' } : null,
                inputRect: document.getElementById('u')?.getBoundingClientRect?.().toJSON?.() ?? null,
                vw: window.innerWidth,
                vh: window.innerHeight,
                sy: Math.round(window.scrollY || 0),
                vv: window.visualViewport ? { w: window.visualViewport.width, h: window.visualViewport.height, ox: window.visualViewport.offsetLeft, oy: window.visualViewport.offsetTop } : null,
                hosts,
              };
            })()`)
            .catch((e) => ({ evalError: String(e) }))
        : Promise.resolve(null),
    ]);
    const msgSummary = Array.isArray(cap?.msgs)
      ? cap.msgs.map((m) => ({
          port: m.port,
          t: m.msg?.t,
          state: m.msg?.state,
          kind: m.msg?.kind,
          code: m.msg?.code,
          outcome: m.msg?.outcome,
          reason: m.msg?.reason,
          enabled: m.msg?.enabled,
          paused: m.msg?.paused,
          locked: m.msg?.locked,
        }))
      : null;
    console.error(`[diag:${browser}:${label}]`, JSON.stringify({ inlineState, msgSummary, inbound: cap?.inbound ?? null, shadows: cap?.shadows, fixInfo, extra }));
  };

  const waitForInlineIcon = async (fixture, timeoutMs = 6000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const cap = await getCaptured();
      const btn = cap?.shadows?.inline?.buttons?.find((b) => b.ariaLabel === 'Fill with notchkey');
      if (btn && btn.w >= 18 && btn.h >= 18) {
        const hostCenterY = btn.hostRect.t + btn.hostRect.h / 2;
        if (Math.abs(btn.y - hostCenterY) > 24 || cap?.shadows?.inline?.styleDisplay === 'inline' || cap?.shadows?.inline?.styleDisplay === 'block') {
          await dumpDiag('inlineGeometrySanity', fixture, { btn, hostCenterY });
        }
        assert(
          Math.abs(btn.y - hostCenterY) <= 24,
          `inline icon button center drifted from host center (style leak?): btn.y=${btn.y}, hostRect=${JSON.stringify(btn.hostRect)}`,
        );
        return btn;
      }
      await sleep(80);
    }
    await dumpDiag('waitForInlineIcon', fixture);
    throw new Error('Timed out waiting for inline icon');
  };

  const safeClick = async (fixture, label, btn) => {
    const vw = btn.vw || 1280;
    const vh = btn.vh || 900;
    if (btn.x < 0 || btn.x > vw || btn.y < 0 || btn.y > vh) {
      await dumpDiag(`oob:${label}`, fixture, { btn });
    }
    await fixture.clickAt(btn.x, btn.y);
  };

  const waitForInlineRow = async (fixture, timeoutMs = 6000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const cap = await getCaptured();
      const row = cap?.shadows?.inline?.buttons?.find((b) => b.cls.includes('nk-row'));
      if (row && row.w > 40 && row.h > 15) return row;
      await sleep(80);
    }
    await dumpDiag('waitForInlineRow', fixture);
    throw new Error('Timed out waiting for inline dropdown row');
  };

  const clickRowAndWaitFill = async (label, fixture, row, userId, passId) => {
    let freshRow = row;
    const unlockEnd = Date.now() + 3000;
    while (Date.now() < unlockEnd) {
      const freshCap = await getCaptured().catch(() => null);
      const live = freshCap?.shadows?.inline?.buttons?.find((b) => b.cls.includes('nk-row'));
      if (live) freshRow = live;
      if (freshRow && freshRow.dwell === false && freshRow.inert === false) break;
      await sleep(50);
    }
    if (freshRow.dwell !== false || freshRow.inert !== false) {
      await dumpDiag(`dwellTimeout:${label}`, fixture, { row: freshRow, initialRow: row });
      throw new Error(`Timed out waiting for inline row dwell/inert unlock: ${label}`);
    }
    await safeClick(fixture, label, freshRow);
    try {
      await fixture.wait(`document.getElementById(${JSON.stringify(userId)}).value === ${JSON.stringify(INLINE_USER)}`);
    } catch (err) {
      const fillDiag = await fixture
        .eval(`(() => {
          const u = document.getElementById(${JSON.stringify(userId)});
          const p = document.getElementById(${JSON.stringify(passId)});
          const hit = typeof document.elementsFromPoint === 'function'
            ? document.elementsFromPoint(${Math.round(freshRow.x)}, ${Math.round(freshRow.y)}).slice(0, 6).map((e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : ''))
            : [];
          return { uLen: u?.value?.length ?? -1, pLen: p?.value?.length ?? -1, elementsAtRow: hit };
        })()`)
        .catch((e) => ({ evalError: String(e) }));
      await dumpDiag(`waitForFill:${label}`, fixture, { row: freshRow, initialRow: row, fillDiag });
      throw err;
    }
    assert.equal(await fixture.eval(`document.getElementById(${JSON.stringify(passId)}).value`), INLINE_PASS);
  };

  const waitForPromptBtn = async (label, fixture, timeoutMs = 8000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const cap = await getCaptured();
      const btn = cap?.shadows?.autosave?.buttons?.find((b) => b.text === label);
      if (btn && btn.w > 20 && btn.h > 15 && btn.dwell === false && btn.inert === false) return btn;
      await sleep(80);
    }
    await dumpDiag(`waitForPromptBtn:${label}`, fixture);
    throw new Error(`Timed out waiting for autosave prompt button: ${label}`);
  };

  const openSettings = async () => {
    await popup.activate();
    await popup.click('button[data-act="settings"]');
    await popup.waitForSelector('#inline-enabled');
  };

  const openFreshSettingsForFixture = async () => {
    popup = await h.openFreshPopup();
    await popup.wait(`document.querySelector("#home-plate .site")?.getAttribute("title") === ${JSON.stringify(HOST)}`, 8000);
    await openSettings();
  };

  const waitForPauseSite = async (label) => {
    try {
      await popup.waitForSelector('#inline-pause-site');
    } catch (err) {
      const [popupDiag, inlineState, tabsDiag] = await Promise.all([
        popup
          .eval(`(() => ({
            url: location.href,
            h1: document.querySelector('h1')?.textContent?.trim() || '',
            plateSite: document.querySelector('#home-plate .site')?.getAttribute('title') || null,
            inputs: [...document.querySelectorAll('input,select,button[data-act]')].map((el) => el.id || el.getAttribute('data-act') || el.tagName).slice(0, 40),
            alerts: [...document.querySelectorAll('[role="alert"]')].map((el) => (el.textContent || '').trim()).slice(0, 5),
          }))()`)
          .catch((e) => ({ evalError: String(e) })),
        ask({ type: 'getInlineState', pageUrl: `${ORIGIN}/` }).catch((e) => ({ error: String(e) })),
        popup
          .eval(`${API}.tabs.query({}).then((ts) => ts.map((t) => ({ id: t.id, windowId: t.windowId, active: t.active, url: t.url })))`)
          .catch((e) => ({ evalError: String(e) })),
      ]);
      console.error(`[diag:${browser}:${label}]`, JSON.stringify({ popupDiag, inlineState, tabsDiag }));
      throw err;
    }
  };

  const hostClosedCheck = async (fixture) => {
    const info = await fixture.eval(`(() => {
      const hosts = [...document.documentElement.children].filter((e) => e.tagName.toLowerCase().startsWith('nk-ui-'));
      return hosts.map((e) => ({ tag: e.tagName.toLowerCase(), openShadow: e.shadowRoot !== null }));
    })()`);
    assert(info.length >= 1, 'expected at least one nk-ui-* host element');
    for (const host of info) {
      assert.equal(host.openShadow, false, 'shadow root must be closed (host.shadowRoot === null)');
    }
  };

  const account = {
    email: `qa-v2-${crypto.randomUUID().slice(0, 8)}@example.test`,
    password: `Master-QA-${crypto.randomUUID()}`,
    kdf: KDF.pbkdf2,
    v2: false,
  };
  await registerRealAccount(app, VW_URL, account);
  const conn = await ask({
    type: 'connect',
    serverUrl: VW_URL,
    email: account.email,
    masterPassword: account.password,
    stayDuration: 'browser',
  });
  assert(conn?.ok, `connect failed: ${conn?.error}`);

  const openForm = await ask({ type: 'openForm', itemId: null });
  assert(openForm?.ok, `openForm failed: ${openForm?.reason}`);
  const created = await ask({
    type: 'save',
    form: openForm.form,
    rev: openForm.rev,
    base: null,
    changes: {
      name: 'Demo Inline Site',
      username: INLINE_USER,
      password: INLINE_PASS,
      uris: [{ was: null, uri: `${ORIGIN}/` }],
    },
  });
  assert.equal(created?.kind, 'saved', `seed login save failed: ${JSON.stringify(created)}`);
  const synced = await ask({ type: 'sync' });
  assert(synced?.ok, 'initial sync failed');
  popup = await h.openFreshPopup();

  const countItems = async () => {
    const r = await ask({ type: 'sync' });
    assert(r?.ok, 'sync failed');
    return r.state.items.length;
  };
  const findItemByName = async (name) => {
    const r = await ask({ type: 'sync' });
    assert(r?.ok, 'sync failed');
    return r.state.items.find((i) => i.name === name) ?? null;
  };

  // ---------- 1. INLINE AUTOFILL (incl. PR #70 fixes) ----------
  const fixture = await h.openFixture(`${ORIGIN}/login`);
  await fixture.waitForSelector('#u');
  // Autofocused input on already-open tab before inline is enabled (no reload after enabling!).
  const navMark = await fixture.eval('window.__noReload = "yes"; document.activeElement?.id');
  assert.equal(navMark, 'u', 'fixture #u should be autofocused');

  // Reopen popup while the fixture tab exists so refreshCurrentTab() binds to it in both browsers
  // (Firefox opens the fixture in a separate window, so the earlier popup load missed it).
  popup = await h.openFreshPopup();
  await popup.wait(`document.querySelector("#home-plate .site")?.getAttribute("title") === ${JSON.stringify(HOST)}`, 8000);

  await clearCaptured();
  await openSettings();
  await popup.click('#inline-enabled');
  await popup.wait('document.querySelector("#inline-enabled")?.checked === true', 8000);
  await fixture.activate();
  const inlineIcon0 = await waitForInlineIcon(fixture, 8000);
  assert.equal(await fixture.eval('window.__noReload'), 'yes', 'must work without page reload');
  await hostClosedCheck(fixture);
  await safeClick(fixture, 'inlineIcon0', inlineIcon0);
  const row0 = await waitForInlineRow(fixture);
  await assertWireAndDomClean('inline standard login', fixture);
  await clickRowAndWaitFill('row0', fixture, row0, 'u', 'p');
  ok('inline: already-open tab without reload (host_permissions fallback), autofocused input, closed shadow, click-to-fill');

  // Autofill-unchanged login suppresses auto-save prompt.
  await clearCaptured();
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  await sleep(600);
  const unchangedCap = await getCaptured();
  assert.equal(
    unchangedCap.msgs.some((m) => m.port === 'nk-autosave' && m.msg?.t === 'prompt'),
    false,
    'unchanged autofill login must suppress auto-save prompt',
  );
  ok('autosave: unchanged autofill login suppresses prompt');

  // CAPTCHA widget sibling must not poison login inputs.
  await h.openFixture(`${ORIGIN}/captcha`);
  await clearCaptured();
  await fixture.trustedClick('#u');
  const capIcon = await waitForInlineIcon(fixture);
  await safeClick(fixture, 'capIcon', capIcon);
  const capRow = await waitForInlineRow(fixture);
  await clickRowAndWaitFill('capRow', fixture, capRow, 'u', 'p');
  await assertWireAndDomClean('inline captcha sibling', fixture);
  ok('inline: reCAPTCHA/Turnstile sibling does not poison login inputs');

  // autocomplete="off" username paired with visible password.
  await h.openFixture(`${ORIGIN}/ac-off`);
  await clearCaptured();
  await fixture.trustedClick('#u');
  const acIcon = await waitForInlineIcon(fixture);
  await safeClick(fixture, 'acIcon', acIcon);
  const acRow = await waitForInlineRow(fixture);
  await clickRowAndWaitFill('acRow', fixture, acRow, 'u', 'p');
  await assertWireAndDomClean('inline autocomplete=off', fixture);
  ok('inline: autocomplete="off" username with visible password fills cleanly');

  // Form-less 2-column Login + Signup: Login fills without bleeding into Signup.
  await h.openFixture(`${ORIGIN}/two-col`);
  await clearCaptured();
  await fixture.trustedClick('#lu');
  const tcIcon = await waitForInlineIcon(fixture);
  await safeClick(fixture, 'tcIcon', tcIcon);
  const tcRow = await waitForInlineRow(fixture);
  await clickRowAndWaitFill('tcRow', fixture, tcRow, 'lu', 'lp');
  assert.equal(await fixture.eval("document.getElementById('su').value"), '', 'must not bleed into signup email');
  assert.equal(await fixture.eval("document.getElementById('sp1').value"), '', 'must not bleed into signup password');
  assert.equal(await fixture.eval("document.getElementById('sp2').value"), '', 'must not bleed into signup confirm');
  await assertWireAndDomClean('inline form-less 2-col', fixture);
  ok('inline: form-less 2-column Login+Signup fills Login with zero bleed');

  // Per-site pause suppresses inline icon.
  // Reopen popup fresh so ui.currentPageUrl is freshly bound after fixture navigations across windows.
  await openFreshSettingsForFixture();
  await waitForPauseSite('pauseSiteBeforeClick');
  await popup.click('#inline-pause-site');
  await popup.wait('document.querySelector("#inline-pause-site")?.checked === true', 6000);
  await h.openFixture(`${ORIGIN}/login`);
  await clearCaptured();
  await fixture.trustedClick('#u');
  await sleep(500);
  const pausedCap = await getCaptured();
  assert.equal(
    Boolean(pausedCap.shadows?.inline?.buttons?.some((b) => b.ariaLabel === 'Fill with notchkey')),
    false,
    'inline icon must be suppressed while site is paused',
  );
  await openFreshSettingsForFixture();
  await waitForPauseSite('unpauseSiteBeforeClick');
  await popup.click('#inline-pause-site');
  await popup.wait('document.querySelector("#inline-pause-site")?.checked === false', 6000);
  ok('inline: per-site pause suppresses icon and unpausing restores it');

  // ---------- 2. AUTO-SAVE & UPDATE PROMPTS ----------
  // Password-change first (while only 1 editable login exists for this host -> sole-match Update!).
  await h.openFixture(`${ORIGIN}/autosave-change`);
  await clearCaptured();
  await fixture.fill('#cp', INLINE_PASS);
  await fixture.fill('#np1', AS_CHANGED_PASS);
  await fixture.fill('#np2', AS_CHANGED_PASS);
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  await waitForPromptBtn('Update', fixture);
  await hostClosedCheck(fixture);
  const updateCap = await getCaptured();
  const updateShadow = updateCap?.shadows?.autosave;
  const promptRect = await fixture.eval(`(() => {
    const hosts = [...document.documentElement.children].filter((e) => e.tagName.toLowerCase().startsWith('nk-ui-'));
    const r = hosts.at(-1).getBoundingClientRect();
    return { left: r.left, top: r.top, right: r.right, height: r.height, width: r.width, vw: window.innerWidth };
  })()`);
  assert(promptRect.top >= 0 && promptRect.top <= 40, `prompt should be at top: ${JSON.stringify(promptRect)}`);
  assert(promptRect.vw - promptRect.right <= 40, `prompt should be at right: ${JSON.stringify(promptRect)}`);
  assert(promptRect.height <= 400, `toast height too tall (style leak?): ${JSON.stringify(promptRect)}`);
  assert.equal(updateShadow?.styleDisplay, 'none', 'shadow <style> must stay display:none');
  assert.equal(updateShadow?.stack?.role, 'region', 'stacked toast container must have role="region"');
  assert.equal(updateShadow?.stack?.ariaLive, 'polite', 'stacked toast container must have aria-live="polite"');
  assert(updateShadow?.stack?.cardCount >= 1, 'expected at least one .nk-card inside .nk-stack');
  assert(
    updateShadow?.stack?.width >= 300 && updateShadow?.stack?.width <= 340,
    `expected 300-340px stacked toast width, got ${JSON.stringify(updateShadow?.stack)}`,
  );
  const updateBtnTexts = (updateShadow?.buttons ?? []).map((b) => b.text);
  for (const label of ['Update', 'Edit', 'Never for this site', 'Not now']) {
    assert(updateBtnTexts.includes(label), `expected autosave toast button "${label}", got ${JSON.stringify(updateBtnTexts)}`);
  }
  await assertWireAndDomClean('autosave password-change prompt', fixture);
  const freshUpdateBtn = await waitForPromptBtn('Update', fixture);
  await safeClick(fixture, 'updateBtn', freshUpdateBtn);
  let updatedOk = false;
  let lastDiag = null;
  for (const end = Date.now() + 10_000; Date.now() < end; await sleep(250)) {
    const syncRes = await ask({ type: 'sync' });
    const items = syncRes?.state?.items ?? [];
    const match = items.find((i) => i.id === created.id);
    let revealOk = false;
    let revealReason = null;
    let pwMatched = false;
    if (match) {
      const r = await ask({ type: 'revealItemSecret', itemId: match.id, target: { kind: 'password' } });
      revealOk = Boolean(r?.ok);
      revealReason = r?.ok ? null : (r?.reason ?? null);
      pwMatched = revealOk && r.value === AS_CHANGED_PASS;
      if (pwMatched) {
        updatedOk = true;
        lastDiag = { syncOk: Boolean(syncRes?.ok), hasMatch: true, revealOk, revealReason, pwMatched, itemCount: items.length };
        break;
      }
    }
    lastDiag = { syncOk: Boolean(syncRes?.ok), hasMatch: Boolean(match), revealOk, revealReason, pwMatched, itemCount: items.length };
  }
  if (!updatedOk) {
    await dumpDiag('autosaveUpdateFailed', fixture, { lastDiag, btn: freshUpdateBtn });
  }
  assert(updatedOk, 'Password-change Update prompt must modify saved item password via save.ts');
  ok('autosave: password-change prompt (top-right, closed shadow, zero secret echo) updates item');

  // Login prompt + Save.
  const itemsBeforeLogin = await countItems();
  await h.openFixture(`${ORIGIN}/autosave-login`);
  await clearCaptured();
  await fixture.fill('#u', AS_LOGIN_USER);
  await fixture.fill('#p', AS_LOGIN_PASS);
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  await waitForPromptBtn('Save', fixture);
  const saveShadow = (await getCaptured())?.shadows?.autosave;
  const saveBtnTexts = (saveShadow?.buttons ?? []).map((b) => b.text);
  for (const label of ['Save', 'Edit', 'Never for this site', 'Not now']) {
    assert(saveBtnTexts.includes(label), `expected autosave save toast button "${label}", got ${JSON.stringify(saveBtnTexts)}`);
  }
  assert.equal(saveShadow?.stack?.role, 'region', 'stacked save toast container must have role="region"');
  await assertWireAndDomClean('autosave login prompt', fixture);
  const freshSaveBtn = await waitForPromptBtn('Save', fixture);
  await safeClick(fixture, 'saveBtn', freshSaveBtn);
  for (const end = Date.now() + 10_000; Date.now() < end && (await countItems()) < itemsBeforeLogin + 1; await sleep(200)) {}
  assert.equal(await countItems(), itemsBeforeLogin + 1, 'Save prompt should create login via save.ts');
  const savedLogin = await findItemByName(HOST);
  assert(savedLogin, 'saved login item should exist in vault');
  ok('autosave: login prompt saves new item');

  // Signup prompt + Save.
  const itemsBeforeSignup = await countItems();
  await h.openFixture(`${ORIGIN}/autosave-signup`);
  await clearCaptured();
  await fixture.fill('#u', AS_SIGNUP_USER);
  await fixture.fill('#p1', AS_SIGNUP_PASS);
  await fixture.fill('#p2', AS_SIGNUP_PASS);
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  await waitForPromptBtn('Save', fixture);
  await assertWireAndDomClean('autosave signup prompt', fixture);
  const freshSignupSaveBtn = await waitForPromptBtn('Save', fixture);
  await safeClick(fixture, 'signupSaveBtn', freshSignupSaveBtn);
  for (const end = Date.now() + 10_000; Date.now() < end && (await countItems()) < itemsBeforeSignup + 1; await sleep(200)) {}
  assert.equal(await countItems(), itemsBeforeSignup + 1, 'Signup Save prompt should create item');
  ok('autosave: signup prompt saves new item');

  // Never for this site suppresses repeat prompts.
  await h.openFixture(`${ORIGIN}/autosave-login`);
  await clearCaptured();
  await fixture.fill('#u', AS_NEVER_USER);
  await fixture.fill('#p', AS_NEVER_PASS);
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  const neverBtn = await waitForPromptBtn('Never for this site', fixture);
  await safeClick(fixture, 'neverBtn', neverBtn);
  await sleep(400);
  const neverState = await ask({ type: 'getSaveNever', pageUrl: `${ORIGIN}/` });
  assert(neverState?.ok && neverState.neverSave === true && neverState.neverList.includes(HOST), 'saveNever must persist host');
  await h.openFixture(`${ORIGIN}/autosave-login`);
  await clearCaptured();
  await fixture.fill('#u', 'second.never@example.test');
  await fixture.fill('#p', 'DemoPw-Never-Repeat-1!');
  await fixture.trustedClick('#submit-btn');
  await fixture.waitForSelector('#done');
  await sleep(600);
  const afterNeverCap = await getCaptured();
  assert.equal(
    afterNeverCap.msgs.some((m) => m.port === 'nk-autosave' && m.msg?.t === 'prompt'),
    false,
    'Never for this site must suppress repeat prompts',
  );
  await openSettings();
  await popup.waitForSelector('[data-act="removeSaveNever"]');
  await popup.click('[data-act="removeSaveNever"]');
  await popup.wait('!document.querySelector("[data-act=removeSaveNever]")', 6000);
  ok('autosave: Never for this site suppresses repeat prompts and Settings removes entry');

  // ---------- 3. CUSTOM PIN UNLOCK & OPFS TOMBSTONE ----------
  await openSettings();
  await popup.click('[data-act="openPinSet"]');
  await popup.waitForSelector('#pinf');
  assert.equal(
    await popup.eval('document.getElementById("pin-form-restart").checked'),
    true,
    'restart-lock toggle must default ON',
  );
  await popup.fill('#pin-mp', account.password);
  await popup.fill('#pin-new', DEMO_PIN);
  await popup.click('#pinf button[type="submit"]');
  await popup.wait('document.body.innerText.includes("On (locks on restart)")', 12_000);
  ok('pin: set 6-char PIN with restart-lock default ON');

  // Lock -> wrong PIN decrements tries.
  const locked = await ask({ type: 'lock' });
  assert(locked?.ok, 'lock failed');
  popup = await h.openFreshPopup();
  await popup.waitForSelector('#pf');
  await popup.fill('#pin', WRONG_PIN);
  await popup.click('#pf button[type="submit"]');
  await popup.wait('document.getElementById("pine")?.textContent?.includes("4 tries left")', 10_000);
  await popup.fill('#pin', WRONG_PIN);
  await popup.click('#pf button[type="submit"]');
  await popup.wait('document.getElementById("pine")?.textContent?.includes("3 tries left")', 10_000);
  ok('pin: wrong PIN decrements remaining tries (4 -> 3)');

  // Restart with default restart-lock ON -> PIN is unavailable after restart; master password required.
  popup = await h.restart();
  const afterRestartState = await ask({ type: 'getState' });
  assert.equal(afterRestartState?.state?.pinAvailable, false, 'restart-lock ON must clear PIN after restart');
  await popup.waitForSelector('#uf');
  ok('pin: restart-lock default ON locks out PIN after browser restart');

  // Unlock with master password, set persistent PIN (restart-lock OFF), snapshot old backup, restart & unlock with PIN.
  await popup.fill('#mp', account.password);
  await popup.click('#uf button[type="submit"]');
  await popup.wait('!document.querySelector("#uf")', 15_000);
  await openSettings();
  await popup.click('[data-act="openPinSet"]');
  await popup.waitForSelector('#pinf');
  await popup.click('#pin-form-restart');
  assert.equal(await popup.eval('document.getElementById("pin-form-restart").checked'), false);
  await popup.fill('#pin-mp', account.password);
  await popup.fill('#pin-new', DEMO_PIN);
  await popup.click('#pinf button[type="submit"]');
  await popup.wait('document.body.innerText.includes("On (stays across restart)")', 12_000);

  const savedPinBackup = JSON.parse(
    await popup.eval(`${API}.storage.local.get(['pinWrap', 'pinMeta']).then((o) => JSON.stringify(o))`),
  );
  assert(savedPinBackup.pinWrap && savedPinBackup.pinMeta, 'persistent pinWrap and pinMeta should exist in storage.local');

  popup = await h.restart();
  await popup.waitForSelector('#pf');
  await popup.fill('#pin', DEMO_PIN);
  await popup.click('#pf button[type="submit"]');
  await popup.wait('!document.querySelector("#pf")', 15_000);
  const postPinItems = await countItems();
  assert(postPinItems >= 3, 'vault items accessible after PIN unlock');
  ok('pin: unlock with persistent PIN succeeds across browser restart');

  // 5th wrong PIN wipes PIN wrap/meta & writes OPFS tombstone; restoring old storage across restart cannot resurrect it.
  await ask({ type: 'lock' });
  popup = await h.openFreshPopup();
  await popup.waitForSelector('#pf');
  for (const expected of ['4 tries left', '3 tries left', '2 tries left', '1 try left']) {
    await popup.fill('#pin', WRONG_PIN);
    await popup.click('#pf button[type="submit"]');
    await popup.wait(`document.getElementById("pine")?.textContent?.includes(${JSON.stringify(expected)})`, 10_000);
  }
  await popup.fill('#pin', WRONG_PIN);
  await popup.click('#pf button[type="submit"]');
  await popup.wait('document.body.innerText.includes("Too many PIN tries")', 10_000);

  const afterWipeLocal = JSON.parse(
    await popup.eval(`${API}.storage.local.get(['pinWrap', 'pinMeta']).then((o) => JSON.stringify(o))`),
  );
  assert.equal(afterWipeLocal.pinWrap, undefined, 'pinWrap must be removed after 5th wrong PIN');
  assert.equal(afterWipeLocal.pinMeta, undefined, 'pinMeta must be removed after 5th wrong PIN');

  const hasTombstone = await popup.eval(`(async () => {
    const root = await navigator.storage.getDirectory();
    try {
      await root.getFileHandle(${JSON.stringify(OPFS_PIN_WIPE_FILE)});
      return true;
    } catch {
      return false;
    }
  })()`);
  assert.equal(hasTombstone, true, 'OPFS PIN-wipe tombstone (nk-pin-wipe) must exist after 5th wrong PIN');

  // Simulate restoring old storage backup across restart -> OPFS tombstone must strip resurrected pinWrap/pinMeta!
  await popup.eval(
    `${API}.storage.local.set(${JSON.stringify({ pinWrap: savedPinBackup.pinWrap, pinMeta: savedPinBackup.pinMeta })})`,
  );
  popup = await h.restart();
  const resurrected = await ask({ type: 'getState' });
  assert.equal(resurrected?.state?.pinAvailable, false, 'tombstone must block resurrected PIN after restart');
  assert.equal(resurrected?.state?.pinConfigured, false, 'tombstone must clear pinConfigured after restart');
  await popup.waitForSelector('#uf');
  await popup.fill('#mp', account.password);
  await popup.click('#uf button[type="submit"]');
  await popup.wait('!document.querySelector("#uf")', 15_000);
  assert.equal(await countItems(), postPinItems, 'vault must stay intact after PIN wipe + master password unlock');
  ok('pin: 5th wrong PIN wipes PIN wrap/meta + writes OPFS tombstone (resurrected backup blocked after restart; vault intact)');

  console.log(`All v2/v2.5 browser QA checks passed in ${browser}`);
} catch (err) {
  console.error(err);
  process.exitCode = 1;
} finally {
  await h.stop().catch(() => {});
  fixtureSrv.close();
  fs.rmSync(temp, { recursive: true, force: true });
}
process.exit();
