import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findBrowser(candidates, envVar) {
  if (process.env[envVar] && fs.existsSync(process.env[envVar])) return process.env[envVar];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export const CHROME_BIN = findBrowser(
  ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'],
  'CHROME_BIN',
);
export const FIREFOX_BIN = findBrowser(
  ['/usr/bin/firefox', '/usr/bin/firefox-esr'],
  'FIREFOX_BIN',
);

export function unwrapBiDiValue(v) {
  if (!v) return undefined;
  if (v.type === 'undefined') return undefined;
  if (v.type === 'null') return null;
  if (['string', 'number', 'boolean'].includes(v.type)) return v.value;
  if (v.type === 'array') return (v.value || []).map(unwrapBiDiValue);
  if (v.type === 'object') {
    const out = {};
    for (const [k, val] of v.value || []) out[k] = unwrapBiDiValue(val);
    return out;
  }
  if (v.type === 'bigint') return String(v.value);
  return v.value;
}

const CHROME_KEYS = {
  Tab: { key: 'Tab', code: 'Tab', vk: 9 },
  Enter: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
  Escape: { key: 'Escape', code: 'Escape', vk: 27 },
  Backspace: { key: 'Backspace', code: 'Backspace', vk: 8 },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40 },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', vk: 38 },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37 },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', vk: 39 },
  Space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
};

const BIDI_KEYS = {
  Tab: '\uE004',
  Enter: '\uE007',
  Escape: '\uE00C',
  Backspace: '\uE003',
  ArrowDown: '\uE015',
  ArrowUp: '\uE013',
  ArrowLeft: '\uE011',
  ArrowRight: '\uE014',
  Space: ' ',
  Shift: '\uE008',
  Control: '\uE009',
};

class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.eventWaiters = [];
    this.listeners = new Set();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result);
      } else if (m.method) {
        for (const fn of this.listeners) {
          try {
            fn(m);
          } catch {}
        }
        for (let i = this.eventWaiters.length - 1; i >= 0; i--) {
          const w = this.eventWaiters[i];
          if (w.method === m.method && (!w.sessionId || w.sessionId === m.sessionId)) {
            this.eventWaiters.splice(i, 1);
            w.resolve(m.params);
          }
        }
      }
    });
  }
  async open() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((res, rej) => {
      const timer = setTimeout(() => rej(new Error('CDP open timed out')), 10000);
      this.ws.addEventListener('open', () => { clearTimeout(timer); res(); }, { once: true });
      this.ws.addEventListener('error', (e) => { clearTimeout(timer); rej(e); }, { once: true });
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    const msg = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error('CDP call timed out after 20s: ' + method));
      }, 20000);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      try {
        this.ws.send(JSON.stringify(msg));
      } catch (e) {
        if (this.pending.delete(id)) { clearTimeout(timer); reject(e); }
      }
    });
  }
  waitForEvent(method, sessionId, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const entry = { method, sessionId, resolve: null };
      const timer = setTimeout(() => {
        const idx = this.eventWaiters.indexOf(entry);
        if (idx >= 0) this.eventWaiters.splice(idx, 1);
        reject(new Error('Timed out waiting for browser event ' + method));
      }, timeoutMs);
      entry.resolve = (params) => {
        clearTimeout(timer);
        resolve(params);
      };
      this.eventWaiters.push(entry);
    });
  }
  onEvent(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

class ChromeSession {
  constructor({ extDir, profileDir, screenshotDir }) {
    this.extDir = extDir;
    this.profileDir = profileDir;
    this.screenshotDir = screenshotDir;
    this.errors = [];
    this.cdp = null;
    this.proc = null;
    this.extId = null;
    this.popup = null;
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
        '--remote-debugging-port=0',
        '--user-data-dir=' + this.profileDir,
        '--enable-unsafe-extension-debugging',
        '--window-size=400,600',
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    const deadline = Date.now() + 20000;
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    while (!wsUrl && Date.now() < deadline) await sleep(50);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Chromium did not start');
    }
    const cdp = new CDP(wsUrl);
    await cdp.open();
    this.cdp = cdp;
    const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: this.extDir });
    this.extId = extId;
    let swTargetId = null;
    for (let i = 0; i < 100 && !swTargetId; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      const sw = targetInfos.find(
        (t) => t.type === 'service_worker' && t.url === 'chrome-extension://' + extId + '/background.js',
      );
      if (sw) swTargetId = sw.targetId;
      else await sleep(100);
    }
    if (!swTargetId) throw new Error('Chrome extension service worker did not register');
    cdp.onEvent((m) => this.onCdpEvent(m));
    return this;
  }

  onCdpEvent(m) {
    if (!this.popup || m.sessionId !== this.popup.sessionId) return;
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params?.exceptionDetails;
      this.errors.push({
        kind: 'page',
        text: (d?.exception?.description || d?.text || 'uncaught exception').slice(0, 500),
      });
    } else if (m.method === 'Runtime.consoleAPICalled' && m.params?.type === 'error') {
      const text = (m.params.args || [])
        .map((a) => a.value ?? a.description ?? '')
        .join(' ')
        .slice(0, 500);
      this.errors.push({ kind: 'console', text });
    } else if (m.method === 'Log.entryAdded' && m.params?.entry?.level === 'error') {
      this.errors.push({ kind: 'log', text: (m.params.entry.text || '').slice(0, 500) });
    } else if (m.method === 'Network.loadingFailed') {
      this.errors.push({
        kind: 'network',
        text: (m.params?.errorText || 'loadingFailed').slice(0, 300),
      });
    } else if (m.method === 'Network.responseReceived') {
      const status = m.params?.response?.status || 0;
      if (status >= 400) {
        let p = '';
        try {
          p = new URL(m.params.response.url).pathname;
        } catch {}
        this.errors.push({ kind: 'http', status, path: p });
      }
    }
  }

  async openPopup() {
    const cdp = this.cdp;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const popup = { targetId, sessionId };
    this.popup = popup;
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send('Log.enable', {}, sessionId);
    await cdp.send('Network.enable', {}, sessionId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 1, mobile: false },
      sessionId,
    );
    await cdp.send(
      'Page.addScriptToEvaluateOnNewDocument',
      {
        source:
          "window.__qaErrors=[];window.addEventListener('error',function(e){try{window.__qaErrors.push({type:'error',message:e.message||String(e.error||'')})}catch{}});window.addEventListener('unhandledrejection',function(e){try{window.__qaErrors.push({type:'rejection',message:(e.reason&&(e.reason.message||String(e.reason)))||'unhandledrejection'})}catch{}});",
      },
      sessionId,
    );
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
    await cdp.send('Page.navigate', { url: 'chrome-extension://' + this.extId + '/popup.html' }, sessionId);
    await loaded;
    const page = this.makeChromePage(popup);
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  makeChromePage(popup) {
    const cdp = this.cdp;
    const sessionId = popup.sessionId;
    const self = this;
    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        const msg =
          r.exceptionDetails.exception?.description ||
          r.exceptionDetails.text ||
          'Evaluation error';
        throw new Error(msg.slice(0, 400));
      }
      return r.result?.value;
    };
    const getRect = async (selector) => {
      const rect = await evalJs(
        '(function(){var el=document.querySelector(' +
          JSON.stringify(selector) +
          '); if(!el) return null; el.scrollIntoView({block:"center", inline:"center"}); var r=el.getBoundingClientRect(); return {x:r.left+r.width/2,y:r.top+r.height/2,w:r.width,h:r.height,disabled:!!el.disabled};})()',
      );
      if (!rect || rect.w <= 0 || rect.h <= 0) throw new Error('Element not clickable: ' + selector);
      return rect;
    };
    const page = {
      sessionId,
      eval: evalJs,
      async wait(expr, timeoutMs = 10000) {
        const start = Date.now();
        let lastErr = '';
        while (Date.now() - start < timeoutMs) {
          try {
            if (await evalJs(expr)) return true;
          } catch (e) {
            lastErr = e.message;
          }
          await sleep(60);
        }
        let diag = '';
        try {
          diag = await evalJs(
            '({href:location.href,text:(document.getElementById("app")?.textContent||"").slice(0,220),active:(document.activeElement&&(document.activeElement.id||document.activeElement.dataset?.act||document.activeElement.tagName))||""})',
          );
        } catch {}
        throw new Error('Timeout waiting for condition ' + String(expr).replace(/\s+/g, ' ').slice(0, 100) + ' diag=' + JSON.stringify(diag) + (lastErr ? ' err=' + lastErr : ''));
      },
      async waitForSelector(selector, timeoutMs = 10000) {
        await page.wait('Boolean(document.querySelector(' + JSON.stringify(selector) + '))', timeoutMs);
      },
      async waitForGone(selector, timeoutMs = 10000) {
        await page.wait('!document.querySelector(' + JSON.stringify(selector) + ')', timeoutMs);
      },
      async click(selector) {
        const rect = await getRect(selector);
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: rect.x, y: rect.y }, sessionId);
        await cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mousePressed', x: rect.x, y: rect.y, button: 'left', clickCount: 1 },
          sessionId,
        );
        await cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mouseReleased', x: rect.x, y: rect.y, button: 'left', clickCount: 1 },
          sessionId,
        );
        await sleep(50);
      },
      async press(key, opts = {}) {
        let info = CHROME_KEYS[key];
        if (!info && key.length === 1) {
          const ch = key;
          const upper = ch.toUpperCase();
          const vk = /[A-Z]/.test(upper) ? upper.charCodeAt(0) : /[0-9]/.test(ch) ? ch.charCodeAt(0) : 0;
          info = { key: ch, code: 'Key' + upper, vk };
        }
        if (!info) throw new Error('Unsupported key: ' + key);
        const modifiers = (opts.shift ? 8 : 0) | (opts.ctrl ? 2 : 0);
        const base = {
          key: info.key,
          code: info.code,
          windowsVirtualKeyCode: info.vk,
          nativeVirtualKeyCode: info.vk,
          modifiers,
        };
        if (info.text && !opts.shift && !opts.ctrl) {
          await cdp.send('Input.dispatchKeyEvent', { ...base, type: 'keyDown', text: info.text }, sessionId);
        } else {
          await cdp.send('Input.dispatchKeyEvent', { ...base, type: 'rawKeyDown' }, sessionId);
        }
        await cdp.send('Input.dispatchKeyEvent', { ...base, type: 'keyUp' }, sessionId);
        await sleep(50);
      },
      async type(text) {
        await cdp.send('Input.insertText', { text }, sessionId);
        await sleep(60);
      },
      async clearActive() {
        await page.press('a', { ctrl: true });
        await page.press('Backspace');
      },
      async fill(selector, text, { clear = true } = {}) {
        await page.click(selector);
        if (clear) {
          const val = await evalJs(
            '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?String(el.value||""):"";})()',
          );
          if (val) await page.clearActive();
        }
        await page.type(text);
      },
      async selectByKeyboard(selector, value) {
        const values = await evalJs(
          '(function(){var el=document.querySelector(' +
            JSON.stringify(selector) +
            '); if(!el) return null; if(document.activeElement!==el) el.focus(); return {values:Array.from(el.options).map(o=>o.value),index:el.selectedIndex};})()',
        );
        if (!values || !values.values.includes(value)) throw new Error('Option not found: ' + value);
        let idx = values.index;
        const target = values.values.indexOf(value);
        let guard = 0;
        while (idx !== target && guard++ < 12) {
          await page.press(idx < target ? 'ArrowDown' : 'ArrowUp');
          await sleep(120);
          idx = await evalJs(
            '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?el.selectedIndex:-1;})()',
          );
        }
        await sleep(80);
        const actual = await evalJs(
          '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?el.value:null;})()',
        );
        if (actual !== value) throw new Error('Select value mismatch: wanted ' + value + ' got ' + actual);
        return true;
      },
      async active() {
        return await evalJs(
          '(function(){var a=document.activeElement; if(!a) return null; return {tag:a.tagName, id:a.id||"", act:a.dataset?a.dataset.act:undefined, label:a.getAttribute?String(a.getAttribute("aria-label")||a.textContent||"").trim().slice(0,60):""};})()',
        );
      },
      async screenshot(name) {
        if (!self.screenshotDir) return null;
        const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
        const file = path.join(self.screenshotDir, name + '.png');
        fs.mkdirSync(self.screenshotDir, { recursive: true });
        fs.writeFileSync(file, Buffer.from(data, 'base64'));
        return name + '.png';
      },
      async close() {
        await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => {});
        if (self.popup && self.popup.sessionId === sessionId) self.popup = null;
      },
      async drainWindowErrors() {
        return [];
      },
    };
    return page;
  }

  async stopServiceWorker() {
    const cdp = this.cdp;
    const { targetInfos } = await cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) =>
        t.type === 'service_worker' &&
        t.url.startsWith('chrome-extension://' + this.extId + '/'),
    );
    if (sw) {
      await cdp.send('Target.closeTarget', { targetId: sw.targetId });
      await sleep(250);
    }
    const after = await cdp.send('Target.getTargets');
    return !after.targetInfos.some(
      (t) =>
        t.type === 'service_worker' &&
        t.url.startsWith('chrome-extension://' + this.extId + '/'),
    );
  }

  async stop() {
    if (this.cdp) {
      this.cdp.close();
      this.cdp = null;
    }
    if (this.proc) {
      const proc = this.proc;
      this.proc = null;
      proc.kill('SIGTERM');
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
      if (proc.exitCode === null) proc.kill('SIGKILL');
      await sleep(200);
    }
  }

  async restart() {
    await this.stop();
    await sleep(300);
    await this.launch();
  }

  async openFreshPopup() {
    if (this.popup) await this.makeChromePage(this.popup).close();
    const page = await this.openPopup();
    return page;
  }
}

class BiDi {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Set();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.type === 'error') reject(new Error(m.error + ': ' + m.message));
        else resolve(m.result);
      } else if (m.method) {
        for (const fn of this.listeners) {
          try {
            fn(m);
          } catch {}
        }
      }
    });
  }
  async open() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((res, rej) => {
      const timer = setTimeout(() => rej(new Error('BiDi open timed out')), 10000);
      this.ws.addEventListener('open', () => { clearTimeout(timer); res(); }, { once: true });
      this.ws.addEventListener('error', (e) => { clearTimeout(timer); rej(e); }, { once: true });
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error('BiDi call timed out after 20s: ' + method));
      }, 20000);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (e) {
        if (this.pending.delete(id)) { clearTimeout(timer); reject(e); }
      }
    });
  }
  onEvent(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

class FirefoxSession {
  constructor({ extDir, profileDir, screenshotDir, firefoxIdleMs }) {
    this.extDir = extDir;
    this.profileDir = profileDir;
    this.screenshotDir = screenshotDir;
    this.firefoxIdleMs = Number(firefoxIdleMs) > 0 ? Number(firefoxIdleMs) : 3000;
    this.errors = [];
    this.bidi = null;
    this.proc = null;
    this.contextId = null;
    this.popup = null;
  }

  async launch() {
    if (!FIREFOX_BIN) throw new Error('Firefox binary not found');
    const EXT_ID = 'notchkey@notchkey.example';
    const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
    const userJs = path.join(this.profileDir, 'user.js');
    if (!fs.existsSync(userJs)) {
      fs.writeFileSync(
        userJs,
        [
          'user_pref("extensions.webextensions.uuids", ' +
            JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID })) +
            ');',
          'user_pref("extensions.background.idle.timeout", ' + this.firefoxIdleMs + ');',
          'user_pref("extensions.eventPages.enabled", true);',
          'user_pref("xpinstall.signatures.required", false);',
        ].join('\n') + '\n',
      );
    }
    const proc = spawn(
      FIREFOX_BIN,
      ['--headless', '--no-remote', '--profile', this.profileDir, '--remote-debugging-port=0', 'about:blank'],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
      },
    );
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const deadline = Date.now() + 25000;
    while (!wsUrl && Date.now() < deadline) await sleep(100);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Firefox BiDi did not start');
    }
    const bidi = new BiDi(wsUrl + '/session');
    await bidi.open();
    this.bidi = bidi;
    bidi.onEvent((m) => this.onBiDiEvent(m));
    await bidi.send('session.new', { capabilities: {} });
    try {
      await bidi.send('session.subscribe', { events: ['log.entryAdded'] });
    } catch {}
    let installErr = null;
    try {
      await bidi.send('webExtension.install', {
        extensionData: { type: 'path', path: this.extDir },
      });
    } catch (e) {
      installErr = e;
    }
    let found = null;
    for (let i = 0; i < 80 && !found; i++) {
      try {
        const { contexts } = await bidi.send('browsingContext.getTree', {});
        found = contexts.find(
          (c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'),
        );
      } catch {}
      if (!found) await sleep(150);
    }
    if (!found) {
      if (installErr) throw new Error('Firefox extension install failed: ' + installErr.message);
      throw new Error('Firefox popup context not found');
    }
    this.contextId = found.context;
    try {
      await bidi.send('browsingContext.setViewport', {
        context: this.contextId,
        viewport: { width: 400, height: 600 },
      });
    } catch {}
    try {
      await bidi.send('script.addPreloadScript', {
        functionDeclaration:
          "function(){window.__qaErrors=[];window.addEventListener('error',function(e){try{window.__qaErrors.push({type:'error',message:e.message||String(e.error||'')})}catch{}});window.addEventListener('unhandledrejection',function(e){try{window.__qaErrors.push({type:'rejection',message:(e.reason&&(e.reason.message||String(e.reason)))||'unhandledrejection'})}catch{}});}",
      });
    } catch {}
    const page = this.makeFirefoxPage();
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  onBiDiEvent(m) {
    if (m.method === 'log.entryAdded') {
      const p = m.params || {};
      const level = p.level || '';
      const text = (p.text || p.message || '').slice(0, 500);
      if (level === 'error') {
        this.errors.push({ kind: p.type === 'javascript' ? 'page' : 'console', text });
      }
    }
  }

  makeFirefoxPage() {
    const bidi = this.bidi;
    const self = this;
    const context = this.contextId;
    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error(
          (r.exceptionDetails?.exception?.description || r.exceptionDetails?.text || 'Evaluation error').slice(0, 400),
        );
      }
      return unwrapBiDiValue(r.result);
    };
    const getRect = async (selector) => {
      const rect = await evalJs(
        '(function(){var el=document.querySelector(' +
          JSON.stringify(selector) +
          ');if(!el)return null;el.scrollIntoView({block:"center",inline:"center"});var r=el.getBoundingClientRect();return {x:Math.round(r.left+r.width/2),y:Math.round(r.top+r.height/2),w:r.width,h:r.height};})()',
      );
      if (!rect || rect.w <= 0 || rect.h <= 0) throw new Error('Element not clickable: ' + selector);
      return rect;
    };
    const performKey = async (actions) => {
      await bidi.send('input.performActions', {
        context,
        actions: [{ type: 'key', id: 'qa-keyboard', actions }],
      });
    };
    const page = {
      context,
      eval: evalJs,
      async wait(expr, timeoutMs = 10000) {
        const start = Date.now();
        let lastErr = '';
        while (Date.now() - start < timeoutMs) {
          try {
            if (await evalJs(expr)) return true;
          } catch (e) {
            lastErr = e.message;
          }
          await sleep(70);
        }
        let diag = '';
        try {
          diag = await evalJs(
            '({href:location.href,text:(document.getElementById("app")?.textContent||"").slice(0,220),active:(document.activeElement&&(document.activeElement.id||document.activeElement.dataset?.act||document.activeElement.tagName))||""})',
          );
        } catch {}
        throw new Error('Timeout waiting for condition ' + String(expr).replace(/\s+/g, ' ').slice(0, 100) + ' diag=' + JSON.stringify(diag) + (lastErr ? ' err=' + lastErr : ''));
      },
      async waitForSelector(selector, timeoutMs = 10000) {
        await page.wait('Boolean(document.querySelector(' + JSON.stringify(selector) + '))', timeoutMs);
      },
      async waitForGone(selector, timeoutMs = 10000) {
        await page.wait('!document.querySelector(' + JSON.stringify(selector) + ')', timeoutMs);
      },
      async click(selector) {
        const rect = await getRect(selector);
        await bidi.send('input.performActions', {
          context,
          actions: [
            {
              type: 'pointer',
              id: 'qa-mouse',
              parameters: { pointerType: 'mouse' },
              actions: [
                { type: 'pointerMove', x: rect.x, y: rect.y, origin: 'viewport' },
                { type: 'pointerDown', button: 0 },
                { type: 'pointerUp', button: 0 },
              ],
            },
          ],
        });
        await sleep(80);
      },
      async press(key, opts = {}) {
        let val = BIDI_KEYS[key];
        if (!val && key.length === 1) val = opts.shift ? key.toUpperCase() : key;
        if (!val) throw new Error('Unsupported key: ' + key);
        const acts = [];
        if (opts.ctrl) acts.push({ type: 'keyDown', value: BIDI_KEYS.Control });
        if (opts.shift) acts.push({ type: 'keyDown', value: BIDI_KEYS.Shift });
        acts.push({ type: 'keyDown', value: val }, { type: 'keyUp', value: val });
        if (opts.shift) acts.push({ type: 'keyUp', value: BIDI_KEYS.Shift });
        if (opts.ctrl) acts.push({ type: 'keyUp', value: BIDI_KEYS.Control });
        await performKey(acts);
        await sleep(60);
      },
      async type(text) {
        const actions = [];
        for (const ch of Array.from(text)) {
          actions.push({ type: 'keyDown', value: ch }, { type: 'keyUp', value: ch });
        }
        if (actions.length) await performKey(actions);
        await sleep(80);
      },
      async clearActive() {
        await page.press('a', { ctrl: true });
        await page.press('Backspace');
      },
      async fill(selector, text, { clear = true } = {}) {
        await page.click(selector);
        if (clear) {
          const val = await evalJs(
            '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?String(el.value||""):"";})()',
          );
          if (val) await page.clearActive();
        }
        await page.type(text);
      },
      async selectByKeyboard(selector, value) {
        const values = await evalJs(
          '(function(){var el=document.querySelector(' +
            JSON.stringify(selector) +
            '); if(!el) return null; if(document.activeElement!==el) el.focus(); return {values:Array.from(el.options).map(o=>o.value),index:el.selectedIndex};})()',
        );
        if (!values || !values.values.includes(value)) throw new Error('Option not found: ' + value);
        let idx = values.index;
        const target = values.values.indexOf(value);
        let guard = 0;
        while (idx !== target && guard++ < 12) {
          await page.press(idx < target ? 'ArrowDown' : 'ArrowUp');
          await sleep(120);
          idx = await evalJs(
            '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?el.selectedIndex:-1;})()',
          );
        }
        await sleep(80);
        const actual = await evalJs(
          '(function(){var el=document.querySelector(' + JSON.stringify(selector) + ');return el?el.value:null;})()',
        );
        if (actual !== value) throw new Error('Select value mismatch: wanted ' + value + ' got ' + actual);
        return true;
      },
      async active() {
        return await evalJs(
          '(function(){var a=document.activeElement; if(!a) return null; return {tag:a.tagName, id:a.id||"", act:a.dataset?a.dataset.act:undefined, label:a.getAttribute?String(a.getAttribute("aria-label")||a.textContent||"").trim().slice(0,60):""};})()',
        );
      },
      async screenshot(name) {
        if (!self.screenshotDir) return null;
        const r = await bidi.send('browsingContext.captureScreenshot', {
          context,
          origin: 'viewport',
        });
        let data = r.data || '';
        if (data.startsWith('data:')) data = data.split(',')[1] || '';
        const file = path.join(self.screenshotDir, name + '.png');
        fs.mkdirSync(self.screenshotDir, { recursive: true });
        fs.writeFileSync(file, Buffer.from(data, 'base64'));
        return name + '.png';
      },
      async close() {},
      async drainWindowErrors() {
        try {
          const arr = await evalJs('window.__qaErrors || []');
          if (Array.isArray(arr)) {
            for (const e of arr) {
              self.errors.push({ kind: 'page', text: String(e.message || e).slice(0, 500) });
            }
          }
          await evalJs('window.__qaErrors = []');
        } catch {}
        return [];
      },
    };
    this.popup = page;
    return page;
  }

  async reloadPopup() {
    const bidi = this.bidi;
    const context = this.contextId;
    try {
      await this.popup?.drainWindowErrors();
    } catch {}
    await bidi.send('browsingContext.reload', { context, wait: 'complete' });
    const page = this.makeFirefoxPage();
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  async openFreshPopup() {
    return await this.reloadPopup();
  }

  async stopServiceWorker() {
    // Forced idle timeout (plus grace): 3s for stop/wake races, longer for timeout checks.
    await sleep(this.firefoxIdleMs + 800);
    return true;
  }

  async stop() {
    if (this.bidi) {
      try {
        await this.bidi.send('session.end', {});
      } catch {}
      this.bidi.close();
      this.bidi = null;
    }
    if (this.proc) {
      const proc = this.proc;
      this.proc = null;
      proc.kill('SIGTERM');
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
      if (proc.exitCode === null) proc.kill('SIGKILL');
      await sleep(250);
    }
  }

  async restart() {
    await this.stop();
    await sleep(400);
    await this.launch();
  }
}

export async function launchBrowserSession(browserName, opts) {
  const session =
    browserName === 'chrome'
      ? new ChromeSession(opts)
      : browserName === 'firefox'
        ? new FirefoxSession(opts)
        : null;
  if (!session) throw new Error('Unsupported browser: ' + browserName);
  await session.launch();
  const popup = browserName === 'chrome' ? await session.openPopup() : session.popup;
  return { session, popup };
}

