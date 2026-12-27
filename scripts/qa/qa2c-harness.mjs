// Independent Chrome (CDP) and Firefox (WebDriver BiDi) QA harness for Step 2c.
// Supports multiple popup copies, preload script injection (for adversarial race/fault tests),
// real keyboard events, screenshots, SW/event-page stop, and real toolbar action open.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  BiDi,
  CDP,
  CHROME_BIN,
  FIREFOX_BIN,
  sleep,
  unwrapBiDiValue,
} from '../test-browsers.mjs';

const CHROME_KEYS = {
  Enter: { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' },
  Escape: { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 },
  Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', windowsVirtualKeyCode: 38 },
  ArrowLeft: { key: 'ArrowLeft', code: 'ArrowLeft', windowsVirtualKeyCode: 37 },
  ArrowRight: { key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 },
  Home: { key: 'Home', code: 'Home', windowsVirtualKeyCode: 36 },
  End: { key: 'End', code: 'End', windowsVirtualKeyCode: 35 },
  Backspace: { key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 },
  '/': { key: '/', code: 'Slash', windowsVirtualKeyCode: 191, text: '/' },
};

const BIDI_KEYS = {
  Enter: '\uE007',
  Escape: '\uE00C',
  Tab: '\uE004',
  ArrowDown: '\uE015',
  ArrowUp: '\uE013',
  ArrowLeft: '\uE012',
  ArrowRight: '\uE014',
  Home: '\uE011',
  End: '\uE010',
  Backspace: '\uE003',
  Shift: '\uE008',
};

export function makeTempExtCopy(
  srcDir,
  target,
  { allowLoopbackHost = true, autoOpenFirefoxPopup = true, enablePreload = false } = {},
) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `qa2c-ext-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  if (allowLoopbackHost) {
    // Only 127.0.0.1 is pre-granted for headless mock Vaultwarden; localhost is NOT granted
    // so activeTab tests on http://localhost:<port>/ prove activeTab alone reads the tab URL.
    m.host_permissions = ['http://127.0.0.1/*'];
  }
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox' && autoOpenFirefoxPopup) {
    const bgPath = path.join(tmpDir, 'background.js');
    const bg = fs.readFileSync(bgPath, 'utf8');
    const hook = `\n;(() => { const b = globalThis.browser || globalThis.chrome; if (b && b.tabs && b.runtime) { b.tabs.query({}).then((ts) => { const u = b.runtime.getURL('popup.html'); if (!ts.some((t) => t.url === u)) b.tabs.create({ url: u }); }).catch(() => {}); } })();\n`;
    fs.writeFileSync(bgPath, bg + hook);
  }
  if (enablePreload) {
    // Dormant test-only preload script injected only into disposable temp copy (never dist/).
    // Activates mockTabs / sendMessage interception only when localStorage flags are set.
    const preloadJs = `(() => {
      const raw = globalThis.browser || globalThis.chrome;
      if (!raw) return;
      let mockTabs = false;
      let interceptMessages = false;
      try {
        mockTabs = localStorage.getItem('__qaMockTabs') === '1';
        interceptMessages = localStorage.getItem('__qaIntercept') === '1';
      } catch {}
      const ctrl = {
        activeTab: { id: 101, windowId: 1, url: 'about:blank' },
        updatedListeners: [],
        activatedListeners: [],
        removedListeners: [],
        msgHandlers: [],
        setTab(tab) { this.activeTab = { ...tab }; },
        fireUpdated(tabId, changeInfo, tab) {
          if (tab) this.activeTab = { ...tab };
          for (const fn of this.updatedListeners) fn(tabId, changeInfo, tab || this.activeTab);
        },
        fireActivated(activeInfo, tab) {
          if (tab) this.activeTab = { ...tab };
          for (const fn of this.activatedListeners) fn(activeInfo);
        },
        fireRemoved(tabId, nextTab) {
          if (nextTab) this.activeTab = { ...nextTab };
          for (const fn of this.removedListeners) fn(tabId);
        },
      };
      globalThis.__qaCtrl = ctrl;
      if (!mockTabs && !interceptMessages) return;
      const origSend = raw.runtime.sendMessage.bind(raw.runtime);
      const wrappedRuntime = new Proxy(raw.runtime, {
        get(target, prop) {
          if (prop === 'sendMessage' && interceptMessages) {
            return async (msg) => {
              for (const h of ctrl.msgHandlers) {
                const out = await h(msg, origSend);
                if (out !== undefined) return out;
              }
              return origSend(msg);
            };
          }
          const v = Reflect.get(target, prop, target);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      });
      const fakeTabs = {
        async query() { return ctrl.activeTab ? [{ ...ctrl.activeTab }] : []; },
        onUpdated: {
          addListener(fn) { ctrl.updatedListeners.push(fn); },
          removeListener(fn) { ctrl.updatedListeners = ctrl.updatedListeners.filter((f) => f !== fn); },
        },
        onActivated: {
          addListener(fn) { ctrl.activatedListeners.push(fn); },
          removeListener(fn) { ctrl.activatedListeners = ctrl.activatedListeners.filter((f) => f !== fn); },
        },
        onRemoved: {
          addListener(fn) { ctrl.removedListeners.push(fn); },
          removeListener(fn) { ctrl.removedListeners = ctrl.removedListeners.filter((f) => f !== fn); },
        },
      };
      const proxy = new Proxy(raw, {
        get(target, prop) {
          if (prop === 'tabs' && mockTabs) return fakeTabs;
          if (prop === 'runtime' && interceptMessages) return wrappedRuntime;
          const v = Reflect.get(target, prop, target);
          return typeof v === 'function' ? v.bind(target) : v;
        },
      });
      for (const key of ['browser', 'chrome']) {
        if (key in globalThis) {
          try {
            Object.defineProperty(globalThis, key, { value: proxy, configurable: true, writable: true });
          } catch {}
        }
      }
    })();\n`;
    fs.writeFileSync(path.join(tmpDir, 'qa-preload.js'), preloadJs);
    const htmlPath = path.join(tmpDir, 'popup.html');
    const html = fs.readFileSync(htmlPath, 'utf8');
    fs.writeFileSync(
      htmlPath,
      html.replace('<script type="module" src="popup.js"></script>', '<script src="qa-preload.js"></script>\n  <script type="module" src="popup.js"></script>'),
    );
  }
  return tmpDir;
}

function makePageWrapper({ evalJs, fillImpl, clickImpl, pressKeyImpl, typeTextImpl, screenshotImpl, closeImpl, id }) {
  const page = {
    id,
    eval: evalJs,
    async wait(expr, timeoutMs = 15000) {
      const end = Date.now() + timeoutMs;
      let lastErr = null;
      while (Date.now() < end) {
        try {
          if (await evalJs('Boolean(' + expr + ')')) return true;
        } catch (e) {
          lastErr = e;
        }
        await sleep(50);
      }
      throw new Error('Timed out waiting for: ' + expr + (lastErr ? ' (last err: ' + lastErr.message + ')' : ''));
    },
    async waitForSelector(selector, timeoutMs = 15000) {
      await page.wait('document.querySelector(' + JSON.stringify(selector) + ')', timeoutMs);
    },
    async fill(selector, value) {
      await page.waitForSelector(selector);
      await fillImpl(selector, value);
    },
    async click(selector) {
      await page.waitForSelector(selector);
      await clickImpl(selector);
    },
    pressKey: pressKeyImpl,
    typeText: typeTextImpl,
    screenshot: screenshotImpl,
    close: closeImpl,
  };
  return page;
}

export async function assertNoVaultLeak(page, canaries, label) {
  const leaks = await page.eval(`(() => {
    const canaries = ${JSON.stringify(canaries)};
    const hits = [];
    const html = document.body ? document.body.innerHTML : '';
    const text = document.body ? document.body.innerText : '';
    const inputs = Array.from(document.querySelectorAll('input, textarea')).map((el) => el.value || '').join('\\n');
    const attrs = Array.from(document.querySelectorAll('[data-x],[data-item-id],[title],[aria-label]'))
      .map((el) => [el.getAttribute('data-x'), el.getAttribute('data-item-id'), el.getAttribute('title'), el.getAttribute('aria-label')].filter(Boolean).join(' '))
      .join('\\n');
    const haystack = html + '\\n' + text + '\\n' + inputs + '\\n' + attrs;
    for (const c of canaries) {
      if (c && haystack.includes(c)) hits.push(c);
    }
    return hits;
  })()`);
  if (leaks && leaks.length > 0) {
    throw new Error(`VAULT LEAK [${label}]: found canary text in DOM/state: ${leaks.join(', ')}`);
  }
}

export class ChromeQASession {
  constructor({ extDir, profileDir, headed = false }) {
    this.extDir = extDir;
    this.profileDir = profileDir || fs.mkdtempSync(path.join(os.tmpdir(), 'qa2c-chrome-'));
    this.headed = headed;
    this.cdp = null;
    this.proc = null;
    this.extId = null;
    this.popups = [];
  }

  async launch() {
    if (!CHROME_BIN) throw new Error('Chromium binary not found');
    const args = [
      ...(this.headed ? [] : ['--headless=new']),
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--remote-debugging-port=0',
      '--user-data-dir=' + this.profileDir,
      '--enable-unsafe-extension-debugging',
      '--window-size=900,720',
      'about:blank',
    ];
    const proc = spawn(CHROME_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const deadline = Date.now() + 25000;
    while (!wsUrl && Date.now() < deadline) await sleep(50);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Chromium did not start: ' + stderrBuf.slice(-300));
    }
    const cdp = new CDP(wsUrl);
    await cdp.open();
    this.cdp = cdp;
    const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: this.extDir });
    this.extId = extId;
    await this.waitForServiceWorker();
    return this;
  }

  async waitForServiceWorker(timeoutMs = 15000) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const { targetInfos } = await this.cdp.send('Target.getTargets');
      const sw = targetInfos.find(
        (t) => t.type === 'service_worker' && t.url === 'chrome-extension://' + this.extId + '/background.js',
      );
      if (sw) return sw.targetId;
      await sleep(80);
    }
    throw new Error('Chrome service worker did not register');
  }

  async stopServiceWorker() {
    const { targetInfos } = await this.cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) => t.type === 'service_worker' && t.url === 'chrome-extension://' + this.extId + '/background.js',
    );
    if (!sw) return false;
    await this.cdp.send('Target.closeTarget', { targetId: sw.targetId });
    for (let i = 0; i < 40; i++) {
      const { targetInfos: after } = await this.cdp.send('Target.getTargets');
      if (!after.some((t) => t.targetId === sw.targetId)) return true;
      await sleep(50);
    }
    return true;
  }

  async evalInServiceWorker(expr) {
    const swId = await this.waitForServiceWorker();
    const { sessionId } = await this.cdp.send('Target.attachToTarget', { targetId: swId, flatten: true });
    try {
      await this.cdp.send('Runtime.enable', {}, sessionId);
      const r = await this.cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'SW eval error');
      }
      return r.result?.value;
    } finally {
      await this.cdp.send('Target.detachFromTarget', { sessionId }).catch(() => {});
    }
  }

  async attachTargetAsPage(targetId, { resize = true } = {}) {
    const cdp = this.cdp;
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    if (resize) {
      await cdp.send(
        'Emulation.setDeviceMetricsOverride',
        { width: 400, height: 600, deviceScaleFactor: 1, mobile: false },
        sessionId,
      );
    }
    const evalJs = async (expr) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        throw new Error(
          (r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'Evaluation error').slice(0, 400),
        );
      }
      return r.result?.value;
    };
    const page = makePageWrapper({
      id: targetId,
      evalJs,
      async fillImpl(selector, value) {
        await evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(selector)});
          el.focus();
          el.value = ${JSON.stringify(value)};
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        })()`);
      },
      async clickImpl(selector) {
        await evalJs(`document.querySelector(${JSON.stringify(selector)}).click()`);
      },
      async pressKeyImpl(key, opts = {}) {
        const modifiers = opts.shift ? 8 : 0;
        const spec = CHROME_KEYS[key] || {
          key,
          code: key.length === 1 ? 'Key' + key.toUpperCase() : key,
          windowsVirtualKeyCode: key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0,
          text: key.length === 1 ? key : undefined,
        };
        await cdp.send(
          'Input.dispatchKeyEvent',
          {
            type: 'rawKeyDown',
            key: spec.key,
            code: spec.code,
            windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
            modifiers,
          },
          sessionId,
        );
        if (spec.text) {
          await cdp.send(
            'Input.dispatchKeyEvent',
            {
              type: 'char',
              text: spec.text,
              unmodifiedText: spec.text,
              key: spec.key,
              code: spec.code,
              windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
              modifiers,
            },
            sessionId,
          );
        }
        await cdp.send(
          'Input.dispatchKeyEvent',
          {
            type: 'keyUp',
            key: spec.key,
            code: spec.code,
            windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
            modifiers,
          },
          sessionId,
        );
      },
      async typeTextImpl(text) {
        for (const ch of text) {
          await cdp.send('Input.insertText', { text: ch }, sessionId);
        }
      },
      async screenshotImpl(outPath) {
        const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
      },
      async closeImpl() {
        await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      },
    });
    page.sessionId = sessionId;
    return page;
  }

  async openPopup({ preloadScript = null } = {}) {
    const cdp = this.cdp;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const page = await this.attachTargetAsPage(targetId, { resize: true });
    if (preloadScript) {
      await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: preloadScript }, page.sessionId);
    }
    const loaded = cdp.waitForEvent('Page.loadEventFired', page.sessionId, 15000);
    await cdp.send('Page.navigate', { url: 'chrome-extension://' + this.extId + '/popup.html' }, page.sessionId);
    await loaded;
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    this.popups.push(page);
    return page;
  }

  async openRealTab(url) {
    const cdp = this.cdp;
    const { targetId } = await cdp.send('Target.createTarget', { url });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Target.activateTarget', { targetId });
    await sleep(400);
    return {
      targetId,
      sessionId,
      async navigate(nextUrl) {
        const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000).catch(() => {});
        await cdp.send('Page.navigate', { url: nextUrl }, sessionId);
        await loaded;
        await sleep(250);
      },
      async activate() {
        await cdp.send('Target.activateTarget', { targetId });
        await sleep(200);
      },
      async close() {
        await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      },
    };
  }

  async triggerToolbarPopup(targetPageId = null, targetUrl = null) {
    const popupUrl = 'chrome-extension://' + this.extId + '/popup.html';
    const allTargets = (await this.cdp.send('Target.getTargets', { filter: [{ type: 'tab' }, { type: 'page' }] })).targetInfos;
    const before = allTargets.map((t) => t.targetId);
    // Chrome Extensions.triggerAction requires a 'tab' targetId (not a 'page' targetId).
    const tabTarget =
      allTargets.find((t) => t.type === 'tab' && targetUrl && t.url === targetUrl) ||
      allTargets.find((t) => t.type === 'tab' && t.url && t.url.startsWith('http://localhost')) ||
      allTargets.find((t) => t.type === 'tab');
    const actionTargetId = tabTarget?.targetId || targetPageId || undefined;
    let method = 'Extensions.triggerAction';
    let triggerErr = null;
    try {
      await this.cdp.send('Extensions.triggerAction', {
        id: this.extId,
        targetId: actionTargetId,
      });
    } catch (e) {
      triggerErr = e?.message || String(e);
      method = 'chrome.action.openPopup';
      await this.evalInServiceWorker('chrome.action.openPopup()');
    }
    let found = null;
    for (let i = 0; i < 60 && !found; i++) {
      const { targetInfos } = await this.cdp.send('Target.getTargets');
      found = targetInfos.find((t) => t.url === popupUrl && !before.includes(t.targetId));
      if (!found) await sleep(100);
    }
    if (!found) throw new Error(`Toolbar popup target did not appear via ${method} (triggerErr=${triggerErr})`);
    const page = await this.attachTargetAsPage(found.targetId, { resize: false });
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return { page, method, triggerErr };
  }

  async stop() {
    if (this.cdp) {
      try {
        await this.cdp.send('Browser.close');
      } catch {}
      this.cdp.close();
      this.cdp = null;
    }
    if (this.proc) {
      const proc = this.proc;
      this.proc = null;
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
      if (proc.exitCode === null) proc.kill('SIGKILL');
      await sleep(200);
    }
  }
}

export class FirefoxQASession {
  constructor({ extDir, profileDir, idleMs = 30000, headed = false }) {
    this.extDir = extDir;
    this.profileDir = profileDir || fs.mkdtempSync(path.join(os.tmpdir(), 'qa2c-firefox-'));
    this.idleMs = idleMs;
    this.headed = headed;
    this.bidi = null;
    this.proc = null;
    this.extUuid = '44445555-6666-7777-8888-9999aaaabbbb';
    this.popupUrl = `moz-extension://${this.extUuid}/popup.html`;
    this.anchorPage = null;
  }

  async launch() {
    if (!FIREFOX_BIN) throw new Error('Firefox binary not found');
    const EXT_ID = 'notchkey@notchkey.example';
    const userJs = path.join(this.profileDir, 'user.js');
    if (!fs.existsSync(userJs)) {
      fs.writeFileSync(
        userJs,
        [
          'user_pref("extensions.webextensions.uuids", ' + JSON.stringify(JSON.stringify({ [EXT_ID]: this.extUuid })) + ');',
          'user_pref("extensions.background.idle.timeout", ' + this.idleMs + ');',
          'user_pref("extensions.eventPages.enabled", true);',
          'user_pref("xpinstall.signatures.required", false);',
        ].join('\n') + '\n',
      );
    }
    const args = [
      ...(this.headed ? [] : ['--headless']),
      '--no-remote',
      '--profile',
      this.profileDir,
      '--remote-debugging-port=0',
      'about:blank',
    ];
    const proc = spawn(FIREFOX_BIN, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
    });
    this.proc = proc;
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const deadline = Date.now() + 25000;
    while (!wsUrl && Date.now() < deadline) await sleep(80);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Firefox BiDi did not start: ' + stderrBuf.slice(-300));
    }
    const bidi = new BiDi(wsUrl + '/session');
    await bidi.open();
    this.bidi = bidi;
    await bidi.send('session.new', { capabilities: {} });
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: this.extDir } });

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
    if (!found) throw new Error('Initial Firefox popup context did not appear');
    await bidi.send('browsingContext.setViewport', {
      context: found.context,
      viewport: { width: 400, height: 600 },
    }).catch(() => {});
    this.anchorPage = this.wrapContext(found.context);
    await this.anchorPage.waitForSelector('#app');
    await this.anchorPage.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return this;
  }

  wrapContext(context) {
    const bidi = this.bidi;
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
    return makePageWrapper({
      id: context,
      evalJs,
      async fillImpl(selector, value) {
        await evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(selector)});
          el.focus();
          el.value = ${JSON.stringify(value)};
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        })()`);
      },
      async clickImpl(selector) {
        await evalJs(`document.querySelector(${JSON.stringify(selector)}).click()`);
      },
      async pressKeyImpl(key, opts = {}) {
        const code = BIDI_KEYS[key] || key;
        const actions = [];
        if (opts.shift) actions.push({ type: 'keyDown', value: BIDI_KEYS.Shift });
        actions.push({ type: 'keyDown', value: code });
        actions.push({ type: 'keyUp', value: code });
        if (opts.shift) actions.push({ type: 'keyUp', value: BIDI_KEYS.Shift });
        await bidi.send('input.performActions', {
          context,
          actions: [{ type: 'key', id: 'kbd', actions }],
        });
      },
      async typeTextImpl(text) {
        const actions = [];
        for (const ch of text) {
          actions.push({ type: 'keyDown', value: ch });
          actions.push({ type: 'keyUp', value: ch });
        }
        await bidi.send('input.performActions', {
          context,
          actions: [{ type: 'key', id: 'kbd', actions }],
        });
      },
      async screenshotImpl(outPath) {
        const { data } = await bidi.send('browsingContext.captureScreenshot', { context });
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
      },
      async closeImpl() {
        await bidi.send('browsingContext.close', { context }).catch(() => {});
      },
    });
  }

  async openPopup({ preloadScript = null } = {}) {
    const beforeIds = new Set(
      (await this.bidi.send('browsingContext.getTree', {})).contexts.map((c) => c.context),
    );
    let preloadId = null;
    if (preloadScript) {
      const r = await this.bidi.send('script.addPreloadScript', {
        functionDeclaration: `() => { ${preloadScript} }`,
      });
      preloadId = r.script;
    }
    try {
      await this.anchorPage.eval(`browser.tabs.create({ url: browser.runtime.getURL('popup.html') })`);
      let found = null;
      for (let i = 0; i < 60 && !found; i++) {
        const { contexts } = await this.bidi.send('browsingContext.getTree', {});
        found = contexts.find(
          (c) => !beforeIds.has(c.context) && c.url && c.url.endsWith('/popup.html'),
        );
        if (!found) await sleep(100);
      }
      if (!found) throw new Error('New Firefox popup context did not appear');
      await this.bidi.send('browsingContext.setViewport', {
        context: found.context,
        viewport: { width: 400, height: 600 },
      }).catch(() => {});
      const page = this.wrapContext(found.context);
      await page.waitForSelector('#app');
      await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
      return page;
    } finally {
      if (preloadId) {
        await this.bidi.send('script.removePreloadScript', { script: preloadId }).catch(() => {});
      }
    }
  }

  async openRealTab(url) {
    const { context } = await this.bidi.send('browsingContext.create', { type: 'tab' });
    await this.bidi.send('browsingContext.navigate', { context, url, wait: 'complete' });
    return {
      context,
      navigate: async (nextUrl) => {
        await this.bidi.send('browsingContext.navigate', { context, url: nextUrl, wait: 'complete' });
      },
      activate: async () => {
        await this.bidi.send('browsingContext.activate', { context });
      },
      close: async () => {
        await this.bidi.send('browsingContext.close', { context }).catch(() => {});
      },
    };
  }

  async stopServiceWorker() {
    await sleep(this.idleMs + 700);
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
}

export async function launchQASession(browserName, opts) {
  const session =
    browserName === 'chrome' ? new ChromeQASession(opts) : new FirefoxQASession(opts);
  await session.launch();
  return session;
}
