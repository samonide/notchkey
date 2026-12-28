// Independent Chrome (CDP) and Firefox (WebDriver BiDi) harness for Step 2d1 QA.
// Supports clean unhooked packed builds, optional disposable message-intercept preload,
// multiple popup copies, second probe extension, real keyboard input, SW stop, screenshots,
// and leak scanning (DOM, storage, console, and intercepted runtime messages).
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
  Space: { key: ' ', code: 'Space', windowsVirtualKeyCode: 32, text: ' ' },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
  ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', windowsVirtualKeyCode: 38 },
  Backspace: { key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 },
};

const BIDI_KEYS = {
  Enter: '\uE007',
  Escape: '\uE00C',
  Tab: '\uE004',
  Space: ' ',
  ArrowDown: '\uE015',
  ArrowUp: '\uE013',
  Backspace: '\uE003',
  Shift: '\uE008',
};

const FIREFOX_EXT_ID = 'notchkey@notchkey.example';
const FIREFOX_EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';
const PROBE_EXT_ID = 'probe@notchkey-qa.example';
const PROBE_EXT_UUID = '66667777-8888-9999-aaaa-bbbbccccdddd';

export function prepareTempExtension(srcDir, target, { allowLoopbackHost = true, intercept = false } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `qa2d1-ext-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  if (allowLoopbackHost) {
    // Only pre-grant 127.0.0.1 in disposable headless test copy so popup talks to throwaway Vaultwarden.
    m.host_permissions = ['http://127.0.0.1/*'];
  }
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));

  if (intercept) {
    // Test-only preload injected into disposable temp copy (never dist/).
    // Captures every runtime.sendMessage request/response and incoming runtime.onMessage payload,
    // and allows tests to delay/hold/release specific requests cleanly.
    const preload = `(() => {
      const api = globalThis.browser || globalThis.chrome;
      if (!api || !api.runtime) return;
      const log = [];
      const handlers = [];
      const pending = new Map();
      let seq = 0;
      const cloneSafe = (v) => {
        try { return JSON.parse(JSON.stringify(v)); } catch { return String(v); }
      };
      const ctrl = {
        log,
        handlers,
        pending,
        clearLog() { log.length = 0; },
        addHandler(fn) { handlers.push(fn); },
        clearHandlers() { handlers.length = 0; },
        holdNext(type) {
          let release;
          let started;
          const gate = new Promise((r) => { release = r; });
          const startedP = new Promise((r) => { started = r; });
          let used = false;
          handlers.push(async (msg, origSend) => {
            if (!used && msg && msg.type === type) {
              used = true;
              const realPromise = origSend(msg);
              started();
              await gate;
              return await realPromise;
            }
            return undefined;
          });
          return { started: startedP, release };
        },
        holdBeforeSend(type) {
          let release;
          let started;
          const gate = new Promise((r) => { release = r; });
          const startedP = new Promise((r) => { started = r; });
          let used = false;
          handlers.push(async (msg, origSend) => {
            if (!used && msg && msg.type === type) {
              used = true;
              started();
              await gate;
              return await origSend(msg);
            }
            return undefined;
          });
          return { started: startedP, release };
        },
      };
      globalThis.__qa = ctrl;
      const origSend = api.runtime.sendMessage.bind(api.runtime);
      const origOnAdd = api.runtime.onMessage?.addListener?.bind(api.runtime.onMessage);
      const wrappedRuntime = new Proxy(api.runtime, {
        get(t, prop) {
          if (prop === 'sendMessage') {
            return async (msg, ...rest) => {
              const id = ++seq;
              const entry = { id, dir: 'send', t: Date.now(), type: msg?.type || 'unknown', req: cloneSafe(msg), res: null, err: null };
              log.push(entry);
              try {
                let res;
                let handled = false;
                for (const h of [...handlers]) {
                  const out = await h(msg, (m) => origSend(m, ...rest));
                  if (out !== undefined) {
                    res = out;
                    handled = true;
                    break;
                  }
                }
                if (!handled) {
                  res = await origSend(msg, ...rest);
                }
                entry.res = cloneSafe(res);
                return res;
              } catch (e) {
                entry.err = String(e?.message || e);
                throw e;
              }
            };
          }
          if (prop === 'onMessage' && origOnAdd) {
            return new Proxy(api.runtime.onMessage, {
              get(ot, op) {
                if (op === 'addListener') {
                  return (fn) => origOnAdd((msg, sender, sendResponse) => {
                    log.push({ id: ++seq, dir: 'recv', t: Date.now(), type: msg?.type || 'unknown', msg: cloneSafe(msg) });
                    return fn(msg, sender, sendResponse);
                  });
                }
                const ov = Reflect.get(ot, op, ot);
                return typeof ov === 'function' ? ov.bind(ot) : ov;
              },
            });
          }
          const v = Reflect.get(t, prop, t);
          return typeof v === 'function' ? v.bind(t) : v;
        },
      });
      const wrappedApi = new Proxy(api, {
        get(t, prop) {
          if (prop === 'runtime') return wrappedRuntime;
          const v = Reflect.get(t, prop, t);
          return typeof v === 'function' ? v.bind(t) : v;
        },
      });
      for (const k of ['browser', 'chrome']) {
        if (k in globalThis) {
          try { Object.defineProperty(globalThis, k, { value: wrappedApi, configurable: true, writable: true }); } catch {}
        }
      }
    })();\n`;
    fs.writeFileSync(path.join(tmpDir, 'qa-preload.js'), preload);
    const htmlPath = path.join(tmpDir, 'popup.html');
    const html = fs.readFileSync(htmlPath, 'utf8');
    fs.writeFileSync(
      htmlPath,
      html.replace(
        '<script type="module" src="popup.js"></script>',
        '<script src="qa-preload.js"></script>\n  <script type="module" src="popup.js"></script>',
      ),
    );
  }
  return tmpDir;
}

export function createProbeExtension(target) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `qa2d1-probe-${target}-`));
  const manifest = {
    manifest_version: 3,
    name: 'qa-probe-ext',
    version: '0.1.0',
    ...(target === 'firefox'
      ? { browser_specific_settings: { gecko: { id: PROBE_EXT_ID, strict_min_version: '121.0' } } }
      : {}),
  };
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2));
  fs.writeFileSync(path.join(dir, 'probe.html'), '<!doctype html><html><body>probe</body></html>');
  return dir;
}

function makePage({ id, evalJs, pressKeyImpl, typeTextImpl, screenshotImpl, closeImpl, consoleEntries, clearConsole }) {
  const page = {
    id,
    consoleEntries,
    clearConsole,
    eval: evalJs,
    async wait(expr, timeoutMs = 12000) {
      const end = Date.now() + timeoutMs;
      let lastErr = '';
      while (Date.now() < end) {
        try {
          if (await evalJs('Boolean(' + expr + ')')) return true;
        } catch (e) {
          lastErr = String(e?.message || e);
        }
        await sleep(60);
      }
      throw new Error(`Timed out waiting for: ${expr}${lastErr ? ' (last: ' + lastErr + ')' : ''}`);
    },
    async waitForSelector(sel, timeoutMs = 12000) {
      await page.wait(`document.querySelector(${JSON.stringify(sel)})`, timeoutMs);
    },
    async fill(sel, val) {
      await page.waitForSelector(sel);
      await evalJs(`(() => {
        const el = document.querySelector(${JSON.stringify(sel)});
        el.focus();
        el.value = ${JSON.stringify(val)};
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
    },
    async click(sel) {
      await page.waitForSelector(sel);
      await evalJs(`document.querySelector(${JSON.stringify(sel)}).click()`);
    },
    async pressKey(key, opts = {}) {
      await pressKeyImpl(key, opts);
    },
    async typeText(text) {
      await typeTextImpl(text);
    },
    async screenshot(filePath) {
      if (!screenshotImpl) return false;
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      await screenshotImpl(filePath);
      return true;
    },
    async close() {
      await closeImpl();
    },
  };
  return page;
}

export async function launchBrowserSession({ target, extDir, probeExtDir = null, firefoxIdleMs = 2500 }) {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `qa2d1-prof-${target}-`));

  if (target === 'chrome') {
    if (!CHROME_BIN) throw new Error('Chrome binary not found');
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
        '--user-data-dir=' + profileDir,
        '--enable-unsafe-extension-debugging',
        '--window-size=400,600',
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let wsUrl = '';
    let stderrBuf = '';
    proc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) wsUrl = m[1];
    });
    const end = Date.now() + 20000;
    while (!wsUrl && Date.now() < end) await sleep(50);
    if (!wsUrl) {
      proc.kill('SIGKILL');
      throw new Error('Chromium did not start');
    }
    const cdp = new CDP(wsUrl);
    await cdp.open();
    const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
    let probeExtId = null;
    if (probeExtDir) {
      const pr = await cdp.send('Extensions.loadUnpacked', { path: probeExtDir });
      probeExtId = pr.id;
    }

    async function waitSw() {
      for (let i = 0; i < 100; i++) {
        const { targetInfos } = await cdp.send('Target.getTargets');
        const sw = targetInfos.find(
          (t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`,
        );
        if (sw) return sw.targetId;
        await sleep(100);
      }
      throw new Error('Chrome SW did not register');
    }
    await waitSw();

    async function openUrl(url, { width = 400, height = 600, waitApp = false, colorScheme = null } = {}) {
      const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      const consoleEntries = [];
      await cdp.send('Page.enable', {}, sessionId);
      await cdp.send('Runtime.enable', {}, sessionId);
      await cdp.send(
        'Emulation.setDeviceMetricsOverride',
        { width, height, deviceScaleFactor: 1, mobile: false },
        sessionId,
      );
      if (colorScheme) {
        await cdp.send(
          'Emulation.setEmulatedMedia',
          { features: [{ name: 'prefers-color-scheme', value: colorScheme }] },
          sessionId,
        );
      }
      const onConsole = (ev) => {
        if (ev.sessionId === sessionId) {
          if (ev.method === 'Runtime.consoleAPICalled') {
            const text = (ev.params?.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
            consoleEntries.push({ type: ev.params.type, text });
          } else if (ev.method === 'Runtime.exceptionThrown') {
            consoleEntries.push({ type: 'exception', text: ev.params?.exceptionDetails?.text || '' });
          }
        }
      };
      cdp.ws?.addEventListener?.('message', (raw) => {
        try {
          onConsole(JSON.parse(raw.data.toString()));
        } catch {}
      });
      // Fallback: also capture via console wrapper if ws event listener is unavailable
      const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
      await cdp.send('Page.navigate', { url }, sessionId);
      await loaded;

      const evalJs = async (expr) => {
        const r = await cdp.send(
          'Runtime.evaluate',
          { expression: expr, awaitPromise: true, returnByValue: true },
          sessionId,
        );
        if (r.exceptionDetails) {
          throw new Error(
            (r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'Eval error').slice(0, 400),
          );
        }
        return r.result?.value;
      };

      const page = makePage({
        id: targetId,
        evalJs,
        consoleEntries,
        clearConsole() { consoleEntries.length = 0; },
        async pressKeyImpl(key, opts = {}) {
          const spec = CHROME_KEYS[key] || { key, code: key, text: key.length === 1 ? key : undefined };
          const modifiers = opts.shift ? 8 : 0;
          await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', ...spec, modifiers }, sessionId);
          await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...spec, modifiers }, sessionId);
          await sleep(40);
        },
        async typeTextImpl(text) {
          await cdp.send('Input.insertText', { text }, sessionId);
          await sleep(40);
        },
        async screenshotImpl(filePath) {
          const { data } = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
          fs.writeFileSync(filePath, Buffer.from(data, 'base64'));
        },
        async closeImpl() {
          try { await cdp.send('Target.closeTarget', { targetId }); } catch {}
        },
      });
      if (waitApp) {
        await page.waitForSelector('#app');
        await page.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
      }
      return page;
    }

    return {
      target: 'chrome',
      extId,
      probeExtId,
      async openPopup(opts = {}) {
        return openUrl(`chrome-extension://${extId}/popup.html`, { waitApp: true, ...opts });
      },
      async openProbeExtPage() {
        if (!probeExtId) throw new Error('Probe extension not loaded');
        return openUrl(`chrome-extension://${probeExtId}/probe.html`);
      },
      async openWebPage(url) {
        return openUrl(url, { width: 800, height: 600 });
      },
      async stopBackground() {
        const { targetInfos } = await cdp.send('Target.getTargets');
        const sw = targetInfos.find(
          (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extId}/`),
        );
        if (sw) {
          await cdp.send('Target.closeTarget', { targetId: sw.targetId });
          await sleep(300);
        }
        const after = await cdp.send('Target.getTargets');
        return !after.targetInfos.some(
          (t) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extId}/`),
        );
      },
      async stop() {
        try { await cdp.send('Browser.close'); } catch {}
        try { cdp.close(); } catch {}
        proc.kill('SIGTERM');
        for (let i = 0; i < 30 && proc.exitCode === null; i++) await sleep(50);
        if (proc.exitCode === null) proc.kill('SIGKILL');
        await sleep(150);
        try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 }); } catch {}
      },
    };
  }

  // Firefox (WebDriver BiDi)
  if (!FIREFOX_BIN) throw new Error('Firefox binary not found');
  const uuidMap = { [FIREFOX_EXT_ID]: FIREFOX_EXT_UUID };
  if (probeExtDir) uuidMap[PROBE_EXT_ID] = PROBE_EXT_UUID;
  fs.writeFileSync(
    path.join(profileDir, 'user.js'),
    [
      `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify(uuidMap))});`,
      `user_pref("extensions.background.idle.timeout", ${firefoxIdleMs});`,
      'user_pref("extensions.eventPages.enabled", true);',
      'user_pref("xpinstall.signatures.required", false);',
    ].join('\n') + '\n',
  );
  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
    },
  );
  let wsBase = '';
  let stderrBuf = '';
  const onLine = (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsBase = m[1];
  };
  proc.stdout.on('data', onLine);
  proc.stderr.on('data', onLine);
  const end = Date.now() + 25000;
  while (!wsBase && Date.now() < end) await sleep(80);
  if (!wsBase) {
    proc.kill('SIGKILL');
    throw new Error('Firefox BiDi did not start');
  }
  const bidi = new BiDi(wsBase + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
  if (probeExtDir) {
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: probeExtDir } });
  }
  await bidi.send('session.subscribe', { events: ['log.entryAdded'] }).catch(() => {});
  const ffConsoleByCtx = new Map();
  bidi.ws?.addEventListener?.('message', (raw) => {
    try {
      const m = JSON.parse(raw.data.toString());
      if (m.method === 'log.entryAdded') {
        const ctx = m.params?.source?.context;
        if (ctx) {
          if (!ffConsoleByCtx.has(ctx)) ffConsoleByCtx.set(ctx, []);
          ffConsoleByCtx.get(ctx).push({
            type: m.params.level || m.params.type || 'log',
            text: String(m.params.text || ''),
          });
        }
      }
    } catch {}
  });

  async function openUrl(url, { width = 400, height = 600, waitApp = false, colorScheme = null } = {}) {
    const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
    await bidi.send('browsingContext.setViewport', { context, viewport: { width, height } }).catch(() => {});
    if (colorScheme) {
      await bidi.send('emulation.setEmulatedMedia', { contexts: [context], colorScheme }).catch(() => {});
    }
    const consoleEntries = [];
    ffConsoleByCtx.set(context, consoleEntries);
    await bidi.send('browsingContext.navigate', { context, url, wait: 'complete' });
    const evalJs = async (expr) => {
      const r = await bidi.send('script.evaluate', {
        expression: expr,
        target: { context },
        awaitPromise: true,
        resultOwnership: 'none',
      });
      if (r.type === 'exception') {
        throw new Error((r.exceptionDetails?.text || 'BiDi eval error').slice(0, 400));
      }
      return unwrapBiDiValue(r.result);
    };
    const page = makePage({
      id: context,
      evalJs,
      consoleEntries,
      clearConsole() { consoleEntries.length = 0; },
      async pressKeyImpl(key, opts = {}) {
        const val = BIDI_KEYS[key] || key;
        const actions = [];
        if (opts.shift) actions.push({ type: 'keyDown', value: BIDI_KEYS.Shift });
        actions.push({ type: 'keyDown', value: val });
        actions.push({ type: 'keyUp', value: val });
        if (opts.shift) actions.push({ type: 'keyUp', value: BIDI_KEYS.Shift });
        await bidi.send('input.performActions', {
          context,
          actions: [{ type: 'key', id: 'kbd', actions }],
        });
        await sleep(40);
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
        await sleep(40);
      },
      async screenshotImpl(filePath) {
        const res = await bidi.send('browsingContext.captureScreenshot', { context });
        if (res?.data) fs.writeFileSync(filePath, Buffer.from(res.data, 'base64'));
      },
      async closeImpl() {
        try { await bidi.send('browsingContext.close', { context }); } catch {}
      },
    });
    if (waitApp) {
      await page.waitForSelector('#app');
      await page.wait('(document.getElementById("app")?.innerHTML || "").length > 20');
    }
    return page;
  }

  return {
    target: 'firefox',
    extId: FIREFOX_EXT_ID,
    probeExtId: PROBE_EXT_ID,
    async openPopup(opts = {}) {
      return openUrl(`moz-extension://${FIREFOX_EXT_UUID}/popup.html`, { waitApp: true, ...opts });
    },
    async openProbeExtPage() {
      if (!probeExtDir) throw new Error('Probe extension not loaded');
      return openUrl(`moz-extension://${PROBE_EXT_UUID}/probe.html`);
    },
    async openWebPage(url) {
      return openUrl(url, { width: 800, height: 600 });
    },
    async stopBackground() {
      await sleep(firefoxIdleMs + 700);
      return true;
    },
    async stop() {
      try { await bidi.send('session.end', {}); } catch {}
      try { bidi.close(); } catch {}
      proc.kill('SIGTERM');
      for (let i = 0; i < 30 && proc.exitCode === null; i++) await sleep(50);
      if (proc.exitCode === null) proc.kill('SIGKILL');
      await sleep(150);
      try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 }); } catch {}
    },
  };
}

/**
 * Checks DOM (outerHTML, textContent, title, attrs, ids), storage.local, storage.session,
 * console entries, and intercepted runtime messages for forbidden secret strings.
 * Returns { ok: boolean, hits: string[] } — NEVER includes secret values in hits.
 */
export async function scanForLeaks(page, needles, { includeMessages = true, allowCodeInDom = false } = {}) {
  const labeled = Object.entries(needles).filter(([, v]) => typeof v === 'string' && v.length >= 4);
  const res = await page.eval(`(async () => {
    const api = globalThis.browser || globalThis.chrome;
    const html = document.documentElement ? document.documentElement.outerHTML : '';
    const title = document.title || '';
    let localStr = '';
    let sessionStr = '';
    try { localStr = JSON.stringify(await api.storage.local.get(null)); } catch {}
    try { sessionStr = JSON.stringify(await api.storage.session.get(null)); } catch {}
    const msgStr = ${includeMessages ? 'JSON.stringify(globalThis.__qa?.log || [])' : "''"};
    const msgInStr = ${includeMessages ? "JSON.stringify((globalThis.__qa?.log || []).map(e => e.dir === 'recv' ? e.msg : e.res))" : "''"};
    const pairs = ${JSON.stringify(labeled)};
    const hits = [];
    for (const [label, val] of pairs) {
      const compact = val.replace(/\\s+/g, '');
      const checkVal = (s) => s && (s.includes(val) || (label.includes('code') && compact.length >= 6 && s.includes(compact)));
      if (!(${allowCodeInDom} && label.includes('code')) && checkVal(html)) hits.push(label + ':dom');
      if (checkVal(title)) hits.push(label + ':title');
      if (checkVal(localStr)) hits.push(label + ':storage.local');
      if (checkVal(sessionStr)) hits.push(label + ':storage.session');
      if (label.includes('totpKey') && checkVal(msgInStr)) hits.push(label + ':message_to_popup');
      if (label.includes('totpKey') && checkVal(msgStr)) hits.push(label + ':message_any');
    }
    return {
      hits,
      hasMsgLog: Boolean(globalThis.__qa && Array.isArray(globalThis.__qa.log)),
      msgCount: globalThis.__qa?.log?.length || 0,
    };
  })()`);
  const consoleStr = JSON.stringify(page.consoleEntries || []);
  for (const [label, val] of labeled) {
    if (consoleStr.includes(val)) res.hits.push(label + ':console');
  }
  return { ok: res.hits.length === 0, hits: res.hits, hasMsgLog: res.hasMsgLog, msgCount: res.msgCount };
}
