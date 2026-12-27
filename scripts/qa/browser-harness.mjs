// Reusable headless Chrome (CDP) and Firefox (WebDriver BiDi) harness for QA checks.
// Every wait has a hard time limit. Never touches any real browser profile or server.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function findBrowser(candidates, envVar) {
  if (process.env[envVar] && fs.existsSync(process.env[envVar])) return process.env[envVar];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export const CHROME_BIN = findBrowser(
  ['/usr/bin/chromium', '/usr/bin/google-chrome', '/usr/bin/chromium-browser'],
  'CHROME_BIN',
);
export const FIREFOX_BIN = findBrowser(['/usr/bin/firefox', '/usr/bin/firefox-esr'], 'FIREFOX_BIN');

export function makeHeadlessExtCopy(srcDir, target, hostPermissions = ['http://127.0.0.1/*'], mutateFn = null) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa-ext-${target}-`));
  fs.cpSync(srcDir, tmpDir, { recursive: true });
  const mPath = path.join(tmpDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = hostPermissions;
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (target === 'firefox') {
    const bgPath = path.join(tmpDir, 'background.js');
    if (fs.existsSync(bgPath)) {
      const patch = `(() => {
        const g = globalThis.browser;
        if (!g?.permissions?.request) return;
        const orig = g.permissions.request.bind(g.permissions);
        g.permissions.request = (p) => orig(p).catch(() => true);
      })();\n`;
      const opener = `\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n`;
      fs.writeFileSync(bgPath, patch + fs.readFileSync(bgPath, 'utf8') + opener);
    }
  }
  if (mutateFn) mutateFn(tmpDir, m);
  return tmpDir;
}

export class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.eventWaiters = [];
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject, timer } = this.pending.get(m.id);
        clearTimeout(timer);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result);
      } else if (m.method) {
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
      const t = setTimeout(() => rej(new Error('CDP open timeout')), 15_000);
      this.ws.addEventListener('open', () => { clearTimeout(t); res(); }, { once: true });
      this.ws.addEventListener('error', (e) => { clearTimeout(t); rej(e); }, { once: true });
    });
  }
  send(method, params = {}, sessionId, timeoutMs = 30_000) {
    const id = ++this.id;
    const msg = sessionId ? { id, method, params, sessionId } : { id, method, params };
    this.ws.send(JSON.stringify(msg));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
    });
  }
  waitForEvent(method, sessionId, timeoutMs = 15_000) {
    return new Promise((resolve, reject) => {
      const entry = { method, sessionId, resolve: null };
      const timer = setTimeout(() => {
        const idx = this.eventWaiters.indexOf(entry);
        if (idx >= 0) this.eventWaiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for CDP event ${method}`));
      }, timeoutMs);
      entry.resolve = (params) => { clearTimeout(timer); resolve(params); };
      this.eventWaiters.push(entry);
    });
  }
  close() {
    for (const { reject, timer } of this.pending.values()) {
      clearTimeout(timer);
      reject(new Error('CDP closed'));
    }
    this.pending.clear();
    this.ws.close();
  }
}

export class BiDi {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject, timer } = this.pending.get(m.id);
        clearTimeout(timer);
        this.pending.delete(m.id);
        if (m.type === 'error') reject(new Error(`${m.error}: ${m.message}`));
        else resolve(m.result);
      }
    });
  }
  async open() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('BiDi open timeout')), 15_000);
      this.ws.addEventListener('open', () => { clearTimeout(t); res(); }, { once: true });
      this.ws.addEventListener('error', (e) => { clearTimeout(t); rej(e); }, { once: true });
    });
  }
  send(method, params = {}, timeoutMs = 45_000) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`BiDi ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
    });
  }
  close() {
    for (const { reject, timer } of this.pending.values()) {
      clearTimeout(timer);
      reject(new Error('BiDi closed'));
    }
    this.pending.clear();
    this.ws.close();
  }
}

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
  return v.value;
}

export async function waitForSelector(evalJs, selector, timeoutMs = 15_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const found = await evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`).catch(() => false);
    if (found) return;
    await sleep(80);
  }
  const diag = await evalJs('({ href: location.href, text: (document.body?.textContent || "").slice(0, 300) })').catch(() => null);
  throw new Error(`Timed out waiting for ${selector}. Diag: ${JSON.stringify(diag)}`);
}

export async function launchChrome(extDir, userDataDir, opts = {}) {
  const args = [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    '--window-size=1280,900',
    ...(opts?.extraArgs || []),
    'about:blank',
  ];
  if (extDir) args.push('--enable-unsafe-extension-debugging');

  const proc = spawn(CHROME_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let wsUrl = '';
  let stderrBuf = '';
  proc.stderr.on('data', (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 45_000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Chrome did not start: ${stderrBuf}`);
  }

  const cdp = new CDP(wsUrl);
  await cdp.open();

  let extId = null;
  if (extDir) {
    const loaded = await cdp.send('Extensions.loadUnpacked', { path: extDir });
    extId = loaded.id;
    let swOk = false;
    for (let i = 0; i < 60 && !swOk; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      swOk = targetInfos.some(
        (t) => t.type === 'service_worker' && t.url === `chrome-extension://${extId}/background.js`,
      );
      if (!swOk) await sleep(100);
    }
    assert(swOk, `Chrome service worker did not register for ${extId}`);
  }

  async function openPage(url) {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 30_000);
    await cdp.send('Page.navigate', { url }, sessionId);
    await loaded;
    const evalJs = async (expr, timeoutMs = 60_000) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression: expr, awaitPromise: true, returnByValue: true },
        sessionId,
        timeoutMs,
      );
      if (r.exceptionDetails) {
        throw new Error(`Eval error: ${r.exceptionDetails.text || r.exceptionDetails.exception?.description || JSON.stringify(r.exceptionDetails)}`);
      }
      return r.result?.value;
    };
    const close = async () => {
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
    };
    return { targetId, sessionId, evalJs, close };
  }

  async function openPopup() {
    assert(extId, 'No extension loaded');
    const page = await openPage(`chrome-extension://${extId}/popup.html`);
    for (let i = 0; i < 60; i++) {
      const len = await page.evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return page;
  }

  async function stopServiceWorker() {
    if (!extId) return true;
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
  }

  async function stop() {
    try { cdp.close(); } catch {}
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return { extId, cdp, openPage, openPopup, stopServiceWorker, stop };
}

export async function launchFirefox(extDir, profileDir, { idleMs = 3000 } = {}) {
  const EXT_ID = 'notchkey@notchkey.example';
  const EXT_UUID = '44445555-6666-7777-8888-9999aaaabbbb';

  const userJs = path.join(profileDir, 'user.js');
  if (!fs.existsSync(userJs)) {
    fs.writeFileSync(
      userJs,
      [
        `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID }))});`,
        `user_pref("extensions.background.idle.timeout", ${idleMs});`,
        `user_pref("extensions.eventPages.enabled", true);`,
        `user_pref("xpinstall.signatures.required", false);`,
      ].join('\n') + '\n',
    );
  }

  const proc = spawn(
    FIREFOX_BIN,
    ['--headless', '--no-remote', '--profile', profileDir, '--remote-debugging-port=0', 'about:blank'],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
  );

  let wsUrl = '';
  let stderrBuf = '';
  proc.stderr.on('data', (d) => {
    stderrBuf += d.toString();
    const m = stderrBuf.match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 45_000;
  while (!wsUrl && Date.now() < deadline) await sleep(100);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error(`Firefox BiDi did not start: ${stderrBuf}`);
  }

  const bidi = new BiDi(wsUrl + '/session');
  await bidi.open();
  await bidi.send('session.new', { capabilities: {} });
  if (extDir) {
    await bidi.send('webExtension.install', { extensionData: { type: 'path', path: extDir } });
  }

  let popupContext = null;

  async function pageIn(context) {
    const evalJs = async (expr, timeoutMs = 60_000) => {
      const r = await bidi.send(
        'script.evaluate',
        { expression: expr, target: { context }, awaitPromise: true, resultOwnership: 'none' },
        timeoutMs,
      );
      if (r.type === 'exception') {
        throw new Error(`Firefox eval error: ${r.exceptionDetails?.text}`);
      }
      return unwrapBiDiValue(r.result);
    };
    const close = async () => {};
    return { context, evalJs, close };
  }

  async function openPopup() {
    if (popupContext) {
      try {
        await bidi.send('browsingContext.reload', { context: popupContext, wait: 'complete' });
      } catch {
        popupContext = null;
      }
    }
    if (!popupContext) {
      for (let i = 0; i < 60; i++) {
        const { contexts } = await bidi.send('browsingContext.getTree', {});
        const found = contexts.find(
          (c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'),
        );
        if (found) {
          popupContext = found.context;
          break;
        }
        await sleep(100);
      }
      assert(popupContext, 'Firefox popup context not found');
    }
    const page = await pageIn(popupContext);
    for (let i = 0; i < 60; i++) {
      const len = await page.evalJs('document.getElementById("app")?.innerHTML.length || 0').catch(() => 0);
      if (len > 20) break;
      await sleep(50);
    }
    return page;
  }

  async function stopServiceWorker() {
    await sleep(idleMs + 800);
    return true;
  }

  async function stop() {
    try { await bidi.send('session.end', {}); } catch {}
    try { bidi.close(); } catch {}
    proc.kill('SIGTERM');
    await sleep(400);
    if (proc.exitCode === null) proc.kill('SIGKILL');
  }

  return { bidi, openPopup, stopServiceWorker, stop };
}
