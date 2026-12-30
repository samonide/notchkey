import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  BiDi,
  CDP,
  CHROME_BIN,
  FIREFOX_BIN,
  sleep,
  unwrapBiDiValue,
} from '../test-browsers.mjs';

function makePage({ evalJs, fillImpl, clickImpl }) {
  const page = {
    eval: evalJs,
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
      await fillImpl(selector, value);
    },
    async click(selector) {
      await page.waitForSelector(selector);
      await clickImpl(selector);
    },
  };
  return page;
}

class ChromeSession {
  constructor({ extDir, profileDir }) {
    this.extDir = extDir;
    this.profileDir = profileDir;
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
    try {
      const { targetInfos } = await cdp.send('Target.getTargets');
      for (const t of targetInfos) {
        if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
          await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
        }
      }
    } catch {}
    return this;
  }

  async openPopup() {
    const cdp = this.cdp;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    this.popup = { targetId, sessionId };
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 400, height: 600, deviceScaleFactor: 1, mobile: false },
      sessionId,
    );
    try {
      const { targetInfos } = await cdp.send('Target.getTargets');
      for (const t of targetInfos) {
        if (t.type === 'page' && t.url.endsWith('/popup.html?onboarding=1')) {
          await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
        }
      }
    } catch {}
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
    await cdp.send('Page.navigate', { url: 'chrome-extension://' + this.extId + '/popup.html' }, sessionId);
    await loaded;
    await cdp.send('Target.activateTarget', { targetId }).catch(() => {});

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

    const page = makePage({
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
    });
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  async openFreshPopup() {
    if (this.popup) {
      try {
        await this.cdp.send('Target.closeTarget', { targetId: this.popup.targetId });
      } catch {}
      this.popup = null;
    }
    return this.openPopup();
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
    this.popup = null;
  }

  async restart() {
    await this.stop();
    await sleep(300);
    await this.launch();
  }
}

class FirefoxSession {
  constructor({ extDir, profileDir, firefoxIdleMs = 3000 }) {
    this.extDir = extDir;
    this.profileDir = profileDir;
    this.firefoxIdleMs = firefoxIdleMs;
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
          'user_pref("extensions.webextensions.uuids", ' + JSON.stringify(JSON.stringify({ [EXT_ID]: EXT_UUID })) + ');',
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
    await bidi.send('session.new', { capabilities: {} });
    let installErr = null;
    try {
      await bidi.send('webExtension.install', { extensionData: { type: 'path', path: this.extDir } });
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
      const { contexts } = await bidi.send('browsingContext.getTree', {});
      for (const c of contexts) {
        if (c.url && c.url.endsWith('/popup.html?onboarding=1')) {
          await bidi.send('browsingContext.close', { context: c.context }).catch(() => {});
        }
      }
    } catch {}
    try {
      await bidi.send('browsingContext.setViewport', {
        context: this.contextId,
        viewport: { width: 400, height: 600 },
      });
      await bidi.send('browsingContext.activate', { context: this.contextId }).catch(() => {});
    } catch {}
    const page = this.makeFirefoxPage();
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
  }

  makeFirefoxPage() {
    const bidi = this.bidi;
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
    const page = makePage({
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
    });
    this.popup = page;
    return page;
  }

  async openFreshPopup() {
    await this.bidi.send('browsingContext.reload', { context: this.contextId, wait: 'complete' });
    const page = this.makeFirefoxPage();
    await page.waitForSelector('#app');
    await page.wait('(document.getElementById("app")?.innerHTML||"").length > 20');
    return page;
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
