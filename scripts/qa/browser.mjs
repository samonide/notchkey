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

export const CHROME_READY_RE = /DevTools listening on (ws:\/\/[^\s]+)(?=\s)/;
export const FIREFOX_READY_RE = /WebDriver BiDi listening on (ws:\/\/[^\s]+)(?=\s)/;

const LAUNCH_TIMEOUT_MS = 30000;
const LAUNCH_MAX_ATTEMPTS = 2;
const STDERR_BUF_MAX = 4096;
const STDERR_TAIL_MAX = 600;
const EXIT_CLOSE_GRACE_MS = 100;
const KILL_WAIT_MS = 3000;
const RETRY_DELAY_MS = 200;
const NON_RETRYABLE_SPAWN_CODES = new Set(['ENOENT', 'EACCES', 'ENOEXEC', 'EINVAL', 'EPERM']);

export function sanitizeStderrTail(raw, maxLen = STDERR_TAIL_MAX) {
  if (!raw) return '';
  let text = String(raw)
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .replace(/\b(bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/\b(authorization|cookie|password|passwd|secret|token|api[-_]?key)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1$2[REDACTED]')
    .trim()
    .replace(/\r?\n/g, ' | ');
  if (text.length > maxLen) {
    text = '...' + text.slice(-(maxLen - 3));
  }
  return text;
}

function appendBounded(buf, chunk, maxLen = STDERR_BUF_MAX) {
  const next = buf + chunk;
  return next.length > maxLen ? next.slice(-maxLen) : next;
}

function waitForExit(proc, timeoutMs) {
  if (proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      proc.removeListener?.('exit', done);
      proc.removeListener?.('close', done);
      resolve();
    };
    const timer = setTimeout(done, timeoutMs);
    proc.once('exit', done);
    proc.once('close', done);
  });
}

async function killAndWait(proc, timeoutMs = KILL_WAIT_MS) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  try {
    proc.kill('SIGKILL');
  } catch {}
  await waitForExit(proc, timeoutMs);
}

export async function launchWithReadyUrl({
  label,
  command,
  args,
  env,
  readyRe,
  timeoutMs = LAUNCH_TIMEOUT_MS,
  maxAttempts = LAUNCH_MAX_ATTEMPTS,
  killTimeoutMs = KILL_WAIT_MS,
  retryDelayMs = RETRY_DELAY_MS,
  spawnFn = spawn,
}) {
  const attempts = Math.max(1, maxAttempts);
  let lastError = null;
  let firstReason = '';

  for (let attempt = 1; attempt <= attempts; attempt++) {
    const spawnOpts = env ? { stdio: ['ignore', 'pipe', 'pipe'], env } : { stdio: ['ignore', 'pipe', 'pipe'] };
    const proc = spawnFn(command, args, spawnOpts);
    proc.stdout?.resume?.();

    let stderrBuf = '';
    let exited = false;
    let exitCode = null;
    let exitSignal = null;
    let spawnError = null;

    const outcome = await new Promise((resolve) => {
      let settled = false;
      let closeGraceTimer = null;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeoutTimer);
        if (closeGraceTimer) clearTimeout(closeGraceTimer);
        proc.stderr?.removeListener?.('data', onStderr);
        proc.removeListener?.('error', onError);
        proc.removeListener?.('exit', onExit);
        proc.removeListener?.('close', onClose);
        resolve(result);
      };
      const onStderr = (chunk) => {
        stderrBuf = appendBounded(stderrBuf, chunk.toString());
        const m = stderrBuf.match(readyRe);
        if (m) finish({ kind: 'ready', wsUrl: m[1] });
      };
      const onError = (err) => {
        spawnError = err;
        finish({ kind: 'error', err });
      };
      const onExit = (code, signal) => {
        exited = true;
        exitCode = code;
        exitSignal = signal;
        // Brief grace window so a final stderr chunk arriving before 'close' is captured.
        if (!closeGraceTimer) {
          closeGraceTimer = setTimeout(() => finish({ kind: 'exit', code, signal }), EXIT_CLOSE_GRACE_MS);
        }
      };
      const onClose = (code, signal) => {
        exited = true;
        if (exitCode === null && code !== undefined) exitCode = code;
        if (exitSignal === null && signal !== undefined) exitSignal = signal;
        finish({ kind: 'exit', code: exitCode, signal: exitSignal });
      };
      const timeoutTimer = setTimeout(() => finish({ kind: 'timeout' }), timeoutMs);

      proc.stderr?.on?.('data', onStderr);
      proc.once('error', onError);
      proc.once('exit', onExit);
      proc.once('close', onClose);
    });

    if (outcome.kind === 'ready') {
      proc.stderr?.resume?.();
      return { proc, wsUrl: outcome.wsUrl };
    }

    if (!exited && !spawnError) {
      await killAndWait(proc, killTimeoutMs);
    }

    let reason;
    if (outcome.kind === 'error') {
      const code = outcome.err?.code ? `${outcome.err.code}: ` : '';
      reason = `spawn error ${code}${outcome.err?.message || String(outcome.err)}`;
    } else if (outcome.kind === 'exit') {
      reason = `exited early (code=${outcome.code ?? 'null'}, signal=${outcome.signal ?? 'null'})`;
    } else {
      reason = `timed out after ${timeoutMs}ms`;
    }

    if (!firstReason) firstReason = reason;
    const tail = sanitizeStderrTail(stderrBuf) || '<empty>';
    const prev = attempt > 1 ? `; prior attempt ${firstReason}` : '';
    lastError = new Error(`${label} did not start (attempt ${attempt}/${attempts}, ${reason}${prev}; stderr: ${tail})`);

    const nonRetryable = Boolean(spawnError && NON_RETRYABLE_SPAWN_CODES.has(spawnError.code));
    if (nonRetryable || attempt === attempts) {
      throw lastError;
    }
    if (retryDelayMs > 0) await sleep(retryDelayMs);
  }

  throw lastError || new Error(`${label} did not start`);
}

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
    const { proc, wsUrl } = await launchWithReadyUrl({
      label: 'Chromium',
      command: CHROME_BIN,
      args: [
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
      readyRe: CHROME_READY_RE,
    });
    this.proc = proc;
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
    const { proc, wsUrl } = await launchWithReadyUrl({
      label: 'Firefox BiDi',
      command: FIREFOX_BIN,
      args: ['--headless', '--no-remote', '--profile', this.profileDir, '--remote-debugging-port=0', 'about:blank'],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
      readyRe: FIREFOX_READY_RE,
    });
    this.proc = proc;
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
