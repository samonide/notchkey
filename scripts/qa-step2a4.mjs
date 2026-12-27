/**
 * Independent QA suite for notchkey PR 12 (Chrome post-ENOSPC OPFS storage recovery).
 * Covers items 1-9 in both Chrome and Firefox (Firefox: OPFS-absent regression checks).
 * Made-up accounts only. Never publishes profile files or secret values.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './qa/browser.mjs';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { KDF, adminUser, changeMasterPassword, waitForServer } from './qa/seed.mjs';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};
const GROUP = arg('--group', 'loss-table');
const BROWSER = arg('--browser', 'chrome');
const LABEL = process.env.QA_LABEL || '5253dd9';
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const BASE_DIST = process.env.BASE_DIST || '';
const REPORT_PATH = arg('--report', '');
const PROXY_PORT = 19281;
const IS_FF = BROWSER === 'firefox';
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
const OPFS_FILES = ['nk-clean', 'nk-gen', 'nk-backup.tmp', 'nk-backup.json'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if (await fn()) return true; } catch {}
    await sleep(stepMs);
  }
  return false;
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
function withTimeout(name, ms, fn) {
  let t;
  return Promise.race([
    fn().finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`Timeout (${ms}ms) in ${name}`)), ms); }),
  ]);
}
function log(msg) {
  process.stdout.write(`[QA2A4 ${BROWSER}/${LABEL}] ${msg}\n`);
}

// --- Small disk helpers ---
let keepFullTimer = null;
let fillerIdx = 0;
function fillDiskChunk(filePath) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  try {
    fd = fs.openSync(filePath, 'w');
    while (true) { try { fs.writeSync(fd, chunk); } catch { break; } }
    const small = Buffer.alloc(4096, 0x59);
    for (let i = 0; i < 512; i++) { try { fs.writeSync(fd, small); } catch { break; } }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
  }
}
function topUpSmallDisk() {
  if (!SMALL_DISK) return;
  try {
    if (fs.statfsSync(SMALL_DISK).bfree > 0) fillDiskChunk(path.join(SMALL_DISK, `qa-filler-${fillerIdx++}`));
  } catch {}
}
function freeSmallDisk() {
  if (keepFullTimer) { clearInterval(keepFullTimer); keepFullTimer = null; }
  if (!SMALL_DISK) return;
  try {
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('qa-filler-')) { try { fs.rmSync(path.join(SMALL_DISK, f), { force: true }); } catch {} }
    }
  } catch {}
}
function fillDiskLeavingBytes(leaveBytes) {
  freeSmallDisk();
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  const st = fs.statfsSync(SMALL_DISK);
  const avail = Number(st.bavail) * Number(st.bsize);
  const target = Math.max(0, avail - leaveBytes);
  const fp = path.join(SMALL_DISK, `qa-filler-leave-${fillerIdx++}`);
  const fd = fs.openSync(fp, 'w');
  try {
    const chunk = Buffer.alloc(1024 * 1024, 0x5a);
    let left = target;
    while (left > 0) {
      const n = Math.min(left, chunk.length);
      fs.writeSync(fd, n === chunk.length ? chunk : chunk.subarray(0, n));
      left -= n;
    }
  } finally {
    fs.closeSync(fd);
  }
  const after = fs.statfsSync(SMALL_DISK);
  return { availBefore: avail, written: target, availAfter: Number(after.bavail) * Number(after.bsize) };
}
async function fillUntilRefused(page) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  topUpSmallDisk();
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await page.eval(
      `(globalThis.browser ?? globalThis.chrome).storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
    ).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return i + 1;
    await sleep(25);
  }
  throw new Error('storage.local.set never refused on SMALL_DISK');
}

// --- Lightweight loopback trace collector for deterministic kill/race proof ---
async function startTraceServer() {
  const events = [];
  const waiters = [];
  const flags = {};
  const server = http.createServer((req, res) => {
    try {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/t') {
        const e = u.searchParams.get('e') || 'unknown';
        let d = null;
        const rawD = u.searchParams.get('d');
        if (rawD) { try { d = JSON.parse(rawD); } catch { d = rawD; } }
        const rec = { e, d, at: Date.now() };
        events.push(rec);
        for (let i = waiters.length - 1; i >= 0; i--) {
          if (waiters[i].pred(rec)) {
            const w = waiters.splice(i, 1)[0];
            clearTimeout(w.timer);
            w.resolve(rec);
          }
        }
        res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
        res.end();
        return;
      }
      if (u.pathname === '/flag') {
        const k = u.searchParams.get('k') || '';
        const consume = u.searchParams.get('consume') === '1';
        const val = Boolean(flags[k]);
        if (consume && val) flags[k] = false;
        res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
        res.end(JSON.stringify({ v: val }));
        return;
      }
    } catch {}
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
    res.end();
  });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    events,
    flags,
    setFlag: (k, v) => { flags[k] = Boolean(v); },
    count: (name) => events.filter((x) => x.e === name).length,
    clear: () => { events.length = 0; for (const k of Object.keys(flags)) delete flags[k]; },
    has: (name) => events.some((x) => x.e === name),
    find: (name) => events.find((x) => x.e === name) || null,
    waitFor: (pred, timeoutMs = 15000) => new Promise((resolve, reject) => {
      const hit = events.find(pred);
      if (hit) { resolve(hit); return; }
      const entry = { pred, resolve: null, timer: null };
      entry.timer = setTimeout(() => {
        const idx = waiters.indexOf(entry);
        if (idx >= 0) waiters.splice(idx, 1);
        reject(new Error(`Trace wait timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      entry.resolve = resolve;
      waiters.push(entry);
    }),
    stop: () => new Promise((res) => server.close(() => res())),
  };
}

function buildBgPatch({ opfsMode = null, traceUrl = null, extraMode = null } = {}) {
  const parts = [];
  if (traceUrl) {
    parts.push(`const __qaTrace = (e, d) => { try { fetch(${JSON.stringify(traceUrl)} + '/t?e=' + encodeURIComponent(e) + (d === undefined ? '' : '&d=' + encodeURIComponent(JSON.stringify(d)))).catch(() => {}); } catch {} };\n`);
  }
  if (opfsMode === 'refuse') {
    parts.push(`globalThis.__qaOpfsPatch = { mode: 'refuse', installedAt: Date.now(), calls: 0 };
if (globalThis.navigator?.storage) {
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: () => { globalThis.__qaOpfsPatch.calls++; return Promise.reject(new DOMException('Injected OPFS refusal', 'SecurityError')); },
  });
}\n`);
  } else if (opfsMode === 'hang') {
    parts.push(`globalThis.__qaOpfsPatch = { mode: 'hang', installedAt: Date.now(), calls: 0 };
if (globalThis.navigator?.storage) {
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: () => { globalThis.__qaOpfsPatch.calls++; return new Promise(() => {}); },
  });
}\n`);
  } else if (opfsMode === 'refuse-backup-remove') {
    parts.push(`(() => {
  globalThis.__qaOpfsPatch = { mode: 'refuse-backup-remove', installedAt: Date.now(), calls: 0 };
  const orig = globalThis.navigator?.storage?.getDirectory?.bind(globalThis.navigator.storage);
  if (!orig) return;
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: async () => {
      globalThis.__qaOpfsPatch.calls++;
      const root = await orig();
      const origRemove = root.removeEntry.bind(root);
      root.removeEntry = async (name, opts) => {
        if (name === 'nk-backup.json' || name === 'nk-backup.tmp') {
          throw new DOMException('Injected backup delete failure', 'NoModificationAllowedError');
        }
        return origRemove(name, opts);
      };
      return root;
    },
  });
})();\n`);
  }
  if (extraMode === 'signout-trace' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origAdd = api.runtime.onMessage.addListener.bind(api.runtime.onMessage);
  api.runtime.onMessage.addListener = (fn) => origAdd((msg, sender, sendResponse) => {
    if (msg?.type === 'signOut') __qaTrace('so_recv', { t: Date.now() });
    return fn(msg, sender, sendResponse);
  });
  const origSet = api.storage.local.set.bind(api.storage.local);
  api.storage.local.set = async (items) => {
    if (items && items.signingOut === true) __qaTrace('signingOut_set_start', { keys: Object.keys(items) });
    const r = await origSet(items);
    if (items && items.signingOut === true) __qaTrace('signingOut_set_done', { keys: Object.keys(items) });
    return r;
  };
  const origClear = api.storage.local.clear.bind(api.storage.local);
  api.storage.local.clear = async () => {
    __qaTrace('local_clear_start');
    const r = await origClear();
    __qaTrace('local_clear_done');
    return r;
  };
})();\n`);
  } else if (extraMode === 'kill-after-refusal' && traceUrl) {
    parts.push(`(() => {
  const orig = globalThis.navigator?.storage?.getDirectory?.bind(globalThis.navigator.storage);
  if (!orig) return;
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: async () => {
      const root = await orig();
      const origRemove = root.removeEntry.bind(root);
      root.removeEntry = async (name, opts) => {
        if (name === 'nk-clean') {
          __qaTrace('clean_remove_enter');
          await new Promise((r) => setTimeout(r, 15000));
        }
        return origRemove(name, opts);
      };
      return root;
    },
  });
})();\n`);
  } else if (extraMode === 'mid-repair-kill' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const orig = globalThis.navigator?.storage?.getDirectory?.bind(globalThis.navigator.storage);
  if (!orig) return;
  let clearedAfterBackup = false;
  let backupReady = false;
  const origClear = api.storage.local.clear.bind(api.storage.local);
  api.storage.local.clear = async () => {
    const r = await origClear();
    if (backupReady && !clearedAfterBackup) {
      clearedAfterBackup = true;
      __qaTrace('local_cleared_in_heal');
      await new Promise((res) => setTimeout(res, 15000));
    }
    return r;
  };
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: async () => {
      const root = await orig();
      const origGetFH = root.getFileHandle.bind(root);
      root.getFileHandle = async (name, opts) => {
        const fh = await origGetFH(name, opts);
        if (name === 'nk-backup.tmp' && typeof fh.move === 'function') {
          const origMove = fh.move.bind(fh);
          fh.move = async (dest) => {
            const r = await origMove(dest);
            if (dest === 'nk-backup.json') {
              backupReady = true;
              __qaTrace('backup_ready');
            }
            return r;
          };
        }
        return fh;
      };
      return root;
    },
  });
})();\n`);
  } else if (extraMode === 'swallow-reset') {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origAdd = api.runtime.onMessage.addListener.bind(api.runtime.onMessage);
  api.runtime.onMessage.addListener = (fn) => origAdd((msg, sender, sendResponse) => {
    if (msg?.type === 'resetLocal') {
      sendResponse(undefined);
      return false;
    }
    if (globalThis.__qaFailGetState && msg?.type === 'getState') {
      sendResponse({ ok: false, error: 'Injected unreadable state for fallback test.' });
      return false;
    }
    return fn(msg, sender, sendResponse);
  });
})();\n`);
  } else if (extraMode === 'delay-queue-for-lock' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origSet = api.storage.local.set.bind(api.storage.local);
  let armed = true;
  api.storage.local.set = async (items) => {
    if (armed && items && 'prefs' in items && items.prefs?.theme === 'dark') {
      armed = false;
      __qaTrace('queue_held_start');
      await new Promise((r) => setTimeout(r, 1500));
      __qaTrace('queue_held_end');
    }
    return origSet(items);
  };
})();\n`);
  } else if (extraMode === 'fail-session-clear') {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  globalThis.__qaFailSessionClear = false;
  const origClear = api.storage.session.clear.bind(api.storage.session);
  const origRemove = api.storage.session.remove.bind(api.storage.session);
  const origSet = api.storage.session.set.bind(api.storage.session);
  api.storage.session.clear = async () => {
    if (globalThis.__qaFailSessionClear) throw new Error('Injected session.clear failure');
    return origClear();
  };
  api.storage.session.remove = async (k) => {
    if (globalThis.__qaFailSessionClear) throw new Error('Injected session.remove failure');
    return origRemove(k);
  };
  api.storage.session.set = async (v) => {
    if (globalThis.__qaFailSessionClear && v && ('userKeyB64' in v || 'userKeyVersion' in v || 'accessToken' in v)) {
      throw new Error('Injected session.set failure');
    }
    return origSet(v);
  };
})();\n`);
  } else if (extraMode === 'sc-spy-reload' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origReload = api.runtime.reload?.bind(api.runtime);
  if (origReload) api.runtime.reload = () => { __qaTrace('reload_called'); return origReload(); };
})();\n`);
  } else if (extraMode === 'sc-fail-once' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origReload = api.runtime.reload?.bind(api.runtime);
  if (origReload) api.runtime.reload = () => { __qaTrace('reload_called'); return origReload(); };
  let failedOnce = false;
  const origClear = api.storage.session.clear.bind(api.storage.session);
  api.storage.session.clear = async () => {
    if (!failedOnce) { failedOnce = true; __qaTrace('session_clear_failed_once'); throw new Error('Injected one-time session.clear failure'); }
    return origClear();
  };
})();\n`);
  } else if (extraMode === 'sc-always-fail' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origAdd = api.runtime.onMessage.addListener.bind(api.runtime.onMessage);
  api.runtime.onMessage.addListener = (fn) => origAdd((msg, sender, sendResponse) => {
    if (msg?.type === 'lock' || msg?.type === 'signOut' || msg?.type === 'resetLocal') __qaTrace('sc_msg_' + msg.type);
    return fn(msg, sender, sendResponse);
  });
  const origReload = api.runtime.reload?.bind(api.runtime);
  if (origReload) api.runtime.reload = () => { __qaTrace('reload_called'); return origReload(); };
  const shouldFail = () => fetch(${JSON.stringify(traceUrl)} + '/flag?k=failSc').then((r) => r.json()).then((j) => Boolean(j.v)).catch(() => true);
  const origClear = api.storage.session.clear.bind(api.storage.session);
  const origRemove = api.storage.session.remove.bind(api.storage.session);
  const origSet = api.storage.session.set.bind(api.storage.session);
  api.storage.session.clear = async () => { if (await shouldFail()) throw new Error('Injected session.clear failure'); return origClear(); };
  api.storage.session.remove = async (k) => { if (await shouldFail()) throw new Error('Injected session.remove failure'); return origRemove(k); };
  api.storage.session.set = async (v) => {
    if (v && ('userKeyB64' in v || 'userKeyVersion' in v || 'accessToken' in v) && await shouldFail()) {
      throw new Error('Injected session.set failure');
    }
    return origSet(v);
  };
})();\n`);
  } else if (extraMode === 'sc-always-fail-no-reload' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  try { Object.defineProperty(api.runtime, 'reload', { configurable: true, value: undefined }); } catch { api.runtime.reload = undefined; }
  const shouldFail = () => fetch(${JSON.stringify(traceUrl)} + '/flag?k=failSc').then((r) => r.json()).then((j) => Boolean(j.v)).catch(() => true);
  const origClear = api.storage.session.clear.bind(api.storage.session);
  const origRemove = api.storage.session.remove.bind(api.storage.session);
  const origSet = api.storage.session.set.bind(api.storage.session);
  api.storage.session.clear = async () => { if (await shouldFail()) throw new Error('Injected session.clear failure'); return origClear(); };
  api.storage.session.remove = async (k) => { if (await shouldFail()) throw new Error('Injected session.remove failure'); return origRemove(k); };
  api.storage.session.set = async (v) => {
    if (v && ('userKeyB64' in v || 'userKeyVersion' in v || 'accessToken' in v) && await shouldFail()) {
      throw new Error('Injected session.set failure');
    }
    return origSet(v);
  };
})();\n`);
  } else if (extraMode === 'sc-refuse-remove-reason-once' && traceUrl) {
    parts.push(`(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const origRemove = api.storage.local.remove.bind(api.storage.local);
  api.storage.local.remove = async (keys) => {
    const wantsReason = keys === 'lockReason' || (Array.isArray(keys) && keys.includes('lockReason'));
    if (wantsReason) {
      const f = await fetch(${JSON.stringify(traceUrl)} + '/flag?k=refuseRemove&consume=1').then((r) => r.json()).catch(() => ({ v: false }));
      if (f.v) {
        __qaTrace('remove_lock_reason_refused_once');
        throw new Error('Injected lockReason removal refusal');
      }
    }
    return origRemove(keys);
  };
})();\n`);
  }
  return parts.join('');
}

// Read globalThis.__qaOpfsPatch directly from Chrome's extension Service Worker target.
async function readSwOpfsPatch(session) {
  if (IS_FF || !session?.cdp || !session?.extId) return { err: 'not-chrome' };
  try {
    const { targetInfos } = await session.cdp.send('Target.getTargets');
    const sw = targetInfos.find(
      (t) => t.type === 'service_worker' && String(t.url || '').includes(session.extId),
    );
    if (!sw) return { found: false };
    const { sessionId } = await session.cdp.send('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
    try {
      const r = await session.cdp.send('Runtime.evaluate', {
        expression: 'globalThis.__qaOpfsPatch || null',
        returnByValue: true,
      }, sessionId);
      return { found: true, patch: r.result?.value ?? null };
    } finally {
      await session.cdp.send('Target.detachFromTarget', { sessionId }).catch(() => {});
    }
  } catch (e) {
    return { err: String(e) };
  }
}

// --- Extension copy & OPFS fault injection ---
function makeExtCopy(srcDir, { opfsMode = null, traceUrl = null, extraMode = null, manifestVersion = null } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa2a4-${BROWSER}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  if (manifestVersion) m.version = manifestVersion;
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (IS_FF) {
    fs.appendFileSync(
      path.join(tmp, 'background.js'),
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n",
    );
  }
  const patch = buildBgPatch({ opfsMode, traceUrl, extraMode });
  if (patch) {
    const bg = path.join(tmp, 'background.js');
    fs.writeFileSync(bg, patch + fs.readFileSync(bg, 'utf8'));
  }
  if (extraMode === 'swallow-reset' && opfsMode === 'refuse-backup-remove') {
    const popupJs = path.join(tmp, 'popup.js');
    if (fs.existsSync(popupJs)) {
      const pPatch = `(() => {
  const orig = globalThis.navigator?.storage?.getDirectory?.bind(globalThis.navigator.storage);
  if (!orig) return;
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: async () => {
      const root = await orig();
      const origRemove = root.removeEntry.bind(root);
      root.removeEntry = async (name, opts) => {
        if ((name === 'nk-backup.json' || name === 'nk-backup.tmp') && globalThis.__qaBlockRemove) {
          throw new DOMException('Injected popup backup delete failure', 'NoModificationAllowedError');
        }
        return origRemove(name, opts);
      };
      return root;
    },
  });
})();\n`;
      fs.writeFileSync(popupJs, pPatch + fs.readFileSync(popupJs, 'utf8'));
    }
  }
  return tmp;
}

// --- Stop / Restart helpers ---
async function stopClean(session) {
  if (IS_FF) { await session.stop(); await sleep(300); return; }
  const proc = session.proc, cdp = session.cdp;
  session.proc = null; session.cdp = null;
  if (cdp) {
    await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
    try { cdp.close(); } catch {}
  }
  if (proc) {
    for (let i = 0; i < 160 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  await sleep(250);
}
async function stopKill(session) {
  if (IS_FF) { await session.stop(); await sleep(200); return; }
  const proc = session.proc, cdp = session.cdp;
  session.proc = null; session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null; i++) await sleep(50);
  }
  await sleep(200);
}
async function restartClean(session) {
  await stopClean(session);
  await session.launch();
  return IS_FF ? session.popup : await session.openPopup();
}
async function reopenAfterReload(session) {
  await sleep(1000);
  if (!IS_FF) {
    // Wait for the reloaded extension's service worker to come back (and retry popup open past chrome-error://).
    let swBack = false;
    let lastTargets = [];
    for (let i = 0; i < 40 && !swBack; i++) {
      try {
        const { targetInfos } = await session.cdp.send('Target.getTargets');
        lastTargets = targetInfos.map((t) => ({ type: t.type, url: String(t.url || '').slice(0, 80) }));
        swBack = targetInfos.some((t) => t.type === 'service_worker' && String(t.url || '').includes(session.extId));
      } catch {}
      if (!swBack) await sleep(200);
    }
    let lastPage = null;
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        lastPage = await session.openPopup();
        return lastPage;
      } catch (e) {
        if (attempt === 3) {
          throw new Error(`Chrome popup did not recover after runtime.reload(): swBack=${swBack} targets=${JSON.stringify(lastTargets)} err=${e.message}`);
        }
        await sleep(600);
      }
    }
    return lastPage;
  }
  let found = null;
  for (let i = 0; i < 60 && !found; i++) {
    try {
      const { contexts } = await session.bidi.send('browsingContext.getTree', {});
      found = contexts.find((c) => c.url && c.url.startsWith('moz-extension://') && c.url.endsWith('/popup.html'));
    } catch {}
    if (!found) await sleep(150);
  }
  expect(Boolean(found), 'Firefox popup tab did not reopen after runtime.reload()');
  session.contextId = found.context;
  const page = session.makeFirefoxPage();
  await page.waitForSelector('#app', 15000);
  return page;
}

async function restartKill(session) {
  await stopKill(session);
  await session.launch();
  return IS_FF ? session.popup : await session.openPopup();
}

// --- OPFS inspection (via extension popup page) ---
async function listOpfs(page) {
  return await page.eval(`(async () => {
    if (!navigator.storage?.getDirectory) return { supported: false, files: {} };
    try {
      const root = await navigator.storage.getDirectory();
      const files = {};
      for await (const [name, handle] of root.entries()) {
        if (handle.kind === 'file') {
          const f = await handle.getFile();
          files[name] = { size: f.size };
        }
      }
      return { supported: true, files };
    } catch (e) {
      return { supported: true, err: String(e), files: {} };
    }
  })()`).catch((e) => ({ err: String(e), files: {} }));
}
async function readOpfsTexts(page) {
  return await page.eval(`(async () => {
    const out = {};
    const root = await navigator.storage.getDirectory();
    for await (const [name, handle] of root.entries()) {
      if (handle.kind === 'file') {
        const f = await handle.getFile();
        out[name] = await f.text();
      }
    }
    return out;
  })()`);
}

// --- Crypto & Vaultwarden helpers ---
async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa2a4-crypto-${BROWSER}-${GROUP}.mjs`);
  await esbuild.build({
    stdin: {
      contents: `export * from './src/crypto/bytes.ts';
export * from './src/crypto/kdf.ts';
export * from './src/crypto/enc-v1.ts';
export * from './src/crypto/cose.ts';
export * from './src/crypto/vault.ts';
export * from './src/api/client.ts';`,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: bundlePath,
  });
  return await import(pathToFileURL(bundlePath).href);
}
async function fetchJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, text, json };
}
async function createOneAccount(app, { email, password, items = [] }) {
  const kdf = KDF.pbkdf2;
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);
  const rawUserKey = app.randomBytes(64);
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const kp = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await fetchJson(VW_URL + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA 2a4', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  let tokStr = ver.text.replace(/^"|"$/g, '');
  if (ver.json && typeof ver.json === 'string') tokStr = ver.json;
  else if (ver.json && typeof ver.json.token === 'string') tokStr = ver.json.token;
  const reg = await fetchJson(VW_URL + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email, name: 'QA 2a4', masterPasswordHash, masterPasswordHint: null,
      emailVerificationToken: tokStr,
      kdf: kdf.kdf, kdfIterations: kdf.iterations, kdfMemory: null, kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status} ${String(reg.text || '').slice(0, 160)}`);
  const tok = await app.requestPasswordToken({ serverUrl: VW_URL, email, passwordHash: masterPasswordHash, deviceId: crypto.randomUUID() });
  const userKey = { version: 1, rawKey: rawUserKey };
  for (const item of items) await postCipher(app, tok.accessToken, userKey, item);
  return { email, password, kdf, accessToken: tok.accessToken, userKey };
}
async function postCipher(app, token, userKey, item) {
  const body = {
    type: 1,
    name: await app.encryptV1(app.utf8ToBytes(item.name), userKey.rawKey),
    login: {
      username: await app.encryptV1(app.utf8ToBytes(item.username), userKey.rawKey),
      password: await app.encryptV1(app.utf8ToBytes(item.password), userKey.rawKey),
      uris: item.uri ? [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), userKey.rawKey), match: null }] : [],
    },
  };
  const r = await fetchJson(VW_URL + '/api/ciphers', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  expect(r.ok, `postCipher failed: ${r.status}`);
}

const getState = (p) => p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
const getLocalKeys = (p) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(null).then(o => Object.keys(o).sort())`).catch(() => ['ERR']);
const getLocalRaw = (p, keys) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(${JSON.stringify(keys)})`).catch(() => ({ err: true }));
const getSess = (p, keys) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.session.get(${JSON.stringify(keys)})`).catch(() => ({}));
const bodyText = (p) => p.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);

async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await getState(page))?.state?.screen === 'unlocked', 45000, 200);
  expect(ok, `connectViaUi failed for ${acct.email}`);
  await page.waitForSelector('#list', 15000);
}
async function lockViaUi(page) {
  await page.click('.foot [data-act=lock]');
  await page.waitForSelector('#uf', 15000);
}
async function submitUnlock(page, password, timeoutMs = 25000) {
  await page.wait(`Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`, 10000);
  await page.fill('#mp', password);
  await page.eval(`(() => {
    window.__pSaw = false;
    window.__pObs?.disconnect?.();
    const obs = new MutationObserver(() => {
      const b = document.querySelector('#uf button[type=submit]');
      if (!b || b.disabled || (b.textContent || '').includes('Unlocking')) window.__pSaw = true;
    });
    obs.observe(document.body, { childList: true, subtree: true, attributes: true });
    window.__pObs = obs;
  })()`);
  await page.click('#uf button[type=submit]');
  await waitUntil(() => page.eval(`Boolean(window.__pSaw || !document.querySelector('#uf'))`), 8000, 40);
  await page.eval(`window.__pObs?.disconnect?.()`);
  await waitUntil(() => page.eval(`!document.querySelector('#uf') || !document.querySelector('#uf button[type=submit]')?.disabled`), timeoutMs, 80);
}

// Grow the connected vault's encrypted syncCache to ~12.2 MB using real encrypted cipher clones.
async function growVaultTo12Mb(page) {
  const res = await page.eval(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const { syncCache } = await api.storage.local.get(['syncCache']);
    if (!syncCache || !Array.isArray(syncCache.ciphers) || !syncCache.ciphers.length) return { ok: false, size: 0 };
    const base = syncCache.ciphers[0];
    const unit = JSON.stringify(base).length + 20;
    const need = Math.max(1, Math.ceil((13200000 - JSON.stringify(syncCache).length) / unit));
    const cloned = [...syncCache.ciphers];
    for (let i = 0; i < need; i++) {
      cloned.push({ ...base, id: 'pad-' + i });
    }
    const next = { syncedAt: syncCache.syncedAt, ciphers: cloned };
    await api.storage.local.set({ syncCache: next });
    return { ok: true, count: cloned.length, size: JSON.stringify(next).length };
  })()`);
  expect(res.ok && res.size >= 12000000, `growVaultTo12Mb failed: ${JSON.stringify(res)}`);
  return res;
}



function clearSwCache(profileDir) {
  // Chrome caches unpacked extension background.js across restarts even when manifest.version changes.
  // Clearing Default/Service Worker forces Chrome to load the updated background.js while keeping
  // Local Extension Settings (storage.local), Extension State, and File System (OPFS) intact.
  const swDir = path.join(profileDir, 'Default', 'Service Worker');
  try { fs.rmSync(swDir, { recursive: true, force: true }); } catch {}
}

function replaceExtInPlace(extDir, srcDir, { opfsMode = null, traceUrl = null, extraMode = null, manifestVersion = null, profileDir = null } = {}) {
  for (const name of fs.readdirSync(extDir)) {
    fs.rmSync(path.join(extDir, name), { recursive: true, force: true });
  }
  fs.cpSync(srcDir, extDir, { recursive: true });
  const mPath = path.join(extDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  if (manifestVersion) m.version = manifestVersion;
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  const patch = buildBgPatch({ opfsMode, traceUrl, extraMode });
  if (patch) {
    const bg = path.join(extDir, 'background.js');
    fs.writeFileSync(bg, patch + fs.readFileSync(bg, 'utf8'));
  }
  if (profileDir) clearSwCache(profileDir);
}

async function triggerNotchkeySeenDamage(page, acct) {
  await fillUntilRefused(page);
  const res = await page.eval(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const themeRes = await api.runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch((e) => ({ err: String(e) }));
    const root = await navigator.storage.getDirectory().catch(() => null);
    let cleanExists = null;
    if (root) {
      cleanExists = await root.getFileHandle('nk-clean').then(() => true, () => false);
    }
    return { themeResOk: themeRes?.ok, themeErr: themeRes?.error || null, cleanExists };
  })()`);
  return res;
}

async function openExtraChromePage(session) {
  const cdp = session.cdp;
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
  await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/popup.html` }, sessionId);
  await loaded;
  return {
    eval: async (expr) => {
      const r = await cdp.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text || 'eval error');
      return r.result?.value;
    },
    close: () => cdp.send('Target.closeTarget', { targetId }).catch(() => {}),
  };
}

async function run() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const trace = await startTraceServer();
  const app = await buildCryptoBundle();
  const distDir = path.join(ROOT, 'dist', BROWSER);
  const tag = `${BROWSER}.${GROUP}.${Date.now().toString(36)}`;
  const mkAcct = (n) => createOneAccount(app, {
    email: `qa.2a4.${n}.${tag}@example.test`,
    password: `Qa2a4-${n}-Pw-2026!`,
    items: [{ name: `Item2a4 ${n} One`, username: `u.${n}@example.test`, password: `Ip-${n}!`, uri: `https://i-${n}.example.test` }],
  });

  const checks = [];
  const check = async (id, fn, ms = 180000, { infoOnly = false } = {}) => {
    const t0 = Date.now();
    log(`[START] ${id}`);
    try {
      const detail = await withTimeout(id, ms, fn);
      const elapsed = Date.now() - t0;
      checks.push({ id, status: infoOnly ? 'INFO' : 'PASS', ms: elapsed, detail });
      log(`[${infoOnly ? 'INFO' : 'PASS'}] ${id} (${elapsed}ms) ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
    } catch (e) {
      const elapsed = Date.now() - t0;
      const err = String(e.message || e);
      checks.push({ id, status: infoOnly ? 'INFO' : 'FAIL', ms: elapsed, detail: err });
      log(`[${infoOnly ? 'INFO' : 'FAIL'}] ${id} (${elapsed}ms) ${err}`);
    } finally {
      proxy.reset();
      trace.clear();
      freeSmallDisk();
    }
  };

  const withFresh = async (fn, { useSmallDisk = true, opfsMode = null, traceUrl = null, extraMode = null, manifestVersion = null, extSrc = distDir } = {}) => {
    const extDir = makeExtCopy(extSrc, { opfsMode, traceUrl, extraMode, manifestVersion });
    const profileDir = fs.mkdtempSync(path.join(useSmallDisk && SMALL_DISK ? SMALL_DISK : os.tmpdir(), `nk-2a4-${BROWSER}-`));
    let session = null;
    try {
      const launched = await launchBrowserSession(BROWSER, { extDir, profileDir, headless: true });
      session = launched.session;
      return await fn({ session, popup: launched.popup, profileDir, extDir });
    } finally {
      freeSmallDisk();
      try { if (session) await session.stop(); } catch {}
      try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
      try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    }
  };

  try {
    // -----------------------------------------------------------------------
    // GROUP: loss-table (Item 1)
    // -----------------------------------------------------------------------
    if (GROUP === 'loss-table') {
      for (const act of ['signout', 'switch-account', 'reset']) {
        const acct = await mkAcct(`lt_${act.replace('-', '')}`);
        await check(`item1-${act}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (act === 'switch-account') await lockViaUi(popup);
          await fillUntilRefused(popup);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('#list'))`, 15000);
          if (act === 'signout') {
            if (await p.eval(`Boolean(document.querySelector('#uf'))`)) await submitUnlock(p, acct.password);
            await p.click('.foot [data-act=settings]');
            await p.waitForSelector('[data-act=signOut]', 10000);
            await p.click('[data-act=signOut]');
          } else if (act === 'switch-account') {
            if (!(await p.eval(`Boolean(document.querySelector('#uf'))`))) await lockViaUi(p);
            await p.waitForSelector('[data-act=switchAccount]', 10000);
            await p.click('[data-act=switchAccount]');
          } else {
            await p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
            await p.eval(`location.reload()`);
          }
          await p.waitForSelector('#sf', 15000);
          p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const keys = await getLocalKeys(p);
          const opfs = await listOpfs(p);
          const leaked = ['account', 'syncCache', 'lockReason', 'signingOut'].filter((k) => keys.includes(k));
          const backupLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
          expect(leaked.length === 0, `OLD ACCOUNT RETURNED after ${act}! keys=${JSON.stringify(leaked)}`);
          expect(backupLeft.length === 0, `OPFS backup leftover after ${act}: ${JSON.stringify(backupLeft)}`);
          return `Clean after R2: screen=setup, localKeys=${JSON.stringify(keys)}, opfs=${JSON.stringify(Object.keys(opfs.files || {}))}`;
        }));
      }

      for (const dmgMode of ['notchkey-seen', 'external-only']) {
        const doDmg = async (popup, acct) => dmgMode === 'notchkey-seen' ? await triggerNotchkeySeenDamage(popup, acct) : { external: await fillUntilRefused(popup) };
        const tag = dmgMode === 'notchkey-seen' ? 'nk' : 'ext';
        const infoOnly = dmgMode === 'external-only';

        const acctDis = await mkAcct(`lt_dis_${tag}`);
        await check(`item1-really-disabled-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctDis);
          const dmg = await doDmg(popup, acctDis);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          await adminUser(VW_URL, acctDis.email, 'disable');
          await submitUnlock(p, acctDis.password);
          expect((await bodyText(p)).includes(DISABLED_TEXT), 'Did not hit disabled state after R1');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctDis.password);
          const st = (await getState(p))?.state;
          const keyLeaked = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
          expect(st?.screen === 'locked' && st?.lockReason?.kind === 'disabled' && !keyLeaked, `Disabled vault opened or lost reason after R2! dmg=${JSON.stringify(dmg)} st=${JSON.stringify(st?.lockReason)} keyLeaked=${keyLeaked}`);
          return `Stayed shut offline after R2 (dmg=${JSON.stringify(dmg)}, kind=${st.lockReason.kind})`;
        }), 180000, { infoOnly });

        const acctNew = await mkAcct(`lt_new_${tag}`);
        await check(`item1-new-login-and-five-restarts-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctNew);
          const dmg = await doDmg(popup, acctNew);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          await postCipher(app, acctNew.accessToken, acctNew.userKey, {
            name: 'NewLoginPR12', username: 'new@example.test', password: 'Pw!', uri: 'https://new.example.test',
          });
          await submitUnlock(p, acctNew.password);
          const saw2 = await waitUntil(async () => (await p.eval(`document.querySelectorAll('#list .row').length`)) === 2, 15000, 150);
          expect(saw2, 'Did not sync 2nd login after R1');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctNew.password);
          const openOk = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(openOk && (await bodyText(p)).includes('NewLoginPR12'), `New login was LOST after R2! dmg=${JSON.stringify(dmg)}`);
          for (let i = 1; i <= 5; i++) {
            await p.eval(`chrome.storage.local.set({ qaProbe_${i}: 'v${i}' })`);
            p = i === 5 ? await restartKill(session) : await restartClean(session);
            await p.waitForSelector('#uf', 15000);
          }
          const probes = await getLocalRaw(p, ['qaProbe_1', 'qaProbe_2', 'qaProbe_3', 'qaProbe_4', 'qaProbe_5']);
          expect(Object.keys(probes).length === 5, `Lost probes across 5 restarts: ${JSON.stringify(Object.keys(probes))}`);
          return `New login kept + 5/5 writes survived (dmg=${JSON.stringify(dmg)})`;
        }), 180000, { infoOnly });

        const acctPw = await mkAcct(`lt_pw_${tag}`);
        await check(`item1-password-changed-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctPw);
          const dmg = await doDmg(popup, acctPw);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          const newPw = 'Qa2a4-NewPw-Changed-2026!';
          await changeMasterPassword(app, VW_URL, acctPw, newPw);
          await submitUnlock(p, newPw);
          const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
          expect(opened, 'New password did not unlock online');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctPw.password);
          expect((await getState(p))?.state?.screen === 'locked', `OLD password opened offline after R2! dmg=${JSON.stringify(dmg)}`);
          await submitUnlock(p, newPw);
          const newOff = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(newOff, 'NEW password failed offline after R2!');
          return `Old password rejected offline; new opened offline (dmg=${JSON.stringify(dmg)})`;
        }), 180000, { infoOnly });

        const acctKill = await mkAcct(`lt_kill_${tag}`);
        await check(`item1-sigkill-after-damage-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctKill);
          const dmg = await doDmg(popup, acctKill);
          freeSmallDisk();
          let p = await restartKill(session);
          await p.waitForSelector('#uf', 15000);
          await submitUnlock(p, acctKill.password);
          const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(opened, 'Vault did not unlock after SIGKILL R1');
          await p.eval(`chrome.storage.local.set({ qaKillProbe: 'alive' })`);
          p = await restartKill(session);
          await p.waitForSelector('#uf', 15000);
          const got = await getLocalRaw(p, ['qaKillProbe', 'account', 'syncCache']);
          expect(got.qaKillProbe === 'alive' && Boolean(got.account) && Boolean(got.syncCache), `Post-SIGKILL write lost: ${JSON.stringify(Object.keys(got))} dmg=${JSON.stringify(dmg)}`);
          return `SIGKILL repair + write survived 2nd SIGKILL (dmg=${JSON.stringify(dmg)})`;
        }), 180000, { infoOnly });
      }
    }

    // -----------------------------------------------------------------------
    // GROUP: repair-kills-normal / repair-kills-12mb (Item 2)
    // -----------------------------------------------------------------------
    if (GROUP === 'repair-kills-normal' || GROUP === 'repair-kills-12mb') {
      const is12 = GROUP === 'repair-kills-12mb';
      const repairTrials = 20;
      const signOutTrials = 20;
      const acct = await mkAcct(is12 ? 'rk12' : 'rkn');

      await check(`item2-repair-kills-${is12 ? '12mb' : 'normal'}`, async () => {
        let maxDelay = is12 ? 700 : 140;
        let survivedCount = 0;
        const details = [];
        for (let i = 0; i < repairTrials; i++) {
          const delayMs = Math.floor(Math.random() * maxDelay);
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acct);
            let expectedRows = 1;
            if (is12) {
              const g = await growVaultTo12Mb(popup);
              expectedRows = g.count;
            }
            await fillUntilRefused(popup);
            freeSmallDisk();
            let p = await restartClean(session);
            await p.waitForSelector('#uf', 15000);
            // Fire unlock (which triggers healNow) without awaiting, then SIGKILL at random delayMs
            p.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`).catch(() => {});
            await sleep(delayMs);
            p = await restartKill(session);
            await p.waitForSelector('#uf', 15000);
            proxy.setConfig({ offline: true });
            await submitUnlock(p, acct.password, 30000);
            const openOk = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 25000, 150);
            expect(openOk, `Trial ${i + 1} (kill@${delayMs}ms): vault DID NOT OPEN offline!`);
            const rows = await p.eval(`document.querySelectorAll('#list .row').length`);
            expect(rows >= 1, `Trial ${i + 1} (kill@${delayMs}ms): 0 items shown!`);
            if (is12) {
              const scLen = await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(['syncCache']).then(r => r.syncCache ? JSON.stringify(r.syncCache).length : 0)`);
              expect(scLen >= 12000000, `Trial ${i + 1} (kill@${delayMs}ms): 12 MB vault shrunk! len=${scLen}`);
            }
            const opfs = await listOpfs(p);
            const bkLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
            expect(bkLeft.length === 0, `Trial ${i + 1}: backup leftover after recovery: ${JSON.stringify(bkLeft)}`);
            survivedCount++;
            if (i < 5 || i === repairTrials - 1) details.push(`t${i + 1}@${delayMs}ms:ok`);
            proxy.reset();
          });
        }
        return `${survivedCount}/${repairTrials} random SIGKILLs during repair opened offline cleanly (sample: ${details.join(', ')})`;
      }, 600000);

      // 20 trials evenly spread across 0-500 ms with SW trace proving whether signingOut was written.
      await check(`item2-signout-kills-${is12 ? '12mb' : 'normal'}`, async () => {
        const counts = { beforeSwRecv: 0, afterRecvBeforeSigningOut: 0, afterSigningOutWritten: 0, afterClearDone: 0 };
        const trialLogs = [];
        for (let i = 0; i < signOutTrials; i++) {
          const delayMs = Math.round((i / (signOutTrials - 1)) * 500);
          trace.clear();
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acct);
            if (is12) await growVaultTo12Mb(popup);
            await fillUntilRefused(popup);
            freeSmallDisk();
            let p = await restartClean(session);
            await p.waitForSelector('#uf', 15000);
            trace.clear();
            p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`).catch(() => {});
            await sleep(delayMs);
            p = await restartKill(session);
            const gotRecv = trace.has('so_recv');
            const gotSigningOutWritten = trace.has('signingOut_set_done');
            const gotSigningOutStart = trace.has('signingOut_set_start');
            const gotClearDone = trace.has('local_clear_done');

            await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('[data-act=switchAccount]'))`, 15000);
            const st = (await getState(p))?.state;
            const keysBeforeUi = await getLocalKeys(p);
            const opfs = await listOpfs(p);
            const bkLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
            expect(bkLeft.length === 0, `Trial ${i + 1}@${delayMs}ms: OPFS backup left behind: ${JSON.stringify(bkLeft)}`);

            let phase;
            if (gotClearDone) {
              phase = 'after-clear-done';
              counts.afterClearDone++;
              const leaked = ['account', 'syncCache'].filter((k) => keysBeforeUi.includes(k));
              expect(leaked.length === 0, `Trial ${i + 1}@${delayMs}ms (after-clear-done): ACCOUNT RETURNED! keys=${JSON.stringify(leaked)}`);
            } else if (gotSigningOutWritten) {
              phase = 'after-signingOut-written';
              counts.afterSigningOutWritten++;
              if (st?.signOutNote) {
                await p.click('[data-act=switchAccount]');
                await p.waitForSelector('#sf', 15000);
              }
              const keysAfter = await getLocalKeys(p);
              const leaked = ['account', 'syncCache'].filter((k) => keysAfter.includes(k));
              expect(leaked.length === 0, `Trial ${i + 1}@${delayMs}ms (after-signingOut-written): sign-out did NOT finish on next start! keys=${JSON.stringify(leaked)}`);
            } else if (gotRecv || gotSigningOutStart) {
              phase = 'after-sw-recv-before-signingOut';
              counts.afterRecvBeforeSigningOut++;
              // If storage was already cleared by eraseAccount before signingOut was written, account must be gone.
              if (keysBeforeUi.includes('signingOut')) {
                const leaked = ['account', 'syncCache'].filter((k) => keysBeforeUi.includes(k));
                expect(leaked.length === 0, `Trial ${i + 1}@${delayMs}ms: signingOut present on disk but account still left! keys=${JSON.stringify(leaked)}`);
              }
            } else {
              phase = 'before-sw-recv';
              counts.beforeSwRecv++;
            }
            trialLogs.push({ t: i + 1, delayMs, phase, gotRecv, gotSigningOutStart, gotSigningOutWritten, gotClearDone, screen: st?.screen, hasAcct: keysBeforeUi.includes('account') });
          }, { traceUrl: trace.url, extraMode: 'signout-trace' });
        }
        return { counts, sample: trialLogs };
      }, 900000);
    }

    // -----------------------------------------------------------------------
    // GROUP: disk-and-signout16kb (Items 3 & 4)
    // -----------------------------------------------------------------------
    if (GROUP === 'disk-and-signout16kb') {
      for (const spec of [
        { name: '0b', leave: 0, is12: false },
        { name: '16kb', leave: 16 * 1024, is12: false },
        { name: '3mb', leave: 3 * 1024 * 1024, is12: false },
        { name: '12mb-at-0b', leave: 0, is12: true },
      ]) {
        const acct = await mkAcct(`d_${spec.name.replace(/[^a-z0-9]/g, '')}`);
        await check(`item3-disk-${spec.name}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (spec.is12) await growVaultTo12Mb(popup);
          const fillInfo = fillDiskLeavingBytes(spec.leave);
          // Restart while disk is at target free size
          let p = await restartClean(session);
          await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
          const timed = async (label, expr) => {
            const t0 = Date.now();
            const res = await withTimeout(label, 12000, () => p.eval(expr));
            return { ms: Date.now() - t0, ok: res?.ok, hasErr: Boolean(res?.error), screen: res?.state?.screen || '', rawType: typeof res };
          };
          const gs1 = await timed('getState', `chrome.runtime.sendMessage({ type: 'getState' })`);
          const lk = await timed('lock', `chrome.runtime.sendMessage({ type: 'lock' })`);
          const ul = await timed('unlock', `chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`);
          // 3 in a row + 2nd popup
          const p2 = await openExtraChromePage(session);
          const seq = await Promise.all([
            timed('getState-a', `chrome.runtime.sendMessage({ type: 'getState' })`),
            timed('lock-b', `chrome.runtime.sendMessage({ type: 'lock' })`),
            withTimeout('p2-getState', 12000, () => p2.eval(`chrome.runtime.sendMessage({ type: 'getState' })`).then((r) => ({ ok: r?.ok, screen: r?.state?.screen }))),
          ]);
          await p2.close();
          const so = await timed('signOut', `chrome.runtime.sendMessage({ type: 'signOut' })`);
          const rs = await timed('resetLocal', `chrome.runtime.sendMessage({ type: 'resetLocal' })`);
          const allBounded = [gs1, lk, ul, so, rs].every((x) => x.ms < 10000);
          expect(allBounded, `Action exceeded 10s! ${JSON.stringify({ gs1, lk, ul, so, rs })}`);
          // Free space: check both without restart and with restart
          freeSmallDisk();
          const afterFreeNoRestart = await timed('afterFree-reset', `chrome.runtime.sendMessage({ type: 'resetLocal' })`);
          p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const opfs = await listOpfs(p);
          return { fillInfo, gs1, lk, ul, seq, so, rs, afterFreeNoRestart, opfs: Object.keys(opfs.files || {}) };
        }));
      }

      // Item 4 & Req 8: signOut, lock, and resetLocal MUST always return a definite boolean ok on 16 KB disk.
      const acctSo = await mkAcct('so16k');
      await check('item4-definite-answers-16kb', async () => {
        const trials = [];
        const callMsg = (p, label, msg) => withTimeout(label, 12000, () => p.eval(`(async () => {
          try {
            const res = await chrome.runtime.sendMessage(${JSON.stringify(msg)});
            return { resType: typeof res, okType: typeof res?.ok, ok: res?.ok, error: res?.error || null, screen: res?.state?.screen || null, signOutNote: res?.state?.signOutNote || null };
          } catch (e) {
            return { threw: String(e) };
          }
        })()`));
        for (let i = 0; i < 10; i++) {
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acctSo);
            fillDiskLeavingBytes(16 * 1024);
            let p = await restartClean(session);
            await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const lk = await callMsg(p, `lk16k-${i}`, { type: 'lock' });
            const so = await callMsg(p, `so16k-${i}`, { type: 'signOut' });
            const uiTextAfterSo = await bodyText(p);
            const locKeysAfterSo = await getLocalKeys(p);
            const rs = await callMsg(p, `rs16k-${i}`, { type: 'resetLocal' });
            const opfs = await listOpfs(p);
            for (const [name, r] of [['lock', lk], ['signOut', so], ['resetLocal', rs]]) {
              expect(r && typeof r.ok === 'boolean', `Trial ${i} ${name} did not give definite boolean ok! got=${JSON.stringify(r)}`);
              if (r.ok === false) expect(Boolean(r.error), `Trial ${i} ${name} returned ok=false without error message!`);
            }
            const accountStill = locKeysAfterSo.includes('account');
            const clearlyMarked = Boolean(so.signOutNote) || uiTextAfterSo.includes('Sign out again') || uiTextAfterSo.includes('couldn’t') || so.ok === false;
            expect(!accountStill || clearlyMarked || so.screen === 'setup', `Trial ${i}: silent unfinished sign-out! so=${JSON.stringify(so)} ui="${uiTextAfterSo.slice(0, 140)}"`);
            trials.push({ i, lk: lk.ok, so: so.ok, rs: rs.ok, accountStill, opfs: Object.keys(opfs.files || {}) });
          });
        }
        return { trialsCount: trials.length, allBooleanOk: true, trials };
      }, 360000);
    }

    // -----------------------------------------------------------------------
    // GROUP: opfs-and-unfinished (Items 5, 6, 8)
    // -----------------------------------------------------------------------
    if (GROUP === 'opfs-and-unfinished') {
      for (const mode of ['refuse', 'hang']) {
        const acct = await mkAcct(`opfs_${mode}`);
        await check(`item5-opfs-existing-${mode}`, async () => {
          const extDir = makeExtCopy(distDir);
          const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2a4-opfs-${mode}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acct);
            await stopClean(s);

            // First check without version bump to see if Chrome caches the unpatched SW.
            replaceExtInPlace(extDir, distDir, { opfsMode: mode });
            await s.launch();
            p = await s.openPopup();
            await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const swCheckSameVer = await readSwOpfsPatch(s);
            const cachedSwWithoutBump = !swCheckSameVer?.patch;
            let swActive = swCheckSameVer;
            if (cachedSwWithoutBump) {
              // Chrome cached the unpatched SW despite version bump; clear SW script cache (keeping storage.local & OPFS) and reload.
              await stopClean(s);
              replaceExtInPlace(extDir, distDir, { opfsMode: mode, manifestVersion: '99.0.1', profileDir });
              await s.launch();
              p = await s.openPopup();
              await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
              swActive = await readSwOpfsPatch(s);
            }
            expect(swActive?.patch?.mode === mode, `OPFS fault patch was NOT active in SW! sameVer=${JSON.stringify(swCheckSameVer)} bumped=${JSON.stringify(swActive)}`);

            const hasRetry = await p.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
            expect(!hasRetry, `Existing healthy vault blocked on unreadable screen with OPFS=${mode}!`);
            await submitUnlock(p, acct.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
            expect(opened, `Healthy vault did not open with OPFS=${mode}`);

            const callsBeforeSo = (await readSwOpfsPatch(s))?.patch?.calls ?? 0;
            const tSo = Date.now();
            const so = await withTimeout(`so-${mode}`, 15000, () => p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`));
            const soMs = Date.now() - tSo;
            const callsAfterSo = (await readSwOpfsPatch(s))?.patch?.calls ?? 0;
            expect(callsAfterSo > callsBeforeSo || mode === 'hang', `OPFS fault was not even invoked during signOut! before=${callsBeforeSo} after=${callsAfterSo}`);
            expect(so && so.ok === false && Boolean(so.error), `Expected honest OPFS warning on signOut with OPFS=${mode}, got ${JSON.stringify(so)} (calls ${callsBeforeSo}->${callsAfterSo})`);

            const tRs = Date.now();
            const rs = await withTimeout(`rs-${mode}`, 15000, () => p.eval(`chrome.runtime.sendMessage({ type: 'resetLocal' })`));
            const rsMs = Date.now() - tRs;
            expect(rs && rs.ok === false && Boolean(rs.error), `Expected honest OPFS warning on resetLocal with OPFS=${mode}, got ${JSON.stringify(rs)}`);
            return { mode, cachedSwWithoutBump, swCheckSameVer, swActive, callsBeforeSo, callsAfterSo, opened, soMs, soErr: so.error, rsMs, rsErr: rs.error };
          } finally {
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });

        const acctFresh = await mkAcct(`opfs_fresh_${mode}`);
        await check(`item5-opfs-fresh-${mode}`, async () => {
          const extDir = makeExtCopy(distDir, { opfsMode: mode });
          const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2a4-opfs-fr-${mode}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const swBefore = await readSwOpfsPatch(s);
            expect(swBefore?.patch?.mode === mode, `OPFS fault patch not active on fresh profile: ${JSON.stringify(swBefore)}`);
            const hasRetry = await p.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
            const text = await bodyText(p);
            expect(!hasRetry, `Fresh profile stuck on unreadable screen with OPFS=${mode}! text="${text.slice(0, 180)}"`);
            // Req 4: sign in works on fresh profile with OPFS refused/hanging, then OPFS works again after restart.
            await connectViaUi(p, proxy.url, acctFresh);
            await stopClean(s);
            replaceExtInPlace(extDir, distDir, { manifestVersion: '99.0.2', profileDir });
            await s.launch();
            p = await s.openPopup();
            await p.waitForSelector('#uf', 15000);
            const swAfter = await readSwOpfsPatch(s);
            expect(!swAfter?.patch, `Expected clean OPFS after restart, got ${JSON.stringify(swAfter)}`);
            await submitUnlock(p, acctFresh.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
            const sawItem = opened && await waitUntil(async () => (await bodyText(p)).includes(`Item2a4 opfs_fresh_${mode} One`), 15000, 150);
            if (!sawItem) {
              const diagSt = (await getState(p))?.state;
              const diagTxt = (await bodyText(p)).slice(0, 200);
              throw new Error(`Account or item missing after OPFS recovered on restart! opened=${opened} screen=${diagSt?.screen} items=${diagSt?.items?.length} txt="${diagTxt}"`);
            }
            await p.eval(`chrome.storage.local.set({ qaFreshRecoverProbe: 'ok' })`);
            p = await restartClean(s);
            await p.waitForSelector('#uf', 15000);
            const probe = (await getLocalRaw(p, ['qaFreshRecoverProbe'])).qaFreshRecoverProbe;
            expect(probe === 'ok', `Probe write lost after OPFS recovered! got=${probe}`);
            return { mode, signedInUnderFault: true, callsDuringFault: swBefore.patch.calls, recoveredAfterRestart: true };
          } finally {
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });
      }

      // Item 6: unfinished sign-out -> restart -> finish -> sign in with Account B -> restart
      const acctA = await mkAcct('i6_a');
      const acctB = await mkAcct('i6_b');
      await check('item6-unfinished-signout-then-account-b', async () => {
        const extDir = makeExtCopy(distDir, { opfsMode: 'refuse-backup-remove' });
        const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), 'nk-2a4-i6-'));
        let s = null;
        try {
          s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
          let p = await s.openPopup();
          await connectViaUi(p, proxy.url, acctA);
          // Plant a backup file so refuse-backup-remove forces unfinished sign-out
          await p.eval(`(async () => {
            const root = await navigator.storage.getDirectory();
            const fh = await root.getFileHandle('nk-backup.json', { create: true });
            const w = await fh.createWritable();
            await w.write(JSON.stringify({ v: 1, gen: 1, epoch: 1, deviceId: 'old', data: { account: { email: 'old' } } }));
            await w.close();
          })()`);
          const so1 = await p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
          expect(so1?.ok === false && Boolean(so1?.state?.signOutNote), `Did not trigger unfinished sign-out: ${JSON.stringify(so1)}`);
          await stopClean(s);

          // Restart with clean OPFS so user can finish sign-out
          replaceExtInPlace(extDir, distDir, { profileDir });
          await s.launch();
          p = await s.openPopup();
          await p.waitForSelector('#sf', 15000);
          const keysAfterFinish = await getLocalKeys(p);
          expect(!keysAfterFinish.includes('account') && !keysAfterFinish.includes('syncCache'), 'Account A returned after finishing sign-out!');

          // Sign in with Account B, restart, confirm B intact and A gone
          await connectViaUi(p, proxy.url, acctB);
          p = await restartClean(s);
          await p.waitForSelector('#uf', 15000);
          const stB = (await getState(p))?.state;
          expect(stB?.email === acctB.email, `Wrong email after restart! expected=${acctB.email} got=${stB?.email}`);
          await submitUnlock(p, acctB.password);
          const bOpen = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          const sawB = bOpen && await waitUntil(async () => (await bodyText(p)).includes('Item2a4 i6_b One'), 15000, 150);
          const txtB = await bodyText(p);
          expect(sawB && !txtB.includes('Item2a4 i6_a One'), `Account B wiped or Account A leaked! bOpen=${bOpen} sawB=${sawB} email=${stB?.email} txt="${txtB.slice(0, 180)}"`);
          return `Finished unfinished sign-out -> signed in B -> restarted -> A gone, B intact`;
        } finally {
          try { if (s) await s.stop(); } catch {}
          fs.rmSync(profileDir, { recursive: true, force: true });
          fs.rmSync(extDir, { recursive: true, force: true });
        }
      });

      // Item 8: OPFS content audit vs storage.local
      const acctAud = await mkAcct('i8_aud');
      await check('item8-opfs-content-audit', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctAud);
        const sess = await getSess(popup, ['userKeyB64', 'accessToken']);
        const locBefore = await popup.eval(`chrome.storage.local.get(null)`);
        const locStr = JSON.stringify(locBefore);
        // Delete nk-clean and trigger a real healNow backup (refuse-backup-remove keeps nk-backup.json so we can read and audit it!)
        await popup.eval(`(async () => {
          const root = await navigator.storage.getDirectory();
          await root.removeEntry('nk-clean').catch(() => {});
        })()`);
        let p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        await submitUnlock(p, acctAud.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        const pre = await readOpfsTexts(p);
        // Read plaintext secrets to check inside OPFS
        const secrets = {
          masterPassword: acctAud.password,
          userKeyB64: sess.userKeyB64 || '',
          accessToken: sess.accessToken || '',
          itemName: 'Item2a4 i8_aud One',
          email: acctAud.email,
        };
        const findings = {};
        for (const [fname, content] of Object.entries(pre)) {
          findings[fname] = {
            size: content.length,
            hasMasterPassword: Boolean(secrets.masterPassword && content.includes(secrets.masterPassword)),
            hasUserKeyB64: Boolean(secrets.userKeyB64 && content.includes(secrets.userKeyB64)),
            hasAccessToken: Boolean(secrets.accessToken && content.includes(secrets.accessToken)),
            hasItemName: Boolean(content.includes(secrets.itemName)),
            hasEmail: Boolean(content.includes(secrets.email)),
            emailAlsoInLocal: locStr.includes(secrets.email),
          };
          expect(!findings[fname].hasMasterPassword && !findings[fname].hasUserKeyB64 && !findings[fname].hasAccessToken && !findings[fname].hasItemName, `SECRET LEAK in OPFS ${fname}! ${JSON.stringify(findings[fname])}`);
        }
        expect(Boolean(findings['nk-backup.json']), `Expected nk-backup.json to be captured for audit; got ${JSON.stringify(Object.keys(findings))}`);
        return { opfsFiles: findings, localKeys: Object.keys(locBefore).sort() };
      }, { useSmallDisk: false, opfsMode: 'refuse-backup-remove' }));
    }

    // -----------------------------------------------------------------------
    // GROUP: write-paths (Damage through EVERY notchkey write + kill-after-refusal)
    // -----------------------------------------------------------------------
    if (GROUP === 'write-paths') {
      const verifyHealedAfterR1 = async (session, acct, { expectSignedOut = false } = {}) => {
        freeSmallDisk();
        let p = await restartClean(session);
        if (expectSignedOut) {
          await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('[data-act=switchAccount]'))`, 15000);
          const st = (await getState(p))?.state;
          if (st?.signOutNote) {
            await p.click('[data-act=switchAccount]');
            await p.waitForSelector('#sf', 15000);
          }
          await p.eval(`chrome.storage.local.set({ qaWpProbe: 'after' })`);
          p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const got = await getLocalRaw(p, ['qaWpProbe', 'account', 'syncCache']);
          expect(!got.account && !got.syncCache, `Signed-out account returned after R2! keys=${JSON.stringify(Object.keys(got))}`);
          expect(got.qaWpProbe === 'after', `Post-signOut write lost after R2! got=${JSON.stringify(got)}`);
          return { healed: true, probeSurvived: true, accountReturned: false };
        }
        await p.waitForSelector('#uf', 15000);
        await postCipher(app, acct.accessToken, acct.userKey, {
          name: 'WpNewLogin', username: 'wp@example.test', password: 'Pw!', uri: 'https://wp.example.test',
        });
        await submitUnlock(p, acct.password);
        const saw2 = await waitUntil(async () => (await p.eval(`document.querySelectorAll('#list .row').length`)) >= 2 && (await bodyText(p)).includes('WpNewLogin'), 15000, 150);
        expect(saw2, 'Did not sync WpNewLogin after R1');
        await p.eval(`chrome.storage.local.set({ qaWpProbe: 'after' })`);
        p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        const got = await getLocalRaw(p, ['qaWpProbe']);
        expect(got.qaWpProbe === 'after', 'Probe write lost after R2 (not healed!)');
        proxy.setConfig({ offline: true });
        await submitUnlock(p, acct.password);
        const openOk = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        expect(openOk && (await bodyText(p)).includes('WpNewLogin'), 'WpNewLogin lost after R2!');
        return { healed: true, probeSurvived: true, newLoginKept: true };
      };

      const checkCleanDeleted = async (p) => p.eval(`(async () => {
        const root = await navigator.storage.getDirectory().catch(() => null);
        if (!root) return null;
        return await root.getFileHandle('nk-clean').then(() => false, () => true);
      })()`);

      for (const wp of ['unlock-save', 'sync-save', 'lock-reason', 'prefs', 'remove-lock-reason', 'sign-out']) {
        const acct = await mkAcct(`wp_${wp.replace(/-/g, '')}`);
        await check(`wp-damage-${wp}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          let actionInfo = null;
          if (wp === 'unlock-save') {
            await lockViaUi(popup);
            await fillUntilRefused(popup);
            await submitUnlock(popup, acct.password);
            const st = (await getState(popup))?.state;
            actionInfo = { screen: st?.screen, note: st?.serverNote?.kind || null, cleanDeleted: await checkCleanDeleted(popup) };
          } else if (wp === 'sync-save') {
            await postCipher(app, acct.accessToken, acct.userKey, {
              name: 'WpSyncFailItem', username: 's@example.test', password: 'Pw!', uri: 'https://s.example.test',
            });
            await fillUntilRefused(popup);
            const r = await popup.eval(`chrome.runtime.sendMessage({ type: 'sync' })`);
            actionInfo = { ok: r?.ok, note: r?.state?.serverNote?.kind || null, cleanDeleted: await checkCleanDeleted(popup) };
          } else if (wp === 'lock-reason') {
            await fillUntilRefused(popup);
            const r = await popup.eval(`chrome.runtime.sendMessage({ type: 'lock' })`);
            actionInfo = { ok: r?.ok, screen: r?.state?.screen, cleanDeleted: await checkCleanDeleted(popup) };
          } else if (wp === 'prefs') {
            await fillUntilRefused(popup);
            const r1 = await popup.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
            const r2 = await popup.eval(`chrome.runtime.sendMessage({ type: 'setStayDuration', stayDuration: '24h' })`);
            actionInfo = { themeOk: r1?.ok, stayOk: r2?.ok, cleanDeleted: await checkCleanDeleted(popup) };
          } else if (wp === 'remove-lock-reason') {
            // Plant a stale lockReason while unlocked, fill disk, then call getState so readLocalAndRecoverRaw hits remove(LOCAL_LOCK_REASON).
            await popup.eval(`chrome.storage.local.set({ lockReason: { kind: 'manual', at: Date.now() } })`);
            const cleanBefore = await checkCleanDeleted(popup);
            await fillUntilRefused(popup);
            const gs = await popup.eval(`chrome.runtime.sendMessage({ type: 'getState' })`);
            actionInfo = { cleanBefore, gsOk: gs?.ok, cleanDeleted: await checkCleanDeleted(popup) };
          } else if (wp === 'sign-out') {
            await fillUntilRefused(popup);
            const so = await popup.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
            actionInfo = { soOk: so?.ok, soErr: so?.error || null, screen: so?.state?.screen, cleanDeleted: await checkCleanDeleted(popup) };
          }
          expect(actionInfo.cleanDeleted === true || wp === 'sign-out', `Expected nk-clean to be deleted after ${wp} refusal! info=${JSON.stringify(actionInfo)}`);
          const res = await verifyHealedAfterR1(session, acct, { expectSignedOut: wp === 'sign-out' });
          return { wp, actionInfo, res };
        }));
      }

      // Kill right after storage.local.set refusal, BEFORE nk-clean marker is deleted.
      const acctKar = await mkAcct('wp_kar');
      await check('wp-kill-after-refusal-before-marker-deleted', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctKar);
        await fillUntilRefused(popup);
        trace.clear();
        popup.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`).catch(() => {});
        await trace.waitFor((r) => r.e === 'clean_remove_enter', 15000);
        // Kill immediately before root.removeEntry('nk-clean') completes.
        await stopKill(session);
        freeSmallDisk();

        // Session 1 after kill: known limit is at most one lost session before repair catches up.
        await session.launch();
        let p = await session.openPopup();
        await p.waitForSelector('#uf', 15000);
        const cleanStillPresentR1 = !(await checkCleanDeleted(p));
        await p.eval(`chrome.storage.local.set({ qaKarS1: 'v1' })`);
        await submitUnlock(p, acctKar.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        const s1Survived = (await getLocalRaw(p, ['qaKarS1'])).qaKarS1 === 'v1';

        // Session 2: trigger a write/heal and verify whether it repairs or loses more than one session.
        await submitUnlock(p, acctKar.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        await p.eval(`chrome.storage.local.set({ qaKarS2: 'v2' })`);
        p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        const s2Survived = (await getLocalRaw(p, ['qaKarS2'])).qaKarS2 === 'v2';
        return { cleanStillPresentR1, s1Survived, s2Survived, note: 'Known limit: at most 1 lost session before marker/gen catches up' };
      }, { traceUrl: trace.url, extraMode: 'kill-after-refusal' }));
    }

    // -----------------------------------------------------------------------
    // GROUP: edge-races (Mid-repair kill + OPFS fail, Reset fallback leftover backup, Sync disabled while Lock waiting)
    // -----------------------------------------------------------------------
    if (GROUP === 'edge-races') {
      // Req 5: mid-repair kill (after backup_ready & local.clear()), OPFS failing at next start, sign in B, OPFS back, restart.
      for (const failMode of ['refuse', 'hang']) {
        const acctA = await mkAcct(`mr_a_${failMode}`);
        const acctB = await mkAcct(`mr_b_${failMode}`);
        await check(`edge-mid-repair-opfs-${failMode}-then-account-b`, async () => {
          const extDir = makeExtCopy(distDir, { traceUrl: trace.url, extraMode: 'mid-repair-kill' });
          const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-2a4-mr-${failMode}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acctA);
            await triggerNotchkeySeenDamage(p, acctA);
            freeSmallDisk();
            p = await restartClean(s);
            await p.waitForSelector('#uf', 15000);

            trace.clear();
            p.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acctA.password)}, stayDuration: '4h' })`).catch(() => {});
            await trace.waitFor((r) => r.e === 'local_cleared_in_heal', 15000);
            const killedAfterClear = trace.has('local_cleared_in_heal');
            await stopKill(s);

            // Restart with OPFS failing.
            replaceExtInPlace(extDir, distDir, { opfsMode: failMode, manifestVersion: '99.1.0', profileDir });
            await s.launch();
            p = await s.openPopup();
            await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const swFail = await readSwOpfsPatch(s);
            expect(swFail?.patch?.mode === failMode, `OPFS fail patch not active: ${JSON.stringify(swFail)}`);
            const screenAtFail = await p.eval(`document.querySelector('#sf') ? 'setup' : document.querySelector('#uf') ? 'locked' : 'unreadable'`);
            if (screenAtFail === 'locked') {
              await p.click('[data-act=switchAccount]').catch(() => {});
              await p.waitForSelector('#sf', 15000);
            } else if (screenAtFail === 'unreadable') {
              return { killedAfterClear, screenAtFail, note: 'Unreadable screen shown when storage cleared mid-repair and OPFS failed; cannot sign in B until OPFS returns' };
            }
            await connectViaUi(p, proxy.url, acctB);
            await stopClean(s);

            // OPFS back, restart: B must stay, A must never return, backup must be gone.
            replaceExtInPlace(extDir, distDir, { manifestVersion: '99.1.1', profileDir });
            await s.launch();
            p = await s.openPopup();
            await p.waitForSelector('#uf', 15000);
            const st = (await getState(p))?.state;
            expect(st?.email === acctB.email, `Wrong account after OPFS back! expected=${acctB.email} got=${st?.email}`);
            await submitUnlock(p, acctB.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
            const txt = await bodyText(p);
            const opfs = await listOpfs(p);
            const bkLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
            expect(opened && txt.includes(`Item2a4 mr_b_${failMode} One`) && !txt.includes(`Item2a4 mr_a_${failMode} One`), 'Account B missing or Account A returned!');
            expect(bkLeft.length === 0, `Backup leftover after OPFS recovered: ${JSON.stringify(bkLeft)}`);
            return { killedAfterClear, screenAtFail, accountBStayed: true, accountAReturned: false, opfs: Object.keys(opfs.files || {}) };
          } finally {
            freeSmallDisk();
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });
      }

      // Req 6: Reset fallback (real popup UI -> clearLocalFallback) with a leftover backup, then restart, WITHOUT and WITH a new account.
      for (const withNewAcct of [false, true]) {
        const acctA = await mkAcct(`rf_a_${withNewAcct ? 'new' : 'empty'}`);
        const acctB = withNewAcct ? await mkAcct('rf_b_new') : null;
        await check(`edge-reset-fallback-leftover-backup-${withNewAcct ? 'with-new' : 'no-new'}`, async () => {
          const extDir = makeExtCopy(distDir, { opfsMode: 'refuse-backup-remove', extraMode: 'swallow-reset' });
          const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2a4-rf-${withNewAcct ? 'new' : 'empty'}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acctA);
            // Plant a real-format nk-backup.json matching/exceeding storageGen so a naive prepareRead would restore Account A.
            await p.eval(`(async () => {
              const all = await chrome.storage.local.get(null);
              const env = { v: 1, gen: (all.storageGen || 0) + 1, epoch: (all.stateEpoch || 0) + 1, deviceId: all.account?.deviceId || null, data: all };
              const root = await navigator.storage.getDirectory();
              const fh = await root.getFileHandle('nk-backup.json', { create: true });
              const w = await fh.createWritable();
              await w.write(JSON.stringify(env));
              await w.close();
            })()`);
            // Tell SW to fail getState so reloading popup shows the real unreadable screen; arm backup delete failure in popup.
            const { targetInfos } = await s.cdp.send('Target.getTargets');
            const sw = targetInfos.find((t) => t.type === 'service_worker' && String(t.url || '').includes(s.extId));
            expect(Boolean(sw), 'Could not find extension service worker');
            const { sessionId: swSid } = await s.cdp.send('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
            await s.cdp.send('Runtime.evaluate', { expression: 'globalThis.__qaFailGetState = true;' }, swSid);
            await s.cdp.send('Target.detachFromTarget', { sessionId: swSid }).catch(() => {});

            await p.eval(`location.reload()`);
            await p.waitForSelector('[data-act=retryInit]', 15000);
            await p.eval(`globalThis.__qaBlockRemove = true`);
            await p.click('[data-act=retryInit]');
            await p.waitForSelector('[data-act=armReset]', 15000);
            await p.click('[data-act=armReset]');
            await p.waitForSelector('[data-act=confirmReset]', 15000);
            // Click real Reset -> resetLocal returns undefined -> real clearLocalFallback runs, clears storage.local, fails to remove nk-backup.json.
            await p.click('[data-act=confirmReset]');
            await waitUntil(async () => (await getLocalKeys(p)).includes('account') === false, 15000, 100);
            await sleep(300);
            const afterKeys = await getLocalKeys(p);
            const opfsMid = await listOpfs(p);
            const resetFailedUi = await bodyText(p);
            expect(!afterKeys.includes('account') && !afterKeys.includes('syncCache'), `Expected storage.local cleared by reset fallback! keys=${JSON.stringify(afterKeys)}`);
            expect(Object.keys(opfsMid.files || {}).includes('nk-backup.json'), `Expected leftover nk-backup.json! opfs=${JSON.stringify(Object.keys(opfsMid.files || {}))}`);
            await stopClean(s);

            // Restart with normal OPFS (clear SW cache so Chrome drops refuse-backup-remove + swallow-reset).
            replaceExtInPlace(extDir, distDir, { manifestVersion: '99.2.0', profileDir });
            await s.launch();
            p = await s.openPopup();
            await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('[data-act=switchAccount]') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const stInit = (await getState(p))?.state;
            if (stInit?.signOutNote) {
              await p.click('[data-act=switchAccount]');
              await p.waitForSelector('#sf', 15000);
            }
            if (withNewAcct) {
              const firstScreen = await p.eval(`document.querySelector('#sf') ? 'setup' : document.querySelector('#uf') ? 'locked' : 'unreadable'`);
              if (firstScreen !== 'setup') {
                const st1 = (await getState(p))?.state;
                throw new Error(`Account A RETURNED from leftover backup after reset fallback before signing in B! screen=${firstScreen} email=${st1?.email}`);
              }
              await connectViaUi(p, proxy.url, acctB);
              p = await restartClean(s);
              await p.waitForSelector('#uf', 15000);
              const st2 = (await getState(p))?.state;
              expect(st2?.email === acctB.email, `Wrong account after restart! expected=${acctB.email} got=${st2?.email}`);
              return { withNewAcct, afterKeys, resetUiSawAlert: resetFailedUi.includes('couldn’t clear'), accountBStayed: true, accountAReturned: false };
            }
            const screen = await p.eval(`document.querySelector('#sf') ? 'setup' : document.querySelector('#uf') ? 'locked' : 'unreadable'`);
            const st = (await getState(p))?.state;
            expect(screen === 'setup' && !st?.email, `Account A RETURNED from leftover backup after reset fallback! screen=${screen} email=${st?.email}`);
            return { withNewAcct, afterKeys, resetUiSawAlert: resetFailedUi.includes('couldn’t clear'), screen, accountReturned: false };
          } finally {
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });
      }

      // Req 7: sync answering disabled while Lock is waiting -> stays shut offline (both orders).
      for (const [order, shortTag] of [['disabled-before-lock', 'esd_b'], ['disabled-after-lock', 'esd_a']]) {
        const acctDl = await mkAcct(shortTag);
        await check(`edge-sync-disabled-while-lock-waiting-${order}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctDl);
          const delayTokenMs = order === 'disabled-before-lock' ? 500 : 1900;
          proxy.setConfig({
            failSync401: true,
            delayTokenMs,
            tokenRefusal: { status: 400, body: { error: 'invalid_grant', error_description: 'This account is disabled.' } },
          });
          trace.clear();
          // Start sync FIRST so handleSync's prep runs and /identity/connect/token is genuinely in flight!
          const syncP = popup.eval(`chrome.runtime.sendMessage({ type: 'sync' })`).catch(() => null);
          const sawTok = await waitUntil(() => proxy.requests.some((r) => r.path.includes('/identity/connect/token')), 10000, 20);
          expect(sawTok, 'Sync did not reach /identity/connect/token');
          // Now hold enqueueWrite via setTheme for 1,500 ms and fire Lock while setTheme holds the queue.
          const themeP = popup.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`).catch(() => null);
          await trace.waitFor((r) => r.e === 'queue_held_start', 10000);
          const lockP = popup.eval(`chrome.runtime.sendMessage({ type: 'lock' })`).catch(() => null);
          await Promise.all([themeP, lockP, syncP]);
          const stAfter = (await getState(popup))?.state;

          // Now go offline, restart, and try unlocking: MUST stay shut!
          proxy.reset();
          proxy.setConfig({ offline: true });
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          await submitUnlock(p, acctDl.password);
          const stOff = (await getState(p))?.state;
          const keyLeaked = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
          expect(stOff?.screen === 'locked' && stOff?.lockReason?.kind === 'disabled' && !keyLeaked,
            `Vault DID NOT stay shut offline (${order})! after=${JSON.stringify(stAfter?.lockReason)} offline=${JSON.stringify(stOff?.lockReason)} keyLeaked=${keyLeaked}`);
          return { order, delayTokenMs, afterReason: stAfter?.lockReason, offlineReason: stOff?.lockReason, keyLeaked };
        }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'delay-queue-for-lock' }));
      }
    }

    // -----------------------------------------------------------------------
    // GROUP: upgrade (Item 7: 91085c9 -> 5253dd9, healthy and damaged)
    // -----------------------------------------------------------------------
    if (GROUP === 'upgrade') {
      expect(BASE_DIST && fs.existsSync(BASE_DIST), 'BASE_DIST not set for upgrade test');
      for (const kind of ['healthy', 'damaged']) {
        const acct = await mkAcct(`upg_${kind}`);
        await check(`item7-upgrade-${kind}`, async () => {
          const extDir = makeExtCopy(BASE_DIST);
          const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-2a4-upg-${kind}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acct);
            if (kind === 'damaged') {
              await fillUntilRefused(p);
              freeSmallDisk();
              p = await restartClean(s);
              await p.waitForSelector('#uf', 15000);
            }
            await stopClean(s);

            // Upgrade in place to PR 12 dist on exact same profile
            replaceExtInPlace(extDir, distDir);
            await s.launch();
            p = await s.openPopup();
            await p.waitForSelector('#uf', 15000);
            await p.eval(`chrome.storage.local.set({ qaUpgProbe: 'after' })`);
            p = await restartClean(s);
            await p.waitForSelector('#uf', 15000);
            const probeSurvived = (await getLocalRaw(p, ['qaUpgProbe'])).qaUpgProbe === 'after';
            const opfs = await listOpfs(p);
            await submitUnlock(p, acct.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
            const items = opened ? await p.eval(`document.querySelectorAll('#list .row').length`) : 0;
            return { kind, opened, items, probeSurvived, opfs: Object.keys(opfs.files || {}) };
          } finally {
            freeSmallDisk();
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });
      }
    }

    // -----------------------------------------------------------------------
    // GROUP: perf (Item 9: normal use latency vs 91085c9)
    // -----------------------------------------------------------------------
    if (GROUP === 'perf') {
      expect(BASE_DIST && fs.existsSync(BASE_DIST), 'BASE_DIST not set for perf test');
      const acctBase = await mkAcct('perf_base');
      const acctPr12 = await mkAcct('perf_pr12');
      const measure = async (label, extSrc, acct) => withFresh(async ({ popup }) => {
        await connectViaUi(popup, proxy.url, acct);
        const unlocks = [], locks = [], syncs = [];
        for (let i = 0; i < 5; i++) {
          await popup.waitForSelector('.foot [data-act=lock]', 15000);
          const tL = Date.now();
          await lockViaUi(popup);
          locks.push(Date.now() - tL);
          const tU = Date.now();
          await submitUnlock(popup, acct.password);
          await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 50);
          await popup.waitForSelector('.foot [data-act=sync]', 15000);
          unlocks.push(Date.now() - tU);
          const tS = Date.now();
          await popup.click('.foot [data-act=sync]');
          await waitUntil(async () => !(await getState(popup))?.state?.syncing, 15000, 50);
          syncs.push(Date.now() - tS);
        }
        const opfs = await listOpfs(popup);
        const med = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
        return { label, unlockMedMs: med(unlocks), lockMedMs: med(locks), syncMedMs: med(syncs), unlocks, locks, syncs, opfs: Object.keys(opfs.files || {}) };
      }, { useSmallDisk: false, extSrc });

      await check('item9-perf-compare', async () => {
        const base = await measure('91085c9', BASE_DIST, acctBase);
        const pr12 = await measure('5253dd9', distDir, acctPr12);
        const backupCreated = pr12.opfs.some((f) => f.includes('backup'));
        expect(!backupCreated, `Unexpected repair backup created during healthy use: ${JSON.stringify(pr12.opfs)}`);
        return {
          base,
          pr12,
          deltaMs: {
            unlock: pr12.unlockMedMs - base.unlockMedMs,
            lock: pr12.lockMedMs - base.lockMedMs,
            sync: pr12.syncMedMs - base.syncMedMs,
          },
        };
      });
    }

    // -----------------------------------------------------------------------
    // GROUP: session-clear (Both Chrome & Firefox: checks a-e for c22526d)
    // -----------------------------------------------------------------------
    if (GROUP === 'session-clear') {
      const SC_ERR = 'Could not lock the open session. Close the browser to clear it.';

      // a. Clearing fails once: normal lock, no message, no reload.
      const acctA = await mkAcct('sca');
      await check('sc-a-fail-once', () => withFresh(async ({ popup }) => {
        await connectViaUi(popup, proxy.url, acctA);
        await lockViaUi(popup);
        const txt = await bodyText(popup);
        const keyLeft = Boolean((await getSess(popup, ['userKeyB64'])).userKeyB64);
        expect(!keyLeft, 'Session key still present after fallback remove');
        expect(!txt.includes('Could not lock'), `Unexpected Could not lock message: ${txt.slice(0, 140)}`);
        expect(trace.count('reload_called') === 0, `Unexpected reload! count=${trace.count('reload_called')}`);
        expect(trace.has('session_clear_failed_once'), 'Did not actually trigger one-time session.clear failure');
        return { failedOnce: true, reloadCount: 0, keyLeft };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-fail-once' }));

      // b1. Clearing always fails — Lock: one reload, key gone, manual reason, never two reloads.
      const acctBL = await mkAcct('scbl');
      await check('sc-b-always-fail-lock', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctBL);
        trace.setFlag('failSc', true);
        await popup.waitForSelector('.foot [data-act=lock]', 10000);
        await popup.click('.foot [data-act=lock]');
        try {
          await trace.waitFor((r) => r.e === 'reload_called', 12000);
        } catch (e) {
          const evs = trace.events.map((x) => x.e);
          const txt = await bodyText(popup).catch(() => 'ERR');
          const keys = await getLocalKeys(popup).catch(() => []);
          const st = await getState(popup).catch(() => null);
          throw new Error(`No reload_called on lock! events=${JSON.stringify(evs)} localKeys=${JSON.stringify(keys)} screen=${st?.state?.screen} txt="${txt.slice(0, 140)}"`);
        }
        let p = await reopenAfterReload(session);
        await p.waitForSelector('#uf', 15000);
        const key1 = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
        const st1 = (await getState(p))?.state;
        expect(trace.count('reload_called') === 1, `Expected 1 reload, got ${trace.count('reload_called')}`);
        expect(!key1 && st1?.lockReason?.kind === 'manual', `Bad post-reload state: key1=${key1} reason=${JSON.stringify(st1?.lockReason)}`);
        // Allow writing the session key on unlock, then re-arm failure before the 2nd Lock: MUST NOT reload twice!
        trace.setFlag('failSc', false);
        await submitUnlock(p, acctBL.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        trace.setFlag('failSc', true);
        await p.click('.foot [data-act=lock]');
        await waitUntil(async () => (await bodyText(p)).includes('Could not lock'), 8000, 100);
        await sleep(300);
        expect(trace.count('reload_called') === 1, `RELOAD LOOP! count=${trace.count('reload_called')}`);
        const txt2 = await bodyText(p);
        expect(txt2.includes('Could not lock'), `Expected Could not lock on 2nd stuck lock, got "${txt2.slice(0, 160)}"`);
        return { reloadCount: trace.count('reload_called'), key1, reason1: st1.lockReason.kind, secondLockShowedMsg: true };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-always-fail' }));

      // b2. Clearing always fails — Auto-lock (timer expiry): one reload, key gone, timeout reason.
      const acctBA = await mkAcct('scba');
      await check('sc-b-always-fail-autolock', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctBA);
        await popup.eval(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          await api.storage.session.set({ lockAt: Date.now() - 500 });
          await api.alarms.create('notchkey-autolock', { when: Date.now() + 200 });
        })()`);
        trace.setFlag('failSc', true);
        // Kick getState right after lockAt passes in case browser clamps alarm 'when' to 30s.
        const kick = setTimeout(() => { popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => {}); }, 600);
        await trace.waitFor((r) => r.e === 'reload_called', 15000);
        clearTimeout(kick);
        let p = await reopenAfterReload(session);
        await p.waitForSelector('#uf', 15000);
        const key1 = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
        const st1 = (await getState(p))?.state;
        expect(trace.count('reload_called') === 1, `Expected 1 reload, got ${trace.count('reload_called')}`);
        expect(!key1 && st1?.lockReason?.kind === 'timeout', `Bad auto-lock state: key1=${key1} reason=${JSON.stringify(st1?.lockReason)}`);
        return { reloadCount: trace.count('reload_called'), key1, reason: st1.lockReason.kind };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-always-fail' }));

      // b3. Clearing always fails — Sign out, then sign in new Account B & wait for timer: B untouched and just locks.
      const acctBS1 = await mkAcct('scbs1');
      const acctBS2 = await mkAcct('scbs2');
      await check('sc-b-always-fail-signout-then-account-b', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctBS1);
        trace.setFlag('failSc', true);
        popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`).catch(() => {});
        await trace.waitFor((r) => r.e === 'reload_called', 15000);
        let p = await reopenAfterReload(session);
        await p.waitForSelector('#sf', 15000);
        const key1 = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
        expect(trace.count('reload_called') === 1 && !key1, `Bad post-signOut reload: count=${trace.count('reload_called')} key1=${key1}`);
        // Allow session clear for Account B, sign in B, expire timer: B must remain untouched and just lock!
        trace.setFlag('failSc', false);
        await connectViaUi(p, proxy.url, acctBS2);
        await p.eval(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          await api.storage.session.set({ lockAt: Date.now() - 500 });
        })()`);
        const gs = await p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`);
        expect(gs?.state?.screen === 'locked' && gs?.state?.email === acctBS2.email && gs?.state?.lockReason?.kind === 'timeout',
          `Account B wiped or wrong state after timer! got=${JSON.stringify({ screen: gs?.state?.screen, email: gs?.state?.email, reason: gs?.state?.lockReason })}`);
        expect(trace.count('reload_called') === 1, `Unexpected 2nd reload! count=${trace.count('reload_called')}`);
        return { reloadCount: 1, accountBTouched: false, lockReason: gs.state.lockReason.kind };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-always-fail' }));

      // b4. Clearing always fails — Reset: one reload, key gone, setup screen.
      const acctBR = await mkAcct('scbr');
      await check('sc-b-always-fail-reset', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctBR);
        trace.setFlag('failSc', true);
        popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`).catch(() => {});
        await trace.waitFor((r) => r.e === 'reload_called', 15000);
        let p = await reopenAfterReload(session);
        await p.waitForSelector('#sf', 15000);
        const key1 = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
        const keys = await getLocalKeys(p);
        expect(trace.count('reload_called') === 1 && !key1 && !keys.includes('account'), `Bad post-reset state: count=${trace.count('reload_called')} key1=${key1} keys=${JSON.stringify(keys)}`);
        return { reloadCount: 1, key1, localKeys: keys };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-always-fail' }));

      // c. Reload not available: message shown, button works again, never a fake locked screen.
      const acctC = await mkAcct('scc');
      await check('sc-c-reload-unavailable', () => withFresh(async ({ popup }) => {
        await connectViaUi(popup, proxy.url, acctC);
        trace.setFlag('failSc', true);
        await popup.click('.foot [data-act=lock]');
        await waitUntil(async () => (await bodyText(popup)).includes('Could not lock'), 8000, 100);
        const hasUf1 = await popup.eval(`Boolean(document.querySelector('#uf'))`);
        const lockBtnDisabled = await popup.eval(`Boolean(document.querySelector('.foot [data-act=lock]')?.disabled)`);
        expect(!hasUf1, 'Showed fake locked screen when reload was unavailable!');
        expect(!lockBtnDisabled, 'Lock button stayed disabled after failure!');
        // Turn off fault and verify the Lock button works again cleanly.
        trace.setFlag('failSc', false);
        await popup.click('.foot [data-act=lock]');
        await popup.waitForSelector('#uf', 15000);
        const keyAfter = Boolean((await getSess(popup, ['userKeyB64'])).userKeyB64);
        expect(!keyAfter, 'Key left after retry Lock succeeded!');
        // Turn fault back on for API check on signOut and resetLocal.
        await submitUnlock(popup, acctC.password);
        await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 150);
        trace.setFlag('failSc', true);
        const so = await popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`);
        const rs = await popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
        expect(so?.ok === false && so?.error === SC_ERR, `Bad signOut err: ${JSON.stringify(so)}`);
        expect(rs?.ok === false && rs?.error === SC_ERR, `Bad resetLocal err: ${JSON.stringify(rs)}`);
        return { fakeLockedShown: false, buttonWorkedAgain: true, soErr: so.error, rsErr: rs.error };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-always-fail-no-reload' }));

      // d. Re-enabled account, removal of old disabled reason refused once at unlock, manual Lock, restart -> opens offline (never stuck disabled).
      const acctD = await mkAcct('scd');
      await check('sc-d-reenabled-remove-reason-refused-once', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctD);
        await lockViaUi(popup);
        await adminUser(VW_URL, acctD.email, 'disable');
        await submitUnlock(popup, acctD.password);
        expect((await bodyText(popup)).includes(DISABLED_TEXT), 'Account did not hit disabled state');
        await adminUser(VW_URL, acctD.email, 'enable');
        trace.setFlag('refuseRemove', true);
        await submitUnlock(popup, acctD.password);
        const opened = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 20000, 150);
        expect(opened, 'Re-enabled account did not unlock');
        expect(trace.has('remove_lock_reason_refused_once'), 'Did not actually refuse lockReason removal at unlock');
        await lockViaUi(popup);
        let p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        const st = (await getState(p))?.state;
        const okReason = IS_FF
          ? st?.lockReason?.kind === 'manual'
          : (st?.lockReason?.kind === 'manual' || st?.lockReason?.kind === 'restart');
        expect(okReason, `Expected ${IS_FF ? 'manual' : 'manual or restart (never disabled)'} after restart, got ${JSON.stringify(st?.lockReason)}`);
        proxy.setConfig({ offline: true });
        await submitUnlock(p, acctD.password);
        const openedOff = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        expect(openedOff, 'Re-enabled account failed to open offline after manual lock!');
        return { refusedOnce: true, reasonAfterRestart: st.lockReason.kind, openedOffline: true };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-refuse-remove-reason-once' }));

      // e. Normal use: no reload ever, no added delay.
      const acctE = await mkAcct('sce');
      await check('sc-e-normal-no-reload-no-delay', () => withFresh(async ({ popup }) => {
        await connectViaUi(popup, proxy.url, acctE);
        const tL = Date.now();
        await lockViaUi(popup);
        const lockMs = Date.now() - tL;
        expect(!(await bodyText(popup)).includes('Could not lock'), 'Unexpected Could not lock on normal lock');
        const tU = Date.now();
        await submitUnlock(popup, acctE.password);
        await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 50);
        const unlockMs = Date.now() - tU;
        const tS = Date.now();
        const so = await popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`);
        const signOutMs = Date.now() - tS;
        const tR = Date.now();
        const rs = await popup.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
        const resetMs = Date.now() - tR;
        expect(so?.ok === true && rs?.ok === true, `Normal signOut/reset failed: so=${JSON.stringify(so)} rs=${JSON.stringify(rs)}`);
        expect(trace.count('reload_called') === 0, `Unexpected reload in normal use! count=${trace.count('reload_called')}`);
        expect(lockMs < 3000 && unlockMs < 5000 && signOutMs < 3000 && resetMs < 3000, `Unexpected delay: lock=${lockMs} unlock=${unlockMs} so=${signOutMs} rs=${resetMs}`);
        return { reloadCount: 0, lockMs, unlockMs, signOutMs, resetMs };
      }, { useSmallDisk: false, traceUrl: trace.url, extraMode: 'sc-spy-reload' }));
    }

    // -----------------------------------------------------------------------
    // GROUP: firefox (sign out, switch account, no OPFS use)
    // -----------------------------------------------------------------------
    if (GROUP === 'firefox') {
      for (const act of ['signout', 'switch-account']) {
        const acct = await mkAcct(`ff_${act.replace('-', '')}`);
        await check(`ff-${act}-no-opfs`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (act === 'switch-account') await lockViaUi(popup);
          const opfsBefore = await listOpfs(popup);
          const nkBefore = Object.keys(opfsBefore.files || {}).filter((f) => f.startsWith('nk-'));
          expect(nkBefore.length === 0, `Firefox unexpectedly created OPFS files: ${JSON.stringify(nkBefore)}`);
          if (act === 'signout') {
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('[data-act=signOut]', 10000);
            await popup.click('[data-act=signOut]');
          } else {
            await popup.click('[data-act=switchAccount]');
          }
          await popup.waitForSelector('#sf', 15000);
          const p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const keys = await getLocalKeys(p);
          expect(!keys.includes('account') && !keys.includes('syncCache'), `Firefox ${act} left data: ${JSON.stringify(keys)}`);
          const opfsAfter = await listOpfs(p);
          const nkAfter = Object.keys(opfsAfter.files || {}).filter((f) => f.startsWith('nk-'));
          expect(nkAfter.length === 0, `Firefox unexpectedly created OPFS files after ${act}: ${JSON.stringify(nkAfter)}`);
          return `Clean, zero nk-* OPFS files`;
        }, { useSmallDisk: false }));
      }
    }
  } finally {
    await proxy.stop().catch(() => {});
    await trace.stop().catch(() => {});
  }

  const summary = {
    group: GROUP,
    browser: BROWSER,
    label: LABEL,
    pass: checks.filter((c) => c.status === 'PASS').length,
    fail: checks.filter((c) => c.status === 'FAIL').length,
    info: checks.filter((c) => c.status === 'INFO').length,
    checks,
  };
  if (REPORT_PATH) {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, JSON.stringify(summary, null, 2));
  }
  log(`SUMMARY pass=${summary.pass} fail=${summary.fail} info=${summary.info}`);
  if (summary.fail > 0) process.exit(1);
  process.exit(0);
}

run().catch((err) => {
  process.stderr.write(`FATAL: ${err.stack || err}\n`);
  process.exit(1);
});
