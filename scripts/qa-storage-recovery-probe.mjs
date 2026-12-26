/**
 * Probe Chrome storage engines (IndexedDB, OPFS, Cache API) and heal strategies
 * (clear+rewrite, >4 MB throwaway write, OPFS backup+clear+restore) on post-ENOSPC LevelDB.
 * Plain MV3 extension only; no notchkey user data or secrets.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { launchBrowserSession } from './qa/browser.mjs';

const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};
const SMALL_DISK = process.env.SMALL_DISK || '';
const REPORT_PATH = arg('--report', '');
const KNOWN_KEYS = ['account', 'syncCache', 'prefs', 'lockReason', 'stateEpoch', '__qaPad', 'qaProbe_', 'qaBigHeal', 'qaChunk_'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function log(msg) {
  process.stdout.write(`[PROBE-STORES] ${msg}\n`);
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

let keepFullTimer = null;
let fillerIdx = 0;
function fillDiskChunk(filePath, maxBytes = Infinity) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  let written = 0;
  try {
    fd = fs.openSync(filePath, 'w');
    while (written < maxBytes) {
      const toWrite = Math.min(chunk.length, maxBytes - written);
      try {
        fs.writeSync(fd, chunk, 0, toWrite);
        written += toWrite;
      } catch {
        break;
      }
    }
    if (maxBytes === Infinity) {
      const small = Buffer.alloc(4096, 0x59);
      for (let i = 0; i < 512; i++) {
        try { fs.writeSync(fd, small); } catch { break; }
      }
    }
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
function leaveFreeBytes(freeBytes) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  freeSmallDisk();
  const st = fs.statfsSync(SMALL_DISK);
  const avail = st.bavail * st.bsize;
  const target = Math.max(0, avail - freeBytes);
  fillDiskChunk(path.join(SMALL_DISK, `qa-filler-cap`), target);
  const after = fs.statfsSync(SMALL_DISK);
  return { availBefore: avail, availAfter: after.bavail * after.bsize };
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
async function fillUntilLocalRefused(page) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  topUpSmallDisk();
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await page.eval(
      `chrome.storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
    ).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return i + 1;
    await sleep(25);
  }
  throw new Error('storage.local.set never refused on SMALL_DISK');
}

function makePlainExt() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-stores-ext-'));
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({
    manifest_version: 3,
    name: 'Storage Recovery Probe',
    version: '1.0.0',
    permissions: ['storage', 'unlimitedStorage'],
    background: { service_worker: 'background.js' },
    action: { default_popup: 'popup.html' },
  }));
  // Expose simple SW helper messages so we prove OPFS/IDB/Cache API inside the MV3 service worker too.
  fs.writeFileSync(path.join(dir, 'background.js'), `
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg.type === 'swProbe') {
      const hasOpfs = typeof navigator !== 'undefined' && typeof navigator.storage?.getDirectory === 'function';
      const hasIdb = typeof indexedDB !== 'undefined';
      const hasCache = typeof caches !== 'undefined';
      let opfsOk = false;
      let moveOk = false;
      if (hasOpfs) {
        try {
          const root = await navigator.storage.getDirectory();
          const fh = await root.getFileHandle('sw-test', { create: true });
          const w = await fh.createWritable();
          await w.write('ok');
          await w.close();
          moveOk = typeof fh.move === 'function';
          if (moveOk) {
            await fh.move('sw-test-moved');
            await root.removeEntry('sw-test-moved');
          } else {
            await root.removeEntry('sw-test');
          }
          opfsOk = true;
        } catch (e) {
          sendResponse({ hasOpfs, hasIdb, hasCache, opfsOk: false, err: String(e) });
          return;
        }
      }
      sendResponse({ hasOpfs, hasIdb, hasCache, opfsOk, moveOk });
      return;
    }
    if (msg.type === 'swOpfsWrite') {
      const root = await navigator.storage.getDirectory();
      const fh = await root.getFileHandle(msg.name, { create: true });
      const w = await fh.createWritable();
      await w.write(msg.data);
      await w.close();
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === 'swOpfsRead') {
      try {
        const root = await navigator.storage.getDirectory();
        const fh = await root.getFileHandle(msg.name);
        const f = await fh.getFile();
        sendResponse({ ok: true, data: await f.text(), size: f.size });
      } catch {
        sendResponse({ ok: false });
      }
      return;
    }
    if (msg.type === 'swOpfsRemove') {
      try {
        const root = await navigator.storage.getDirectory();
        await root.removeEntry(msg.name);
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, err: String(e) });
      }
      return;
    }
    if (msg.type === 'swOpfsList') {
      const root = await navigator.storage.getDirectory();
      const names = [];
      for await (const [k] of root.entries()) names.push(k);
      sendResponse({ names: names.sort() });
      return;
    }
    sendResponse({ ok: false, err: 'unknown' });
  })().catch((e) => sendResponse({ ok: false, err: String(e) }));
  return true;
});
`);
  fs.writeFileSync(path.join(dir, 'popup.html'), '<!doctype html><html><body><div id="app">storage recovery probe page ready</div></body></html>\n');
  return dir;
}

async function stopChromeClean(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try {
    if (cdp) {
      await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
      cdp.close();
    }
  } catch {}
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  await sleep(300);
}
async function stopChromeKill(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null; i++) await sleep(50);
  }
  await sleep(300);
}
async function restart(session, kill = false) {
  if (kill) await stopChromeKill(session);
  else await stopChromeClean(session);
  await session.launch();
}

function inspectLevelDb(profileDir, extId, subDir = 'Local Extension Settings') {
  const base = path.join(profileDir, 'Default', subDir);
  if (!fs.existsSync(base)) return { exists: false };
  const target = subDir === 'Local Extension Settings'
    ? path.join(base, extId)
    : path.join(base, `chrome-extension_${extId}_0.indexeddb.leveldb`);
  if (!fs.existsSync(target)) return { exists: false };
  const files = fs.readdirSync(target).sort().map((name) => {
    const p = path.join(target, name);
    const st = fs.statSync(p);
    return { name, size: st.isDirectory() ? -1 : st.size };
  });
  const logLines = [];
  for (const lf of ['LOG.old', 'LOG']) {
    const p = path.join(target, lf);
    if (!fs.existsSync(p)) continue;
    for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
      if (/corrupt|error|fail|drop|recover|compact|flush|space|enospc|reuse|table|lost/i.test(line)) {
        logLines.push(`${lf}: ${line.replace(/\/[^\s:]+/g, '<path>').slice(0, 200)}`);
      }
    }
  }
  return { exists: true, files, logTail: logLines.slice(-15) };
}

function withTimeout(name, ms, fn) {
  let timer;
  return Promise.race([
    fn().finally(() => clearTimeout(timer)),
    new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`Timeout (${ms}ms) in ${name}`)), ms); }),
  ]);
}

async function withChrome(extDir, fn) {
  const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), 'nk-stores-'));
  let session = null;
  try {
    const launched = await launchBrowserSession('chrome', { extDir, profileDir, headless: true });
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    freeSmallDisk();
    try { if (session) await session.stop(); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

const IDB_HELPERS = `
function openDb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('nkProbeDb', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbSet(k, v) {
  const db = await openDb();
  return new Promise((res, rej) => {
    const tx = db.transaction('kv', 'readwrite');
    tx.objectStore('kv').put(v, k);
    tx.oncomplete = () => { db.close(); res(true); };
    tx.onerror = () => { db.close(); rej(tx.error); };
    tx.onabort = () => { db.close(); rej(tx.error || new Error('aborted')); };
  });
}
async function idbGet(k) {
  const db = await openDb();
  return new Promise((res, rej) => {
    const tx = db.transaction('kv', 'readonly');
    const g = tx.objectStore('kv').get(k);
    g.onsuccess = () => { db.close(); res(g.result); };
    g.onerror = () => { db.close(); rej(g.error); };
  });
}
async function idbDel(k) {
  const db = await openDb();
  return new Promise((res, rej) => {
    const tx = db.transaction('kv', 'readwrite');
    tx.objectStore('kv').delete(k);
    tx.oncomplete = () => { db.close(); res(true); };
    tx.onerror = () => { db.close(); rej(tx.error); };
    tx.onabort = () => { db.close(); rej(tx.error || new Error('aborted')); };
  });
}
`;

async function main() {
  const extDir = makePlainExt();
  const results = [];
  const record = async (name, fn, ms = 180000) => {
    log(`START ${name}`);
    try {
      const detail = await withTimeout(name, ms, fn);
      results.push({ name, status: 'OK', detail });
      log(`${name}: ${JSON.stringify(detail)}`);
    } catch (e) {
      results.push({ name, status: 'ERR', error: String(e.message || e) });
      log(`${name} ERROR: ${e.message || e}`);
    } finally {
      freeSmallDisk();
    }
  };

  try {
    // 1. SW capabilities & OPFS availability
    await record('sw-capabilities', () => withChrome(extDir, async ({ popup }) => {
      return await popup.eval(`chrome.runtime.sendMessage({ type: 'swProbe' })`);
    }));

    // 2. IndexedDB when storage.local gets ENOSPC, AND when IDB itself gets ENOSPC
    await record('store-idb-after-local-enospc', () => withChrome(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`(async () => { ${IDB_HELPERS} await idbSet('gen', 1); await idbSet('clean', true); })()`);
      await popup.eval(`chrome.storage.local.set({ account: 'a', stateEpoch: 1 })`);
      await fillUntilLocalRefused(popup);
      const delCleanOnFull = await popup.eval(`(async () => { ${IDB_HELPERS} return idbDel('clean').then(() => true, (e) => String(e)); })()`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      const cleanAfterR1 = await p.eval(`(async () => { ${IDB_HELPERS} return { clean: await idbGet('clean'), gen: await idbGet('gen') }; })()`);
      const cycles = [];
      for (let i = 2; i <= 6; i++) {
        await p.eval(`(async () => { ${IDB_HELPERS} await idbSet('gen', ${i}); await idbSet('k${i}', 'v${i}'); })()`);
        await restart(session);
        p = await session.openFreshPopup();
        const got = await p.eval(`(async () => { ${IDB_HELPERS} return { gen: await idbGet('gen'), val: await idbGet('k${i}') }; })()`);
        cycles.push({ i, ...got });
      }
      const idbDb = inspectLevelDb(profileDir, session.extId, 'IndexedDB');
      return { delCleanOnFull, cleanAfterR1, cycles, idbDb };
    }));

    await record('store-idb-after-own-enospc', () => withChrome(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`(async () => { ${IDB_HELPERS} await idbSet('gen', 1); await idbSet('clean', true); })()`);
      keepFullTimer ??= setInterval(topUpSmallDisk, 10);
      topUpSmallDisk();
      let refusedAt = -1;
      for (let i = 0, ref = 0; i < 400; i++) {
        topUpSmallDisk();
        const ok = await popup.eval(`(async () => { ${IDB_HELPERS} return idbSet('pad' + ${i}, 'y'.repeat(1024)).then(() => true, () => false); })()`);
        ref = ok ? 0 : ref + 1;
        if (ref >= 2) { refusedAt = i + 1; break; }
        await sleep(25);
      }
      const delCleanOnFull = await popup.eval(`(async () => { ${IDB_HELPERS} return idbDel('clean').then(() => true, (e) => String(e)); })()`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      const cleanAfterR1 = await p.eval(`(async () => { ${IDB_HELPERS} return { clean: await idbGet('clean'), gen: await idbGet('gen') }; })()`);
      const cycles = [];
      for (let i = 2; i <= 6; i++) {
        await p.eval(`(async () => { ${IDB_HELPERS} await idbSet('gen', ${i}); await idbSet('k${i}', 'v${i}'); })()`);
        await restart(session);
        p = await session.openFreshPopup();
        const got = await p.eval(`(async () => { ${IDB_HELPERS} return { gen: await idbGet('gen'), val: await idbGet('k${i}') }; })()`);
        cycles.push({ i, ...got });
      }
      const idbDb = inspectLevelDb(profileDir, session.extId, 'IndexedDB');
      return { refusedAt, delCleanOnFull, cleanAfterR1, cycles, idbDb };
    }));

    // 3. OPFS after storage.local ENOSPC AND after OPFS's own ENOSPC
    await record('store-opfs-after-local-and-own-enospc', () => withChrome(extDir, async ({ session, popup }) => {
      await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'clean', data: '1' })`);
      await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'gen', data: '1' })`);
      await popup.eval(`chrome.storage.local.set({ account: 'a', stateEpoch: 1 })`);
      await fillUntilLocalRefused(popup);
      const delCleanOnFull = await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsRemove', name: 'clean' })`);
      const writeGenOnFull = await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'gen-full', data: '2' })`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      const afterR1 = await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsList' })`);
      const cycles = [];
      for (let i = 2; i <= 6; i++) {
        await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'gen', data: '${i}' })`);
        await restart(session);
        p = await session.openFreshPopup();
        const read = await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsRead', name: 'gen' })`);
        cycles.push({ i, read });
      }
      return { delCleanOnFull, writeGenOnFull, afterR1, cycles };
    }));

    // 4. OPFS after OPFS itself hits ENOSPC mid-write
    await record('store-opfs-after-own-enospc', () => withChrome(extDir, async ({ session, popup }) => {
      await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'gen', data: '1' })`);
      await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'clean', data: '1' })`);
      keepFullTimer ??= setInterval(topUpSmallDisk, 10);
      topUpSmallDisk();
      let writeFailed = null;
      for (let i = 0; i < 40; i++) {
        topUpSmallDisk();
        const r = await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'big-${i}', data: 'Z'.repeat(2000000) })`);
        if (!r.ok) { writeFailed = { i, err: r.err }; break; }
      }
      const delCleanOnFull = await popup.eval(`chrome.runtime.sendMessage({ type: 'swOpfsRemove', name: 'clean' })`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      const afterR1List = await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsList' })`);
      const cycles = [];
      for (let i = 2; i <= 6; i++) {
        await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsWrite', name: 'gen', data: '${i}' })`);
        await restart(session);
        p = await session.openFreshPopup();
        const read = await p.eval(`chrome.runtime.sendMessage({ type: 'swOpfsRead', name: 'gen' })`);
        cycles.push({ i, read });
      }
      return { writeFailed, delCleanOnFull, afterR1Count: afterR1List.names?.length, cleanGone: !afterR1List.names?.includes('clean'), cycles };
    }));

    // 5. Cache API after storage.local ENOSPC
    await record('store-cache-after-local-enospc', () => withChrome(extDir, async ({ session, popup }) => {
      await popup.eval(`(async () => { const c = await caches.open('nk-probe'); await c.put('/clean', new Response('1')); await c.put('/gen', new Response('1')); })()`);
      await fillUntilLocalRefused(popup);
      const delCleanOnFull = await popup.eval(`(async () => { const c = await caches.open('nk-probe'); return await c.delete('/clean'); })().catch(e => String(e))`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      const cleanAfterR1 = await p.eval(`(async () => { const c = await caches.open('nk-probe'); return Boolean(await c.match('/clean')); })()`);
      const cycles = [];
      for (let i = 2; i <= 6; i++) {
        await p.eval(`(async () => { const c = await caches.open('nk-probe'); await c.put('/gen', new Response('${i}')); })()`);
        await restart(session);
        p = await session.openFreshPopup();
        const v = await p.eval(`(async () => { const c = await caches.open('nk-probe'); const r = await c.match('/gen'); return r ? await r.text() : null; })()`);
        cycles.push({ i, survived: v === String(i), val: v });
      }
      return { delCleanOnFull, cleanAfterR1, cycles };
    }));

    // 6. Heal 2 variants: >4 MB write then remove then rewrite; chunked 10x512KB; >4 MB on nearly full disk
    await record('h2b-4.5mb-remove-then-write', () => withChrome(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`chrome.storage.local.set({ account: 'orig-acct', syncCache: 'orig-vault' })`);
      await fillUntilLocalRefused(popup);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      await p.eval(`chrome.storage.local.set({ qaBigHeal: 'Z'.repeat(4500000) })`);
      await p.eval(`chrome.storage.local.remove('qaBigHeal')`);
      await p.eval(`chrome.storage.local.set({ qaProbe_after: 'kept', lockReason: 'disabled' })`);
      await restart(session);
      p = await session.openFreshPopup();
      const r2 = await p.eval(`chrome.storage.local.get(['account', 'syncCache', 'qaBigHeal', 'qaProbe_after', 'lockReason'])`);
      await p.eval(`chrome.storage.local.set({ qaProbe_r3: 'kept3' })`);
      await restart(session);
      p = await session.openFreshPopup();
      const r3 = await p.eval(`chrome.storage.local.get(['qaProbe_r3', 'lockReason'])`);
      return { r2, r3, db: inspectLevelDb(profileDir, session.extId) };
    }));

    await record('h2c-chunked-10x512kb', () => withChrome(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`chrome.storage.local.set({ account: 'orig-acct', syncCache: 'orig-vault' })`);
      await fillUntilLocalRefused(popup);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      await p.eval(`(async () => {
        for (let i = 0; i < 10; i++) await chrome.storage.local.set({ ['qaChunk_' + i]: 'Z'.repeat(524288) });
        await chrome.storage.local.remove(Array.from({ length: 10 }, (_, i) => 'qaChunk_' + i));
        await chrome.storage.local.set({ qaProbe_after: 'kept', lockReason: 'disabled' });
      })()`);
      await restart(session);
      p = await session.openFreshPopup();
      const r2 = await p.eval(`chrome.storage.local.get(['account', 'syncCache', 'qaProbe_after', 'lockReason'])`);
      return { r2, db: inspectLevelDb(profileDir, session.extId) };
    }));

    await record('h2d-4.5mb-on-nearly-full-disk-damages-healthy', () => withChrome(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`chrome.storage.local.set({ account: 'healthy-acct', stateEpoch: 1 })`);
      const diskInfo = leaveFreeBytes(2 * 1024 * 1024);
      const bigOk = await popup.eval(`chrome.storage.local.set({ qaBigHeal: 'Z'.repeat(4500000) }).then(() => true, (e) => String(e))`);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      await p.eval(`chrome.storage.local.set({ qaProbe_after: 'should-survive' })`);
      await restart(session);
      p = await session.openFreshPopup();
      const got = await p.eval(`chrome.storage.local.get(['account', 'qaProbe_after'])`);
      return { diskInfo, bigOk, got, damagedHealthyStore: got.qaProbe_after !== 'should-survive', db: inspectLevelDb(profileDir, session.extId) };
    }));

    // 7. Heal 1 failure proof: bare clear()+rewrite killed mid-heal loses vault
    await record('h1-clear-rewrite-kill-mid-loses-vault', () => withChrome(extDir, async ({ session, popup }) => {
      await popup.eval(`chrome.storage.local.set({ account: 'acct', syncCache: 'X'.repeat(12000000) })`);
      await fillUntilLocalRefused(popup);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      await p.eval(`chrome.storage.local.clear()`);
      await restart(session, true); // SIGKILL before set(all)
      p = await session.openFreshPopup();
      const left = await p.eval(`chrome.storage.local.get(['account', 'syncCache'])`);
      return { accountPresent: Boolean(left.account), syncCacheBytes: left.syncCache?.length ?? 0 };
    }));

    // 8. Heal 3 proof: OPFS backup + clear + restore (12 MB, SIGKILL after clear, ENOSPC before clear, ENOSPC after clear, 5 restarts)
    await record('h3-opfs-backup-clear-restore-12mb-and-kill', () => withChrome(extDir, async ({ session, popup }) => {
      const t0 = Date.now();
      await popup.eval(`chrome.storage.local.set({ account: 'acct12', syncCache: 'V'.repeat(12000000), stateEpoch: 5 })`);
      await fillUntilLocalRefused(popup);
      freeSmallDisk();
      await restart(session);
      let p = await session.openFreshPopup();
      // Step 1: backup to OPFS using temp + move (or direct)
      const backupStart = Date.now();
      const backupRes = await p.eval(`(async () => {
        const all = await chrome.storage.local.get(null);
        const root = await navigator.storage.getDirectory();
        const tmp = await root.getFileHandle('backup.tmp', { create: true });
        const w = await tmp.createWritable();
        await w.write(JSON.stringify(all));
        await w.close();
        if (typeof tmp.move === 'function') await tmp.move('backup.json');
        return { ok: true, keys: Object.keys(all).length, hasMove: typeof tmp.move === 'function' };
      })()`);
      const backupMs = Date.now() - backupStart;
      // Step 2: clear, then SIGKILL before restore!
      await p.eval(`chrome.storage.local.clear()`);
      await restart(session, true);
      p = await session.openFreshPopup();
      const beforeRestore = await p.eval(`chrome.storage.local.get(['account', 'syncCache'])`);
      // Step 3: startup sees backup.json -> restore -> verify -> remove backup
      const restoreStart = Date.now();
      const restoreRes = await p.eval(`(async () => {
        const root = await navigator.storage.getDirectory();
        const fh = await root.getFileHandle('backup.json');
        const txt = await (await fh.getFile()).text();
        const data = JSON.parse(txt);
        await chrome.storage.local.set({ ...data, qaProbe_postHeal: 'ok' });
        const check = await chrome.storage.local.get(['account', 'syncCache', 'qaProbe_postHeal']);
        if (check.account !== data.account || check.syncCache?.length !== data.syncCache?.length) throw new Error('verify failed');
        await root.removeEntry('backup.json');
        return { restoredBytes: check.syncCache.length, keys: Object.keys(data).length };
      })()`);
      const restoreMs = Date.now() - restoreStart;
      // Step 4: verify 5 consecutive restarts survive
      const cycles = [];
      for (let i = 1; i <= 5; i++) {
        await p.eval(`chrome.storage.local.set({ qaProbe_c${i}: 'ok${i}' })`);
        await restart(session);
        p = await session.openFreshPopup();
        const got = await p.eval(`chrome.storage.local.get(['account', 'syncCache', 'qaProbe_c${i}'])`);
        cycles.push({ i, survived: got[`qaProbe_c${i}`] === `ok${i}`, syncBytes: got.syncCache?.length ?? 0 });
      }
      // Step 5: measure healthy startup check (read missing backup + small clean + gen)
      const checkStart = Date.now();
      const checkRes = await p.eval(`(async () => {
        const root = await navigator.storage.getDirectory();
        let hasBackup = false;
        try { await root.getFileHandle('backup.json'); hasBackup = true; } catch {}
        let hasClean = false;
        try { await root.getFileHandle('clean'); hasClean = true; } catch {}
        return { hasBackup, hasClean };
      })()`);
      const healthyCheckMs = Date.now() - checkStart;
      return { backupRes, backupMs, beforeRestoreEmpty: !beforeRestore.account, restoreRes, restoreMs, cycles, healthyCheckMs, totalMs: Date.now() - t0, checkRes };
    }), 300000);

    await record('h3-opfs-enospc-during-backup-keeps-vault', () => withChrome(extDir, async ({ session, popup }) => {
      await popup.eval(`chrome.storage.local.set({ account: 'acct12', syncCache: 'V'.repeat(12000000), stateEpoch: 5 })`);
      const diskInfo = leaveFreeBytes(3 * 1024 * 1024);
      const res = await popup.eval(`(async () => {
        const all = await chrome.storage.local.get(null);
        const root = await navigator.storage.getDirectory();
        try {
          const tmp = await root.getFileHandle('backup.tmp', { create: true });
          const w = await tmp.createWritable();
          await w.write(JSON.stringify(all));
          await w.close();
          return { backupOk: true };
        } catch (e) {
          // Do NOT clear!
          return { backupOk: false, err: String(e) };
        }
      })()`);
      freeSmallDisk();
      await restart(session);
      const p = await session.openFreshPopup();
      const after = await p.eval(`chrome.storage.local.get(['account', 'syncCache'])`);
      return { diskInfo, res, vaultIntact: after.account === 'acct12' && after.syncCache?.length === 12000000 };
    }));
  } finally {
    fs.rmSync(extDir, { recursive: true, force: true });
  }

  if (REPORT_PATH) {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, JSON.stringify({ results }, null, 2));
  }
  const failed = results.filter((r) => r.status !== 'OK').length;
  log(`DONE total=${results.length} err=${failed}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  process.stderr.write(`FATAL: ${err.stack || err}\n`);
  process.exit(1);
});
