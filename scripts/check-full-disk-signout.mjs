import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import * as esbuild from 'esbuild';
import { CDP, CHROME_BIN, sleep } from './test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST_CHROME = path.join(ROOT, 'dist', 'chrome');
const SMALL_DISK = process.env.SMALL_DISK;

const args = process.argv.slice(2);
const modeIdx = args.indexOf('--mode');
const MODE = modeIdx >= 0 ? args[modeIdx + 1] : 'race';
const repIdx = args.indexOf('--repeats');
const REPEATS = Math.max(1, Number(repIdx >= 0 ? args[repIdx + 1] : '15') || 15);

const STILL_HERE =
  'Signing out didn’t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

let cryptoHelper = null;
async function loadCryptoHelper() {
  const out = path.join(ROOT, 'out', 'full-disk-signout-crypto.mjs');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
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

async function startMockServer() {
  const email = 'diskcheck@example.test';
  const password = 'Disk-Check-Password-1!';
  const kdf = { kdf: 0, iterations: 600000 };
  const mk = await cryptoHelper.deriveMasterKey(password, email, kdf);
  const stretched = await cryptoHelper.stretchMasterKey(mk);
  const authHash = await cryptoHelper.hashMasterPassword(mk, password);
  const rawUserKey = crypto.randomBytes(64);
  const wrappedUserKey = await cryptoHelper.encryptV1(rawUserKey, stretched);
  const enc = (s) => cryptoHelper.encryptV1(cryptoHelper.utf8ToBytes(s), rawUserKey);

  const ciphers = [
    {
      id: 'disk-item-1',
      type: 1,
      name: await enc('Atlas Account'),
      login: {
        username: await enc('user@atlas.example'),
        password: await enc('Atlas-Secret-1!'),
        uris: [{ uri: await enc('https://atlas.example/login'), match: null }],
      },
      favorite: false,
      reprompt: 0,
      revisionDate: '2026-01-01T00:00:00Z',
    },
  ];

  const state = { revokeSession: false, disabled: false };

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const u = new URL(req.url, 'http://127.0.0.1');
      const json = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (u.pathname === '/identity/accounts/prelogin') {
        return json(200, { kdf: kdf.kdf, kdfIterations: kdf.iterations });
      }
      if (u.pathname === '/identity/connect/token') {
        const params = new URLSearchParams(body);
        if (state.disabled) {
          return json(400, {
            error: 'invalid_grant',
            error_description: 'This account is disabled.',
          });
        }
        if (state.revokeSession && params.get('grant_type') === 'refresh_token') {
          return json(400, {
            error: 'invalid_grant',
            error_description: 'Session ended.',
          });
        }
        if (params.get('grant_type') === 'password') {
          if (params.get('password') !== authHash) {
            return json(400, { error: 'invalid_grant', error_description: 'Invalid username or password.' });
          }
        }
        return json(200, {
          access_token: 'tok-' + Date.now(),
          refresh_token: 'ref-' + Date.now(),
          expires_in: 3600,
          token_type: 'Bearer',
          Key: wrappedUserKey,
          Kdf: kdf.kdf,
          KdfIterations: kdf.iterations,
        });
      }
      if (u.pathname === '/api/sync') {
        if (state.disabled) {
          return json(401, { message: 'This account is disabled.' });
        }
        if (state.revokeSession) {
          return json(401, { message: 'Unauthorized' });
        }
        return json(200, {
          profile: {
            id: 'user-disk-1',
            email,
            key: wrappedUserKey,
            organizations: [],
          },
          folders: [],
          ciphers,
        });
      }
      return json(404, { message: 'not found' });
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    email,
    password,
    state,
    close: () => new Promise((r) => server.close(r)),
  };
}

function makeExtCopy() {
  const copyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-fd-ext-'));
  fs.cpSync(DIST_CHROME, copyDir, { recursive: true });
  const mPath = path.join(copyDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  return copyDir;
}

function fillDisk(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'w');
    const big = Buffer.alloc(1024 * 1024, 0x41);
    const small = Buffer.alloc(4096, 0x42);
    for (;;) {
      try {
        fs.writeSync(fd, big);
      } catch {
        break;
      }
    }
    for (;;) {
      try {
        fs.writeSync(fd, small);
      } catch {
        break;
      }
    }
  } catch {
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

function safeRm(target) {
  try {
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch {}
}

async function launchChrome(extDir, profileDir) {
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
  let stderr = '';
  proc.stderr.on('data', (d) => {
    stderr += d.toString();
    const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
  });
  const deadline = Date.now() + 20000;
  while (!wsUrl && Date.now() < deadline) await sleep(50);
  if (!wsUrl) {
    proc.kill('SIGKILL');
    throw new Error('Chromium did not start');
  }
  const cdp = new CDP(wsUrl);
  await cdp.open();
  const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: extDir });
  for (let i = 0; i < 80; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    if (targetInfos.some((t) => t.type === 'service_worker' && t.url.includes(extId))) break;
    await sleep(100);
  }

  async function openPopup() {
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
    await cdp.send('Page.navigate', { url: `chrome-extension://${extId}/popup.html` }, sessionId);
    await loaded;

    const evalJs = async (expression) => {
      const r = await cdp.send(
        'Runtime.evaluate',
        { expression, returnByValue: true, awaitPromise: true },
        sessionId,
      );
      if (r.exceptionDetails) {
        const msg = r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'eval error';
        throw new Error(msg);
      }
      return r.result?.value;
    };
    return {
      evalJs,
      async close() {
        await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      },
    };
  }

  return {
    extId,
    openPopup,
    async stop() {
      await cdp.send('Browser.close').catch(() => {});
      cdp.close();
      proc.kill('SIGKILL');
      await sleep(150);
    },
  };
}

async function waitForSelector(evalJs, sel, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      if (await evalJs(`Boolean(document.querySelector(${JSON.stringify(sel)}))`)) return;
    } catch {}
    await sleep(60);
  }
  const snap = await evalJs(`(document.body?.innerText || '').slice(0, 300)`).catch(() => '<eval failed>');
  throw new Error(`Timed out waiting for ${sel}; body=${JSON.stringify(snap)}`);
}

function listLevelDbFiles(profileDir, extId) {
  const dbDir = path.join(profileDir, 'Default', 'Local Extension Settings', extId);
  try {
    return fs.readdirSync(dbDir).map((f) => {
      try {
        const st = fs.statSync(path.join(dbDir, f));
        return `${f}:${st.size}`;
      } catch {
        return f;
      }
    });
  } catch {
    return [];
  }
}

function startTightFillerProcess(diskDir) {
  const code = `
    const fs = require('node:fs');
    const path = require('node:path');
    const dir = process.argv[1];
    const buf = Buffer.alloc(4096, 0x58);
    let fd = fs.openSync(path.join(dir, 'filler-race-tight'), 'a');
    for (;;) {
      try {
        fs.writeSync(fd, buf);
      } catch {
        try { fs.closeSync(fd); } catch {}
        try { fd = fs.openSync(path.join(dir, 'filler-race-tight'), 'a'); } catch {}
      }
    }
  `;
  return spawn(process.execPath, ['-e', code, diskDir], { stdio: 'ignore' });
}

async function main() {
  assert(SMALL_DISK, 'SMALL_DISK env var must be set');
  await loadCryptoHelper();
  const mock = await startMockServer();
  const extDir = makeExtCopy();

  let fillers = 0;
  let keepFull = null;
  let tightProc = null;

  const topUp = () => {
    try {
      if (fs.statfsSync(SMALL_DISK).bfree > 0) {
        fillDisk(path.join(SMALL_DISK, `filler-${fillers++}`));
      }
    } catch {}
  };

  const free = () => {
    if (keepFull) {
      clearInterval(keepFull);
      keepFull = null;
    }
    if (tightProc) {
      tightProc.kill('SIGKILL');
      tightProc = null;
    }
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('filler-')) fs.rmSync(path.join(SMALL_DISK, f), { force: true });
    }
  };

  const fillFor = async (js) => {
    keepFull ??= setInterval(topUp, 10);
    for (let i = 0, refused = 0; i < 400; i++) {
      topUp();
      const ok = await js(
        `(globalThis.browser ?? globalThis.chrome).storage.local.set({ ['pad' + Date.now()]: 'x'.repeat(700) }).then(() => true, () => false)`,
      );
      refused = ok ? 0 : refused + 1;
      if (refused === 2) return;
    }
    throw new Error('disk never refused writes');
  };

  const runHelperCheck = async (label, fn) => {
    const dir = fs.mkdtempSync(path.join(SMALL_DISK, 'chrome-pre-'));
    let inst = null;
    try {
      inst = await launchChrome(extDir, dir);
      const popup = await inst.openPopup();
      const js = popup.evalJs;
      await waitForSelector(js, '#sf');
      await js(`
        document.getElementById('srv').value = ${JSON.stringify(mock.url)};
        document.getElementById('em').value = ${JSON.stringify(mock.email)};
        document.getElementById('mp').value = ${JSON.stringify(mock.password)};
        document.getElementById('stay').value = '7d';
        document.getElementById('sf').requestSubmit();
      `);
      await waitForSelector(js, '[data-item-id="disk-item-1"]');
      await sleep(300);
      await fillFor(js);
      await fn({ inst, popup, js });
      console.log(`  [pre-ok] ${label}`);
    } finally {
      mock.state.revokeSession = false;
      mock.state.disabled = false;
      await inst?.stop().catch(() => {});
      free();
      safeRm(dir);
    }
  };

  const stats = {
    total: 0,
    diskReadThrew: 0,
    writableFileAppend: 0,
    leftDataBeforeRestart: 0,
    cleanSignOut: 0,
    honestStillHereAfterRestart: 0,
    failures: [],
  };

  try {
    console.log(`Running full-disk sign-out probe: mode=${MODE}, repeats=${REPEATS}`);

    for (let rep = 1; rep <= REPEATS; rep++) {
      if (MODE === 'original-order') {
        await runHelperCheck(`rep ${rep}: Lock`, async ({ js }) => {
          await js(`document.querySelector('[data-act=lock]').click()`);
          await waitForSelector(js, '#uf');
        });
        await runHelperCheck(`rep ${rep}: time ran out`, async ({ inst, popup, js }) => {
          await js(`chrome.storage.session.set({ lockAt: Date.now() - 1000 })`);
          await popup.close();
          const p2 = await inst.openPopup();
          await waitForSelector(p2.evalJs, '#uf');
        });
        for (const [label, flag] of [
          ['server ended session', 'revokeSession'],
          ['account disabled', 'disabled'],
        ]) {
          await runHelperCheck(`rep ${rep}: ${label}`, async ({ js }) => {
            mock.state[flag] = true;
            await js(`document.querySelector('[data-act=sync]').click()`);
            await waitForSelector(js, '#uf');
          });
        }
      }

      stats.total++;
      const dir = fs.mkdtempSync(path.join(SMALL_DISK, `chrome-so-${rep}-`));
      let inst = null;
      try {
        inst = await launchChrome(extDir, dir);
        let popup = await inst.openPopup();
        let js = popup.evalJs;
        await waitForSelector(js, '#sf');
        await js(`
          document.getElementById('srv').value = ${JSON.stringify(mock.url)};
          document.getElementById('em').value = ${JSON.stringify(mock.email)};
          document.getElementById('mp').value = ${JSON.stringify(mock.password)};
          document.getElementById('stay').value = '7d';
          document.getElementById('sf').requestSubmit();
        `);
        await waitForSelector(js, '[data-item-id="disk-item-1"]');
        await sleep(300);
        await fillFor(js);

        await js(`document.querySelector('[data-act=settings]').click()`);
        await waitForSelector(js, '#theme');

        if (MODE === 'race') {
          tightProc = startTightFillerProcess(SMALL_DISK);
          await sleep(20);
        }

        await js(`document.querySelector('[data-act=signOut]').click()`);
        await sleep(1500);

        // Read popup UI state and session memory
        const uiBefore = await js(`({
          hasSf: Boolean(document.getElementById('sf')),
          hasUf: Boolean(document.getElementById('uf')),
          hasSearch: Boolean(document.getElementById('q')),
          hasSwitchAccount: Boolean(document.querySelector('[data-act=switchAccount]')),
          alertText: (document.querySelector('[role=alert]')?.textContent || '').replace(/\\s+/g, ' ').trim(),
        })`);
        const memBefore = await js(`chrome.storage.session.get(null).then((r) => ({
          key: Boolean(r.userKeyB64),
          token: Boolean(r.accessToken),
          unsaved: r.unsaved || null,
        }))`);

        let diskBefore = '';
        let diskErr = '';
        try {
          diskBefore = await js(
            `chrome.storage.local.get(['account', 'syncCache']).then((r) => Object.keys(r).sort().join(','))`,
          );
        } catch (err) {
          diskErr = String(err?.message || err);
        }

        const ldbFiles = listLevelDbFiles(dir, inst.extId);
        if (diskErr) {
          stats.diskReadThrew++;
          if (diskErr.includes('FILE_ERROR_NO_SPACE') || diskErr.includes('WritableFileAppend')) {
            stats.writableFileAppend++;
          }
        }
        if (diskBefore) stats.leftDataBeforeRestart++;

        console.log(
          `  [rep ${rep}/${REPEATS}] before-restart: diskErr=${JSON.stringify(diskErr.slice(0, 140))} disk=${JSON.stringify(diskBefore)} ui=${JSON.stringify(uiBefore)} memKey=${memBefore.key} ldb=[${ldbFiles.join(', ')}]`,
        );

        assert(!memBefore.key && !memBefore.token, `rep ${rep}: key/token still in session memory`);

        // CRITICAL BEFORE-RESTART INVARIANT:
        // If disk read threw OR data remained on disk, popup must NEVER claim signed out (#sf)!
        if (diskErr || diskBefore) {
          if (uiBefore.hasSf) {
            throw new Error(
              `FAIL rep ${rep}: popup showed #sf (signed out) while diskErr=${JSON.stringify(diskErr)} disk=${JSON.stringify(diskBefore)}`,
            );
          }
        }

        // Now free disk space and restart Chrome!
        free();
        await inst.stop();
        await sleep(500);

        inst = await launchChrome(extDir, dir);
        popup = await inst.openPopup();
        js = popup.evalJs;
        await sleep(1200);

        const uiAfter = await js(`({
          hasSf: Boolean(document.getElementById('sf')),
          hasUf: Boolean(document.getElementById('uf')),
          hasSearch: Boolean(document.getElementById('q')),
          hasSwitchAccount: Boolean(document.querySelector('[data-act=switchAccount]')),
          alertText: (document.querySelector('[role=alert]')?.textContent || '').replace(/\\s+/g, ' ').trim(),
        })`);
        let diskAfter = '';
        let diskAfterErr = '';
        try {
          diskAfter = await js(
            `chrome.storage.local.get(['account', 'syncCache']).then((r) => Object.keys(r).sort().join(','))`,
          );
        } catch (err) {
          diskAfterErr = String(err?.message || err);
        }

        console.log(
          `  [rep ${rep}/${REPEATS}] after-restart:  diskErr=${JSON.stringify(diskAfterErr.slice(0, 120))} disk=${JSON.stringify(diskAfter)} ui=${JSON.stringify(uiAfter)}`,
        );

        assert(!uiAfter.hasSearch, `FAIL rep ${rep}: old account came back unlocked after restart`);
        if (diskAfterErr) {
          throw new Error(`FAIL rep ${rep}: disk still unreadable after freeing space and restart: ${diskAfterErr}`);
        }

        if (diskAfter === '') {
          // Old account is genuinely gone!
          if (!uiAfter.hasSf) {
            throw new Error(`FAIL rep ${rep}: disk is empty after restart but popup did not show #sf: ${JSON.stringify(uiAfter)}`);
          }
          stats.cleanSignOut++;
        } else {
          // Old account data is STILL on disk after restart!
          // Popup MUST NOT say signed out (#sf), and MUST honestly say it's still here!
          if (uiAfter.hasSf) {
            throw new Error(`FAIL rep ${rep}: popup claimed signed out (#sf) after restart while data remains: ${diskAfter}`);
          }
          if (!uiAfter.hasSwitchAccount || uiAfter.alertText !== STILL_HERE) {
            throw new Error(
              `FAIL rep ${rep}: data remains after restart (${diskAfter}) but popup did NOT honestly say it is still here! ui=${JSON.stringify(uiAfter)}`,
            );
          }
          stats.honestStillHereAfterRestart++;
          // Verify clicking "Sign out again" now finishes cleanly with room!
          await js(`document.querySelector('[data-act=switchAccount]').click()`);
          await waitForSelector(js, '#sf');
          const diskFinal = await js(
            `chrome.storage.local.get(['account', 'syncCache']).then((r) => Object.keys(r).sort().join(','))`,
          );
          assert(diskFinal === '', `FAIL rep ${rep}: data still remained after Sign out again: ${diskFinal}`);
        }
      } catch (err) {
        console.error(`  [FAIL rep ${rep}/${REPEATS}] ${err.message}`);
        stats.failures.push(`rep ${rep}: ${err.message}`);
      } finally {
        await inst?.stop().catch(() => {});
        free();
        safeRm(dir);
      }
    }

    console.log('\nFull-disk sign-out summary:', JSON.stringify(stats, null, 2));
    assert(stats.failures.length === 0, `${stats.failures.length} failure(s): ${stats.failures.join(' | ')}`);
  } finally {
    free();
    await mock.close();
    safeRm(extDir);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
