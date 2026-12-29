// The browser stops the background part before, during and after a save. Chrome or Firefox, the built extension
// and a real Vaultwarden 1.38.0. The popup page only sends messages: saving has no screens yet.
// Usage: node scripts/test-save-browser.mjs --browser chrome|firefox
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import * as esbuild from 'esbuild';
import { launchBrowserSession } from './qa/browser.mjs';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { registerRealAccount } from './qa/real-accounts.mjs';
import { KDF, waitForServer } from './qa/seed.mjs';
import { sleep, unwrapBiDiValue, waitForFirefoxBackgroundStop } from './test-browsers.mjs';

const { browser } = parseArgs({ options: { browser: { type: 'string', default: 'chrome' } } }).values;
const ROOT = path.resolve(import.meta.dirname, '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const outfile = path.join(ROOT, 'out', 'test-save-browser-bundle.mjs');
const MODULES = ['src/crypto/bytes', 'src/crypto/kdf', 'src/crypto/enc-v1', 'src/crypto/cose', 'tests/v2-account-keys'];
await esbuild.build({
  stdin: { contents: MODULES.map((m) => `export * from './${m}.ts';`).join('\n'), resolveDir: ROOT, loader: 'ts' },
  bundle: true, format: 'esm', platform: 'node', packages: 'external', outfile,
});
const app = await import(outfile);
await waitForServer(VW_URL);

/** Holds one answer forever: before the server got the request, or after it did its work. */
class HoldingProxy extends FaultProxy {
  hold = null;
  writes = 0;
  /** Resolves when the request is held. */
  holdNext(method, pattern, { when = 'before', afterWrites = 0 } = {}) {
    return new Promise((reached) => (this.hold = { method, pattern, when, from: this.writes + afterWrites, reached }));
  }
  async handle(req, res) {
    const isWrite = ['POST', 'PUT'].includes(req.method) && req.url.startsWith('/api/ciphers');
    if (isWrite) this.writes++;
    const { hold } = this;
    if (!hold || this.writes < hold.from || req.method !== hold.method || !hold.pattern.test(req.url)) return super.handle(req, res);
    this.hold = null;
    if (hold.when === 'before') return hold.reached();
    const silent = { headersSent: false, writeHead() {}, end() {} };
    await super.handle(req, silent);
    hold.reached();
  }
}

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-save-browser-'));
const extDir = path.join(temp, 'ext');
fs.cpSync(path.join(ROOT, 'dist', browser), extDir, { recursive: true });
const manifestPath = path.join(extDir, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
manifest.host_permissions = ['http://127.0.0.1/*'];
fs.writeFileSync(manifestPath, JSON.stringify(manifest));
if (browser === 'firefox') {
  fs.appendFileSync(
    path.join(extDir, 'background.js'),
    "\n;(async()=>{const u=browser.runtime.getURL('popup.html');const t=await browser.tabs.query({});if(!t.some((x)=>x.url===u))await browser.tabs.create({url:u});})().catch(()=>{});\n",
  );
}
const profileDir = path.join(temp, 'profile');
fs.mkdirSync(profileDir);

const proxy = new HoldingProxy({ listenPort: 8081, targetBase: VW_URL });
await proxy.start();
const { session, popup } = await launchBrowserSession(browser, { extDir, profileDir });

async function stopBackground() {
  if (browser === 'chrome') {
    const { targetInfos } = await session.cdp.send('Target.getTargets');
    const worker = targetInfos.find((t) => t.type === 'service_worker' && t.url.includes(session.extId));
    assert.ok(worker, 'the worker was not running');
    await session.cdp.send('Target.closeTarget', { targetId: worker.targetId });
    return sleep(300);
  }
  // Firefox stops it by itself after 3 s, also with a request still open.
  await waitForFirefoxBackgroundStop(async () => {
    const { contexts } = await session.bidi.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
    const { context } = contexts.find((c) => c.url === 'chrome://browser/content/browser.xhtml');
    const r = await session.bidi.send('script.evaluate', {
      expression: `WebExtensionPolicy.getByID('notchkey@notchkey.example')?.extension?.backgroundState`,
      target: { context }, awaitPromise: false, resultOwnership: 'none',
    });
    return unwrapBiDiValue(r.result);
  }, { timeoutMs: 20_000 });
}

const API = '(globalThis.browser ?? globalThis.chrome).runtime';
const ask = async (req) => JSON.parse(await popup.eval(`${API}.sendMessage(${JSON.stringify(req)}).then((r) => JSON.stringify(r ?? null))`));
/** Sends without waiting, as the background will be stopped in the middle. */
const start = (req) => popup.eval(`void ${API}.sendMessage(${JSON.stringify(req)}).catch(() => {})`);
const open = async (itemId) => {
  const form = await ask({ type: 'openForm', itemId });
  assert.ok(form.ok, `form: ${form.reason}`);
  return (changes) => ({ type: 'save', form: form.form, rev: form.rev, base: form.draft ? form.draft.base : form.revision, changes });
};
const statusOf = async (form) => {
  const status = await ask({ type: 'saveStatus' });
  assert.ok(status.ok, `status: ${status.reason}`);
  return status.forms.find((f) => f.form === form) ?? null;
};
const settled = async (form) => {
  for (const end = Date.now() + 15_000; Date.now() < end; await sleep(200)) {
    const status = await statusOf(form);
    if (status?.result && status.result.kind !== 'unsure' && !status.saving) return status;
  }
  throw new Error(`No result for ${form === 'new' ? 'the new login' : 'the login'}`);
};
const within = (promise, what) => Promise.race([promise, sleep(15_000).then(() => { throw new Error(`Never reached: ${what}`); })]);

try {
  const account = { email: `stop-${crypto.randomUUID().slice(0, 8)}@example.test`, password: `Made-up-${crypto.randomUUID()}`, kdf: KDF.pbkdf2, v2: false };
  await registerRealAccount(app, VW_URL, account);
  const connected = await ask({ type: 'connect', serverUrl: proxy.url, email: account.email, masterPassword: account.password, stayDuration: 'browser' });
  assert.ok(connected.ok, `connect: ${connected.error}`);
  const made = await ask((await open(null))({ name: 'Made up', username: 'zero', password: 'made up' }));
  assert.equal(made.kind, 'saved');
  const { id } = made;
  // The first sync may still have been running.
  assert.ok((await ask({ type: 'sync' })).ok);
  const userName = async () => (await ask({ type: 'openForm', itemId: id })).values.username;
  const loginCount = async () => {
    const res = await ask({ type: 'sync' });
    assert.ok(res.ok, 'sync');
    return res.state.items.length;
  };
  const ok = (text) => console.log(`  [ok] ${browser}: ${text}`);

  let writes = proxy.writes;
  let held = proxy.holdNext('GET', /^\/api\/accounts\/profile/);
  await start((await open(id))({ username: 'one' }));
  await within(held, 'the profile request');
  await stopBackground();
  const left = await statusOf(id);
  assert.deepEqual([left.hasDraft, left.result, left.saving, proxy.writes], [true, null, false, writes]);
  assert.equal((await ask((await open(id))({ username: 'one' }))).kind, 'saved');
  assert.deepEqual([await userName(), proxy.writes], ['one', writes + 1]);
  ok('stopped before sending: nothing was sent, the typing is still there and can be saved');

  for (const [name, method, opts] of [
    ['during the request', 'PUT', { when: 'after' }],
    // The first GET loads the login, the one after the write is the look.
    ['during the look at the server', 'GET', { afterWrites: 1 }],
  ]) {
    writes = proxy.writes;
    held = proxy.holdNext(method, /^\/api\/ciphers\//, opts);
    await start((await open(id))({ username: name }));
    await within(held, name);
    await stopBackground();
    const status = await settled(id);
    assert.deepEqual([status.result.kind, status.hasDraft, proxy.writes], ['saved', false, writes + 1]);
    assert.equal(await userName(), name);
    ok(`stopped ${name}: the next start looks, says Saved, and sends nothing again`);
  }

  const count = await loginCount();
  writes = proxy.writes;
  held = proxy.holdNext('POST', /^\/api\/ciphers/, { when: 'after' });
  await start((await open(null))({ name: 'New one', password: 'made up' }));
  await within(held, 'the new login');
  await stopBackground();
  assert.equal((await settled('new')).result.kind, 'saved');
  assert.deepEqual([await loginCount(), proxy.writes], [count + 1, writes + 1]);
  ok('stopped while a new login was sent: it is there once');
  console.log(`All stops passed in ${browser}`);
} catch (err) {
  console.error(err);
  process.exitCode = 1;
} finally {
  await session.stop();
  await proxy.stop().catch(() => {});
  fs.rmSync(temp, { recursive: true, force: true });
}
process.exit();
