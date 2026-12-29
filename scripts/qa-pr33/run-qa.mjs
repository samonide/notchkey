// Independent QA runner for notchkey PR 33 (fill engine) against real Vaultwarden 1.38.0.
// --browser chrome|firefox --label chrome|firefox|firefox-140 --group vw|toolbar
// --proxy http://127.0.0.1:8090 --control http://127.0.0.1:8091 --fixture <path> --out <dir>
import * as esbuild from 'esbuild';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { CHROME_BIN, FIREFOX_BIN, sleep } from '../test-browsers.mjs';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const opt = (name, fallback = '') => {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? fallback : process.argv[i + 1];
};
const BROWSER = opt('browser', 'chrome');
const LABEL = opt('label', BROWSER);
const GROUP = opt('group', 'vw');
const PROXY_URL = opt('proxy', 'http://127.0.0.1:8090').replace(/\/+$/, '');
const CONTROL_URL = opt('control', 'http://127.0.0.1:8091').replace(/\/+$/, '');
const FIXTURE_PATH = path.resolve(opt('fixture'));
const OUT = path.resolve(opt('out', path.join(ROOT, 'out', 'qa-pr33')));
const SHOTS = path.join(OUT, `screenshots-${GROUP}-${LABEL}`);
fs.mkdirSync(SHOTS, { recursive: true });
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-qa33-'));

const fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
const { items, member, openOrg, closedOrg, httpsPort, httpPort, vwUrl } = fixture;

const helperPath = path.join(ROOT, 'out', 'qa-pr33-crypto-helper.mjs');
let cryptoHelper = null;
async function getCrypto() {
  if (cryptoHelper) return cryptoHelper;
  if (!fs.existsSync(helperPath)) {
    fs.mkdirSync(path.dirname(helperPath), { recursive: true });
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
      outfile: helperPath,
    });
  }
  cryptoHelper = await import(helperPath);
  return cryptoHelper;
}

const ALL_PASSWORDS = [
  member.password,
  ...Object.values(items).map((i) => i.password).filter(Boolean),
];
const redact = (text) => {
  let out = String(text ?? '');
  for (const s of ALL_PASSWORDS) if (s) out = out.replaceAll(s, '<REDACTED>');
  return out;
};
const findLeak = (text, label) => {
  const s = String(text ?? '');
  for (const pw of ALL_PASSWORDS) {
    if (pw && s.includes(pw)) return `secret leaked in ${label}`;
  }
  return null;
};

async function until(fn, what, ms = 12000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await sleep(40);
  }
  throw new Error(`timed out: ${what}`);
}

const setProxyMode = async (mode) => {
  const r = await fetch(`${CONTROL_URL}/mode`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(mode),
  });
  if (!r.ok) throw new Error(`proxy /mode failed: ${r.status}`);
  return r.json();
};

async function editCipherPasswordOnVw(item, newPassword) {
  const c = await getCrypto();
  const key = c.base64ToBytes(member.rawUserKeyB64);
  const encStr = (val) => c.encryptV1(new TextEncoder().encode(val), key);
  const uri = `https://app.qa.test:${httpsPort}/login`;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(uri)));
  const ct = await encStr(uri);
  const body = {
    type: 1,
    name: await encStr(item.name),
    notes: null,
    favorite: false,
    reprompt: item.reprompt ?? 0,
    login: {
      username: await encStr(item.username),
      password: await encStr(newPassword),
      totp: null,
      uris: [{ uri: ct, uriChecksum: await encStr(c.bytesToBase64(digest)), match: null }],
    },
  };
  const r = await fetch(`${vwUrl}/api/ciphers/${item.id}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${member.token}`,
      'Bitwarden-Client-Version': '2026.11.2',
      'Bitwarden-Client-Name': 'web',
    },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`PUT /api/ciphers failed: ${r.status} ${await r.text()}`);
}

// ---------- independent local test pages ----------
const pages = new Map();
const formHits = [];
const wrap = (html) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>QA Fill Page</title></head><body style="background:#fff;font-family:sans-serif;padding:24px">${html}</body></html>`;

function servePage(req, res) {
  const { pathname } = new URL(req.url, 'http://x');
  if (pathname === '/auth-post' || pathname === '/steal' || pathname === '/alt-submit') {
    formHits.push(`${req.headers.host}${pathname}`);
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(wrap('<p>SUBMITTED</p>'));
    return;
  }
  if (pathname === '/iframe-login') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(
      wrap('<form action="/auth-post" method="post"><input id="fu" name="u" autocomplete="username"><input id="fp" name="p" type="password"><button>Go</button></form>'),
    );
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(wrap(pages.get(pathname) ?? '<p>QA ok</p>'));
}

execFileSync(
  'openssl',
  [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
    '-subj', '/CN=qa.test',
    '-addext', 'subjectAltName=DNS:qa.test,DNS:*.qa.test,DNS:unrelated.test,DNS:app.qa.test.evil.test,DNS:evil.qa-other.test',
    '-keyout', path.join(TMP, 'k.pem'), '-out', path.join(TMP, 'c.pem'),
  ],
  { stdio: 'ignore' },
);
const secureServer = https.createServer(
  { key: fs.readFileSync(path.join(TMP, 'k.pem')), cert: fs.readFileSync(path.join(TMP, 'c.pem')) },
  servePage,
);
const plainServer = http.createServer(servePage);
await new Promise((r) => secureServer.listen(httpsPort, '127.0.0.1', r));
await new Promise((r) => plainServer.listen(httpPort, '127.0.0.1', r));

const APP_HTTPS = `https://app.qa.test:${httpsPort}`;
const APP_HTTP = `http://app.qa.test:${httpPort}`;
const PORTAL_HTTPS = `https://portal.qa.test:${httpsPort}`;
const BILLING_HTTPS = `https://billing.qa.test:${httpsPort}`;
const ROOT_HTTPS = `https://qa.test:${httpsPort}`;
const AUTH_HTTPS = `https://auth.qa.test:${httpsPort}`;
const EVIL_HTTPS = `https://evil.qa-other.test:${httpsPort}`;
const UNRELATED_HTTPS = `https://unrelated.test:${httpsPort}`;
const LOOKALIKE_HTTPS = `https://app.qa.test.evil.test:${httpsPort}`;
const HOSTS = [
  'qa.test', 'app.qa.test', 'portal.qa.test', 'billing.qa.test', 'www.qa.test',
  'auth.qa.test', 'evil.qa-other.test', 'unrelated.test', 'app.qa.test.evil.test',
];

const STANDARD_LOGIN = `<form id="lf" action="/auth-post" method="post">
  <label for="acct">Account</label>
  <input id="acct" name="account" autocomplete="username" style="width:220px;height:28px">
  <label for="secret">Secret</label>
  <input id="secret" name="secret" type="password" style="width:220px;height:28px">
  <button type="submit">Continue</button>
</form>`;

// ---------- orders server for test agent ----------
async function startOrders() {
  const queue = {};
  const waiters = {};
  const pending = new Map();
  let nextId = 1;
  const pump = (who) => {
    while (waiters[who] && queue[who]?.length) {
      const res = waiters[who];
      delete waiters[who];
      res.end(JSON.stringify(queue[who].shift()));
    }
  };
  const server = http.createServer(async (req, res) => {
    res.setHeader('access-control-allow-origin', '*');
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/next') {
      const who = url.searchParams.get('who');
      waiters[who] = res;
      setTimeout(() => res.writableEnded || res.end('{}'), 20000).unref();
      res.on('close', () => {
        if (waiters[who] === res) delete waiters[who];
      });
      return pump(who);
    }
    let body = '';
    for await (const chunk of req) body += chunk;
    pending.get(Number(url.searchParams.get('id')))?.(JSON.parse(body));
    res.end();
  });
  const port = await new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
  return {
    url: `http://127.0.0.1:${port}`,
    isUp: (who) => Boolean(waiters[who]),
    async ask(who, op, args, ms = 15000) {
      const id = nextId++;
      const answer = new Promise((r) => pending.set(id, r));
      (queue[who] ??= []).push({ id, op, args });
      pump(who);
      const out = await Promise.race([answer, sleep(ms).then(() => ({ error: `no answer from ${who} to ${op}` }))]);
      pending.delete(id);
      queue[who] = queue[who].filter((c) => c.id !== id);
      if ('error' in out) throw new Error(`${who} ${op}: ${out.error}`);
      return out.ok;
    },
    close: () => {
      server.closeAllConnections();
      server.close();
    },
  };
}

class Socket {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.n = 0;
    this.wait = new Map();
    this.events = [];
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id !== undefined) {
        const w = this.wait.get(m.id);
        this.wait.delete(m.id);
        if (w) m.error ? w[1](new Error(JSON.stringify(m.message ?? m.error))) : w[0](m.result);
      } else {
        this.events.push(m);
      }
    });
  }
  open() {
    return new Promise((r, j) => {
      this.ws.addEventListener('open', r);
      this.ws.addEventListener('error', j);
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.n;
    this.ws.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }));
    return new Promise((r, j) => this.wait.set(id, [r, j]));
  }
}

async function launch({ headed = false } = {}) {
  const orders = await startOrders();
  const dir = path.join(TMP, `run-${GROUP}-${LABEL}`);
  const ext = path.join(dir, 'ext');
  const profile = path.join(dir, 'profile');
  fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
  fs.cpSync(path.join(ROOT, 'dist', BROWSER), ext, { recursive: true });

  let agent = fs.readFileSync(path.join(ROOT, 'scripts/fill/agent.js'), 'utf8').replace('__SERVER__', orders.url);
  agent = agent.replace(
    '    heard: () => heard.splice(0),',
    '    dumpStorage: async () => ({ local: await api.storage.local.get(null), session: api.storage.session ? await api.storage.session.get(null).catch(() => ({})) : {} }),\n    heard: () => heard.splice(0),',
  );
  fs.writeFileSync(path.join(ext, 'agent.js'), agent);
  fs.appendFileSync(path.join(ext, 'background.js'), `\n;${agent}`);
  const popupHtml = path.join(ext, 'popup.html');
  fs.writeFileSync(popupHtml, fs.readFileSync(popupHtml, 'utf8').replace('</body>', '<script type="module" src="agent.js"></script></body>'));

  const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json'), 'utf8'));
  // Headed toolbar run gets NO host permission for *.test: access MUST come from clicking the toolbar icon (activeTab)
  manifest.host_permissions = ['http://127.0.0.1/*', ...(headed ? [] : ['*://*.test/*'])];
  if (headed) {
    if (BROWSER === 'firefox') manifest.action.default_area = 'navbar';
    execFileSync('convert', ['-size', '32x32', 'xc:#ff00ff', path.join(ext, 'pink.png')]);
    manifest.action.default_icon = { 16: 'pink.png', 32: 'pink.png' };
  }
  fs.writeFileSync(path.join(ext, 'manifest.json'), JSON.stringify(manifest));

  let args;
  if (BROWSER === 'chrome') {
    args = [
      ...(headed ? [] : ['--headless=new']), '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
      '--no-first-run', '--no-default-browser-check', '--password-store=basic', '--remote-debugging-port=0',
      '--enable-unsafe-extension-debugging', '--ignore-certificate-errors',
      '--host-resolver-rules=MAP *.test 127.0.0.1',
      '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable',
      `--user-data-dir=${profile}`, '--window-size=1100,800', '--window-position=0,0', 'about:blank',
    ];
  } else {
    fs.writeFileSync(
      path.join(profile, 'user.js'),
      Object.entries({
        'remote.prefs.recommended': false,
        'xpinstall.signatures.required': false,
        'network.dns.localDomains': HOSTS.join(','),
        'dom.security.https_first': false,
        'dom.security.https_only_mode': false,
        'signon.rememberSignons': false,
        'browser.aboutwelcome.enabled': false,
        'browser.shell.checkDefaultBrowser': false,
        'termsofuse.bypassNotification': true,
        'datareporting.policy.dataSubmissionEnabled': false,
        'browser.startup.homepage_override.mstone': 'ignore',
        'trailhead.firstrun.didSeeAboutWelcome': true,
        'extensions.background.idle.timeout': 600000,
      }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'),
    );
    args = [...(headed ? [] : ['--headless']), '--no-remote', '--profile', profile, '--width', '1100', '--height', '800', '--remote-debugging-port=0', 'about:blank'];
  }

  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
  });
  let err = '';
  let ws = '';
  proc.stderr.on('data', (d) => {
    err += d;
    ws ||= err.match(/listening on (ws:\/\/\S+)/)?.[1] ?? '';
  });
  await until(() => ws, 'browser start', 45000).catch(() => {
    throw new Error(`browser did not start: ${err.slice(-400)}`);
  });

  const sock = new Socket(BROWSER === 'chrome' ? ws : `${ws}/session`);
  await sock.open();
  const consoleLogs = [];
  if (BROWSER === 'chrome') {
    await sock.send('Extensions.loadUnpacked', { path: ext });
  } else {
    await sock.send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
    await sock.send('session.subscribe', { events: ['log.entryAdded'] });
    await sock.send('webExtension.install', { extensionData: { type: 'path', path: ext } });
  }
  await until(() => orders.isUp('bg'), 'background agent');

  const { ask } = orders;
  const call = (path, ...a) => ask('tab', 'call', { path, args: a });
  const base = await ask('bg', 'call', { path: 'runtime.getURL', args: ['popup.html'] });
  const own = await ask('bg', 'call', { path: 'tabs.create', args: [{ url: `${base}#tab`, active: false }] });
  await until(() => orders.isUp('tab'), 'popup tab');

  let popupSessionId = null;
  if (BROWSER === 'chrome') {
    const { targetInfos } = await sock.send('Target.getTargets');
    const tabTarget = targetInfos.find((t) => t.url === `${base}#tab`);
    if (tabTarget) {
      const attached = await sock.send('Target.attachToTarget', { targetId: tabTarget.targetId, flatten: true });
      popupSessionId = attached.sessionId;
      await sock.send('Runtime.enable', {}, popupSessionId);
    }
  }

  const say = (message) => call('runtime.sendMessage', message);

  // Corrupt closedOrg key before initial sync
  await setProxyMode({ corruptOrgId: closedOrg.id });

  const signedIn = await say({
    type: 'connect',
    serverUrl: PROXY_URL,
    email: member.email,
    masterPassword: member.password,
    stayDuration: '4h',
  });
  if (!signedIn.ok) throw new Error(`sign-in failed: ${redact(signedIn.error)}`);
  const synced = await say({ type: 'sync' });
  if (!synced.ok) throw new Error(`sync failed: ${redact(synced.error)}`);

  return {
    ...orders,
    call,
    say,
    sock,
    ownTab: own.id,
    collectConsole() {
      const out = [];
      for (const ev of sock.events) {
        if (ev.method === 'Runtime.consoleAPICalled') {
          out.push((ev.params?.args ?? []).map((a) => a.value ?? a.description ?? '').join(' '));
        } else if (ev.method === 'Runtime.exceptionThrown') {
          out.push(ev.params?.exceptionDetails?.text ?? '');
        } else if (ev.method === 'log.entryAdded') {
          out.push(ev.params?.text ?? '');
        }
      }
      return out;
    },
    async screenshot(name) {
      const file = path.join(SHOTS, `${name.replace(/[^a-zA-Z0-9_-]+/g, '-')}.png`);
      try {
        if (headed) {
          execFileSync('import', ['-window', 'root', file]);
          return file;
        }
        if (BROWSER === 'chrome' && popupSessionId) {
          const { data } = await sock.send('Page.captureScreenshot', { format: 'png' }, popupSessionId);
          fs.writeFileSync(file, Buffer.from(data, 'base64'));
          return file;
        }
        const { contexts } = await sock.send('browsingContext.getTree', {});
        const ctx = contexts[contexts.length - 1]?.context;
        if (ctx) {
          const { data } = await sock.send('browsingContext.captureScreenshot', { context: ctx });
          fs.writeFileSync(file, Buffer.from(data, 'base64'));
          return file;
        }
      } catch {}
      return null;
    },
    async goto(url) {
      const tab = await call('tabs.create', { url, active: true });
      const html = !headed && /^https?:/.test(url);
      const want = html ? new URL(url).href : url;
      await until(async () => {
        const now = await call('tabs.get', tab.id);
        if (now.status !== 'complete' || (now.url === 'about:blank' && url !== 'about:blank')) return false;
        if (!html) return true;
        if (!now.url || new URL(now.url).href !== want) return false;
        const doc = await ask('tab', 'ready', { tabId: tab.id }).catch(() => null);
        return doc?.[0] === want && doc?.[1] === 'complete';
      }, `load ${url}`);
      return tab.id;
    },
    async stop() {
      proc.kill('SIGKILL');
      orders.close();
      await sleep(200);
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    },
  };
}

// ---------- test recording ----------
const results = [];
const allHeard = [];
const allErrors = [];
async function check(point, id, fn, b) {
  formHits.length = 0;
  try {
    const detail = await fn();
    results.push({ point, id, status: 'PASS', detail: redact(detail ?? '') });
    console.log(`  [PASS] (${point}) ${id}${detail ? ` — ${redact(detail)}` : ''}`);
  } catch (e) {
    const shot = b ? await b.screenshot(`FAIL-${point}-${id}`) : null;
    const msg = redact(e?.message ?? e);
    allErrors.push(msg);
    results.push({ point, id, status: 'FAIL', error: msg, screenshot: shot ? path.basename(shot) : null });
    console.log(`  [FAIL] (${point}) ${id} — ${msg}${shot ? ` [${path.basename(shot)}]` : ''}`);
  }
}

const eq = (got, want, what) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    throw new Error(`${what}: got ${redact(JSON.stringify(got))}, want ${redact(JSON.stringify(want))}`);
  }
};
const assertTrue = (cond, msg) => {
  if (!cond) throw new Error(msg);
};

// ---------- GROUP: vw (checks 1-8 against real Vaultwarden 1.38.0) ----------
async function runVwSuite() {
  const b = await launch({ headed: false });
  try {
    const openSession = async () => {
      await b.ask('tab', 'connect');
      return b.ask('tab', 'send', { req: { type: 'open' } });
    };
    const send = async (req) => {
      const r = await b.ask('tab', 'send', { req });
      allHeard.push(JSON.stringify(r));
      return r;
    };
    const press = (itemId, extra = {}) => send({ type: 'press', itemId, repeat: false, ...extra });
    const fieldsOf = (tabId) => b.ask('tab', 'fields', { tabId, allFrames: true });
    const inPage = (tabId, js) => b.ask('tab', 'page', { tabId, js });
    const loadPage = async (url, pathname, html) => {
      pages.set(pathname, html);
      return b.goto(`${url}${pathname}`);
    };
    const anySecretWritten = async (tabId) => {
      const fields = await fieldsOf(tabId);
      for (const [, v] of fields) {
        if (ALL_PASSWORDS.some((pw) => pw && v.includes(pw))) return true;
        if (Object.values(items).some((it) => it.username && v.includes(it.username))) return true;
      }
      return false;
    };

    // --- Point 1: Normal, two-step, JS-rendered ---
    await check('1', 'normal login fills exact values, no submit, cursor in password', async () => {
      const tabId = await loadPage(APP_HTTPS, '/p1-normal', STANDARD_LOGIN);
      try {
        const op = await openSession();
        eq(op.kind, 'ready', 'open');
        const res = await press(items.personal.id);
        eq(res, { kind: 'done', done: 'filled' }, 'press');
        eq(await fieldsOf(tabId), [['acct', items.personal.username], ['secret', items.personal.password]], 'fields');
        eq(formHits, [], 'form submits');
        eq(await inPage(tabId, 'document.activeElement?.id'), 'secret', 'focused element');
        return 'filled + cursor on #secret';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    await check('1', 'two-step login step 1 (username only) and step 2 (password only)', async () => {
      const t1 = await loadPage(APP_HTTPS, '/p1-step1',
        '<form action="/auth-post" method="post"><input id="u1" name="user" autocomplete="username"><button type="submit">Next</button></form>');
      const t2 = await loadPage(APP_HTTPS, '/p1-step2',
        '<form action="/auth-post" method="post"><input id="p2" name="pw" type="password" autocomplete="current-password"><button type="submit">Sign in</button></form>');
      try {
        await b.call('tabs.update', t1, { active: true });
        await sleep(100);
        eq((await openSession()).kind, 'ready', 'open step1');
        eq(await press(items.personal.id), { kind: 'done', done: 'userStep' }, 'step1');
        eq(await fieldsOf(t1), [['u1', items.personal.username]], 'step1 fields');
        eq(await inPage(t1, 'document.activeElement?.id'), 'u1', 'step1 cursor');
        eq(formHits, [], 'step1 submits');

        await b.call('tabs.update', t2, { active: true });
        await sleep(100);
        eq((await openSession()).kind, 'ready', 'open step2');
        eq(await press(items.personal.id), { kind: 'done', done: 'passStep' }, 'step2');
        eq(await fieldsOf(t2), [['p2', items.personal.password]], 'step2 fields');
        eq(await inPage(t2, 'document.activeElement?.id'), 'p2', 'step2 cursor');
        eq(formHits, [], 'step2 submits');
        return 'userStep + passStep ok';
      } finally {
        await b.call('tabs.remove', t1);
        await b.call('tabs.remove', t2);
      }
    }, b);

    await check('1', 'JS-rendered login form with controlled events', async () => {
      const html = `<div id="mount"></div><script>
        window.__events = [];
        setTimeout(() => {
          mount.innerHTML = '<form id="jsform" action="/auth-post" method="post"><input id="ju" autocomplete="username"><input id="jp" type="password"><button>Enter</button></form>';
          for (const el of [ju, jp]) {
            el.addEventListener('input', (e) => window.__events.push(el.id + ':input:' + e.bubbles));
            el.addEventListener('change', (e) => window.__events.push(el.id + ':change:' + e.bubbles));
          }
        }, 80);
      </script>`;
      const tabId = await loadPage(APP_HTTPS, '/p1-js', html);
      try {
        await until(() => inPage(tabId, 'Boolean(document.getElementById("jp"))'), 'js form mounted');
        eq((await openSession()).kind, 'ready', 'open');
        eq(await press(items.personal.id), { kind: 'done', done: 'filled' }, 'press');
        eq(await fieldsOf(tabId), [['ju', items.personal.username], ['jp', items.personal.password]], 'fields');
        eq(await inPage(tabId, 'document.activeElement?.id'), 'jp', 'cursor');
        eq(await inPage(tabId, 'window.__events'), ['ju:input:true', 'ju:change:true', 'jp:input:true', 'jp:change:true'], 'events');
        eq(formHits, [], 'submits');
        return 'dynamic form filled with bubbling events';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    // --- Point 2: Personal, open org, hidden-password org, closed org ---
    await check('2', 'open org shared login fills exact values', async () => {
      const tabId = await loadPage(APP_HTTPS, '/p2-open', STANDARD_LOGIN);
      try {
        await openSession();
        eq(await press(items.sharedOpen.id), { kind: 'done', done: 'filled' }, 'press');
        eq(await fieldsOf(tabId), [['acct', items.sharedOpen.username], ['secret', items.sharedOpen.password]], 'fields');
        return 'open shared filled';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    await check('2', 'hidden-password shared login fills page, popup never gets password', async () => {
      const tabId = await loadPage(APP_HTTPS, '/p2-hidden', STANDARD_LOGIN);
      try {
        await openSession();
        await b.ask('tab', 'heard');
        eq(await press(items.sharedHidden.id), { kind: 'done', done: 'filled' }, 'press');
        eq(await fieldsOf(tabId), [['acct', items.sharedHidden.username], ['secret', items.sharedHidden.password]], 'fields');
        const heard = JSON.stringify(await b.ask('tab', 'heard'));
        assertTrue(!heard.includes(items.sharedHidden.password), 'popup heard hidden password!');
        assertTrue(!heard.includes(items.sharedHidden.username), 'popup heard username!');
        return 'filled without exposing password to popup';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    await check('2', 'closed/unreadable org writes nothing and returns error', async () => {
      const tabId = await loadPage(APP_HTTPS, '/p2-closed', STANDARD_LOGIN);
      try {
        await openSession();
        const res = await press(items.sharedClosed.id);
        assertTrue(res.kind !== 'done', `expected refusal/error, got ${JSON.stringify(res)}`);
        eq(await anySecretWritten(tabId), false, 'anything written');
        return `refused with ${res.kind}:${res.reason ?? res.stop}`;
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    // --- Point 3 (delta): hidden/see-through password gets username only; hidden signup gets stop:signup; off-screen gets stop:noform ---
    const userOnlyHidden = [
      ['hidden display:none', '/p3-hidden-css', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password" style="display:none"><button>Go</button></form>'],
      ['visibility:hidden password', '/p3-vis-hidden', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password" style="visibility:hidden"><button>Go</button></form>'],
      ['low opacity field', '/p3-opacity', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password" style="opacity:0.2"><button>Go</button></form>'],
    ];
    for (const [label, p, html] of userOnlyHidden) {
      await check('3', label, async () => {
        const tabId = await loadPage(APP_HTTPS, p, html);
        try {
          await openSession();
          const res = await press(items.personal.id);
          eq(res, { kind: 'done', done: 'userStep' }, 'press');
          eq(await fieldsOf(tabId), [['u', items.personal.username], ['p', '']], 'fields (username only, password empty)');
          eq(formHits, [], 'form submits');
          return 'done:userStep (username only, password empty)';
        } finally { await b.call('tabs.remove', tabId); }
      }, b);
    }

    // --- Point 3 (delta): full two-step login where step 1 hides password and step 2 shows it ---
    await check('3-twostep', 'two-step hidden password in step 1 shown in step 2 fills exact values', async () => {
      const html = `<form id="f" action="/auth-post" method="post">
        <input id="u" name="user" autocomplete="username" style="width:220px;height:28px">
        <input id="p" name="pw" type="password" style="display:none;width:220px;height:28px">
        <button type="button" id="next">Next</button>
      </form>`;
      const tabId = await loadPage(APP_HTTPS, '/p3-twostep-reveal', html);
      try {
        await openSession();
        eq(await press(items.personal.id), { kind: 'done', done: 'userStep' }, 'step 1');
        eq(await fieldsOf(tabId), [['u', items.personal.username], ['p', '']], 'step 1 fields');
        eq(formHits, [], 'step 1 submits');

        // Step 2: reveal password input (keep username input visible, matching real two-step forms)
        await inPage(tabId, 'document.getElementById("p").style.display = "block";');
        await sleep(80);
        await openSession();
        const r2 = await press(items.personal.id);
        assertTrue(r2.kind === 'done', `step 2 expected done, got ${JSON.stringify(r2)}`);
        eq(await fieldsOf(tabId), [['u', items.personal.username], ['p', items.personal.password]], 'step 2 fields');
        eq(formHits, [], 'step 2 submits');
        return `step 1 userStep -> step 2 ${r2.done} (exact values, no submit)`;
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    // --- Point 3: Nothing written on bad/refused forms ---
    const refusals = [
      ['sign-up two passwords', APP_HTTPS, '/p3-signup2', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p1" type="password"><input id="p2" type="password"><button>Join</button></form>', 'signup'],
      ['sign-up new-password', APP_HTTPS, '/p3-signup-new', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p1" type="password" autocomplete="new-password"><button>Create</button></form>', 'signup'],
      ['hidden autocomplete=new-password', APP_HTTPS, '/p3-hidden-newpw', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p1" type="password" autocomplete="new-password" style="display:none"><button>Create</button></form>', 'signup'],
      ['two hidden password fields', APP_HTTPS, '/p3-hidden-2pw', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p1" type="password" style="display:none"><input id="p2" type="password" style="display:none"><button>Join</button></form>', 'signup'],
      ['password parked off-screen', APP_HTTPS, '/p3-offscreen-pw', '<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password" style="position:absolute;left:-9999px;top:-9999px"><button>Go</button></form>', 'noform'],
      ['change-password form', APP_HTTPS, '/p3-change', '<form action="/auth-post" method="post"><input id="old" type="password" autocomplete="current-password"><input id="nw" type="password" autocomplete="new-password"><input id="cf" type="password"><button>Update</button></form>', 'signup'],
      ['covered field', APP_HTTPS, '/p3-covered', '<form action="/auth-post" method="post" style="position:relative"><input id="u" autocomplete="username"><div style="position:relative"><input id="p" type="password" style="width:200px;height:30px"><div style="position:absolute;inset:0;background:rgba(255,255,255,0.95)"></div></div><button>Go</button></form>', 'noform'],
      ['action to another site', APP_HTTPS, '/p3-cross-action', `<form action="${EVIL_HTTPS}/steal" method="post"><input id="u" autocomplete="username"><input id="p" type="password"><button>Go</button></form>`, 'refused'],
      ['formaction to another site', APP_HTTPS, '/p3-formaction', `<form action="/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password"><button formaction="${EVIL_HTTPS}/steal">Go</button></form>`, 'refused'],
      ['https sending to http', APP_HTTPS, '/p3-tohttp', `<form action="${APP_HTTP}/auth-post" method="post"><input id="u" autocomplete="username"><input id="p" type="password"><button>Go</button></form>`, 'tohttp'],
      ['two login forms none selected', APP_HTTPS, '/p3-several', '<form id="f1" action="/auth-post" method="post"><input id="u1" autocomplete="username"><input id="p1" type="password"></form><form id="f2" action="/auth-post" method="post"><input id="u2" autocomplete="username"><input id="p2" type="password"></form>', 'several'],
      ['same-origin iframe login', APP_HTTPS, '/p3-iframe', '<iframe src="/iframe-login" width="400" height="220"></iframe>', 'sealed'],
      ['cross-origin iframe login', APP_HTTPS, '/p3-xiframe', `<iframe src="${EVIL_HTTPS}/iframe-login" width="400" height="220"></iframe>`, 'sealed'],
    ];
    for (const [label, origin, p, html, wantStop] of refusals) {
      await check('3', label, async () => {
        const tabId = await loadPage(origin, p, html);
        try {
          await openSession();
          const res = await press(items.personal.id);
          const written = await fieldsOf(tabId);
          if (res.kind !== 'stop') {
            throw new Error(`kind: got ${JSON.stringify(res)}, want stop:${wantStop}; fields=${redact(JSON.stringify(written))}`);
          }
          eq(res.stop, wantStop, 'stop');
          eq(await anySecretWritten(tabId), false, 'anything written');
          eq(formHits, [], 'form submits');
          return `stop:${res.stop}`;
        } finally { await b.call('tabs.remove', tabId); }
      }, b);
    }

    for (const [label, origin] of [['unrelated site', UNRELATED_HTTPS], ['look-alike site', LOOKALIKE_HTTPS]]) {
      await check('3', label, async () => {
        const tabId = await loadPage(origin, '/p3-nomatch', STANDARD_LOGIN);
        try {
          const op = await openSession();
          eq(op.kind, 'nologin', 'open');
          const res = await press(items.personal.id);
          eq(res.kind, 'stop', 'kind');
          eq(await anySecretWritten(tabId), false, 'anything written');
          return `open:${op.kind}, press:${res.stop}`;
        } finally { await b.call('tabs.remove', tabId); }
      }, b);
    }

    // --- Point 4: http and neighbour warnings ---
    await check('4', 'http page warns first, ignores repeat/fast, fills on second press', async () => {
      const tabId = await loadPage(APP_HTTP, '/p4-http', STANDARD_LOGIN);
      try {
        await openSession();
        const first = await press(items.personalHttp.id);
        eq(first, { kind: 'warn', warn: [{ k: 'http' }], again: false, ask: false }, 'first press');
        eq(await anySecretWritten(tabId), false, 'after first');
        eq((await send({ type: 'press', itemId: items.personalHttp.id, repeat: true })).kind, 'ignored', 'held Enter');
        eq((await press(items.personalHttp.id)).kind, 'ignored', 'fast second');
        await sleep(650);
        eq(await press(items.personalHttp.id), { kind: 'done', done: 'filled' }, 'second press');
        eq(await fieldsOf(tabId), [['acct', items.personalHttp.username], ['secret', items.personalHttp.password]], 'fields');
        return 'warned http, ignored repeat/fast, filled on 2nd';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    await check('4', 'neighbour address warns saved origin first, fills on second press', async () => {
      const tabId = await loadPage(BILLING_HTTPS, '/p4-neighbour', STANDARD_LOGIN);
      try {
        await openSession();
        const first = await press(items.personalNeighbour.id);
        eq(first, { kind: 'warn', warn: [{ k: 'saved', to: PORTAL_HTTPS }], again: false, ask: false }, 'first');
        eq(await anySecretWritten(tabId), false, 'after first');
        await sleep(650);
        eq(await press(items.personalNeighbour.id), { kind: 'done', done: 'filled' }, 'second');
        eq(await fieldsOf(tabId), [['acct', items.personalNeighbour.username], ['secret', items.personalNeighbour.password]], 'fields');
        return 'warned saved origin, filled on 2nd';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    await check('4', 'www. sibling fills without warning; same-site different-origin dest warns', async () => {
      const tWww = await loadPage(ROOT_HTTPS, '/p4-www', STANDARD_LOGIN);
      const tDest = await loadPage(APP_HTTPS, '/p4-dest',
        `<form action="${AUTH_HTTPS}/alt-submit" method="post"><input id="acct" autocomplete="username"><input id="secret" type="password"><button>Go</button></form>`);
      try {
        await b.call('tabs.update', tWww, { active: true });
        await sleep(100);
        await openSession();
        eq(await press(items.personalWww.id), { kind: 'done', done: 'filled' }, 'www fill no warn');

        await b.call('tabs.update', tDest, { active: true });
        await sleep(100);
        await openSession();
        const w = await press(items.personal.id);
        eq(w, { kind: 'warn', warn: [{ k: 'dest', to: AUTH_HTTPS }], again: false, ask: false }, 'dest warn');
        eq(await anySecretWritten(tDest), false, 'after dest warn');
        await sleep(650);
        eq(await press(items.personal.id), { kind: 'done', done: 'filled' }, 'dest 2nd');
        return 'www quiet + dest warned';
      } finally {
        await b.call('tabs.remove', tWww);
        await b.call('tabs.remove', tDest);
      }
    }, b);

    // --- Point 5: Master password reprompt ---
    await check('5', 'reprompt: wrong, right, asked again next time, Show & Copy still ask', async () => {
      const tabId = await loadPage(APP_HTTPS, '/p5-reprompt', STANDARD_LOGIN);
      try {
        await openSession();
        eq(await press(items.personalReprompt.id), { kind: 'ask' }, 'initial ask');
        eq(await anySecretWritten(tabId), false, 'after ask');

        const wrong = await press(items.personalReprompt.id, { masterPassword: 'Totally-Wrong-Password!' });
        eq(wrong.kind, 'password', 'wrong kind');
        eq(wrong.reason, 'wrong_password', 'wrong reason');
        eq(await anySecretWritten(tabId), false, 'after wrong');

        await sleep(2500);
        eq(await press(items.personalReprompt.id, { masterPassword: member.password }), { kind: 'done', done: 'filled' }, 'right pw');
        eq(await fieldsOf(tabId), [['acct', items.personalReprompt.username], ['secret', items.personalReprompt.password]], 'fields');

        // Clear fields and try again -> must ask again
        await inPage(tabId, 'acct.value = ""; secret.value = "";');
        eq(await press(items.personalReprompt.id), { kind: 'ask' }, 'asks again');
        eq(await anySecretWritten(tabId), false, 'after 2nd ask');

        // Show (revealItemSecret) and Copy (copyItemValue) must still ask for master password
        const rev = await b.say({ type: 'revealItemSecret', itemId: items.personalReprompt.id, target: { kind: 'password' } });
        eq(rev.ok, false, 'reveal ok');
        eq(rev.reason, 'reprompt_required', 'reveal reason');
        const cpy = await b.say({ type: 'copyItemValue', itemId: items.personalReprompt.id, target: { kind: 'password' } });
        eq(cpy.ok, false, 'copy ok');
        eq(cpy.reason, 'reprompt_required', 'copy reason');
        return 'one-shot reprompt enforced; Show & Copy still ask';
      } finally { await b.call('tabs.remove', tabId); }
    }, b);

    // --- Point 6: Races between look and fill ---
    const races = [
      ['lock between look and fill', 'tab', 'locked', async () => { await b.say({ type: 'lock' }); }, async () => {
        await b.say({ type: 'unlock', masterPassword: member.password, stayDuration: '4h' });
      }, items.personal],
      ['sync changes login between look and fill', 'tab', 'stale', async () => {
        await editCipherPasswordOnVw(items.personalSyncEdit, `SyncNew-${crypto.randomBytes(6).toString('base64url')}!`);
        await b.say({ type: 'sync' });
      }, null, items.personalSyncEdit],
      ['tab switch between look and fill', 'tab', 'changed', async () => {
        await b.call('tabs.update', b.ownTab, { active: true });
      }, null, items.personal],
      ['page reload between look and fill', 'fill', 'changed', async (tabId) => {
        await inPage(tabId, 'void setTimeout(() => location.reload(), 0)');
        await sleep(150);
        await until(async () => (await b.call('tabs.get', tabId)).status === 'complete', 'reload complete');
      }, null, items.personal],
      ['popup close between look and fill', 'tab', null, async () => {
        await b.ask('tab', 'disconnect');
      }, null, items.personal],
    ];
    for (const [label, holdAt, wantStop, interrupt, restore, item] of races) {
      await check('6', label, async () => {
        const tabId = await loadPage(APP_HTTPS, `/p6-${label.replace(/\W+/g, '-')}`, STANDARD_LOGIN);
        try {
          await openSession();
          await b.ask('bg', 'hold', { at: holdAt });
          const pending = press(item.id);
          pending.catch(() => {});
          await b.ask('bg', 'reached');
          await interrupt(tabId);
          await sleep(80);
          await b.ask('bg', 'release');
          if (wantStop) {
            const res = await pending;
            eq(res.kind, 'stop', 'kind');
            eq(res.stop, wantStop, 'stop');
          } else {
            await sleep(300);
          }
          eq(await anySecretWritten(tabId), false, 'anything written');
          return wantStop ? `stop:${wantStop}, nothing written` : 'dropped, nothing written';
        } finally {
          await b.ask('bg', 'unhold').catch(() => {});
          if (restore) await restore();
          await b.call('tabs.remove', tabId).catch(() => {});
        }
      }, b);
    }

    // --- Point 8: Regression (copy, search, shared logins, lock) ---
    await check('8', 'regression: copy, search, shared orgs, hidden refusal, lock', async () => {
      const pCopy = await b.say({ type: 'copyItemValue', itemId: items.personal.id, target: { kind: 'password' } });
      eq(pCopy.ok, true, 'personal copy');
      const sCopy = await b.say({ type: 'copyItemValue', itemId: items.sharedOpen.id, target: { kind: 'password' } });
      eq(sCopy.ok, true, 'shared copy');
      const hCopy = await b.say({ type: 'copyItemValue', itemId: items.sharedHidden.id, target: { kind: 'password' } });
      eq(hCopy.ok, false, 'hidden copy refused');
      const search = await b.say({ type: 'queryCore', query: 'QA App', pageUrl: `${APP_HTTPS}/login` });
      assertTrue(search.coreAvailable, 'core available');
      const ids = (search.matches ?? []).map((m) => m.id);
      assertTrue(ids.includes(items.personal.id), 'search includes personal');
      assertTrue(ids.includes(items.sharedOpen.id), 'search includes open org');
      assertTrue(!ids.includes(items.sharedClosed.id), 'search excludes closed org');
      const st = await b.say({ type: 'getState' });
      const orgs = st.state?.organizations ?? [];
      assertTrue(orgs.some((o) => o.name === openOrg.name && o.status === 'open') || orgs.some((o) => o.name === openOrg.name), 'open org readable');
      assertTrue(!ids.includes(items.sharedClosed.id), 'closed org excluded');
      await b.say({ type: 'lock' });
      const afterLock = await b.say({ type: 'copyItemValue', itemId: items.personal.id, target: { kind: 'password' } });
      eq(afterLock.ok, false, 'copy blocked after lock');
      eq(afterLock.reason, 'locked', 'locked reason');
      await b.say({ type: 'unlock', masterPassword: member.password, stayDuration: '4h' });
      return 'copy, search, orgs, lock ok';
    }, b);

    // --- Point 7: No password in popup messages, console, storage, or errors ---
    await check('7', 'no password in popup messages, console, storage, or errors', async () => {
      const storageDump = await b.ask('tab', 'dumpStorage');
      const storageLocal = storageDump?.local ?? {};
      const storageSession = storageDump?.session ?? {};
      const consoleLines = b.collectConsole();
      const checks = [
        ['popup messages', allHeard.join('\n')],
        ['console', consoleLines.join('\n')],
        ['storage.local', JSON.stringify(storageLocal)],
        ['storage.session', JSON.stringify(storageSession)],
        ['errors', allErrors.join('\n')],
      ];
      for (const [where, content] of checks) {
        const leak = findLeak(content, where);
        assertTrue(!leak, leak);
      }
      return `checked messages(${allHeard.length}), console(${consoleLines.length}), storage, errors`;
    }, b);
  } finally {
    await b.stop();
  }
}

// ---------- GROUP: toolbar (real toolbar popup opened by real mouse click, activeTab only) ----------
const x = (...a) => execFileSync('xdotool', a.map(String)).toString().trim();
function findPinkIcon() {
  const [W, H] = [1280, 200];
  const px = execFileSync('import', ['-window', 'root', '-crop', `${W}x${H}+0+0`, '-depth', '8', 'rgb:-'], { maxBuffer: 1e8 });
  let [n, sx, sy] = [0, 0, 0];
  for (let i = 0; i < px.length; i += 3) {
    if (px[i] > 240 && px[i + 1] < 15 && px[i + 2] > 240) {
      n++;
      sx += (i / 3) % W;
      sy += Math.floor(i / 3 / W);
    }
  }
  return n > 40 ? [Math.round(sx / n), Math.round(sy / n)] : null;
}

async function runToolbarSuite() {
  const b = await launch({ headed: true });
  const { ask } = b;
  const inPage = (tabId, js) => ask('bg', 'page', { tabId, js });
  const valuesOf = async (tabId) => JSON.parse(await inPage(tabId, 'JSON.stringify([...document.querySelectorAll("input")].map((i) => [i.id, i.value]))'));
  try {
    if (BROWSER === 'chrome') {
      const { targetInfos } = await b.sock.send('Target.getTargets');
      const id = targetInfos.find((t) => t.url.startsWith('chrome-extension://')).url.split('/')[2];
      const { targetId } = await b.sock.send('Target.createTarget', { url: `chrome://extensions/?id=${id}` });
      const { sessionId } = await b.sock.send('Target.attachToTarget', { targetId, flatten: true });
      await sleep(800);
      await b.sock.send('Runtime.evaluate', { awaitPromise: true, expression: `chrome.developerPrivate.updateExtensionConfiguration({ extensionId: '${id}', pinnedToToolbar: true })` }, sessionId);
      await b.sock.send('Target.closeTarget', { targetId });
    }
    const openPopup = async () => {
      for (let tries = 0; tries < 3; tries++) {
        x('mousemove', 500, 650);
        const icon = await until(async () => {
          const one = findPinkIcon();
          await sleep(120);
          return one && String(one) === String(findPinkIcon()) && one;
        }, 'toolbar icon');
        x('mousemove', ...icon, 'click', 1);
        await until(() => b.isUp('popup'), 'popup open', 3000).catch(() => {});
        await sleep(350);
        if (b.isUp('popup') && (await ask('popup', 'self', {}, 1500).catch(() => null))) return;
      }
      throw new Error('popup did not open after 3 clicks');
    };
    const closePopup = async () => {
      if (b.isUp('popup')) await ask('popup', 'close', {}, 2000).catch(() => {});
      await until(() => !b.isUp('popup'), 'popup close');
      await sleep(250);
    };
    const send = async (req) => {
      const r = await ask('popup', 'send', { req });
      allHeard.push(JSON.stringify(r));
      return r;
    };
    const press = (itemId, extra = {}) => send({ type: 'press', itemId, repeat: false, ...extra });
    const start = async (origin, pathname, html) => {
      pages.set(pathname, html);
      formHits.length = 0;
      const tabId = await b.goto(`${origin}${pathname}`);
      await sleep(300);
      return tabId;
    };

    await check('1', 'toolbar popup: normal login, cursor in password, no submit', async () => {
      const tabId = await start(APP_HTTPS, '/tb-normal', STANDARD_LOGIN);
      try {
        await openPopup();
        await ask('popup', 'connect');
        eq((await send({ type: 'open' })).kind, 'ready', 'open');
        eq(await press(items.personal.id), { kind: 'done', done: 'filled' }, 'press');
        await closePopup();
        eq(await valuesOf(tabId), [['acct', items.personal.username], ['secret', items.personal.password]], 'values');
        eq(await inPage(tabId, 'document.activeElement?.id'), 'secret', 'cursor after close');
        eq(formHits, [], 'submits');
        return 'filled via real toolbar popup, cursor on #secret';
      } finally { await closePopup(); await b.call('tabs.remove', tabId); }
    }, b);

    await check('2', 'toolbar popup: hidden-password shared login fills, popup never gets password', async () => {
      const tabId = await start(APP_HTTPS, '/tb-hidden', STANDARD_LOGIN);
      try {
        await openPopup();
        await ask('popup', 'connect');
        await ask('popup', 'heard');
        eq((await send({ type: 'open' })).kind, 'ready', 'open');
        eq(await press(items.sharedHidden.id), { kind: 'done', done: 'filled' }, 'press');
        const heard = JSON.stringify(await ask('popup', 'heard'));
        assertTrue(!heard.includes(items.sharedHidden.password), 'popup heard hidden password!');
        await closePopup();
        eq(await valuesOf(tabId), [['acct', items.sharedHidden.username], ['secret', items.sharedHidden.password]], 'values');
        return 'hidden shared filled via real toolbar popup without leaking to popup';
      } finally { await closePopup(); await b.call('tabs.remove', tabId); }
    }, b);

    await check('4', 'toolbar popup: http page warns then fills on second press', async () => {
      const tabId = await start(APP_HTTP, '/tb-http', STANDARD_LOGIN);
      try {
        await openPopup();
        await ask('popup', 'connect');
        eq((await send({ type: 'open' })).kind, 'ready', 'open');
        eq(await press(items.personalHttp.id), { kind: 'warn', warn: [{ k: 'http' }], again: false, ask: false }, 'first');
        await sleep(650);
        eq(await press(items.personalHttp.id), { kind: 'done', done: 'filled' }, 'second');
        await closePopup();
        eq(await valuesOf(tabId), [['acct', items.personalHttp.username], ['secret', items.personalHttp.password]], 'values');
        return 'http warned then filled';
      } finally { await closePopup(); await b.call('tabs.remove', tabId); }
    }, b);

    await check('6', 'toolbar popup: close popup cancels fill in flight', async () => {
      const tabId = await start(APP_HTTPS, '/tb-close', STANDARD_LOGIN);
      try {
        await openPopup();
        await ask('popup', 'connect');
        eq((await send({ type: 'open' })).kind, 'ready', 'open');
        await ask('bg', 'hold', { at: 'tab' });
        const pending = press(items.personal.id);
        pending.catch(() => {});
        await ask('bg', 'reached');
        await closePopup();
        await ask('bg', 'release');
        await sleep(300);
        eq(await valuesOf(tabId), [['acct', ''], ['secret', '']], 'values after close');
        return 'cancelled cleanly on popup close';
      } finally {
        await ask('bg', 'unhold').catch(() => {});
        await closePopup();
        await b.call('tabs.remove', tabId).catch(() => {});
      }
    }, b);

    await check('7', 'toolbar popup: no password in popup messages or errors', async () => {
      const leak = findLeak(allHeard.join('\n'), 'toolbar popup messages') || findLeak(allErrors.join('\n'), 'toolbar errors');
      assertTrue(!leak, leak);
      return `checked messages(${allHeard.length})`;
    }, b);
  } finally {
    await b.stop();
  }
}

try {
  console.log(`[qa-pr33] Running group=${GROUP} browser=${BROWSER} label=${LABEL}`);
  if (GROUP === 'vw') await runVwSuite();
  else await runToolbarSuite();
} finally {
  secureServer.closeAllConnections();
  secureServer.close();
  plainServer.closeAllConnections();
  plainServer.close();
}

const passed = results.filter((r) => r.status === 'PASS').length;
const failed = results.filter((r) => r.status === 'FAIL').length;
const report = { group: GROUP, browser: BROWSER, label: LABEL, passed, failed, total: results.length, results };
const outFile = path.join(OUT, `qa-pr33-${GROUP}-${LABEL}.json`);
fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n');
console.log(`[qa-pr33] ${GROUP}/${LABEL}: ${passed}/${results.length} passed, ${failed} failed -> ${outFile}`);
if (failed > 0) process.exit(1);
