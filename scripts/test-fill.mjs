// Fill in real browsers. --browser chrome|firefox --group cases|popup|screens|mutants [--only text]
// cases:   every bad case on a local page; popup.html sits in a tab and drives the shipped background
// popup:   the REAL toolbar popup, opened by a real mouse click, with activeTab as the only access to the page
// screens: the same popup, but every press goes through its own buttons. Pictures of each Fill screen. Needs ports 80 and 443.
// mutants: takes a safety check out and expects its case to fail
import * as esbuild from 'esbuild';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { cases, LOGIN } from './fill/cases.mjs';
import { mutate, MUTANTS } from './fill/mutants.mjs';
import { fillVault, SCREEN_HOSTS, screens } from './fill/screens.mjs';
import { CHROME_BIN, FIREFOX_BIN, sleep } from './test-browsers.mjs';
import { loadCryptoHelper, startMockServer } from './test-popup-2d2.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const opt = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? fallback : process.argv[i + 1];
};
const BROWSER = opt('browser', 'chrome');
const GROUP = opt('group', 'cases');
const ONLY = opt('only', '');
const HOVER_ONLY = process.argv.includes('--hover-only');
const PAGE_CLICK_ONLY = process.argv.includes('--page-click-only');
const OUT = path.resolve(opt('out', 'out/fill'));
fs.mkdirSync(OUT, { recursive: true });
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-fill-'));

const USER = 'mira@site.test';
const PASS = 'Fill-Pw-9!xyz';
const EMAIL = 'tabs@example.test';
const MASTER = 'Copy2d2-Tabs-Password!';

class Mismatch extends Error {}
const same = (got, want, what) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    throw new Mismatch(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
  }
};
async function until(fn, what, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const value = await fn();
    if (value) return value;
    await sleep(40);
  }
  throw new Error(`timed out: ${what}`);
}

// ---------- test pages ----------
const PDF =
  '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF';
const pages = new Map();
const hits = [];
const wrap = (html) => `<!doctype html><meta charset=utf-8><title>test</title><body style="background:#fff">${html}`;
function servePage(req, res) {
  const { pathname } = new URL(req.url, 'http://x');
  const send = (type, body) => res.writeHead(200, { 'content-type': type }).end(body);
  if (['/sent', '/leak', '/take', '/in'].includes(pathname)) hits.push(pathname);
  if (pathname === '/doc.pdf') return send('application/pdf', PDF);
  if (pathname === '/plain.txt') return send('text/plain', 'plain');
  if (pathname === '/frame') return send('text/html; charset=utf-8', wrap(LOGIN));
  if (pathname === '/sandboxed') res.setHeader('content-security-policy', 'sandbox allow-scripts');
  send('text/html; charset=utf-8', wrap(pages.get(pathname) ?? 'ok'));
}
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=site.test', '-addext', 'subjectAltName=DNS:*.site.test,DNS:*.evil.test,DNS:evil.test', '-keyout', path.join(TMP, 'k.pem'), '-out', path.join(TMP, 'c.pem')], { stdio: 'ignore' });
const secure = https.createServer({ key: fs.readFileSync(path.join(TMP, 'k.pem')), cert: fs.readFileSync(path.join(TMP, 'c.pem')) }, servePage);
const plain = http.createServer(servePage);
const listen = (s, port = 0) => new Promise((r, j) => s.once('error', j).listen(port, '127.0.0.1', () => r(s.address().port)));
// Without a port in every address the screens look like they do for a person
const [securePort, plainPort] = GROUP === 'screens' ? [await listen(secure, 443), await listen(plain, 80)] : [await listen(secure), await listen(plain)];
const HOSTS = ['app.site.test', 'id.site.test', 'evil.test', ...SCREEN_HOSTS];
const PLACES = {
  '{APP}': `https://app.site.test:${securePort}`,
  '{ID}': `https://id.site.test:${securePort}`,
  '{EVIL}': `https://evil.test:${securePort}`,
  '{HTTP}': `http://app.site.test:${plainPort}`,
};
const put = (text) => text.replace(/\{[A-Z]+\}/g, (k) => PLACES[k] ?? k);

// ---------- vault ----------
const cryptoHelper = await loadCryptoHelper();
const vault = await startMockServer();
const account = vault.accounts.get(EMAIL);
async function login(id, { user = USER, pass = PASS, uri = PLACES['{APP}'] } = {}) {
  const { enc } = account;
  return {
    id,
    type: 1,
    name: await enc(id),
    login: { username: user && (await enc(user)), password: pass && (await enc(pass)), uris: [{ uri: await enc(uri) }] },
  };
}
account.ciphers = [
  await login('main'),
  await login('nouser', { user: null }),
  await login('nopass', { pass: null }),
  await login('http', { uri: PLACES['{HTTP}'] }),
];
if (GROUP === 'screens') await fillVault(account, cryptoHelper);
const allLogins = account.ciphers;

// ---------- orders for the test agent inside the extension ----------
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
      // Chrome stops a background part whose request stays open for 30 s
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
  const port = await listen(server);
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

// ---------- extension copy and browser ----------
class Socket {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.n = 0;
    this.wait = new Map();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      const w = this.wait.get(m.id);
      this.wait.delete(m.id);
      if (w) m.error ? w[1](new Error(JSON.stringify(m.message ?? m.error))) : w[0](m.result);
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

async function launch({ headed = false, mutant = null, name = 'run' } = {}) {
  const orders = await startOrders();
  const dir = path.join(TMP, name);
  const ext = path.join(dir, 'ext');
  const profile = path.join(dir, 'profile');
  fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
  fs.cpSync(path.join(ROOT, 'dist', BROWSER), ext, { recursive: true });
  if (mutant) {
    await esbuild.build({
      entryPoints: [path.join(ROOT, 'src/background/index.ts')],
      outfile: path.join(ext, 'background.js'),
      allowOverwrite: true, bundle: true, format: 'esm', minify: true, target: `${BROWSER}121`, logLevel: 'error',
      define: { __TARGET__: JSON.stringify(BROWSER) },
      plugins: [mutate(mutant)],
    });
  }
  const agent = fs.readFileSync(path.join(ROOT, 'scripts/fill/agent.js'), 'utf8').replace('__SERVER__', orders.url);
  fs.writeFileSync(path.join(ext, 'agent.js'), agent);
  fs.appendFileSync(path.join(ext, 'background.js'), `\n;${agent}`);
  const popupHtml = path.join(ext, 'popup.html');
  fs.writeFileSync(popupHtml, fs.readFileSync(popupHtml, 'utf8').replace('<script', '<script type="module" src="agent.js"></script><script'));
  const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json'), 'utf8'));
  same(manifest.permissions, ['storage', 'unlimitedStorage', 'alarms', 'activeTab', 'scripting'], 'permissions');
  // The headed run gets no access to the test pages here: that has to come from the click on the button
  manifest.host_permissions = ['http://127.0.0.1/*', ...(headed ? [] : ['*://*.test/*'])];
  if (headed) {
    if (BROWSER === 'firefox') manifest.action.default_area = 'navbar';
    execFileSync('convert', ['-size', '32x32', 'xc:#ff00ff', path.join(ext, 'pink.png')]); // found by its colour on screen
    manifest.action.default_icon = { 16: 'pink.png', 32: 'pink.png' };
  }
  fs.writeFileSync(path.join(ext, 'manifest.json'), JSON.stringify(manifest));

  let args;
  if (BROWSER === 'chrome') {
    args = [
      ...(headed ? [] : ['--headless=new']), '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run',
      '--no-default-browser-check', '--password-store=basic', '--remote-debugging-port=0', '--enable-unsafe-extension-debugging',
      '--ignore-certificate-errors', '--host-resolver-rules=MAP *.test 127.0.0.1, MAP *.co.uk 127.0.0.1', '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable',
      `--user-data-dir=${profile}`, '--window-size=1100,800', '--window-position=0,0', 'about:blank',
    ];
  } else {
    fs.writeFileSync(
      path.join(profile, 'user.js'),
      Object.entries({
        'remote.prefs.recommended': false, // these would fake the focus answers
        'xpinstall.signatures.required': false, 'network.dns.localDomains': HOSTS.join(','),
        'dom.security.https_first': false, 'dom.security.https_only_mode': false, 'signon.rememberSignons': false,
        'browser.aboutwelcome.enabled': false, 'browser.shell.checkDefaultBrowser': false, 'termsofuse.bypassNotification': true,
        'datareporting.policy.dataSubmissionEnabled': false, 'browser.startup.homepage_override.mstone': 'ignore',
        'trailhead.firstrun.didSeeAboutWelcome': true, 'extensions.background.idle.timeout': 600000,
      }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'),
    );
    args = [...(headed ? [] : ['--headless']), '--no-remote', '--profile', profile, '--width', '1100', '--height', '800', '--remote-debugging-port=0', 'about:blank'];
  }
  const proc = spawn(BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN, args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } });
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
  if (BROWSER === 'chrome') await sock.send('Extensions.loadUnpacked', { path: ext });
  else {
    await sock.send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
    await sock.send('webExtension.install', { extensionData: { type: 'path', path: ext } });
  }
  await until(() => orders.isUp('bg'), 'background agent');

  const { ask } = orders;
  const call = (path, ...a) => ask('tab', 'call', { path, args: a });
  const base = (await ask('bg', 'call', { path: 'runtime.getURL', args: ['popup.html'] }));
  const own = await ask('bg', 'call', { path: 'tabs.create', args: [{ url: `${base}#tab`, active: false }] });
  await until(() => orders.isUp('tab'), 'popup tab');
  const say = (message) => call('runtime.sendMessage', message);
  const signedIn = await say({ type: 'connect', serverUrl: vault.url, email: EMAIL, masterPassword: MASTER, stayDuration: '4h' });
  if (!signedIn.ok) throw new Error(`sign-in: ${signedIn.error}`);
  const synced = await say({ type: 'sync' });
  if (!synced.ok) throw new Error(`sync: ${synced.error}`);

  return {
    ...orders, call, say, sock, ownTab: own.id,
    /** What Firefox really has open: a page that failed to load still shows the address it was meant to have. */
    async describe() {
      if (BROWSER !== 'firefox') return '';
      const { contexts } = await sock.send('browsingContext.getTree', {});
      const uris = contexts.map(({ context }) =>
        sock
          .send('script.evaluate', { expression: 'document.documentURI.slice(0, 160) + " " + document.readyState', awaitPromise: false, target: { context } })
          .then((r) => r.result?.value, (e) => e.message.slice(0, 80)),
      );
      return ` | open: ${JSON.stringify(await Promise.all(uris))} active: ${JSON.stringify(await call('tabs.query', { active: true }).then((l) => l.map((t) => [t.id, t.url, t.status])))}`;
    },
    async goto(url) {
      const tab = await call('tabs.create', { url, active: true });
      // The headed run has no access to test pages until the user clicks the button
      const html = !headed && /^https?:/.test(url) && !/\/(doc\.pdf|plain\.txt|sandboxed)$/.test(url);
      const want = html ? new URL(url).href : url;
      // Firefox can report status complete and the target URL while the tab is still on about:blank or interactive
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

// ---------- results ----------
const brief = (r) =>
  r.kind === 'done' ? `done:${r.done}` : r.kind === 'stop' ? `stop:${r.stop}` : r.kind === 'warn' ? `warn:${r.warn.map((w) => w.k)}` : r.kind;
const isSecret = (v) => v.includes(USER) || v.includes(PASS);
let hasNavigation = true;

async function runCase(b, c, index) {
  const file = c.path ?? `/case/${index}`;
  if (c.html) pages.set(file, put(c.html));
  hits.length = 0;
  const tabId = await b.goto(c.url ?? put(c.at ?? '{APP}') + file);
  const inPage = (js) => b.ask('tab', 'page', { tabId, js: put(js) });
  const press = () => b.ask('tab', 'send', { req: { type: 'press', itemId: c.login ?? 'main', repeat: false } });
  let changedVault = false;
  let locked = false;
  try {
    await b.ask('tab', 'heard');
    await b.ask('tab', 'connect');
    await b.ask('tab', 'send', { req: { type: 'open' } });
    if (c.hold) await b.ask('bg', 'hold', { at: c.hold.at });
    let result = press();
    result.catch(() => {});
    if (c.hold) {
      await b.ask('bg', 'reached');
      const act = {
        switchTab: () => b.call('tabs.update', b.ownTab, { active: true }),
        closePopup: () => b.ask('tab', 'disconnect'),
        lock: () => ((locked = true), b.say({ type: 'lock' })),
        removeLogin: async () => {
          changedVault = true;
          account.ciphers = allLogins.filter((l) => l.id !== 'main');
          await b.say({ type: 'sync' });
        },
      };
      if (c.hold.do) await act[c.hold.do]();
      else await inPage(`void setTimeout(() => { ${c.hold.js} })`);
      if (c.hold.loads) {
        await sleep(150);
        await until(async () => (await b.call('tabs.get', tabId)).status === 'complete', 'page loads again');
      }
      await sleep(c.hold.wait ?? 80);
      await b.ask('bg', 'release');
    }
    if (c.want === 'nothing') {
      await sleep(400);
      result = null;
    } else {
      result = await result;
      same(brief(result), c.want, 'answer');
      if (c.to) same(new URL(result.to ?? result.warn.find((w) => w.to).to).href, new URL(put(c.to)).href, 'address');
    }
    if (c.again) {
      if (!c.fast) await sleep(650);
      if (c.then) await inPage(c.then);
      same(brief(await press()), c.again, 'second press');
    }
    const heard = JSON.stringify(await b.ask('tab', 'heard'));
    if (heard.includes(PASS) || heard.includes(USER)) throw new Mismatch('the popup heard a value');

    if (c.hold?.loads || c.needsNavigation) await sleep(300);
    if (!c.noFields) {
      const fields = await b.ask('tab', 'fields', { tabId, allFrames: true }).catch((e) => {
        // Older Firefox keeps every extension out of it
        if (c.id === 'O sandboxed page' && BROWSER === 'firefox' && e.message.includes('Missing host permission')) return [];
        throw e;
      });
      const wrote = fields.filter(([id, v]) => isSecret(v) && (!c.only || c.only.includes(id)));
      const final = c.again && !c.again.startsWith('done') ? {} : (c.filled ?? {});
      const want = [...(final.u ? [['u', USER]] : []), ...(final.p ? [['p', PASS]] : [])];
      same(wrote, want, 'fields with a value');
    }
    if (c.needsNavigation && hasNavigation) same(hits.includes('/leak'), false, 'old page got the password');
    if (c.check) same(await inPage(c.check.js), c.check.is, 'check');
    same(hits.filter((h) => h !== '/leak'), [], 'a form was sent');
  } catch (e) {
    e.message += await b.describe();
    throw e;
  } finally {
    await b.ask('bg', 'unhold').catch(() => {});
    if (changedVault) {
      account.ciphers = allLogins;
      await b.say({ type: 'sync' });
    }
    if (locked) await b.say({ type: 'unlock', masterPassword: MASTER, stayDuration: '4h' });
    await b.call('tabs.remove', tabId).catch(() => {});
  }
}

const failures = [];
const report = [];
async function attempt(id, fn) {
  const t0 = Date.now();
  try {
    const note = await fn();
    report.push({ id, ok: true, ...(note && { note }) });
    console.log(`ok   ${id} (${Date.now() - t0} ms)${note ? ` ${JSON.stringify(note)}` : ''}`);
  } catch (e) {
    failures.push(id);
    report.push({ id, ok: false, error: e.message });
    console.log(`FAIL ${id} (${Date.now() - t0} ms, at ${Math.round(performance.now() / 1000)} s): ${e.message}`);
  }
}

const groups = {
  async cases() {
    const b = await launch();
    try {
      const probe = await b.goto(`${PLACES['{APP}']}/probe`);
      hasNavigation = await b.ask('tab', 'page', { tabId: probe, js: `'navigation' in window` });
      console.log(`Navigation API: ${hasNavigation}`);
      for (const [i, c] of cases.entries()) {
        if (c.browser && c.browser !== BROWSER) continue;
        if (!c.id.includes(ONLY)) continue;
        if (c.needsNavigation && !hasNavigation) c.want = /^(stop:half|done:filled|stop:gone)$/;
        await attempt(c.id, async () => {
          if (!(c.want instanceof RegExp)) return runCase(b, c, i);
          // Known limit without the Navigation API: only the new page has to stay empty
          let answer = '';
          for (const want of ['stop:half', 'done:filled', 'stop:gone', 'stop:changed']) {
            try {
              await runCase(b, { ...c, want }, i);
              answer = want;
              break;
            } catch (e) {
              if (!(e instanceof Mismatch) || !e.message.startsWith('answer')) throw e;
            }
          }
          if (!answer) throw new Mismatch('no expected answer');
          return { withoutNavigationApi: answer };
        });
      }
      if ('A race'.includes(ONLY)) await attempt('A race: the page moves on while a fill is on its way', () => race(b));
    } finally {
      await b.stop();
    }
  },

  async mutants() {
    const list = MUTANTS.filter((m) => m.page && m.name.includes(ONLY) && (!m.browser || m.browser === BROWSER));
    const worker = async () => {
      for (let m; (m = list.shift()); ) {
        const index = cases.findIndex((c) => c.id === m.page);
        await attempt(`without check, test fails: ${m.name}`, async () => {
          if (index < 0) throw new Error(`no case "${m.page}"`);
          const b = await launch({ mutant: m, name: m.name.replace(/\W+/g, '-') });
          try {
            await runCase(b, cases[index], index);
          } catch (e) {
            if (e instanceof Mismatch) return { noticed: e.message.replaceAll(PASS, '<password>').slice(0, 160) };
            throw e;
          } finally {
            await b.stop();
          }
          throw new Mismatch(`"${m.page}" still passes`);
        });
      }
    };
    await Promise.all([worker(), worker(), worker()]);
  },

  popup: () => headed(popup),
  screens: () => headed(screens),
  mainprobe: () => headed(mainprobe),
};

async function mainprobe({ ask, openPopup, start, test, until }) {
  const count = Number(opt('opens', '71'));
  for (let i = 0; i < count; i++) {
    await test(`main open #${i + 1}`, async () => {
      await start(LOGIN, '{APP}', `/mp-${i}`);
      await openPopup();
      let last = null;
      await until(async () => {
        const p = await ask('popup', 'probe');
        last = p;
        return p.hasFocus && p.active === 'INPUT#q';
      }, 'main popup focus').catch((e) => {
        throw new Error(`${e.message}, last seen: ${JSON.stringify(last)}`);
      });
    });
  }
}

/** The new page must never hold a value, whatever the timing. Back cache included. */
async function race(b) {
  pages.set('/race', LOGIN);
  const tabId = await b.goto(`${PLACES['{APP}']}/race`);
  const tally = {};
  for (let i = 0; i < 20; i++) {
    await b.ask('tab', 'connect');
    await b.ask('tab', 'send', { req: { type: 'open' } });
    await b.ask('tab', 'page', { tabId, js: `void setTimeout(() => location.assign('/race?${i}'), ${(i % 10) * 6})` });
    const answer = brief(await b.ask('tab', 'send', { req: { type: 'press', itemId: 'main', repeat: false } }));
    tally[answer] = (tally[answer] ?? 0) + 1;
    await until(async () => {
      const tab = await b.call('tabs.get', tabId);
      if (!tab.url?.endsWith(`?${i}`) || tab.status !== 'complete') return false;
      const doc = await b.ask('tab', 'ready', { tabId }).catch(() => null);
      return Boolean(doc?.[0]?.endsWith(`?${i}`) && doc?.[1] === 'complete');
    }, 'next page');
    const fields = await b.ask('tab', 'fields', { tabId });
    same(fields.filter(([, v]) => isSecret(v)), [], `new page in round ${i}`);
  }
  await b.call('tabs.remove', tabId);
  return tally;
}

// ---------- the real toolbar popup ----------
const x = (...a) => execFileSync('xdotool', a.map(String)).toString().trim();
function findIcon() {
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

async function headed(run) {
  const b = await launch({ headed: true });
  const { ask } = b;
  const inPage = (tabId, js) => ask('bg', 'page', { tabId, js });
  try {
    if (BROWSER === 'chrome') {
      // The browser's own settings page has the switch that pins the button
      const { targetInfos } = await b.sock.send('Target.getTargets');
      const id = targetInfos.find((t) => t.url.startsWith('chrome-extension://')).url.split('/')[2];
      const { targetId } = await b.sock.send('Target.createTarget', { url: `chrome://extensions/?id=${id}` });
      const { sessionId } = await b.sock.send('Target.attachToTarget', { targetId, flatten: true });
      await sleep(800);
      await b.sock.send('Runtime.evaluate', { awaitPromise: true, expression: `chrome.developerPrivate.updateExtensionConfiguration({ extensionId: '${id}', pinnedToToolbar: true })` }, sessionId);
      await b.sock.send('Target.closeTarget', { targetId });
    }
    let lastOpenX = null;
    const xShort = () => {
      try {
        const fw = execFileSync('xdotool', ['getwindowfocus'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
        const name = /^\d+$/.test(fw) ? execFileSync('xdotool', ['getwindowname', fw], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim() : '';
        const aw = execFileSync('xdotool', ['getactivewindow'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
        return { focusWin: fw, focusName: name, activeWin: aw };
      } catch (e) {
        return { err: e.message.split('\n')[0] };
      }
    };
    const openPopup = async () => {
      for (let tries = 0; tries < 3; tries++) {
        if (PAGE_CLICK_ONLY) {
          x('mousemove', 60, 330, 'click', 1);
          await sleep(100);
        } else {
          x('mousemove', 500, 650);
        }
        const icon = await until(async () => {
          const one = findIcon();
          await sleep(120);
          return one && String(one) === String(findIcon()) && one;
        }, 'toolbar button');
        const before = xShort();
        if (HOVER_ONLY) {
          x('mousemove', ...icon);
          await sleep(120);
          x('click', 1);
        } else {
          x('mousemove', ...icon, 'click', 1);
        }
        await until(() => b.isUp('popup'), 'popup', 3000).catch(() => {});
        await sleep(400);
        const after = xShort();
        lastOpenX = { tries, before, after, icon };
        if (b.isUp('popup') && (await ask('popup', 'self', {}, 1500).catch(() => null))) return;
      }
      throw new Error('the popup did not open after 3 clicks');
    };
    // Between two orders the popup is silent for a moment too
    const closed = () =>
      until(async () => {
        if (b.isUp('popup')) return false;
        await sleep(200);
        return !b.isUp('popup');
      }, 'popup closes');
    const closePopup = async () => {
      if (b.isUp('popup')) await ask('popup', 'close', {}, 2000).catch(() => {});
      await closed();
      await sleep(300);
    };
    const send = (req) => ask('popup', 'send', { req });
    const press = (itemId = 'main') => send({ type: 'press', itemId, repeat: false });
    const start = async (html, at = '{APP}', file = '/popup-test') => {
      pages.set(file, put(html));
      hits.length = 0;
      const tabId = await b.goto(put(at) + file);
      await sleep(250);
      return tabId;
    };
    const openAndLook = async () => {
      await openPopup();
      await ask('popup', 'connect');
      return send({ type: 'open' });
    };
    const values = async (tabId) => JSON.parse(await inPage(tabId, 'JSON.stringify([...document.querySelectorAll("input")].map((i) => i.value))'));
    const xFocusInfo = () => {
      const run = (cmd, args) => {
        try {
          return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
        } catch (e) {
          return `ERR: ${e.message.split('\n')[0]}`;
        }
      };
      const focusWin = run('xdotool', ['getwindowfocus']);
      const activeWin = run('xdotool', ['getactivewindow']);
      return {
        focusWin,
        focusName: /^\d+$/.test(focusWin) ? run('xdotool', ['getwindowname', focusWin]) : null,
        focusClass: /^\d+$/.test(focusWin) ? run('xdotool', ['getwindowclassname', focusWin]) : null,
        focusPid: /^\d+$/.test(focusWin) ? run('xdotool', ['getwindowpid', focusWin]) : null,
        focusGeom: /^\d+$/.test(focusWin) ? run('xdotool', ['getwindowgeometry', '--shell', focusWin]) : null,
        focusXprop: /^\d+$/.test(focusWin) ? run('xprop', ['-id', focusWin, 'WM_NAME', 'WM_CLASS', '_NET_WM_WINDOW_TYPE', '_NET_WM_STATE', 'WM_HINTS']) : null,
        activeWin,
        activeName: /^\d+$/.test(activeWin) ? run('xdotool', ['getwindowname', activeWin]) : null,
        rootActive: run('xprop', ['-root', '_NET_ACTIVE_WINDOW']),
        winTree: run('xwininfo', ['-root', '-tree']),
      };
    };
    let sampleSaved = 0;
    const test = async (id, fn) => {
      if (!id.includes(ONLY)) return;
      await attempt(id, fn);
      const slug = `${BROWSER}-${id.replace(/\W+/g, '-')}`;
      if (failures.includes(id)) {
        execFileSync('import', ['-window', 'root', path.join(OUT, `${slug}.png`)]);
        const beforeProbe = await ask('popup', 'probe', {}, 3000).catch((e) => ({ error: e.message }));
        const pageBefore = await b.call('tabs.query', { active: true }).then((l) => l[0]?.id).catch(() => null);
        const pageValsBefore = pageBefore ? await values(pageBefore).catch((e) => ({ error: e.message })) : null;
        // Test A: do real keystrokes land in #q, on the page, or nowhere when hasFocus is false?
        try { x('type', '--delay', '25', 'zzq'); } catch {}
        await sleep(200);
        const afterType = await ask('popup', 'probe', {}, 3000).catch((e) => ({ error: e.message }));
        const pageValsAfter = pageBefore ? await values(pageBefore).catch((e) => ({ error: e.message })) : null;
        // Test B: does window.focus() restore hasFocus and keyboard input?
        const afterWinFocus = await ask('popup', 'winFocus', {}, 3000).catch((e) => ({ error: e.message }));
        try { x('type', '--delay', '25', 'wwf'); } catch {}
        await sleep(200);
        const afterType2 = await ask('popup', 'probe', {}, 3000).catch((e) => ({ error: e.message }));
        // Test C: does blur()+focus() on #q restore hasFocus?
        const afterRefocusQ = await ask('popup', 'refocusQ', {}, 3000).catch((e) => ({ error: e.message }));
        try { x('type', '--delay', '25', 'rrq'); } catch {}
        await sleep(200);
        const afterType3 = await ask('popup', 'probe', {}, 3000).catch((e) => ({ error: e.message }));
        // Test D: does clicking inside #q restore hasFocus and keyboard input for a user?
        const qAt = await ask('popup', 'spot', { sel: '#q' }, 3000).catch(() => null);
        if (qAt) { try { x('mousemove', ...qAt, 'click', 1); } catch {} }
        await sleep(200);
        try { x('type', '--delay', '25', 'cck'); } catch {}
        await sleep(200);
        const afterClickQ = await ask('popup', 'probe', {}, 3000).catch((e) => ({ error: e.message }));
        const popupTrace = await ask('popup', 'trace', {}, 3000).catch((e) => ({ error: e.message }));
        const xinfo = xFocusInfo();
        const probes = { beforeProbe, pageValsBefore, afterType, pageValsAfter, afterWinFocus, afterType2, afterRefocusQ, afterType3, qAt, afterClickQ };
        const dump = { id, label: opt('label', BROWSER), lastOpenX, probes, xinfo: { ...xinfo, winTree: undefined }, popupTrace };
        fs.writeFileSync(path.join(OUT, `trace-FAIL-${slug}.json`), JSON.stringify({ ...dump, winTree: xinfo.winTree }, null, 2));
        console.log(`TRACE_FAIL ${id}: openX=${JSON.stringify(lastOpenX)} xFocus=${xinfo.focusWin} (${xinfo.focusName})`);
        console.log(`TRACE_PROBE ${id}: ${JSON.stringify(probes)}`);
        console.log(`TRACE_EVENTS ${id}: ${JSON.stringify(popupTrace.events?.filter((e) => e.ev !== 'poll') ?? popupTrace)}`);
      } else if (sampleSaved < 2 && (id.startsWith('picture ') || id.startsWith('main open '))) {
        sampleSaved++;
        const popupTrace = await ask('popup', 'trace', {}, 3000).catch((e) => ({ error: e.message }));
        const xinfo = xFocusInfo();
        fs.writeFileSync(path.join(OUT, `trace-OK-${slug}.json`), JSON.stringify({ id, label: opt('label', BROWSER), lastOpenX, xinfo: { ...xinfo, winTree: undefined }, popupTrace }, null, 2));
      }
      await closePopup().catch(() => {});
      for (const t of await b.call('tabs.query', {})) if (t.id !== b.ownTab) spare.push(t.id);
      if (spare.length > 1) await b.call('tabs.remove', spare.splice(0, spare.length - 1)).catch(() => {});
      spare.length = 0;
    };
    const spare = [];
    /** The popup as it is on the screen, light next to dark. */
    const picture = async (name) => {
      x('mousemove', 40, 760);
      await sleep(150);
      const parts = [];
      for (const theme of ['light', 'dark']) {
        const [left, top, width, height] = await ask('popup', 'theme', { theme });
        await sleep(350); // Colours change slowly
        parts.push(path.join(TMP, `${theme}.png`));
        execFileSync('import', ['-window', 'root', '-crop', `${width}x${height}+${left}+${top}`, '+repage', parts.at(-1)]);
      }
      execFileSync('convert', [parts[0], '(', '-size', '24x1', 'xc:white', ')', parts[1], '-background', 'white', '+append', path.join(OUT, `${name}.png`)]);
    };
    await run({ b, ask, inPage, openPopup, closePopup, closed, send, press, start, openAndLook, values, test, same, until, sleep, x, hits, account, master: MASTER, picture, browser: BROWSER });
  } finally {
    await b.stop();
  }
}

/** The engine through the popup's access, without the popup's buttons. */
async function popup({ b, ask, inPage, closePopup, closed, send, press, start, openAndLook, values, test }) {
  await test('popup: a full fill, cursor in the password field, only the person sends it', async () => {
    const tabId = await start(LOGIN);
    await inPageRefused(tabId);
    same(await openAndLook(), { kind: 'ready' }, 'open');
    same(await press(), { kind: 'done', done: 'filled' }, 'press');
    same(await values(tabId), [USER, PASS], 'fields');
    same((await ask('popup', 'heard')).some((m) => JSON.stringify(m).includes(PASS)), false, 'popup heard the password');
    await sleep(1200); // "Filled" shows this long
    await closePopup();
    x('type', 'x');
    await sleep(250);
    const [user, pass] = await values(tabId);
    same([user, pass.length], [USER, PASS.length + 1], 'the next key lands in the password field');
    same(hits, [], 'nothing sent before Enter');
    x('key', 'Return');
    await until(() => hits.includes('/sent'), 'Enter sends the form', 3000);
  });

  /** Proves that the access really comes from the click. */
  async function inPageRefused(tabId) {
    const early = await inPage(tabId, '1').catch((e) => e);
    if (!(early instanceof Error)) throw new Mismatch('the page was open to notchkey before the click');
  }

  await test('popup: two logins, the one that was clicked is filled', async () => {
    const second = LOGIN.replaceAll('id=u', 'id=u2').replaceAll('id=p', 'id=p2').replace('id=f', 'id=f2');
    const tabId = await start(LOGIN + second);
    await openAndLook();
    same(brief(await press()), 'stop:several', 'nothing clicked');
    const [px, py] = await inPage(tabId, `(() => { const r = p2.getBoundingClientRect(); return [(window.mozInnerScreenX ?? screenX) + r.x + 20, (window.mozInnerScreenY ?? screenY + outerHeight - innerHeight) + r.y + r.height / 2].map(Math.round); })()`);
    await closePopup();
    x('mousemove', px, py, 'click', 1);
    await sleep(250);
    await openAndLook();
    same(brief(await press()), 'done:filled', 'press');
    same(await values(tabId), ['', '', USER, PASS], 'fields');
  });

  await test('popup: http asks for a second press', async () => {
    const tabId = await start(LOGIN, '{HTTP}');
    await openAndLook();
    same(brief(await press('http')), 'warn:http', 'first press');
    same(brief(await press('http')), 'ignored', 'double click');
    same(await values(tabId), ['', ''], 'fields');
    await sleep(650);
    same(brief(await press('http')), 'done:filled', 'second press');
  });

  for (const [name, close] of [
    ['Esc', async () => void x('key', 'Escape')],
    ['window.close', () => ask('popup', 'close')],
  ]) {
    await test(`popup: closed with ${name} just before the write, nothing is filled`, async () => {
      const tabId = await start(LOGIN);
      await openAndLook();
      await ask('bg', 'hold', { at: 'tab' });
      press().catch(() => {});
      await ask('bg', 'reached');
      await close();
      await closed();
      await ask('bg', 'release');
      await sleep(500);
      same(await values(tabId), ['', ''], 'fields');
    });
  }

  await test('popup: page reloads while it is open', async () => {
    const tabId = await start(LOGIN);
    await openAndLook();
    await b.call('tabs.reload', tabId);
    await sleep(300);
    await until(async () => (await b.call('tabs.get', tabId)).status === 'complete', 'reload');
    if (!b.isUp('popup')) return { note: 'the browser closed the popup' };
    same(brief(await press()), 'stop:changed', 'press');
  });

  await test('popup: another tab comes to the front', async () => {
    const other = await start(LOGIN, '{APP}', '/other-tab');
    await start(LOGIN);
    await openAndLook();
    await b.call('tabs.update', other, { active: true });
    await sleep(300);
    if (!b.isUp('popup')) return { note: 'the browser closed the popup' };
    same(brief(await press()), 'stop:changed', 'press');
  });

  await test('popup: PDF', async () => {
    await b.goto(`${PLACES['{APP}']}/doc.pdf`);
    await sleep(700);
    same(brief(await openAndLook()), 'stop:blocked', 'open');
    same(brief(await press()), 'stop:blocked', 'press');
  });
  if (BROWSER === 'chrome') {
    await test('popup: browser page', async () => {
      await b.goto('chrome://version/');
      same(brief(await openAndLook()), 'stop:blocked', 'open');
    });
  }
}

let crashed = null;
try {
  await groups[GROUP]();
} catch (e) {
  crashed = e;
  console.log(`FAIL run: ${e.stack}`);
}
fs.writeFileSync(path.join(OUT, `${opt('label', BROWSER)}-${GROUP}.json`), JSON.stringify(report, null, 1));
for (const s of [secure, plain]) {
  s.closeAllConnections();
  s.close();
}
await vault.close();
fs.rmSync(TMP, { recursive: true, force: true, maxRetries: 5 });
console.log(failures.length ? `\n${failures.length} FAILED:\n${failures.join('\n')}` : `\nFILL TESTS PASSED (${BROWSER}, ${GROUP}, ${report.length})`);
process.exit(failures.length || crashed || report.length === 0 ? 1 : 0);
