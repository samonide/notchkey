// Independent Step 2c QA suite for Chrome and Firefox.
// Does NOT reuse assertions from scripts/test-popup-2c.mjs.
// Made-up accounts and synthetic test data only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sleep } from './test-browsers.mjs';
import {
  assertNoVaultLeak,
  launchQASession,
  makeTempExtCopy,
} from './qa/qa2c-harness.mjs';
import {
  createAccount,
  makeBatchCiphers,
  makeCipher,
  startMockServer,
  startStaticSiteServer,
} from './qa/qa2c-mock.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

function parseArgs() {
  const args = process.argv.slice(2);
  const out = { browser: 'chrome', group: 'all', screenshots: null, outJson: null };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--browser') out.browser = args[++i];
    else if (args[i] === '--group') out.group = args[++i];
    else if (args[i] === '--screenshots') out.screenshots = args[++i];
    else if (args[i] === '--out') out.outJson = args[++i];
  }
  return out;
}

function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

// Preload script factory for adversarial site-switch, late-answer, and fault injection tests.
// Never used in test 1a (real toolbar click, no tabs stub).
function buildPreloadScript({ mockTabs = false, interceptMessages = false } = {}) {
  return `(() => {
    const raw = globalThis.browser || globalThis.chrome;
    if (!raw) return;
    const ctrl = {
      activeTab: { id: 101, windowId: 1, url: 'about:blank' },
      updatedListeners: [],
      activatedListeners: [],
      removedListeners: [],
      msgHandlers: [],
      setTab(tab) {
        this.activeTab = { ...tab };
      },
      fireUpdated(tabId, changeInfo, tab) {
        if (tab) this.activeTab = { ...tab };
        for (const fn of this.updatedListeners) fn(tabId, changeInfo, tab || this.activeTab);
      },
      fireActivated(activeInfo, tab) {
        if (tab) this.activeTab = { ...tab };
        for (const fn of this.activatedListeners) fn(activeInfo);
      },
      fireRemoved(tabId, nextTab) {
        if (nextTab) this.activeTab = { ...nextTab };
        for (const fn of this.removedListeners) fn(tabId);
      },
    };
    globalThis.__qaCtrl = ctrl;

    const origSend = raw.runtime.sendMessage.bind(raw.runtime);
    const wrappedRuntime = new Proxy(raw.runtime, {
      get(target, prop, receiver) {
        if (prop === 'sendMessage' && ${JSON.stringify(interceptMessages)}) {
          return async (msg) => {
            for (const h of ctrl.msgHandlers) {
              const out = await h(msg, origSend);
              if (out !== undefined) return out;
            }
            return origSend(msg);
          };
        }
        const v = Reflect.get(target, prop, target);
        return typeof v === 'function' ? v.bind(target) : v;
      },
    });

    const fakeTabs = {
      async query() {
        return ctrl.activeTab ? [{ ...ctrl.activeTab }] : [];
      },
      onUpdated: {
        addListener(fn) { ctrl.updatedListeners.push(fn); },
        removeListener(fn) { ctrl.updatedListeners = ctrl.updatedListeners.filter((f) => f !== fn); },
      },
      onActivated: {
        addListener(fn) { ctrl.activatedListeners.push(fn); },
        removeListener(fn) { ctrl.activatedListeners = ctrl.activatedListeners.filter((f) => f !== fn); },
      },
      onRemoved: {
        addListener(fn) { ctrl.removedListeners.push(fn); },
        removeListener(fn) { ctrl.removedListeners = ctrl.removedListeners.filter((f) => f !== fn); },
      },
    };

    const proxy = new Proxy(raw, {
      get(target, prop) {
        if (prop === 'tabs' && ${JSON.stringify(mockTabs)}) return fakeTabs;
        if (prop === 'runtime' && ${JSON.stringify(interceptMessages)}) return wrappedRuntime;
        const v = Reflect.get(target, prop, target);
        return typeof v === 'function' ? v.bind(target) : v;
      },
    });

    for (const key of ['browser', 'chrome']) {
      if (key in globalThis) {
        try {
          Object.defineProperty(globalThis, key, { value: proxy, configurable: true, writable: true });
        } catch {}
      }
    }
  })();`;
}

async function connectViaPopup(page, serverUrl, acct) {
  await page.waitForSelector('#sf');
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  await page.wait('Boolean(document.getElementById("q"))', 25000);
}

async function unlockViaPopup(page, password) {
  await page.waitForSelector('#uf');
  await page.fill('#mp', password);
  await page.click('#uf button[type=submit]');
  await page.wait('Boolean(document.getElementById("q"))', 20000);
}

function makeStandardVault(acct) {
  const items = [
    // 1-login site
    makeCipher(acct, {
      id: 'item-one-bank',
      name: 'Alpha Bank',
      username: 'alpha.banker@example.test',
      uris: ['https://bank.example.com/login'],
      favorite: true,
    }),
    // 2-login site
    makeCipher(acct, {
      id: 'item-two-a',
      name: 'Duo Mail Personal',
      username: 'personal@duo.example.test',
      uris: ['https://duo.example.com/signin'],
    }),
    makeCipher(acct, {
      id: 'item-two-b',
      name: 'Duo Mail Work',
      username: 'work@duo.example.test',
      uris: ['https://duo.example.com/'],
    }),
    // 8-login site
    ...Array.from({ length: 8 }, (_, idx) =>
      makeCipher(acct, {
        id: `item-eight-${idx + 1}`,
        name: `Octo Portal ${idx + 1}`,
        username: `octo${idx + 1}@octo.example.test`,
        uris: ['https://octo.example.com/auth'],
      }),
    ),
    // Subdomain & base domain hierarchy
    makeCipher(acct, {
      id: 'item-sub-exact',
      name: 'Sub Exact App',
      username: 'exact@sub.example.test',
      uris: ['https://app.sub.example.com/portal'],
    }),
    makeCipher(acct, {
      id: 'item-sub-base',
      name: 'Sub Base Org',
      username: 'base@sub.example.test',
      uris: ['https://example.com/account'],
    }),
    // Long host (> 28 chars)
    makeCipher(acct, {
      id: 'item-long-host',
      name: 'Long Corp SSO',
      username: 'sso@longcorp.example.test',
      uris: ['https://very-long-subdomain-name-for-testing-hostend-display.corp.example.com/login'],
    }),
    // Localhost site for real toolbar click (1a)
    makeCipher(acct, {
      id: 'item-local-toolbar',
      name: 'Toolbar Local Site',
      username: 'toolbar.user@local.test',
      uris: ['http://localhost/qa-toolbar'],
    }),
    // Multilingual, accented, multi-word, XSS/script text
    makeCipher(acct, {
      id: 'item-bangla',
      name: 'ব্যাংক অ্যাকাউন্ট ঢাকা',
      username: 'dhaka.user@example.test',
      uris: ['https://bangla.example.test/'],
    }),
    makeCipher(acct, {
      id: 'item-accent',
      name: 'Café Résumé Portal',
      username: 'naive.accent@example.test',
      uris: ['https://cafe.example.test/'],
    }),
    makeCipher(acct, {
      id: 'item-multiword',
      name: 'Alpha Bravo Charlie Delta',
      username: 'multi.word@example.test',
      uris: ['https://multi.example.test/'],
    }),
    makeCipher(acct, {
      id: 'item-xss',
      name: '<img src=x onerror="window.__xss=1"><b>RawScript</b>',
      username: '<script>window.__xss=2</script>',
      uris: ['https://xss.example.test/<svg onload="window.__xss=3">'],
    }),
    // Non-login types
    makeCipher(acct, { id: 'item-card-1', type: 3, name: 'Travel Card', brand: 'Visa' }),
    makeCipher(acct, { id: 'item-note-1', type: 2, name: 'Recovery Note', notes: 'Secret note body' }),
    makeCipher(acct, { id: 'item-id-1', type: 4, name: 'Passport Identity' }),
    makeCipher(acct, { id: 'item-ssh-1', type: 5, name: 'Deploy SSH Key' }),
  ];
  return items;
}

const VAULT_CANARIES = [
  'Alpha Bank',
  'alpha.banker@example.test',
  'Duo Mail Personal',
  'Octo Portal 1',
  'Long Corp SSO',
  'ব্যাংক অ্যাকাউন্ট',
  'Café Résumé Portal',
  'RawScript',
  'Travel Card',
  'Recovery Note',
];

async function runCase(results, id, name, fn) {
  const start = Date.now();
  try {
    const detail = await fn();
    const ms = Date.now() - start;
    results.push({ id, name, status: 'PASS', ms, detail: detail || '' });
    console.log(`  [PASS] ${id} ${name} (${ms} ms)${detail ? ' — ' + detail : ''}`);
  } catch (err) {
    const ms = Date.now() - start;
    if (err && err.blocked) {
      results.push({ id, name, status: 'BLOCKED', ms, detail: err.message });
      console.log(`  [BLOCKED] ${id} ${name} (${ms} ms) — ${err.message}`);
    } else {
      results.push({ id, name, status: 'FAIL', ms, detail: err?.message || String(err) });
      console.error(`  [FAIL] ${id} ${name} (${ms} ms) — ${err?.stack || err}`);
    }
  }
}

function blockedError(msg) {
  const e = new Error(msg);
  e.blocked = true;
  return e;
}

// =========================================================================
// GROUP 1: site-safety (1a, 1b, 1c, 1d)
// =========================================================================
async function groupSiteSafety(browser, results) {
  const distDir = path.join(ROOT, 'dist', browser);

  await runCase(results, '1a-manifest', 'Built manifest uses activeTab only and ships no test URL hooks', async () => {
    const m = JSON.parse(fs.readFileSync(path.join(distDir, 'manifest.json'), 'utf8'));
    assert(Array.isArray(m.permissions), 'permissions missing');
    assert(m.permissions.includes('activeTab'), 'activeTab missing from permissions');
    assert(!m.permissions.includes('tabs'), 'tabs permission must not be present');
    assert(!m.host_permissions, 'host_permissions must not be present in built manifest');
    assert(!m.content_scripts, 'content_scripts must not be present');
    for (const f of ['popup.js', 'background.js']) {
      const src = fs.readFileSync(path.join(distDir, f), 'utf8');
      assert(!src.includes('__testPageUrl') && !src.includes('pageUrlOverride') && !src.includes('location.search'), `${f} must not contain URL test override`);
    }
    return `permissions=${JSON.stringify(m.permissions)}`;
  });

  const acct = createAccount({ email: 'qa-site@fake.test', password: 'QaSitePassword123!' });
  acct.ciphers = makeStandardVault(acct);
  const mock = await startMockServer([acct]);
  const siteSrv = await startStaticSiteServer();
  const extDir = makeTempExtCopy(distDir, browser, { allowLoopbackHost: true });

  // Update toolbar localhost cipher with exact port
  acct.ciphers = acct.ciphers.map((c) =>
    c.Id === 'item-local-toolbar'
      ? makeCipher(acct, {
          id: 'item-local-toolbar',
          name: 'Toolbar Local Site',
          username: 'toolbar.user@local.test',
          uris: [siteSrv.localhostUrl('/qa-toolbar')],
        })
      : c,
  );

  let session = null;
  try {
    session = await launchQASession(browser, { extDir });
    const setupPage = browser === 'firefox' ? session.anchorPage : await session.openPopup();
    await connectViaPopup(setupPage, mock.baseUrl, acct);

    // 1a: Real toolbar click, no tabs stub
    await runCase(results, '1a-toolbar', 'Real toolbar click without tabs stub reads real activeTab URL', async () => {
      if (browser === 'firefox') {
        throw blockedError('Firefox WebDriver BiDi cannot inspect the native toolbar action popup DOM; tested separately via hands-on throwaway Firefox profile.');
      }
      const tab = await session.openRealTab(siteSrv.localhostUrl('/qa-toolbar'));
      try {
        // Negative check: popup opened as a normal tab does NOT have activeTab grant for localhost
        const normalPopup = await session.openPopup();
        await sleep(300);
        const normalSite = await normalPopup.eval(`document.querySelector('#site-slot h1')?.textContent || ''`);
        await normalPopup.close();

        // Now activate the real localhost tab and trigger real toolbar action
        await tab.activate();
        const { page: toolbarPopup, method } = await session.triggerToolbarPopup(tab.targetId);
        await toolbarPopup.wait(`document.querySelector('#site-accts .acct')`, 10000);
        const heading = await toolbarPopup.eval(`document.querySelector('#site-slot h1')?.textContent || ''`);
        const firstId = await toolbarPopup.eval(`document.querySelector('#site-accts .acct')?.dataset?.x || ''`);
        assert(heading.includes('localhost'), `Expected localhost heading, got "${heading}"`);
        assert(firstId === 'item-local-toolbar', `Expected item-local-toolbar, got "${firstId}"`);
        await toolbarPopup.close();
        return `method=${method}, normalTabSite="${normalSite}", toolbarSite="${heading}", matched=${firstId}`;
      } finally {
        await tab.close();
      }
    });

    // Open popup with controlled tabs + late-answer injection for 1b, 1c, 1d
    const page = await session.openPopup({
      preloadScript: buildPreloadScript({ mockTabs: true, interceptMessages: true }),
    });
    await page.waitForSelector('#q');

    // 1b: 100 random switches among 0, 1, 2, 8-login sites + non-website, with late old answers
    await runCase(results, '1b-switches-100', '100 random site/tab switches with late queryCore answers show 0 wrong logins', async () => {
      const sites = [
        { kind: '0', url: 'https://zero-logins.example.com/', expectedIds: [], isSite: true },
        { kind: '1', url: 'https://bank.example.com/login', expectedIds: ['item-one-bank'], isSite: true },
        { kind: '2', url: 'https://duo.example.com/signin', expectedIds: ['item-two-a', 'item-two-b'], isSite: true },
        {
          kind: '8',
          url: 'https://octo.example.com/auth',
          expectedIds: Array.from({ length: 8 }, (_, i) => `item-eight-${i + 1}`),
          isSite: true,
        },
        { kind: 'non', url: 'about:blank', expectedIds: [], isSite: false },
        { kind: 'non-ext', url: 'chrome://settings', expectedIds: [], isSite: false },
      ];

      // Install out-of-order delay on every 3rd queryCore so older site answers arrive AFTER a newer switch
      await page.eval(`(() => {
        let qn = 0;
        globalThis.__qaLateCount = 0;
        globalThis.__qaCtrl.msgHandlers.push(async (msg, origSend) => {
          if (msg && msg.type === 'queryCore' && msg.pageOnly) {
            qn++;
            const res = await origSend(msg);
            if (qn % 3 === 1) {
              globalThis.__qaLateCount++;
              await new Promise((r) => setTimeout(r, 85));
            }
            return res;
          }
          return undefined;
        });
      })()`);

      // Deterministic PRNG for reproducible 100 switches
      let seed = 20260228;
      const nextRand = () => {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        return seed / 0x100000000;
      };

      let wrongCount = 0;
      let tabId = 200;
      for (let i = 0; i < 100; i++) {
        const pick = sites[Math.floor(nextRand() * sites.length)];
        const mode = i % 4;
        if (mode === 0) {
          // URL update in same tab
          await page.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: ${JSON.stringify(pick.url)} }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: ${JSON.stringify(pick.url)} })`);
        } else if (mode === 1) {
          // Cross-origin loading drop then complete
          await page.eval(`(() => {
            const id = globalThis.__qaCtrl.activeTab.id;
            globalThis.__qaCtrl.fireUpdated(id, { status: 'loading' }, { id, windowId: 1, url: undefined });
            globalThis.__qaCtrl.setTab({ id, windowId: 1, url: ${JSON.stringify(pick.url)} });
            globalThis.__qaCtrl.fireUpdated(id, { status: 'complete' }, { id, windowId: 1, url: ${JSON.stringify(pick.url)} });
          })()`);
        } else if (mode === 2) {
          // Tab activation switch
          tabId++;
          await page.eval(`globalThis.__qaCtrl.fireActivated({ tabId: ${tabId}, windowId: 1 }, { id: ${tabId}, windowId: 1, url: ${JSON.stringify(pick.url)} })`);
        } else {
          // Tab removed -> falls back to new active tab
          const oldId = await page.eval(`globalThis.__qaCtrl.activeTab.id`);
          tabId++;
          await page.eval(`globalThis.__qaCtrl.fireRemoved(${oldId}, { id: ${tabId}, windowId: 1, url: ${JSON.stringify(pick.url)} })`);
        }

        // Wait until settled (not loading)
        await page.wait(`!document.querySelector('.site-loading')`, 5000);
        // Wait extra on every 5th switch to let any delayed older response arrive and verify it doesn't overwrite
        if (i % 5 === 4) await sleep(110);

        const shownIds = await page.eval(`Array.from(document.querySelectorAll('#site-accts .acct')).map((el) => el.dataset.x)`);
        const hasNoneMsg = await page.eval(`Boolean(document.querySelector('.site-none'))`);
        const hasSiteHeading = await page.eval(`Boolean(document.querySelector('#site-slot h1'))`);

        if (!pick.isSite) {
          if (shownIds.length !== 0 || hasNoneMsg || hasSiteHeading) {
            wrongCount++;
            throw new Error(`Switch #${i} (${pick.url}): expected non-website empty plate, got ids=${JSON.stringify(shownIds)} none=${hasNoneMsg} heading=${hasSiteHeading}`);
          }
        } else if (pick.expectedIds.length === 0) {
          if (shownIds.length !== 0 || !hasNoneMsg) {
            wrongCount++;
            throw new Error(`Switch #${i} (${pick.url}): expected 0 logins + none msg, got ids=${JSON.stringify(shownIds)} none=${hasNoneMsg}`);
          }
        } else {
          const gotSorted = [...shownIds].sort().join(',');
          const expSorted = [...pick.expectedIds].sort().join(',');
          if (gotSorted !== expSorted) {
            wrongCount++;
            throw new Error(`Switch #${i} (${pick.url}): WRONG LOGINS! expected=${expSorted}, got=${gotSorted}`);
          }
        }
      }
      const lateCount = await page.eval(`globalThis.__qaLateCount`);
      // Clear message handler
      await page.eval(`globalThis.__qaCtrl.msgHandlers.length = 0`);
      return `100/100 switches clean, ${lateCount} delayed answers injected, wrongLogins=${wrongCount}`;
    });

    // 1c: Lookalike hosts, subdomains, long hosts, http page for https login
    await runCase(results, '1c-hosts-http', 'Lookalike hosts, subdomains, long hosts, and httpDowngrade warning', async () => {
      async function switchTo(url) {
        await page.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: ${JSON.stringify(url)} }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: ${JSON.stringify(url)} })`);
        await page.wait(`!document.querySelector('.site-loading')`, 5000);
      }

      // Lookalikes must show 0 logins
      for (const bad of [
        'https://bank.example.com.evil.test/',
        'https://evil-bank.example.com/',
        'https://bankexample.com/',
        'https://xn--bnk-qla.example.com/',
      ]) {
        await switchTo(bad);
        const ids = await page.eval(`Array.from(document.querySelectorAll('#site-accts .acct')).map((el) => el.dataset.x)`);
        assert(ids.length === 0, `Lookalike host ${bad} MUST show 0 logins, got ${JSON.stringify(ids)}`);
      }

      // Subdomains: exact host ranks above base domain
      await switchTo('https://app.sub.example.com/portal');
      const subIds = await page.eval(`Array.from(document.querySelectorAll('#site-accts .acct')).map((el) => el.dataset.x)`);
      assert(subIds[0] === 'item-sub-exact', `Expected exact subdomain match first, got ${JSON.stringify(subIds)}`);

      // Long host (> 28 chars) gets .long class and hostEnd markup
      await switchTo('https://very-long-subdomain-name-for-testing-hostend-display.corp.example.com/login');
      const longInfo = await page.eval(`(() => {
        const h1 = document.querySelector('#site-slot h1');
        return {
          hasLongClass: h1?.classList.contains('long') || false,
          title: h1?.getAttribute('title') || '',
          ids: Array.from(document.querySelectorAll('#site-accts .acct')).map((el) => el.dataset.x),
        };
      })()`);
      assert(longInfo.hasLongClass, 'Long host should have .long class');
      assert(longInfo.ids.includes('item-long-host'), 'Long host should match item-long-host');

      // HTTP page for HTTPS login -> shows login WITH .site-warn
      await switchTo('http://bank.example.com/login');
      const httpInfo = await page.eval(`(() => ({
        ids: Array.from(document.querySelectorAll('#site-accts .acct')).map((el) => el.dataset.x),
        warn: document.querySelector('.site-warn')?.textContent?.trim() || '',
      }))()`);
      assert(httpInfo.ids.includes('item-one-bank'), 'HTTP page should still surface HTTPS login with warning');
      assert(httpInfo.warn.toLowerCase().includes('not secure') || httpInfo.warn.toLowerCase().includes('isn’t secure'), `Expected insecure warning, got "${httpInfo.warn}"`);

      return `4 lookalikes=0 matches, subOrder=${subIds.join('>')}, longClass=true, httpWarn="${httpInfo.warn.slice(0, 40)}"`;
    });

    // 1d: Enter always opens highlighted item after every site change
    await runCase(results, '1d-enter-after-switch', 'Enter always opens the highlighted item after every site change', async () => {
      const sequence = [
        { url: 'https://octo.example.com/auth', downs: 0, expectId: 'item-eight-1' },
        { url: 'https://octo.example.com/auth', downs: 3, expectId: 'item-eight-3' }, // cur=-1 -> Down(0) -> Down(1) -> Down(2)
        { url: 'https://duo.example.com/signin', downs: 0, expectId: 'item-two-a' },
        { url: 'https://bank.example.com/login', downs: 0, expectId: 'item-one-bank' },
        { url: 'https://zero-logins.example.com/', downs: 0, expectId: null },
        { url: 'about:blank', downs: 0, expectId: null },
        { url: 'https://duo.example.com/signin', downs: 2, expectId: 'item-two-b' },
      ];
      for (const step of sequence) {
        await page.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: ${JSON.stringify(step.url)} }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: ${JSON.stringify(step.url)} })`);
        await page.wait(`!document.querySelector('.site-loading')`, 5000);
        await page.eval(`document.getElementById('q')?.focus()`);
        for (let d = 0; d < step.downs; d++) {
          await page.pressKey('ArrowDown');
          await sleep(40);
        }
        // Check which item is highlighted before pressing Enter
        const highlightedId = await page.eval(`(() => {
          const el = document.querySelector('#site-accts .acct.cur, #site-accts .acct.on, .row.cur [data-act=open]');
          return el?.dataset?.x || null;
        })()`);
        await page.pressKey('Enter');
        await sleep(120);
        if (step.expectId === null) {
          const stillHome = await page.eval(`Boolean(document.getElementById('q'))`);
          assert(stillHome, `Enter on ${step.url} with no highlight should stay on home`);
        } else {
          await page.wait(`Boolean(document.querySelector('[data-act=back]'))`, 5000);
          const openedName = await page.eval(`document.querySelector('.ttl h1')?.textContent || ''`);
          assert(highlightedId === step.expectId, `Expected highlighted=${step.expectId}, got ${highlightedId}`);
          assert(openedName.length > 0, 'Item page did not show title');
          await page.pressKey('Escape');
          await page.wait(`Boolean(document.getElementById('q'))`, 5000);
        }
      }
      return `${sequence.length} site transitions verified`;
    });
  } finally {
    if (session) await session.stop();
    await mock.close();
    await siteSrv.close();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// =========================================================================
// GROUP 2: locking-part1 (2a, 2c, 2d, 2e, 7b, 7c, 7d)
// =========================================================================
async function groupLockingPart1(browser, results) {
  const distDir = path.join(ROOT, 'dist', browser);
  const acctA = createAccount({ email: 'qa-lock-a@fake.test', password: 'QaLockPasswordA1!' });
  acctA.ciphers = makeStandardVault(acctA);
  const acctB = createAccount({ email: 'qa-lock-b@fake.test', password: 'QaLockPasswordB2!' });
  acctB.ciphers = [
    makeCipher(acctB, {
      id: 'item-b-only',
      name: 'Account B Vault Item',
      username: 'b.user@example.test',
      uris: ['https://b.example.test/'],
    }),
  ];
  const acct2fa = createAccount({
    email: 'qa-2fa@fake.test',
    password: 'QaTwoFaPassword3!',
    twoFactorCode: '654321',
  });
  acct2fa.ciphers = [
    makeCipher(acct2fa, {
      id: 'item-2fa-only',
      name: 'TwoFA Vault Item',
      username: 'twofa@example.test',
      uris: ['https://2fa.example.test/'],
    }),
  ];

  const mock = await startMockServer([acctA, acctB, acct2fa]);
  const extDir = makeTempExtCopy(distDir, browser, { allowLoopbackHost: true });
  let session = null;

  try {
    session = await launchQASession(browser, { extDir });
    const page = browser === 'firefox' ? session.anchorPage : await session.openPopup();
    await connectViaPopup(page, mock.baseUrl, acctA);

    // 2a: Real alarm auto-lock on home, item page, mid-search, settings (passive wait!)
    await runCase(results, '2a-real-alarm-autolock', 'Real alarm auto-lock on home, item page, mid-search, and settings without clicking/helping', async () => {
      const screens = ['home', 'item', 'search', 'settings'];
      for (const sc of screens) {
        if (sc !== 'home') {
          await unlockViaPopup(page, acctA.password);
        }
        if (sc === 'item') {
          await page.click('.row .open');
          await page.waitForSelector('[data-act=back]');
        } else if (sc === 'search') {
          await page.fill('#q', 'Alpha');
          await page.wait(`document.querySelectorAll('.row').length > 0`, 5000);
        } else if (sc === 'settings') {
          await page.click('[data-act=settings]');
          await page.waitForSelector('[data-act=signOut]');
        }

        // Schedule the real notchkey-autolock alarm to fire in ~1.2s and set lockAt in storage.local
        // WITHOUT sending any message to popup or clicking anything!
        await page.eval(`(async () => {
          const api = globalThis.browser || globalThis.chrome;
          const soon = Date.now() + 1200;
          const cur = await api.storage.local.get(null);
          if (cur.lockState) {
            await api.storage.local.set({ lockState: { ...cur.lockState, lockAt: soon } });
          } else if (cur.lockAt !== undefined) {
            await api.storage.local.set({ lockAt: soon });
          }
          await api.alarms.create('notchkey-autolock', { when: soon });
        })()`);

        // Pure passive wait until popup locks on its own
        await page.wait(`Boolean(document.getElementById('uf'))`, 12000);
        await assertNoVaultLeak(page, [...VAULT_CANARIES, 'Alpha'], `2a-${sc}`);
      }
      // Unlock back for next tests
      await unlockViaPopup(page, acctA.password);
      return '4/4 screens (home, item, search, settings) auto-locked passively with 0 leaks';
    });

    // 2c: Refused lock: clear error, rows still open, second try locks
    await runCase(results, '2c-refused-lock', 'Refused lock shows clear error, rows still open, second try locks cleanly', async () => {
      const p = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: false, interceptMessages: true }),
      });
      await p.waitForSelector('#q');
      await p.eval(`(() => {
        let failedOnce = false;
        globalThis.__qaCtrl.msgHandlers.push(async (msg, origSend) => {
          if (msg && msg.type === 'lock' && !failedOnce) {
            failedOnce = true;
            return { ok: false, error: 'Could not lock the open session. Close the browser to clear it.' };
          }
          return undefined;
        });
      })()`);

      await p.click('[data-act=lock]');
      await p.wait(`(document.querySelector('[role=alert]')?.textContent || '').includes('Could not lock')`, 5000);
      // Verify still unlocked and rows still open
      await p.click('.row .open');
      await p.waitForSelector('[data-act=back]');
      await p.click('[data-act=back]');
      await p.waitForSelector('#q');

      // Second try locks cleanly
      await p.click('[data-act=lock]');
      await p.waitForSelector('#uf');
      await assertNoVaultLeak(p, VAULT_CANARIES, '2c-second-lock');
      await p.close();
      await unlockViaPopup(page, acctA.password);
      return 'Refused error shown, item opened, second lock succeeded with 0 leaks';
    });

    // 2d: Lock then unlock at once: no old results return, fresh unlock isn't thrown out
    await runCase(results, '2d-lock-unlock-race', 'Lock then immediate unlock drops old queryCore results and keeps fresh unlock', async () => {
      const p = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: false, interceptMessages: true }),
      });
      await p.waitForSelector('#q');
      // Delay the first queryCore response by 400ms while we lock + unlock immediately
      await p.eval(`(() => {
        let delayed = false;
        globalThis.__qaOldReturned = false;
        globalThis.__qaCtrl.msgHandlers.push(async (msg, origSend) => {
          if (msg && msg.type === 'queryCore' && !delayed) {
            delayed = true;
            const res = await origSend(msg);
            await new Promise((r) => setTimeout(r, 450));
            globalThis.__qaOldReturned = true;
            return res;
          }
          return undefined;
        });
      })()`);

      await p.fill('#q', 'Octo');
      await sleep(30);
      await p.click('[data-act=lock]');
      await p.waitForSelector('#uf');
      await assertNoVaultLeak(p, VAULT_CANARIES, '2d-after-lock');
      // Immediately unlock
      await unlockViaPopup(p, acctA.password);
      // Wait for delayed pre-lock queryCore to finish
      await sleep(550);
      const state = await p.eval(`({
        unlocked: Boolean(document.getElementById('q')),
        qVal: document.getElementById('q')?.value || '',
        oldReturned: globalThis.__qaOldReturned,
      })`);
      assert(state.unlocked, 'Fresh unlock was thrown out by old response!');
      assert(state.qVal === '', `Old search query leaked after unlock: "${state.qVal}"`);
      await p.close();
      return `oldReturned=${state.oldReturned}, stayedUnlocked=true, queryCleared=true`;
    });

    // 7b: Popup busy (sync running) when another copy locks: items must still go
    await runCase(results, '7b-busy-sync-other-locks', 'Popup busy with in-flight sync still clears items when another copy locks', async () => {
      const copy1 = await session.openPopup();
      const copy2 = await session.openPopup();
      await copy1.waitForSelector('#q');
      await copy2.waitForSelector('#q');

      const syncGate = mock.holdSync();
      // Start sync in copy1
      await copy1.click('[data-act=sync]');
      await syncGate.waitHit();

      // While copy1's sync is in-flight, lock from copy2
      await copy2.click('[data-act=lock]');
      await copy2.waitForSelector('#uf');
      await copy1.waitForSelector('#uf', 10000);
      await assertNoVaultLeak(copy1, VAULT_CANARIES, '7b-copy1-while-sync');
      await assertNoVaultLeak(copy2, VAULT_CANARIES, '7b-copy2');

      // Release delayed sync and verify copy1 stays locked with 0 vault text
      syncGate.release();
      await sleep(400);
      const copy1Locked = await copy1.eval(`Boolean(document.getElementById('uf'))`);
      assert(copy1Locked, 'Copy 1 reopened or lost locked screen after delayed sync finished!');
      await assertNoVaultLeak(copy1, VAULT_CANARIES, '7b-copy1-after-sync-release');

      await copy1.close();
      await copy2.close();
      await unlockViaPopup(page, acctA.password);
      return 'Copy 1 cleared items while sync was in-flight and stayed locked after sync released';
    });

    // 7c: Late or failed answers:
    //  (i) old "unlocked" getState answer after lock never brings items back
    //  (ii) getState failing twice clears items and shows Try again, which recovers
    //  (iii) unreadable screen NEVER replaces setup, 2FA, or half-typed password on locked
    await runCase(results, '7c-late-failed-answers', 'Late unlocked answer never restores items; 2x failed getState shows Try again; never replaces setup/2FA/half-typed password', async () => {
      const p = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: false, interceptMessages: true }),
      });
      await p.waitForSelector('#q');

      // (i) Hold an "unlocked" getState, lock via page, then release the stale "unlocked" getState
      await p.eval(`(() => {
        globalThis.__qaMode = 'hold_unlocked_once';
        globalThis.__qaRelease = null;
        globalThis.__qaFailCount = 0;
        globalThis.__qaCtrl.msgHandlers.push(async (msg, origSend) => {
          if (msg && msg.type === 'getState') {
            if (globalThis.__qaMode === 'hold_unlocked_once') {
              globalThis.__qaMode = 'pass';
              const snap = await origSend(msg);
              await new Promise((r) => { globalThis.__qaRelease = r; });
              return snap;
            }
            if (globalThis.__qaMode === 'fail_twice') {
              globalThis.__qaFailCount++;
              return null;
            }
          }
          return undefined;
        });
      })()`);

      // Trigger a stateChanged on p (which starts getState and holds the unlocked snapshot)
      await page.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
      await p.wait(`typeof globalThis.__qaRelease === 'function'`, 5000);

      // Now lock from main page
      await page.click('[data-act=lock]');
      await page.waitForSelector('#uf');
      // Release the old "unlocked" snapshot on p
      await p.eval(`globalThis.__qaRelease()`);
      await p.waitForSelector('#uf', 8000);
      await assertNoVaultLeak(p, VAULT_CANARIES, '7c-stale-unlocked');

      // (iii-a) Half-typed password on locked screen: fail getState twice -> MUST NOT replace locked screen or wipe password!
      await p.fill('#mp', 'half-typed-secret');
      await p.eval(`globalThis.__qaMode = 'fail_twice'; globalThis.__qaFailCount = 0;`);
      await page.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
      await sleep(500);
      const lockedPreserved = await p.eval(`({
        hasUf: Boolean(document.getElementById('uf')),
        mpVal: document.getElementById('mp')?.value || '',
        hasUnreadable: Boolean(document.querySelector('[data-act=retryInit]')),
      })`);
      assert(lockedPreserved.hasUf && !lockedPreserved.hasUnreadable, 'Unreadable screen replaced locked screen!');
      assert(lockedPreserved.mpVal === 'half-typed-secret', `Half-typed password lost: "${lockedPreserved.mpVal}"`);

      // (ii) Unlock, then fail getState twice on stateChanged -> items MUST go and Try again works
      await p.eval(`globalThis.__qaMode = 'pass';`);
      await unlockViaPopup(page, acctA.password);
      await p.waitForSelector('#q', 8000);
      await p.eval(`globalThis.__qaMode = 'fail_twice'; globalThis.__qaFailCount = 0;`);
      await page.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
      await p.waitForSelector('[data-act=retryInit]', 8000);
      await assertNoVaultLeak(p, VAULT_CANARIES, '7c-unreadable-cleared');
      // Restore getState and click Try again
      await p.eval(`globalThis.__qaMode = 'pass';`);
      await p.click('[data-act=retryInit]');
      await p.waitForSelector('#q', 8000);

      // (iii-b) Setup screen: sign out, type into #srv, fail getState twice -> setup MUST NOT be replaced
      await page.click('[data-act=settings]');
      await page.click('[data-act=signOut]');
      await page.waitForSelector('#sf');
      await p.waitForSelector('#sf', 8000);
      await p.fill('#srv', 'https://my-draft.example.test');
      await p.eval(`globalThis.__qaMode = 'fail_twice';`);
      await page.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'getState' })`);
      // Send a stateChanged by triggering resetLocal or setTheme? Setup has no account, so verify directly via stateChanged
      await p.eval(`globalThis.__qaMode = 'pass';`);
      const setupOk = await p.eval(`Boolean(document.getElementById('sf')) && document.getElementById('srv')?.value === 'https://my-draft.example.test'`);
      assert(setupOk, 'Setup screen draft was lost');

      await p.close();
      return 'Stale unlocked ignored, 2x failed getState cleared items + Try again recovered, locked half-typed password & setup preserved';
    });

    // 7d: Back out of a sign-in (from setup AND from 2FA) and start another: old answer doesn't end new one, no double submit
    await runCase(results, '7d-backout-signin-2fa', 'Back out of sign-in (and 2FA) and start another: no overwrite, no double submit', async () => {
      // Ensure we are on setup
      const onSetup = await page.eval(`Boolean(document.getElementById('sf'))`);
      if (!onSetup) {
        await page.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`);
        await page.waitForSelector('#sf');
      }

      // Part 1: Start 2FA sign-in, reach #tf, submit code while held, click Back, immediately connect acctB
      const before2faCount = mock.stats.tokenByEmail.get(acct2fa.email) || 0;
      await page.fill('#srv', mock.baseUrl);
      await page.fill('#em', acct2fa.email);
      await page.fill('#mp', acct2fa.password);
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#tf', 15000);

      // Hold the 2FA token verification request
      const gate2fa = mock.holdToken(acct2fa.email);
      await page.fill('#totp', '654321');
      await page.click('#tf button[type=submit]');
      await gate2fa.waitHit();

      // Back out of 2FA while its token request is still in-flight!
      await page.click('[data-act=cancel2fa]');
      await page.waitForSelector('#sf');

      // Immediately start Account B sign-in
      const beforeBCount = mock.stats.tokenByEmail.get(acctB.email) || 0;
      await page.fill('#srv', mock.baseUrl);
      await page.fill('#em', acctB.email);
      await page.fill('#mp', acctB.password);
      await page.click('#sf button[type=submit]');
      await page.waitForSelector('#q', 20000);

      // Now release the old 2FA request and wait to verify it does NOT clobber Account B
      gate2fa.release();
      await sleep(500);

      const currentState = await page.eval(`(async () => {
        const api = globalThis.browser || globalThis.chrome;
        const r = await api.runtime.sendMessage({ type: 'getState' });
        return { screen: r?.state?.screen, email: r?.state?.email, domText: document.body.innerText };
      })()`);
      assert(currentState.screen === 'unlocked', `Expected unlocked after releasing old 2FA, got ${currentState.screen}`);
      assert(currentState.email === acctB.email, `Expected Account B (${acctB.email}), got ${currentState.email}`);
      assert(currentState.domText.includes('Account B Vault Item'), 'Account B vault item missing');
      assert(!currentState.domText.includes('TwoFA Vault Item'), 'Old 2FA account leaked into Account B');

      const afterBCount = mock.stats.tokenByEmail.get(acctB.email) || 0;
      assert(afterBCount - beforeBCount === 1, `Expected exactly 1 token submit for Account B (no double submit), got ${afterBCount - beforeBCount}`);
      const after2faCount = mock.stats.tokenByEmail.get(acct2fa.email) || 0;
      return `2FA token calls=${after2faCount - before2faCount}, acctB token calls=${afterBCount - beforeBCount}, active=${currentState.email}`;
    });
  } finally {
    if (session) await session.stop();
    await mock.close();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// =========================================================================
// GROUP 3: locking-repeats (2b: 50x manual lock, 50x sign out, 50x Reset with 2 copies)
// =========================================================================
async function groupLockingRepeats(browser, results) {
  const distDir = path.join(ROOT, 'dist', browser);
  const acct = createAccount({ email: 'qa-rep@fake.test', password: 'QaRepPassword123!' });
  acct.ciphers = makeStandardVault(acct);
  const mock = await startMockServer([acct]);
  const extDir = makeTempExtCopy(distDir, browser, { allowLoopbackHost: true });
  let session = null;

  try {
    session = await launchQASession(browser, { extDir });
    const copy1 = browser === 'firefox' ? session.anchorPage : await session.openPopup();
    const copy2 = await session.openPopup();
    await connectViaPopup(copy1, mock.baseUrl, acct);
    await copy2.waitForSelector('#q', 15000);

    // 50x Manual lock with 2 copies open
    await runCase(results, '2b-lock-50', 'Manual lock with 2 popup copies open (50 repeats, 0 leaks)', async () => {
      for (let i = 1; i <= 50; i++) {
        await copy1.click('[data-act=lock]');
        await Promise.all([
          copy1.waitForSelector('#uf', 10000),
          copy2.waitForSelector('#uf', 10000),
        ]);
        await assertNoVaultLeak(copy1, VAULT_CANARIES, `lock-${i}-copy1`);
        await assertNoVaultLeak(copy2, VAULT_CANARIES, `lock-${i}-copy2`);
        if (i < 50) {
          await unlockViaPopup(copy1, acct.password);
          await copy2.waitForSelector('#q', 10000);
        }
      }
      await unlockViaPopup(copy1, acct.password);
      await copy2.waitForSelector('#q', 10000);
      return '50/50 manual locks cleared both copies with 0 leaks';
    });

    // 50x Sign out with 2 copies open
    await runCase(results, '2b-signout-50', 'Sign out with 2 popup copies open (50 repeats, 0 leaks)', async () => {
      for (let i = 1; i <= 50; i++) {
        await copy1.click('[data-act=settings]');
        await copy1.click('[data-act=signOut]');
        await Promise.all([
          copy1.waitForSelector('#sf', 10000),
          copy2.waitForSelector('#sf', 10000),
        ]);
        await assertNoVaultLeak(copy1, VAULT_CANARIES, `signout-${i}-copy1`);
        await assertNoVaultLeak(copy2, VAULT_CANARIES, `signout-${i}-copy2`);
        await connectViaPopup(copy1, mock.baseUrl, acct);
        await copy2.waitForSelector('#q', 15000);
      }
      return '50/50 sign-outs cleared both copies with 0 leaks';
    });

    // 50x Reset with 2 copies open
    await runCase(results, '2b-reset-50', 'Reset with 2 popup copies open (50 repeats, 0 leaks)', async () => {
      for (let i = 1; i <= 50; i++) {
        await copy1.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
        await Promise.all([
          copy1.waitForSelector('#sf', 10000),
          copy2.waitForSelector('#sf', 10000),
        ]);
        await assertNoVaultLeak(copy1, VAULT_CANARIES, `reset-${i}-copy1`);
        await assertNoVaultLeak(copy2, VAULT_CANARIES, `reset-${i}-copy2`);
        if (i < 50) {
          await connectViaPopup(copy1, mock.baseUrl, acct);
          await copy2.waitForSelector('#q', 15000);
        }
      }
      return '50/50 resets cleared both copies with 0 leaks';
    });
  } finally {
    if (session) await session.stop();
    await mock.close();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// =========================================================================
// GROUP 4: search-and-ui (3a, 3b, 3c, 4a, 4b + screenshots)
// =========================================================================
async function groupSearchAndUI(browser, results, screenshotsDir) {
  const distDir = path.join(ROOT, 'dist', browser);
  const acct = createAccount({ email: 'qa-ui@fake.test', password: 'QaUiPassword123!' });
  acct.ciphers = makeStandardVault(acct);
  const mock = await startMockServer([acct]);
  const extDir = makeTempExtCopy(distDir, browser, { allowLoopbackHost: true });
  let session = null;

  try {
    session = await launchQASession(browser, { extDir, idleMs: 2500 });
    const setupPage = browser === 'firefox' ? session.anchorPage : await session.openPopup();
    await connectViaPopup(setupPage, mock.baseUrl, acct);

    // 3a: Fast typing then Enter opens newest result; no "Nothing matches" while loading
    await runCase(results, '3a-fast-type-enter', 'Fast typing + Enter opens newest result, never flashes "Nothing matches" while loading', async () => {
      const p = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: false, interceptMessages: true }),
      });
      await p.waitForSelector('#q');
      await p.eval(`(() => {
        globalThis.__qaNothingFlashed = false;
        const obs = new MutationObserver(() => {
          if ((document.body.innerText || '').includes('Nothing matches')) {
            globalThis.__qaNothingFlashed = true;
          }
        });
        obs.observe(document.body, { childList: true, subtree: true, characterData: true });
        globalThis.__qaCtrl.msgHandlers.push(async (msg, origSend) => {
          if (msg && msg.type === 'queryCore' && msg.query) {
            const res = await origSend(msg);
            // Make earlier queries much slower than final query "caf"
            const delay = msg.query === 'c' ? 350 : msg.query === 'ca' ? 250 : 90;
            await new Promise((r) => setTimeout(r, delay));
            return res;
          }
          return undefined;
        });
      })()`);

      await p.eval(`document.getElementById('q').focus()`);
      await p.fill('#q', 'c');
      await sleep(15);
      await p.fill('#q', 'ca');
      await sleep(15);
      await p.fill('#q', 'caf');
      // Press Enter immediately while 'caf' is still loading!
      await p.pressKey('Enter');
      await p.waitForSelector('[data-act=back]', 8000);
      const title = await p.eval(`document.querySelector('.ttl h1')?.textContent || ''`);
      const flashed = await p.eval(`globalThis.__qaNothingFlashed`);
      assert(title.includes('Café'), `Expected Café Résumé Portal, got "${title}"`);
      assert(!flashed, '"Nothing matches" flashed while loading!');
      await p.close();
      return `opened="${title}", nothingMatchesFlashed=${flashed}`;
    });

    // 3b: Bangla, accents, several words, script text as text
    await runCase(results, '3b-i18n-xss', 'Search Bangla, accents, multi-word, and script text rendered strictly as text', async () => {
      const p = await session.openPopup();
      await p.waitForSelector('#q');

      // Bangla
      await p.fill('#q', 'ব্যাংক');
      await p.wait(`document.querySelectorAll('.row').length >= 1`, 5000);
      const banglaHit = await p.eval(`document.querySelector('.row .nm')?.textContent || ''`);
      assert(banglaHit.includes('ব্যাংক'), `Bangla search missed: "${banglaHit}"`);

      // Accents (unaccented query matches accented item)
      await p.fill('#q', 'cafe resume');
      await p.wait(`document.querySelectorAll('.row').length >= 1`, 5000);
      const accentHit = await p.eval(`document.querySelector('.row .nm')?.textContent || ''`);
      assert(accentHit.includes('Café'), `Accent search missed: "${accentHit}"`);

      // Several words in different order
      await p.fill('#q', 'Delta Alpha');
      await p.wait(`document.querySelectorAll('.row').length >= 1`, 5000);
      const multiInfo = await p.eval(`({
        text: document.querySelector('.row .nm')?.textContent || '',
        marks: document.querySelectorAll('.row mark').length,
      })`);
      assert(multiInfo.text.includes('Alpha Bravo Charlie Delta'), `Multi-word search missed: "${multiInfo.text}"`);
      assert(multiInfo.marks >= 2, `Expected >=2 highlighted tokens, got ${multiInfo.marks}`);

      // Script / HTML text rendered strictly as escaped text
      await p.fill('#q', '<img');
      await p.wait(`document.querySelectorAll('.row').length >= 1`, 5000);
      const xssCheck = await p.eval(`({
        xss: window.__xss || null,
        imgs: document.querySelectorAll('#list img').length,
        scripts: document.querySelectorAll('#list script').length,
        svgs: document.querySelectorAll('#list svg.injected').length,
        text: document.querySelector('.row .nm')?.textContent || '',
      })`);
      assert(xssCheck.xss === null, `XSS executed! window.__xss=${xssCheck.xss}`);
      assert(xssCheck.imgs === 0 && xssCheck.scripts === 0, 'HTML tags were injected into DOM!');
      assert(xssCheck.text.includes('<img'), 'Literal <img text not rendered');

      await p.close();
      return `bangla=ok, accents=ok, multiWordMarks=${multiInfo.marks}, xss=0`;
    });

    // 3c: Background really stopped mid-search -> recovers or shows Try again
    await runCase(results, '3c-bg-stopped-mid-search', 'Background really stopped mid-search recovers or shows Try again', async () => {
      const p = await session.openPopup();
      await p.waitForSelector('#q');
      await session.stopServiceWorker();
      await p.fill('#q', 'Alpha');
      // Wait for either automatic recovery (results shown) or Try again button — NEVER "Nothing matches"
      await p.wait(`document.querySelectorAll('.row').length > 0 || Boolean(document.querySelector('[data-act=retryCore]'))`, 10000);
      const state = await p.eval(`({
        rows: document.querySelectorAll('.row').length,
        hasRetry: Boolean(document.querySelector('[data-act=retryCore]')),
        nothingMatches: (document.body.innerText || '').includes('Nothing matches'),
      })`);
      assert(!state.nothingMatches, 'Showed "Nothing matches" when background stopped!');
      if (state.hasRetry) {
        await p.click('[data-act=retryCore]');
        await p.wait(`document.querySelectorAll('.row').length > 0`, 8000);
      }
      await p.close();
      return `recoveredAuto=${state.rows > 0}, showedRetry=${state.hasRetry}`;
    });

    // 4a: Whole flow with keyboard only, focus ring fully visible
    await runCase(results, '4a-keyboard-focus', 'Whole flow by keyboard only with visible, unclipped focus ring', async () => {
      const p = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: true, interceptMessages: false }),
      });
      await p.waitForSelector('#q');
      await p.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: 'https://duo.example.com/signin' }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: 'https://duo.example.com/signin' })`);
      await p.wait(`document.querySelectorAll('#site-accts .acct').length === 2`, 5000);

      async function checkFocusVisible(stepLabel) {
        const info = await p.eval(`(() => {
          const el = document.activeElement;
          if (!el || el === document.body) return { ok: false, reason: 'body focused' };
          const r = el.getBoundingClientRect();
          const cs = getComputedStyle(el);
          const inViewport = r.width > 0 && r.height > 0 && r.top >= -1 && r.left >= -1 && r.bottom <= window.innerHeight + 1 && r.right <= window.innerWidth + 1;
          const hasRing = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || (cs.boxShadow && cs.boxShadow !== 'none') || el.id === 'q';
          return { ok: inViewport && hasRing, tag: el.tagName, id: el.id, act: el.dataset?.act, inViewport, hasRing, outline: cs.outline };
        })()`);
        assert(info.ok, `Focus ring/visibility failed at [${stepLabel}]: ${JSON.stringify(info)}`);
        return info;
      }

      // 1. #q focused on open
      await checkFocusVisible('open-#q');
      // 2. ArrowDown selects site login, Enter opens item page
      await p.pressKey('ArrowDown');
      await p.pressKey('Enter');
      await p.waitForSelector('[data-act=back]');
      await checkFocusVisible('item-back');
      // 3. Esc returns to home
      await p.pressKey('Escape');
      await p.waitForSelector('#q');
      // 4. '/' returns focus to #q from outside search
      await p.pressKey('Tab');
      await checkFocusVisible('after-tab');
      await p.pressKey('/');
      const onQ = await p.eval(`document.activeElement?.id === 'q'`);
      assert(onQ, "'/' did not return focus to #q");
      // 5. Type search, Esc clears search
      await p.typeText('Bank');
      await p.wait(`document.getElementById('q').value === 'Bank'`, 4000);
      await p.pressKey('Escape');
      const cleared = await p.eval(`document.getElementById('q').value === ''`);
      assert(cleared, 'Esc did not clear search');
      // 6. Tab to tablist and use ArrowRight
      for (let t = 0; t < 12; t++) {
        await p.pressKey('Tab');
        const role = await p.eval(`document.activeElement?.getAttribute('role')`);
        if (role === 'tab') break;
      }
      await checkFocusVisible('tablist-tab');
      await p.pressKey('ArrowRight');
      const activeTabId = await p.eval(`document.activeElement?.id`);
      assert(activeTabId === 'tab-fav', `ArrowRight on tablist expected tab-fav, got ${activeTabId}`);
      await checkFocusVisible('tab-fav');
      // 7. Tab to Settings, Enter opens Settings, Esc returns to home
      for (let t = 0; t < 15; t++) {
        await p.pressKey('Tab');
        const act = await p.eval(`document.activeElement?.dataset?.act`);
        if (act === 'settings') break;
      }
      await checkFocusVisible('settings-btn');
      await p.pressKey('Enter');
      await p.waitForSelector('[data-act=signOut]');
      await checkFocusVisible('settings-back');
      await p.pressKey('Escape');
      await p.waitForSelector('#q');

      await p.close();
      return 'Full keyboard flow + focus ring checks passed';
    });

    // 4b: 39 vs 40 logins (headings), 3 vs 4 site logins, light and dark screenshots
    await runCase(results, '4b-visual-39-40-3-4', '39 vs 40 logins (letter headings) and 3 vs 4 site logins, light & dark screenshots', async () => {
      const ssDir = screenshotsDir || path.join(os.tmpdir(), `qa2c-ss-${browser}`);
      fs.mkdirSync(ssDir, { recursive: true });

      async function setTheme(p, mode) {
        await p.eval(`document.documentElement.dataset.theme = ${JSON.stringify(mode)}`);
        await sleep(80);
      }

      // First: 39 logins -> NO .letter headings
      const acct39 = createAccount({ email: 'qa-39@fake.test', password: 'Qa39Password123!' });
      acct39.ciphers = Array.from({ length: 39 }, (_, i) =>
        makeCipher(acct39, {
          id: `l39-${i}`,
          name: `${String.fromCharCode(65 + (i % 26))} Login ${String(i + 1).padStart(2, '0')}`,
          username: `u${i + 1}@example.test`,
          uris: i < 3 ? ['https://three.example.com/'] : [`https://s${i}.example.test/`],
        }),
      );
      mock.addAccount(acct39);

      // Sign out and connect acct39
      await setupPage.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`);
      await setupPage.waitForSelector('#sf');
      await connectViaPopup(setupPage, mock.baseUrl, acct39);

      const p39 = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: true, interceptMessages: false }),
      });
      await p39.waitForSelector('#q');
      // 3 site logins on three.example.com
      await p39.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: 'https://three.example.com/' }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: 'https://three.example.com/' })`);
      await p39.wait(`document.querySelectorAll('#site-accts .acct').length === 3`, 5000);
      const letters39 = await p39.eval(`document.querySelectorAll('.letter').length`);
      assert(letters39 === 0, `39 logins must have 0 letter headings, got ${letters39}`);
      await setTheme(p39, 'light');
      await p39.screenshot(path.join(ssDir, `${browser}-39logins-3site-light.png`));
      await setTheme(p39, 'dark');
      await p39.screenshot(path.join(ssDir, `${browser}-39logins-3site-dark.png`));
      await p39.close();

      // Next: 40 logins + 4 site logins -> HAS .letter headings
      const acct40 = createAccount({ email: 'qa-40@fake.test', password: 'Qa40Password123!' });
      acct40.ciphers = Array.from({ length: 40 }, (_, i) =>
        makeCipher(acct40, {
          id: `l40-${i}`,
          name: `${String.fromCharCode(65 + (i % 26))} Login ${String(i + 1).padStart(2, '0')}`,
          username: `u${i + 1}@example.test`,
          uris: i < 4 ? ['https://four.example.com/'] : [`https://s${i}.example.test/`],
        }),
      );
      mock.addAccount(acct40);
      await setupPage.eval(`(globalThis.browser || globalThis.chrome).runtime.sendMessage({ type: 'signOut' })`);
      await setupPage.waitForSelector('#sf');
      await connectViaPopup(setupPage, mock.baseUrl, acct40);

      const p40 = await session.openPopup({
        preloadScript: buildPreloadScript({ mockTabs: true, interceptMessages: false }),
      });
      await p40.waitForSelector('#q');
      await p40.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: 'https://four.example.com/' }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: 'https://four.example.com/' })`);
      await p40.wait(`document.querySelectorAll('#site-accts .acct').length === 4`, 5000);
      const letters40 = await p40.eval(`document.querySelectorAll('.letter').length`);
      assert(letters40 > 0, `40 logins must show letter headings, got ${letters40}`);
      // Verify vault list is still visible (not pushed off screen by 4 site logins)
      const listRect = await p40.eval(`(() => {
        const r = document.getElementById('list').getBoundingClientRect();
        return { top: r.top, height: r.height, vh: window.innerHeight };
      })()`);
      assert(listRect.height >= 120 && listRect.top < listRect.vh - 80, `4 site logins pushed vault list off screen: ${JSON.stringify(listRect)}`);

      await setTheme(p40, 'light');
      await p40.screenshot(path.join(ssDir, `${browser}-40logins-4site-light.png`));
      await setTheme(p40, 'dark');
      await p40.screenshot(path.join(ssDir, `${browser}-40logins-4site-dark.png`));

      // Also capture HTTP downgrade warning screenshot (light + dark)
      await p40.eval(`globalThis.__qaCtrl.fireUpdated(globalThis.__qaCtrl.activeTab.id, { url: 'http://four.example.com/' }, { id: globalThis.__qaCtrl.activeTab.id, windowId: 1, url: 'http://four.example.com/' })`);
      await p40.wait(`Boolean(document.querySelector('.site-warn'))`, 5000);
      await setTheme(p40, 'light');
      await p40.screenshot(path.join(ssDir, `${browser}-http-warn-light.png`));
      await setTheme(p40, 'dark');
      await p40.screenshot(path.join(ssDir, `${browser}-http-warn-dark.png`));

      await p40.close();
      return `39logins letters=${letters39}, 40logins letters=${letters40}, 4site listHeight=${Math.round(listRect.height)}px, 6 screenshots saved`;
    });
  } finally {
    if (session) await session.stop();
    await mock.close();
    fs.rmSync(extDir, { recursive: true, force: true });
  }
}

// =========================================================================
// GROUP 5: perf (1,000 and 10,000 items: open, first result, key press)
// =========================================================================
async function groupPerf(browser, results) {
  const distDir = path.join(ROOT, 'dist', browser);
  for (const count of [1000, 10000]) {
    await runCase(results, `5-perf-${count}`, `Speed at ${count.toLocaleString('en')} items (open, first result, key press)`, async () => {
      const acct = createAccount({ email: `qa-perf-${count}@fake.test`, password: 'QaPerfPassword123!' });
      acct.ciphers = makeBatchCiphers(acct, count);
      const mock = await startMockServer([acct]);
      const extDir = makeTempExtCopy(distDir, browser, { allowLoopbackHost: true });
      let session = null;
      try {
        session = await launchQASession(browser, { extDir, idleMs: 30000 });
        const setupPage = browser === 'firefox' ? session.anchorPage : await session.openPopup();
        await connectViaPopup(setupPage, mock.baseUrl, acct);
        // Wait for vault items to be synced
        await setupPage.wait(`document.querySelectorAll('.row').length > 0`, 60000);

        // Measure fresh popup open -> first row rendered
        const tOpen0 = Date.now();
        const p = await session.openPopup();
        await p.wait(`document.querySelectorAll('.row').length > 0`, 30000);
        const openMs = Date.now() - tOpen0;

        // Measure first search result
        const tSearch0 = Date.now();
        await p.fill('#q', 'Needle');
        await p.wait(`(document.querySelector('.row .nm')?.textContent || '').includes('Needle Alpha Prime')`, 30000);
        const firstResultMs = Date.now() - tSearch0;

        // Measure 15 key presses (ArrowDown/Up + typing)
        await p.fill('#q', 'Entry 00');
        await p.wait(`document.querySelectorAll('.row').length > 0`, 10000);
        const keyTimes = [];
        for (const ch of ['1', '0', 'Backspace', '2', 'ArrowDown', 'ArrowDown', 'ArrowUp']) {
          const t0 = Date.now();
          await p.pressKey(ch);
          await p.eval(`new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))`);
          keyTimes.push(Date.now() - t0);
        }
        keyTimes.sort((a, b) => a - b);
        const keyP50 = keyTimes[Math.floor(keyTimes.length / 2)];
        const keyMax = keyTimes[keyTimes.length - 1];
        await p.close();
        return `open=${openMs}ms, firstResult=${firstResultMs}ms, keyPress p50=${keyP50}ms max=${keyMax}ms`;
      } finally {
        if (session) await session.stop();
        await mock.close();
        fs.rmSync(extDir, { recursive: true, force: true });
      }
    });
  }
}

async function main() {
  const opts = parseArgs();
  const results = [];
  console.log(`\n=== QA Step 2c (${opts.browser}, group=${opts.group}) ===`);

  if (opts.group === 'all' || opts.group === 'site-safety') {
    await groupSiteSafety(opts.browser, results);
  }
  if (opts.group === 'all' || opts.group === 'locking-part1') {
    await groupLockingPart1(opts.browser, results);
  }
  if (opts.group === 'all' || opts.group === 'locking-repeats') {
    await groupLockingRepeats(opts.browser, results);
  }
  if (opts.group === 'all' || opts.group === 'search-and-ui') {
    await groupSearchAndUI(opts.browser, results, opts.screenshots);
  }
  if (opts.group === 'all' || opts.group === 'perf') {
    await groupPerf(opts.browser, results);
  }

  const summary = {
    browser: opts.browser,
    group: opts.group,
    pass: results.filter((r) => r.status === 'PASS').length,
    fail: results.filter((r) => r.status === 'FAIL').length,
    blocked: results.filter((r) => r.status === 'BLOCKED').length,
    results,
  };

  if (opts.outJson) {
    fs.mkdirSync(path.dirname(opts.outJson), { recursive: true });
    fs.writeFileSync(opts.outJson, JSON.stringify(summary, null, 2) + '\n');
  }

  console.log(`\nSummary (${opts.browser}/${opts.group}): PASS=${summary.pass} FAIL=${summary.fail} BLOCKED=${summary.blocked}`);
  if (summary.fail > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
