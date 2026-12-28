// Captures real Chrome & Firefox screenshots of:
// 1. A real Vaultwarden org-shared item in the list, in search (real title vs "Can’t read"), and on its page.
// 2. Real unhooked dark-mode detail page (with popup reloaded after setTheme('dark')).
import fs from 'node:fs';
import path from 'node:path';
import { sleep } from './test-browsers.mjs';
import { launchBrowserSession, prepareTempExtension } from './qa/qa2d1-harness.mjs';
import { randomBase32Secret, randomPassword, randomToken } from './qa/qa2d1-totp.mjs';
import {
  createVwCipher,
  registerVwAccount,
  tryCreateRealSharedHiddenCipher,
  waitForVaultwarden,
} from './qa/qa2d1-vw.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

function parseArgs() {
  const args = process.argv.slice(2);
  const out = {
    browser: 'chrome',
    vwUrl: process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080',
    screenshots: 'qa-shots',
    outJson: 'qa-shots/summary.json',
  };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--browser') out.browser = args[++i];
    else if (args[i] === '--vw-url') out.vwUrl = args[++i];
    else if (args[i] === '--screenshots') out.screenshots = args[++i];
    else if (args[i] === '--out') out.outJson = args[++i];
  }
  return out;
}

async function connectPopup(page, serverUrl, acct) {
  await page.waitForSelector('#sf');
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  await page.wait('Boolean(document.getElementById("q"))', 25000);
}

async function main() {
  const opts = parseArgs();
  await waitForVaultwarden(opts.vwUrl);
  fs.mkdirSync(opts.screenshots, { recursive: true });

  const uniq = `shots-${opts.browser}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
  const acct = await registerVwAccount(opts.vwUrl, {
    email: `v2-${uniq}@qa.test`,
    password: randomPassword('mp'),
    v2: true,
  });

  await createVwCipher(opts.vwUrl, acct, {
    name: 'Alpha Bank',
    username: 'alpha@bank.test',
    password: randomPassword('ab'),
    totp: randomBase32Secret(20),
    uris: ['https://alpha-bank.test/login'],
  });
  await createVwCipher(opts.vwUrl, acct, {
    name: 'Delta Mail',
    username: 'delta@mail.test',
    password: randomPassword('dm'),
    uris: ['https://delta-mail.test/'],
  });
  const sharedName = 'Org Shared Payroll';
  const realShared = await tryCreateRealSharedHiddenCipher(opts.vwUrl, acct, {
    name: sharedName,
    username: 'payroll@org.test',
    password: randomPassword('orgpw'),
    totp: randomBase32Secret(20),
    hiddenVal: randomToken('orghid'),
  });

  const extDir = prepareTempExtension(path.join(ROOT, 'dist', opts.browser), opts.browser, {
    allowLoopbackHost: true,
    intercept: false,
  });
  const session = await launchBrowserSession({ target: opts.browser, extDir });
  const summary = { browser: opts.browser, realSharedOk: realShared.ok };

  try {
    const page = await session.openPopup();
    await connectPopup(page, opts.vwUrl, acct);
    await sleep(300);

    // 1. List view containing the real Vaultwarden org-shared item
    summary.listRows = await page.eval(`Array.from(document.querySelectorAll('#list .row')).map(r => (r.textContent || '').trim())`);
    await page.screenshot(path.join(opts.screenshots, `${opts.browser}-shared-list.png`));

    // 2. Search by real Vaultwarden title
    await page.fill('#q', sharedName);
    await sleep(400);
    summary.searchRealTitleRows = await page.eval(`Array.from(document.querySelectorAll('#list .row')).map(r => (r.textContent || '').trim())`);
    summary.searchRealTitleEmptyText = await page.eval(`document.querySelector('#list .empty')?.textContent?.trim() || ''`);
    await page.screenshot(path.join(opts.screenshots, `${opts.browser}-shared-search-realname.png`));

    // 3. Search by "Can’t read"
    await page.fill('#q', 'Can’t read');
    await sleep(400);
    summary.searchCantReadRows = await page.eval(`Array.from(document.querySelectorAll('#list .row')).map(r => (r.textContent || '').trim())`);
    await page.screenshot(path.join(opts.screenshots, `${opts.browser}-shared-search-cantread.png`));

    // 4. Open the real shared item's page
    await page.eval(`(() => {
      const btn = document.querySelector('#list .row button.open');
      if (!btn) throw new Error('no row to open');
      btn.click();
    })()`);
    await page.wait('Boolean(document.getElementById("detail-scroll"))', 10000);
    await sleep(250);
    summary.sharedPageText = await page.eval(`document.getElementById('detail-scroll')?.textContent?.trim() || ''`);
    summary.sharedPageTitle = await page.eval(`document.querySelector('h1')?.textContent?.trim() || ''`);
    await page.screenshot(path.join(opts.screenshots, `${opts.browser}-shared-page.png`));

    // Also inspect direct background getItemDetail response for the real shared item
    if (realShared.ok) {
      summary.bgGetItemDetail = await page.eval(`(async () => {
        const api = globalThis.browser || globalThis.chrome;
        return await api.runtime.sendMessage({ type: 'getItemDetail', itemId: ${JSON.stringify(realShared.cipherId)} });
      })()`);
    }

    // 5. Real dark mode screenshot on Alpha Bank (reload popup after setTheme so theme applies!)
    await page.click('[data-act=back]');
    await page.waitForSelector('#q', 10000);
    await page.eval(`(async () => {
      const api = globalThis.browser || globalThis.chrome;
      await api.runtime.sendMessage({ type: 'setTheme', theme: 'dark' });
    })()`);
    await page.eval('location.reload()');
    await page.waitForSelector('#q', 15000);
    await page.fill('#q', 'Alpha Bank');
    await page.wait(`Array.from(document.querySelectorAll('#list .row')).some(r => r.textContent.includes('Alpha Bank'))`, 10000);
    await page.eval(`Array.from(document.querySelectorAll('#list .row')).find(r => r.textContent.includes('Alpha Bank')).querySelector('button.open').click()`);
    await page.wait('Boolean(document.getElementById("detail-totp-code"))', 10000);
    await page.click('[data-act=togglePassword]');
    await page.wait(`document.querySelector('[data-act=togglePassword]')?.getAttribute('aria-pressed') === 'true'`, 8000);
    await sleep(250);
    summary.darkThemeAttr = await page.eval(`document.documentElement.dataset.theme || document.documentElement.getAttribute('data-theme') || ''`);
    summary.darkBodyBg = await page.eval(`getComputedStyle(document.body).backgroundColor`);
    await page.screenshot(path.join(opts.screenshots, `${opts.browser}-detail-dark-fixed.png`));

    await page.close();
  } finally {
    await session.stop();
    fs.rmSync(extDir, { recursive: true, force: true });
  }

  fs.mkdirSync(path.dirname(opts.outJson), { recursive: true });
  fs.writeFileSync(opts.outJson, JSON.stringify(summary, null, 2));
  console.log(JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
