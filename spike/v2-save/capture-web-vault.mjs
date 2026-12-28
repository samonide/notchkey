// Separate parallel job: best-effort capture of official web vault UI create + edit.
// Max 2 attempts; on failure saves page text and screenshot and exits 0 with status "unknown".
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const VW_HTTP = (process.env.VW_HTTP_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/v2-save-web');
const CA_CERT = process.env.CA_CERT;
const EMAIL = 'v2-web-spike@example.test';
const PASSWORD = 'ThrowawaySpikePass!2026';
fs.mkdirSync(OUT_DIR, { recursive: true });

function saveJson(name, obj) {
  fs.writeFileSync(path.join(OUT_DIR, name), JSON.stringify(obj, null, 2) + '\n');
}

async function waitForReady(url) {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${url}/alive`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`Server not ready at ${url}`);
}

await waitForReady(VW_HTTP);
await waitForReady(VW_HTTPS);

const result = { status: 'unknown', attempts: [], proxyPosts: [], proxyPuts: [] };

for (let attempt = 1; attempt <= 2; attempt++) {
  const attemptLog = { attempt, steps: [] };
  const profileDir = path.join(OUT_DIR, `chrome-profile-${attempt}`);
  const nssDir = path.join(profileDir, '.pki', 'nssdb');
  fs.mkdirSync(nssDir, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nssDir}`]);
  execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA_CERT, '-d', `sql:${nssDir}`]);

  const context = await chromium.launchPersistentContext(profileDir, {
    headless: true,
    ignoreHTTPSErrors: false,
    viewport: { width: 1280, height: 960 },
    env: { ...process.env, HOME: profileDir },
  });
  const page = context.pages()[0] || (await context.newPage());
  try {
    if (attempt === 1) {
      await page.goto(`${VW_HTTPS}/#/register`, { waitUntil: 'networkidle', timeout: 30000 });
      await page.waitForTimeout(1000);
      await page.locator('input[type="email"], input[formcontrolname="email"], #email').first().fill(EMAIL);
      const nameInput = page.locator('input[formcontrolname="name"], #name').first();
      if ((await nameInput.count()) > 0 && (await nameInput.isVisible())) await nameInput.fill('Web Spike');
      let pwInputs = page.locator('input[type="password"]');
      if ((await pwInputs.count()) === 0) {
        await page.getByRole('button', { name: /continue|create account|submit/i }).first().click();
        await page.waitForTimeout(2000);
        pwInputs = page.locator('input[type="password"]');
      }
      await pwInputs.nth(0).fill(PASSWORD);
      if ((await pwInputs.count()) >= 2) await pwInputs.nth(1).fill(PASSWORD);
      await page.getByRole('button', { name: /create account|submit|continue/i }).first().click();
      await page.waitForTimeout(4000);
      attemptLog.steps.push('registered');
    }

    // Explicitly navigate to login if not in vault
    await page.goto(`${VW_HTTPS}/#/login`, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(1500);
    const loginEmail = page.locator('input[type="email"], input[formcontrolname="email"]').first();
    if (await loginEmail.isVisible().catch(() => false)) {
      await loginEmail.fill(EMAIL);
      const cont = page.getByRole('button', { name: /continue/i }).first();
      if (await cont.isVisible().catch(() => false)) {
        await cont.click();
        await page.waitForTimeout(1500);
      }
    }
    const loginPw = page.locator('input[type="password"]').first();
    if (await loginPw.isVisible().catch(() => false)) {
      await loginPw.fill(PASSWORD);
      await page.getByRole('button', { name: /log in/i }).first().click();
      await page.waitForTimeout(4000);
      attemptLog.steps.push('logged_in');
    }

    await page.screenshot({ path: path.join(OUT_DIR, `web-attempt-${attempt}-home.png`) });
    const buttons = await page.getByRole('button').allInnerTexts().catch(() => []);
    attemptLog.visibleButtons = buttons.map((b) => b.trim()).filter(Boolean).slice(0, 30);
    attemptLog.urlAfterLogin = page.url();

    // Find New button using multiple strategies
    const newBtn = page
      .locator('button:has-text("New"), button[aria-label*="New" i], a:has-text("New")')
      .first();
    await newBtn.waitFor({ timeout: 8000 });
    await newBtn.click();
    await page.waitForTimeout(1000);
    const loginMenuItem = page.locator('[role="menuitem"]:has-text("Login"), button:has-text("Login")').first();
    if (await loginMenuItem.isVisible({ timeout: 3000 }).catch(() => false)) {
      await loginMenuItem.click();
      await page.waitForTimeout(1000);
    }

    await page.locator('input[formcontrolname="name"]').first().fill('Web Personal Login');
    await page.locator('input[formcontrolname="username"]').first().fill('web-user@example.test');
    await page.locator('input[formcontrolname="password"]').first().fill('WebInitialPass!1');
    await page.locator('input[formcontrolname="totp"]').first().fill('JBSWY3DPEHPK3PXP');
    await page.locator('textarea[formcontrolname="notes"]').first().fill('initial web note');
    const saveBtn = page.getByRole('button', { name: /^save$/i }).first();
    await saveBtn.click();
    await page.waitForTimeout(3000);
    attemptLog.steps.push('created');

    await page.getByText('Web Personal Login').first().click();
    await page.waitForTimeout(1000);
    await page.getByRole('button', { name: /^edit$/i }).first().click();
    await page.waitForTimeout(1000);
    await page.locator('textarea[formcontrolname="notes"]').first().fill('edited web note');
    await page.getByRole('button', { name: /^save$/i }).first().click();
    await page.waitForTimeout(3000);
    attemptLog.steps.push('edited');
    await page.screenshot({ path: path.join(OUT_DIR, `web-attempt-${attempt}-after-edit.png`) });

    result.status = 'ok';
    result.attempts.push(attemptLog);
    break;
  } catch (err) {
    attemptLog.error = err.message.slice(0, 300);
    const pageText = await page.innerText('body').catch(() => '(no body text)');
    fs.writeFileSync(path.join(OUT_DIR, `web-attempt-${attempt}-text.txt`), pageText.slice(0, 8000));
    await page.screenshot({ path: path.join(OUT_DIR, `web-attempt-${attempt}-failure.png`) }).catch(() => {});
    result.attempts.push(attemptLog);
  } finally {
    await context.close().catch(() => {});
  }
}

// Summarize proxy captures
const trafficPath = path.join(OUT_DIR, 'proxy-traffic.jsonl');
if (fs.existsSync(trafficPath)) {
  const entries = fs
    .readFileSync(trafficPath, 'utf8')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  const desc = (b) => {
    if (!b) return null;
    let isBlob = false;
    let dataKeys = null;
    if (typeof b.data === 'string') {
      try {
        const d = JSON.parse(b.data);
        if ('format_version' in d) {
          isBlob = true;
          dataKeys = Object.keys(d);
        }
      } catch {}
    }
    return {
      keys: Object.keys(b),
      keyPrefix: typeof b.key === 'string' ? b.key.slice(0, 2) : null,
      isBlob,
      dataKeys,
      hasName: b.name != null,
      hasLogin: b.login != null,
    };
  };
  result.proxyPosts = entries
    .filter((e) => e.method === 'POST' && e.path === '/api/ciphers')
    .map((e) => ({ status: e.status, clientVersion: e.clientVersion, req: desc(e.reqBody) }));
  result.proxyPuts = entries
    .filter((e) => e.method === 'PUT' && e.path.startsWith('/api/ciphers/'))
    .map((e) => ({ status: e.status, clientVersion: e.clientVersion, req: desc(e.reqBody) }));
}

saveJson('web-result.json', result);
console.log('web-result:', JSON.stringify(result, null, 2));
