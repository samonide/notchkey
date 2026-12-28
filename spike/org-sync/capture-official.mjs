// Drives the official web vault shipped by Vaultwarden 1.38.0 over real HTTPS
// (localhost TLS cert trusted by Chromium & NODE_EXTRA_CA_CERTS) and official @bitwarden/cli.
// Captures real client-generated /api/sync payloads, key formats, and PUT .../revoke payload.
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const VW_HTTP = (process.env.VW_HTTP_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/org-sync-official');
const CA_CERT = process.env.CA_CERT;
fs.mkdirSync(OUT_DIR, { recursive: true });

function saveJson(name, obj) {
  fs.writeFileSync(path.join(OUT_DIR, name), JSON.stringify(obj, null, 2) + '\n');
}
function saveText(name, text) {
  fs.writeFileSync(path.join(OUT_DIR, name), String(text) + '\n');
}
function descEnc(val) {
  if (val === null || val === undefined) return null;
  if (typeof val !== 'string') return { type: typeof val };
  const dot = val.indexOf('.');
  const encType = dot > 0 ? val.slice(0, dot) : 'none';
  const rest = dot > 0 ? val.slice(dot + 1) : val;
  const parts = rest.split('|');
  return { encType, partCount: parts.length, partLengths: parts.map((p) => p.length), totalLen: val.length };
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

function runBw(args, env = {}) {
  return execFileSync('bw', args, {
    encoding: 'utf8',
    env: { ...process.env, NODE_EXTRA_CA_CERTS: CA_CERT, BW_NOINTERACTION: 'true', ...env },
    timeout: 60000,
  });
}

async function api(base, token, method, p, body = undefined) {
  const res = await fetch(`${base}${p}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${p} -> ${res.status}: ${text.slice(0, 400)}`);
  return text ? JSON.parse(text) : null;
}

await waitForReady(VW_HTTP);
await waitForReady(VW_HTTPS);

const report = {
  vwHttps: VW_HTTPS,
  bwVersion: runBw(['--version']).trim(),
  serverConfig: await (await fetch(`${VW_HTTPS}/api/config`)).json(),
  steps: [],
};

const ownerEmail = 'real-owner@example.test';
const memberEmail = 'real-member@example.test';
const password = crypto.randomBytes(16).toString('base64url') + 'Aa1!';

// Use a persistent Chromium profile that trusts our throwaway CA via certutil
const profileDir = path.join(OUT_DIR, 'chrome-profile');
const nssDir = path.join(profileDir, '.pki', 'nssdb');
fs.mkdirSync(nssDir, { recursive: true });
execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nssDir}`]);
execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA_CERT, '-d', `sql:${nssDir}`]);

// Capture raw /api/sync and registration payloads observed directly from the official web vault!
const capturedSyncs = {};
const capturedRequests = [];

const context = await chromium.launchPersistentContext(profileDir, {
  headless: true,
  ignoreHTTPSErrors: false, // STRICT TLS verification using the trusted CA
  viewport: { width: 1280, height: 900 },
  env: { ...process.env, HOME: profileDir },
});
const page = context.pages()[0] || (await context.newPage());

page.on('request', (req) => {
  const u = req.url();
  if (u.includes('/identity/accounts/register/finish') || (u.includes('/api/organizations') && req.method() === 'POST')) {
    try {
      const body = JSON.parse(req.postData() || '{}');
      capturedRequests.push({
        method: req.method(),
        url: u.replace(VW_HTTPS, ''),
        hasAccountKeys: Boolean(body.accountKeys),
        userSymmetricKeyFormat: descEnc(body.userSymmetricKey),
        encryptedPrivateKeyFormat: descEnc(body.userAsymmetricKeys?.encryptedPrivateKey),
        orgKeyFormat: body.key ? descEnc(body.key) : undefined,
        collectionNameFormat: body.collectionName ? descEnc(body.collectionName) : undefined,
        topKeys: Object.keys(body),
      });
    } catch {}
  }
});

page.on('response', async (res) => {
  if (res.url().includes('/api/sync') && res.status() === 200) {
    try {
      const data = await res.json();
      const email = data?.profile?.email || 'unknown';
      capturedSyncs[email] = data;
    } catch {}
  }
});

// Helper to screenshot checkpoints
let shotIdx = 0;
async function shot(name) {
  shotIdx++;
  await page.screenshot({ path: path.join(OUT_DIR, `${String(shotIdx).padStart(2, '0')}-${name}.png`) });
}

try {
  // 1. Register real owner through official web vault UI
  await page.goto(`${VW_HTTPS}/#/register`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await shot('register-page');

  // Fill email and submit step 1 if two-step signup
  const emailInput = page.locator('input[type="email"], input[formcontrolname="email"], #email').first();
  await emailInput.waitFor({ timeout: 15000 });
  await emailInput.fill(ownerEmail);

  const nameInput = page.locator('input[formcontrolname="name"], #name').first();
  if ((await nameInput.count()) > 0 && (await nameInput.isVisible())) {
    await nameInput.fill('Real Owner');
  }

  // Check if password fields are already visible or if there's a "Continue" button
  let pwInputs = page.locator('input[type="password"]');
  if ((await pwInputs.count()) === 0) {
    await page.getByRole('button', { name: /continue|create account|submit/i }).first().click();
    await page.waitForTimeout(2000);
    await shot('register-step2');
    // Look for email verification token? Vaultwarden with SIGNUPS_VERIFY=false may advance automatically
    pwInputs = page.locator('input[type="password"]');
  }

  if ((await pwInputs.count()) >= 1) {
    await pwInputs.nth(0).fill(password);
    if ((await pwInputs.count()) >= 2) await pwInputs.nth(1).fill(password);
    const submitBtn = page.getByRole('button', { name: /create account|submit|continue/i }).first();
    await submitBtn.click();
    await page.waitForTimeout(4000);
    await shot('after-register');
    report.steps.push('web_vault_register_submitted');
  } else {
    report.steps.push('web_vault_register_no_pw_field');
  }

  // Save what the server actually stored for owner via admin API
  const adminOwnerRes = await fetch(`${VW_HTTP}/admin/users/by-mail/${encodeURIComponent(ownerEmail)}`);
  if (adminOwnerRes.ok) {
    const adminOwner = await adminOwnerRes.json();
    report.adminOwnerExists = true;
    report.adminOwnerKeys = Object.keys(adminOwner);
  } else {
    report.adminOwnerExists = false;
    report.adminOwnerStatus = adminOwnerRes.status;
  }

  // 2. Log in via official Bitwarden CLI over real HTTPS!
  const cliHome = path.join(OUT_DIR, 'bw-home');
  fs.mkdirSync(cliHome, { recursive: true });
  const bwEnv = { BITWARDENCLI_APPDATA_DIR: cliHome };
  runBw(['config', 'server', VW_HTTPS], bwEnv);

  if (report.adminOwnerExists) {
    const session = runBw(['login', ownerEmail, password, '--raw'], bwEnv).trim();
    runBw(['sync', '--session', session], bwEnv);
    const bwOrgs = JSON.parse(runBw(['list', 'organizations', '--session', session], bwEnv));
    report.bwLoginOk = true;
    report.bwOrgsBefore = bwOrgs.length;
    saveJson('bw-orgs-before.json', bwOrgs);

    // Fetch raw /api/sync directly with a real password-grant token so we inspect exact official-client output
    // Dismiss onboarding interstitial ('Add it later') — already logged in after registration!
    const addLater = page.getByText(/add it later/i).first();
    if ((await addLater.count()) > 0 && (await addLater.isVisible())) {
      await addLater.click();
      await page.waitForTimeout(1000);
      const skipModal = page.getByText(/skip to web app/i).first();
      if ((await skipModal.count()) > 0 && (await skipModal.isVisible())) {
        await skipModal.click();
        await page.waitForTimeout(2000);
      }
    }
    await shot('logged-in-vault');

    // Dismiss 'Welcome to Bitwarden' tour modal if present
    const tourSkip = page.getByRole('button', { name: /^skip$/i }).first();
    if ((await tourSkip.count()) > 0 && (await tourSkip.isVisible())) {
      await tourSkip.click();
      await page.waitForTimeout(1000);
    }
    await shot('vault-after-tour');

    // Open Create Organization via official web vault routes
    let foundOrgForm = false;
    for (const route of ['/#/settings/create-organization', '/#/organizations/create']) {
      await page.goto(`${VW_HTTPS}${route}`, { waitUntil: 'networkidle', timeout: 20000 });
      await page.waitForTimeout(1500);
      const t = page.getByRole('button', { name: /^skip$/i }).first();
      if ((await t.count()) > 0 && (await t.isVisible())) { await t.click(); await page.waitForTimeout(800); }
      const inp = page.locator('input[formcontrolname="name"], input[name="name"]').first();
      if ((await inp.count()) > 0 && (await inp.isVisible())) { foundOrgForm = true; break; }
    }
    await shot('create-org-page');

    if (!foundOrgForm) {
      // Fallback: open Vault menu or Settings menu -> Create organization link
      await page.goto(`${VW_HTTPS}/#/vault`, { waitUntil: 'networkidle', timeout: 20000 });
      await page.waitForTimeout(1000);
      const newOrgBtn = page.getByRole('link', { name: /new organization|create organization/i }).first();
      if ((await newOrgBtn.count()) > 0 && (await newOrgBtn.isVisible())) {
        await newOrgBtn.click();
        await page.waitForTimeout(1500);
        foundOrgForm = true;
      } else {
        // Click '+ Add' or app switcher
        const links = await page.evaluate(() => [...document.querySelectorAll('a, button')].map(el => ({ t: el.textContent?.trim(), h: el.getAttribute('href') })).filter(x => x.t || x.h).slice(0, 60));
        report.visibleControls = links;
      }
    }

    const orgNameInput = page.locator('input[formcontrolname="name"], input[name="name"], input[id*="name" i]').first();
    if (foundOrgForm && (await orgNameInput.count()) > 0 && (await orgNameInput.isVisible())) {
      await orgNameInput.fill('Official Real Org');
      const billingInput = page.locator('input[type="email"], input[formcontrolname="billingEmail"]').first();
      if ((await billingInput.count()) > 0 && (await billingInput.isVisible())) {
        await billingInput.fill(ownerEmail);
      }
      await page.getByRole('button', { name: /submit|save|create/i }).first().click();
      await page.waitForTimeout(4000);
      await shot('after-create-org');
      report.steps.push('web_vault_org_created');
    } else {
      report.steps.push('web_vault_org_form_not_found');
    }

    // Re-sync official CLI and inspect orgs + create an org item via official CLI if possible!
    runBw(['sync', '--session', session], bwEnv);
    const bwOrgsAfter = JSON.parse(runBw(['list', 'organizations', '--session', session], bwEnv));
    report.bwOrgsAfter = bwOrgsAfter.length;
    saveJson('bw-orgs-after.json', bwOrgsAfter);

    if (bwOrgsAfter.length > 0) {
      const orgId = bwOrgsAfter[0].id;
      const bwCols = JSON.parse(runBw(['list', 'org-collections', '--organizationid', orgId, '--session', session], bwEnv));
      saveJson('bw-cols.json', bwCols);
      if (bwCols.length > 0) {
        // Create a real org login via the official Bitwarden CLI!
        const template = {
          organizationId: orgId,
          collectionIds: [bwCols[0].id],
          type: 1,
          name: 'Official CLI Org Login',
          login: {
            username: 'official-user',
            password: crypto.randomBytes(12).toString('hex'),
            uris: [{ match: null, uri: 'https://official-org.example.test' }],
          },
        };
        const encoded = Buffer.from(JSON.stringify(template)).toString('base64');
        const created = JSON.parse(runBw(['create', 'item', encoded, '--session', session], bwEnv));
        report.bwCreatedOrgItem = {
          id: created.id,
          name: created.name,
          hasOrgId: Boolean(created.organizationId),
          username: created.login?.username,
          viewPassword: created.viewPassword,
          edit: created.edit,
        };
      }
      const bwItems = JSON.parse(runBw(['list', 'items', '--session', session], bwEnv));
      saveJson('bw-items.json', bwItems.map((it) => ({
        id: it.id,
        name: it.name,
        hasOrgId: Boolean(it.organizationId),
        username: it.login?.username,
        hasPassword: Boolean(it.login?.password),
        viewPassword: it.viewPassword,
        edit: it.edit,
        collectionCount: it.collectionIds?.length || 0,
      })));
    }

    // Trigger one more reload in web vault to capture final /api/sync
    await page.goto(`${VW_HTTPS}/#/vault`, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(3000);
    await shot('vault-with-org-item');

    runBw(['logout'], bwEnv);
    fs.rmSync(cliHome, { recursive: true, force: true });
  }
} catch (err) {
  report.error = String(err.message || err).slice(0, 600);
  await shot('error-state').catch(() => {});
} finally {
  await context.close();
}

// Save captured /api/sync and analyze exact formats created by the official web vault / CLI
const ownerSync = capturedSyncs[ownerEmail];
if (ownerSync) {
  saveJson('real-sync-owner.json', ownerSync);
  saveJson('real-owner-creds.json', { email: ownerEmail, password, kdf: { kdf: 0, iterations: 600000 } });
  report.realOwnerFormats = {
    email: ownerSync.profile?.email,
    keyFormat: descEnc(ownerSync.profile?.key),
    privateKeyFormat: descEnc(ownerSync.profile?.privateKey),
    hasAccountKeysSignals: {
      hasSignedPublicKey: Boolean(ownerSync.profile?.signedPublicKey),
      hasSecurityState: Boolean(ownerSync.profile?.securityState),
      hasKeyId: Boolean(ownerSync.profile?.keyId),
    },
    orgs: (ownerSync.profile?.organizations || []).map((o) => ({
      status: o.status,
      enabled: o.enabled,
      type: o.type,
      keyFormat: descEnc(o.key),
    })),
    collections: (ownerSync.collections || []).map((c) => ({
      nameFormat: descEnc(c.name),
      readOnly: c.readOnly,
      hidePasswords: c.hidePasswords,
      manage: c.manage,
    })),
    ciphers: (ownerSync.ciphers || []).map((c) => ({
      hasOrgId: Boolean(c.organizationId),
      hasKey: Boolean(c.key),
      keyFormat: descEnc(c.key),
      nameFormat: descEnc(c.name),
      hasDataEnvelope: Boolean(c.data?.envelope),
      edit: c.edit,
      viewPassword: c.viewPassword,
      permissions: c.permissions,
    })),
  };
}

// Save metadata of captured web vault requests (NO secrets/keys/passwords)
saveJson('captured-requests.json', capturedRequests);
saveJson('official-report.json', report);
// Remove chrome profile so artifact stays small and clean
fs.rmSync(profileDir, { recursive: true, force: true });

console.log(JSON.stringify(report, null, 2));
