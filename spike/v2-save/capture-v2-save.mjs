// Throwaway spike: registers a new V2 account in the official web vault on Vaultwarden 1.38.0,
// creates and edits a personal login in both the web vault and official @bitwarden/cli,
// and checks unknown-field preservation and stale lastKnownRevisionDate handling.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const VW_HTTP = (process.env.VW_HTTP_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/v2-save');
const CA_CERT = process.env.CA_CERT;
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

function runBw(args, env = {}) {
  return execFileSync('bw', args, {
    encoding: 'utf8',
    env: { ...process.env, NODE_EXTRA_CA_CERTS: CA_CERT, BW_NOINTERACTION: 'true', ...env },
    timeout: 60000,
  });
}

function descCipherFormat(c) {
  if (!c) return null;
  const isBlob =
    typeof c.data === 'string' &&
    (() => {
      try {
        return 'format_version' in JSON.parse(c.data);
      } catch {
        return false;
      }
    })();
  const encPrefix = (v) => (typeof v === 'string' && v.includes('.') ? v.slice(0, v.indexOf('.')) : null);
  return {
    id: c.id,
    type: c.type,
    isBlob,
    hasKey: Boolean(c.key),
    keyEncType: encPrefix(c.key),
    nameEncType: encPrefix(c.name),
    notesEncType: encPrefix(c.notes),
    usernameEncType: encPrefix(c.login?.username),
    passwordEncType: encPrefix(c.login?.password),
    totpEncType: encPrefix(c.login?.totp),
    uris: Array.isArray(c.login?.uris)
      ? c.login.uris.map((u) => ({
          uriEncType: encPrefix(u.uri),
          hasUriChecksum: Boolean(u.uriChecksum),
          uriChecksumEncType: encPrefix(u.uriChecksum),
          match: u.match ?? null,
        }))
      : null,
    fieldsCount: Array.isArray(c.fields) ? c.fields.length : null,
    dataType: typeof c.data,
    dataKeys:
      isBlob && typeof c.data === 'string'
        ? Object.keys(JSON.parse(c.data))
        : c.data && typeof c.data === 'object'
          ? Object.keys(c.data)
          : null,
    hasEncryptedFor: c.encryptedFor != null,
    hasEncryptedByKeyId: c.encryptedByKeyId != null,
    revisionDate: c.revisionDate || null,
  };
}

await waitForReady(VW_HTTP);
await waitForReady(VW_HTTPS);

const email = 'v2-save-spike@example.test';
const password = crypto.randomBytes(16).toString('base64url') + 'Aa1!';
const totpSecret = 'JBSWY3DPEHPK3PXP';
const report = {
  bwVersion: runBw(['--version']).trim(),
  serverConfig: await (await fetch(`${VW_HTTPS}/api/config`)).json(),
  steps: [],
  webCreatedCipher: null,
  webEditedCipher: null,
  cliCreatedCipher: null,
  cliEditedCipher: null,
  unknownFieldTest: null,
  staleRevisionTest: null,
};

const profileDir = path.join(OUT_DIR, 'chrome-profile');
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

let shotIdx = 0;
async function shot(name) {
  shotIdx++;
  await page.screenshot({ path: path.join(OUT_DIR, `${String(shotIdx).padStart(2, '0')}-${name}.png`) });
}

try {
  // 1. Register new V2 account in official web vault
  await page.goto(`${VW_HTTPS}/#/register`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await shot('register');

  const emailInput = page.locator('input[type="email"], input[formcontrolname="email"], #email').first();
  await emailInput.waitFor({ timeout: 15000 });
  await emailInput.fill(email);

  const nameInput = page.locator('input[formcontrolname="name"], #name').first();
  if ((await nameInput.count()) > 0 && (await nameInput.isVisible())) {
    await nameInput.fill('Spike User');
  }

  let pwInputs = page.locator('input[type="password"]');
  if ((await pwInputs.count()) === 0) {
    await page.getByRole('button', { name: /continue|create account|submit/i }).first().click();
    await page.waitForTimeout(2000);
    pwInputs = page.locator('input[type="password"]');
  }

  if ((await pwInputs.count()) >= 1) {
    await pwInputs.nth(0).fill(password);
    if ((await pwInputs.count()) >= 2) await pwInputs.nth(1).fill(password);
    await page.getByRole('button', { name: /create account|submit|continue/i }).first().click();
    await page.waitForTimeout(4000);
    report.steps.push('web_register_submitted');
  }
  await shot('after-register');

  // 2. Log in via official web vault
  if (page.url().includes('login') || (await page.locator('input[type="email"]').count()) > 0) {
    const loginEmail = page.locator('input[type="email"], input[formcontrolname="email"]').first();
    if (await loginEmail.isVisible().catch(() => false)) {
      await loginEmail.fill(email);
      const contBtn = page.getByRole('button', { name: /continue/i }).first();
      if (await contBtn.isVisible().catch(() => false)) {
        await contBtn.click();
        await page.waitForTimeout(1500);
      }
    }
    const loginPw = page.locator('input[type="password"]').first();
    if (await loginPw.isVisible().catch(() => false)) {
      await loginPw.fill(password);
      await page.getByRole('button', { name: /log in/i }).first().click();
      await page.waitForTimeout(4000);
      report.steps.push('web_login_submitted');
    }
  }
  await shot('vault-home');

  // Dismiss any onboarding dialog if present
  const dismissBtn = page.getByRole('button', { name: /skip|got it|close|dismiss/i }).first();
  if (await dismissBtn.isVisible().catch(() => false)) {
    await dismissBtn.click().catch(() => {});
    await page.waitForTimeout(500);
  }

  // 3. Create a personal login via official web vault UI
  const newBtn = page.getByRole('button', { name: /^new$|new item|add item/i }).first();
  if (await newBtn.isVisible({ timeout: 5000 }).catch(() => false)) {
    await newBtn.click();
    await page.waitForTimeout(800);
    const loginOption = page.getByRole('menuitem', { name: /login/i }).first();
    if (await loginOption.isVisible({ timeout: 2000 }).catch(() => false)) {
      await loginOption.click();
      await page.waitForTimeout(800);
    }
    await shot('new-login-dialog');

    const fillFirst = async (selectors, value) => {
      for (const sel of selectors) {
        const loc = page.locator(sel).first();
        if (await loc.isVisible().catch(() => false)) {
          await loc.fill(value);
          return true;
        }
      }
      return false;
    };

    await fillFirst(['input[formcontrolname="name"]', 'input[name="Name"]'], 'Web Personal Login');
    await fillFirst(['input[formcontrolname="username"]', 'input[name="Login.Username"]'], 'web-user@example.test');
    await fillFirst(['input[formcontrolname="password"]', 'input[name="Login.Password"]'], 'InitialPass!42');
    await fillFirst(['input[formcontrolname="totp"]', 'input[name="Login.Totp"]'], totpSecret);
    await fillFirst(['input[formcontrolname="uri"]', 'input[placeholder*="http"]', 'input[name*="Uri"]'], 'https://example.test/login');
    await fillFirst(['textarea[formcontrolname="notes"]', 'textarea[name="Notes"]'], 'initial web note');

    // Add one hidden custom field
    const addFieldBtn = page.getByRole('button', { name: /new custom field|add field/i }).first();
    if (await addFieldBtn.isVisible().catch(() => false)) {
      await addFieldBtn.click();
      await page.waitForTimeout(400);
      const hiddenOpt = page.getByRole('menuitem', { name: /hidden/i }).first();
      if (await hiddenOpt.isVisible().catch(() => false)) {
        await hiddenOpt.click();
        await page.waitForTimeout(400);
      }
      const fieldNameInputs = page.locator('input[formcontrolname="name"], input[aria-label*="name" i]');
      const count = await fieldNameInputs.count();
      if (count > 1) await fieldNameInputs.nth(count - 1).fill('pin');
      const fieldValInput = page.locator('input[type="password"]').last();
      if (await fieldValInput.isVisible().catch(() => false)) {
        await fieldValInput.fill('1234');
      }
    }

    await shot('new-login-filled');
    const saveBtn = page.getByRole('button', { name: /^save$/i }).first();
    if (await saveBtn.isVisible().catch(() => false)) {
      await saveBtn.click();
      await page.waitForTimeout(3000);
      report.steps.push('web_create_saved');
    }
    await shot('after-web-create');
  } else {
    report.steps.push('web_new_button_not_found');
  }

  // 4. Edit the web personal login in UI
  const createdRow = page.getByText('Web Personal Login').first();
  if (await createdRow.isVisible({ timeout: 3000 }).catch(() => false)) {
    await createdRow.click();
    await page.waitForTimeout(1000);
    const editBtn = page.getByRole('button', { name: /^edit$/i }).first();
    if (await editBtn.isVisible({ timeout: 3000 }).catch(() => false)) {
      await editBtn.click();
      await page.waitForTimeout(800);
      const notesLoc = page.locator('textarea[formcontrolname="notes"], textarea[name="Notes"]').first();
      if (await notesLoc.isVisible().catch(() => false)) {
        await notesLoc.fill('edited web note');
      }
      const pwLoc = page.locator('input[formcontrolname="password"], input[name="Login.Password"]').first();
      if (await pwLoc.isVisible().catch(() => false)) {
        await pwLoc.fill('EditedPass!99');
      }
      const saveBtn = page.getByRole('button', { name: /^save$/i }).first();
      if (await saveBtn.isVisible().catch(() => false)) {
        await saveBtn.click();
        await page.waitForTimeout(3000);
        report.steps.push('web_edit_saved');
      }
      await shot('after-web-edit');
    }
  }
} catch (err) {
  report.steps.push('web_error:' + err.message.slice(0, 160));
  console.error('Web vault step warning:', err.message);
} finally {
  await context.close().catch(() => {});
}

// 5. Official Bitwarden CLI: create & edit a personal login
try {
  runBw(['config', 'server', VW_HTTPS]);
  const session = runBw(['login', email, password, '--raw']).trim();
  const bwEnv = { BW_SESSION: session };

  const syncBefore = JSON.parse(runBw(['sync', '--raw'], bwEnv) || 'null') || null;
  const itemsAfterWeb = JSON.parse(runBw(['list', 'items'], bwEnv));
  report.bwItemsAfterWeb = itemsAfterWeb.map((it) => ({ id: it.id, name: it.name, type: it.type }));

  const template = JSON.parse(runBw(['get', 'template', 'item'], bwEnv));
  const loginTemplate = JSON.parse(runBw(['get', 'template', 'item.login'], bwEnv));
  const uriTemplate = JSON.parse(runBw(['get', 'template', 'item.login.uri'], bwEnv));
  const fieldTemplate = JSON.parse(runBw(['get', 'template', 'item.field'], bwEnv));

  const newItem = {
    ...template,
    type: 1,
    name: 'CLI Personal Login',
    notes: 'initial cli note',
    login: {
      ...loginTemplate,
      username: 'cli-user@example.test',
      password: 'CliInitialPassword!1',
      totp: totpSecret,
      uris: [{ ...uriTemplate, uri: 'https://cli.example.test/signin', match: 0 }],
    },
    fields: [{ ...fieldTemplate, name: 'pin', value: '5678', type: 1 }],
  };

  const createdRaw = runBw(['create', 'item', Buffer.from(JSON.stringify(newItem)).toString('base64')], bwEnv);
  const created = JSON.parse(createdRaw);
  report.steps.push('cli_create_ok');
  report.cliCreatedId = created.id;

  // Edit the CLI personal login
  const editedObj = {
    ...created,
    notes: 'edited cli note',
    login: {
      ...created.login,
      password: 'CliEditedPassword!2',
    },
  };
  runBw(['edit', 'item', created.id, Buffer.from(JSON.stringify(editedObj)).toString('base64')], bwEnv);
  report.steps.push('cli_edit_ok');
} catch (err) {
  report.steps.push('cli_error:' + err.message.slice(0, 160));
  console.error('CLI step error:', err.message);
}

// 6. Inspect captured proxy traffic to run server behavior checks (unknown field + stale revisionDate)
const trafficPath = path.join(OUT_DIR, 'proxy-traffic.jsonl');
const entries = fs.existsSync(trafficPath)
  ? fs
      .readFileSync(trafficPath, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l))
  : [];

const cipherPosts = entries.filter((e) => e.method === 'POST' && e.path === '/api/ciphers');
const cipherPuts = entries.filter((e) => e.method === 'PUT' && e.path.startsWith('/api/ciphers/'));
const syncs = entries.filter((e) => e.method === 'GET' && e.path.startsWith('/api/sync') && e.status === 200);

report.proxySummary = {
  totalCaptured: entries.length,
  cipherPostCount: cipherPosts.length,
  cipherPutCount: cipherPuts.length,
  syncCount: syncs.length,
  registerPosts: entries
    .filter((e) => e.path.includes('/identity/accounts/register'))
    .map((e) => ({
      path: e.path,
      status: e.status,
      clientName: e.clientName,
      clientVersion: e.clientVersion,
      hasAccountKeys: Boolean(e.reqBody?.accountKeys),
      securityVersion: e.reqBody?.accountKeys?.securityState?.securityVersion ?? null,
    })),
  cipherPosts: cipherPosts.map((e) => ({
    clientName: e.clientName,
    clientVersion: e.clientVersion,
    status: e.status,
    reqKeys: e.reqBody ? Object.keys(e.reqBody) : [],
    reqFormat: descCipherFormat(e.reqBody),
    resFormat: descCipherFormat(e.resBody),
  })),
  cipherPuts: cipherPuts.map((e) => ({
    clientName: e.clientName,
    clientVersion: e.clientVersion,
    status: e.status,
    reqKeys: e.reqBody ? Object.keys(e.reqBody) : [],
    reqFormat: descCipherFormat(e.reqBody),
    resFormat: descCipherFormat(e.resBody),
  })),
};

if (syncs.length > 0) {
  const lastSync = syncs[syncs.length - 1].resBody;
  saveJson('last-sync-summary.json', {
    profileAccountKeysPresent: Boolean(lastSync?.profile?.accountKeys),
    securityVersion: lastSync?.profile?.accountKeys?.securityState?.securityVersion ?? null,
    privateKeyPrefix:
      typeof lastSync?.profile?.privateKey === 'string' ? lastSync.profile.privateKey.slice(0, 2) : null,
    keyPrefix: typeof lastSync?.profile?.key === 'string' ? lastSync.profile.key.slice(0, 2) : null,
    ciphers: (lastSync?.ciphers || []).map(descCipherFormat),
  });
}

// 7. Server-side behavior checks via direct token login (only against throwaway container)
try {
  const prelogin = await (
    await fetch(`${VW_HTTPS}/identity/accounts/prelogin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    })
  ).json();

  // Reuse CLI's latest cipher PUT body if available to test unknown field + stale lastKnownRevisionDate
  const lastPut = cipherPuts[cipherPuts.length - 1];
  if (lastPut && lastPut.reqBody && lastPut.path && lastPut.resBody?.id) {
    // Get a fresh access token via bw's stored session or password hash? Use bw not needed:
    // we already know bw can run; get raw token via Node PBKDF2 matching prelogin
    const kdfIter = prelogin.kdfIterations ?? prelogin.KdfIterations ?? 600000;
    const masterKey = crypto.pbkdf2Sync(password, email.toLowerCase(), kdfIter, 32, 'sha256');
    const loginHash = crypto.pbkdf2Sync(masterKey, password, 1, 32, 'sha256').toString('base64');
    const form = new URLSearchParams({
      grant_type: 'password',
      username: email,
      password: loginHash,
      scope: 'api offline_access',
      client_id: 'browser',
      deviceType: '9',
      deviceIdentifier: crypto.randomUUID(),
      deviceName: 'spike',
    });
    const tokRes = await fetch(`${VW_HTTPS}/identity/connect/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Bitwarden-Client-Version': '2026.11.2',
        'Bitwarden-Client-Name': 'web',
      },
      body: form.toString(),
    });
    if (tokRes.ok) {
      const tok = await tokRes.json();
      const authHeaders = {
        Authorization: `Bearer ${tok.access_token}`,
        'Content-Type': 'application/json',
        'Bitwarden-Client-Version': '2026.11.2',
      };
      const targetPath = lastPut.path;
      const revBefore = lastPut.resBody.revisionDate;

      // Test A: PUT with an extra unknown top-level field
      const bodyWithUnknown = { ...lastPut.reqBody, unknownSpikeField: 'keep-me' };
      const rUnknown = await fetch(`${VW_HTTPS}${targetPath}`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify(bodyWithUnknown),
      });
      const rUnknownJson = await rUnknown.json().catch(() => null);
      const rGetAfterUnknown = await fetch(`${VW_HTTPS}${targetPath}`, { headers: authHeaders });
      const rGetJson = await rGetAfterUnknown.json().catch(() => null);
      report.unknownFieldTest = {
        putStatus: rUnknown.status,
        returnedInPut: rUnknownJson ? 'unknownSpikeField' in rUnknownJson : null,
        returnedInGet: rGetJson ? 'unknownSpikeField' in rGetJson : null,
        revAfterUnknown: rUnknownJson?.revisionDate || null,
      };

      // Test B: Stale edit with OLD lastKnownRevisionDate
      const bodyWithStaleRev = { ...lastPut.reqBody, lastKnownRevisionDate: revBefore };
      const rStale = await fetch(`${VW_HTTPS}${targetPath}`, {
        method: 'PUT',
        headers: authHeaders,
        body: JSON.stringify(bodyWithStaleRev),
      });
      const rStaleText = await rStale.text();
      report.staleRevisionTest = {
        oldRevisionDate: revBefore,
        currentRevisionDateBeforeStale: rUnknownJson?.revisionDate || null,
        stalePutStatus: rStale.status,
        stalePutBodyPreview: rStaleText.slice(0, 300),
      };

      // Test C: Check GET /api/ciphers/<id> body without secrets logged
      saveJson('server-check-get-cipher.json', descCipherFormat(rGetJson));
    } else {
      report.steps.push(`token_login_failed:${tokRes.status}`);
    }
  }
} catch (err) {
  report.steps.push('server_check_error:' + err.message.slice(0, 160));
}

saveJson('report.json', report);
console.log('Done. Steps:', JSON.stringify(report.steps));
console.log('Proxy summary:', JSON.stringify(report.proxySummary, null, 2));
console.log('Unknown field test:', JSON.stringify(report.unknownFieldTest));
console.log('Stale revision test:', JSON.stringify(report.staleRevisionTest));
