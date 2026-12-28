import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const VW_HTTP = (process.env.VW_HTTP_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const OUT_DIR = path.resolve(ROOT, process.env.OUT_DIR || 'out/v2-save-cli');
const CA_CERT = process.env.CA_CERT;
const EMAIL = process.env.SPIKE_EMAIL || 'v2-cli-spike@example.test';
const PASSWORD = process.env.SPIKE_PASSWORD || 'ThrowawaySpikePass!2026';
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP';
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

await waitForReady(VW_HTTP);
await waitForReady(VW_HTTPS);

// 1. Register V2 account in official web vault (fixed made-up throwaway password)
const profileDir = path.join(OUT_DIR, 'chrome-profile');
const nssDir = path.join(profileDir, '.pki', 'nssdb');
fs.mkdirSync(nssDir, { recursive: true });
execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nssDir}`]);
execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA_CERT, '-d', `sql:${nssDir}`]);

const context = await chromium.launchPersistentContext(profileDir, {
  headless: true,
  ignoreHTTPSErrors: false,
  viewport: { width: 1280, height: 900 },
  env: { ...process.env, HOME: profileDir },
});
const page = context.pages()[0] || (await context.newPage());
try {
  await page.goto(`${VW_HTTPS}/#/register`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  const emailInput = page.locator('input[type="email"], input[formcontrolname="email"], #email').first();
  await emailInput.waitFor({ timeout: 15000 });
  await emailInput.fill(EMAIL);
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
  await pwInputs.nth(0).fill(PASSWORD);
  if ((await pwInputs.count()) >= 2) await pwInputs.nth(1).fill(PASSWORD);
  await page.getByRole('button', { name: /create account|submit|continue/i }).first().click();
  await page.waitForTimeout(4000);
} finally {
  await context.close().catch(() => {});
}

// 2. Create and edit personal login with official Bitwarden CLI
runBw(['config', 'server', VW_HTTPS]);
const session = runBw(['login', EMAIL, PASSWORD, '--raw']).trim();
const bwEnv = { BW_SESSION: session };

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
    totp: TOTP_SECRET,
    uris: [{ ...uriTemplate, uri: 'https://cli.example.test/signin', match: 0 }],
  },
  fields: [{ ...fieldTemplate, name: 'pin', value: '5678', type: 1 }],
};

const created = JSON.parse(
  runBw(['create', 'item', Buffer.from(JSON.stringify(newItem)).toString('base64')], bwEnv),
);
const editedObj = {
  ...created,
  notes: 'edited cli note',
  login: {
    ...created.login,
    password: 'CliEditedPassword!2',
  },
};
runBw(['edit', 'item', created.id, Buffer.from(JSON.stringify(editedObj)).toString('base64')], bwEnv);

// Save cipher id for the Notchkey open script
fs.writeFileSync(path.join(OUT_DIR, 'cipher-id.txt'), created.id + '\n');

// 3. Stale edit tests using captured proxy POST (old) and PUT (new) bodies
const trafficPath = path.join(OUT_DIR, 'proxy-traffic.jsonl');
const entries = fs
  .readFileSync(trafficPath, 'utf8')
  .trim()
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l));

const postEntry = entries.find((e) => e.method === 'POST' && e.path === '/api/ciphers');
const putEntry = entries.find((e) => e.method === 'PUT' && e.path === `/api/ciphers/${created.id}`);
if (!postEntry || !putEntry) {
  throw new Error(`Missing captured POST or PUT (post=${Boolean(postEntry)}, put=${Boolean(putEntry)})`);
}

// Get direct token
const prelogin = await (
  await fetch(`${VW_HTTPS}/identity/accounts/prelogin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL }),
  })
).json();
const kdfIter = prelogin.kdfIterations ?? prelogin.KdfIterations ?? 600000;
const masterKey = crypto.pbkdf2Sync(PASSWORD, EMAIL.toLowerCase(), kdfIter, 32, 'sha256');
const loginHash = crypto.pbkdf2Sync(masterKey, PASSWORD, 1, 32, 'sha256').toString('base64');
const form = new URLSearchParams({
  grant_type: 'password',
  username: EMAIL,
  password: loginHash,
  scope: 'api offline_access',
  client_id: 'browser',
  deviceType: '9',
  deviceIdentifier: crypto.randomUUID(),
  deviceName: 'stale-test',
});
const tokRes = await fetch(`${VW_HTTPS}/identity/connect/token`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    'Bitwarden-Client-Version': '2026.11.2',
    'Bitwarden-Client-Name': 'browser',
  },
  body: form.toString(),
});
if (!tokRes.ok) throw new Error(`token failed: ${tokRes.status}`);
const tok = await tokRes.json();
const authHeaders = {
  Authorization: `Bearer ${tok.access_token}`,
  'Content-Type': 'application/json',
  'Bitwarden-Client-Version': '2026.11.2',
};

const targetPath = `/api/ciphers/${created.id}`;
const olderBody = {
  ...postEntry.reqBody,
  attachments2: {},
};
const newerBody = putEntry.reqBody;

// Test A: Under 1 second stale edit (put newer, immediately put older with newer's old rev!)
const rNewA = await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...newerBody, lastKnownRevisionDate: undefined }),
});
const jNewA = await rNewA.json();
const oldRevForA = jNewA.revisionDate;

const t0 = Date.now();
const rStaleUnder1s = await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...olderBody, lastKnownRevisionDate: oldRevForA }),
});
const dtUnder1sMs = Date.now() - t0;
const txtStaleUnder1s = await rStaleUnder1s.text();
const rGetAfterUnder1s = await (await fetch(`${VW_HTTPS}${targetPath}`, { headers: authHeaders })).json();

// Test B: Over 5 seconds stale edit (put newer, sleep 5.5s, update once more, then put old copy!)
const rBaseB = await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...newerBody, lastKnownRevisionDate: undefined }),
});
const jBaseB = await rBaseB.json();
const oldRevForB = jBaseB.revisionDate;

await new Promise((r) => setTimeout(r, 5500));

const rNewerB = await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...newerBody, lastKnownRevisionDate: oldRevForB }),
});
const jNewerB = await rNewerB.json();

const rStaleAfter5s = await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...olderBody, lastKnownRevisionDate: oldRevForB }),
});
const txtStaleAfter5s = await rStaleAfter5s.text();
const rGetAfter5s = await (await fetch(`${VW_HTTPS}${targetPath}`, { headers: authHeaders })).json();

// Restore the real edited CLI cipher so verify-notchkey-open opens the edited item!
await fetch(`${VW_HTTPS}${targetPath}`, {
  method: 'PUT',
  headers: authHeaders,
  body: JSON.stringify({ ...newerBody, lastKnownRevisionDate: undefined }),
});

const staleReport = {
  under1s: {
    delayMs: dtUnder1sMs,
    baseRevisionDate: oldRevForA,
    stalePutStatus: rStaleUnder1s.status,
    olderDataWon: rGetAfterUnder1s.data === olderBody.data,
    newerDataKept: rGetAfterUnder1s.data === newerBody.data,
    responsePreview: txtStaleUnder1s.slice(0, 300),
  },
  after5s: {
    oldRevisionDate: oldRevForB,
    newerRevisionDate: jNewerB.revisionDate,
    stalePutStatus: rStaleAfter5s.status,
    stalePutBody: (() => {
      try {
        return JSON.parse(txtStaleAfter5s);
      } catch {
        return txtStaleAfter5s.slice(0, 500);
      }
    })(),
    newerDataKept: rGetAfter5s.data === newerBody.data,
    olderDataWon: rGetAfter5s.data === olderBody.data,
  },
};

saveJson('stale-edit-report.json', staleReport);
console.log('stale-edit-report:', JSON.stringify(staleReport, null, 2));
