// Drives ONLY official apps (web vault 2026.11.5, old web vault 2026.10.1, and @bitwarden/cli 2026.11.2)
// against throwaway Vaultwarden 1.38.0. Never crafts keys or ciphers manually.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const execFileP = promisify(execFile);
const NEW = 'https://localhost:8443';
const OLD = 'https://localhost:8444';
const MAIL = 'http://127.0.0.1:8025';
const OUT = path.resolve(process.env.OUT_DIR || '/tmp/qa-out');
const MODE = process.env.MODE || 'setup'; // 'setup' | 'revoke-new' | 'remove-old'
fs.mkdirSync(OUT, { recursive: true });

const FIXTURE_PATH = path.join(OUT, 'qa-fixture.json');
const secrets = [];
const secret = (n = 15) => {
  const s = crypto.randomBytes(n).toString('base64url') + 'Aa1!';
  secrets.push(s);
  return s;
};
const clean = (t) => secrets.reduce((a, s) => a.split(s).join('***'), String(t)).replace(/[A-Za-z0-9+/_=-]{40,}/g, '<long>');
const log = (m) => console.log(`[setup-vw] ${clean(m)}`);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const visible = async (l) => (await l.count()) > 0 && (await l.first().isVisible());

async function launchBrowser() {
  const home = path.join(process.env.RUNNER_TEMP || '/tmp', 'home-vw');
  const nss = path.join(home, '.pki', 'nssdb');
  if (!fs.existsSync(path.join(nss, 'cert9.db'))) {
    const { execFileSync } = await import('node:child_process');
    fs.mkdirSync(nss, { recursive: true });
    execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nss}`]);
    execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', process.env.CA_CERT, '-d', `sql:${nss}`]);
  }
  return chromium.launch({ channel: 'chrome', env: { ...process.env, HOME: home } });
}

async function openPage(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, locale: 'en-US' });
  const page = await ctx.newPage();
  page.setDefaultTimeout(25000);
  const s = { ctx, page, sync: null };
  page.on('response', async (r) => {
    try {
      if (r.url().includes('/api/sync') && r.ok()) s.sync = await r.json();
    } catch {}
  });
  return s;
}

async function dismiss(page) {
  for (let i = 0; i < 6; i++) {
    let hit = false;
    for (const re of [/^add it later$/i, /^skip to web app$/i, /^skip$/i, /^not now$/i, /^maybe later$/i, /^dismiss$/i, /^got it$/i, /^skip tour$/i]) {
      for (const role of ['button', 'link']) {
        const b = page.getByRole(role, { name: re }).first();
        if (await visible(b)) {
          await b.click({ timeout: 3000 }).catch(() => {});
          hit = true;
          await wait(700);
        }
      }
    }
    if (!hit) return;
  }
}

const pwInputs = (page) => page.locator('input[type="password"]:visible');

async function finishRegister(page, u) {
  await pwInputs(page).first().waitFor();
  await pwInputs(page).nth(0).fill(u.password);
  await pwInputs(page).nth(1).fill(u.password);
  const breach = page.locator('input[formcontrolname="checkForBreaches"]');
  if (await visible(breach)) await breach.uncheck().catch(() => {});
  await page.getByRole('button', { name: /create account|join organization|submit|continue/i }).first().click();
}

async function register(browser, u, base) {
  const s = await openPage(browser);
  const { page } = s;
  await page.goto(`${base}/#/signup`, { waitUntil: 'networkidle' });
  const email = page.locator('input[type="email"]:visible, input[formcontrolname="email"]:visible').first();
  await email.waitFor();
  await email.fill(u.email);
  await page.getByRole('button', { name: /^continue$/i }).first().click();
  await finishRegister(page, u);
  for (let i = 0; i < 50 && !s.sync; i++) await wait(500);
  if (!s.sync) throw new Error(`no sync after sign-up for ${u.email}`);
  await dismiss(page);
  const pk = String(s.sync?.profile?.privateKey || '');
  log(`registered ${u.email} (privateKey prefix=${pk.slice(0, 2)})`);
  await s.ctx.close();
  return pk.slice(0, 2);
}

async function login(browser, u, base = NEW, url = null) {
  const s = await openPage(browser);
  const { page } = s;
  await page.goto(url || `${base}/#/login`, { waitUntil: 'networkidle' });
  if (!(await visible(pwInputs(page)))) {
    const email = page.locator('input[type="email"]:visible').first();
    await email.waitFor();
    if (!(await email.inputValue())) await email.fill(u.email);
    await page.getByRole('button', { name: /^continue$/i }).first().click();
  }
  await pwInputs(page).first().waitFor();
  s.sync = null;
  await pwInputs(page).first().fill(u.password);
  await pwInputs(page).first().press('Enter');
  for (let i = 0; i < 50 && !s.sync; i++) await wait(500);
  if (!s.sync) throw new Error(`no sync after login for ${u.email}`);
  await wait(1200);
  await dismiss(page);
  return s;
}

async function goto(page, base, route) {
  await page.goto(`${base}/#${route}`, { waitUntil: 'networkidle' });
  await wait(1200);
  await dismiss(page);
}

async function createOrg(s, base, name, email) {
  const { page } = s;
  for (const r of ['/create-organization', '/settings/create-organization', '/organizations/create']) {
    await goto(page, base, r);
    if (await visible(page.locator('input[formcontrolname="name"]'))) break;
  }
  await page.locator('input[formcontrolname="name"]').first().fill(name);
  const bill = page.locator('input[formcontrolname="billingEmail"]').first();
  if (await visible(bill)) await bill.fill(email);
  const done = page.waitForResponse((r) => r.url().endsWith('/api/organizations') && r.request().method() === 'POST');
  done.catch(() => {});
  await page.getByRole('button', { name: /submit|save|create/i }).first().click();
  const resp = await done;
  if (!resp.ok()) throw new Error(`create org failed: ${resp.status()}`);
  log(`organisation "${name}" created (${resp.status()})`);
  await wait(2500);
}

async function pick(page, box, text) {
  await box.locator('input').first().click({ force: true }).catch(() => box.click());
  const o = page.locator('.ng-option:visible', { hasText: text }).first();
  await o.waitFor();
  await o.click();
  await page.keyboard.press('Tab');
  await wait(400);
}

async function webLogin(s, base, name, orgName, collectionName, uri) {
  const { page } = s;
  const v = {
    name,
    username: `user-${name}@example.test`,
    password: secret(10),
    uri,
    madeWith: 'web-vault',
    shared: Boolean(orgName),
    totp: null,
    hiddenField: null,
    reprompt: 0,
  };
  await goto(page, base, '/vault');
  await page.locator('#newItemDropdown:visible, #newItemButton:visible').first().click();
  await wait(700);
  const nameBox = page.locator('vault-cipher-form input[formcontrolname="name"]');
  if (!(await visible(nameBox))) {
    for (const role of ['menuitem', 'button', 'radio', 'option']) {
      const b = page.locator('.cdk-overlay-container').getByRole(role, { name: /^\s*login\b/i }).first();
      if (await visible(b)) {
        await b.click();
        break;
      }
    }
    await wait(700);
    const next = page.locator('.cdk-overlay-container').getByRole('button', { name: /^(continue|next)$/i }).first();
    if (!(await visible(nameBox)) && (await visible(next))) await next.click();
  }
  await nameBox.waitFor();
  await nameBox.fill(name);
  if (orgName) {
    await pick(page, page.locator('bit-select[formcontrolname="organizationId"]'), orgName);
    await pick(page, page.locator('bit-multi-select[formcontrolname="collectionIds"]'), collectionName);
  }
  await page.locator('vault-cipher-form input[formcontrolname="username"]').fill(v.username);
  await page.locator('vault-cipher-form input[formcontrolname="password"]').fill(v.password);
  await page.locator('vault-cipher-form input[formcontrolname="uri"]').first().fill(v.uri);
  const done = page.waitForResponse((r) => /\/api\/ciphers(\/create)?$/.test(new URL(r.url()).pathname) && r.request().method() === 'POST');
  done.catch(() => {});
  await page.locator('button[form="cipherForm"]').click();
  const r = await done;
  if (!r.ok()) throw new Error(`create ${name} failed: ${r.status()}`);
  log(`web vault login created: ${name}`);
  await page.keyboard.press('Escape');
  await wait(700);
  return v;
}

class Bw {
  static async start(u, tag) {
    const b = new Bw();
    b.dir = path.join(process.env.RUNNER_TEMP || '/tmp', `bw-qa-${tag}`);
    b.env = {};
    fs.rmSync(b.dir, { recursive: true, force: true });
    fs.mkdirSync(b.dir, { recursive: true });
    await b.run('config', 'server', NEW);
    b.env.BW_SESSION = (await b.run('login', u.email, u.password, '--raw')).trim();
    secrets.push(b.env.BW_SESSION);
    await b.run('sync');
    return b;
  }
  async run(...a) {
    try {
      return (
        await execFileP('bw', a, {
          env: { ...process.env, BITWARDENCLI_APPDATA_DIR: this.dir, ...this.env },
          maxBuffer: 10e6,
        })
      ).stdout;
    } catch (e) {
      throw new Error(`bw ${a.slice(0, 2).join(' ')} failed: ${clean((e.stderr || e.message).slice(0, 400))}`);
    }
  }
  async json(...a) {
    return JSON.parse(await this.run(...a));
  }
}

async function mailLink(to) {
  for (let i = 0; i < 40; i++) {
    const { messages = [] } = await (await fetch(`${MAIL}/api/v1/messages`)).json();
    const m = messages.find((x) => (x.To || []).some((t) => t.Address === to));
    if (m) {
      const full = await (await fetch(`${MAIL}/api/v1/message/${m.ID}`)).json();
      const hit = `${full.Text || ''}\n${full.HTML || ''}`.replaceAll('&amp;', '&').match(/https:\/\/localhost:8443\/[^\s"'<>]+accept-organization[^\s"'<>]*/i);
      if (hit) return hit[0];
    }
    await wait(500);
  }
  throw new Error(`no invite mail for ${to}`);
}

async function rowMenu(page, email, item) {
  const row = page.locator('tr', { hasText: email }).first();
  await row.waitFor();
  await row.locator('button').last().click();
  await wait(400);
  await page.locator('.cdk-overlay-container [role="menuitem"], .cdk-overlay-container button').filter({ hasText: item }).first().click();
  await wait(600);
}

async function actOnMember(browser, owner, orgId, email, itemRe, pathRe, revokedTab = false) {
  const s = await login(browser, owner, NEW);
  const { page } = s;
  await goto(page, NEW, `/organizations/${orgId}/manage/people`);
  await wait(1200);
  if (revokedTab) {
    await page.locator('bit-toggle', { hasText: /revoked/i }).first().click();
    await wait(1000);
  }
  const done = page.waitForResponse((r) => r.request().method() !== 'GET' && pathRe.test(new URL(r.url()).pathname));
  done.catch(() => {});
  await rowMenu(page, email, itemRe);
  const dlg = page.locator('.cdk-overlay-container bit-dialog, .cdk-overlay-container bit-simple-dialog, .cdk-overlay-container [role=dialog], .cdk-overlay-container [role=alertdialog]');
  const btn = dlg.getByRole('button', { name: /^(yes|remove|revoke|revoke access|continue|ok)$/i }).first();
  if (await visible(btn)) await btn.click();
  const resp = await done;
  if (!resp.ok()) throw new Error(`member action failed: ${resp.status()}`);
  log(`${email}: ${resp.request().method()} ${new URL(resp.url()).pathname.replace(/[0-9a-f-]{36}/g, ':id')} ${resp.status()}`);
  await wait(1000);
  await s.ctx.close();
}

const browser = await launchBrowser();
try {
  if (MODE === 'revoke-new') {
    const f = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
    await actOnMember(browser, f.users['owner-new'], f.org.id, f.users['member-new'].email, /^revoke access$/i, /\/users\/[^/]+\/revoke$/);
  } else if (MODE === 'remove-old') {
    const f = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
    await actOnMember(browser, f.users['owner-new'], f.org.id, f.users['member-old'].email, /^remove$/i, /\/users\/[^/]+(\/delete|\/remove)?$/);
  } else {
    const users = {
      'owner-new': { email: 'owner-new@example.test', password: secret() },
      'member-old': { email: 'member-old@example.test', password: secret() },
      'member-new': { email: 'member-new@example.test', password: secret() },
    };
    const pkOwner = await register(browser, users['owner-new'], NEW);
    const pkOld = await register(browser, users['member-old'], OLD);
    const pkNew = await register(browser, users['member-new'], NEW);
    users['owner-new'].privateKeyPrefix = pkOwner;
    users['member-old'].privateKeyPrefix = pkOld;
    users['member-new'].privateKeyPrefix = pkNew;

    const orgName = 'Alpha Org';
    const osess = await login(browser, users['owner-new'], NEW);
    await createOrg(osess, NEW, orgName, users['owner-new'].email);
    await osess.ctx.close();

    const bwOwner = await Bw.start(users['owner-new'], 'owner-new');
    const orgs = await bwOwner.json('list', 'organizations');
    const org = orgs.find((o) => o.name === orgName);
    if (!org) throw new Error('org not found in bw list organizations');

    const cols = {};
    for (const c of ['View', 'NoPass', 'EditNoPass']) {
      const body = { organizationId: org.id, name: `Col ${c}`, externalId: null, groups: [], users: [] };
      const created = JSON.parse(await bwOwner.run('create', 'org-collection', Buffer.from(JSON.stringify(body)).toString('base64'), '--organizationid', org.id));
      cols[c] = created.id;
    }
    log(`created org and 3 collections via official CLI`);

    const expected = {};
    const makeShared = async (name, colKeys, opts = {}) => {
      const totpSecret = opts.totp ? 'JBSWY3DPEHPK3PXP' : null;
      const hiddenVal = opts.hidden ? secret(8) : null;
      const v = {
        name,
        username: `user-${name}@example.test`,
        password: secret(10),
        uri: opts.uri || `https://${name}.example.test/login`,
        totpSecret,
        hiddenFieldName: opts.hidden ? 'API Pin' : null,
        hiddenFieldValue: hiddenVal,
        reprompt: opts.reprompt ? 1 : 0,
        collectionKeys: colKeys,
        shared: true,
      };
      const item = {
        type: 1,
        organizationId: org.id,
        collectionIds: colKeys.map((k) => cols[k]),
        name: v.name,
        reprompt: v.reprompt,
        notes: `Notes for ${name}`,
        login: {
          username: v.username,
          password: v.password,
          totp: totpSecret || undefined,
          uris: [{ match: null, uri: v.uri }],
        },
        fields: opts.hidden ? [{ name: v.hiddenFieldName, value: hiddenVal, type: 1 }] : [],
      };
      const created = JSON.parse(await bwOwner.run('create', 'item', Buffer.from(JSON.stringify(item)).toString('base64')));
      v.id = created.id;
      expected[name] = v;
      log(`CLI shared login created: ${name} (cols=${colKeys.join('+')}, totp=${Boolean(totpSecret)}, hidden=${Boolean(hiddenVal)}, reprompt=${v.reprompt})`);
    };

    await makeShared('in-view', ['View'], { totp: true, hidden: true, uri: 'https://alpha-view.example.test/login' });
    await makeShared('in-nopass', ['NoPass'], { totp: true, hidden: true, uri: 'https://alpha-nopass.example.test/login' });
    await makeShared('in-both-view', ['View', 'NoPass'], { totp: true, hidden: true, uri: 'https://alpha-both-view.example.test/login' });
    await makeShared('in-edit-nopass', ['View', 'EditNoPass'], { totp: true, hidden: true, uri: 'https://alpha-edit-nopass.example.test/login' });
    await makeShared('in-reprompt', ['View'], { totp: true, hidden: true, reprompt: true, uri: 'https://alpha-reprompt.example.test/login' });

    const osess2 = await login(browser, users['owner-new'], NEW);
    expected['web-shared-login'] = await webLogin(osess2, NEW, 'web-shared-login', orgName, 'Col View', 'https://alpha-web.example.test/login');
    await osess2.ctx.close();

    // Personal logins for both members (used in Check 5 to prove personal logins still work)
    const personal = {};
    for (const k of ['member-old', 'member-new']) {
      const bwM = await Bw.start(users[k], k);
      const pw = secret(10);
      const item = {
        type: 1,
        name: `personal-${k}`,
        login: {
          username: `me-${k}@example.test`,
          password: pw,
          uris: [{ match: null, uri: `https://personal-${k}.example.test/login` }],
        },
      };
      const created = JSON.parse(await bwM.run('create', 'item', Buffer.from(JSON.stringify(item)).toString('base64')));
      personal[k] = { id: created.id, name: item.name, username: item.login.username, password: pw, uri: item.login.uris[0].uri };
      log(`CLI personal login created for ${k}`);
    }

    // Invite both members in web vault
    const sInv = await login(browser, users['owner-new'], NEW);
    await goto(sInv.page, NEW, `/organizations/${org.id}/manage/people`);
    for (const k of ['member-old', 'member-new']) {
      await sInv.page.getByRole('button', { name: /invite user/i }).first().click();
      await wait(700);
      const dlg = sInv.page.locator('.cdk-overlay-container');
      await dlg.locator('input[formcontrolname="emails"], input[type="email"], input[placeholder*="email" i]').first().fill(users[k].email);
      const done = sInv.page.waitForResponse((r) => r.url().includes('/invite') && r.request().method() === 'POST');
      done.catch(() => {});
      await dlg.getByRole('button', { name: /^save$/i }).first().click();
      const resp = await done;
      if (!resp.ok()) throw new Error(`invite ${k} failed: ${resp.status()}`);
      log(`invited ${k} (${resp.status()})`);
      await wait(1000);
    }
    await sInv.ctx.close();

    // Accept invites from Mailpit
    for (const k of ['member-old', 'member-new']) {
      const link = await mailLink(users[k].email);
      const sa = await login(browser, users[k], NEW, link);
      const btn = sa.page.getByRole('button', { name: /accept invitation|join organization/i }).first();
      if (await visible(btn)) {
        await btn.click();
        await wait(2000);
      }
      log(`accepted invite for ${k}`);
      await sa.ctx.close();
    }

    // Confirm member-old in web vault
    const sConf = await login(browser, users['owner-new'], NEW);
    await goto(sConf.page, NEW, `/organizations/${org.id}/manage/people`);
    const doneConf = sConf.page.waitForResponse((r) => /\/users\/[^/]+\/confirm$/.test(new URL(r.url()).pathname));
    doneConf.catch(() => {});
    await rowMenu(sConf.page, users['member-old'].email, /^confirm$/i);
    const btnConf = sConf.page.locator('.cdk-overlay-container').getByRole('button', { name: /^confirm$/i }).first();
    if (await visible(btnConf)) await btnConf.click();
    const rConf = await doneConf;
    if (!rConf.ok()) throw new Error(`confirm member-old failed: ${rConf.status()}`);
    log(`confirmed member-old in web vault (${rConf.status()})`);
    await sConf.ctx.close();

    // Confirm member-new with CLI
    const listRes = await bwOwner.json('list', 'org-members', '--organizationid', org.id);
    const byEmail = Object.fromEntries(listRes.map((m) => [m.email, m]));
    await bwOwner.run('confirm', 'org-member', byEmail[users['member-new'].email].id, '--organizationid', org.id);
    log(`confirmed member-new with CLI`);

    // Set collection rights with CLI
    const ids = ['member-old', 'member-new'].map((k) => byEmail[users[k].email].id);
    for (const [c, r, h] of [['View', true, false], ['NoPass', true, true], ['EditNoPass', false, true]]) {
      const body = { organizationId: org.id, name: `Col ${c}`, externalId: null, groups: [], users: ids.map((id) => ({ id, readOnly: r, hidePasswords: h, manage: false })) };
      await bwOwner.run('edit', 'org-collection', cols[c], Buffer.from(JSON.stringify(body)).toString('base64'), '--organizationid', org.id);
    }
    log('collection rights set via CLI');

    // Verify member-new gets expected items in CLI
    const bwCheck = await Bw.start(users['member-new'], 'member-new-check');
    const items = await bwCheck.json('list', 'items');
    for (const i of items) {
      if (expected[i.name]) expected[i.name].id = i.id;
    }
    log(`member-new sees ${items.filter((i) => i.organizationId).length} shared items via official CLI`);

    fs.writeFileSync(
      FIXTURE_PATH,
      JSON.stringify({ users, org: { id: org.id, name: orgName, cols }, expected, personal }, null, 2) + '\n',
    );
    log('fixture written');
  }
} finally {
  await browser.close();
}
