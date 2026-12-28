// Drives ONLY official apps (web vault + CLI). This script never makes a key, account or item itself:
// it clicks, runs `bw`, and stores the /api/sync answers that the official web vault receives.
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const NEW = 'https://localhost:8443';
const OLD = 'https://localhost:8444';
const FLOW = process.env.FLOW; // 'old-account' or 'members', each with its own server
const MAIL = 'http://127.0.0.1:8025';
const OUT = path.resolve(process.env.OUT_DIR);
const CA = process.env.CA_CERT;
fs.mkdirSync(OUT, { recursive: true });

const secrets = [];
const secret = (n = 15) => { const s = crypto.randomBytes(n).toString('base64url') + 'Aa1!'; secrets.push(s); return s; };
const clean = (t) => secrets.reduce((a, s) => a.split(s).join('***'), String(t)).replace(/[A-Za-z0-9+/_=-]{40,}/g, '<long>');
const save = (n, o) => fs.writeFileSync(path.join(OUT, n), JSON.stringify(o, null, 2) + '\n');
const report = { steps: [], errors: [], checks: {} };
const log = (m) => { console.log(clean(m)); report.steps.push(clean(m)); };

const users = {};
for (const [k, base] of [['owner-new', NEW], ['owner-old', OLD], ['member-old', OLD], ['member-new', NEW]])
  users[k] = { email: `${k}@example.test`, password: secret(), madeWith: base === OLD ? 'old web vault' : 'current web vault' };
const expected = {}; // item name -> values typed into the official apps
const persist = () => { save('creds.json', users); save('expected.json', expected); save('report.json', report); };

const home = path.join(process.env.RUNNER_TEMP || '/tmp', 'home');
const nss = path.join(home, '.pki', 'nssdb');
fs.mkdirSync(nss, { recursive: true });
execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nss}`]);
execFileSync('certutil', ['-A', '-n', 'ThrowawayCA', '-t', 'C,,', '-i', CA, '-d', `sql:${nss}`]);
const browser = await chromium.launch({ channel: 'chrome', env: { ...process.env, HOME: home } });

let shots = 0;
const shot = async (page, name) => { await page.screenshot({ path: path.join(OUT, `${String(++shots).padStart(2, '0')}-${name}.png`) }).catch(() => {}); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function open(tag) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, locale: 'en-US' });
  const page = await ctx.newPage();
  page.setDefaultTimeout(20000);
  const s = { ctx, page, sync: null, wire: [] };
  page.on('response', async (r) => {
    const u = r.url();
    try { if (u.includes('/api/sync') && r.ok()) { s.sync = await r.json(); s.syncCount = (s.syncCount || 0) + 1; } } catch {}
    if (r.request().method() !== 'GET' && /\/(api|identity)\//.test(u)) s.wire.push(`${r.request().method()} ${new URL(u).pathname.replace(/[0-9a-f-]{36}/g, ':id')} ${r.status()}`);
  });
  page.on('request', (r) => {
    if (r.method() === 'POST' && r.url().includes('register/finish')) {
      try { const b = JSON.parse(r.postData()); report.checks[`register-body ${tag}`] = Object.keys(b).sort(); } catch {}
    }
  });
  return s;
}
const visible = async (l) => (await l.count()) > 0 && (await l.first().isVisible());
async function dismiss(page) {
  for (let i = 0; i < 6; i++) {
    let hit = false;
    for (const re of [/^add it later$/i, /^skip to web app$/i, /^skip$/i, /^not now$/i, /^maybe later$/i, /^dismiss$/i, /^got it$/i, /^skip tour$/i]) {
      for (const role of ['button', 'link']) {
        const b = page.getByRole(role, { name: re }).first();
        if (await visible(b)) { await b.click({ timeout: 3000 }).catch(() => {}); hit = true; await wait(900); }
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
async function register(k, base) {
  const u = users[k]; const s = await open(k); const { page } = s;
  await page.goto(`${base}/#/signup`, { waitUntil: 'networkidle' });
  const email = page.locator('input[type="email"]:visible, input[formcontrolname="email"]:visible').first();
  await email.waitFor(); await email.fill(u.email);
  await page.getByRole('button', { name: /^continue$/i }).first().click();
  await finishRegister(page, u);
  for (let i = 0; i < 40 && !s.sync; i++) await wait(500);
  await dismiss(page); await shot(page, `${k}-registered`);
  if (!s.sync) throw new Error('no sync after sign-up: ' + s.wire.join(', '));
  save(`sync-${k}-0-just-registered.json`, s.sync);
  log(`registered ${k}: ${s.wire.filter((w) => w.includes('register')).join(', ')}`);
  await s.ctx.close();
}
async function login(k, base = NEW, s = null, url = null) {
  const u = users[k]; s ||= await open(k); const { page } = s;
  await page.goto(url || `${base}/#/login`, { waitUntil: 'networkidle' });
  if (!(await visible(pwInputs(page)))) {
    const email = page.locator('input[type="email"]:visible').first();
    await email.waitFor(); if (!(await email.inputValue())) await email.fill(u.email);
    await page.getByRole('button', { name: /^continue$/i }).first().click();
  }
  await pwInputs(page).first().waitFor();
  s.sync = null;
  await pwInputs(page).first().fill(u.password); await pwInputs(page).first().press('Enter');
  for (let i = 0; i < 50 && !s.sync; i++) await wait(500);
  if (!s.sync) { await shot(page, `${k}-login-failed`); throw new Error('no sync after login: ' + s.wire.join(', ')); }
  await wait(1500); await dismiss(page);
  return s;
}
async function snap(k, name, base = NEW) {
  const s = await login(k, base); save(`sync-${k}-${name}.json`, s.sync);
  const c = s.sync; log(`sync ${k} ${name}: orgs=${c.profile.organizations.length} shared=${c.ciphers.filter((x) => x.organizationId).length} collections=${c.collections.length}`);
  await shot(s.page, `${k}-${name}`); return s;
}
async function goto(page, base, route) { await page.goto(`${base}/#${route}`, { waitUntil: 'networkidle' }); await wait(1500); await dismiss(page); }

async function createOrg(s, base, name, email) {
  const { page } = s;
  for (const r of ['/create-organization', '/settings/create-organization', '/organizations/create']) {
    await goto(page, base, r);
    if (await visible(page.locator('input[formcontrolname="name"]'))) break;
  }
  await page.locator('input[formcontrolname="name"]').first().fill(name);
  const bill = page.locator('input[formcontrolname="billingEmail"]').first();
  if (await visible(bill)) await bill.fill(email);
  const done = page.waitForResponse((r) => r.url().endsWith('/api/organizations') && r.request().method() === 'POST'); done.catch(() => {});
  await page.getByRole('button', { name: /submit|save|create/i }).first().click();
  log(`organisation made in web vault: ${(await done).status()}`); await wait(3000);
}
async function pick(page, box, text) {
  await box.locator('input').first().click({ force: true }).catch(() => box.click());
  const o = page.locator('.ng-option:visible', { hasText: text }).first();
  await o.waitFor(); await o.click(); await page.keyboard.press('Tab'); await wait(400);
}
async function webLogin(s, base, name, org = null, collection = null) {
  const { page } = s; const v = { username: `user-${name}`, password: secret(9), uri: 'https://login.example.test/', madeWith: base === OLD ? 'old web vault' : 'current web vault', shared: Boolean(org) };
  await goto(page, base, '/vault');
  await page.locator('#newItemDropdown:visible, #newItemButton:visible').first().click(); await wait(800);
  const nameBox = page.locator('vault-cipher-form input[formcontrolname="name"]');
  if (!(await visible(nameBox))) {
    for (const role of ['menuitem', 'button', 'radio', 'option']) {
      const b = page.locator('.cdk-overlay-container').getByRole(role, { name: /^\s*login\b/i }).first();
      if (await visible(b)) { await b.click(); break; }
    }
    await wait(800);
    const next = page.locator('.cdk-overlay-container').getByRole('button', { name: /^(continue|next)$/i }).first();
    if (!(await visible(nameBox)) && (await visible(next))) await next.click();
  }
  await nameBox.waitFor(); await nameBox.fill(name);
  if (org) {
    await pick(page, page.locator('bit-select[formcontrolname="organizationId"]'), org);
    await pick(page, page.locator('bit-multi-select[formcontrolname="collectionIds"]'), collection);
  }
  await page.locator('vault-cipher-form input[formcontrolname="username"]').fill(v.username);
  await page.locator('vault-cipher-form input[formcontrolname="password"]').fill(v.password);
  await page.locator('vault-cipher-form input[formcontrolname="uri"]').first().fill(v.uri);
  await shot(page, `form-${name}`);
  const done = page.waitForResponse((r) => /\/api\/ciphers(\/create)?$/.test(new URL(r.url()).pathname) && r.request().method() === 'POST'); done.catch(() => {});
  await page.locator('button[form="cipherForm"]').click();
  const r = await done; const body = r.request().postDataJSON() || {}; const c = body.cipher || body;
  report.checks[`create-body ${name}`] = { path: new URL(r.url()).pathname, status: r.status(), keys: Object.keys(c).sort(), nullKeys: Object.keys(c).filter((x) => c[x] === null).sort() };
  if (!r.ok()) throw new Error(`create ${name} -> ${r.status()}`);
  expected[name] = v; log(`web vault login made: ${name}`);
  await page.keyboard.press('Escape'); await wait(800);
}

class Bw {
  static async start(k) {
    const b = new Bw(); b.dir = path.join(process.env.RUNNER_TEMP || '/tmp', `bw-${k}`); b.env = {};
    fs.rmSync(b.dir, { recursive: true, force: true }); fs.mkdirSync(b.dir);
    await b.run('config', 'server', NEW);
    b.env.BW_SESSION = (await b.run('login', users[k].email, users[k].password, '--raw')).trim(); secrets.push(b.env.BW_SESSION);
    await b.run('sync'); return b;
  }
  async run(...a) {
    try { return (await promisify(execFile)('bw', a, { encoding: 'utf8', timeout: 90000, env: { ...process.env, NODE_EXTRA_CA_CERTS: CA, BW_NOINTERACTION: 'true', BITWARDENCLI_APPDATA_DIR: this.dir, ...this.env } })).stdout; }
    catch (e) { throw new Error(`bw ${a[0]} ${a[1] || ''}: ${clean(String(e.stderr || e.message)).slice(0, 300)}`); }
  }
  async json(...a) { return JSON.parse(await this.run(...a)); }
  make(kind, obj, ...a) { return this.json('create', kind, Buffer.from(JSON.stringify(obj)).toString('base64'), ...a); }
}
async function cliLogin(bw, name, org = null, cols = null) {
  const v = { username: `user-${name}`, password: secret(9), uri: 'https://login.example.test/', totp: 'JBSWY3DPEHPK3PXP', hidden: secret(6), madeWith: 'CLI', shared: Boolean(org) };
  await bw.make('item', { organizationId: org, collectionIds: cols, type: 1, name, notes: 'made-up note', favorite: false, reprompt: 0, fields: [{ name: 'pin', value: v.hidden, type: 1 }], login: { username: v.username, password: v.password, totp: v.totp, uris: [{ match: null, uri: v.uri }] } });
  expected[name] = v; log(`CLI login made: ${name}`);
}
async function phase(name, fn) {
  try { const t0 = Date.now(); await Promise.race([fn(), new Promise((_, no) => setTimeout(() => no(new Error('part took longer than 150 s')), 150000).unref())]); console.log(`--- ${name}: ok ${Math.round((Date.now() - t0) / 1000)}s`); report.checks[`phase ${name}`] = 'ok'; }
  catch (e) { const m = clean(e.message).split('\n').slice(0, 6).join(' | ').slice(0, 600); report.errors.push({ phase: name, m }); console.log(`FAILED ${name}: ${m}`);
    for (const c of browser.contexts()) for (const p of c.pages()) { const n = `error-${name.replace(/\W+/g, '-')}`; await shot(p, n); const text = await p.locator('body').innerText({ timeout: 3000 }).catch(() => 'no text'); fs.writeFileSync(path.join(OUT, `${String(shots).padStart(2, '0')}-${n}.txt`), `${p.url()}\n${text}\n`); } }
  persist();
}

const org = {}; let bwNew, bwOld;
await phase('versions', async () => {
  const cfg = await (await fetch(`${NEW}/api/config`)).json();
  report.versions = { cli: execFileSync('bw', ['--version'], { encoding: 'utf8' }).trim(), currentWeb: await (await fetch(`${NEW}/version.json`)).json().catch(() => null), oldWeb: await (await fetch(`${OLD}/version.json`)).json().catch(() => null), currentWebVw: await (await fetch(`${NEW}/vw-version.json`)).json().catch(() => null), oldWebVw: await (await fetch(`${OLD}/vw-version.json`)).json().catch(() => null), server: await (await fetch(`${NEW}/api/version`)).json(), featureStates: cfg.featureStates };
  log(JSON.stringify(report.versions));
});
await Promise.all([['owner-new', NEW], ['owner-old', OLD], ['member-old', OLD]].filter(([k]) => (k === 'owner-old') === (FLOW === 'old-account')).map(([k, b]) => phase(`register ${k}`, () => register(k, b))));

const ownerFlow = async (k, O) => {
  const t = k.split('-')[1];
  if (k === 'owner-old') await phase('old web vault login in old account', async () => { const s = await login(k, OLD); await webLogin(s, OLD, 'oldweb-personal-old'); await s.ctx.close(); });
  let bw;
  await phase(`${k} organisation`, async () => {
    const s = await login(k); await createOrg(s, NEW, O, users[k].email); await s.ctx.close();
    bw = await Bw.start(k); if (k === 'owner-new') bwNew = bw; else bwOld = bw;
    const id = (await bw.json('list', 'organizations'))[0].id;
    org[k] = { id, name: O, cols: {} };
    for (const c of ['View', 'NoPass', 'EditNoPass']) org[k].cols[c] = (await bw.make('org-collection', { organizationId: id, name: `Col ${c}`, externalId: null, groups: [], users: [] }, '--organizationid', id)).id;
    log(`${k} collections made with CLI: ${Object.keys(org[k].cols).length}`);
  });
  await phase(`${k} CLI logins`, async () => {
    const c = org[k].cols; await bw.run('sync');
    await cliLogin(bw, `cli-personal-${t}`);
    await cliLogin(bw, `cli-shared-${t}`, org[k].id, [c.View]);
    if (t === 'new') { await cliLogin(bw, 'in-nopass', org[k].id, [c.NoPass]); await cliLogin(bw, 'in-view-and-nopass', org[k].id, [c.View, c.NoPass]); await cliLogin(bw, 'in-view-and-editnopass', org[k].id, [c.View, c.EditNoPass]); }
  });
  await phase(`${k} web logins`, async () => {
    const s = await login(k);
    try { await webLogin(s, NEW, `web-personal-${t}`); await webLogin(s, NEW, `web-shared-${t}`, O, 'Col View'); } finally { report.checks[`wire ${k}`] = s.wire.slice(-15); }
    await s.ctx.close();
  });
  await phase(`${k} snapshot`, async () => { const s = await snap(k, '1-owner'); await s.ctx.close(); });
};
if (FLOW === 'old-account') {
  await ownerFlow('owner-old', 'Old Org');
  persist(); await browser.close(); console.log(`phases failed: ${report.errors.length}`); process.exit(0);
}
await ownerFlow('owner-new', 'New Org');

const membersPage = async () => { const s = await login('owner-new'); await goto(s.page, NEW, `/organizations/${org['owner-new'].id}/members`); return s; };
async function rowMenu(page, email, item) {
  const row = page.locator('tr', { hasText: email }).first(); await row.waitFor();
  await row.getByRole('button').last().click(); await wait(500);
  await page.getByRole('menuitem', { name: item }).first().click(); await wait(1200);
}
async function inviteLink(email) {
  for (let i = 0; i < 40; i++) {
    const l = await (await fetch(`${MAIL}/api/v1/search?query=${encodeURIComponent(`to:${email}`)}`)).json();
    for (const m of l.messages || []) {
      const d = await (await fetch(`${MAIL}/api/v1/message/${m.ID}`)).json();
      const h = /https:\/\/localhost:8443\/[^\s"'<>]*accept-organization[^\s"'<>]*/.exec(d.HTML || d.Text);
      if (h) return h[0].replace(/&amp;/g, '&').replace(/&#x3D;/gi, '=');
    }
    await wait(500);
  }
  throw new Error('no invite mail');
}
const members = {};
const listMembers = async () => { await bwNew.run('sync'); for (const m of await bwNew.json('list', 'org-members', '--organizationid', org['owner-new'].id)) members[m.email] = m; return members; };
await phase('invite in web vault', async () => {
  const s = await membersPage(); const { page } = s; await shot(page, 'members-before');
  for (const k of ['member-old', 'member-new']) {
    await page.getByRole('button', { name: /invite member/i }).first().click();
    await page.locator('#emails').fill(users[k].email);
    const done = page.waitForResponse((r) => r.url().endsWith('/users/invite')); done.catch(() => {});
    await page.getByRole('button', { name: /^(invite|save)$/i }).last().click();
    log(`invited ${k}: ${(await done).status()}`); await wait(1500);
  }
  await shot(page, 'members-invited'); await s.ctx.close();
  log('status after invite: ' + Object.values(await listMembers()).map((m) => m.status).join(','));
});
await phase('member-old accepts', async () => {
  const s0 = await snap('member-old', '1-invited'); await s0.ctx.close();
  const s = await login('member-old', NEW, null, await inviteLink(users['member-old'].email)); await wait(5000); await dismiss(s.page); await shot(s.page, 'member-old-accepted');
  report.checks['accept member-old'] = s.wire.filter((w) => w.includes('accept')); log('accept: ' + report.checks['accept member-old'].join()); await s.ctx.close();
});
await phase('member-new signs up from the invite', async () => {
  const s = await open('member-new'); const { page } = s;
  await page.goto(await inviteLink(users['member-new'].email), { waitUntil: 'networkidle' }); await wait(2000); await shot(page, 'member-new-invite');
  await finishRegister(page, users['member-new']);
  for (let i = 0; i < 40 && !s.sync; i++) await wait(500);
  await wait(4000); await dismiss(page); await shot(page, 'member-new-accepted');
  report.checks['accept member-new'] = s.wire.filter((w) => /accept|register/.test(w)); log('accept: ' + report.checks['accept member-new'].join()); await s.ctx.close();
});
await phase('accepted, not confirmed', async () => {
  log('status: ' + Object.values(await listMembers()).map((m) => m.status).join(','));
  await Promise.all(['member-old', 'member-new'].map(async (k) => { const s = await snap(k, '2-accepted'); await s.ctx.close(); }));
});
await phase('confirm member-old in web vault', async () => {
  const s = await membersPage(); const { page } = s;
  const done = page.waitForResponse((r) => /\/users\/[^/]+\/confirm$/.test(new URL(r.url()).pathname)); done.catch(() => {});
  await rowMenu(page, users['member-old'].email, /^confirm$/i); await shot(page, 'confirm-dialog');
  const b = page.locator('.cdk-overlay-container').getByRole('button', { name: /^confirm$/i }).first();
  if (await visible(b)) await b.click();
  log(`confirmed in web vault: ${(await done).status()}`); await wait(1500); await shot(page, 'members-confirmed'); await s.ctx.close();
});
await phase('confirm member-new with CLI', async () => {
  const m = (await listMembers())[users['member-new'].email]; await bwNew.run('confirm', 'org-member', m.id, '--organizationid', org['owner-new'].id);
  log('status: ' + Object.values(await listMembers()).map((x) => x.status).join(','));
});
await phase('confirmed, no collections', async () => { await Promise.all(['member-old', 'member-new'].map(async (k) => { const s = await snap(k, '3-confirmed-no-collections'); await s.ctx.close(); })); });
await phase('rights with CLI', async () => {
  const o = org['owner-new']; const ids = ['member-old', 'member-new'].map((k) => members[users[k].email].id);
  for (const [c, r, h] of [['View', true, false], ['NoPass', true, true], ['EditNoPass', false, true]]) {
    const body = { organizationId: o.id, name: `Col ${c}`, externalId: null, groups: [], users: ids.map((id) => ({ id, readOnly: r, hidePasswords: h, manage: false })) };
    await bwNew.run('edit', 'org-collection', o.cols[c], Buffer.from(JSON.stringify(body)).toString('base64'), '--organizationid', o.id);
  }
  log('rights set');
});
await phase('member with rights', async () => {
  await Promise.all(['member-old', 'member-new'].map(async (k) => {
    const s = await snap(k, '4-with-rights');
    await goto(s.page, NEW, '/vault'); await shot(s.page, `${k}-shared-list`);
    const row = s.page.getByText(/^\s*in-nopass\s*$/).first();
    if (await visible(row)) { await row.click(); await wait(2500); await shot(s.page, `${k}-web-opens-nopass`); }
    await s.ctx.close();
    const items = await (await Bw.start(k)).json('list', 'items');
    report.checks[`official CLI opens as ${k}`] = items.map((i) => ({ name: i.name, viewPassword: i.viewPassword, edit: i.edit, usernameRight: i.login?.username === expected[i.name]?.username, passwordRight: i.login?.password === expected[i.name]?.password, passwordShown: Boolean(i.login?.password) }));
    log(JSON.stringify(report.checks[`official CLI opens as ${k}`]));
  }));
});
await phase('member-new only no-password collection', async () => {
  const o = org['owner-new'];
  const body = { organizationId: o.id, name: 'Col View', externalId: null, groups: [], users: [{ id: members[users['member-old'].email].id, readOnly: true, hidePasswords: false, manage: false }] };
  await bwNew.run('edit', 'org-collection', o.cols.View, Buffer.from(JSON.stringify(body)).toString('base64'), '--organizationid', o.id);
  const s = await snap('member-new', '5-out-of-view-collection'); await s.ctx.close();
});
await phase('revoke and remove in web vault', async () => {
  const act = async (k, item, re, revoked = false) => {
    const s = await membersPage(); const { page } = s;
    // The 'All' list leaves out revoked members, so switch to their own list when needed.
    if (revoked) { await page.locator('bit-toggle', { hasText: /revoked/i }).first().click(); await wait(1000); }
    const done = page.waitForResponse((r) => r.request().method() !== 'GET' && re.test(new URL(r.url()).pathname)); done.catch(() => {});
    await rowMenu(page, users[k].email, item); await shot(page, `dialog-${k}`);
    const b = page.locator('.cdk-overlay-container bit-dialog, .cdk-overlay-container bit-simple-dialog, .cdk-overlay-container [role=dialog], .cdk-overlay-container [role=alertdialog]').getByRole('button', { name: /^(yes|remove|revoke|revoke access|continue|ok)$/i }).first();
    if (await visible(b)) await b.click();
    const r = await done; log(`${k} ${r.request().method()} ${new URL(r.url()).pathname.replace(/[0-9a-f-]{36}/g, ':id')} ${r.status()}`); await wait(1500); await shot(page, `after-${k}`); await s.ctx.close();
  };
  await act('member-new', /^revoke access$/i, /\/users\/[^/]+\/revoke$/);
  let s = await snap('member-new', '6-revoked'); await s.ctx.close();
  await act('member-old', /^remove$/i, /\/users\/[^/]+(\/delete|\/remove)?$/);
  s = await snap('member-old', '6-removed'); await s.ctx.close();
  await act('member-new', /^remove$/i, /\/users\/[^/]+(\/delete|\/remove)?$/, true);
  s = await snap('member-new', '7-removed'); await s.ctx.close();
});
await phase('owner after', async () => { const s = await snap('owner-new', '2-after-removal'); await s.ctx.close(); });
persist(); await browser.close();
console.log(`phases failed: ${report.errors.length}`);
