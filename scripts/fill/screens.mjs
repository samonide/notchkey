// Every Fill screen in the real toolbar popup: pressed for real, compared with the page, and pictured in light and dark.
// Made-up people, sites and passwords only.
import { form, LOGIN, P, script, U } from './cases.mjs';

export const SECRET = 'Fill-Pw-9!xyz';
const ME = 'mira@holt.test';
const LAB = 'Holt Homelab';
const STUDIO = 'Tidewater Studio';
const LONG = 'Förderverein der Freunde & Ehemaligen <Musikschule> Langenhagen e. V.';
const FAR = 'session-renewal.account-verification.region-north-europe-1.internal-services';
const COUK = 'long-river-rowing-club.co.uk';

/** id: name, username, address it is saved for, what is special */
const LOGINS = {
  code: ['Code', ME, 'https://code.test', { otp: true }],
  deploys: ['Code deploys', 'holt-deploy', 'https://code.test', { org: LAB, otp: true }],
  billing: ['Studio billing', 'tidewater-billing', 'https://code.test', { org: STUDIO, see: false, otp: true }],
  nopass: ['Code', ME, 'https://nopass.test', { pass: null }],
  nouser: ['Code', null, 'https://nouser.test', {}],
  ask: ['Code', ME, 'https://ask.test', { ask: true }],
  pve: ['Proxmox', 'root@pam', 'https://pve.lab.test', { org: LAB }],
  viewer: ['Proxmox, read only', 'viewer@pve', 'https://pve.lab.test', {}],
  pveask: ['Proxmox', 'root@pam', 'https://pve.asklab.test', { org: LAB, ask: true }],
  tide: ['Tidewater', ME, 'https://tidewater.test', {}],
  gitea: ['Gitea', 'mira', 'https://git.gitea.test', {}],
  rowing: ['Rowing club', ME, `https://shop.${COUK}`, {}],
  three: ['Tidewater', 'billing', 'https://accounts.tides.test', { org: STUDIO }],
  threeask: ['Tidewater', 'billing', 'https://accounts.tideask.test', { org: STUDIO, ask: true }],
  threelong: ['Tidewater', 'billing', `https://${FAR}.accounts.tidelong.test`, { org: STUDIO, ask: true }],
  many1: ['Code', ME, 'https://many.test', {}],
  many2: ['Code archive', 'holt-archive', 'https://many.test', { org: LAB }],
  many3: ['Code deploys', 'holt-deploy', 'https://many.test', { org: LAB }],
  many4: ['Code old', 'mira.holt', 'https://many.test', {}],
  many5: ['Studio billing', 'tidewater-billing', 'https://many.test', { org: STUDIO, see: false }],
  long: ['Mitgliederverwaltung und Raumbuchung (nur Vorstand, bitte nicht ändern)', 'vorstand-kassenfuehrung+raumbuchung@musikschule-langenhagen.test', 'https://anmeldung.serviceportal.musikschule-langenhagen.test', { org: LONG, see: false }],
  mail: ['Mail', ME, 'https://mail.test', {}],
  mixed: ['Router', 'admin', 'http://mixed.test', {}],
  mixedlong: ['Router backup', 'vorstand-kassenfuehrung+raumbuchung@musikschule-langenhagen.test', 'https://mixed.test', {}],
};

export const SCREEN_HOSTS = [
  ...new Set(Object.values(LOGINS).map(([, , uri]) => new URL(uri).hostname)),
  `members.${COUK}`, 'books.tides.test', 'books.tideask.test', 'books.tidelong.test',
];

/** Puts the logins and their organisations into the account of the test server. */
export async function fillVault(account, c) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' }, true, ['encrypt', 'decrypt'],
  );
  const orgs = {};
  for (const name of [LAB, STUDIO, LONG]) {
    const key = c.randomBytes(64);
    const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pair.publicKey, key));
    orgs[name] = { key, id: `org-${Object.keys(orgs).length}`, name, status: 2, enabled: true, wrapped: `4.${c.bytesToBase64(wrapped)}` };
  }
  account.profile = {
    privateKey: await c.encryptV1(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), account.userKey),
    organizations: Object.values(orgs).map(({ key, wrapped, ...org }) => ({ ...org, key: wrapped })),
  };
  account.ciphers = await Promise.all(
    Object.entries(LOGINS).map(async ([id, [name, user, uri, o]]) => {
      const org = orgs[o.org];
      const itemKey = org ? c.randomBytes(64) : account.userKey;
      const enc = (text) => c.encryptV1(c.utf8ToBytes(text), itemKey);
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', c.utf8ToBytes(uri)));
      return {
        id, type: 1, reprompt: o.ask ? 1 : 0, viewPassword: o.see ?? true, organizationId: org?.id ?? null,
        ...(org && { key: await c.encryptV1(itemKey, org.key) }),
        name: await enc(name),
        login: {
          username: user && (await enc(user)),
          password: o.pass === null ? null : await enc(SECRET),
          uris: [{ uri: await enc(uri), uriChecksum: await enc(c.bytesToBase64(digest)) }],
          ...(o.otp && { totp: await enc('JBSWY3DPEHPK3PXP') }),
        },
      };
    }),
  );
}

const to = (action) => form(undefined, `action="${action}"`);
const step = form(`${U}<button>Next</button>`);
const code = 'https://code.test';
const NOPE = { fields: ['', ''] };
const HALF = LOGIN + script(`u.addEventListener('input', () => f.setAttribute('action', 'https://evil.test/take'))`);
const EMPTIED = LOGIN + script(`p.addEventListener('change', () => setTimeout(() => (p.value = '')))`);
const HALF_BAR = 'Only the username was filled.';
const GONE_BAR = 'Filled, but the page didn’t keep it.';

/**
 * One picture each, named like the design's. at + html: the page. press: how often. says: texts that must be on screen.
 * fields: what the page holds afterwards.
 */
const PICTURES = [
  { id: 'home', at: code, html: LOGIN, press: 0, says: ['Fill', 'Code deploys'], ...NOPE },
  { id: 'filled', at: code, html: LOGIN, by: 'key', says: ['Filled', 'Filled. Press Enter on the page'], fields: [ME, SECRET] },
  { id: 'user', at: code, html: step, says: ['Username filled', 'Username filled, no password field'], fields: [ME] },
  { id: 'pass', at: code, html: form(`${P}<button>Sign in</button>`), by: 'key', says: ['Password filled', 'Password filled, no username field'], fields: [SECRET] },
  { id: 'nopass', at: 'https://nopass.test', html: LOGIN, says: ['Username filled, no password saved'], fields: [ME, ''] },
  { id: 'nouser', at: 'https://nouser.test', html: LOGIN, says: ['No username', 'Password filled, no username saved'], fields: ['', SECRET] },
  { id: 'gone', at: code, html: EMPTIED, says: ['Filled, but the page didn’t keep it. Copy the password and paste it there.'], fields: [ME, ''] },
  { id: 'unsaved', at: 'https://nouser.test', html: step, says: ['Nothing filled. No username saved in this login. That’s all this page asks for.'], fields: [''] },
  { id: 'signup', at: code, html: form(`${U}${P}<input type=password name=again><button>Create account</button>`), says: ['Nothing filled. This isn’t a login form. It looks like a sign-up or password change.'], fields: ['', '', ''] },
  { id: 'several', at: code, html: LOGIN + LOGIN.replaceAll(/id=(\w)/g, 'id=$12'), by: 'key', says: ['Nothing filled. There are several login forms. Click into the one you want, then press Fill again.'], fields: ['', '', '', ''] },
  { id: 'sealed', at: code, html: '<iframe width=500 height=300 src="https://evil.test/frame"></iframe>', says: ['Nothing filled. notchkey can’t reach the form. Part of this page is closed off, such as a frame. Copy the password instead.'], fields: [] },
  { id: 'blocked', at: code, path: '/doc.pdf', says: ['Nothing filled. notchkey can’t fill this page. Copy the password instead.'] },
  { id: 'half', at: code, html: HALF, says: ['Only the username was filled. The page changed after that. Check the address, then close and reopen notchkey.'], fields: [ME, ''] },
  { id: 'stale', at: code, html: LOGIN, meanwhile: 'edit', says: ['Nothing filled. This login was just updated. Press Fill again to use the new one.'], ...NOPE },
  // Not in the design: the login went away, so there is no place left for its message
  { id: 'extra-login-deleted', at: code, html: LOGIN, meanwhile: 'delete', says: ['Nothing filled. That login is gone.'], ...NOPE },
  { id: 'extra-half', at: code, html: HALF, after: 'delete', first: HALF_BAR, says: [HALF_BAR], fields: [ME, ''] },
  { id: 'extra-gone', at: code, html: EMPTIED, after: 'delete', first: GONE_BAR, says: [GONE_BAR], fields: [ME, ''] },
  { id: 'extra-notsecure-long', at: 'http://mixed.test', html: LOGIN, choose: 'mixed', press: 0, says: ['Not secure', 'Router backup'], ...NOPE },
  { id: 'locked', at: code, html: LOGIN, meanwhile: 'lock', says: ['Locked', 'Nothing was filled.'], ...NOPE },
  { id: 'noform', at: code, html: '<h1>News</h1>', by: 'key', says: ['Nothing filled. No login form found. Open the sign-in page and try again. If you can see a form, copy the password instead.'], fields: [] },
  { id: 'changed', at: code, html: LOGIN, meanwhile: 'move', says: ['Nothing filled. The page changed. Check the address, then close and reopen notchkey.'], ...NOPE },
  { id: 'http-before', at: 'http://pve.lab.test', html: LOGIN, press: 0, says: ['This page isn’t secure. Check the address before you type your password.'], ...NOPE },
  { id: 'http', at: 'http://pve.lab.test', html: LOGIN, says: ['Fill anyway', 'Not filled yet. This page isn’t secure. Your password could be read on the way.'], ...NOPE },
  { id: 'address', at: 'https://tidewater.test', html: to('https://accounts.tidewater.test/in'), says: ['Not filled yet. This form sends to accounts.tidewater.test The same site, at another address.'], ...NOPE },
  { id: 'port', at: 'https://git.gitea.test', html: to('https://git.gitea.test:8443/in'), says: ['This form sends to git.gitea.test:8443'], ...NOPE },
  { id: 'near', at: `https://members.${COUK}`, html: LOGIN, says: [`Not filled yet. This login is saved for shop.${COUK}`], ...NOPE },
  { id: 'moved', at: 'https://tidewater.test', html: to('https://accounts.tidewater.test/in'), press: 2, between: `f.setAttribute('action', 'https://id.tidewater.test/in')`, says: ['Fill anyway', 'Still not filled. This form sends to id.tidewater.test'], ...NOPE },
  { id: 'both', at: 'http://pve.lab.test', html: to('http://auth.lab.test/in'), says: ['Not filled yet. Check these first:', 'This page isn’t secure Sends to auth.lab.test'], ...NOPE },
  { id: 'three', at: 'http://books.tides.test', html: to('http://login.tides.test/in'), by: 'key', says: ['This page isn’t secure Saved for accounts.tides.test Sends to login.tides.test'], ...NOPE },
  { id: 'three-ask', at: 'http://books.tideask.test', html: to('http://login.tideask.test/in'), says: ['Check these first:', 'This login asks for it before filling.', 'Fill anyway'], ...NOPE },
  { id: 'three-ask-long', at: 'http://books.tidelong.test', html: to(`http://${FAR}.login.tidelong.test/in`), says: [`Saved for ${FAR}.accounts.tidelong.test`, `Sends to ${FAR}.login.tidelong.test`], ...NOPE },
  { id: 'three-page', at: 'http://books.tides.test', html: to('http://login.tides.test/in'), page: true, says: ['Check these first:', 'Fill anyway'], ...NOPE },
  { id: 'refused', at: code, html: to('https://code.test.session-check.test/take'), says: ['Not filled. This form sends to code.test.session-check.test That isn’t code.test. Be careful with your password here.'], ...NOPE },
  { id: 'refused-long', at: `https://members.${COUK}`, html: to(`https://signin.members.account-verification.session-renewal.${COUK}.check-id.test/take`), says: [`sends to signin.members.account-verification.session-renewal.${COUK}.check-id.test`], ...NOPE },
  { id: 'tohttp', at: code, html: to('http://code.test/in'), says: ['Not filled. This form sends to http://code.test Without https, your password could be read on the way.'], ...NOPE },
  { id: 'ask', at: 'https://ask.test', html: LOGIN, by: 'key', says: ['Master password', 'This login asks for it before filling.'], ...NOPE },
  { id: 'ask-wrong', at: 'https://ask.test', html: LOGIN, type: 'not the password', says: ['That master password didn’t match.'], ...NOPE },
  { id: 'http-ask', at: 'http://pve.asklab.test', html: LOGIN, says: ['Not filled yet. This page isn’t secure.', 'This login asks for it before filling.', 'Fill anyway'], ...NOPE },
  { id: 'nosee', at: code, html: LOGIN, choose: 'billing', press: 0, says: [`You can fill this password, but ${STUDIO} doesn’t let you see or copy it.`], ...NOPE },
  { id: 'nosee-page', at: code, html: LOGIN, choose: 'billing', page: true, press: 0, says: [`You can fill this password, but ${STUDIO} doesn’t let you see or copy it.`], ...NOPE },
  { id: 'page', at: code, html: LOGIN, page: true, press: 0, says: ['Fill'], ...NOPE },
  { id: 'page-http', at: 'http://pve.lab.test', html: LOGIN, page: true, by: 'key', says: ['Not filled yet. This page isn’t secure.', 'Fill anyway'], ...NOPE },
  { id: 'page-other', at: code, html: LOGIN, other: 'mail', press: 0, says: ['Mail'], ...NOPE },
  { id: 'many', at: 'https://many.test', html: LOGIN, choose: 'many5', press: 0, says: ['tidewater-billing'], ...NOPE },
  { id: 'long', at: 'https://anmeldung.serviceportal.musikschule-langenhagen.test', html: LOGIN, press: 0, says: ['Förderverein der Freunde & Ehemaligen <Musikschule>'], ...NOPE },
];

/** Runs everything. `t` is the open browser with its helpers from test-fill.mjs. */
export async function screens(t) {
  const { ask, inPage, openPopup, closed, start, test, same, until, sleep, x, values, hits, account, b, master, picture, browser } = t;
  const see = () => ask('popup', 'see', { secret: SECRET });
  const click = async (sel) => {
    const at = await until(() => ask('popup', 'spot', { sel }), `${sel} on screen`);
    x('mousemove', ...at, 'click', 1);
  };
  const shows = async (text) => {
    let now;
    await until(async () => {
      now = await see();
      return (Array.isArray(text) ? text : [text]).every((one) => now.text.includes(one) || now.foot.includes(one));
    }, 'x', 6000).catch(() => {
      throw new Error(`not on screen: ${JSON.stringify(text)}. There is: ${now?.text.slice(0, 700)} | ${now?.foot}`);
    });
    same(now.leak, false, 'the popup got the password');
    same(now.wide, false, 'wider than the window');
    if (now.message) same(/Nothing (was )?filled|Only the username|didn’t keep/.test(now.foot), false, 'said twice');
    return now;
  };
  const open = async () => {
    await openPopup();
    let last = null;
    await until(async () => {
      const { chosen, hasFocus, focus } = await see();
      last = { chosen, hasFocus, focus };
      return chosen && hasFocus && focus === 'q';
    }, 'the logins for this site').catch((e) => {
      throw new Error(`${e.message}, last seen: ${JSON.stringify(last)}`);
    });
  };
  const press = (by) => (by === 'key' ? void x('key', 'Return') : click('[data-act=fill]'));
  const choose = async (by, id) => {
    for (let i = 0; i < 6 && (await see()).chosen !== id; i++) {
      if (by === 'key') x('key', 'Down');
      else await click(`#site-accts [data-item-id="${id}"]`);
      await sleep(150);
    }
    same((await see()).chosen, id, 'chosen login');
  };
  const typeMaster = async (text) => {
    await until(async () => (await see()).focus === 'hrmp', 'cursor in the master password field');
    x('type', '--delay', '25', text);
  };
  /** The popup says it for a moment, then goes away by itself. */
  const closesByItself = async () => {
    await sleep(1900);
    same(await ask('popup', 'self', {}, 700).then(() => 'open', () => 'closed'), 'closed', 'popup after the fill');
  };

  for (const by of ['mouse', 'key']) {
    await test(`${by}: a login`, async () => {
      const tabId = await start(LOGIN, code, `/a-${by}`);
      await open();
      await press(by);
      const now = await shows(['Filled', 'Filled. Press Enter on the page']);
      same(now.heard > 0, true, 'listened to the connection');
      same(await values(tabId), [ME, SECRET], 'fields');
      await closesByItself();
      same(hits, [], 'nothing sent before Enter');
      x('key', 'Return');
      await until(() => hits.includes('/sent'), 'Enter on the page sends the form', 3000);
    });

    await test(`${by}: a shared login`, async () => {
      const tabId = await start(LOGIN, code, `/b-${by}`);
      await open();
      await choose(by, 'deploys');
      await shows(LAB);
      await press(by);
      await shows('Filled. Press Enter on the page');
      same(await values(tabId), ['holt-deploy', SECRET], 'fields');
      await closesByItself();
    });

    await test(`${by}: a shared login with a hidden password`, async () => {
      const tabId = await start(LOGIN, code, `/c-${by}`);
      await open();
      await choose(by, 'billing');
      await shows(`You can fill this password, but ${STUDIO} doesn’t let you see or copy it.`);
      same(await ask('popup', 'spot', { sel: '[data-act=copyHome][data-kind=password]:not([aria-disabled=true])' }), null, 'a way to copy it');
      await press(by);
      await shows('Filled. Press Enter on the page');
      same(await values(tabId), ['tidewater-billing', SECRET], 'fields');
      await closesByItself();
    });

    await test(`${by}: two steps`, async () => {
      let tabId = await start(step, code, `/d1-${by}`);
      await open();
      await press(by);
      await shows('Username filled, no password field');
      same(await values(tabId), [ME], 'first page');
      await closesByItself();
      tabId = await start(form(`${P}<button>Sign in</button>`), code, `/d2-${by}`);
      await open();
      await press(by);
      await shows('Password filled, no username field');
      same(await values(tabId), [SECRET], 'second page');
      await closesByItself();
    });

    await test(`${by}: second press on a page without https`, async () => {
      const tabId = await start(LOGIN, 'http://pve.lab.test', `/e-${by}`);
      await open();
      if (by === 'key') {
        x('keydown', 'Return');
        await sleep(1300);
        x('keyup', 'Return');
      } else {
        x('mousemove', ...(await ask('popup', 'spot', { sel: '[data-act=fill]' })), 'click', '--repeat', 2, '--delay', 120, 1);
      }
      const { repeats } = await shows(['Not filled yet. This page isn’t secure.', 'Fill anyway']);
      await sleep(300);
      same(await values(tabId), ['', ''], `after a ${by === 'key' ? 'held Enter' : 'double click'}`);
      await sleep(500);
      await press(by);
      await shows('Filled. Press Enter on the page');
      same(await values(tabId), ['root@pam', SECRET], 'after the second press');
      await closesByItself();
      return by === 'key' ? { repeatsOfHeldEnter: repeats } : undefined;
    });

    await test(`${by}: a neighbour address`, async () => {
      const tabId = await start(LOGIN, `https://members.${COUK}`, `/n-${by}`);
      await open();
      await press(by);
      await shows(`This login is saved for shop.${COUK}`);
      same(await values(tabId), ['', ''], 'after one press');
      await sleep(700);
      await press(by);
      await shows('Filled. Press Enter on the page');
      same(await values(tabId), [ME, SECRET], 'after the second press');
    });

    await test(`${by}: master password, wrong and right`, async () => {
      const tabId = await start(LOGIN, 'https://ask.test', `/g-${by}`);
      const submit = () => (by === 'key' ? x('key', 'Return') : click('#hrf [type=submit]'));
      await open();
      await press(by);
      await typeMaster('not the password');
      await submit();
      await shows('That master password didn’t match.');
      same(await values(tabId), ['', ''], 'after the wrong one');
      await sleep(1100); // The next try has to wait this long
      await typeMaster(master);
      await submit();
      await shows('Filled. Press Enter on the page');
      same(await values(tabId), [ME, SECRET], 'after the right one');
      await closesByItself();
    });

    await test(`${by}: nothing to fill, the message stays`, async () => {
      await start('<h1>News</h1>', code, `/h-${by}`);
      await open();
      await press(by);
      await shows('Nothing filled. No login form found.');
      await sleep(2500);
      await shows('Nothing filled. No login form found.');
    });
  }

  await test('esc: second press warning ends safely', async () => {
    const tabId = await start(LOGIN, 'http://pve.lab.test', '/esc-http');
    await open();
    await press('mouse');
    await shows(['Not filled yet. This page isn’t secure.', 'Fill anyway']);
    x('key', 'Escape');
    if (browser === 'firefox') {
      await closed();
      same(await values(tabId), ['', ''], 'after Esc closes the popup');
      await open();
    } else {
      await until(async () => !(await see()).message, 'warning dismissed');
    }
    const now = await see();
    same(now.message, null, 'warning gone');
    same(now.fill?.startsWith('Fill:'), true, 'back to Fill');
    same(await values(tabId), ['', ''], 'fields');
  });

  await test('esc: master password prompt ends safely', async () => {
    const tabId = await start(LOGIN, 'https://ask.test', '/esc-ask');
    await open();
    await press('mouse');
    await typeMaster('partial-fill-secret');
    await until(async () => !(await see()).promptEmpty, 'text in the master password field');
    x('key', 'Escape');
    if (browser === 'firefox') {
      await closed();
      same(await values(tabId), ['', ''], 'after Esc closes the popup');
      await open();
    } else {
      await until(async () => !(await see()).prompt, 'prompt dismissed');
      await sleep(600); // Past the browser's double-click window on the same pixel
    }
    same((await see()).prompt, false, 'prompt gone');
    same(await values(tabId), ['', ''], 'after Esc');
    await press('mouse');
    await until(async () => (await see()).prompt, 'prompt reopened');
    same((await see()).promptEmpty, true, 'nothing typed left');
    same(await values(tabId), ['', ''], 'fields');
  });

  await test('warning: pushState takes it away, one press only brings it back', async () => {
    const tabId = await start(LOGIN, 'http://pve.lab.test', '/warn-push');
    await open();
    await press('mouse');
    await shows(['Not filled yet. This page isn’t secure.', 'Fill anyway']);
    await inPage(tabId, `history.pushState(0, '', '/warn-pushed')`);
    await until(async () => {
      const now = await see();
      return !now.message && now.fill?.startsWith('Fill:');
    }, 'back to Fill without a warning');
    await sleep(700); // Long enough to count as a second press
    await press('mouse');
    await shows(['Not filled yet. This page isn’t secure.', 'Fill anyway']);
    same(await values(tabId), ['', ''], 'after one press on the changed page');
    await sleep(700);
    await press('mouse');
    await shows('Filled. Press Enter on the page');
    same(await values(tabId), ['root@pam', SECRET], 'after the second press');
  });

  await test('warning: pushState takes it away together with the master password prompt', async () => {
    const tabId = await start(LOGIN, 'http://pve.asklab.test', '/warn-ask-push');
    await open();
    await press('mouse');
    await shows(['Not filled yet. This page isn’t secure.', 'This login asks for it before filling.']);
    await inPage(tabId, `history.pushState(0, '', '/warn-ask-pushed')`);
    await until(async () => {
      const now = await see();
      return !now.message && !now.prompt && now.fill?.startsWith('Fill:');
    }, 'back to Fill without a warning');
    await sleep(700);
    await press('mouse');
    await shows(['Not filled yet. This page isn’t secure.', 'This login asks for it before filling.']);
    await typeMaster(master);
    same(await values(tabId), ['', ''], 'before the master password is sent');
    await click('#hrf [type=submit]');
    await shows('Filled. Press Enter on the page');
    same(await values(tabId), ['root@pam', SECRET], 'after the master password');
  });

  await test('held Enter: dropped on the button of the master password prompt', async () => {
    await start(LOGIN, 'https://ask.test', '/held-submit');
    await open();
    await press('mouse');
    await until(async () => (await see()).prompt, 'the master password prompt');
    same(await ask('popup', 'heldEnterDropped', { sel: '#hrf [type=submit]' }), true, 'dropped');
  });

  const all = account.ciphers;
  /** Changes the saved login "code" on the server, and syncs. */
  const changeLogin = async (how) => {
    const saved = (id) => all.find((c) => c.id === id).login;
    const next = await {
      edit: async () => ({ ...saved('code'), password: await account.enc('Another-Pw-7!') }),
      readdress: () => ({ ...saved('code'), uris: saved('mail').uris }),
      delete: () => null,
    }[how]();
    account.ciphers = all.flatMap((c) => (c.id !== 'code' ? c : next ? { ...c, login: next } : []));
    await b.say({ type: 'sync' });
  };
  const undoChange = async () => {
    await ask('bg', 'unhold').catch(() => {});
    if (account.ciphers === all) return;
    account.ciphers = all;
    await b.say({ type: 'sync' });
  };

  const GONE = 'Nothing filled. That login is gone.';
  for (const [how, text, action, act] of [
    ['delete', GONE, 'choosing another login', () => choose('mouse', 'billing')],
    ['readdress', 'Nothing was filled.', 'typing', async () => {
      await click('#q'); // The mouse left the cursor on the Fill button
      x('type', 'c');
    }],
  ]) {
    await test(`bottom bar: ${how} during a fill, the text stays until ${action}`, async () => {
      const tabId = await start(LOGIN, code, `/bar-${how}`);
      try {
        await open();
        await ask('bg', 'hold', { at: 'tab' });
        await press('mouse');
        await ask('bg', 'reached');
        await changeLogin(how);
        await ask('bg', 'release');
        await shows(text);
        await sleep(5600); // Other messages leave after 5 s
        same((await see()).foot, text, 'bottom bar after more than 5 s');
        same((await see()).chosen, 'deploys', 'chosen by itself');
        await act();
        await until(async () => (await see()).foot.startsWith('Unlocked until'), `the text leaves after ${action}`, 3000);
        same(await values(tabId), ['', ''], 'fields');
      } finally {
        await undoChange();
      }
    });
  }

  await test('bottom bar: the login goes away after the answer', async () => {
    await start('<h1>News</h1>', code, '/bar-after');
    try {
      await open();
      await press('mouse');
      await shows('Nothing filled. No login form found.');
      await changeLogin('delete');
      await shows(GONE);
      if (browser === 'firefox') return; // Esc closes the popup there
      x('key', 'Escape');
      await until(async () => (await see()).foot.startsWith('Unlocked until'), 'the text leaves after Esc', 3000);
    } finally {
      await undoChange();
    }
  });

  for (const [name, html, text] of [['half', HALF, HALF_BAR], ['gone', EMPTIED, GONE_BAR]]) {
    for (const how of ['the login is deleted', browser === 'chrome' ? 'reload, another login is chosen' : 'tab switch']) {
      await test(`bar only: ${name}, ${how}`, async () => {
        const file = `/left-${name}-${how.length}`;
        const other = how === 'tab switch' ? await start(LOGIN, code, `${file}-other`) : null;
        const tabId = await start(html, code, file);
        try {
          await open();
          same((await see()).locks, 0, 'extra Lock button before');
          // Chrome closes the popup on a tab switch. After a reload it chooses the first login again.
          if (how.startsWith('reload')) await choose('mouse', 'deploys');
          await press('mouse');
          await until(async () => (await see()).message?.startsWith(text), 'the message in the card');
          same((await see()).locks, 0, 'extra Lock button next to the message in the card');
          if (!how.startsWith('reload')) same(await values(tabId), [ME, ''], 'fields');
          if (how === 'the login is deleted') await changeLogin('delete');
          else if (other === null) await b.call('tabs.reload', tabId);
          else await b.call('tabs.update', other, { active: true });
          const inBar = async () => {
            const now = await see();
            return [now.message, now.foot, now.locks, now.footCut];
          };
          await until(async () => !(await see()).message, 'the message leaves with its login');
          await sleep(700);
          same(await inBar(), [null, text, 1, false], '[card, bar, Lock button, bar text cut]');
          await sleep(5600); // Other messages leave after 5 s
          same(await inBar(), [null, text, 1, false], '[card, bar, Lock button, bar text cut] after more than 5 s');
          await click('#q');
          x('type', 'c');
          await until(async () => (await see()).foot.startsWith('Unlocked until'), 'the text leaves after typing', 3000);
          same((await see()).locks, 0, 'extra Lock button afterwards');
        } finally {
          await undoChange();
        }
      });
    }
  }

  for (const by of ['mouse', 'key']) {
    await test(`lock button: next to a text that stays, by ${by}`, async () => {
      await start('<h1>News</h1>', code, `/lock-${by}`);
      try {
        await open();
        await click('[data-act=copyHome][data-kind=username]');
        await until(async () => /copied/i.test((await see()).foot), 'a short message');
        same((await see()).locks, 0, 'extra Lock button next to a short message');
        await press('mouse');
        await shows('Nothing filled. No login form found.');
        await changeLogin('delete');
        await shows(GONE);
        same((await see()).locks, 1, 'Lock button');
        if (by === 'mouse') await click('.foot .ib[data-act=lock]');
        else {
          await click('#q');
          for (let i = 0; i < 60 && (await see()).focus !== 'lock'; i++) x('key', 'Tab');
          same((await see()).focus, 'lock', 'reached with Tab');
          x('key', 'Return');
        }
        await until(async () => (await see()).text.includes('Locked'), 'the Locked screen');
      } finally {
        await b.say({ type: 'unlock', masterPassword: master, stayDuration: '4h' });
        await undoChange();
      }
    });
  }

  await test('tag: "Not secure" stays inside its row next to a very long username', async () => {
    await start(LOGIN, 'http://mixed.test', '/tag');
    await open();
    await choose('mouse', 'mixed');
    const tags = await ask('popup', 'tags');
    same(tags.map((t) => t.id), ['mixedlong'], 'rows with a tag');
    if (!tags[0].inside) same(tags[0], 'inside', 'the tag');
  });

  for (const [where, by] of [['search box', 'key'], ['page of the login', 'mouse'], ['page of the login', 'key']]) {
    await test(`loading: ${by} on the ${where} fills nothing until the logins for the site are there`, async () => {
      const tabId = await start(LOGIN, code, `/loading-${where.length}-${by}`);
      const onPage = where !== 'search box';
      try {
        await open();
        if (onPage) {
          await click('#site-accts .more');
          await until(async () => (await see()).focus === 'fill', 'the page of the login');
        }
        await ask('popup', 'holdSite');
        await changeLogin('edit');
        await until(() => ask('popup', 'siteHeld'), 'the logins for the site are loading');
        const now = await see();
        same([now.chosen, now.focus], [null, onPage ? 'fill' : 'q'], 'chosen login and cursor while loading');
        await press(by);
        await sleep(1000);
        same(await values(tabId), ['', ''], 'after a press while loading');
        await ask('popup', 'releaseSite');
        if (!onPage) await until(async () => (await see()).chosen === 'code', 'the logins for the site');
        await sleep(600); // Past the double-click window
        await press(by);
        await shows('Filled. Press Enter on the page');
        same(await values(tabId), [ME, 'Another-Pw-7!'], 'after a press when they are there');
      } finally {
        await undoChange();
      }
    });
  }

  const CHANGED = 'Nothing filled. The page changed.';
  for (const change of ['reload', 'tab switch']) {
    for (const [where, id] of [['home', 'code'], ['home', 'deploys'], ['page', 'code']]) {
      for (const late of [false, true]) {
        await test(`interrupted: ${change}, ${id} on ${where}, ${late ? 'answer before the tab event' : 'tab event before the answer'}`, async () => {
          const file = `/cut-${change.length}-${where}-${id}-${late}`;
          // The page itself reports a fill: after a reload Firefox lets nobody look
          const html = LOGIN + script(`addEventListener('input', () => fetch('/leak'))`);
          const other = change === 'reload' ? null : await start(html, code, `${file}-other`);
          const tabId = await start(html, code, file);
          await open();
          if (id !== 'code') await choose('mouse', id);
          if (where === 'page') {
            await click('#site-accts .more');
            await until(async () => (await see()).focus === 'fill', 'the page of the login');
          }
          await ask('bg', 'hold', { at: 'tab' });
          if (late) await ask('popup', 'holdTabEvents');
          await press('mouse');
          await ask('bg', 'reached');
          if (other === null) await b.call('tabs.reload', tabId);
          else await b.call('tabs.update', other, { active: true });
          await sleep(700);
          if (!(await ask('popup', 'self', {}, 1500).catch(() => null))) {
            await ask('bg', 'release');
            await sleep(500);
            same(hits, [], 'filled');
            return { note: 'the browser closed the popup' };
          }
          if (late) same((await ask('popup', 'tabEventsHeld')) > 0, true, 'a tab event is waiting');
          await ask('bg', 'release');
          if (late) {
            await shows(CHANGED);
            await ask('popup', 'releaseTabEvents');
          }
          await sleep(700);
          /** In the card of that login, or in the bar without it. Never in both. */
          const told = async (when) => {
            const now = await see();
            const card = where === 'page' ? now.fill !== null : now.chosen === id;
            const got = [now.message?.startsWith(CHANGED) ?? false, now.foot === 'Nothing was filled.'];
            same(got, [card, !card], `[in the card, in the bar] ${when}, card ${card ? 'there' : 'gone'}`);
            return card ? 'card' : 'bar';
          };
          const place = await told('at first');
          if (late) {
            await sleep(5600); // Other messages leave after 5 s
            await told('after more than 5 s');
          }
          same(hits, [], 'filled');
          await click(where === 'page' ? '[data-act=back]' : '#q');
          if (where === 'home') x('type', 'c');
          await until(async () => {
            const now = await see();
            return !now.message && now.foot.startsWith('Unlocked until');
          }, 'the text leaves after the next action', 3000);
          return { place };
        });
      }
    }
  }

  for (const [i, s] of PICTURES.entries()) {
    await test(`picture f-${s.id}`, async () => {
      const by = s.by ?? 'mouse';
      const tabId = await start(s.html ?? '', s.at, s.path ?? `/p-${i}`);
      try {
        await open();
        await ask('popup', 'stayOpen');
        if (s.choose) await choose(by, s.choose);
        if (s.page) await click('#site-accts .more');
        if (s.other) {
          await click('#tab-logins');
          await click('#q');
          x('type', s.other);
          await click(`#list [data-item-id="${s.other}"] .open`);
        }
        if (s.page || s.other) await until(async () => (await see()).chosen === null, 'the page of the login');
        if (s.other) same((await see()).fill, null, 'Fill button for another site');
        if (s.meanwhile) await ask('bg', 'hold', { at: 'tab' });
        for (let n = 0; n < (s.press ?? 1); n++) {
          if (n > 0) {
            await shows('Fill anyway');
            await sleep(700);
            if (s.between) await inPage(tabId, s.between);
          }
          await press(by);
        }
        if (s.meanwhile) {
          await ask('bg', 'reached');
          if (s.meanwhile === 'lock') await b.say({ type: 'lock' });
          else if (s.meanwhile === 'move') await inPage(tabId, `history.pushState(0, '', '/elsewhere')`);
          else await changeLogin(s.meanwhile);
          await ask('bg', 'release');
        }
        if (s.type) {
          await typeMaster(s.type);
          await click('#hrf [type=submit]');
        }
        if (s.after) {
          await shows(s.first);
          await changeLogin(s.after);
          await until(async () => !(await see()).message, 'the message leaves with its login');
        }
        await shows(s.says);
        if (s.fields) same(await values(tabId), s.fields, 'fields');
        await picture(`f-${s.id}`);
        same((await see()).leak, false, 'the popup got the password');
      } finally {
        if (s.meanwhile === 'lock') await b.say({ type: 'unlock', masterPassword: master, stayDuration: '4h' });
        await undoChange();
      }
    });
  }
}
