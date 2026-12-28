import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { before, describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, toArrayBuffer, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import type { RawCipher } from '../src/crypto/vault.js';
import type { PageArgs } from '../src/fill/page.js';
import type { ExtPort, WebExtApi } from '../src/platform/ext.js';
import type { FillRequest, FillResult } from '../src/types/messages.js';

const EMAIL = 'mira@example.test';
const MASTER = 'correct-horse-battery-staple';
const KDF = { kdf: 0 as const, iterations: 600_000 };
const SECRET = 'Pw-never-shown-81!';
const HIDDEN = 'Org-hidden-pw-17!';
const ROOT = process.cwd();
const assets = {
  wasmBytes: fs.readFileSync(path.join(ROOT, 'out/core/notchkey_core.wasm')),
  pslBytes: new Uint8Array(fs.readFileSync(path.join(ROOT, 'out/core/psl.bin'))),
};

let account: { hash: string; wrapped: string; key: Uint8Array };
let organisation: { key: Uint8Array; profile: Record<string, unknown> };

before(async () => {
  const master = await deriveMasterKey(MASTER, EMAIL, KDF);
  const key = randomBytes(64);
  account = {
    key,
    hash: await hashMasterPassword(master, MASTER),
    wrapped: await encryptV1(key, await stretchMasterKey(master)),
  };
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const orgKey = randomBytes(64);
  const wrappedOrg = await crypto.subtle.encrypt('RSA-OAEP', pair.publicKey, toArrayBuffer(orgKey));
  organisation = {
    key: orgKey,
    profile: {
      privateKey: await encryptV1(
        new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
        key,
      ),
      organizations: [
        {
          id: 'org-1',
          name: 'Tidewater Studio',
          status: 2,
          enabled: true,
          key: `4.${bytesToBase64(new Uint8Array(wrappedOrg))}`,
        },
        {
          id: 'org-closed',
          name: 'Closed Studio',
          status: 2,
          enabled: false,
          key: `4.${bytesToBase64(new Uint8Array(wrappedOrg))}`,
        },
      ],
    },
  };
});

interface LoginOptions {
  username?: string;
  password?: string;
  uri?: string;
  match?: number;
  reprompt?: number;
  org?: 'org-1' | 'org-closed';
  hidden?: boolean;
}

async function login(id: string, o: LoginOptions = {}): Promise<RawCipher> {
  const org = o.org ?? (o.hidden ? 'org-1' : null);
  const key = org ? organisation.key : account.key;
  const enc = (text: string) => encryptV1(utf8ToBytes(text), key);
  return {
    id,
    type: 1,
    organizationId: org,
    ...(org ? { viewPassword: !o.hidden } : {}),
    reprompt: o.reprompt ?? 0,
    name: await enc(id),
    login: {
      username: o.username === '' ? null : await enc(o.username ?? 'mira'),
      password: o.password === '' ? null : await enc(o.password ?? SECRET),
      uris: [{ uri: await enc(o.uri ?? 'https://app.site.test/login'), match: o.match ?? 0 }],
    },
  };
}

type Mode = PageArgs['mode'];

/** A made-up tab that answers like the page script does. */
function makePage(url: string) {
  return {
    url,
    tabId: 7,
    activeTabId: 7,
    hasUser: true,
    hasPassword: true,
    destinations: [new URL(url).origin],
    access: true,
    stop: null as string | null,
    kept: true,
    doc: null as string | null,
    mark: null as string | null,
    written: [] as Array<{ username: string | null; password: string | null }>,
    calls: [] as PageArgs[],
    before: {} as Partial<Record<Mode | 'tab', () => unknown>>,
    after: {} as Partial<Record<Mode, () => unknown>>,
    reload() {
      this.doc = this.mark = null;
    },
  };
}

async function setup(ciphers: RawCipher[], url = 'https://app.site.test/login') {
  const page = makePage(url);
  const clock = { now: Date.now() };
  const vault = { ciphers, profile: organisation.profile };
  const area = () => {
    const map = new Map<string, unknown>();
    return {
      async get(keys?: string | string[] | null) {
        const wanted = keys == null ? [...map.keys()] : [keys].flat();
        return Object.fromEntries(
          wanted.filter((k) => map.has(k)).map((k) => [k, structuredClone(map.get(k))]),
        );
      },
      async set(items: Record<string, unknown>) {
        for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
      },
      async remove(keys: string | string[]) {
        for (const k of [keys].flat()) map.delete(k);
      },
      async clear() {
        map.clear();
      },
    };
  };
  const tab = () => ({
    id: page.activeTabId,
    active: true,
    ...(page.access ? { url: page.url } : {}),
  });
  const ext = {
    storage: { local: area(), session: area() },
    alarms: { create() {}, clear: async () => true, onAlarm: { addListener() {} } },
    permissions: { contains: async () => true, request: async () => true },
    runtime: {
      getURL: (p: string) => `chrome-extension://test/${p}`,
      sendMessage: async () => undefined,
      onMessage: { addListener() {} },
    },
    tabs: {
      query: async () => [tab()],
      get: async (id: number) => {
        await page.before.tab?.();
        return { ...tab(), id, active: id === page.activeTabId };
      },
    },
    scripting: {
      async executeScript({ target, args: [a] }: { target: { tabId: number }; args: [PageArgs] }) {
        page.calls.push(structuredClone(a));
        await page.before[a.mode]?.();
        if (!page.access || target.tabId !== page.tabId) throw new Error('Missing host permission');
        const answer = () => {
          if (page.stop === 'blocked') return { stop: 'blocked' };
          if (a.mode === 'open') return (page.doc = a.doc), { ok: true };
          if (a.mode === 'kept') return { kept: page.kept };
          if (a.mode === 'look') {
            if (a.doc !== page.doc) return { stop: 'changed' };
            if (page.stop) return { stop: page.stop };
            page.mark = a.mark;
            const { url: at, hasUser, hasPassword, destinations } = page;
            return { url: at, hasUser, hasPassword, destinations: [...destinations] };
          }
          const good = page.mark === a.mark && page.url === a.url;
          page.mark = null;
          if (!good) return { stop: 'changed' };
          page.written.push({ username: a.username, password: a.password });
          return { ok: true };
        };
        const result = answer();
        await page.after[a.mode]?.();
        return [{ result }];
      },
    },
  } as unknown as WebExtApi;

  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
  const server = (async (input: string | URL | Request) => {
    const at = String(input instanceof Request ? input.url : input);
    if (at.endsWith('/prelogin')) return json({ kdf: KDF.kdf, kdfIterations: KDF.iterations });
    if (at.endsWith('/token')) {
      return json({ access_token: 'a', refresh_token: 'r', Key: account.wrapped });
    }
    return at.includes('/api/sync') ? json(vault) : new Response('', { status: 404 });
  }) as typeof fetch;
  const background = createBackgroundController(ext, server, {
    coreAssetLoader: async () => assets,
    now: () => clock.now,
  });
  const connected = await background.handleMessage({
    type: 'connect',
    serverUrl: 'https://vault.example.test',
    email: EMAIL,
    masterPassword: MASTER,
    stayDuration: '4h',
  });
  assert.equal(connected.ok, true, JSON.stringify(connected));
  const sync = () => background.handleMessage({ type: 'sync' });
  await sync();

  const said: unknown[] = []; // everything that ever reached the popup
  function openPopup() {
    let receive!: (m: unknown) => void;
    let drop!: () => void;
    const waiting = new Map<number, (r: FillResult) => void>();
    let next = 1;
    background.handleFillPort({
      name: 'fill',
      disconnect() {},
      postMessage(m: { id: number; result: FillResult }) {
        said.push(m);
        waiting.get(m.id)?.(m.result);
      },
      onMessage: { addListener: (cb: typeof receive) => (receive = cb) },
      onDisconnect: { addListener: (cb: typeof drop) => (drop = cb) },
    } as unknown as ExtPort);
    const send = (req: Record<string, unknown>) =>
      new Promise<FillResult>((resolve) => {
        const id = next++;
        waiting.set(id, resolve);
        receive({ id, ...req } as FillRequest);
      });
    return {
      open: () => send({ type: 'open' }),
      press: (itemId: string, more: { repeat?: boolean; masterPassword?: string } = {}) =>
        send({ type: 'press', itemId, repeat: false, ...more }),
      reset: () => send({ type: 'reset' }),
      close: () => drop(),
    };
  }
  const popup = openPopup();
  await popup.open();
  const wait = (ms = 700) => void (clock.now += ms);
  return { page, clock, vault, background, sync, popup, openPopup, said, wait };
}

const stop = (name: string, more = {}) => ({ kind: 'stop', stop: name, ...more });

describe('Fill: what is written and what the popup hears', () => {
  it('fills both values and never tells the popup, the look or the result any of them', async () => {
    const t = await setup([await login('a')]);
    assert.deepEqual(await t.popup.press('a'), { kind: 'done', done: 'filled' });
    assert.deepEqual(t.page.written, [{ username: 'mira', password: SECRET }]);
    assert.ok(!JSON.stringify(t.said).includes(SECRET));
    for (const call of t.page.calls.filter((c) => c.mode !== 'fill')) {
      assert.ok(!JSON.stringify(call).includes(SECRET), call.mode);
    }
  });

  it('names what the page has and what the login has', async () => {
    const t = await setup([
      await login('both'),
      await login('nopass', { password: '' }),
      await login('nouser', { username: '' }),
      await login('empty', { username: '', password: '' }),
    ]);
    const on = async (id: string, hasUser: boolean, hasPassword: boolean) => {
      Object.assign(t.page, { hasUser, hasPassword });
      return t.popup.press(id);
    };
    const done = (name: string) => ({ kind: 'done', done: name });
    assert.deepEqual(await on('both', true, false), done('userStep'));
    assert.deepEqual(await on('both', false, true), done('passStep'));
    assert.deepEqual(await on('nopass', true, true), done('noPass'));
    assert.deepEqual(await on('nouser', true, true), done('noUser'));
    assert.deepEqual(await on('nouser', true, false), stop('unsaved', { what: 'username' }));
    assert.deepEqual(await on('nopass', false, true), stop('unsaved', { what: 'password' }));
    assert.deepEqual(await on('empty', true, true), stop('unsaved', { what: 'username or password' }));
    t.page.kept = false;
    assert.deepEqual(await on('both', true, true), stop('gone'));
  });

  it('passes every "nothing filled" answer of the page on', async () => {
    const t = await setup([await login('a')]);
    for (const name of ['noform', 'signup', 'several', 'sealed']) {
      t.page.stop = name;
      assert.deepEqual(await t.popup.press('a'), stop(name));
    }
    assert.deepEqual(t.page.written, []);
  });

  it('fills a hidden shared password, but never shows, copies or returns it', async () => {
    const t = await setup([await login('shared', { hidden: true, password: HIDDEN })]);
    assert.deepEqual(await t.popup.press('shared'), { kind: 'done', done: 'filled' });
    assert.equal(t.page.written[0]?.password, HIDDEN);
    const target = { kind: 'password' as const };
    for (const type of ['revealItemSecret', 'copyItemValue'] as const) {
      const res = await t.background.handleItemMessage({ type, itemId: 'shared', target });
      assert.equal(res.ok, false);
      assert.equal((res as { reason: string }).reason, 'view_password_denied');
    }
    assert.ok(!JSON.stringify(t.said).includes(HIDDEN));
  });

  it('fills a shared login of an open organisation', async () => {
    const t = await setup([await login('shared', { org: 'org-1' })]);
    assert.deepEqual(await t.popup.press('shared'), { kind: 'done', done: 'filled' });
    assert.deepEqual(t.page.written, [{ username: 'mira', password: SECRET }]);
    assert.ok(!JSON.stringify(t.said).includes(SECRET));
  });

  it('never touches the page for a shared login of a closed organisation', async () => {
    const closed = await login('closed', { org: 'org-closed' });
    const alone = await setup([closed]);
    assert.deepEqual(await alone.popup.open(), { kind: 'nologin' });
    assert.notEqual((await alone.popup.press('closed')).kind, 'done');
    assert.deepEqual(alone.page.calls, []);

    // Next to a login that does fit, so the page is open for a fill
    const t = await setup([await login('own'), closed]);
    const answer = await t.popup.press('closed');
    assert.equal(answer.kind, 'error');
    assert.equal((answer as { reason: string }).reason, 'shared_unsupported');
    assert.deepEqual(t.page.calls.map((c) => c.mode), ['open']);
    assert.deepEqual(t.page.written, []);
    assert.ok(!JSON.stringify([alone.said, t.said]).includes(SECRET));
  });
});

describe('Fill: master password (J)', () => {
  it('is good for one fill and never opens Copy', async () => {
    const t = await setup([await login('a', { reprompt: 1 })]);
    assert.deepEqual(await t.popup.press('a'), { kind: 'ask' });
    const wrong = await t.popup.press('a', { masterPassword: 'nope' });
    assert.equal(wrong.kind === 'password' && wrong.reason, 'wrong_password');
    assert.deepEqual(t.page.written, []);
    t.wait(2000);
    assert.deepEqual(await t.popup.press('a', { masterPassword: MASTER }), {
      kind: 'done',
      done: 'filled',
    });
    const copy = await t.background.handleItemMessage({
      type: 'copyItemValue',
      itemId: 'a',
      target: { kind: 'password' },
    });
    assert.equal(copy.ok === false && copy.reason, 'reprompt_required');
    assert.deepEqual(await t.popup.press('a'), { kind: 'ask' });
    assert.equal(t.page.written.length, 1);
  });

  it('is never asked for a form that is refused, and is asked together with a warning', async () => {
    const t = await setup([await login('a', { reprompt: 1, uri: 'http://app.site.test' })], 'http://app.site.test/');
    t.page.destinations = ['https://evil.test'];
    assert.deepEqual(await t.popup.press('a'), stop('refused', { to: 'https://evil.test' }));
    t.page.destinations = ['http://app.site.test'];
    const first = await t.popup.press('a');
    assert.deepEqual(first, { kind: 'warn', warn: [{ k: 'http' }], again: false, ask: true });
    assert.equal((await t.popup.press('a', { masterPassword: MASTER })).kind, 'done');
  });

  it('looks again after checking it', async () => {
    const t = await setup([await login('a', { reprompt: 1 })]);
    let looks = 0;
    t.page.after.look = () => {
      if (++looks === 1) t.page.destinations = ['https://id.site.test'];
    };
    const res = await t.popup.press('a', { masterPassword: MASTER });
    assert.equal(res.kind, 'warn');
    assert.deepEqual(t.page.written, []);
  });
});

describe('Fill: page and popup changes (A, H)', () => {
  const changes: Record<string, (t: Awaited<ReturnType<typeof setup>>) => void> = {
    reload: (t) => t.page.reload(),
    'other path': (t) => void (t.page.url = 'https://app.site.test/other'),
    'access lost': (t) => void (t.page.access = false),
    'tab switch': (t) => void (t.page.activeTabId = 8),
  };
  for (const [name, change] of Object.entries(changes)) {
    for (const step of ['look', 'tab', 'fill'] as const) {
      // Once the write call is out, a tab switch can't stop it any more
      if (step === 'fill' && name === 'tab switch') continue;
      it(`${name} at step "${step}": nothing written`, async () => {
        const t = await setup([await login('a')]);
        t.page.before[step] = () => change(t);
        assert.deepEqual(await t.popup.press('a'), stop('changed'));
        assert.deepEqual(t.page.written, []);
      });
    }
  }

  it('never moves on to another tab', async () => {
    const t = await setup([await login('a')]);
    t.page.activeTabId = 8;
    assert.deepEqual(await t.popup.press('a'), stop('changed'));
    assert.equal(t.page.calls.filter((c) => c.mode !== 'open').length, 0);
  });

  it('closing the popup stops it at every step', async () => {
    for (const step of ['look', 'tab'] as const) {
      const t = await setup([await login('a')]);
      const reached = new Promise<void>((resolve) => {
        t.page.before[step] = () => {
          t.popup.close();
          resolve();
        };
      });
      void t.popup.press('a');
      await reached;
      await new Promise((r) => setTimeout(r, 150));
      assert.ok(!t.page.calls.some((c) => c.mode === 'fill'), step);
    }
  });

  it('matches the login again itself: Exact and Never', async () => {
    const t = await setup([
      await login('exact', { match: 3 }),
      await login('never', { match: 5 }),
      await login('else', { uri: 'https://other.test' }),
      await login('any'),
    ]);
    assert.equal((await t.popup.press('exact')).kind, 'done');
    assert.deepEqual(await t.popup.press('never'), stop('changed'));
    assert.deepEqual(await t.popup.press('else'), stop('changed'));
    t.page.url = 'https://app.site.test/login?step=2';
    assert.deepEqual(await t.popup.press('exact'), stop('changed'));
    assert.equal((await t.popup.press('any')).kind, 'done');
  });

  it('says blocked when the first look was refused, changed when a later one is', async () => {
    const t = await setup([await login('a')]);
    t.page.access = false;
    assert.deepEqual(await t.popup.press('a'), stop('changed'));
    t.page.access = true;
    t.page.stop = 'blocked';
    const again = t.openPopup();
    assert.deepEqual(await again.open(), stop('blocked'));
    assert.deepEqual(await again.press('a'), stop('blocked'));
    t.page.url = 'https://app.site.test/other';
    assert.deepEqual(await again.press('a'), stop('changed'));
  });

  it('answers even when the browser never does', async () => {
    const t = await setup([await login('a')]);
    const never = () => new Promise(() => {});
    t.page.before.kept = never; // the page signed in by itself and is gone
    assert.deepEqual(await t.popup.press('a'), { kind: 'done', done: 'filled' });
    t.page.before.fill = never;
    assert.deepEqual(await t.popup.press('a'), stop('changed'));
  });

  it('leaves a page alone when no login belongs to it', async () => {
    const t = await setup([await login('a')], 'https://nobody.test/');
    assert.deepEqual(await t.openPopup().open(), { kind: 'nologin' });
    assert.deepEqual(t.page.calls, []);
  });
});

describe('Fill: lock, sign-out and sync just before the write (I)', () => {
  it('lock, lock and unlock, sign-out, and time running out write nothing', async () => {
    const cases: Record<string, (t: Awaited<ReturnType<typeof setup>>) => unknown> = {
      lock: (t) => t.background.handleMessage({ type: 'lock' }),
      'lock and unlock': async (t) => {
        await t.background.handleMessage({ type: 'lock' });
        const res = await t.background.handleMessage({
          type: 'unlock',
          masterPassword: MASTER,
          stayDuration: '4h',
        });
        assert.equal(res.ok, true);
      },
      'sign-out': (t) => t.background.handleMessage({ type: 'signOut' }),
      'time ran out': (t) => t.wait(5 * 60 * 60 * 1000),
    };
    for (const [name, change] of Object.entries(cases)) {
      const t = await setup([await login('a')]);
      t.page.before.tab = () => change(t);
      assert.deepEqual(await t.popup.press('a'), stop('locked'), name);
      assert.deepEqual(t.page.written, [], name);
    }
  });

  it('a sync that changed or removed the login stops it, any other sync does not', async () => {
    const changed = await login('a', { password: 'New-pw-55!' });
    const other = await login('b');
    for (const [name, next, want] of [
      ['changed', [changed], stop('stale')],
      ['removed', [other], stop('stale')],
      ['untouched', null, { kind: 'done', done: 'filled' }],
    ] as const) {
      const t = await setup([await login('a')]);
      let once = true;
      t.page.before.tab = async () => {
        if (!once) return;
        once = false;
        if (next) t.vault.ciphers = [...next];
        await t.sync();
      };
      assert.deepEqual(await t.popup.press('a'), want, name);
      assert.equal(t.page.written.length, name === 'untouched' ? 1 : 0, name);
    }
  });
});

describe('Fill: addresses (D, K, M)', () => {
  const warn = (list: unknown[], again = false) => ({ kind: 'warn', warn: list, again, ask: false });

  it('judges where the form sends', async () => {
    const https = 'https://app.site.test/login';
    const cases: Array<[string, string, string[], unknown]> = [
      ['same address', https, ['https://app.site.test'], { kind: 'done', done: 'filled' }],
      ['no form', https, [], { kind: 'done', done: 'filled' }],
      ['same site', https, ['https://id.site.test'], warn([{ k: 'dest', to: 'https://id.site.test' }])],
      ['other port', https, ['https://app.site.test:8443'], warn([{ k: 'dest', to: 'https://app.site.test:8443' }])],
      ['other site', https, ['https://evil.test'], stop('refused', { to: 'https://evil.test' })],
      ['one bad button', https, ['https://app.site.test', 'https://evil.test'], stop('refused', { to: 'https://evil.test' })],
      ['look-alike', https, ['https://app.site.test.evil.test'], stop('refused', { to: 'https://app.site.test.evil.test' })],
      ['final dot', https, ['https://app.site.test.'], stop('refused', { to: 'https://app.site.test.' })],
      ['not a website', https, ['mailto:'], stop('refused', { to: 'mailto:' })],
      ['https to http', https, ['http://app.site.test'], stop('tohttp', { to: 'http://app.site.test' })],
      ['IP, other port', 'http://10.0.0.5:81/', ['http://10.0.0.5:82'], warn([{ k: 'http' }, { k: 'dest', to: 'http://10.0.0.5:82' }])],
      ['other IP', 'http://10.0.0.5:81/', ['http://10.0.0.6:81'], stop('refused', { to: 'http://10.0.0.6:81' })],
      ['one-word host', 'http://nas/', ['http://nas2'], stop('refused', { to: 'http://nas2' })],
      ['two github.io names', 'https://mira.github.io/', ['https://eve.github.io'], stop('refused', { to: 'https://eve.github.io' })],
    ];
    for (const [name, url, destinations, want] of cases) {
      const t = await setup([await login('a', { uri: url })], url);
      t.page.destinations = destinations;
      assert.deepEqual(await t.popup.press('a'), want, name);
      assert.equal(t.page.written.length, (want as { kind: string }).kind === 'done' ? 1 : 0, name);
    }
  });

  it('names the saved address of a neighbour, but not for www or an own address', async () => {
    const done = { kind: 'done', done: 'filled' };
    const cases: Array<[string, string, unknown]> = [
      ['https://a.site.test', 'https://b.site.test/', warn([{ k: 'saved', to: 'https://a.site.test' }])],
      ['https://site.test', 'https://www.site.test/', done],
      ['https://www.site.test', 'https://site.test/', done],
      ['https://site.test', 'https://site.test:8443/', warn([{ k: 'saved', to: 'https://site.test' }])],
      ['https://github.com', 'https://github.com.evil.test/', stop('changed')],
      ['https://github.com', 'https://evil-github.com/', stop('changed')],
      ['https://github.com', 'https://xn--gthub-cta.com/', stop('changed')],
      ['https://github.com', 'https://github.com./', stop('changed')],
      ['https://github.com', 'https://github.com@evil.test/', stop('changed')],
      ['https://mira.github.io', 'https://eve.github.io/', stop('changed')],
    ];
    for (const [uri, url, want] of cases) {
      const t = await setup([await login('a', { uri })], url);
      assert.deepEqual(await t.popup.press('a'), want, `${uri} on ${url}`);
    }
  });

  it('counts a second press only when it could have been read, and only for what was shown', async () => {
    const url = 'http://app.site.test/';
    const t = await setup([await login('a', { uri: url }), await login('b', { uri: url })], url);
    const http = { k: 'http' };
    assert.deepEqual(await t.popup.press('a'), warn([http]));
    assert.deepEqual(await t.popup.press('a'), { kind: 'ignored' }, 'double click');
    t.wait();
    assert.deepEqual(await t.popup.press('a', { repeat: true }), { kind: 'ignored' }, 'held Enter');

    t.page.destinations = ['http://id.site.test'];
    const dest = (to: string) => ({ k: 'dest', to });
    assert.deepEqual(await t.popup.press('a'), warn([http, dest('http://id.site.test')], true));
    t.wait();
    t.page.destinations = ['http://id2.site.test'];
    assert.deepEqual(await t.popup.press('a'), warn([http, dest('http://id2.site.test')], true));
    t.wait();

    assert.equal((await t.popup.press('b')).kind, 'warn', 'other login');
    t.wait();
    await t.popup.reset();
    assert.equal((await t.popup.press('b')).kind, 'warn', 'after typing or Esc');
    t.wait();
    await t.sync();
    assert.deepEqual(await t.popup.press('b'), warn([http, dest('http://id2.site.test')]), 'after a sync');
    assert.deepEqual(t.page.written, []);
    t.wait();
    assert.equal((await t.popup.press('b')).kind, 'done');
  });

  it('a press while another one runs does nothing', async () => {
    const t = await setup([await login('a')]);
    const [one, two] = await Promise.all([t.popup.press('a'), t.popup.press('a')]);
    assert.deepEqual([one.kind, two.kind], ['done', 'ignored']);
    assert.equal(t.page.written.length, 1);
  });
});
