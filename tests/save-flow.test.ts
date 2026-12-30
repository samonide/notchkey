import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { layOver } from '../src/background/save.js';
import { base64ToBytes, bytesToBase64, randomBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { KEYS, LOW_VERSION, json, type App, type Call, type Json, makeItem, PASSWORD, readItem, setup, type Version } from './save-server.js';

const isWrite = (c: Call) => c.method !== 'GET' && c.path.startsWith('/api/');
const cut = (): never => {
  throw new TypeError('Failed to fetch');
};
const html = (status = 200) => new Response('<html>', { status, headers: { 'content-type': 'text/html' } });
/** Everything in the session as text, with the encrypted boxes left as they are */
const dump = (app: App) => JSON.stringify([...app.session]);
const later = (app: App, ms = 31_000) => (app.clock.offset += ms);
const statusOf = async (app: App, form: string) => {
  const status = await app.ask({ type: 'saveStatus' });
  assert.ok(status.ok, status.reason);
  return status.forms.find((f: Json) => f.form === form);
};
const pending = (app: App) => Object.values((app.session.get('savePending') ?? {}) as Json);
const V: Version[] = [1, 2];

for (const v of V) {
  describe(`save: one save, V${v}`, () => {
    it('edits a login, sends once, updates the copy and leaves nothing behind', async () => {
      const item = await makeItem(v);
      const app = await setup(v, [item]);
      const res = await app.save(item.id, { password: 'brand new' });
      assert.deepEqual(res, { kind: 'saved', id: item.id, copy: 'ok' });
      assert.equal(app.server.writes().length, 1);
      assert.equal((await readItem(app.server.items.get(item.id)!)).login.password, 'brand new');
      assert.deepEqual(app.cached(item.id), app.server.items.get(item.id));
      assert.deepEqual([app.session.get('saveDrafts'), app.session.get('savePending')], [{}, {}]);
    });
    it('makes a new login', async () => {
      const app = await setup(v);
      const res = await app.save(null, { name: 'New', password: 'p', uris: [{ was: null, uri: 'https://a.example.test' }] });
      assert.equal(res.kind, 'saved');
      assert.equal(app.server.items.size, 1);
      assert.equal((await readItem(app.cached(res.id)!)).name, 'New');
    });
    it('sends nothing when nothing changed', async () => {
      const item = await makeItem(v);
      const app = await setup(v, [item]);
      assert.equal((await app.save(item.id, {})).reason, 'nothing_changed');
      assert.equal((await app.save(item.id, { username: 'alice ' })).reason, 'nothing_changed');
      assert.equal(app.server.writes().length, 0);
    });
    it('builds from the fresh item: a folder or favourite changed elsewhere stays', async () => {
      const item = await makeItem(v);
      const app = await setup(v, [item]);
      Object.assign(app.server.items.get(item.id)!, { folderId: 'folder-2', favorite: false });
      assert.equal((await app.save(item.id, { name: 'x' })).kind, 'saved');
      const { folderId, favorite } = app.server.items.get(item.id)!;
      assert.deepEqual([folderId, favorite], ['folder-2', false]);
    });
  });
}

describe('save: no clear answer', () => {
  const afterWrite: Array<[string, () => Response]> = [
    ['cut', cut],
    ['500', () => json(500, {})],
    ['400', () => json(400, { message: 'folder failed' })],
    ['HTML', () => html()],
    ['redirect', () => new Response(null, { status: 302, headers: { location: 'https://x.example.test' } })],
    ['another object', () => json(200, { id: 'someone-else' })],
  ];
  for (const [name, reply] of afterWrite) {
    it(`${name} after the server wrote it: looks, says Saved, and there is one login`, async () => {
      for (const v of V) {
        const item = await makeItem(v);
        const app = await setup(v, [item]);
        app.server.hook = (c, real) => {
          const res = real();
          return isWrite(c) ? reply() : res;
        };
        assert.equal((await app.save(item.id, { name: 'x' })).kind, 'saved');
        assert.equal((await app.save(null, { name: 'new one' })).kind, 'saved');
        assert.equal(app.server.items.size, 2);
        assert.equal(app.server.writes().length, 2);
      }
    });
  }

  it('stays Unsure while the network is down, keeps the typing, and a later look finds it', async () => {
    const app = await setup(2);
    let down = false;
    app.server.hook = (c, real) => {
      if (down) cut();
      const res = real();
      if (isWrite(c)) down = true;
      return down ? cut() : res;
    };
    const res = await app.save(null, { name: 'New', password: 'typed' });
    assert.equal(res.kind, 'unsure');
    assert.equal((await app.ask({ type: 'openForm', itemId: null })).draft.changes.password, 'typed');
    assert.equal((await statusOf(app, 'new')).result.kind, 'unsure');
    assert.equal((await app.ask({ type: 'checkSave', form: 'new' })).kind, 'unsure');
    down = false;
    app.server.hook = null;
    assert.equal((await app.ask({ type: 'checkSave', form: 'new' })).kind, 'saved');
    assert.equal(app.server.writes().length, 1);
    assert.equal((await app.ask({ type: 'openForm', itemId: null })).draft, null);
  });

  it('a request that never arrived: Unsure for 30 s and no second send, then Not saved, then it can be sent', async () => {
    for (const itemId of ['edit', null]) {
      const item = await makeItem(1);
      const app = await setup(1, [item]);
      const id = itemId && item.id;
      app.server.hook = (c, real) => (isWrite(c) ? cut() : real());
      assert.equal((await app.save(id, { name: 'x' })).kind, 'unsure');
      app.server.hook = null;
      assert.equal((await app.save(id, { name: 'x' })).kind, 'unsure');
      assert.equal(app.server.writes().length, 1);
      later(app);
      const look = await app.ask({ type: 'checkSave', form: id ?? 'new' });
      assert.deepEqual([look.kind, look.reason], ['notSaved', 'never_arrived']);
      assert.equal(app.server.writes().length, 1);
      assert.equal((await app.save(id, { name: 'x' })).kind, 'saved');
      assert.equal(app.server.writes().length, 2);
      assert.equal(app.server.items.size, id ? 1 : 2);
    }
  });

  it('a new login that arrives very late is found right before the second send', async () => {
    const app = await setup(1);
    let late: (() => Response) | null = null;
    app.server.hook = (c, real) => {
      if (!isWrite(c)) return real();
      late = real;
      return cut();
    };
    await app.save(null, { name: 'x' });
    later(app);
    assert.equal((await app.ask({ type: 'checkSave', form: 'new' })).reason, 'never_arrived');
    app.server.hook = null;
    late!();
    assert.equal((await app.save(null, { name: 'x' })).kind, 'saved');
    assert.equal(app.server.items.size, 1);
  });

  it('typing after a lost save goes on as an edit of the saved login', async () => {
    const app = await setup(2);
    let down = false;
    app.server.hook = (c, real) => {
      if (down) cut();
      const res = real();
      if (isWrite(c)) down = true;
      return down ? cut() : res;
    };
    await app.save(null, { name: 'x', uris: [{ was: null, uri: 'https://a.example.test' }] });
    app.server.hook = null;
    const more = { name: 'x', username: 'later', uris: [{ was: null, uri: 'https://a.example.test' }, { was: null, uri: 'https://b.example.test' }] };
    const res = await app.save(null, more);
    assert.deepEqual([res.kind, res.draftLeft], ['saved', true]);
    const form = await app.ask({ type: 'openForm', itemId: res.id });
    assert.equal(form.draft.changes.username, 'later');
    assert.equal((await app.ask({ type: 'save', form: res.id, rev: form.rev, base: form.draft.base })).kind, 'saved');
    const { login } = await readItem(app.server.items.get(res.id)!);
    assert.deepEqual([login.username, login.uris.length, app.server.items.size], ['later', 2, 1]);
  });
});

describe('save: answers that lie', () => {
  it('never says Saved when the item is not what was sent', async () => {
    const item = await makeItem(2);
    const other = await makeItem(2);
    const cases: Array<[string, (now: Json) => Json]> = [
      ['changed', (now) => ({ ...now, data: other.data })],
      ['changed', (now) => ({ ...now, folderId: null })],
      ['unsure', (now) => ({ ...now, id: 'someone-else' })],
      ['notSaved', () => item],
    ];
    for (const [kind, alter] of cases) {
      const app = await setup(2, [item]);
      let wrote = false;
      app.server.hook = (c, real) => {
        const res = real();
        if (isWrite(c)) wrote = true;
        else if (wrote && c.path.startsWith('/api/ciphers/')) return json(200, alter(app.server.items.get(item.id)!));
        return res;
      };
      assert.equal((await app.save(item.id, { name: 'x' })).kind, kind);
      assert.equal(app.server.writes().length, 1);
    }
  });
  it('tells about an organisation rule, in our own words', async () => {
    const app = await setup(1);
    app.server.hook = (c, real) =>
      isWrite(c) ? json(400, { message: 'Due to an Enterprise Policy, you are restricted from saving items to your personal vault.' }) : real();
    const res = await app.save(null, { name: 'x' });
    assert.deepEqual([res.kind, res.reason], ['notSaved', 'policy']);
    assert.ok(!res.error.includes('Enterprise'));
  });
});

describe('save: another device', () => {
  it('stops before sending when the login changed, keeps the typing, and merges after the user accepts', async () => {
    const [item, newer] = [await makeItem(1), await makeItem(1)];
    const app = await setup(1, [item]);
    const { key, login, name, notes, fields, passwordHistory } = newer;
    app.server.touch(item.id, { key, login, name, notes, fields, passwordHistory, folderId: 'theirs' });
    const res = await app.save(item.id, { username: 'mine' });
    assert.equal(res.kind, 'changed');
    assert.equal(res.current.username, 'alice ');
    assert.equal(app.server.writes().length, 0);
    assert.equal(app.cached(item.id)!.folderId, 'theirs');
    const form = await app.ask({ type: 'openForm', itemId: item.id });
    assert.deepEqual([form.draft.changes, form.draft.base === form.revision], [{ username: 'mine' }, false]);
    // Pressing again without accepting stops again
    assert.equal((await app.ask({ type: 'save', form: item.id, rev: form.rev, base: form.draft.base })).kind, 'changed');
    const done = await app.ask({ type: 'save', form: item.id, rev: form.rev, base: res.revision });
    assert.equal(done.kind, 'saved');
    const now = app.server.items.get(item.id)!;
    assert.deepEqual([(await readItem(now)).login.username, now.folderId], ['mine', 'theirs']);
  });
  it('is told by the server when the change lands between the look and the send', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.server.hook = (c, real) => {
      if (isWrite(c)) app.server.touch(item.id);
      return real();
    };
    assert.equal((await app.save(item.id, { name: 'x' })).kind, 'changed');
  });
  it('refuses a login that is gone', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.server.items.delete(item.id);
    assert.equal((await app.save(item.id, { name: 'x' })).reason, 'deleted');
    assert.equal(app.server.writes().length, 0);
  });
});

describe('save: the keys of the account', () => {
  const cases: Array<[string, Version, (app: App) => void, string]> = [
    ['replaced elsewhere, V1', 1, (a) => (a.server.profile.key = '2.other|a|b'), 'keys_changed'],
    ['replaced elsewhere, V2', 2, (a) => (a.server.profile.key = '2.other|a|b'), 'keys_changed'],
    ['no key at all', 1, (a) => delete a.server.profile.key, 'keys_changed'],
    ['upgraded elsewhere', 1, (a) => Object.assign(a.server.profile, { accountKeys: KEYS[2], privateKey: KEYS[2]!.publicKeyEncryptionKeyPair.wrappedPrivateKey }), 'account_check'],
    ['downgraded to V1 parts', 2, (a) => Object.assign(a.server.profile, { accountKeys: KEYS[1], privateKey: KEYS[1]!.publicKeyEncryptionKeyPair.wrappedPrivateKey }), 'account_check'],
    ['a lower security version', 2, (a) => (a.server.profile.accountKeys = LOW_VERSION), 'account_check'],
    ['no signatures in the answer', 2, (a) => (a.server.profile.accountKeys = null), 'account_check'],
  ];
  for (const [name, v, change, reason] of cases) {
    it(`${name}: nothing is sent, edit and new`, async () => {
      const item = await makeItem(v);
      const app = await setup(v, [item]);
      change(app);
      assert.equal((await app.save(item.id, { name: 'x' })).reason, reason);
      assert.equal((await app.save(null, { name: 'x' })).reason, reason);
      assert.equal(app.server.writes().length, 0);
    });
  }
  it('a V2 account that was never checked can not save', async () => {
    const app = await setup(2);
    const { v2: _v2, ...account } = app.local.get('account');
    app.local.set('account', account);
    assert.equal((await app.ask({ type: 'openForm', itemId: null })).reason, 'account_check');
    const res = await app.ask({ type: 'save', form: 'new', rev: 0, base: null, changes: { name: 'x' } });
    assert.equal(res.reason, 'account_check');
  });
});

describe('save: one at a time', () => {
  it('two presses in one tick are one request, and another text in between is busy', async () => {
    const app = await setup(1);
    const req = { type: 'save' as const, form: 'new', rev: 0, base: null, changes: { name: 'x' } };
    const [a, b, c] = await Promise.all([app.ask(req), app.ask(req), app.ask({ ...req, changes: { name: 'y' } })]);
    assert.deepEqual([a.kind, b, c.reason], ['saved', a, 'busy']);
    assert.equal(app.server.writes().length, 1);
  });
  it('a popup that opens again sees Saving, then the result', async () => {
    const app = await setup(1);
    let go!: () => void;
    const held = new Promise<void>((r) => (go = r));
    let started!: () => void;
    const arrived = new Promise<void>((r) => (started = r));
    app.server.hook = async (c, real) => {
      if (isWrite(c)) {
        started();
        await held;
      }
      return real();
    };
    const done = app.save(null, { name: 'x' });
    await arrived;
    assert.equal((await statusOf(app, 'new')).saving, true);
    go();
    await done;
    const after = await statusOf(app, 'new');
    assert.deepEqual([after.saving, after.result.kind], [false, 'saved']);
    assert.ok(app.messages.length > 0);
  });
});

describe('save: the token ran out', () => {
  it('syncs once for a new one, before or at the send, and saves once', async () => {
    for (const when of ['before', 'send']) {
      const item = await makeItem(1);
      const app = await setup(1, [item]);
      if (when === 'before') app.server.token = 'token-x';
      else
        app.server.hook = (c, real) => {
          if (isWrite(c) && app.server.token === 'token-1') app.server.token = 'token-x';
          return real();
        };
      assert.equal((await app.save(item.id, { name: 'x' })).kind, 'saved', when);
      assert.equal((await readItem(app.server.items.get(item.id)!)).name, 'x');
    }
  });
});

describe('save: locking and signing out in the middle', () => {
  const PATHS = ['/api/accounts/profile', 'GET item', 'write', 'look'];
  for (const act of ['lock', 'signOut'] as const) {
    for (const [step, name] of PATHS.entries()) {
      it(`${act} while waiting for: ${name}`, async () => {
        const item = await makeItem(2);
        const app = await setup(2, [item]);
        const before = structuredClone(app.cached(item.id));
        let seen = -1;
        app.server.hook = async (c, real) => {
          const res = real();
          if (c.path !== '/api/sync' && ++seen === step) await app.controller.handleMessage({ type: act });
          return res;
        };
        const res = await app.save(item.id, { name: 'secret name', password: 'secret password' });
        assert.ok(res.kind === 'unsure' || res.reason === 'locked', JSON.stringify(res));
        assert.equal(app.server.writes().length, step >= 2 ? 1 : 0);
        assert.ok(!dump(app).includes('secret') && !dump(app).includes('userKeyB64'));
        app.server.hook = null;
        if (act === 'signOut') {
          assert.ok(!/save(Drafts|Pending|Ahead)/.test(dump(app)));
          assert.equal(app.local.get('syncCache'), undefined);
          return;
        }
        assert.deepEqual(app.cached(item.id), before);
        assert.equal(pending(app).length, step >= 2 ? 1 : 0);
        const locked = await app.ask({ type: 'saveStatus' });
        assert.deepEqual([locked.ok, locked.reason], [false, 'locked']);
        await app.unlock();
        await app.controller.resumeSaves();
        const status = await statusOf(app, item.id);
        if (step >= 2) assert.deepEqual([status.result.kind, status.hasDraft], ['saved', false]);
        else assert.equal((await app.ask({ type: 'openForm', itemId: item.id })).draft.changes.password, 'secret password');
      });
    }
  }

  it('a lock during the look tells nothing about another device\'s version, and keeps the note', async () => {
    const item = await makeItem(2);
    const app = await setup(2, [item]);
    let isWritten = false;
    app.server.hook = async (c, real) => {
      if (c.method === 'PUT') {
        // The request got lost and another device saved
        app.server.touch(item.id);
        isWritten = true;
        throw new TypeError('cut');
      }
      const res = real();
      if (isWritten) await app.controller.handleMessage({ type: 'lock' });
      return res;
    };
    const res = await app.save(item.id, { name: 'x' });
    assert.deepEqual([res.kind, 'current' in res, pending(app).length], ['unsure', false, 1]);
  });

  it('a result with readable parts is forgotten when locking', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.server.touch(item.id);
    assert.equal((await app.save(item.id, { name: 'x' })).current.username, 'alice ');
    assert.equal((await statusOf(app, item.id)).result.kind, 'changed');
    await app.controller.handleMessage({ type: 'lock' });
    await app.unlock();
    assert.equal((await statusOf(app, item.id)).result, null);
  });
});

describe('save: the background part stops', () => {
  it('after sending: the next start looks and never sends again', async () => {
    for (const arrives of [true, false]) {
      const item = await makeItem(1);
      const app = await setup(1, [item]);
      let sent!: () => void;
      const arrived = new Promise<void>((r) => (sent = r));
      app.server.hook = (c, real) => {
        if (!isWrite(c)) return real();
        if (arrives) real();
        sent();
        return new Promise(() => {});
      };
      void app.save(item.id, { name: 'x' });
      await arrived;
      app.restart();
      app.server.hook = null;
      assert.equal((await statusOf(app, item.id)).result.kind, 'unsure');
      await app.controller.resumeSaves();
      assert.equal((await statusOf(app, item.id)).result.kind, arrives ? 'saved' : 'unsure');
      assert.equal(app.server.writes().length, 1);
      if (!arrives) {
        later(app);
        assert.equal((await app.ask({ type: 'checkSave', form: item.id })).reason, 'never_arrived');
      }
    }
  });
  it('without room for the note nothing is sent', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.hooks.session.set = (items) => {
      if (Object.keys(items.savePending ?? {}).length > 0) throw new Error('QuotaExceededError');
    };
    assert.equal((await app.save(item.id, { name: 'x' })).reason, 'no_room');
    assert.equal(app.server.writes().length, 0);
  });
});

describe('save: a full disk after a good save', () => {
  it('says so, and keeps the new login for later', async () => {
    const item = await makeItem(2);
    const app = await setup(2, [item]);
    app.hooks.local.set = (items) => {
      if (items.syncCache) throw new Error('QuotaExceededError');
    };
    assert.deepEqual(await app.save(item.id, { password: 'new' }), { kind: 'saved', id: item.id, copy: 'behind' });
    const now = app.server.items.get(item.id);
    assert.deepEqual(app.session.get('saveAhead')[item.id].item, now);
    app.hooks.local.set = undefined;
    app.restart();
    await app.controller.resumeSaves();
    assert.deepEqual(app.cached(item.id), now);
    assert.deepEqual(app.session.get('saveAhead'), {});
  });

  const ahead = (patch: Json = {}) => ({ deviceId: 'd', epoch: 3, savedAt: 1000, item: { id: 'a', type: 1, revisionDate: '2026-01-02' }, ...patch });
  const lay = (a: Json, ciphers: Json[], cache: Json = {}, epoch = 5) =>
    layOver({ syncedAt: 900, ciphers, ...cache }, { a }, { deviceId: 'd' }, epoch)!.ciphers.map((c) => (c as Json).revisionDate);
  it('before the first sync there is no copy: still Saved, and kept for later', async () => {
    const app = await setup(1);
    app.local.delete('syncCache');
    const res = await app.save(null, { name: 'x' });
    assert.deepEqual([res.kind, res.copy], ['saved', 'behind']);
    assert.deepEqual(Object.keys(app.session.get('saveAhead')), [res.id]);
    assert.deepEqual([pending(app), (await statusOf(app, 'new')).hasDraft], [[], false]);
  });

  it('lays the saved login over an older copy only', () => {
    const old = [{ id: 'a', revisionDate: '2026-01-01' }];
    assert.deepEqual(lay(ahead(), old), ['2026-01-02']);
    assert.deepEqual(lay(ahead(), []), ['2026-01-02'], 'a new login');
    assert.deepEqual(lay(ahead(), [{ id: 'a', revisionDate: '2026-01-02', same: true }]), ['2026-01-02']);
    assert.deepEqual(lay(ahead(), [{ id: 'a', revisionDate: '2026-01-03' }]), ['2026-01-03'], 'changed by another device');
    assert.deepEqual(lay(ahead(), [], { syncedAt: 1100 }), [], 'deleted by another device');
    assert.deepEqual(lay(ahead({ deviceId: 'other' }), old), ['2026-01-01']);
    assert.deepEqual(lay(ahead({ epoch: 6 }), old), ['2026-01-01']);
    assert.equal(layOver(null, { a: ahead() }, { deviceId: 'd' }, 5), null);
  });
});

describe('save: drafts', () => {
  const put = (app: App, form: string, rev: number, changes: Json, base: string | null = null) => app.ask({ type: 'putDraft', form, rev, base, changes });

  it('are encrypted, survive a closed popup and a lock, and hold only the item id outside', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    await put(app, item.id, 0, { password: 'typed secret' }, item.revisionDate);
    await put(app, 'new', 0, { name: 'other secret' });
    await app.controller.handleMessage({ type: 'lock' });
    assert.ok(!/secret|password|base|start/i.test(JSON.stringify(app.session.get('saveDrafts'))));
    assert.deepEqual(Object.keys(app.session.get('saveDrafts')), [item.id, 'new']);
    assert.equal((await app.ask({ type: 'openForm', itemId: null })).reason, 'locked');
    await app.unlock();
    app.restart();
    assert.equal((await app.ask({ type: 'openForm', itemId: item.id })).draft.changes.password, 'typed secret');
    assert.equal((await app.ask({ type: 'openForm', itemId: null })).draft.changes.name, 'other secret');
  });

  it('for a new login are reported and never overwritten', async () => {
    const app = await setup(1);
    await put(app, 'new', 0, { name: 'first site', password: 'p' });
    const res = await put(app, 'new', 0, { name: 'second site' });
    assert.deepEqual([res.ok, res.reason], [false, 'behind']);
    const form = await app.ask({ type: 'openForm', itemId: null });
    assert.equal(form.draft.changes.name, 'first site');
    assert.equal((await app.ask({ type: 'discardForm', form: 'new', rev: form.rev })).ok, true);
    assert.equal((await put(app, 'new', 0, { name: 'second site' })).ok, true);
  });

  it('two windows: the older one is told, also when it saves, discards, or the draft began anew', async (t) => {
    // All of it in one millisecond
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const app = await setup(1);
    const a = await put(app, 'new', 0, { name: 'a' });
    const b = await put(app, 'new', a.rev, { name: 'ab' });
    assert.ok(b.rev > a.rev);
    const late = await put(app, 'new', a.rev, { name: 'ax' });
    assert.deepEqual([late.reason, late.rev], ['behind', b.rev]);
    assert.equal((await app.ask({ type: 'save', form: 'new', rev: a.rev, base: null, changes: { name: 'ax' } })).reason, 'behind');
    assert.equal((await app.ask({ type: 'discardForm', form: 'new', rev: a.rev })).reason, 'behind');
    await app.ask({ type: 'discardForm', form: 'new', rev: b.rev });
    await put(app, 'new', 0, { name: 'fresh' });
    assert.equal((await put(app, 'new', a.rev, { name: 'ax' })).reason, 'behind');
    assert.equal(app.server.writes().length, 0);
  });

  it('hold a generated password before it is shown', async () => {
    const app = await setup(1);
    const res = await app.ask({ type: 'generateIntoDraft', form: 'new', rev: 0, base: null, changes: { name: 'x' }, options: { kind: 'random' } });
    assert.equal(res.value, 'Generated-1!');
    assert.deepEqual((await app.ask({ type: 'openForm', itemId: null })).draft.changes, { name: 'x', password: 'Generated-1!' });
    app.hooks.session.set = () => {
      throw new Error('QuotaExceededError');
    };
    const none = await app.ask({ type: 'generateIntoDraft', form: 'new', rev: res.rev, base: null, changes: {}, options: { kind: 'random' } });
    assert.deepEqual([none.ok, none.value], [false, undefined]);
  });

  it('are deleted after a key change and with another account, and the loss is told once', async () => {
    const app = await setup(1);
    await put(app, 'new', 0, { name: 'x' });
    app.session.set('userKeyB64', bytesToBase64(randomBytes(64)));
    const first = await app.ask({ type: 'saveStatus' });
    assert.deepEqual([first.draftLost, first.forms], [true, []]);
    await app.ask({ type: 'draftLostSeen' });
    assert.deepEqual(app.session.get('saveDrafts'), {});
    await put(app, 'new', 0, { name: 'x' });
    app.local.set('account', { ...app.local.get('account'), deviceId: 'device-2' });
    const other = await app.ask({ type: 'saveStatus' });
    assert.deepEqual([other.draftLost, other.forms, app.session.get('saveDrafts')], [false, [], {}]);
  });

  it('of a login that asks for the master password open only with it, and again after an unlock', async () => {
    const item = await makeItem(2, { patch: (i) => (i.reprompt = 1) });
    const app = await setup(2, [item]);
    const open = (masterPassword?: string) => app.ask({ type: 'openForm', itemId: item.id, masterPassword });
    assert.equal((await open()).reason, 'reprompt_required');
    assert.equal((await open('wrong')).reason, 'wrong_password');
    later(app);
    const form = await open(PASSWORD);
    const { rev } = await put(app, item.id, form.rev, { password: 'typed' }, form.revision);
    await app.controller.handleMessage({ type: 'lock' });
    await app.unlock();
    const again = await open();
    assert.deepEqual([again.ok, again.draft], [false, undefined]);
    const save = { type: 'save' as const, form: item.id, rev, base: item.revisionDate };
    assert.equal((await app.ask(save)).reason, 'reprompt_required');
    assert.equal(app.server.writes().length, 0);
    assert.equal((await open(PASSWORD)).draft.changes.password, 'typed');
    assert.equal((await app.ask(save)).kind, 'saved');
    assert.equal(app.server.items.get(item.id)!.reprompt, 1);
  });

  it('stay after a refusal, with the reason and the address', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const { rev } = await put(app, item.id, 0, { name: 'x' }, item.revisionDate);
    const key = randomBytes(64);
    app.server.items.get(item.id)!.login.uris[0].uriChecksum = await encryptV1(base64ToBytes('AAAA'), key);
    const res = await app.ask({ type: 'save', form: item.id, rev, base: item.revisionDate });
    assert.deepEqual([res.reason, res.addresses], ['bad_address', [' https://a.example.test/x ']]);
    assert.equal((await app.ask({ type: 'openForm', itemId: item.id })).draft.changes.name, 'x');
  });
});

describe('save: session switch, lock, date, and cleanup regressions', () => {
  const put = (app: App, form: string, rev: number, changes: Json, base: string | null = null) =>
    app.ask({ type: 'putDraft', form, rev, base, changes });
  const defer = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => (resolve = r));
    return { promise, resolve };
  };

  async function signInAsAccountB(app: App) {
    const { deriveMasterKey, stretchMasterKey } = await import('../src/crypto/kdf.js');
    const { encryptRefreshToken } = await import('../src/crypto/token.js');
    const { RAW } = await import('./save-server.js');
    const kdf = { kdf: 0 as const, iterations: 600_000 };
    const binding = { serverUrl: 'https://vault.example.test', email: 'bob@example.test', deviceId: 'device-2' };
    const stretchedB = await stretchMasterKey(await deriveMasterKey(PASSWORD, binding.email, kdf));
    const userKeyB = { version: 1 as const, rawKey: RAW[1] };
    const wrappedB = await encryptV1(userKeyB.rawKey, stretchedB);
    await app.controller.handleMessage({ type: 'signOut' });
    app.local.set('account', {
      ...binding,
      kdf,
      wrappedUserKey: wrappedB,
      encryptedRefreshToken: await encryptRefreshToken('refresh-b', userKeyB, binding),
    });
    app.local.set('syncCache', { syncedAt: Date.now() - 10_000, ciphers: [] });
    app.local.set('stateEpoch', 1);
    app.server.token = 'token-b';
    app.server.profile = {
      id: '22222222-3333-4444-8555-666666666666',
      key: wrappedB,
      privateKey: null,
      organizations: [],
    };
    const prevItems = new Map(app.server.items);
    app.server.items.clear();
    const unlockRes = await app.unlock();
    assert.equal(unlockRes.ok, true, `Account B unlock failed: ${JSON.stringify(unlockRes)}`);
    return { prevItems, deviceId: binding.deviceId };
  }

  for (const mode of ['switch', 'lock-unlock'] as const) {
    const points = [
      'profile',
      'fetch',
      '401-token',
      '401-sync',
      '401-profile-retry',
      'store-after-send',
      'settle-draft',
    ] as const;

    for (const point of points) {
      it(`${mode} during ${point}: no write to B, nothing sent after lock, no lost note or stranded draft`, async () => {
        const item = await makeItem(1);
        const app = await setup(1, [item]);
                let hit = false;
        let switched = false;
        let writesAtSwitch = 0;
        let pausedForToken = false;
        let send401Once = point.startsWith('401-');
        let draftWriteHits = 0;
        let inSettle = false;
        const origHook = async (c: Call, real: () => Response) => {
          if (hit || switched) return real();
          if (point === 'profile' && c.path === '/api/accounts/profile') {
            hit = true;
            const res = real();
            if (mode === 'switch') {
              app.server.hook = null;
              await signInAsAccountB(app);
              switched = true;
              writesAtSwitch = app.server.writes().length;
            } else {
              await app.controller.handleMessage({ type: 'lock' });
              await app.unlock();
              switched = true;
              writesAtSwitch = app.server.writes().length;
            }
            return res;
          }
          if (point === 'fetch' && c.method === 'GET' && c.path === `/api/ciphers/${item.id}`) {
            hit = true;
            const res = real();
            app.server.hook = null;
            if (mode === 'switch') await signInAsAccountB(app);
            else {
              await app.controller.handleMessage({ type: 'lock' });
              await app.unlock();
            }
            switched = true;
            writesAtSwitch = app.server.writes().length;
            return res;
          }
          if (send401Once && c.path === '/api/accounts/profile') {
            send401Once = point === '401-token';
            return json(401, { message: 'expired' });
          }
          if (point === '401-token' && send401Once && c.path === '/api/sync') {
            send401Once = false;
            return json(401, { message: 'expired' });
          }
          if (point === '401-token' && c.path === '/identity/connect/token' && !pausedForToken) {
            pausedForToken = true;
            hit = true;
            const res = real();
            app.server.hook = null;
            if (mode === 'switch') await signInAsAccountB(app);
            else {
              await app.controller.handleMessage({ type: 'lock' });
              await app.unlock();
            }
            switched = true;
            writesAtSwitch = app.server.writes().length;
            return res;
          }
          if (point === '401-sync' && c.path === '/api/sync' && !switched) {
            hit = true;
            const res = real();
            app.server.hook = null;
            if (mode === 'switch') await signInAsAccountB(app);
            else {
              await app.controller.handleMessage({ type: 'lock' });
              await app.unlock();
            }
            switched = true;
            writesAtSwitch = app.server.writes().length;
            return res;
          }
          if (point === '401-profile-retry' && c.path === '/api/accounts/profile' && !send401Once) {
            hit = true;
            const res = real();
            app.server.hook = null;
            if (mode === 'switch') await signInAsAccountB(app);
            else {
              await app.controller.handleMessage({ type: 'lock' });
              await app.unlock();
            }
            switched = true;
            writesAtSwitch = app.server.writes().length;
            return res;
          }
          if (isWrite(c)) {
            inSettle = true;
          }
          return real();
        };
        app.server.hook = origHook;

        let pendingSwitch: Promise<void> | null = null;
        const waitForSessionClear = async (start: () => Promise<void>) => {
          const started = defer();
          const origClear = app.ext.storage.session.clear.bind(app.ext.storage.session);
          const origRemove = app.ext.storage.session.remove.bind(app.ext.storage.session);
          app.ext.storage.session.clear = async () => {
            started.resolve();
            return origClear();
          };
          app.ext.storage.session.remove = async (keys) => {
            started.resolve();
            return origRemove(keys);
          };
          pendingSwitch = start();
          await started.promise;
          app.ext.storage.session.clear = origClear;
          app.ext.storage.session.remove = origRemove;
        };
        if (point === 'store-after-send') {
          app.hooks.local.set = async (items) => {
            if (inSettle && 'syncCache' in items && !hit) {
              hit = true;
              app.hooks.local.set = undefined;
              app.server.hook = null;
              switched = true;
              writesAtSwitch = app.server.writes().length;
              await waitForSessionClear(() =>
                mode === 'switch'
                  ? signInAsAccountB(app).then(() => undefined)
                  : app.controller.handleMessage({ type: 'lock' }).then(() => app.unlock()).then(() => undefined),
              );
            }
          };
        }
        if (point === 'settle-draft') {
          app.hooks.session.set = async (items) => {
            if (inSettle && 'saveDrafts' in items && ++draftWriteHits === 1 && !hit) {
              hit = true;
              app.hooks.session.set = undefined;
              app.server.hook = null;
              switched = true;
              writesAtSwitch = app.server.writes().length;
              await waitForSessionClear(() =>
                mode === 'switch'
                  ? signInAsAccountB(app).then(() => undefined)
                  : app.controller.handleMessage({ type: 'lock' }).then(() => app.unlock()).then(() => undefined),
              );
            }
          };
        }

        const res = await app.save(item.id, { name: 'secret A', password: 'secret pw A' });
        if (pendingSwitch) await pendingSwitch;
        assert.equal(hit, true, `expected trigger point ${point} to be hit`);
        assert.ok(res.kind !== 'saved', `must not claim saved across ${mode} at ${point}, got ${JSON.stringify(res)}`);
        assert.equal(app.server.writes().length, writesAtSwitch, `no writes may happen after ${mode} at ${point}`);

        if (mode === 'switch') {
          assert.equal(app.local.get('account').deviceId, 'device-2');
          assert.equal(app.local.get('syncCache').ciphers.length, 0, 'Account A item must not enter Account B cache');
          assert.equal(app.server.items.size, 0, 'Account B server must stay empty');
          assert.deepEqual(app.session.get('saveDrafts') ?? {}, {}, 'Account A draft must not survive signOut to B');
          assert.deepEqual(app.session.get('savePending') ?? {}, {}, 'Account A pending note must not survive signOut to B');
        } else if (point === 'store-after-send' || point === 'settle-draft') {
          // After lock+unlock post-send, pending note must remain so resume can settle it cleanly.
          assert.equal(pending(app).length, 1, `pending note must remain after lock at ${point}`);
          await app.controller.resumeSaves();
          const st = await statusOf(app, item.id);
          assert.deepEqual([st.result.kind, st.hasDraft], ['saved', false]);
        } else {
          // Before send: nothing written to server, draft still intact under Account A.
          assert.equal(app.server.writes().length, 0, 'nothing sent to server');
          assert.equal((await app.ask({ type: 'openForm', itemId: item.id })).draft.changes.password, 'secret pw A');
        }
      });
    }
  }

  it('isNewer compares timestamps as instants and treats equal ms with different strings as not newer', () => {
    const lay = (aheadRev: string, cachedRev: string) =>
      layOver(
        { syncedAt: 900, ciphers: [{ id: 'a', revisionDate: cachedRev }] },
        { a: { deviceId: 'd', epoch: 3, savedAt: 1000, item: { id: 'a', type: 1, revisionDate: aheadRev, mark: 'ahead' } } },
        { deviceId: 'd' },
        3,
      )!.ciphers[0] as Json;

    // Fractional second is newer than exact second despite ASCII "Z" > "."
    assert.equal(lay('2026-12-29T10:00:00Z', '2026-12-29T10:00:00.500Z').mark, undefined);
    assert.equal(lay('2026-12-29T10:00:00.500Z', '2026-12-29T10:00:00Z').mark, 'ahead');
    // Equal in milliseconds with different strings: neither is newer, keep cached
    assert.equal(lay('2026-12-29T10:00:00Z', '2026-12-29T10:00:00.000Z').mark, undefined);
    assert.equal(lay('2026-12-29T10:00:00.000Z', '2026-12-29T10:00:00Z').mark, undefined);
    // Unparseable date: keep cached
    assert.equal(lay('not-a-date', '2026-12-29T10:00:00Z').mark, undefined);
    assert.equal(lay('2026-12-29T10:00:00Z', 'not-a-date').mark, undefined);
  });

  it('lock during settle (changedElsewhere, deleted, refusal) returns unsure and keeps the pending note', async () => {
    for (const kind of ['changed', 'deleted', 'refusal'] as const) {
      const item = await makeItem(1);
      const app = await setup(1, [item]);
      let locked = false;
      app.server.hook = async (c, real) => {
        if (isWrite(c)) {
          if (kind === 'changed') {
            app.server.touch(item.id);
            throw new TypeError('cut');
          }
          if (kind === 'deleted') {
            app.server.items.delete(item.id);
            throw new TypeError('cut');
          }
          return json(400, { message: 'folder failed' });
        }
        return real();
      };
      let pendingLock: Promise<unknown> | null = null;
      if (kind === 'changed') {
        app.hooks.local.set = (items) => {
          if ('syncCache' in items && !locked) {
            locked = true;
            pendingLock = app.controller.handleMessage({ type: 'lock' });
          }
        };
      } else {
        // Lock right after the settle look returns, before dropPendingIn runs.
        let sawWrite = false;
        const origHook = app.server.hook!;
        app.server.hook = async (c, real) => {
          if (isWrite(c)) {
            sawWrite = true;
            return origHook(c, real);
          }
          const res = await origHook(c, real);
          if (sawWrite && c.method === 'GET' && c.path === `/api/ciphers/${item.id}` && !locked) {
            locked = true;
            pendingLock = app.controller.handleMessage({ type: 'lock' });
            await Promise.resolve();
          }
          return res;
        };
      }
      const res = await app.save(item.id, { name: 'x' });
      if (pendingLock) await pendingLock;
      assert.equal(locked, true, `${kind}: expected lock to fire during settle`);
      assert.equal(res.kind, 'unsure', `${kind}: must return unsure on lock during settle, got ${JSON.stringify(res)}`);
      assert.equal(pending(app).length, 1, `${kind}: pending note must not be dropped after lock`);
    }
  });

  it('lock removes non-save keys without clear, concurrent lock+signOut never resurrects saves, and fallback keeps saves', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    await put(app, item.id, 0, { password: 'draft secret' }, item.revisionDate);
    // Seed every non-save session key to verify lock removes all of them
    app.session.set('serverNote', { kind: 'ok' });
    app.session.set('signInId', 'si-1');
    app.session.set('unsaved', { epoch: 1 });
    app.session.set('saveSeen', { [item.id]: item });

    let clearCalled = 0;
    let clearDuringLockOnly = 0;
    let inSignOut = false;
    const origClear = app.ext.storage.session.clear.bind(app.ext.storage.session);
    const origRemove = app.ext.storage.session.remove.bind(app.ext.storage.session);
    app.ext.storage.session.clear = async () => {
      clearCalled++;
      if (!inSignOut) clearDuringLockOnly++;
      return origClear();
    };
    const lockEntered = defer();
    const lockRelease = defer();
    app.ext.storage.session.remove = async (keys) => {
      const list = Array.isArray(keys) ? keys : [keys];
      if (list.includes('userKeyB64')) {
        lockEntered.resolve();
        await lockRelease.promise;
      }
      return origRemove(keys);
    };
    const lockPromise = app.controller.handleMessage({ type: 'lock' });
    await lockEntered.promise;
    assert.equal(clearDuringLockOnly, 0, 'lock must not call session.clear');
    inSignOut = true;
    await app.controller.handleMessage({ type: 'signOut' });
    lockRelease.resolve();
    await lockPromise;
    assert.ok(clearCalled >= 1, 'signOut should call session.clear');
    assert.deepEqual([...app.session.keys()], [], 'signOut must leave zero session keys after concurrent lock');

    // Fallback test: first remove fails on lock; second remove must NOT delete saveDrafts
    const app2 = await setup(1, [item]);
    await put(app2, item.id, 0, { password: 'draft secret' }, item.revisionDate);
    let removeAttempt = 0;
    const origRemove2 = app2.ext.storage.session.remove.bind(app2.ext.storage.session);
    app2.ext.storage.session.clear = async () => {
      throw new Error('lock must not call clear');
    };
    app2.ext.storage.session.remove = async (keys) => {
      if (++removeAttempt === 1) throw new Error('transient remove failure');
      return origRemove2(keys);
    };
    const lockRes = await app2.controller.handleMessage({ type: 'lock' });
    assert.equal(lockRes.ok, true);
    assert.equal(app2.session.has('userKeyB64'), false, 'user key must be gone after fallback remove');
    assert.ok(app2.session.has('saveDrafts'), 'saveDrafts must survive lock fallback remove');

    // Session key completeness: every SESSION_* constant in controller.ts and save key is handled by lock
    const fsNode = await import('node:fs');
    const ctrl = fsNode.readFileSync('src/background/controller.ts', 'utf8');
    const constKeys = [...ctrl.matchAll(/^const SESSION_([A-Z_]+) = '([^']+)';/gm)].map((m) => m[2]!);
    const app3 = await setup(1, [item]);
    await put(app3, item.id, 0, { password: 'draft secret' }, item.revisionDate);
    for (const k of constKeys) app3.session.set(k, 'dummy');
    app3.session.set('saveSeen', { [item.id]: item });
    app3.session.set('savePending', {});
    app3.session.set('saveAhead', {});
    app3.session.set('saveDraftLost', true);
    await app3.controller.handleMessage({ type: 'lock' });
    const left = [...app3.session.keys()].sort();
    assert.deepEqual(left, ['saveAhead', 'saveDraftLost', 'saveDrafts', 'savePending', 'syncStopped'], `unexpected keys left after lock: ${left.join(', ')}`);
  });

  it('loadItem rejects empty or unparseable revisionDate before sending', async () => {
    for (const badDate of ['', 'not-a-date']) {
      const item = await makeItem(1);
      const app = await setup(1, [item]);
      app.server.items.set(item.id, { ...item, revisionDate: badDate });
      const res = await app.save(item.id, { name: 'x' });
      assert.deepEqual([res.kind, res.reason], ['notSaved', 'server']);
      assert.equal(app.server.writes().length, 0);
    }
  });
});

describe('save: in-flight sync and full-disk overlay', () => {
  const defer = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => (resolve = r));
    return { promise, resolve };
  };

  it('a sync started before a save cannot put the older copy back until the next sync (edit and create)', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const oldRev = item.revisionDate;

    const syncEntered = defer();
    const syncRelease = defer();
    let holdSync = true;
    app.server.hook = async (c, real) => {
      if (holdSync && c.method === 'GET' && c.path === '/api/sync') {
        const res = real(); // snapshot BEFORE the save
        syncEntered.resolve();
        await syncRelease.promise;
        return res;
      }
      return real();
    };

    const syncPromise = app.controller.handleMessage({ type: 'sync' });
    await syncEntered.promise;

    const editRes = await app.save(item.id, { name: 'After edit', password: 'new pw' });
    assert.deepEqual(editRes, { kind: 'saved', id: item.id, copy: 'ok' });
    const createRes = await app.save(null, { name: 'Created during sync', password: 'c pw' });
    assert.equal(createRes.kind, 'saved');
    const createdId = createRes.id as string;

    // Release the older in-flight sync.
    holdSync = false;
    syncRelease.resolve();
    const syncOut = await syncPromise;
    assert.equal(syncOut.ok, true);

    // Neither the edited item's old revision nor the missing new item may revert.
    assert.equal((await readItem(app.cached(item.id)!)).name, 'After edit');
    assert.notEqual(app.cached(item.id)!.revisionDate, oldRev);
    assert.equal((await readItem(app.cached(createdId)!)).name, 'Created during sync');

    // A later sync started after the save reflects server truth (even an edit from another device).
    app.server.touch(item.id, { name: undefined });
    const editedElsewhere = await app.server.items.get(item.id)!;
    const revElsewhere = new Date(Date.parse(editedElsewhere.revisionDate!) + 5_000).toISOString();
    app.server.items.set(item.id, { ...editedElsewhere, revisionDate: revElsewhere });
    app.server.items.delete(createdId);

    const nextSync = await app.controller.handleMessage({ type: 'sync' });
    assert.equal(nextSync.ok, true);
    assert.equal(app.cached(item.id)!.revisionDate, revElsewhere);
    assert.equal(app.cached(createdId), undefined);
  });

  it('on a full disk, a saved login is shown over the old copy (form, item, queryCore, and after lock+unlock)', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const oldName = (await readItem(app.cached(item.id)!)).name;

    app.hooks.local.set = (items) => {
      if ('syncCache' in items) throw new Error('QuotaExceededError');
    };
    const res = await app.save(item.id, { name: 'Saved on full disk' });
    assert.deepEqual(res, { kind: 'saved', id: item.id, copy: 'behind' });
    assert.ok(app.session.get('saveAhead')?.[item.id], 'ahead item must be stored in session');

    // Disk still holds old copy.
    assert.equal((await readItem(app.cached(item.id)!)).name, oldName);

    // Every read path shows the saved copy on top of the old copy.
    const form = await app.ask({ type: 'openForm', itemId: item.id });
    assert.equal(form.ok, true);
    assert.equal(form.values.name, 'Saved on full disk');

    const query = await app.controller.handleCoreQuery({ type: 'queryCore', query: 'Saved on full disk' });
    assert.equal(query.ok, true);
    if (query.ok && query.coreAvailable) {
      assert.ok(query.matches.some((m) => m.id === item.id));
    }

    // Survives lock + unlock while disk is still full.
    await app.controller.handleMessage({ type: 'lock' });
    await app.unlock();
    const formAfter = await app.ask({ type: 'openForm', itemId: item.id });
    assert.equal(formAfter.ok, true);
    assert.equal(formAfter.values.name, 'Saved on full disk');

    // Once disk accepts writes again, resumeSaves flushes ahead into syncCache and clears saveAhead.
    app.hooks.local.set = undefined;
    await app.controller.resumeSaves();
    assert.equal((await readItem(app.cached(item.id)!)).name, 'Saved on full disk');
    assert.equal(app.session.get('saveAhead')?.[item.id], undefined);
  });

  it('on a full disk, an older in-flight sync still does not hide the saved login via layOver', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);

    const syncEntered = defer();
    const syncRelease = defer();
    let holdSync = true;
    app.server.hook = async (c, real) => {
      if (holdSync && c.method === 'GET' && c.path === '/api/sync') {
        const res = real();
        syncEntered.resolve();
        await syncRelease.promise;
        return res;
      }
      return real();
    };

    const syncPromise = app.controller.handleMessage({ type: 'sync' });
    await syncEntered.promise;

    app.hooks.local.set = (items) => {
      if ('syncCache' in items) throw new Error('QuotaExceededError');
    };
    const res = await app.save(item.id, { name: 'Ahead over sync' });
    assert.deepEqual(res, { kind: 'saved', id: item.id, copy: 'behind' });

    // Disk clears before the older sync writes back the old copy.
    app.hooks.local.set = undefined;
    holdSync = false;
    syncRelease.resolve();
    const syncOut = await syncPromise;
    assert.equal(syncOut.ok, true);

    const form = await app.ask({ type: 'openForm', itemId: item.id });
    assert.equal(form.ok, true);
    assert.equal(form.values.name, 'Ahead over sync');
  });
});
