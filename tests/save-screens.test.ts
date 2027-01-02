// What the screens for saving need to know, and what must not be told without the master password.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { base64ToBytes, randomBytes, bytesToBase64 } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { encWith, itemKeyOf, json, KEYS, type App, type Json, makeItem, PASSWORD, readItem, setup, type Version } from './save-server.js';

const open = (app: App, itemId: string | null, masterPassword?: string) => app.ask({ type: 'openForm', itemId, masterPassword });
const put = (app: App, form: string, rev: number, changes: Json, base: string | null = null) => app.ask({ type: 'putDraft', form, rev, base, changes });
const status = (app: App) => app.ask({ type: 'saveStatus' });
const lock = (app: App) => app.controller.handleMessage({ type: 'lock' });
const cut = (): never => {
  throw new TypeError('Failed to fetch');
};
/** Another device changes these parts of a V1 login */
async function touchParts(app: App, item: Json, parts: { username?: string; password?: string; name?: string }) {
  const now = app.server.items.get(item.id)!;
  const enc = encWith(await itemKeyOf(now));
  const login = { ...now.login };
  if (parts.username) login.username = await enc(parts.username);
  if (parts.password) login.password = await enc(parts.password);
  app.server.touch(item.id, { login, ...(parts.name && { name: await enc(parts.name) }) });
}

describe('save screens: a login that asks for the master password', () => {
  it('a changed one tells no values until the form was opened with the password', async () => {
    const item = await makeItem(1, { patch: (i) => (i.reprompt = 1) });
    const app = await setup(1, [item]);
    const form = await open(app, item.id, PASSWORD);
    // The request is cut off, another device saves, and the vault locks
    app.server.hook = (c, real) => (c.method === 'PUT' ? cut() : real());
    const res = await app.ask({ type: 'save', form: item.id, rev: form.rev, base: form.revision, changes: { name: 'mine' } });
    assert.equal(res.kind, 'unsure');
    app.server.hook = null;
    app.server.touch(item.id);
    await lock(app);
    await app.unlock();
    await app.controller.resumeSaves();
    const safe = (r: Json) => {
      assert.deepEqual([r.kind, r.needsPassword, 'current' in r], ['changed', true, false]);
      assert.ok(!JSON.stringify(r).includes('alice'));
    };
    safe((await status(app)).forms[0].result);
    safe(await app.ask({ type: 'checkSave', form: item.id }));
    const again = await open(app, item.id);
    assert.equal(again.reason, 'reprompt_required');
    safe(await app.ask({ type: 'save', form: item.id, rev: (await app.session.get('saveDrafts'))[item.id].rev, base: form.revision }));
    assert.ok((await open(app, item.id, PASSWORD)).ok);
    const shown = (await status(app)).forms[0].result;
    assert.deepEqual([shown.needsPassword, shown.current.username], [undefined, 'alice ']);
  });

  it('also when another device turned that on just now', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.server.touch(item.id, { reprompt: 1 });
    const res = await app.save(item.id, { name: 'mine' });
    assert.deepEqual([res.kind, res.needsPassword, 'current' in res], ['changed', true, false]);
  });
});

describe('save screens: a lost draft', () => {
  it('is told until the user has seen it, also after a lock', async () => {
    const app = await setup(1);
    await put(app, 'new', 0, { name: 'x' });
    const key = app.session.get('userKeyB64');
    app.session.set('userKeyB64', bytesToBase64(randomBytes(64)));
    assert.equal((await status(app)).draftLost, true);
    assert.equal((await status(app)).draftLost, true);
    app.session.set('userKeyB64', key);
    await lock(app);
    await app.unlock();
    app.restart();
    assert.equal((await status(app)).draftLost, true);
    assert.equal((await app.ask({ type: 'draftLostSeen' })).ok, true);
    assert.equal((await status(app)).draftLost, false);
  });
});

for (const v of [1, 2] as Version[]) {
  describe(`save screens: opening a form, V${v}`, () => {
    it('counts what stays as it is', async () => {
      const item = await makeItem(v);
      const app = await setup(v, [item]);
      const { values } = await open(app, item.id);
      assert.deepEqual([values.attachments, values.passkeys, values.fields, values.hasTotp], [1, 1, 1, true]);
    });

    it('a deleted login: its own answer, and the typing becomes a new login', async () => {
      for (const how of ['gone', 'trash']) {
        const item = await makeItem(v, { patch: (i) => (i.reprompt = 1) });
        const app = await setup(v, [item]);
        const form = await open(app, item.id, PASSWORD);
        if (how === 'gone') app.server.items.delete(item.id);
        else app.server.touch(item.id, { deletedDate: new Date().toISOString() });
        const res = await app.ask({ type: 'save', form: item.id, rev: form.rev, base: form.revision, changes: { username: 'typed' } });
        assert.deepEqual([res.kind, res.reason, app.server.writes().length], ['notSaved', 'deleted', 0]);

        // Later the local copy knows too, and a lock came in between
        await app.controller.handleMessage({ type: 'sync' });
        await lock(app);
        await app.unlock();
        const gone = await open(app, item.id);
        assert.deepEqual([gone.ok, gone.reason], [false, 'deleted']);
        const ask = { type: 'draftToNew' as const, form: item.id, rev: gone.rev };
        assert.equal((await app.ask(ask)).reason, 'reprompt_required');
        assert.equal((await app.ask({ ...ask, masterPassword: 'wrong' })).reason, 'wrong_password');
        app.clock.offset += 31_000;
        await put(app, 'new', 0, { name: 'another one' });
        assert.equal((await app.ask({ ...ask, masterPassword: PASSWORD })).reason, 'draft_exists');
        await app.ask({ type: 'discardForm', form: 'new', rev: (await open(app, null)).rev });
        const moved = await app.ask({ ...ask, masterPassword: PASSWORD });
        assert.deepEqual([moved.ok, moved.left], [true, { attachments: 1, passkeys: 1, fields: 1 }]);
        assert.deepEqual((await status(app)).forms.map((f: Json) => [f.form, f.hasDraft]), [['new', true]]);

        // It still asks for the password after the next unlock, and as a saved login
        await lock(app);
        await app.unlock();
        assert.equal((await open(app, null)).reason, 'reprompt_required');
        assert.equal((await app.ask({ type: 'save', form: 'new', rev: moved.rev, base: null })).reason, 'reprompt_required');
        const fresh = await open(app, null, PASSWORD);
        assert.equal(fresh.draft.changes.username, 'typed');
        const saved = await app.ask({ type: 'save', form: 'new', rev: fresh.rev, base: null });
        assert.equal(saved.kind, 'saved');
        const now = app.server.items.get(saved.id)!;
        const read = await readItem(now);
        assert.deepEqual(
          [now.reprompt, read.name, read.login.username, read.login.password, read.login.totp, read.login.uris.map((u: Json) => u.uri)],
          [1, ' Made up ', 'typed', ' old password ', 'JBSWY3DPEHPK3PXP', [' https://a.example.test/x ', 'https://b.example.test']],
        );
      }
    });
  });
}

describe('save screens: changed on another device', () => {
  it('says which parts changed there, the password only by name', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const form = await open(app, item.id);
    const { rev } = await put(app, item.id, form.rev, { username: 'mine' }, form.revision);
    await touchParts(app, item, { username: 'theirs', password: 'their secret' });
    const res = await app.ask({ type: 'save', form: item.id, rev, base: form.revision });
    assert.deepEqual([res.kind, res.changed], ['changed', ['username', 'password']]);
    assert.ok(!JSON.stringify(res).includes('their secret'));
    // The same after closing the popup, a restart and a lock
    await lock(app);
    await app.unlock();
    app.restart();
    const again = await open(app, item.id);
    assert.deepEqual([again.draft.changed, again.draft.changes], [['username', 'password'], { username: 'mine' }]);
    // The user looked and accepts. Only what changes after that counts from now on.
    const next = await put(app, item.id, again.rev, { username: 'mine' }, again.revision);
    await touchParts(app, item, { name: 'their name' });
    assert.deepEqual((await app.ask({ type: 'save', form: item.id, rev: next.rev, base: again.revision })).changed, ['name']);
  });

  it('counts from the version in the form, also when a sync comes before the first key', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const form = await open(app, item.id);
    await touchParts(app, item, { password: 'their secret' });
    await app.controller.handleMessage({ type: 'sync' });
    const res = await app.ask({ type: 'save', form: item.id, rev: form.rev, base: form.revision, changes: { name: 'x' } });
    assert.deepEqual([res.kind, res.changed], ['changed', ['password']]);
  });

  it('never guesses: not known when another window opened a newer version since', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    const form = await open(app, item.id);
    await touchParts(app, item, { password: 'their secret' });
    await app.controller.handleMessage({ type: 'sync' });
    await open(app, item.id);
    const res = await app.ask({ type: 'save', form: item.id, rev: form.rev, base: form.revision, changes: { name: 'x' } });
    assert.deepEqual([res.kind, res.changed], ['changed', null]);
  });

  it('a folder or another part: changed, with no box to show', async () => {
    const item = await makeItem(2);
    const app = await setup(2, [item]);
    app.server.touch(item.id, { folderId: 'other' });
    assert.deepEqual((await app.save(item.id, { name: 'x' })).changed, []);
  });
});

describe('save screens: one fact while locked', () => {
  it('whether there is a draft, and nothing else', async () => {
    const app = await setup(1);
    await lock(app);
    assert.equal((await status(app)).hasDraft, false);
    await app.unlock();
    await put(app, 'new', 0, { name: 'secret' });
    await lock(app);
    app.restart();
    const res = await status(app);
    assert.deepEqual(Object.keys(res).sort(), ['error', 'hasDraft', 'ok', 'reason']);
    assert.deepEqual([res.ok, res.reason, res.hasDraft], [false, 'locked', true]);
    await app.controller.handleMessage({ type: 'signOut' });
    assert.equal((await status(app)).hasDraft, false);
  });

  it('browser locked-draft check waits for persisted draft and lock response', () => {
    const src = fs.readFileSync(path.join(process.cwd(), 'scripts/test-save-screens-browser.mjs'), 'utf8');
    const start = src.indexOf('// 3. Unsaved draft + lock/unlock + double-Enter guard');
    const end = src.indexOf('// 4. Dropped connection');
    assert.ok(start > 0 && end > start, 'test #3 section exists');
    const section = src.slice(start, end);
    assert.ok(!section.includes('sleep(300)'), 'must not rely on arbitrary sleep(300) before locking');
    assert.ok(section.includes("type: 'openForm', itemId: null"), 'waits for draft fields to persist');
    assert.ok(!section.includes("void ${API}.sendMessage({ type: 'lock' })"), 'awaits background lock response');
    assert.ok(!section.includes("'locked draft warning', 3000"), 'uses default waitFor timeout for locked draft warning');
  });
});

describe('save screens: each reason by itself', () => {
  const NOTE = { serverNote: { kind: 'account', message: 'made up' } };
  it('keys changed, sync stopped and account check', async () => {
    const item = await makeItem(2);
    const cases: Array<[string, string | null, (app: App) => void]> = [
      ['keys_changed', null, (app) => (app.server.profile.key = '2.other|key|x')],
      ['account_check', null, (app) => (app.server.profile.accountKeys = { ...KEYS[2], securityState: null })],
      ['sync_stopped', 'sync_stopped', (app) => app.session.set('serverNote', NOTE.serverNote)],
    ];
    for (const [reason, blocked, break_] of cases) {
      const app = await setup(2, [item]);
      break_(app);
      const form = await open(app, item.id);
      assert.deepEqual([form.ok, form.blocked], [true, blocked]);
      assert.equal((await app.save(item.id, { name: 'x' })).reason, reason);
      assert.equal(app.server.writes().length, 0);
    }
  });

  it('a form tells that the key changed when the last sync saw it', async () => {
    const item = await makeItem(1);
    const app = await setup(1, [item]);
    app.server.profile.key = await encryptV1(randomBytes(64), randomBytes(64));
    await app.controller.handleMessage({ type: 'sync' });
    assert.equal((await open(app, item.id)).blocked, 'keys_changed');
  });

  it('names every address that fails its check', async () => {
    const bad = await encryptV1(base64ToBytes('AAAA'), randomBytes(64));
    const item = await makeItem(1, { patch: (i) => i.login.uris.forEach((u: Json) => (u.uriChecksum = bad)) });
    const app = await setup(1, [item]);
    const form = await open(app, item.id);
    assert.deepEqual([form.reason, form.addresses], ['bad_address', [' https://a.example.test/x ', 'https://b.example.test']]);
  });

  it('notes over the server’s limit are too big, not just refused', async () => {
    const app = await setup(1);
    const message = 'The field Notes exceeds the maximum encrypted value length of 10000 characters.';
    app.server.hook = (c, real) => (c.method === 'POST' && c.path === '/api/ciphers' ? json(400, { message }) : real());
    const res = await app.save(null, { name: 'x', notes: 'long' });
    assert.equal(res.reason, 'too_big');
    assert.equal(res.httpStatus, 400);
  });

  it('keeps the HTTP status when the server refuses a save', async () => {
    const app = await setup(1);
    app.server.hook = (c, real) => (c.method === 'POST' && c.path === '/api/ciphers' ? json(422, { message: 'Invalid user cipher' }) : real());
    const res = await app.save(null, { name: 'x' });
    assert.deepEqual([res.kind, res.reason, res.httpStatus], ['notSaved', 'refused', 422]);
  });

  it('unsure tells whether the server answered that it is not there yet', async () => {
    const app = await setup(1);
    app.server.hook = (c, real) => (c.method === 'POST' && c.path === '/api/ciphers' ? cut() : real());
    const res = await app.save(null, { name: 'x' });
    assert.deepEqual([res.kind, res.notThereYet], ['unsure', true]);
    app.server.hook = cut;
    const none = await app.ask({ type: 'checkSave', form: 'new' });
    assert.deepEqual([none.kind, none.notThereYet], ['unsure', undefined]);
  });
});
