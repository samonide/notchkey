// Saving logins on a real, pinned Vaultwarden 1.38.0. The official Bitwarden CLI (`bw` on the PATH) makes the
// logins and opens every login that notchkey saved. Made-up accounts only. Prints no secrets.
// VAULTWARDEN_DB: the server's database file, to make an attachment as it was years ago (needs sudo).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as esbuild from 'esbuild';
import { makeFakeExt, makePasskey, officialCli, registerRealAccount, startTls } from './qa/real-accounts.mjs';
import { changeMasterPassword, KDF, waitForServer } from './qa/seed.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const outfile = path.join(ROOT, 'out', 'test-save-bundle.mjs');
const MODULES = ['src/crypto/bytes', 'src/crypto/kdf', 'src/crypto/enc-v1', 'src/crypto/cose', 'src/crypto/vault', 'src/api/client', 'src/background/controller', 'tests/v2-account-keys'];
await esbuild.build({
  stdin: { contents: MODULES.map((m) => `export * from './${m}.ts';`).join('\n'), resolveDir: ROOT, loader: 'ts' },
  bundle: true,
  format: 'esm',
  platform: 'node',
  packages: 'external',
  outfile,
});
const app = await import(outfile);
await waitForServer(VW_URL);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isWrite = (init, url) => ['POST', 'PUT'].includes(init?.method) && url.includes('/api/ciphers');

/** One notchkey, signed in. `hook(send, url, init)` can stand between it and the server for writes. */
async function device(account) {
  const { fakeExt } = makeFakeExt();
  const d = { hook: null, writes: 0, late: 0 };
  const ctrl = app.createBackgroundController(
    fakeExt,
    async (input, init) => {
      const send = () => fetch(input, init);
      if (!isWrite(init, String(input))) return send();
      d.writes++;
      return d.hook ? d.hook(send, init) : send();
    },
    { now: () => Date.now() + d.late },
  );
  const res = await ctrl.handleMessage({ type: 'connect', serverUrl: VW_URL, email: account.email, masterPassword: account.password, stayDuration: 'browser' });
  assert.ok(res.ok, `connect: ${res.error}`);
  d.sync = async () => {
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert.ok(synced.ok && !synced.state.offline, 'sync');
  };
  await d.sync();
  d.ask = (req) => ctrl.handleSaveMessage(req);
  /** Opens the form now; the answer saves these changes later. */
  d.open = async (itemId) => {
    const form = await d.ask({ type: 'openForm', itemId });
    assert.ok(form.ok, `form: ${form.reason}`);
    return (changes) => d.ask({ type: 'save', form: form.form, rev: form.rev, base: form.draft ? form.draft.base : form.revision, changes });
  };
  d.save = async (itemId, changes) => (await d.open(itemId))(changes);
  return d;
}

const kindOf = (res) => (res.kind === 'notSaved' ? `notSaved: ${res.reason}` : res.kind);

async function run(v2) {
  const tag = v2 ? 'V2' : 'V1';
  const ok = (text) => console.log(`  [ok] ${tag}: ${text}`);
  const account = { email: `save-${tag}-${crypto.randomUUID().slice(0, 8)}@example.test`.toLowerCase(), password: `Made-up-${crypto.randomUUID()}`, kdf: KDF.pbkdf2, v2 };
  const { rawUserKey, masterPasswordHash } = await registerRealAccount(app, VW_URL, account);
  const cli = await officialCli(tls, account);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-save-'));
  const { accessToken } = await app.requestPasswordToken({ serverUrl: VW_URL, email: account.email, passwordHash: masterPasswordHash, deviceId: crypto.randomUUID() });
  const api = async (url, init = {}) => {
    const res = await fetch(VW_URL + url, { ...init, headers: { ...init.headers, Authorization: `Bearer ${accessToken}` } });
    assert.ok(res.ok, `${url}: ${res.status}`);
    return res.json();
  };
  const raw = (id) => api(`/api/ciphers/${id}`);
  const countItems = async () => (await api('/api/sync')).ciphers.length;

  /** The CLI's view, without what every save or download changes. */
  const seen = async (id) => {
    const item = await cli.item(id);
    delete item.revisionDate;
    for (const a of item.attachments ?? []) delete a.url;
    return item;
  };

  // --- A login with everything in it, made by the official CLI ---
  const passkey = await makePasskey('a.example.test');
  const folder = JSON.parse(await cli.run('create', 'folder', Buffer.from(JSON.stringify({ name: 'Made-up' })).toString('base64')));
  const { id } = await cli.create({
    organizationId: null, folderId: folder.id, type: 1, name: 'Everything', notes: 'line one\r\nline two \u{1f511}\n', favorite: true, reprompt: 0,
    fields: [{ name: 'pin', value: ' 1111 ', type: 1 }, { name: 'yes', value: 'true', type: 2 }, { name: 'link', value: null, type: 3, linkedId: 100 }],
    login: {
      uris: [{ uri: 'https://a.example.test/x', match: null }, { uri: 'https://b.example.test', match: 1 }],
      username: 'alice', password: 'old password', totp: 'JBSWY3DPEHPK3PXP', fido2Credentials: [passkey.credential],
    },
  });
  const files = { 'one.bin': crypto.randomBytes(4096) };
  fs.writeFileSync(path.join(dir, 'one.bin'), files['one.bin']);
  await cli.run('create', 'attachment', '--file', path.join(dir, 'one.bin'), '--itemid', id);
  if (!v2) {
    // As apps did years ago: the file is encrypted with the account key and has no key of its own.
    // The server takes no new ones, so the key goes out of its database afterwards.
    files['old.bin'] = crypto.randomBytes(3000);
    const itemKey = await app.decryptV1((await raw(id)).key, rawUserKey);
    const [iv, ct, mac] = (await app.encryptV1(files['old.bin'], rawUserKey)).slice(2).split('|').map((p) => Buffer.from(p, 'base64'));
    const form = new FormData();
    form.append('data', new Blob([Buffer.concat([Buffer.from([2]), iv, mac, ct])]), await app.encryptV1(app.utf8ToBytes('old.bin'), itemKey));
    form.append('key', 'none');
    await api(`/api/ciphers/${id}/attachment`, { method: 'POST', body: form });
    const sql = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=10); n=c.execute(\"UPDATE attachments SET akey=NULL WHERE akey='none'\").rowcount; c.commit(); print(n)";
    assert.equal(execFileSync('sudo', ['python3', '-c', sql, process.env.VAULTWARDEN_DB]).toString().trim(), '1');
    assert.deepEqual((await raw(id)).attachments.map((a) => a.key === null).sort(), [false, true]);
  }
  const checkFiles = async (item) => {
    assert.deepEqual(item.attachments.map((a) => a.fileName).sort(), Object.keys(files).sort());
    for (const { id: attachment, fileName } of item.attachments) {
      const to = path.join(dir, `back-${fileName}`);
      await cli.run('get', 'attachment', attachment, '--itemid', id, '--output', to);
      assert.ok(files[fileName].equals(fs.readFileSync(to)), `${fileName} differs`);
      fs.rmSync(to);
    }
  };
  const before = await seen(id);
  await checkFiles(before);
  const rawBefore = await raw(id);

  // --- Edits, each opened by the CLI ---
  const one = await device(account);
  assert.equal(kindOf(await one.save(id, { password: ' new password ', username: 'älice' })), 'saved');
  let after = await seen(id);
  assert.deepEqual([after.login.password, after.login.username], [' new password ', 'älice']);
  assert.deepEqual(after.passwordHistory.map((h) => h.password), ['old password']);
  assert.ok(after.login.passwordRevisionDate);
  const rest = (item) => {
    const { passwordHistory: _h, login: { password: _p, username: _u, passwordRevisionDate: _d, ...login }, ...top } = item;
    return { ...top, login };
  };
  assert.deepEqual(rest(after), rest(before));
  assert.ok(await passkey.verify(after.login.fido2Credentials[0]));
  await checkFiles(after);
  assert.equal((await raw(id)).key, rawBefore.key);
  ok('edited password and user name: the CLI opens it, the rest is the same, the passkey signs, attachments are byte for byte the same');

  assert.equal(kindOf(await one.save(id, {
    name: 'Everything 2', notes: '', totp: '',
    uris: [{ was: 'https://b.example.test', uri: 'https://b.example.test' }, { was: 'https://a.example.test/x', uri: 'https://a2.example.test' }, { was: null, uri: 'https://c.example.test/ü' }],
  })), 'saved');
  after = await seen(id);
  assert.deepEqual([after.name, after.notes ?? null, after.login.totp ?? null], ['Everything 2', null, null]);
  assert.deepEqual(after.login.uris.map((u) => [u.uri, u.match ?? null]), [['https://b.example.test', 1], ['https://a2.example.test', null], ['https://c.example.test/ü', null]]);
  assert.deepEqual([after.folderId, after.favorite, after.fields], [folder.id, true, before.fields]);
  ok('edited name, notes, code and addresses: the CLI shows every address');

  // --- New logins ---
  const made = await one.save(null, { name: 'Made here', username: 'bob', password: 'made up', totp: 'JBSWY3DPEHPK3PXP', notes: 'a\nb', uris: [{ was: null, uri: 'https://new.example.test' }] });
  assert.equal(kindOf(made), 'saved');
  let mine = await seen(made.id);
  assert.deepEqual([mine.name, mine.notes, mine.login.username, mine.login.password, mine.login.totp, mine.login.uris.map((u) => u.uri)], ['Made here', 'a\nb', 'bob', 'made up', 'JBSWY3DPEHPK3PXP', ['https://new.example.test']]);
  assert.equal(kindOf(await one.save(made.id, { password: 'made up 2' })), 'saved');
  await cli.edit({ ...(await cli.item(made.id)), notes: 'by the CLI' });
  await one.sync();
  assert.equal(kindOf(await one.save(made.id, { username: 'bob 2' })), 'saved');
  mine = await seen(made.id);
  assert.deepEqual([mine.notes, mine.login.username, mine.login.password, mine.passwordHistory.map((h) => h.password)], ['by the CLI', 'bob 2', 'made up 2', ['made up']]);
  const bare = await one.save(null, { name: 'Only a name' });
  assert.equal(kindOf(bare), 'saved');
  assert.equal((await seen(bare.id)).name, 'Only a name');
  ok('new logins, full and with only a name, edited in turns by notchkey and the CLI');

  if (!v2) {
    const enc = (text) => app.encryptV1(app.utf8ToBytes(text), rawUserKey);
    const old = await api('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 1, name: await enc('No own key'), login: { username: await enc('old'), password: await enc('old'), uris: [{ uri: await enc('https://old.example.test'), match: null }] } }),
    });
    await one.sync();
    assert.equal(kindOf(await one.save(old.id, { password: 'newer' })), 'saved');
    assert.equal((await raw(old.id)).key, null);
    const item = await seen(old.id);
    assert.deepEqual([item.login.password, item.login.username, item.login.uris[0].uri], ['newer', 'old', 'https://old.example.test']);
    ok('an old login without its own key stays without one, and the CLI opens it');
  }

  // --- No clear answer ---
  const cut = (d, when) => (d.hook = async (send) => {
    if (when === 'after') await send();
    d.hook = null;
    throw new TypeError('Failed to fetch');
  });
  let total = await countItems();
  cut(one, 'after');
  assert.equal(kindOf(await one.save(null, { name: 'Cut after' })), 'saved');
  assert.equal(await countItems(), ++total);
  cut(one, 'after');
  assert.equal(kindOf(await one.save(id, { username: 'cut' })), 'saved');
  assert.equal((await seen(id)).login.username, 'cut');
  cut(one, 'before');
  const writes = one.writes;
  assert.equal(kindOf(await one.save(null, { name: 'Cut before' })), 'unsure');
  assert.equal(kindOf(await one.ask({ type: 'checkSave', form: 'new' })), 'unsure');
  assert.equal(one.writes, writes + 1);
  one.late += 31_000;
  assert.equal(kindOf(await one.ask({ type: 'checkSave', form: 'new' })), 'notSaved: never_arrived');
  assert.deepEqual([await countItems(), one.writes], [total, writes + 1]);
  assert.equal(kindOf(await one.save(null, { name: 'Cut before' })), 'saved');
  assert.equal(await countItems(), ++total);
  ok('cut after or before the server wrote it: the right result, never sent again by itself, one login each');

  // --- Too long, and deleted elsewhere ---
  if (!v2) {
    assert.equal(kindOf(await one.save(null, { name: 'Long', notes: 'x'.repeat(12_000) })), 'notSaved: too_big');
    await one.ask({ type: 'discardForm', form: 'new', rev: (await one.ask({ type: 'openForm', itemId: null })).rev });
    ok('notes over the limit of the server: too big');
  }
  for (const forGood of [false, true]) {
    const { id: gone } = await cli.create({
      type: 1, name: 'Deleted', notes: 'kept', reprompt: 0, fields: [{ name: 'pin', value: '1', type: 0 }],
      login: { username: 'old', password: 'kept too', totp: null, uris: [{ uri: 'https://gone.example.test', match: null }] },
    });
    await one.sync();
    const saveGone = await one.open(gone);
    await cli.run('delete', 'item', gone, ...(forGood ? ['--permanent'] : []));
    assert.equal(kindOf(await saveGone({ username: 'typed' })), 'notSaved: deleted');
    await one.sync();
    const lost = await one.ask({ type: 'openForm', itemId: gone });
    assert.equal(lost.reason, 'deleted');
    const moved = await one.ask({ type: 'draftToNew', form: gone, rev: lost.rev });
    assert.deepEqual(moved.left, { attachments: 0, passkeys: 0, fields: 1 });
    const again = await one.ask({ type: 'save', form: 'new', rev: moved.rev, base: null });
    assert.equal(kindOf(again), 'saved');
    const item = await seen(again.id);
    assert.deepEqual([item.name, item.notes, item.login.username, item.login.password, item.login.uris[0].uri], ['Deleted', 'kept', 'typed', 'kept too', 'https://gone.example.test']);
  }
  ok('deleted elsewhere, to the trash or for good: said so, and saved again as a new login that the CLI opens');

  // --- Two devices ---
  const two = await device(account);
  await sleep(5000);
  let theirs = null;
  two.hook = async (send) => {
    // The first device saves between the second one's look and its request.
    theirs = kindOf(await one.save(id, { username: 'first' }));
    return send();
  };
  await two.sync();
  const refused = await two.save(id, { username: 'second' });
  assert.deepEqual([kindOf(refused), refused.changed], ['changed', ['username']]);
  two.hook = null;
  assert.deepEqual([theirs, (await seen(id)).login.username], ['saved', 'first']);
  assert.equal((await two.ask({ type: 'openForm', itemId: id })).draft.changes.username, 'second');
  ok('a save on a base older than 5 s is refused by the server: Changed elsewhere, the typing stays');

  const saveOne = await (async () => { await one.sync(); return one.open(id); })();
  assert.equal(kindOf(await saveOne({ username: 'fresh' })), 'saved');
  await two.sync();
  const form = await two.ask({ type: 'openForm', itemId: id });
  two.hook = async (send) => {
    await one.save(id, { username: 'lost' });
    return send();
  };
  const quick = await two.ask({ type: 'save', form: id, rev: form.rev, base: form.revision, changes: { username: 'winner' } });
  two.hook = null;
  assert.deepEqual([kindOf(quick), (await seen(id)).login.username], ['saved', 'winner']);
  ok('KNOWN LIMIT, the server allows 2 s: a save on a base made just now wins over one it never saw');

  await sleep(3000);
  await Promise.all([one.sync(), two.sync()]);
  let waiting = 0;
  let release;
  const both = new Promise((r) => (release = r));
  const together = async (send) => {
    if (++waiting === 2) release();
    await both;
    return send();
  };
  one.hook = two.hook = together;
  const results = await Promise.all([one.save(id, { username: 'A' }), two.save(id, { username: 'B' })]);
  one.hook = two.hook = null;
  const last = (await seen(id)).login.username;
  assert.equal(kindOf(results[last === 'A' ? 0 : 1]), 'saved');
  assert.ok(['saved', 'changed'].includes(kindOf(results[last === 'A' ? 1 : 0])));
  ok(`two requests released together: the login that stayed was told Saved, the other one ${kindOf(results[last === 'A' ? 1 : 0])}`);

  // --- Master password changed on another device: the old session may not save ---
  const [saveLate, createLate] = [await one.open(id), await one.open(null)];
  await changeMasterPassword(app, VW_URL, account, `Newer-${crypto.randomUUID()}`);
  const sent = one.writes;
  const [edited, created] = [await saveLate({ username: 'too late' }), await createLate({ name: 'too late' })];
  assert.deepEqual([edited.kind, created.kind, one.writes], ['notSaved', 'notSaved', sent]);
  ok(`master password changed elsewhere: nothing is sent (${edited.reason}, ${created.reason})`);

  cli.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

const tls = await startTls(VW_URL, 8443);
const done = await Promise.allSettled([run(false), run(true)]);
tls.close();
for (const r of done) if (r.status === 'rejected') console.error(r.reason);
if (done.some((r) => r.status === 'rejected')) process.exit(1);
console.log('All saves passed on Vaultwarden 1.38.0');
process.exit(0);
