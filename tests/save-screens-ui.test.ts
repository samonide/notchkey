// Pure unit tests for the add/edit personal login screen helpers, copy, Enter guards, and bare lock flags.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  applyDraftChanges,
  buildConflicts,
  buildLoginChanges,
  canEnterSave,
  hasChanges,
  initialNewLoginValues,
  isRemovedField,
  keptSummary,
  mapProblemToFailure,
  shouldArmAutoCheck,
  shouldAutoCheckOnOpen,
  shouldAutoReturnToForm,
  type SaveFormState,
} from '../src/popup/save-session.js';
import { SAVE_TXT, sayHtml } from '../src/popup/save-texts.js';
import { renderDock, renderDoorNote, renderOtherRow, renderPwHint, renderSignOutAsk } from '../src/popup/save-view.js';
import { makeItem, PASSWORD, setup } from './save-server.js';

function makeForm(overrides: Partial<SaveFormState> = {}): SaveFormState {
  return {
    form: 'new',
    id: null,
    baseRev: null,
    rev: 1,
    base0: '',
    host: 'app.example.test',
    base: { name: 'app.example.test', user: '', pw: '', uris: ['https://app.example.test'], notes: '' },
    v: { name: 'app.example.test', user: '', pw: '', uris: ['https://app.example.test'], notes: '' },
    uriRows: [{ was: null, uri: 'https://app.example.test' }],
    baseUris: ['https://app.example.test'],
    baseHasPw: false,
    pwTouched: false,
    reprompt: false,
    keep: '',
    phase: 'edit',
    why: null,
    lead: null,
    gen: false,
    open: false,
    reveal: false,
    copied: false,
    noName: false,
    asking: false,
    slow: false,
    sentAt: 0,
    checkAfter: 0,
    theirs: null,
    updated: [],
    showO: false,
    conflictRev: null,
    autoCheckPending: false,
    dirtyAtOpen: false,
    ...overrides,
  };
}

describe('save screen helpers: initial values & quiet summary', () => {
  it('strips www. for the name and keeps scheme/host/port without path', () => {
    assert.deepEqual(initialNewLoginValues('https://www.Example.test:8443/login?next=/home#x'), {
      name: 'example.test',
      host: 'www.example.test',
      uri: 'https://www.Example.test:8443'.replace('Example', 'example'),
    });
    assert.deepEqual(initialNewLoginValues('http://10.0.0.5:8080/admin'), {
      name: '10.0.0.5',
      host: '10.0.0.5',
      uri: 'http://10.0.0.5:8080',
    });
    assert.deepEqual(initialNewLoginValues('about:blank'), { name: '', host: '', uri: '' });
  });

  it('formats keptSummary omitting zeros and handling singular/plural', () => {
    assert.equal(keptSummary({ hasTotp: false, passkeys: 0, fields: 0, attachments: 0 }), '');
    assert.equal(
      keptSummary({ hasTotp: true, passkeys: 1, fields: 1, attachments: 1 }),
      '2FA key, passkey, 1 custom field, 1 attachment',
    );
    assert.equal(
      keptSummary({ hasTotp: true, passkeys: 2, fields: 3, attachments: 2 }),
      '2FA key, 2 passkeys, 3 custom fields, 2 attachments',
    );
  });
});

describe('save screen helpers: change tracking and Enter guard', () => {
  it('treats typing and typing back as untouched', () => {
    const f = makeForm({
      form: 'id-1',
      id: 'id-1',
      base0: 'GitHub',
      base: { name: 'GitHub', user: 'alice', pw: '', uris: ['https://github.example'], notes: 'hi' },
      v: { name: 'GitHub', user: 'alice', pw: '', uris: ['https://github.example'], notes: 'hi' },
      uriRows: [{ was: 'https://github.example', uri: 'https://github.example' }],
      baseUris: ['https://github.example'],
      baseHasPw: true,
    });
    assert.equal(hasChanges(f), false);
    assert.deepEqual(buildLoginChanges(f), {});
    f.v.user = 'bob';
    assert.deepEqual(buildLoginChanges(f), { username: 'bob' });
    f.v.user = 'alice';
    assert.equal(hasChanges(f), false);
  });

  it('Enter saves ONLY after a real change, never on lead=back (double-Enter on unlock)', () => {
    const readyNew = makeForm({
      v: { name: 'app.example.test', user: 'alice', pw: 'secret', uris: ['https://app.example.test'], notes: '' },
      pwTouched: true,
    });
    assert.equal(canEnterSave(readyNew), true);
    // Double-Enter right after unlock/reopen must NEVER save.
    assert.equal(canEnterSave({ ...readyNew, lead: 'back' }), false);
    assert.equal(renderDock({ ...readyNew, lead: 'back' }, 'vault.example', false).includes('key'), false);
    assert.equal(renderDock(readyNew, 'vault.example', false).includes('↵'), true);

    // New login without password cannot Enter-save.
    assert.equal(
      canEnterSave(makeForm({ v: { name: 'app.example.test', user: 'alice', pw: '', uris: ['https://app.example.test'], notes: '' } })),
      false,
    );
    // Empty name cannot Enter-save.
    assert.equal(canEnterSave({ ...readyNew, v: { ...readyNew.v, name: '   ' } }), false);
    // Any non-edit phase blocks Enter-save.
    for (const phase of ['saving', 'checking', 'unsure', 'failed', 'changed'] as const) {
      assert.equal(canEnterSave({ ...readyNew, phase }), false);
    }
    // Emptying an existing field blocks Enter-save.
    const edit = makeForm({
      form: 'id-1',
      id: 'id-1',
      base0: 'GitHub',
      base: { name: 'GitHub', user: 'alice', pw: '', uris: ['https://github.example'], notes: 'note' },
      v: { name: 'GitHub', user: '', pw: '', uris: ['https://github.example'], notes: 'note' },
      uriRows: [{ was: 'https://github.example', uri: 'https://github.example' }],
      baseUris: ['https://github.example'],
      baseHasPw: true,
    });
    assert.equal(isRemovedField(edit, 'user'), true);
    assert.equal(canEnterSave(edit), false);
  });

  it('auto-returns to form on the same site or when saving, stays home on another site', () => {
    assert.equal(shouldAutoReturnToForm('app.example.test', 'https://app.example.test/login', false), true);
    assert.equal(shouldAutoReturnToForm('app.example.test', 'https://other.example.test/', false), false);
    assert.equal(shouldAutoReturnToForm('app.example.test', 'https://other.example.test/', true), true);
  });
});

describe('save screen helpers: conflicts, drafts, dock, doors, and sign-out copy', () => {
  it('builds conflict rows without leaking server password values', () => {
    const f = makeForm({
      form: 'id-1',
      id: 'id-1',
      base0: 'GitHub',
      base: { name: 'GitHub', user: 'old', pw: '', uris: ['https://github.example'], notes: 'old-note' },
      v: { name: 'GitHub', user: 'mine', pw: 'new-pw', uris: ['https://github.example'], notes: 'old-note' },
      uriRows: [{ was: 'https://github.example', uri: 'https://github.example' }],
      baseUris: ['https://github.example'],
      baseHasPw: true,
      pwTouched: true,
    });
    const built = buildConflicts(
      f,
      {
        name: 'GitHub',
        username: 'theirs',
        notes: 'server-note',
        uris: ['https://github.example'],
        hasPassword: true,
        hasTotp: false,
        reprompt: false,
        attachments: 0,
        passkeys: 0,
        fields: 0,
      },
      ['username', 'notes', 'password'],
    );
    assert.deepEqual(built.theirs.user, { v: 'theirs' });
    assert.deepEqual(built.theirs.pw, { v: '' });
    assert.deepEqual(built.updated, ['notes']);
    assert.equal(built.nextV.notes, 'server-note');

    const conflictHtml = renderOtherRow({ ...f, theirs: built.theirs, updated: built.updated }, 'pw', null);
    assert.ok(conflictHtml.includes(SAVE_TXT.theirsPw.t));
    assert.ok(!conflictHtml.includes('new-pw'));
  });

  it('unsure dock omits Save button and renders 30s auto-recheck text', () => {
    const html = renderDock(makeForm({ phase: 'unsure', why: 'unsureWait' }), 'vault.example', false);
    assert.ok(html.includes(SAVE_TXT.unsureWait.t));
    assert.ok(html.includes(SAVE_TXT.unsureWait.b));
    assert.ok(html.includes('Check now'));
    assert.ok(!html.includes('data-act="saveSubmit"'));
  });

  it('escapes untrusted values in door notes and texts', () => {
    const door = renderDoorNote({
      door: 'dUri',
      org: '',
      addresses: ['https://evil.example/<script>alert(1)</script>'],
      serverHost: 'vault.example',
    });
    assert.ok(!door.includes('<script>'));
    assert.ok(door.includes('&lt;script&gt;'));
    assert.ok(sayHtml('dShared', { org: '<b>Org</b>' }).includes('&lt;b&gt;Org&lt;/b&gt;'));
  });

  it('sign-out confirmation hides draft name on Locked and shows syncStopped note', () => {
    const locked = renderSignOutAsk({
      locked: true,
      syncStopped: true,
      offline: false,
      hasDraft: true,
      draftName: 'TOP-SECRET-NAME',
      busy: false,
    });
    assert.ok(locked.includes(SAVE_TXT.outLocked.t));
    assert.ok(locked.includes(SAVE_TXT.outStop.t));
    assert.ok(locked.includes(SAVE_TXT.outLockedDraft.t));
    assert.ok(!locked.includes('TOP-SECRET-NAME'));

    const settings = renderSignOutAsk({
      locked: false,
      syncStopped: false,
      offline: true,
      hasDraft: true,
      draftName: 'Bank',
      busy: false,
    });
    assert.ok(settings.includes(SAVE_TXT.outT.t));
    assert.ok(settings.includes(SAVE_TXT.outOffline.t));
    assert.ok(settings.includes('Bank'));
  });

  it('applies draft changes without losing untouched baseline fields', () => {
    const applied = applyDraftChanges(
      { name: 'GitHub', user: 'alice', pw: '', uris: ['https://github.example'], notes: 'n' },
      ['https://github.example'],
      { username: 'alice2' },
    );
    assert.equal(applied.v.name, 'GitHub');
    assert.equal(applied.v.user, 'alice2');
    assert.equal(applied.pwTouched, false);
  });

  it('keeps bare syncStopped flag across lock and clears it on sign-out', async () => {
    const app = await setup(1);
    app.session.set('serverNote', { kind: 'account', message: 'stopped' });
    app.session.set('syncStopped', true);
    await app.controller.handleMessage({ type: 'lock' });
    const locked = await app.controller.handleMessage({ type: 'getState' });
    assert.equal(locked.ok, true);
    if (locked.ok) {
      assert.equal(locked.state.screen, 'locked');
      assert.equal(locked.state.syncStopped, true);
      assert.equal(locked.state.serverNote, null);
    }
    await app.controller.handleMessage({ type: 'signOut' });
    const signedOut = await app.controller.handleMessage({ type: 'getState' });
    assert.equal(signedOut.ok, true);
    if (signedOut.ok) {
      assert.equal(signedOut.state.syncStopped, undefined);
    }
  });

  it('arms and triggers auto-recheck on unsure after SW restart without notThereYet', () => {
    const now = 100_000;
    const reconstructedDue = makeForm({ phase: 'unsure', why: 'unsure', checkAfter: now });
    const reconstructedLater = makeForm({ phase: 'unsure', why: 'unsure', checkAfter: now + 15_000 });
    const waitDue = makeForm({ phase: 'unsure', why: 'unsureWait', checkAfter: now - 1 });
    const offline = makeForm({ phase: 'unsure', why: 'unsure2', checkAfter: now - 1 });
    const zero = makeForm({ phase: 'unsure', why: 'unsure', checkAfter: 0 });
    assert.equal(shouldArmAutoCheck(reconstructedLater), true);
    assert.equal(shouldAutoCheckOnOpen(reconstructedLater, now), false);
    assert.equal(shouldAutoCheckOnOpen(reconstructedDue, now), true);
    assert.equal(shouldAutoCheckOnOpen(waitDue, now), true);
    assert.equal(shouldArmAutoCheck(offline), false);
    assert.equal(shouldAutoCheckOnOpen(offline, now), false);
    assert.equal(shouldArmAutoCheck(zero), false);
    assert.equal(shouldAutoCheckOnOpen(zero, now), false);
  });

  it('grants item reprompt allowance when openForm verifies masterPassword so revealItemSecret works', async () => {
    const item = await makeItem(1, { patch: (i) => (i.reprompt = 1) });
    const app = await setup(1, [item]);
    const itemId = item.id as string;

    const denied = await app.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId,
      target: { kind: 'password' },
    });
    assert.equal(denied.ok, false);
    if (!denied.ok) assert.equal(denied.reason, 'reprompt_required');

    const wrong = await app.ask({ type: 'openForm', itemId, masterPassword: 'wrong-pass' });
    assert.equal(wrong.ok, false);
    const stillDenied = await app.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId,
      target: { kind: 'password' },
    });
    assert.equal(stillDenied.ok, false);

    app.clock.offset += 2_000;
    const opened = await app.ask({ type: 'openForm', itemId, masterPassword: PASSWORD });
    assert.equal(opened.ok, true);
    const revealed = await app.controller.handleItemMessage({
      type: 'revealItemSecret',
      itemId,
      target: { kind: 'password' },
    });
    assert.equal(revealed.ok, true);
  });

  it('uses genNew when editing an item without an old password and keeps Ctrl+Enter hint in Notes', () => {
    const noOldPw = makeForm({
      id: 'item-1',
      baseHasPw: false,
      gen: true,
      pwTouched: true,
      v: { name: 'App', user: 'u', pw: 'Generated-1!', uris: ['https://app.example.test'], notes: '' },
    });
    const noOldHtml = renderPwHint(noOldPw, null);
    assert.ok(noOldHtml.includes(SAVE_TXT.genNew.t));
    assert.ok(!noOldHtml.includes(SAVE_TXT.genEdit.t));

    const withOldPw = makeForm({ ...noOldPw, baseHasPw: true });
    assert.ok(renderPwHint(withOldPw, null).includes(SAVE_TXT.genEdit.t));

    const emptiedOpt = makeForm({
      id: 'item-1',
      base: { name: 'App', user: 'alice', pw: '', uris: ['https://app.example.test'], notes: '' },
      v: { name: 'App', user: '', pw: '', uris: ['https://app.example.test'], notes: '' },
    });
    assert.equal(canEnterSave(emptiedOpt), false);
    assert.ok(renderDock(emptiedOpt, 'vault.example', true).includes('Ctrl ↵'));
    assert.ok(!renderDock({ ...emptiedOpt, lead: 'back' }, 'vault.example', true).includes('Ctrl ↵'));
  });

  it('keeps username, notes, and uri conflict rows when base already equals the newer server revision', () => {
    const serverCurrent = {
      name: 'Alpha',
      username: 'alice-from-server',
      notes: 'Updated on server',
      uris: ['https://alpha.example.test/server'],
      hasPassword: true,
      hasTotp: false,
      reprompt: false,
      attachments: 0,
      passkeys: 0,
      fields: 0,
    };
    const draftV = {
      name: 'Alpha',
      user: 'alice-local-edit',
      pw: 'LocalEditPw!1',
      uris: ['https://alpha.example.test/local'],
      notes: 'Local note',
    };
    // Case A: live form where base is R1 and current is R2
    const fromOldBase = buildConflicts(
      makeForm({
        id: 'alpha-1',
        base: { name: 'Alpha', user: 'alice', pw: '', uris: ['https://alpha.example.test'], notes: '' },
        baseUris: ['https://alpha.example.test'],
        baseHasPw: true,
        pwTouched: true,
        v: draftV,
        uriRows: [{ was: 'https://alpha.example.test', uri: 'https://alpha.example.test/local' }],
      }),
      serverCurrent,
      ['username', 'notes', 'password', 'uris'],
    );
    assert.deepEqual(fromOldBase.theirs.user, { v: 'alice-from-server' });
    assert.deepEqual(fromOldBase.theirs.notes, { v: 'Updated on server' });
    assert.deepEqual(fromOldBase.theirs.uris, { v: 'https://alpha.example.test/server' });
    assert.deepEqual(fromOldBase.theirs.pw, { v: '' });

    // Case B: reopen / re-apply where base already equals R2
    const fromNewBase = buildConflicts(
      makeForm({
        id: 'alpha-1',
        base: { name: 'Alpha', user: 'alice-from-server', pw: '', uris: ['https://alpha.example.test/server'], notes: 'Updated on server' },
        baseUris: ['https://alpha.example.test/server'],
        baseHasPw: true,
        pwTouched: true,
        v: draftV,
        uriRows: [{ was: 'https://alpha.example.test', uri: 'https://alpha.example.test/local' }],
      }),
      serverCurrent,
      ['username', 'notes', 'password', 'uris'],
    );
    assert.deepEqual(fromNewBase.theirs.user, { v: 'alice-from-server' });
    assert.deepEqual(fromNewBase.theirs.notes, { v: 'Updated on server' });
    assert.deepEqual(fromNewBase.theirs.uris, { v: 'https://alpha.example.test/server' });
    assert.deepEqual(fromNewBase.theirs.pw, { v: '' });
    assert.equal(fromNewBase.theirs.name, undefined);

    // Case C: changedParts is null (missing seen snapshot) with base === R2
    const fromNullParts = buildConflicts(
      makeForm({
        id: 'alpha-1',
        base: { name: 'Alpha', user: 'alice-from-server', pw: '', uris: ['https://alpha.example.test/server'], notes: 'Updated on server' },
        baseUris: ['https://alpha.example.test/server'],
        baseHasPw: true,
        pwTouched: true,
        v: draftV,
      }),
      serverCurrent,
      null,
    );
    assert.deepEqual(fromNullParts.theirs.user, { v: 'alice-from-server' });
    assert.deepEqual(fromNullParts.theirs.notes, { v: 'Updated on server' });
    assert.deepEqual(fromNullParts.theirs.pw, { v: '' });
  });
});

describe('save regression: pre-filled new login and honest refusal mapping', () => {
  it('keeps pre-filled name when saving a new login without editing the name field', async () => {
    const f = makeForm({
      v: { name: 'app.example.test', user: 'alice', pw: 'secret', uris: ['https://app.example.test'], notes: '' },
      pwTouched: true,
    });
    const changes = buildLoginChanges(f);
    assert.equal(changes.name, 'app.example.test');
    const app = await setup(1);
    const res = await app.save(null, changes);
    assert.equal(res.kind, 'saved');
    assert.equal(app.server.calls.filter((c) => c.method === 'POST' && c.path === '/api/ciphers').length, 1);
  });

  it('never maps local pre-send, policy, session, or server errors to nsRefused', () => {
    for (const reason of [
      'no_name',
      'sync_stopped',
      'account_check',
      'self_check',
      'policy',
      'session',
      'server',
      'failed',
      'old_format',
      'bad_address',
      'unknown_parts',
    ] as const) {
      assert.notEqual(mapProblemToFailure(reason), 'nsRefused', `${reason} must not show nsRefused`);
    }
    assert.equal(mapProblemToFailure('refused'), 'nsRefused');
    const refusedHtml = renderDock(makeForm({ phase: 'failed', why: 'nsRefused', httpStatus: 422 }), 'vault.example', false);
    assert.ok(refusedHtml.includes('HTTP 422'));
    assert.ok(!refusedHtml.includes('..'));
    assert.ok(!renderDock(makeForm({ phase: 'failed', why: 'nsRefused', httpStatus: 0 }), 'vault.example', false).includes('HTTP '));
    assert.ok(!renderDock(makeForm({ phase: 'failed', why: 'nsRefused', httpStatus: 422.5 }), 'vault.example', false).includes('HTTP '));
    const sessionHtml = renderDock(makeForm({ phase: 'failed', why: 'nsSession' }), 'vault.example', false);
    assert.ok(sessionHtml.includes('data-act="lock"'));
    assert.ok(sessionHtml.includes('Sign in again'));
    assert.ok(renderDock(makeForm({ phase: 'failed', why: 'nsNoName' }), 'vault.example', false).includes(SAVE_TXT.nsNoName.t));
    assert.ok(renderDock(makeForm({ phase: 'failed', why: 'nsCheck' }), 'vault.example', false).includes(SAVE_TXT.nsCheck.t));
  });

  it('preserves both name and uris (was: null) on any new login with changes, fresh or reopened from draft', () => {
    const base = { name: 'app.example.test', user: '', pw: '', uris: ['https://app.example.test'], notes: '' };
    const baseUris = ['https://app.example.test'];

    // Fresh new login where only username was typed
    const fresh = makeForm({
      base,
      baseUris,
      v: { ...base, user: 'alice' },
      uriRows: [{ was: null, uri: 'https://app.example.test' }],
    });
    assert.equal(hasChanges(fresh), true);
    const freshChanges = buildLoginChanges(fresh);
    assert.equal(freshChanges.name, 'app.example.test');
    assert.deepEqual(freshChanges.uris, [{ was: null, uri: 'https://app.example.test' }]);

    // Reopened new-login draft whose stored changes omitted uris
    const applied = applyDraftChanges(base, baseUris, { username: 'alice' }, true);
    assert.deepEqual(applied.uriRows, [{ was: null, uri: 'https://app.example.test' }]);
    const reopened = makeForm({
      base,
      baseUris,
      v: applied.v,
      uriRows: applied.uriRows,
      pwTouched: applied.pwTouched,
    });
    assert.equal(hasChanges(reopened), true);
    const reopenedChanges = buildLoginChanges(reopened);
    assert.equal(reopenedChanges.name, 'app.example.test');
    assert.deepEqual(reopenedChanges.uris, [{ was: null, uri: 'https://app.example.test' }]);

    // Even if a caller passed edit-style uriRows ({ was: uri, uri }) on id === null
    const legacyRows = makeForm({
      base,
      baseUris,
      v: { ...base, user: 'alice' },
      uriRows: [{ was: 'https://app.example.test', uri: 'https://app.example.test' }],
    });
    assert.equal(hasChanges(legacyRows), true);
    const legacyChanges = buildLoginChanges(legacyRows);
    assert.equal(legacyChanges.name, 'app.example.test');
    assert.deepEqual(legacyChanges.uris, [{ was: null, uri: 'https://app.example.test' }]);
  });
});
