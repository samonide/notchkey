import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { isAllowedSender } from '../src/background/security.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { decryptVaultItems, type RawCipher, type UnwrappedUserKey } from '../src/crypto/vault.js';
import {
  colorPw,
  computeDashboardOverview,
  computeFolderCounts,
  computeGridColumns,
  computeHealthFilterCounts,
  computeWindowSlice,
  createEmptyTransientSecrets,
  cutEdge,
  defaultFolderForSection,
  esc,
  evaluateRefreshGuard,
  filterDashboardItems,
  filterHealthFindings,
  filterTrashedItems,
  finalizeLoginSaveMeta,
  formatDeletedDate,
  GRID_CARD_HEIGHT,
  hueClass,
  isEditableElement,
  keyTile,
  LIST_ROW_HEIGHT,
  resolveDashboardSection,
  safeLaunchUrl,
  shouldSearchAutoSwitch,
  VIRTUAL_THRESHOLD,
  wipeDashboardState,
} from '../src/tab/helpers.js';
import type { PopupStateSnapshot } from '../src/types/messages.js';
import type { VaultItemSummary } from '../src/types/vault.js';

const SAMPLE_ITEMS: VaultItemSummary[] = [
  { id: '1', type: 1, name: 'GitHub', username: 'ada@example.test', host: 'github.com', favorite: true, hasTotp: true },
  { id: '2', type: 1, name: 'Mail', username: 'ada@mail.test', host: 'mail.test', hasTotp: false },
  { id: '3', type: 3, name: 'Corporate Card', username: '4242', host: '' },
  { id: '4', type: 4, name: 'Ada Identity', username: 'ada@example.test', host: '' },
  { id: '5', type: 2, name: 'Recovery Note', username: '', host: '' },
];

describe('full-tab dashboard security, build, and token hygiene', () => {
  it('allows tab.html in ALLOWED_EXTENSION_PAGES while rejecting untrusted pages', () => {
    const ownId = 'ext-nk-id';
    const ownOrigin = 'chrome-extension://ext-nk-id/';
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}tab.html` }, ownId, ownOrigin), true);
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}tab.html#settings` }, ownId, ownOrigin), true);
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}popup.html` }, ownId, ownOrigin), true);
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}evil.html` }, ownId, ownOrigin), false);
    assert.equal(isAllowedSender({ id: 'other', url: `${ownOrigin}tab.html` }, ownId, ownOrigin), false);
  });

  it('wires tab.html, tab.js, and tab-dashboard.css into scripts/build.mjs for Chrome and Firefox', () => {
    const buildSrc = fs.readFileSync(path.join(process.cwd(), 'scripts/build.mjs'), 'utf8');
    assert.ok(buildSrc.includes("'tab-dashboard.css'"));
    assert.ok(buildSrc.includes("'src', 'tab', 'index.html'"));
    assert.ok(buildSrc.includes("'src', 'tab', 'index.ts'"));
    assert.ok(buildSrc.includes("'tab.html'"));
    assert.ok(buildSrc.includes("'tab.js'"));
  });

  it('enforces zero inline styles, zero hardcoded colors, zero URLSearchParams, and zero keyValue access', () => {
    const html = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.html'), 'utf8');
    const helpers = fs.readFileSync(path.join(process.cwd(), 'src/tab/helpers.ts'), 'utf8');
    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    const css = fs.readFileSync(path.join(process.cwd(), 'design/css/tab-dashboard.css'), 'utf8');

    for (const src of [html, helpers, index]) {
      assert.equal(/style\s*=/i.test(src), false, 'src/tab must have zero inline style attributes');
      assert.equal(/URLSearchParams/.test(src), false, 'src/tab must not use URLSearchParams');
      assert.equal(/\bkeyValue\b/.test(src), false, 'src/tab must never reference private keyValue');
    }
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(css), false, 'tab-dashboard.css must not hardcode hex colors');
    assert.equal(/\b(?:rgb|hsl|oklch)\(\s*\d/i.test(css), false, 'tab-dashboard.css must use tokens only');
  });

  it('keeps generator output contrast, narrow sidebar scrim, and list usernames accessible', () => {
    const css = fs.readFileSync(path.join(process.cwd(), 'design/css/tab-dashboard.css'), 'utf8');
    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');

    assert.ok(css.includes('.td-gen-out .d{color:var(--plate-ink);font-weight:700}'));
    assert.ok(
      css.includes(
        '.td-gen-out .s{color:var(--plate-ink);text-decoration:underline;text-underline-offset:4px;text-decoration-thickness:1.5px}',
      ),
    );
    assert.ok(css.includes('.td-nav-scrim{display:none}'));
    assert.ok(css.includes('.td-nav-scrim{display:block;position:fixed;inset:0;'));
    assert.ok(index.includes('class="td-nav-scrim" data-act="closeNav"'));
    assert.ok(index.includes("act === 'closeNav'"));

    assert.ok(index.includes('class="td-list-user td-trunc"${it.username ? ` title="${esc(it.username)}"` : \'\'}'));
    assert.equal(/\.td-list-user,\.td-list-meta\{display:none\}/.test(css), false);
    assert.ok(css.includes('.td-list-user{grid-column:1;grid-row:2;'));
  });
});

describe('full-tab dashboard helpers and secret wipe', () => {
  it('escapes HTML, blocks unsafe launch URLs, and emits token-class SVG tiles', () => {
    assert.equal(esc('<script>"\'&</script>'), '&lt;script&gt;&quot;&#39;&amp;&lt;/script&gt;');
    assert.equal(safeLaunchUrl('javascript:alert(1)'), null);
    assert.equal(safeLaunchUrl('data:text/html,<svg>'), null);
    assert.equal(safeLaunchUrl('https://github.com/login'), 'https://github.com/login');
    assert.equal(safeLaunchUrl('example.test'), 'https://example.test/');

    assert.match(hueClass('github.com'), /^hue-[0-9]$/);
    assert.equal(hueClass(''), 'blank');
    assert.equal(keyTile('github.com', '<G>').includes('<G>'), false);
    assert.equal(keyTile('github.com', 'G').includes('style='), false);
    assert.equal(cutEdge('github.com').includes('style='), false);
    assert.equal(colorPw('a1!<x>'), 'a<span class="d">1</span><span class="s">!</span><span class="s">&lt;</span>x<span class="s">&gt;</span>');
  });

  it('filters by section/query, sorts deterministically, and computes overview metrics', () => {
    const logins = filterDashboardItems(SAMPLE_ITEMS, { section: 'login', query: '', sort: 'name' });
    assert.deepEqual(logins.map((x) => x.id), ['1', '2']);

    const favs = filterDashboardItems(SAMPLE_ITEMS, { section: 'fav', query: '', sort: 'name' });
    assert.deepEqual(favs.map((x) => x.id), ['1']);

    const pks = filterDashboardItems(SAMPLE_ITEMS, {
      section: 'passkeys',
      query: '',
      sort: 'name',
      authKinds: { '1': 'passkey' },
    });
    assert.deepEqual(pks.map((x) => x.id), ['1']);

    const search = filterDashboardItems(SAMPLE_ITEMS, { section: 'all', query: 'mail.test', sort: 'name' });
    assert.deepEqual(search.map((x) => x.id), ['2']);

    const ov = computeDashboardOverview(
      SAMPLE_ITEMS,
      {
        summary: { scannedCount: 2, weakCount: 1, reusedItemCount: 0, reusedGroupCount: 0, oldCount: 0, noTotpCount: 1 },
        findings: [],
        reusedGroups: [],
      },
      { '1': 'passkey' },
    );
    assert.equal(ov.total, 5);
    assert.equal(ov.logins, 2);
    assert.equal(ov.cards, 1);
    assert.equal(ov.identities, 1);
    assert.equal(ov.notes, 1);
    assert.equal(ov.passkeys, 1);
    assert.equal(ov.weakCount, 1);
    assert.ok(ov.score !== null && ov.score >= 0 && ov.score <= 100);
  });

  it('wipes all in-memory transient secrets on lock/sign-out/unload', () => {
    const s = createEmptyTransientSecrets();
    s.revealedPassword = 'secret-password';
    s.revealedFields = { 0: 'hidden-val' };
    s.totpCode = '123456';
    s.editPassword = 'draft-password';
    s.editCardNumber = '4000000000004242';
    s.editCardCode = '842';
    s.genValue = 'Generated!99';
    s.exportPassword = 'backup-password';
    s.importRaw = '{"items":[]}';
    s.unlockPassword = 'master-password';
    s.pinValue = '987654';
    s.confirmDeleteId = '1';
    s.editFolderId = 'fld-work';
    s.editFavorite = true;

    wipeDashboardState(s);
    assert.equal(s.revealedPassword, null);
    assert.deepEqual(s.revealedFields, {});
    assert.equal(s.totpCode, null);
    assert.equal(s.editPassword, '');
    assert.equal(s.editCardNumber, '');
    assert.equal(s.editCardCode, '');
    assert.equal(s.genValue, '');
    assert.equal(s.exportPassword, '');
    assert.equal(s.importRaw, '');
    assert.equal(s.unlockPassword, '');
    assert.equal(s.pinValue, '');
    assert.equal(s.confirmDeleteId, null);
    assert.equal(s.editFolderId, null);
    assert.equal(s.editFavorite, false);
  });

  it('propagates non-secret folderId from decryptVaultItems and omits unassigned values', async () => {
    const rawKey = new Uint8Array(64).fill(0x44);
    const userKey: UnwrappedUserKey = { version: 1, rawKey };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), rawKey);
    const ciphers: RawCipher[] = [
      {
        id: 'in-f1',
        type: 1,
        folderId: 'fld-1',
        name: await enc('Work GitHub'),
        login: { username: await enc('ada'), password: await enc('top-secret'), uris: [] },
      },
      {
        id: 'null-f',
        type: 1,
        folderId: null,
        name: await enc('Personal'),
        login: { username: await enc('ada'), uris: [] },
      },
      {
        id: 'blank-f',
        type: 1,
        folderId: '   ',
        name: await enc('Blank'),
        login: { username: await enc('ada'), uris: [] },
      },
      {
        id: 'bad-f',
        type: 1,
        folderId: 'fld-1',
        name: '2.not-valid|cipher',
      },
      {
        id: 'shared-f',
        type: 1,
        organizationId: 'org-1',
        folderId: 'fld-2',
        name: await enc('Shared'),
      },
    ];

    const summaries = await decryptVaultItems(ciphers, userKey, userKey.version);
    const byId = new Map(summaries.map((s) => [s.id, s]));
    assert.equal(byId.get('in-f1')?.folderId, 'fld-1');
    assert.equal('folderId' in byId.get('null-f')!, false);
    assert.equal('folderId' in byId.get('blank-f')!, false);
    assert.equal(byId.get('bad-f')?.folderId, 'fld-1');
    assert.equal(byId.get('shared-f')?.folderId, 'fld-2');
    assert.equal(JSON.stringify(summaries).includes('top-secret'), false);
  });

  it('filters folder sections strictly, computes folder counts, and falls back when a folder disappears', () => {
    const items: VaultItemSummary[] = [
      { id: '1', type: 1, name: 'Zeta Work', username: 'u', host: 'zeta.test', folderId: 'fld-work' },
      { id: '2', type: 1, name: 'Alpha Work', username: 'u', host: 'alpha.test', folderId: 'fld-work' },
      { id: '3', type: 2, name: 'Finance Note', username: '', host: '', folderId: 'fld-fin' },
      { id: '4', type: 1, name: 'Null Folder', username: 'u', host: 'null.test', folderId: null },
      { id: '5', type: 1, name: 'No Folder', username: 'u', host: 'none.test' },
      { id: '6', type: 1, name: 'Proto Item', username: 'u', host: 'p.test', folderId: '__proto__' },
    ];

    assert.deepEqual(
      filterDashboardItems(items, { section: 'folder:fld-work', query: '', sort: 'name' }).map((x) => x.id),
      ['2', '1'],
    );
    assert.deepEqual(
      filterDashboardItems(items, { section: 'folder:fld-work', query: 'zeta', sort: 'name' }).map((x) => x.id),
      ['1'],
    );
    assert.deepEqual(
      filterDashboardItems(items, { section: 'folder:fld-empty', query: '', sort: 'name' }),
      [],
    );
    assert.deepEqual(
      filterDashboardItems(items, { section: 'folder:', query: '', sort: 'name' }),
      [],
    );

    const counts = computeFolderCounts(items);
    assert.deepEqual(counts, { 'fld-work': 2, 'fld-fin': 1 });

    assert.equal(resolveDashboardSection('folder:fld-work', [{ id: 'fld-work' }]), 'folder:fld-work');
    assert.equal(resolveDashboardSection('folder:fld-work', [{ id: 'fld-fin' }]), 'all');
    assert.equal(resolveDashboardSection('folder:fld-work', []), 'all');
    assert.equal(resolveDashboardSection('login', []), 'login');

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    assert.ok(index.includes('const folderCounts = computeFolderCounts(st.items);'));
    assert.ok(index.includes('ui.section = resolveDashboardSection(ui.section, ui.folders);'));
    assert.ok(index.includes("if (ui.section.startsWith('folder:')) ui.section = 'start';"));
    assert.ok(index.includes("act === 'createFolder'"));
    assert.ok(index.includes("act === 'askDeleteFolder'"));
    assert.ok(index.includes("act === 'confirmDeleteFolder'"));
    assert.ok(index.includes("act === 'cancelDeleteFolder'"));
    assert.equal(
      index.match(/void refreshState\(true\);/g)?.length && index.match(/void refreshState\(true\);/g)!.length >= 4,
      true,
    );
  });

  it('wires detail favorite toggle, folder move, editor pre-selection, and folder rename with lock wipe', () => {
    const folders = [{ id: 'fld-work' }, { id: 'fld-fin' }];
    assert.equal(defaultFolderForSection('folder:fld-work', folders), 'fld-work');
    assert.equal(defaultFolderForSection('folder:fld-missing', folders), null);
    assert.equal(defaultFolderForSection('folder:', folders), null);
    assert.equal(defaultFolderForSection('all', folders), null);
    assert.equal(defaultFolderForSection('fav', folders), null);

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    const css = fs.readFileSync(path.join(process.cwd(), 'design/css/tab-dashboard.css'), 'utf8');

    // Detail drawer favorite toggle + folder move (personal items only, themed select)
    assert.ok(index.includes('data-act="toggleFavorite"'));
    assert.ok(index.includes("act === 'toggleFavorite' && secrets.detail && !secrets.detail.organisation"));
    assert.ok(index.includes('id="td-det-folder"'));
    assert.ok(index.includes("el.id === 'td-det-folder' && secrets.detail && !secrets.detail.organisation"));
    assert.ok(index.includes("type: 'vaultSetCipherMeta'"));
    assert.ok(index.includes('patch: { folderId, favorite }'));
    assert.ok(index.includes('#td-det-folder, #td-ed-folder'));
    assert.ok(css.includes('.td-fav-btn[aria-pressed="true"] .td-icon{fill:currentColor}'));
    assert.ok(css.includes('.td-form-grid>.td-opt{border-top:1px solid var(--line);padding-top:10px;padding-bottom:0}'));
    assert.ok(css.includes('.td-field-body:has(>.nk-sel){gap:5px}'));
    assert.ok(index.includes('aria-pressed="${isFav}"${ui.busy ? \' disabled\' : \'\'}>${ic(\'star\', 14)}Favorite</button>'));
    assert.ok(index.includes('class="td-btn solid" data-act="renameFolderSave"'));
    assert.ok(index.includes('class="td-btn quiet" data-act="renameFolderCancel"'));

    // New / edit drawer folder + favorite fields, pre-selection, and persistence
    assert.ok(index.includes('secrets.editFolderId = defaultFolderForSection(ui.section, ui.folders);'));
    assert.ok(index.includes('id="td-ed-folder"'));
    assert.ok(index.includes('id="td-ed-fav"'));
    assert.ok(index.includes('isNew || !secrets.detail?.organisation'));
    assert.ok(index.includes('const metaFields = { folderId: secrets.editFolderId, favorite: secrets.editFavorite };'));
    assert.ok(index.includes('await finalizeLoginSaveMeta('));

    // Settings inline folder rename + lock wipe + disappearing folder cleanup
    assert.ok(index.includes('data-act="renameFolderStart"'));
    assert.ok(index.includes('data-act="renameFolderSave"'));
    assert.ok(index.includes('data-act="renameFolderCancel"'));
    assert.ok(index.includes('id="td-rename-folder"'));
    assert.ok(index.includes("type: 'vaultRenameFolder'"));
    assert.ok(index.includes('const name = ui.renamingFolderName.trim();'));
    const wipeBlock = index.slice(index.indexOf('function wipeAllSecrets()'), index.indexOf('function applyTheme('));
    assert.ok(wipeBlock.includes('ui.renamingFolderId = null;'));
    assert.ok(wipeBlock.includes("ui.renamingFolderName = '';"));
    assert.ok(index.includes('if (ui.renamingFolderId && !ui.folders.some((f) => f.id === ui.renamingFolderId))'));
  });

  it('handles login post-save metadata updates, nothing_changed edits, and partial failures', async () => {
    // 1. saved + needsMeta -> applies metadata and reports updatedFavorite
    const calls: Array<{ itemId: string; patch: { folderId: string | null; favorite: boolean } }> = [];
    const savedMeta = await finalizeLoginSaveMeta(
      {
        isEdit: false,
        editItemId: null,
        prevFolderId: null,
        prevFavorite: false,
        nextFolderId: 'fld-work',
        nextFavorite: true,
        saveRes: { kind: 'saved', id: 'new-1', copy: 'ok' },
      },
      async (itemId, patch) => {
        calls.push({ itemId, patch });
        return { ok: true };
      },
    );
    assert.deepEqual(savedMeta, { saved: true, error: null, toast: 'Login saved', updatedFavorite: true });
    assert.deepEqual(calls, [{ itemId: 'new-1', patch: { folderId: 'fld-work', favorite: true } }]);

    // 2. saved + needsMeta partial failure -> preserves "Login saved, but ..." prefix
    const partialWithMsg = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-1',
        prevFolderId: null,
        prevFavorite: false,
        nextFolderId: 'fld-work',
        nextFavorite: false,
        saveRes: { kind: 'saved', id: 'id-1', copy: 'ok' },
      },
      async () => ({ ok: false, error: 'Folder not found.' }),
    );
    assert.deepEqual(partialWithMsg, {
      saved: true,
      error: null,
      toast: 'Login saved, but Folder not found.',
      updatedFavorite: null,
    });

    const partialDefault = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-1',
        prevFolderId: null,
        prevFavorite: false,
        nextFolderId: null,
        nextFavorite: true,
        saveRes: { kind: 'saved', id: 'id-1', copy: 'ok' },
      },
      async () => null,
    );
    assert.deepEqual(partialDefault, {
      saved: true,
      error: null,
      toast: 'Login saved, but could not update folder or favorite.',
      updatedFavorite: null,
    });

    // 3. Edit with only folder/favorite changed (save returns notSaved + nothing_changed) -> succeeds
    const metaOnlyCalls: Array<{ itemId: string; patch: { folderId: string | null; favorite: boolean } }> = [];
    const metaOnlyOk = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-2',
        prevFolderId: 'fld-old',
        prevFavorite: false,
        nextFolderId: 'fld-new',
        nextFavorite: true,
        saveRes: { kind: 'notSaved', reason: 'nothing_changed', error: 'Nothing was changed.' },
      },
      async (itemId, patch) => {
        metaOnlyCalls.push({ itemId, patch });
        return { ok: true };
      },
    );
    assert.deepEqual(metaOnlyOk, { saved: true, error: null, toast: 'Login saved', updatedFavorite: true });
    assert.deepEqual(metaOnlyCalls, [{ itemId: 'id-2', patch: { folderId: 'fld-new', favorite: true } }]);

    // 4. Metadata-only edit failure -> saved=false with error so drawer stays open
    const metaOnlyFail = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-2',
        prevFolderId: 'fld-old',
        prevFavorite: false,
        nextFolderId: 'fld-new',
        nextFavorite: false,
        saveRes: { kind: 'notSaved', reason: 'nothing_changed', error: 'Nothing was changed.' },
      },
      async () => ({ ok: false, error: 'Network error.' }),
    );
    assert.deepEqual(metaOnlyFail, {
      saved: false,
      error: 'Network error.',
      toast: null,
      updatedFavorite: null,
    });

    // 5. Untouched metadata -> does not call applyMeta
    let called = false;
    const untouched = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-3',
        prevFolderId: 'fld-a',
        prevFavorite: true,
        nextFolderId: 'fld-a',
        nextFavorite: true,
        saveRes: { kind: 'saved', id: 'id-3', copy: 'ok' },
      },
      async () => {
        called = true;
        return { ok: true };
      },
    );
    assert.equal(called, false);
    assert.deepEqual(untouched, { saved: true, error: null, toast: 'Login saved', updatedFavorite: null });

    const untouchedNothingChanged = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-3',
        prevFolderId: 'fld-a',
        prevFavorite: true,
        nextFolderId: 'fld-a',
        nextFavorite: true,
        saveRes: { kind: 'notSaved', reason: 'nothing_changed', error: 'Nothing was changed.' },
      },
      async () => {
        called = true;
        return { ok: true };
      },
    );
    assert.equal(called, false);
    assert.deepEqual(untouchedNothingChanged, {
      saved: false,
      error: 'Could not save login.',
      toast: null,
      updatedFavorite: null,
    });
  });

  it('filters trashed items, formats deleted dates, wipes on lock, and wires 2-step permanent delete', () => {
    const trashed = [
      {
        id: 't-1',
        type: 1,
        name: 'Old GitHub',
        username: 'ada@example.test',
        host: 'github.com',
        deletedDate: '2026-12-20T09:00:00.000Z',
      },
      {
        id: 't-2',
        type: 1,
        name: 'Team Console',
        username: 'ops@acme.test',
        host: 'console.acme.test',
        deletedDate: '2026-12-10T09:00:00.000Z',
        shared: true,
        organisation: 'Acme',
      },
    ];

    assert.deepEqual(filterTrashedItems(trashed, '').map((i) => i.id), ['t-1', 't-2']);
    assert.deepEqual(filterTrashedItems(trashed, 'github').map((i) => i.id), ['t-1']);
    assert.deepEqual(filterTrashedItems(trashed, 'ops@acme').map((i) => i.id), ['t-2']);
    assert.deepEqual(filterTrashedItems(trashed, 'acme').map((i) => i.id), ['t-2']);
    assert.deepEqual(filterTrashedItems(trashed, 'missing'), []);

    assert.notEqual(formatDeletedDate('2026-12-20T09:00:00.000Z'), 'Unknown date');
    assert.equal(formatDeletedDate('not-a-date'), 'Unknown date');

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    // Auxiliary load + sidebar nav badge
    assert.ok(index.includes("rpc<BgVaultOpsResponse>({ type: 'vaultListTrash' })"));
    assert.ok(index.includes("navBtn('trash', 'trash', 'Trash', ui.trashedItems.length)"));
    assert.ok(index.includes("if (ui.confirmPurgeId && !ui.trashedItems.some((it) => it.id === ui.confirmPurgeId))"));

    // Lock wipe resets trashedItems, confirmPurgeId, and trash section
    const wipeBlock = index.slice(index.indexOf('function wipeAllSecrets()'), index.indexOf('function applyTheme('));
    assert.ok(wipeBlock.includes('ui.trashedItems = [];'));
    assert.ok(wipeBlock.includes('ui.confirmPurgeId = null;'));
    assert.ok(wipeBlock.includes("ui.section === 'trash'"));

    // Notice + search + Restore + 2-step Permanent Delete strictly requiring confirmed: true
    const css = fs.readFileSync(path.join(process.cwd(), 'design/css/tab-dashboard.css'), 'utf8');
    assert.ok(css.includes('@media (max-width:639.98px)'));
    assert.ok(css.includes('.td-opt:has(.td-list-acts)'));
    assert.ok(css.includes('.td-btn.danger-solid:hover{background:color-mix(in oklch,var(--bad) 86%,var(--bg))}'));

    assert.ok(index.includes('Items in Trash are removed by Vaultwarden after 30 days. Permanent deletion cannot be undone.'));
    assert.ok(index.includes("ui.section === 'trash' ? 'Search trash...' : 'Search vault...'"));
    assert.ok(index.includes("ui.section === 'trash' ? 'Search trash...' : 'Search vault'"));
    assert.ok(index.includes('`${items.length} of ${ui.trashedItems.length} deleted item'));
    assert.ok(index.includes("ui.section === 'trash' ? renderTrashView() : renderItemWorkspace(ui.state)"));
    assert.ok(index.includes('<div class="td-notice bad" role="alert">${ic(\'alert-triangle\', 16)}<div>${esc(ui.error)}</div></div>'));

    // Per-item accessible labels + focus restore on askPurge / cancelPurge / Escape
    assert.ok(index.includes('aria-label="Restore ${esc(it.name)}"'));
    assert.ok(index.includes('aria-label="Delete ${esc(it.name)} permanently"'));
    assert.ok(index.includes('aria-label="Confirm permanent delete of ${esc(it.name)}"'));
    assert.ok(index.includes('aria-label="Cancel deleting ${esc(it.name)}"'));
    assert.ok(index.includes("rootEl.querySelector<HTMLButtonElement>('[data-act=\"cancelPurge\"]')?.focus();"));
    assert.ok(index.includes('focusPurgeTrigger(restoreId)'));

    // Safety guards: busy check, confirmPurgeId reset in finally, hide purge on locked shared placeholders
    const restoreBlock = index.slice(index.indexOf('async function restoreTrashItem('), index.indexOf('async function purgeTrashItem('));
    const purgeBlock = index.slice(index.indexOf('async function purgeTrashItem('), index.indexOf('function focusPurgeTrigger('));
    assert.ok(restoreBlock.includes('if (ui.busy) return;'));
    assert.ok(restoreBlock.includes('} finally {\n    ui.busy = false;\n    render();\n  }'));
    assert.equal(restoreBlock.includes("Could not restore item.';\n      render();"), false);
    assert.ok(purgeBlock.includes('if (ui.busy) return;'));
    assert.ok(purgeBlock.includes('if (!target || target.locked)'));
    assert.ok(purgeBlock.includes('} finally {\n    ui.confirmPurgeId = null;\n    ui.busy = false;\n    render();\n  }'));
    assert.equal(purgeBlock.includes("Could not permanently delete item.';\n      render();"), false);
    assert.ok(index.includes('const canPurge = !it.locked;'));
    assert.ok(index.includes("type: 'vaultRestoreCipher', itemId"));
    assert.ok(index.includes("act === 'askPurge' && x"));
    assert.ok(index.includes("act === 'cancelPurge'"));
    assert.ok(index.includes("act === 'confirmPurge' && x && ui.confirmPurgeId === x"));
    assert.ok(index.includes('if (ui.confirmPurgeId !== itemId) return;'));
    assert.ok(index.includes("type: 'vaultPermanentDeleteCipher'"));
    assert.ok(index.includes('confirmed: true'));
  });

  it('wires dashboard login/item/export reprompt password handling and wipes it cleanly', () => {
    const s = createEmptyTransientSecrets();
    s.editMasterPassword = 'secret-edit-mp';
    s.exportMasterPassword = 'secret-export-mp';
    wipeDashboardState(s);
    assert.equal(s.editMasterPassword, '');
    assert.equal(s.exportMasterPassword, '');

    const index = fs.readFileSync('src/tab/index.ts', 'utf8');
    assert.ok(index.includes('id="td-ed-mp"'));
    assert.ok(index.includes('id="td-exp-mp"'));
    assert.ok(index.includes("else if (el.id === 'td-ed-mp') secrets.editMasterPassword = el.value;"));
    assert.ok(index.includes("else if (el.id === 'td-exp-mp') secrets.exportMasterPassword = el.value;"));
    assert.ok(index.includes('...(mp ? { masterPassword: mp } : {})'));
    assert.ok(index.includes("if (res?.code === 'reprompt_required')"));
    assert.ok(index.includes("if (res && !res.ok && res.reason === 'reprompt_required')"));
    assert.ok(index.includes('ui.editRepromptNeeded = false;'));
    assert.ok(index.includes('ui.exportRepromptOpen = false;'));

    const toolsView = fs.readFileSync('src/popup/tools-view.ts', 'utf8');
    assert.ok(toolsView.includes("mi.id = 'tools-export-mp';"));
    assert.ok(toolsView.includes("state.exportMasterPassword = '';"));
    assert.ok(toolsView.includes('state.exportRepromptOpen = false;'));

    const popupIndex = fs.readFileSync('src/popup/index.ts', 'utf8');
    assert.ok(popupIndex.includes("toolsState.exportMasterPassword = '';"));
    assert.ok(popupIndex.includes("if (res.reason === 'reprompt_required')"));
    assert.ok(popupIndex.includes('toolsState.exportRepromptOpen = true;'));
  });

  it('maps reprompt save errors to clear dashboard messages', async () => {
    const noopMeta = async () => ({ ok: true as const });
    const req = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-1',
        prevFolderId: null,
        prevFavorite: false,
        nextFolderId: null,
        nextFavorite: false,
        saveRes: { kind: 'notSaved', reason: 'reprompt_required', error: 'Enter your master password.' },
      },
      noopMeta,
    );
    assert.deepEqual(req, {
      saved: false,
      error: 'Enter your master password to save this login.',
      toast: null,
      updatedFavorite: null,
    });

    const wrong = await finalizeLoginSaveMeta(
      {
        isEdit: true,
        editItemId: 'id-1',
        prevFolderId: null,
        prevFavorite: false,
        nextFolderId: null,
        nextFavorite: false,
        saveRes: { kind: 'notSaved', reason: 'wrong_password', error: 'Wrong password.' },
      },
      noopMeta,
    );
    assert.equal(wrong.error, 'That master password didn’t match.');
  });

  it('gates reprompt items in dashboard drawer and wipes repromptError on lock/reset', () => {
    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    assert.ok(index.includes('const gated = Boolean(d && d.reprompt && !secrets.repromptGranted);'));
    assert.ok(index.includes('Master password required to view or copy this item.'));
    assert.ok(index.includes("if (form.id === 'td-rep-form')"));
    assert.ok(index.includes("rpc<BgItemDetailResponse>({ type: 'getItemDetail', itemId })"));
    assert.ok(index.includes("if (res.reason === 'reprompt_required')"));

    const copyMatch = index.match(/async function copyItemTarget[\s\S]*?\n\}/);
    assert.ok(copyMatch, 'copyItemTarget function not found');
    const copyBlock = copyMatch[0];
    const routeIdx = copyBlock.indexOf('if (ui.selectedId !== itemId) {\n        void loadDetail(itemId);\n        return;\n      }');
    const mutateIdx = copyBlock.indexOf('secrets.repromptGranted = false;');
    assert.ok(routeIdx !== -1, 'copyItemTarget must route reprompt_required to loadDetail(itemId) when ui.selectedId !== itemId');
    assert.ok(mutateIdx !== -1 && routeIdx < mutateIdx, 'copyItemTarget must route before mutating reprompt state');

    const closeFnMatch = index.match(/function closeDrawer\(\): void \{[\s\S]*?\n\}/);
    assert.ok(closeFnMatch, 'closeDrawer helper not found');
    const closeBlock = closeFnMatch[0];
    assert.ok(closeBlock.includes('secrets.repromptOpen = false;'), 'closeDrawer must reset repromptOpen');
    assert.ok(closeBlock.includes('secrets.repromptGranted = false;'), 'closeDrawer must reset repromptGranted');
    assert.ok(closeBlock.includes("secrets.repromptError = '';"), 'closeDrawer must reset repromptError');
    assert.ok(closeBlock.includes("secrets.editPassword = '';"), 'closeDrawer must wipe editPassword');
    assert.ok(closeBlock.includes("secrets.editTotp = '';"), 'closeDrawer must wipe editTotp');
    assert.ok(closeBlock.includes("secrets.editCardNumber = '';"), 'closeDrawer must wipe editCardNumber');
    assert.ok(closeBlock.includes("secrets.editCardCode = '';"), 'closeDrawer must wipe editCardCode');
    assert.ok(index.includes("else if (act === 'closeDrawer') {\n    closeDrawer();"), 'click closeDrawer must use shared helper');
    assert.ok(index.includes("else if (ev.key === 'Escape' && ui.selectedId) {\n    closeDrawer();"), 'Escape closeDrawer must use shared helper');

    const secrets = createEmptyTransientSecrets();
    secrets.repromptOpen = true;
    secrets.repromptGranted = true;
    secrets.repromptError = 'Wrong password';
    wipeDashboardState(secrets);
    assert.equal(secrets.repromptOpen, false);
    assert.equal(secrets.repromptGranted, false);
    assert.equal(secrets.repromptError, '');
  });

  it('prevents passkey banner overflow and keeps vertical spacing on narrow viewports', () => {
    const css = fs.readFileSync('design/css/tab-dashboard.css', 'utf8');
    assert.match(css, /\.td-panel\{[^}]*min-width:0/);
    assert.match(css, /\.td-panel p\.td-sub\{[^}]*overflow-wrap:anywhere/);
    assert.match(css, /\.td-opt-tx b\{[^}]*overflow-wrap:anywhere/);
    assert.match(css, /\.td-opt-tx small\{[^}]*overflow-wrap:anywhere/);
    assert.match(css, /\.td-pk-banner-wrap\{margin-bottom:20px\}/);

    const tabSrc = fs.readFileSync('src/tab/index.ts', 'utf8');
    assert.ok(tabSrc.includes('class="td-container td-pk-banner-wrap"'));
  });
});

describe('full-tab dashboard focus preservation, windowing, and UX polish', () => {
  const baseState = (overrides: Partial<PopupStateSnapshot> = {}): PopupStateSnapshot => ({
    screen: 'unlocked',
    serverUrl: 'https://vault.example.test',
    serverHost: 'vault.example.test',
    email: 'ada@example.test',
    stayDuration: '1h',
    lockAt: null,
    lockReason: null,
    syncedAt: 1000,
    offline: false,
    syncing: false,
    theme: 'light',
    items: SAMPLE_ITEMS,
    ...overrides,
  });

  it('defers non-security refreshes during editing and forces immediate wipe on lock, account change, delete, or reprompt escalation', () => {
    assert.equal(isEditableElement({ tagName: 'INPUT' }), true);
    assert.equal(isEditableElement({ tagName: 'textarea' }), true);
    assert.equal(isEditableElement({ tagName: 'SELECT' }), true);
    assert.equal(isEditableElement({ tagName: 'DIV', isContentEditable: true }), true);
    assert.equal(isEditableElement({ tagName: 'BUTTON' }), false);
    assert.equal(isEditableElement(null), false);

    // Benign unlocked update while editing -> do not force or wipe
    const benign = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
      baseState(),
      false,
    );
    assert.deepEqual(benign, {
      force: false,
      wipe: false,
      accountChanged: false,
      itemRemoved: false,
      itemGainedReprompt: false,
    });

    // Lock / sign-out / setup -> immediate wipe + force
    for (const screen of ['locked', 'setup', 'syncing'] as const) {
      const d = evaluateRefreshGuard(
        { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
        baseState({ screen, items: [] }),
        false,
      );
      assert.equal(d.force, true, `must force on ${screen}`);
      assert.equal(d.wipe, true, `must wipe on ${screen}`);
    }

    // Account or server switch while unlocked -> immediate wipe + force
    const acct = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
      baseState({ email: 'other@example.test' }),
      false,
    );
    assert.equal(acct.accountChanged, true);
    assert.equal(acct.force, true);
    assert.equal(acct.wipe, true);

    const srv = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
      baseState({ serverUrl: 'https://other.example.test' }),
      false,
    );
    assert.equal(srv.accountChanged, true);
    assert.equal(srv.wipe, true);

    // Currently open item deleted -> immediate wipe + force
    const removed = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
      baseState({ items: SAMPLE_ITEMS.filter((x) => x.id !== '1') }),
      false,
    );
    assert.equal(removed.itemRemoved, true);
    assert.equal(removed.force, true);
    assert.equal(removed.wipe, true);

    // New item draft (__new__) is NOT treated as a deleted item when unlocked
    const draft = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '__new__', detailReprompt: false },
      baseState({ items: [] }),
      false,
    );
    assert.equal(draft.itemRemoved, false);
    assert.equal(draft.force, false);

    // Currently open item gains reprompt === 1 -> immediate wipe + force
    const escalated = evaluateRefreshGuard(
      { screen: 'unlocked', email: 'ada@example.test', serverUrl: 'https://vault.example.test', selectedId: '1', detailReprompt: false },
      baseState(),
      true,
    );
    assert.equal(escalated.itemGainedReprompt, true);
    assert.equal(escalated.force, true);
    assert.equal(escalated.wipe, true);

    // Wiring in src/tab/index.ts
    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    assert.ok(index.includes('fromStateChanged: true'));
    assert.ok(index.includes("rootEl.addEventListener('focusout'"));
    assert.ok(index.includes('if (ui.pendingRefresh) flushPendingRefresh();'));
    assert.ok(index.includes('evaluateRefreshGuard('));
    assert.ok(index.includes('ui.pendingRefresh = true;'));
  });

  it('windows large list and grid vaults above threshold with accurate spacers and overscan', () => {
    const small = computeWindowSlice({ total: VIRTUAL_THRESHOLD, viewMode: 'list', scrollTop: 0, viewportHeight: 600 });
    assert.equal(small.windowed, false);
    assert.equal(small.startIndex, 0);
    assert.equal(small.endIndex, VIRTUAL_THRESHOLD);
    assert.equal(small.topHeight, 0);
    assert.equal(small.bottomHeight, 0);

    const assertSliceInvariants = (
      slice: ReturnType<typeof computeWindowSlice>,
      total: number,
      rowHeight: number,
      label: string,
    ) => {
      assert.ok(slice.startIndex >= 0, `${label}: startIndex >= 0`);
      assert.ok(slice.startIndex < slice.endIndex, `${label}: startIndex < endIndex`);
      assert.ok(slice.endIndex <= total, `${label}: endIndex <= total`);
      assert.ok(slice.topHeight >= 0, `${label}: topHeight >= 0`);
      assert.ok(slice.bottomHeight >= 0, `${label}: bottomHeight >= 0`);
      assert.ok(
        slice.topHeight + slice.bottomHeight <= Math.ceil(total / slice.columns) * rowHeight,
        `${label}: topHeight + bottomHeight <= total vault height`,
      );
    };

    const listTop = computeWindowSlice({ total: 1200, viewMode: 'list', scrollTop: 0, viewportHeight: 600 });
    assert.equal(listTop.windowed, true);
    assert.equal(listTop.startIndex, 0);
    assert.ok(listTop.endIndex < 40, 'renders only visible slice + overscan');
    assert.equal(listTop.topHeight, 0);
    assert.ok(listTop.bottomHeight > 0);
    assertSliceInvariants(listTop, 1200, LIST_ROW_HEIGHT, 'listTop');

    const listMid = computeWindowSlice({ total: 1200, viewMode: 'list', scrollTop: 26500, viewportHeight: 600 });
    assert.equal(listMid.windowed, true);
    assert.ok(listMid.startIndex > 400);
    assert.ok(listMid.endIndex < 550);
    assert.ok(listMid.topHeight > 0);
    assert.ok(listMid.bottomHeight > 0);
    assertSliceInvariants(listMid, 1200, LIST_ROW_HEIGHT, 'listMid');

    const listEnd = computeWindowSlice({ total: 1200, viewMode: 'list', scrollTop: 999999, viewportHeight: 600 });
    assert.equal(listEnd.windowed, true);
    assert.equal(listEnd.endIndex, 1200);
    assert.equal(listEnd.bottomHeight, 0);
    assertSliceInvariants(listEnd, 1200, LIST_ROW_HEIGHT, 'listEnd');

    const cols = computeGridColumns(1050);
    assert.ok(cols >= 3);
    const gridTop = computeWindowSlice({
      total: 1000,
      viewMode: 'grid',
      scrollTop: 0,
      viewportHeight: 800,
      containerWidth: 1050,
    });
    assertSliceInvariants(gridTop, 1000, GRID_CARD_HEIGHT, 'gridTop');

    const grid = computeWindowSlice({
      total: 1000,
      viewMode: 'grid',
      scrollTop: 3720,
      viewportHeight: 800,
      containerWidth: 1050,
    });
    assert.equal(grid.windowed, true);
    assert.equal(grid.columns, cols);
    assert.equal(grid.startIndex % cols, 0);
    assert.ok(grid.endIndex - grid.startIndex < 80);
    assert.ok(grid.topHeight > 0);
    assert.ok(grid.bottomHeight > 0);
    assertSliceInvariants(grid, 1000, GRID_CARD_HEIGHT, 'gridMid');

    const gridEnd = computeWindowSlice({
      total: 1000,
      viewMode: 'grid',
      scrollTop: 999999,
      viewportHeight: 800,
      containerWidth: 1050,
    });
    assert.equal(gridEnd.endIndex, 1000);
    assert.equal(gridEnd.bottomHeight, 0);
    assertSliceInvariants(gridEnd, 1000, GRID_CARD_HEIGHT, 'gridEnd');

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    assert.ok(index.includes('data-virtual="list"'));
    assert.ok(index.includes('data-virtual="grid"'));
    assert.ok(index.includes('data-spacer="top"'));
    assert.ok(index.includes('data-spacer="bottom"'));
    assert.ok(index.includes("bodyEl.addEventListener(\n    'scroll'"));
  });

  it('auto-switches global search from non-item views while keeping trash search and clear button', () => {
    for (const s of ['settings', 'security', 'generator', 'passkeys', 'import'] as const) {
      assert.equal(shouldSearchAutoSwitch(s), true, `search should switch from ${s}`);
    }
    for (const s of ['start', 'all', 'login', 'card', 'identity', 'note', 'fav', 'trash', 'folder:abc'] as const) {
      assert.equal(shouldSearchAutoSwitch(s), false, `search should stay in ${s}`);
    }

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    assert.ok(index.includes('id="td-q-clear" data-act="clearSearch"'));
    assert.ok(index.includes('shouldSearchAutoSwitch(ui.section)'));
    assert.ok(index.includes("nextQ.setSelectionRange(selStart, selEnd)"));
    assert.ok(index.includes("ev.key === 'Escape' && (ev.target as HTMLElement | null)?.id === 'td-q' && ui.query"));
  });

  it('wires 2-step folder delete confirm, drawer password reveal/generate, card favorite & 2FA with reprompt routing', () => {
    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');

    // 2-step folder delete confirm
    assert.ok(index.includes('<span class="td-gen-acts" role="alert">'));
    assert.ok(index.includes('data-act="confirmDeleteFolder"'));
    assert.ok(index.includes('data-act="cancelDeleteFolder"'));
    assert.ok(index.includes("rootEl.querySelector<HTMLButtonElement>('[data-act=\"cancelDeleteFolder\"]')?.focus();"));
    assert.ok(index.includes('focusFolderDeleteTrigger(restoreId)'));
    const wipeBlock = index.slice(index.indexOf('function wipeAllSecrets()'), index.indexOf('function isDashboardEditingFocused('));
    assert.ok(wipeBlock.includes('ui.confirmDeleteFolderId = null;'));
    assert.ok(wipeBlock.includes('ui.sidebarFolderOpen = false;'));
    assert.ok(wipeBlock.includes('ui.securityFilter = \'all\';'));

    // Drawer password reveal + inline generate
    assert.ok(index.includes('data-act="toggleEditPw"'));
    assert.ok(index.includes('aria-pressed="${ui.editPwVisible}"'));
    assert.ok(index.includes('data-act="genEditPw"'));
    assert.ok(index.includes('options: buildGeneratorOptions()'));

    // Card & list favorite star + Copy 2FA + reprompt routing
    assert.ok(index.includes('data-act="cardToggleFav"'));
    assert.ok(index.includes('data-act="copyTotp"'));
    const metaMatch = index.match(/async function updateItemMeta[\s\S]*?\n\}/);
    assert.ok(metaMatch, 'updateItemMeta function not found');
    assert.ok(metaMatch[0].includes("if (res?.code === 'reprompt_required')"));
    assert.ok(metaMatch[0].includes('void loadDetail(itemId);'));
  });

  it('auto-generates passwords, filters security findings, and adds sidebar quick folder creation', () => {
    const findings = [
      { id: '1', weakReasons: ['too_short' as const], reused: false, old: false, noTotp: true },
      { id: '2', weakReasons: [], reused: true, old: true, noTotp: false },
      { id: '3', weakReasons: ['too_short' as const], reused: true, old: false, noTotp: true },
    ];
    assert.deepEqual(computeHealthFilterCounts(findings), {
      all: 3,
      weak: 2,
      reused: 2,
      old: 1,
      noTotp: 2,
    });
    assert.deepEqual(filterHealthFindings(findings, 'all').map((f) => f.id), ['1', '2', '3']);
    assert.deepEqual(filterHealthFindings(findings, 'weak').map((f) => f.id), ['1', '3']);
    assert.deepEqual(filterHealthFindings(findings, 'reused').map((f) => f.id), ['2', '3']);
    assert.deepEqual(filterHealthFindings(findings, 'old').map((f) => f.id), ['2']);
    assert.deepEqual(filterHealthFindings(findings, 'noTotp').map((f) => f.id), ['1', '3']);

    const index = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    // Generator auto-generate on enter, mode switch, slider, and toggles
    assert.ok(index.includes("if (nextSection === 'generator' && !secrets.genValue) {\n      void generateValue();\n    }"));
    assert.ok(index.includes("el.id === 'td-gen-caps'"));
    assert.ok(index.includes('ui.genSeq'));

    // Security filter tabs + Start Page links
    assert.ok(index.includes('data-act="secFilter"'));
    assert.ok(index.includes('data-sec-filter="weak"'));
    assert.ok(index.includes('data-sec-filter="reused"'));

    // Sidebar + folder creation
    assert.ok(index.includes('data-act="sidebarFolderOpen"'));
    assert.ok(index.includes('id="td-sidebar-folder-inp"'));
    assert.ok(index.includes('data-act="sidebarFolderSave"'));
    assert.ok(index.includes('data-act="sidebarFolderCancel"'));
  });
});
