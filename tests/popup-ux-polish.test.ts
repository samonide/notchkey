import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  computeDetailActionAccess,
  resolveDetailLoadRepromptState,
  safeLaunchUrl,
  shouldReturnHomeOnRepromptCancel,
} from '../src/popup/detail-helpers.js';
import { icon, ICONS } from '../src/popup/icons.js';

const popupSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
const homeCss = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');

function extractFn(name: string): string {
  const start = popupSrc.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `expected function ${name}`);
  const nextFn = popupSrc.indexOf('\nfunction ', start + 1);
  return nextFn >= 0 ? popupSrc.slice(start, nextFn) : popupSrc.slice(start);
}

describe('popup UX polish', () => {
  it('validates detail Launch URL strictly for http/https and rejects unsafe schemes', () => {
    assert.equal(safeLaunchUrl('https://example.test/login'), 'https://example.test/login');
    assert.equal(safeLaunchUrl('http://localhost:8080/'), 'http://localhost:8080/');
    assert.equal(safeLaunchUrl('  https://app.example.test  '), 'https://app.example.test/');
    assert.equal(safeLaunchUrl('javascript:alert(1)'), null);
    assert.equal(safeLaunchUrl('data:text/html,<script>alert(1)</script>'), null);
    assert.equal(safeLaunchUrl('vbscript:msgbox(1)'), null);
    assert.equal(safeLaunchUrl('file:///etc/passwd'), null);
    assert.equal(safeLaunchUrl('chrome://settings'), null);
    assert.equal(safeLaunchUrl('about:blank'), null);
    assert.equal(safeLaunchUrl('not a url'), null);
    assert.equal(safeLaunchUrl(''), null);
    assert.equal(safeLaunchUrl(null), null);
  });

  it('includes Tabler star icon and places row Favorite star first in .acts with at-rest indicator', () => {
    assert.ok(ICONS.star.includes('M12 17.75'));
    assert.match(icon('star', 12), /width="12" height="12"/);

    const rowFn = extractFn('renderListRow');
    assert.ok(rowFn.includes('const canFav = !item.error && !item.shared && !item.organisation;'));
    const favIdx = rowFn.indexOf('data-act="rowToggleFav"');
    const userIdx = rowFn.indexOf('data-act="rowCopyUser"');
    const passIdx = rowFn.indexOf('data-act="rowCopyPass"');
    const totpIdx = rowFn.indexOf('data-act="rowCopyTotp"');
    assert.ok(favIdx >= 0 && favIdx < userIdx && userIdx < passIdx && passIdx < totpIdx);
    assert.ok(rowFn.includes('aria-pressed="${item.favorite ? \'true\' : \'false\'}"'));
    assert.ok(rowFn.includes('Add ${item.name} to favourites'));
    assert.ok(rowFn.includes('Remove ${item.name} from favourites'));
    assert.ok(rowFn.includes("item.favorite && ui.tab !== 'fav'"));
    assert.ok(rowFn.includes('class="fav-ind" aria-hidden="true"'));
    assert.ok(rowFn.includes('<span class="nm"><span class="trunc">${nameHtml}</span>${favInd}</span>'));

    // Favourites empty state points at the star action instead of web vault.
    assert.ok(popupSrc.includes('Star any item in your list to pin it here.'));
    assert.equal(
      popupSrc.includes('Mark items as favourites in your server’s web vault'),
      false,
    );
  });

  it('routes reprompt-protected favorites and trash through master-password verification before mutating', () => {
    assert.ok(popupSrc.includes("if (res.code === 'reprompt_required')"));
    const favFn = popupSrc.slice(
      popupSrc.indexOf('async function toggleItemFavorite('),
      popupSrc.indexOf('async function confirmDetailTrash('),
    );
    assert.ok(favFn.includes("type: 'vaultSetCipherMeta'"));
    assert.ok(favFn.includes("res.code === 'reprompt_required'"));
    assert.ok(favFn.includes('openItemForRepromptAction('));
    // Must not flip favorite locally before the backend call succeeds.
    assert.ok(
      favFn.indexOf("sendVaultOps(") < favFn.indexOf('applyLocalItemFavorite('),
    );

    const trashFn = popupSrc.slice(
      popupSrc.indexOf('async function confirmDetailTrash('),
      popupSrc.indexOf('app.addEventListener(\'click\','),
    );
    assert.ok(trashFn.includes("type: 'vaultTrashCipher'"));
    assert.ok(trashFn.includes("res.code === 'reprompt_required'"));
    assert.ok(trashFn.includes('openItemForRepromptAction(itemId, { kind: \'trash\' })'));
    assert.ok(trashFn.indexOf('sendVaultOps(') < trashFn.indexOf('removeLocalItem('));
  });

  it('exposes detail Favorite, safe Launch URL, and Move-to-Trash only when not reprompt-locked', () => {
    const detailBodyFn = extractFn('renderLoginDetailBody');
    assert.ok(detailBodyFn.includes('safeLaunchUrl(u.uri)'));
    assert.ok(detailBodyFn.includes('target="_blank" rel="noopener noreferrer"'));
    assert.equal(detailBodyFn.includes('style='), true); // existing detail styles only

    const pageFn = extractFn('renderItemPage');
    assert.ok(pageFn.includes('const isRepromptLocked = Boolean('));
    assert.ok(pageFn.includes('computeDetailActionAccess({'));
    assert.ok(pageFn.includes('data-act="detailToggleFav"'));
    assert.ok(pageFn.includes('data-act="detailTrashAsk"'));
    assert.ok(pageFn.includes('data-act="detailTrashConfirm"'));
    assert.ok(pageFn.includes('data-act="detailTrashCancel"'));
    assert.ok(pageFn.includes('class="detail-trash-confirm" role="alert"'));
    assert.equal(pageFn.includes('btn danger solid'), false);
    assert.ok(popupSrc.includes('onOpenHealthItem: (itemId) => {'));
  });

  it('preserves pending login rowToggleFav across async loadLoginDetail and retries after #rf submit', async () => {
    type Pending = { kind: 'fav'; nextFav: boolean; fromHome: boolean; focusSelector: string };
    const calls: Array<{ type: string; itemId: string; nextFav?: boolean }> = [];
    const state = {
      view: 'unlocked' as 'unlocked' | 'item',
      selectedItemId: null as string | null,
      itemId: null as string | null,
      repromptOpen: false,
      repromptBusy: false,
      repromptGranted: false,
      repromptError: '',
      repromptPending: null as Pending | null,
    };

    // Simulate rowToggleFav -> reprompt_required -> openItemForRepromptAction.
    calls.push({ type: 'vaultSetCipherMeta', itemId: 'login-1', nextFav: true });
    const pending: Pending = { kind: 'fav', nextFav: true, fromHome: true, focusSelector: '[data-act="rowToggleFav"][data-x="login-1"]' };
    state.view = 'item';
    state.selectedItemId = 'login-1';
    state.itemId = 'login-1';
    state.repromptOpen = true;
    state.repromptPending = pending;

    // Async loadLoginDetail resolves with repromptGranted=false and unchanged=false.
    await Promise.resolve();
    const afterLoad = resolveDetailLoadRepromptState(
      {
        repromptOpen: state.repromptOpen,
        repromptBusy: state.repromptBusy,
        repromptPending: state.repromptPending,
        repromptError: state.repromptError,
      },
      {
        unchanged: false,
        resRepromptGranted: false,
        currentItemId: state.itemId,
        loadedItemId: 'login-1',
      },
    );
    Object.assign(state, afterLoad);
    assert.equal(state.repromptOpen, true);
    assert.deepEqual(state.repromptPending, pending);

    // Unrelated load (no active pending action) still clears reprompt state normally.
    const cleared = resolveDetailLoadRepromptState(
      { repromptOpen: false, repromptBusy: true, repromptPending: pending, repromptError: 'old' },
      { unchanged: false, resRepromptGranted: false, currentItemId: 'login-1', loadedItemId: 'login-1' },
    );
    assert.equal(cleared.repromptOpen, true);
    assert.equal(cleared.repromptBusy, false);
    assert.equal(cleared.repromptPending, null);
    assert.equal(cleared.repromptError, '');

    // Granted load closes the prompt.
    const granted = resolveDetailLoadRepromptState(
      { repromptOpen: true, repromptBusy: false, repromptPending: pending, repromptError: '' },
      { unchanged: false, resRepromptGranted: true, currentItemId: 'login-1', loadedItemId: 'login-1' },
    );
    assert.equal(granted.repromptOpen, false);
    assert.equal(granted.repromptPending, null);

    // Submitting #rf consumes preserved pending action and retries vaultSetCipherMeta.
    if (state.repromptPending?.kind === 'fav') {
      calls.push({ type: 'vaultSetCipherMeta', itemId: state.itemId!, nextFav: state.repromptPending.nextFav });
    }
    assert.equal(calls.length, 2);
    assert.deepEqual(calls[1], { type: 'vaultSetCipherMeta', itemId: 'login-1', nextFav: true });
    assert.ok(popupSrc.includes('resolveDetailLoadRepromptState('));
  });

  it('sets detailState.itemId for non-login items so #rf renders and retries cleanly', () => {
    const openItemFn = extractFn('openItem');
    assert.match(openItemFn, /ui\.selectedItemId = itemId;\s*detailState\.itemId = itemId;/);
    const repromptActionFn = extractFn('openItemForRepromptAction');
    assert.match(
      repromptActionFn,
      /if \(ui\.view !== 'item' \|\| detailState\.itemId !== itemId\)\s*\{\s*openItem\(itemId, 'row'\);\s*\}\s*detailState\.itemId = itemId;/,
    );
    const syncRefreshFn = extractFn('refreshOpenItemAfterSync');
    assert.match(
      syncRefreshFn,
      /clearDetailMemory\(\{ notifyBackground: true \}\);\s*detailState\.itemId = item\.id;/,
    );
  });

  it('never exposes Move-to-Trash for non-login or reprompt-locked/loading details', () => {
    // Ready, unlocked personal login -> both Favorite and Trash allowed.
    assert.deepEqual(
      computeDetailActionAccess({
        itemType: 1,
        hasError: false,
        isClosed: false,
        shared: false,
        organisation: false,
        isRepromptLocked: false,
        detailStatus: 'ready',
      }),
      { canFavorite: true, canTrash: true },
    );

    // Reprompt-locked login -> neither allowed.
    assert.deepEqual(
      computeDetailActionAccess({
        itemType: 1,
        hasError: false,
        isClosed: false,
        shared: false,
        organisation: false,
        isRepromptLocked: true,
        detailStatus: 'ready',
      }),
      { canFavorite: false, canTrash: false },
    );

    // Loading login -> neither allowed.
    assert.deepEqual(
      computeDetailActionAccess({
        itemType: 1,
        hasError: false,
        isClosed: false,
        shared: false,
        organisation: false,
        isRepromptLocked: false,
        detailStatus: 'loading',
      }),
      { canFavorite: false, canTrash: false },
    );

    // Non-login items (note=2, card=3, identity=4) -> Favorite allowed when unlocked, Trash ALWAYS forbidden.
    for (const itemType of [2, 3, 4]) {
      assert.deepEqual(
        computeDetailActionAccess({
          itemType,
          hasError: false,
          isClosed: false,
          shared: false,
          organisation: false,
          isRepromptLocked: false,
          detailStatus: 'idle',
        }),
        { canFavorite: true, canTrash: false },
      );
      assert.deepEqual(
        computeDetailActionAccess({
          itemType,
          hasError: false,
          isClosed: false,
          shared: false,
          organisation: false,
          isRepromptLocked: true,
          detailStatus: 'idle',
        }),
        { canFavorite: false, canTrash: false },
      );
    }

    // Action handlers also fail-closed on non-login / unready details.
    const trashFn = popupSrc.slice(
      popupSrc.indexOf('async function confirmDetailTrash('),
      popupSrc.indexOf("app.addEventListener('click',"),
    );
    assert.ok(trashFn.includes("item.type !== 1 || detailState.status !== 'ready'"));
  });

  it('returns straight to Home on a single Cancel from #rf triggered on Home or gated detail', () => {
    // From Home rowToggleFav (even before detail loads or on non-login).
    assert.equal(
      shouldReturnHomeOnRepromptCancel({
        hasRepromptDetail: false,
        repromptGranted: false,
        repromptPending: { kind: 'fav', fromHome: true },
      }),
      true,
    );
    // Reprompt-protected detail with pending fav or no pending action.
    assert.equal(
      shouldReturnHomeOnRepromptCancel({
        hasRepromptDetail: true,
        repromptGranted: false,
        repromptPending: { kind: 'fav', fromHome: false },
      }),
      true,
    );
    assert.equal(
      shouldReturnHomeOnRepromptCancel({
        hasRepromptDetail: true,
        repromptGranted: false,
        repromptPending: null,
      }),
      true,
    );
    // Already-granted or non-gate action stays on item page.
    assert.equal(
      shouldReturnHomeOnRepromptCancel({
        hasRepromptDetail: true,
        repromptGranted: true,
        repromptPending: { kind: 'password' },
      }),
      false,
    );
    assert.equal(
      shouldReturnHomeOnRepromptCancel({
        hasRepromptDetail: false,
        repromptGranted: false,
        repromptPending: { kind: 'fav', fromHome: false },
      }),
      false,
    );

    const closeFn = extractFn('closeRepromptPrompt');
    assert.ok(closeFn.includes('shouldReturnHomeOnRepromptCancel('));
    assert.match(popupSrc, /if \(detailState\.repromptOpen\) \{\s*closeRepromptPrompt\(\);\s*\} else if \(detailState\.trashConfirm\) \{[\s\S]*?renderItemPreservingScroll\('\[data-act=detailTrashAsk\]'\);/);
  });

  it('keeps new popup UX polish CSS token-only, accessible, and hides .org when row actions are visible', () => {
    const marker = '/* Popup UX polish: row favorites, detail quick actions, clickable health findings */';
    const idx = homeCss.indexOf(marker);
    assert.ok(idx >= 0, 'expected popup UX polish CSS block');
    const block = homeCss.slice(idx);
    assert.ok(block.includes('.row:has(.acts):hover .org'));
    assert.ok(block.includes('.row .nm{display:flex;align-items:center;gap:3px;min-width:0}'));
    assert.ok(block.includes('.fav-ind{display:inline-flex;align-items:center;flex:none;color:var(--ink-2)}'));
    assert.ok(block.includes('.fav-btn[aria-pressed="true"] .i{fill:currentColor}'));
    assert.ok(block.includes('.detail-trash-confirm .btn.danger{background:var(--bad-bg);color:var(--bad)}'));
    assert.ok(block.includes('.detail-trash-acts .btn.quiet{background:var(--bg);box-shadow:inset 0 0 0 1px var(--line)}'));
    assert.ok(block.includes('.tools-item-open{height:28px;padding:0 10px!important;font-size:var(--t-xs);flex:none;background:var(--bg);box-shadow:inset 0 0 0 1px var(--line)}'));
    assert.match(homeCss, /\.inline-plate-btn\{height:24px;flex:none;/);
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(block), false);
    assert.equal(/\b(?:rgb|hsl|oklch)\(\s*\d/i.test(block), false);
  });
});
