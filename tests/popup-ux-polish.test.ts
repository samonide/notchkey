import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { safeLaunchUrl } from '../src/popup/detail-helpers.js';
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
    assert.ok(pageFn.includes('!isRepromptLocked'));
    assert.ok(pageFn.includes('data-act="detailToggleFav"'));
    assert.ok(pageFn.includes('data-act="detailTrashAsk"'));
    assert.ok(pageFn.includes('data-act="detailTrashConfirm"'));
    assert.ok(pageFn.includes('data-act="detailTrashCancel"'));
    assert.ok(popupSrc.includes('onOpenHealthItem: (itemId) => {'));
  });

  it('keeps new popup UX polish CSS token-only and hides .org when row actions are visible', () => {
    const marker = '/* Popup UX polish: row favorites, detail quick actions, clickable health findings */';
    const idx = homeCss.indexOf(marker);
    assert.ok(idx >= 0, 'expected popup UX polish CSS block');
    const block = homeCss.slice(idx);
    assert.ok(block.includes('.row:has(.acts):hover .org'));
    assert.ok(block.includes('.fav-btn[aria-pressed="true"] .i{fill:currentColor}'));
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(block), false);
    assert.equal(/\b(?:rgb|hsl|oklch)\(\s*\d/i.test(block), false);
  });
});
