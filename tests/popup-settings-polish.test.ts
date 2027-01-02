import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

const popupSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
const homeCss = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');

function extractFn(name: string): string {
  const start = popupSrc.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `expected function ${name}`);
  const nextFn = popupSrc.indexOf('\nfunction ', start + 1);
  return nextFn >= 0 ? popupSrc.slice(start, nextFn) : popupSrc.slice(start);
}

describe('popup Settings UX polish', () => {
  it('uses opaque quiet buttons for Save and Cancel controls outside plates', () => {
    const settings = extractFn('renderSettings');
    const pin = extractFn('renderPinSettings');

    assert.ok(settings.includes('class="btn quiet" data-act="saveCustomLock"'));
    assert.ok(settings.includes('class="btn quiet" data-act="saveIdleLock"'));
    assert.equal(settings.includes('class="btn tint" data-act="saveCustomLock"'), false);
    assert.equal(settings.includes('class="btn tint" data-act="saveIdleLock"'), false);
    assert.ok(pin.includes('class="btn quiet" data-act="closePinForm"'));
  });

  it('associates explicit label[for] elements with stay, theme, and sort-mode selects', () => {
    const settings = extractFn('renderSettings');

    assert.ok(settings.includes('<label class="g" for="stay">Stay unlocked for'));
    assert.ok(settings.includes('<label class="g" for="theme">Look</label>'));
    assert.ok(settings.includes('<label class="g" for="sort-mode">Sort list by</label>'));
  });

  it('groups Settings under four section headings with New items above Vault tools', () => {
    const settings = extractFn('renderSettings');
    const idxSec = settings.indexOf('settings-sec-hd">Security</h2>');
    const idxApp = settings.indexOf('settings-sec-hd">Appearance &amp; List</h2>');
    const idxAuto = settings.indexOf('settings-sec-hd">Autofill &amp; Passkeys</h2>');
    const idxTools = settings.indexOf('settings-sec-hd">Tools &amp; Account</h2>');

    assert.ok(idxSec >= 0 && idxSec < idxApp && idxApp < idxAuto && idxAuto < idxTools);
    assert.ok(settings.indexOf('renderPinSettings(st)') > idxSec);
    assert.ok(settings.indexOf('renderPinSettings(st)') < idxApp);

    const idxNew = settings.indexOf('renderSaveItemsSettingsEntry()');
    const idxVaultTools = settings.indexOf('renderToolsSettingsEntry()');
    const idxVaultOps = settings.indexOf('renderVaultOpsSettingsEntry()');
    assert.ok(idxNew > idxTools && idxNew < idxVaultTools && idxVaultTools < idxVaultOps);
  });

  it('unifies current-site mode below Inline menu trigger and aligns action button heights', () => {
    const inlineFn = extractFn('renderInlineSettings');

    assert.ok(inlineFn.includes('renderInlineCurrentSiteModeHtml('));
    assert.ok(
      inlineFn.indexOf('renderInlineOpenModeHtml(') <
        inlineFn.indexOf('renderInlineCurrentSiteModeHtml('),
    );
    assert.equal(inlineFn.includes('inline-pause-site'), false);
    assert.equal(inlineFn.includes('Paused inline sites'), false);
    assert.ok(
      homeCss.includes(
        '.inline-ov-acts .btn.bare,.pk-row .btn.bare{height:30px;padding:0 8px!important;font-size:var(--t-xs)}',
      ),
    );
  });

  it('uses semantic tools-msg status banners and plain-English permission subtext', () => {
    const inlineFn = extractFn('renderInlineSettings');
    const pinFn = extractFn('renderPinSettings');
    const powerFn = extractFn('renderPowerToolsSettings');
    const settings = extractFn('renderSettings');

    assert.ok(inlineFn.includes('class="tools-msg bad settings-msg" role="alert"'));
    assert.ok(pinFn.includes('class="tools-msg bad settings-msg" role="alert"'));
    assert.ok(pinFn.includes('class="tools-msg good settings-msg" role="status"'));

    assert.ok(powerFn.includes('Asks browser permission to add page menus'));
    assert.ok(powerFn.includes('Asks permission to copy codes after fill'));
    assert.ok(settings.includes('Asks permission to detect browser inactivity'));
    assert.equal(powerFn.includes('contextMenus permission'), false);
    assert.equal(powerFn.includes('clipboardWrite'), false);
    assert.equal(settings.includes('idle permission'), false);
  });

  it('removes inline style attributes from Settings render helpers and keeps home.css token-only', () => {
    for (const name of [
      'renderInlineSettings',
      'renderPinSettings',
      'renderPowerToolsSettings',
      'renderSettings',
    ]) {
      const fnBody = extractFn(name);
      assert.equal(/style\s*=/i.test(fnBody), false, `${name} must not contain inline style=`);
    }
    const addedCss = homeCss.slice(homeCss.indexOf('/* Settings grouping'));
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(addedCss), false);
    assert.equal(/\b(?:rgb|hsl|oklch)\(\s*\d/i.test(addedCss), false);
    assert.ok(homeCss.includes('.settings-sec-hd{'));
    assert.ok(homeCss.includes('.opt.tall{min-height:56px}'));
    assert.ok(homeCss.includes('.settings-num-inp{'));
    assert.ok(homeCss.includes('.v3-card-link{'));
  });
});
