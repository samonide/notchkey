import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  effectiveInlineSiteMode,
  isHttpPageUrl,
  normalizeInlineOpenMode,
  normalizeInlineSiteMode,
  renderHomeInlineSiteBarHtml,
  renderInlineCurrentSiteModeHtml,
  renderInlineOpenModeHtml,
  renderInlineSiteOverridesHtml,
  visibleSiteModeOverrides,
} from '../src/popup/inline-mode-helpers.js';

describe('v3.1 popup default & per-site inline mode helpers', () => {
  it('normalizes default and per-site inline modes and resolves effective mode cleanly', () => {
    assert.equal(normalizeInlineOpenMode(undefined), 'auto');
    assert.equal(normalizeInlineOpenMode('icon'), 'icon');
    assert.equal(normalizeInlineOpenMode('bogus'), 'auto');

    assert.equal(normalizeInlineSiteMode('auto'), 'auto');
    assert.equal(normalizeInlineSiteMode('icon'), 'icon');
    assert.equal(normalizeInlineSiteMode('off'), 'off');
    assert.equal(normalizeInlineSiteMode('other'), 'auto');

    assert.equal(isHttpPageUrl('https://app.example.test/login'), true);
    assert.equal(isHttpPageUrl('http://localhost:8080/'), true);
    assert.equal(isHttpPageUrl('chrome://extensions'), false);
    assert.equal(isHttpPageUrl('about:blank'), false);
    assert.equal(isHttpPageUrl(null), false);

    assert.equal(effectiveInlineSiteMode(null), 'auto');
    assert.equal(effectiveInlineSiteMode({ openMode: 'icon', siteMode: 'auto', paused: true }), 'off');
    assert.equal(effectiveInlineSiteMode({ openMode: 'auto', siteMode: 'icon', paused: false }), 'icon');
    assert.equal(effectiveInlineSiteMode({ openMode: 'icon', paused: false }), 'icon');
  });

  it('merges paused sites into per-site overrides as off and hides entries matching default', () => {
    const overrides = visibleSiteModeOverrides(
      {
        'zeta.test': 'off',
        'alpha.test': 'icon',
        'same-default.test': 'auto',
        'paused-dup.test': 'icon',
      },
      'auto',
      ['paused-dup.test', 'legacy-paused.test'],
    );
    assert.deepEqual(overrides, [
      { site: 'alpha.test', mode: 'icon' },
      { site: 'legacy-paused.test', mode: 'off' },
      { site: 'paused-dup.test', mode: 'off' },
      { site: 'zeta.test', mode: 'off' },
    ]);

    // Switching default to 'icon' reveals 'auto' overrides and hides 'icon' ones.
    const flipped = visibleSiteModeOverrides(
      { 'alpha.test': 'icon', 'beta.test': 'auto' },
      'icon',
      [],
    );
    assert.deepEqual(flipped, [{ site: 'beta.test', mode: 'auto' }]);
  });

  it('renders current-site [Auto | Icon | Off] control for Settings with aria-pressed and XSS escaping', () => {
    assert.equal(renderInlineCurrentSiteModeHtml(null, 'auto', false), '');
    const html = renderInlineCurrentSiteModeHtml('<img src=x>', 'off', false);
    assert.match(html, /data-act="setCurrentInlineSiteMode" data-x="auto" aria-pressed="false"/);
    assert.match(html, /data-act="setCurrentInlineSiteMode" data-x="icon" aria-pressed="false"/);
    assert.match(html, /data-act="setCurrentInlineSiteMode" data-x="off" aria-pressed="true"/);
    assert.equal(html.includes('<img'), false);
    assert.ok(html.includes('&lt;img src=x&gt;'));
    assert.equal(html.includes('style='), false);

    const busyHtml = renderInlineCurrentSiteModeHtml('app.example.test', 'icon', true);
    assert.match(busyHtml, /data-act="setCurrentInlineSiteMode" data-x="icon" aria-pressed="true" disabled/);
  });

  it('renders default openMode segmented control with aria-pressed and zero inline styles', () => {
    const autoHtml = renderInlineOpenModeHtml('auto', false);
    assert.ok(autoHtml.includes('Open on click/Tab'));
    assert.ok(autoHtml.includes('Icon click only'));
    assert.match(autoHtml, /data-act="setInlineOpenMode" data-x="auto" aria-pressed="true"/);
    assert.match(autoHtml, /data-act="setInlineOpenMode" data-x="icon" aria-pressed="false"/);
    assert.equal(autoHtml.includes('style='), false);

    const busyHtml = renderInlineOpenModeHtml('icon', true);
    assert.match(busyHtml, /data-act="setInlineOpenMode" data-x="icon" aria-pressed="true" disabled/);
  });

  it('renders per-site override rows with select/Remove and escapes hostile site strings', () => {
    assert.equal(renderInlineSiteOverridesHtml([], false), '');
    const html = renderInlineSiteOverridesHtml(
      [
        { site: 'bank.example.test', mode: 'off' },
        { site: '<script>"x\'</script>', mode: 'icon' },
      ],
      false,
    );
    assert.ok(html.includes('value="off" selected'));
    assert.ok(html.includes('value="icon" selected'));
    assert.ok(html.includes('data-act="clearInlineSiteMode" data-x="bank.example.test"'));
    assert.equal(html.includes('<script>'), false);
    assert.ok(html.includes('&lt;script&gt;&quot;x&#39;&lt;/script&gt;'));
    assert.equal(html.includes('style='), false);
  });

  it('hides Home inline bar on default mode and renders compact override pill only on override', () => {
    assert.equal(
      renderHomeInlineSiteBarHtml({
        enabled: false,
        pageUrl: 'https://app.example.test',
        siteKey: 'example.test',
        siteMode: 'off',
        openMode: 'auto',
        busy: false,
      }),
      '',
    );
    assert.equal(
      renderHomeInlineSiteBarHtml({
        enabled: true,
        pageUrl: 'chrome://settings',
        siteKey: 'settings',
        siteMode: 'off',
        openMode: 'auto',
        busy: false,
      }),
      '',
    );
    assert.equal(
      renderHomeInlineSiteBarHtml({
        enabled: true,
        pageUrl: 'https://app.example.test/login',
        siteKey: 'example.test',
        siteMode: 'auto',
        openMode: 'auto',
        busy: false,
      }),
      '',
    );
    assert.equal(
      renderHomeInlineSiteBarHtml({
        enabled: true,
        pageUrl: 'https://app.example.test/login',
        siteKey: 'example.test',
        siteMode: 'icon',
        openMode: 'icon',
        busy: false,
      }),
      '',
    );

    const iconPill = renderHomeInlineSiteBarHtml({
      enabled: true,
      pageUrl: 'https://app.example.test/login',
      siteKey: '<img src=x onerror=alert(1)>',
      siteMode: 'icon',
      openMode: 'auto',
      busy: false,
    });
    assert.ok(iconPill.includes('Inline: Icon only'));
    assert.match(iconPill, /data-act="openInlineSettings"/);
    assert.match(iconPill, /data-act="setHomeInlineMode" data-x="auto"/);
    assert.equal(iconPill.includes('<img'), false);
    assert.ok(iconPill.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.equal(iconPill.includes('style='), false);

    const offPill = renderHomeInlineSiteBarHtml({
      enabled: true,
      pageUrl: 'https://app.example.test/login',
      siteKey: 'example.test',
      siteMode: 'off',
      openMode: 'icon',
      busy: false,
    });
    assert.ok(offPill.includes('Inline: Off'));
    assert.match(offPill, /data-act="setHomeInlineMode" data-x="icon"/);
    assert.equal(offPill.includes('style='), false);
  });

  it('preserves URLSearchParams=1, wires setInlineSiteMode, and uses token-only CSS', () => {
    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const helperSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/inline-mode-helpers.ts'), 'utf8');
    const cssSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');

    const uspMatches = indexSrc.match(/URLSearchParams/g) ?? [];
    assert.equal(uspMatches.length, 1, 'src/popup/index.ts must keep exactly 1 URLSearchParams call');
    assert.equal(/URLSearchParams/.test(helperSrc), false);

    assert.ok(indexSrc.includes("type: 'setInlineSettings', openMode: nextMode"));
    assert.ok(indexSrc.includes("type: 'setInlineSiteMode'"));
    assert.ok(indexSrc.includes('setInlineOpenMode'));
    assert.ok(indexSrc.includes('setCurrentInlineSiteMode'));
    assert.ok(indexSrc.includes('openInlineSettings'));
    assert.ok(indexSrc.includes('clearInlineSiteMode'));
    assert.ok(indexSrc.includes('setHomeInlineMode'));
    assert.ok(indexSrc.includes('data-inline-site-mode'));

    const marker = '/* v3.1 Default & Per-Site Inline Mode Controls */';
    const idx = cssSrc.indexOf(marker);
    assert.ok(idx >= 0, 'expected v3.1 inline mode CSS block');
    const block = cssSrc.slice(idx);
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(block), false, 'new inline mode CSS must use anchor tokens only');
  });

  it('uses zero-specificity :where(.v button) reset so segmented buttons keep padding, background, and centered text', () => {
    const componentsCss = fs.readFileSync(
      path.join(process.cwd(), 'design/css/components.css'),
      'utf8',
    );
    const homeCss = fs.readFileSync(
      path.join(process.cwd(), 'src/popup/home.css'),
      'utf8',
    );
    assert.equal(/(^|\n)\.v button\s*[,{]/.test(componentsCss), false, 'raw .v button reset must not outrank single-class buttons');
    assert.match(componentsCss, /:where\(\.v button\),\s*\.v input/);
    assert.match(componentsCss, /:where\(\.v button\)\{background:none;border:0;padding:0;cursor:pointer;text-align:left\}/);
    assert.match(homeCss, /\.inline-seg-btn\{[^}]*padding:0 10px[^}]*text-align:center/);
    assert.match(homeCss, /\.inline-plate-seg\{[^}]*gap:3px;padding:3px/);
    assert.match(homeCss, /\.inline-plate-btn\{[^}]*padding:0 7px[^}]*text-align:center/);
  });
});
