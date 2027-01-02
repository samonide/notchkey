import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  extractHostFromPageUrl,
  normalizeExcludedSites,
  renderPasskeyPromptBannerHtml,
  renderPasskeySettingsHtml,
  updateExcludedSiteList,
} from '../src/popup/passkeys-ui.js';
import type { BgPendingPasskeyPrompt } from '../src/types/messages.js';

describe('v3.1 popup passkeys Settings & excluded sites UI', () => {
  it('extracts http(s) hosts and normalizes/updates excluded sites deterministically', () => {
    assert.equal(extractHostFromPageUrl('https://App.Example.Test/login?x=1'), 'app.example.test');
    assert.equal(extractHostFromPageUrl('http://localhost:8080/signin'), 'localhost');
    assert.equal(extractHostFromPageUrl('chrome://extensions'), null);
    assert.equal(extractHostFromPageUrl('about:blank'), null);
    assert.equal(extractHostFromPageUrl(null), null);

    assert.deepEqual(normalizeExcludedSites(['Z.test', 'a.test', 'z.test', '  ', '']), ['a.test', 'z.test']);
    assert.deepEqual(updateExcludedSiteList(['a.test'], 'b.test', true), ['a.test', 'b.test']);
    assert.deepEqual(updateExcludedSiteList(['a.test', 'b.test'], 'a.test', false), ['b.test']);
  });

  it('renders Passkeys toggle, fallback note, Exclude current site, Remove rows, and escapes XSS', () => {
    const offHtml = renderPasskeySettingsHtml({
      enabled: false,
      excludedSites: [],
      currentHost: 'app.example.test',
      busy: false,
      error: '',
    });
    assert.ok(offHtml.includes('id="passkeys-enabled"'));
    assert.equal(offHtml.includes('checked'), false);
    assert.ok(offHtml.includes('Passkeys (WebAuthn)'));
    assert.ok(offHtml.includes('Falls back to device or browser passkeys'));
    assert.equal(offHtml.includes('style='), false);

    const onHtml = renderPasskeySettingsHtml({
      enabled: true,
      excludedSites: ['<script>x</script>', 'bank.example.test'],
      currentHost: 'app.example.test',
      busy: false,
      error: '<b>boom</b>',
    });
    assert.match(onHtml, /id="passkeys-enabled" checked/);
    assert.ok(onHtml.includes('data-act="excludePasskeySite" data-x="app.example.test"'));
    assert.ok(onHtml.includes('data-act="removePasskeyExcluded" data-x="bank.example.test"'));
    assert.equal(onHtml.includes('<script>'), false);
    assert.ok(onHtml.includes('&lt;script&gt;x&lt;/script&gt;'));
    assert.equal(onHtml.includes('<b>boom</b>'), false);
    assert.ok(onHtml.includes('&lt;b&gt;boom&lt;/b&gt;'));
    assert.equal(onHtml.includes('style='), false);
  });
});

describe('v3.1 popup passkey approval prompt banner', () => {
  it('returns empty HTML when no prompt is pending so Home stays untouched', () => {
    assert.equal(
      renderPasskeyPromptBannerHtml({
        prompt: null,
        selectedCredentialId: null,
        selectedTargetCipherId: '',
        targetLogins: [],
        busy: false,
        error: '',
      }),
      '',
    );
  });

  it('renders create prompt with RP ID, origin, target login selector, 3 actions, and XSS escaping', () => {
    const prompt: BgPendingPasskeyPrompt = {
      promptId: 'p-create-1',
      op: 'create',
      origin: 'https://app.example.test',
      rpId: 'example.test',
      rpName: 'Example <App>',
      userName: 'ada@example.test',
      createdAt: 1000,
    };
    const html = renderPasskeyPromptBannerHtml({
      prompt,
      selectedCredentialId: null,
      selectedTargetCipherId: 'login-2',
      targetLogins: [
        { id: 'login-1', name: 'Work', username: 'a@example.test' },
        { id: 'login-2', name: 'Personal', username: 'ada@example.test' },
      ],
      busy: false,
      error: '',
    });
    assert.ok(html.includes('Save passkey?'));
    assert.ok(html.includes('example.test'));
    assert.ok(html.includes('<span class="pk-origin">https://app.example.test</span>'));
    assert.ok(html.includes('Example &lt;App&gt;'));
    assert.ok(html.includes('ada@example.test'));
    assert.ok(html.includes('id="pk-target-cipher"'));
    assert.ok(html.includes('value="login-2" selected'));
    assert.match(html, /data-act="resolvePasskey" data-x="approve"[^>]*>Save passkey</);
    assert.match(html, /data-act="resolvePasskey" data-x="native"[^>]*>Use device passkey</);
    assert.match(html, /data-act="resolvePasskey" data-x="cancel"[^>]*>Cancel</);
    assert.equal(html.includes('style='), false);
  });

  it('renders get prompt with selectable PublicFido2Summary candidates, zero secret leak, and 3 actions', () => {
    const prompt: BgPendingPasskeyPrompt = {
      promptId: 'p-get-1',
      op: 'get',
      origin: 'https://app.example.test',
      rpId: 'example.test',
      candidates: [
        {
          cipherId: 'c1',
          name: 'Work SSO',
          summary: {
            credentialId: 'cred-1',
            rpId: 'example.test',
            rpName: 'Example',
            userName: 'ada@example.test',
            userDisplayName: 'Ada',
            discoverable: 'true',
            counter: '3',
            creationDate: '2027-01-01T00:00:00.000Z',
          },
        },
        {
          cipherId: 'c2',
          name: 'Alt <img src=x onerror=alert(1)>',
          summary: {
            credentialId: 'cred-2',
            rpId: 'example.test',
            rpName: null,
            userName: 'alt@example.test',
            userDisplayName: null,
            discoverable: 'true',
            counter: '0',
            creationDate: '2027-01-01T00:00:00.000Z',
          },
        },
      ],
      createdAt: 1000,
    };

    const html = renderPasskeyPromptBannerHtml({
      prompt,
      selectedCredentialId: 'cred-2',
      selectedTargetCipherId: '',
      targetLogins: [],
      busy: false,
      error: '',
    });
    assert.ok(html.includes('Sign in with a passkey'));
    assert.ok(html.includes('value="cred-2" id="pk-cand-1" checked'));
    assert.equal(html.includes('<img'), false);
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.equal(html.includes('keyValue'), false);
    assert.match(html, /data-act="resolvePasskey" data-x="approve"[^>]*>Use passkey</);
    assert.match(html, /data-act="resolvePasskey" data-x="native"[^>]*>Use device passkey</);
    assert.match(html, /data-act="resolvePasskey" data-x="cancel"[^>]*>Cancel</);
    assert.equal(html.includes('style='), false);

    // 0 candidates disables Use passkey button.
    const emptyGet = renderPasskeyPromptBannerHtml({
      prompt: { ...prompt, candidates: [] },
      selectedCredentialId: null,
      selectedTargetCipherId: '',
      targetLogins: [],
      busy: false,
      error: '',
    });
    assert.match(emptyGet, /data-act="resolvePasskey" data-x="approve" disabled/);
  });

  it('wires passkey routes, clears state on lock/close, keeps URLSearchParams=1, and uses token-only CSS', () => {
    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const helperSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/passkeys-ui.ts'), 'utf8');
    const cssSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');

    const uspMatches = indexSrc.match(/URLSearchParams/g) ?? [];
    assert.equal(uspMatches.length, 1, 'src/popup/index.ts must keep exactly 1 URLSearchParams call');
    assert.equal(/URLSearchParams/.test(helperSrc), false);
    assert.equal(helperSrc.includes('keyValue'), false);

    assert.ok(indexSrc.includes("type: 'getPasskeySettings'"));
    assert.ok(indexSrc.includes("type: 'setPasskeySettings'"));
    assert.ok(indexSrc.includes("type: 'getPendingPasskeyPrompt'"));
    assert.ok(indexSrc.includes("type: 'resolvePasskeyPrompt'"));
    assert.ok(indexSrc.includes('clearPasskeyUiMemory();'));

    const marker = '/* v3.1 Opt-in Passkeys Settings & Consent Prompt */';
    const idx = cssSrc.indexOf(marker);
    assert.ok(idx >= 0, 'expected v3.1 passkeys CSS block');
    const block = cssSrc.slice(idx);
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(block), false, 'passkeys CSS must use anchor tokens only');
  });

  it('refreshes pending passkey prompt on stateChanged in both popup and full-tab dashboard', () => {
    const popupSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const handleFnStart = popupSrc.indexOf('async function handleStateChanged()');
    const handleFnEnd = popupSrc.indexOf('async function init()', handleFnStart);
    assert.ok(handleFnStart >= 0 && handleFnEnd > handleFnStart);
    const handleFnBody = popupSrc.slice(handleFnStart, handleFnEnd);
    assert.ok(
      handleFnBody.includes('loadPasskeyState()'),
      'popup handleStateChanged must refresh pending passkey prompt',
    );
    assert.ok(
      handleFnBody.includes("applyVaultUpdate(res.state)") &&
        handleFnBody.indexOf('loadPasskeyState()', handleFnBody.indexOf('applyVaultUpdate(res.state)')) > 0,
      'popup must call loadPasskeyState() inside the unlocked shouldKeepViewOnSync branch',
    );

    const tabSrc = fs.readFileSync(path.join(process.cwd(), 'src/tab/index.ts'), 'utf8');
    const renderStart = tabSrc.indexOf('function render(): void');
    const renderEnd = tabSrc.indexOf("rootEl.addEventListener('click'", renderStart);
    assert.ok(renderStart >= 0 && renderEnd > renderStart);
    const renderBody = tabSrc.slice(renderStart, renderEnd);
    assert.ok(
      renderBody.includes('renderPasskeyPromptBanner') && renderBody.includes('td-body'),
      'full-tab dashboard must display pending passkey prompt banner outside the Passkeys section',
    );
    assert.ok(
      tabSrc.includes('prevPromptId') || tabSrc.includes('promptId !== prevId'),
      'full-tab dashboard must preserve candidate selection when the same prompt refreshes',
    );
  });
});
