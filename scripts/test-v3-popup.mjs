// Cloud browser QA smoke suite for v3 popup Tools (5 panels) and Vault Ops (5 flows).
// Reuses the mock Vaultwarden server and Chrome/Firefox launcher from test-popup-2d2.mjs.
// Usage: node scripts/test-v3-popup.mjs --browser chrome|firefox|all [--screenshots <dir>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assert,
  connectInPopup,
  DIST_CHROME,
  DIST_FIREFOX,
  launchChrome,
  launchFirefox,
  loadCryptoHelper,
  makeTestExtCopy,
  startMockServer,
  TARGET_BROWSER,
  waitFor,
} from './test-popup-2d2.mjs';

const args = process.argv.slice(2);
const ssIdx = args.indexOf('--screenshots');
const SCREENSHOT_DIR = ssIdx >= 0 ? path.resolve(args[ssIdx + 1]) : null;
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

const INSTALL_ERR_HOOK = `(() => {
  if (window.__nkV3Errs) return true;
  window.__nkV3Errs = [];
  window.__nkV3ConsoleErrs = [];
  const origErr = console.error.bind(console);
  console.error = (...a) => {
    window.__nkV3ConsoleErrs.push(a.map((x) => {
      try { return typeof x === 'string' ? x : String(x?.message || x); } catch { return 'error'; }
    }).join(' '));
    return origErr(...a);
  };
  window.addEventListener('error', (e) => {
    window.__nkV3Errs.push('error: ' + (e?.message || 'unknown'));
  });
  window.addEventListener('unhandledrejection', (e) => {
    window.__nkV3Errs.push('rejection: ' + (e?.reason?.message || String(e?.reason || 'unknown')));
  });
  return true;
})()`;

async function click(popup, selector) {
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`),
    `selector ${selector}`,
  );
  await popup.evalJs(`document.querySelector(${JSON.stringify(selector)}).click()`);
}

async function clickButtonByText(popup, text, role) {
  const roleCond = role ? ` && b.getAttribute('role') === ${JSON.stringify(role)}` : '';
  await waitFor(
    () => popup.evalJs(`Array.from(document.querySelectorAll('button')).some((b) => b.textContent.trim() === ${JSON.stringify(text)} && !b.disabled${roleCond})`),
    `enabled button "${text}"`,
  );
  await popup.evalJs(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === ${JSON.stringify(text)} && !b.disabled${roleCond}).click()`);
}

async function setInput(popup, selector, value) {
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`),
    `input ${selector}`,
  );
  await popup.evalJs(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    el.focus();
    el.value = ${JSON.stringify(value)};
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
}

async function setChecked(popup, selector, checked) {
  await waitFor(
    () => popup.evalJs(`Boolean(document.querySelector(${JSON.stringify(selector)}))`),
    `checkbox ${selector}`,
  );
  await popup.evalJs(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (el.checked !== ${JSON.stringify(checked)}) {
      el.checked = ${JSON.stringify(checked)};
      el.dispatchEvent(new Event('change', { bubbles: true }));
    }
  })()`);
}

async function assertScrollBounds(popup, label) {
  const m = await popup.evalJs(`(() => {
    const root = document.querySelector('.tools-root');
    const scroll = document.querySelector('.tools-scroll');
    const foot = document.querySelector('footer.foot');
    if (!root || !scroll || !foot) return { missing: true, hasRoot: Boolean(root), hasScroll: Boolean(scroll), hasFoot: Boolean(foot) };
    const rRect = root.getBoundingClientRect();
    const sRect = scroll.getBoundingClientRect();
    const fRect = foot.getBoundingClientRect();
    return {
      missing: false,
      rootClientW: root.clientWidth,
      rootScrollW: root.scrollWidth,
      scrollClientW: scroll.clientWidth,
      scrollScrollW: scroll.scrollWidth,
      scrollH: sRect.height,
      scrollBottom: sRect.bottom,
      footTop: fRect.top,
      footBottom: fRect.bottom,
      footH: fRect.height,
      rootBottom: rRect.bottom,
      vh: window.innerHeight,
    };
  })()`);
  assert(!m.missing, `${label}: missing shell elements (${JSON.stringify(m)})`);
  assert(m.rootScrollW <= m.rootClientW + 1, `${label}: .tools-root horizontal overflow (${m.rootScrollW} > ${m.rootClientW})`);
  assert(m.scrollScrollW <= m.scrollClientW + 1, `${label}: .tools-scroll horizontal overflow (${m.scrollScrollW} > ${m.scrollClientW})`);
  assert(m.footH > 0, `${label}: footer has zero height`);
  assert(m.footBottom <= m.vh + 1, `${label}: footer clipped below viewport (${m.footBottom} > ${m.vh})`);
  assert(m.scrollH > 0, `${label}: .tools-scroll has zero height`);
  assert(m.scrollBottom <= m.footTop + 1, `${label}: .tools-scroll overlaps footer (${m.scrollBottom} > ${m.footTop})`);
}

async function maybeShot(popup, bname, name) {
  if (!SCREENSHOT_DIR) return;
  await popup.setTheme('light');
  await popup.screenshot(path.join(SCREENSHOT_DIR, `${bname}-${name}-light.png`));
  await popup.setTheme('dark');
  await popup.screenshot(path.join(SCREENSHOT_DIR, `${bname}-${name}-dark.png`));
  await popup.setTheme('light');
}

async function assertZeroErrors(popup, label) {
  const errState = await popup.evalJs(`({
    pageErrs: window.__nkV3Errs || [],
    consoleErrs: window.__nkV3ConsoleErrs || [],
  })`);
  assert(errState.pageErrs.length === 0, `${label}: page errors: ${errState.pageErrs.join(' | ')}`);
  assert(errState.consoleErrs.length === 0, `${label}: console.error: ${errState.consoleErrs.join(' | ')}`);
}

async function runSuite(bname, server) {
  console.log(`\n=== v3 Tools & Vault Ops popup smoke (${bname}) ===`);
  const extDir = makeTestExtCopy(bname === 'chrome' ? DIST_CHROME : DIST_FIREFOX, 'https://atlas.example/login');
  const profDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-v3-smoke-${bname}-`));
  const browser = await (bname === 'chrome' ? launchChrome : launchFirefox)(
    extDir,
    profDir,
    `${server.url}/paste-probe`,
  );

  try {
    const popup = await browser.openPopup();
    await connectInPopup(popup, server.url, 'v1@example.test', 'Copy2d2-V1-Password!');
    await popup.evalJs(INSTALL_ERR_HOOK);

    // Open Settings and verify both entry cards exist.
    await click(popup, '[data-act=settings]');
    await waitFor(
      () => popup.evalJs('Boolean(document.querySelector("[data-act=openTools][data-x=health]") && document.querySelector("[data-act=openVaultOps][data-x=trash]"))'),
      'Settings Tools & Vault Ops cards',
    );
    await maybeShot(popup, bname, 'settings');

    // 1. Tools: switch across all 5 tabs, check layout bounds & gates.
    await click(popup, '[data-act=openTools][data-x=health]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-hibp-run"))'), 'Health panel');
    await assertScrollBounds(popup, `${bname} tools/health`);
    assert(await popup.evalJs('document.querySelector("#tools-hibp-run").disabled === true'), 'HIBP run must start disabled');
    await setChecked(popup, '#tools-hibp-optin', true);
    await waitFor(() => popup.evalJs('document.querySelector("#tools-hibp-run")?.disabled === false'), 'HIBP enabled on opt-in');
    await setChecked(popup, '#tools-hibp-optin', false);
    await waitFor(() => popup.evalJs('document.querySelector("#tools-hibp-run")?.disabled === true'), 'HIBP disabled on opt-out');
    await maybeShot(popup, bname, 'tools-health');

    await click(popup, '[data-tools-tab="alias"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-alias-base"))'), 'Aliases panel');
    await assertScrollBounds(popup, `${bname} tools/alias`);
    await clickButtonByText(popup, 'Generate local alias');
    await waitFor(
      () => popup.evalJs('Boolean(document.querySelector("#tools-alias-output")?.textContent.includes("@"))'),
      'local alias generated',
    ).catch(async (err) => {
      const diag = await popup.evalJs(
        '({ base: document.querySelector("#tools-alias-base")?.value, msg: document.querySelector(".tools-msg")?.textContent || "" })',
      ).catch(() => ({}));
      throw new Error(`${err.message} (${JSON.stringify(diag)})`);
    });
    await setChecked(popup, '#tools-alias-optin', true);
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-alias-save-key"))'), 'alias provider section');
    assert(await popup.evalJs('document.querySelector("#tools-alias-save-key").disabled === true'), 'Save key must start disabled');
    await setInput(popup, '#tools-alias-apikey', 'demo-key-placeholder');
    assert(await popup.evalJs('document.querySelector("#tools-alias-save-key").disabled === false'), 'Save key must live-enable');
    await setChecked(popup, '#tools-alias-optin', false);
    await maybeShot(popup, bname, 'tools-alias');

    await click(popup, '[data-tools-tab="impexp"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-export-pw"))'), 'Import/Export panel');
    await assertScrollBounds(popup, `${bname} tools/impexp`);
    await clickButtonByText(popup, 'Plaintext CSV', 'radio');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-csv-export"))'), 'CSV warning');
    assert(await popup.evalJs('document.querySelector("#tools-csv-export").disabled === true'), 'CSV export must start disabled');
    await setChecked(popup, '#tools-csv-ack', true);
    await waitFor(() => popup.evalJs('document.querySelector("#tools-csv-export")?.disabled === false'), 'CSV enabled after ack');
    await clickButtonByText(popup, 'Encrypted JSON', 'radio');

    await click(popup, '[data-tools-tab="hygiene"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-show-archived"))'), 'Hygiene panel');
    await assertScrollBounds(popup, `${bname} tools/hygiene`);

    await click(popup, '[data-tools-tab="icons"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#tools-icon-item") && document.querySelector("#tools-icon-file"))'), 'Custom Icons panel');
    await assertScrollBounds(popup, `${bname} tools/icons`);

    await click(popup, '[data-act=toolsBack]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("[data-act=openVaultOps][data-x=trash]"))'), 'back to Settings from Tools');
    console.log(`  [ok] ${bname}: Tools (5 tabs, bounds, opt-in gates, Back)`);

    // 2. Vault Ops: Trash, Folders, Custom Fields, URI Match Modes, Shared Org Login.
    await click(popup, '[data-act=openVaultOps][data-x=trash]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#vo-trash-id"))'), 'Trash panel');
    await assertScrollBounds(popup, `${bname} vaultOps/trash`);
    assert(await popup.evalJs('document.querySelector("#vo-trash-delete-ask").disabled === true'), 'Trash delete must start disabled');
    await setInput(popup, '#vo-trash-id', 'smoke-item-id');
    assert(await popup.evalJs('document.querySelector("#vo-trash-restore").disabled === false'), 'Trash restore must live-enable');
    assert(await popup.evalJs('document.querySelector("#vo-trash-delete-ask").disabled === false'), 'Trash delete must live-enable');
    await click(popup, '#vo-trash-delete-ask');
    await waitFor(
      () => popup.evalJs('Boolean(document.querySelector("#vo-trash-confirm") && document.querySelector("#vo-trash-confirm-yes"))'),
      'two-step Trash confirm',
    );
    await assertScrollBounds(popup, `${bname} vaultOps/trash-confirm`);
    await maybeShot(popup, bname, 'vaultops-trash-confirm');
    await click(popup, '#vo-trash-confirm-no');
    await waitFor(() => popup.evalJs('!document.querySelector("#vo-trash-confirm")'), 'Trash confirm cancelled');

    await click(popup, '[data-vo-tab="folders"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#vo-folder-new") && document.querySelector("#vo-folder-filter"))'), 'Folders panel');
    await assertScrollBounds(popup, `${bname} vaultOps/folders`);
    assert(await popup.evalJs('document.querySelector("#vo-folder-add-btn").disabled === true'), 'Folder Add must start disabled');
    await setInput(popup, '#vo-folder-new', 'CI Smoke Folder');
    assert(await popup.evalJs('document.querySelector("#vo-folder-add-btn").disabled === false'), 'Folder Add must live-enable');
    await setInput(popup, '#vo-folder-new', '');
    assert(await popup.evalJs('document.querySelector("#vo-folder-add-btn").disabled === true'), 'Folder Add must live-disable');

    await click(popup, '[data-vo-tab="editor"]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#vo-cf-save"))'), 'Editor fields panel');
    await assertScrollBounds(popup, `${bname} vaultOps/editor-fields`);
    await clickButtonByText(popup, 'Add custom field');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(".vo-cf-row"))'), 'custom field row');
    assert(await popup.evalJs('document.querySelector("#vo-cf-save").disabled === true'), 'Save custom fields must disable on empty name');
    await setInput(popup, '.vo-cf-row input[aria-label="Field name"]', 'Env');
    assert(await popup.evalJs('document.querySelector("#vo-cf-save").disabled === false'), 'Save custom fields must live-enable');

    await clickButtonByText(popup, 'Add URI');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector(".vo-uri-row"))'), 'URI row');
    const uriModes = await popup.evalJs(
      'Array.from(document.querySelector(\'.vo-uri-row select[aria-label="URI match mode"]\').options).map((o) => o.value)',
    );
    assert(JSON.stringify(uriModes) === JSON.stringify(['', '0', '1', '2', '3', '5']), `unexpected URI modes: ${JSON.stringify(uriModes)}`);
    await assertScrollBounds(popup, `${bname} vaultOps/editor-uris`);
    await maybeShot(popup, bname, 'vaultops-editor');

    await clickButtonByText(popup, 'Shared org login', 'radio');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#vo-org-submit") && document.querySelector("#vo-org-pw"))'), 'Shared org panel');
    assert(await popup.evalJs('document.querySelector("#vo-org-submit").disabled === true'), 'Shared org submit must start disabled');
    const orgUriModes = await popup.evalJs(
      'Array.from(document.querySelector(\'select[aria-label="Shared login URI match mode"]\').options).map((o) => o.value)',
    );
    assert(JSON.stringify(orgUriModes) === JSON.stringify(['', '0', '1', '2', '3', '5']), `unexpected org URI modes: ${JSON.stringify(orgUriModes)}`);
    await assertScrollBounds(popup, `${bname} vaultOps/editor-org`);

    await click(popup, '[data-act=vaultOpsBack]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("[data-act=back]"))'), 'back to Settings from Vault Ops');
    await click(popup, '[data-act=back]');
    await waitFor(() => popup.evalJs('Boolean(document.querySelector("#q"))'), 'back to unlocked Home');

    await assertZeroErrors(popup, bname);
    const logs = await popup.readConsole();
    assert(!/uncaught|typeerror|referenceerror|syntaxerror/i.test(logs.page), `${bname}: uncaught page log: ${logs.page}`);
    console.log(`  [ok] ${bname}: Vault Ops (Trash confirm, Folders, Custom Fields, URI modes, Shared Org, Back, 0 errors)`);

    await popup.close();
  } finally {
    await browser.close();
    for (const dir of [extDir, profDir]) {
      try {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {}
    }
  }
}

await loadCryptoHelper();
const server = await startMockServer();
const failed = [];
try {
  for (const bname of ['chrome', 'firefox']) {
    if (TARGET_BROWSER === 'all' || TARGET_BROWSER === bname) {
      await runSuite(bname, server).catch((e) => failed.push(`${bname}: ${e.message}`));
    }
  }
} finally {
  await server.close();
}
if (failed.length) {
  console.error(`FAILED\n${failed.join('\n')}`);
  process.exit(1);
}
console.log('v3 popup smoke passed.');
