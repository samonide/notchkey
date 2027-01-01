import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

const ROOT = process.cwd();
const SCRIPT_PATH = path.join(ROOT, 'scripts/test-v3-popup.mjs');
const CI_PATH = path.join(ROOT, '.github/workflows/ci.yml');

describe('v3 cloud browser smoke runner contract', () => {
  it('passes node --check syntax validation', () => {
    execFileSync(process.execPath, ['--check', SCRIPT_PATH]);
  });

  it('is wired into both browser_2e2 change filter and Chrome/Firefox CI job', () => {
    const ci = fs.readFileSync(CI_PATH, 'utf8');
    assert.ok(ci.includes('file === "scripts/test-v3-popup.mjs"'));
    assert.ok(ci.includes('node scripts/test-v3-popup.mjs --browser ${{ matrix.browser }}'));
    assert.ok(ci.includes('popup-v3-screenshots-${{ matrix.browser }}'));
  });

  it('references valid Tools and Vault Ops selectors from src/popup', () => {
    const smoke = fs.readFileSync(SCRIPT_PATH, 'utf8');
    const popupSources = ['tools-view.ts', 'vault-ops-view.ts', 'index.ts']
      .map((f) => fs.readFileSync(path.join(ROOT, 'src/popup', f), 'utf8'))
      .join('\n');

    for (const tab of ['health', 'alias', 'impexp', 'hygiene', 'icons']) {
      const sel =
        tab === 'health'
          ? '[data-act=openTools][data-x=health]'
          : `[data-tools-tab="${tab}"]`;
      assert.ok(smoke.includes(sel), `missing Tools tab ${tab}`);
      assert.ok(popupSources.includes(`id: '${tab}'`), `Tools tab ${tab} missing from source`);
    }
    for (const tab of ['trash', 'folders', 'editor']) {
      assert.ok(popupSources.includes(`id: '${tab}'`), `Vault Ops tab ${tab} missing from source`);
    }
    for (const id of [
      'tools-hibp-run',
      'tools-hibp-optin',
      'tools-alias-base',
      'tools-alias-output',
      'tools-alias-optin',
      'tools-alias-apikey',
      'tools-alias-save-key',
      'tools-export-pw',
      'tools-csv-export',
      'tools-csv-ack',
      'tools-show-archived',
      'tools-icon-item',
      'tools-icon-file',
      'vo-trash-id',
      'vo-trash-restore',
      'vo-trash-delete-ask',
      'vo-trash-confirm',
      'vo-trash-confirm-yes',
      'vo-trash-confirm-no',
      'vo-folder-new',
      'vo-folder-filter',
      'vo-folder-add-btn',
      'vo-cf-save',
      'vo-org-submit',
      'vo-org-pw',
    ]) {
      assert.ok(smoke.includes(`#${id}`), `smoke missing #${id}`);
      assert.ok(popupSources.includes(`'${id}'`), `source missing id '${id}'`);
    }
  });
});
