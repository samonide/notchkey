import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  EXPECTED_EMAIL,
  EXPECTED_LOGIN,
  findCommitTrailerViolation,
  makeRunId,
  parseArgs,
  parseCommitLog,
  validateBranchState,
  validateCommits,
  validatePrAuthor,
  validateUser,
} from '../scripts/open-pr.mjs';

const CO_AUTHOR_PREFIX = 'Co-' + 'Authored-By:';
const PRIVATE_EMAIL = 'person' + '@' + 'company-real.example';
const BOT_EMAIL = '12345+helper[bot]' + '@' + 'users.noreply.example';

describe('open-pr gate', () => {
  it('generates deterministic sanitized run ids', () => {
    const now = new Date('2026-12-31T10:35:42.123Z');
    assert.equal(
      makeRunId('chore/pr_gate_and_ci', now),
      'pr-gate-chore-pr-gate-and-ci-20261231T103542Z',
    );
  });

  it('parses CLI flags and rejects invalid combinations', () => {
    const parsed = parseArgs([
      '--dry-run',
      '--json',
      '--title',
      'chore: add gate',
      '--body-file=notes.md',
      '--base',
      'release',
      '--head=feat/x',
    ]);
    assert.deepEqual(parsed, {
      dryRun: true,
      json: true,
      help: false,
      title: 'chore: add gate',
      body: undefined,
      bodyFile: 'notes.md',
      base: 'release',
      head: 'feat/x',
    });

    assert.throws(() => parseArgs(['--body', 'a', '--body-file', 'b']), /both --body and --body-file/);
    assert.throws(() => parseArgs(['--bogus']), /Unknown option/);
    assert.throws(() => parseArgs(['--title']), /Missing value/);
    assert.throws(() => parseArgs(['--head=--upload-pack=x']), /cannot start with "-"/);
    assert.throws(() => parseArgs(['--head', '-bad']), /cannot start with "-"/);
    assert.throws(() => parseArgs(['--base=-bad']), /cannot start with "-"/);
  });

  it('accepts only the owner User account', () => {
    assert.equal(validateUser({ login: EXPECTED_LOGIN, type: 'User' }).ok, true);
    assert.equal(validateUser({ login: EXPECTED_LOGIN, type: 'Bot' }).ok, false);
    assert.equal(validateUser({ login: 'some-app[bot]', type: 'Bot' }).ok, false);
    assert.equal(validateUser({ login: 'other-user', type: 'User' }).ok, false);
    assert.equal(validateUser(null).ok, false);
  });

  it('parses unit/record separated commit logs including multiline bodies', () => {
    const raw = [
      'aaa1111\x1fOwner\x1f' + EXPECTED_EMAIL + '\x1fOwner\x1f' + EXPECTED_EMAIL + '\x1ffix(a): first\n\nline two\n\x1e',
      'bbb2222\x1fOwner\x1f' + EXPECTED_EMAIL + '\x1fOwner\x1f' + EXPECTED_EMAIL + '\x1fchore(b): second\n\x1e',
    ].join('');
    const commits = parseCommitLog(raw);
    assert.equal(commits.length, 2);
    assert.equal(commits[0]?.sha, 'aaa1111');
    assert.match(commits[0]?.message ?? '', /line two/);
    assert.equal(commits[1]?.sha, 'bbb2222');

    // Also accept newline-separated fields (resilient to wrappers that cap single-line git log output).
    const wrappedRaw = `ccc3333\x1f\nOwner\x1f\n${EXPECTED_EMAIL}\x1f\nOwner\x1f\n${EXPECTED_EMAIL}\x1f\nchore(c): wrapped\n\x1e\n`;
    const wrappedCommits = parseCommitLog(wrappedRaw);
    assert.equal(wrappedCommits.length, 1);
    assert.equal(wrappedCommits[0]?.authorEmail, EXPECTED_EMAIL);
    assert.equal(wrappedCommits[0]?.committerEmail, EXPECTED_EMAIL);
    assert.equal(wrappedCommits[0]?.message, 'chore(c): wrapped\n');
  });

  it('validates commit emails and rejects forbidden trailers', () => {
    const okCommit = {
      sha: 'abc1234567890',
      authorName: EXPECTED_LOGIN,
      authorEmail: EXPECTED_EMAIL,
      committerName: EXPECTED_LOGIN,
      committerEmail: EXPECTED_EMAIL,
      message: 'chore(ci): gate browser suites\n\nNo trailers here.\n',
    };
    assert.equal(validateCommits([okCommit]).ok, true);
    assert.equal(validateCommits([]).ok, false);

    const badAuthor = validateCommits([{ ...okCommit, authorEmail: PRIVATE_EMAIL }]);
    assert.equal(badAuthor.ok, false);
    assert.match(badAuthor.reason ?? '', /author email/);

    const badCommitter = validateCommits([{ ...okCommit, committerEmail: BOT_EMAIL }]);
    assert.equal(badCommitter.ok, false);
    assert.match(badCommitter.reason ?? '', /committer email/);

    const coAuthorMsg = `fix: x\n\n${CO_AUTHOR_PREFIX} Helper Bot <${BOT_EMAIL}>\n`;
    assert.equal(findCommitTrailerViolation(coAuthorMsg), 'forbidden co-author trailer');
    assert.equal(validateCommits([{ ...okCommit, message: coAuthorMsg }]).ok, false);

    const openbotTrailer = 'fix: x\n\nAgent: open' + 'bot\n';
    assert.equal(findCommitTrailerViolation(openbotTrailer), 'forbidden bot/openbot trailer');
    assert.equal(validateCommits([{ ...okCommit, message: openbotTrailer }]).ok, false);

    const botFooter = 'fix: x\n\nGenerated with open' + 'bot\n';
    assert.equal(findCommitTrailerViolation(botFooter), 'forbidden bot/openbot attribution footer');
  });

  it('enforces clean tree and allows push drift only in dry-run with warning', () => {
    const dirty = validateBranchState({
      clean: false,
      head: 'chore/x',
      localSha: '11111111',
      remoteSha: '11111111',
      dryRun: true,
    });
    assert.equal(dirty.ok, false);

    const missingRemoteFail = validateBranchState({
      clean: true,
      head: 'chore/x',
      localSha: '11111111',
      remoteSha: '',
      dryRun: false,
    });
    assert.equal(missingRemoteFail.ok, false);
    assert.match(missingRemoteFail.nextStep ?? '', /git push -u origin chore\/x/);

    const missingRemoteDryRun = validateBranchState({
      clean: true,
      head: 'chore/x',
      localSha: '11111111',
      remoteSha: '',
      dryRun: true,
    });
    assert.equal(missingRemoteDryRun.ok, true);
    assert.equal(missingRemoteDryRun.status, 'warn');
    assert.equal(missingRemoteDryRun.warnings.length, 1);

    const staleRemoteDryRun = validateBranchState({
      clean: true,
      head: 'chore/x',
      localSha: '22222222',
      remoteSha: '11111111',
      dryRun: true,
    });
    assert.equal(staleRemoteDryRun.ok, true);
    assert.equal(staleRemoteDryRun.status, 'warn');

    const synced = validateBranchState({
      clean: true,
      head: 'chore/x',
      localSha: '11111111',
      remoteSha: '11111111',
      dryRun: false,
    });
    assert.equal(synced.ok, true);
    assert.equal(synced.status, 'pass');
    assert.equal(synced.warnings.length, 0);
  });

  it('verifies created PR author is owner and non-bot', () => {
    assert.deepEqual(
      validatePrAuthor({ author: { login: EXPECTED_LOGIN, is_bot: false } }),
      { ok: true, author: { login: EXPECTED_LOGIN, is_bot: false } },
    );
    assert.equal(validatePrAuthor({ author: { login: EXPECTED_LOGIN, is_bot: true } }).ok, false);
    assert.equal(validatePrAuthor({ author: { login: 'other', is_bot: false } }).ok, false);
    assert.equal(validatePrAuthor({ author: { login: EXPECTED_LOGIN } }).ok, false);
  });
});

function runCiFilter(eventName: string, changedFiles: string[]): Record<string, string> {
  const workflowPath = path.resolve(process.cwd(), '.github', 'workflows', 'ci.yml');
  const workflowText = fs.readFileSync(workflowPath, 'utf8');
  const startMarker = "node -e '";
  const start = workflowText.indexOf(startMarker);
  assert.ok(start !== -1, 'expected node -e classifier in ci.yml');
  const bodyStart = start + startMarker.length;
  const end = workflowText.indexOf("'\n", bodyStart);
  assert.ok(end !== -1, 'expected closing quote for classifier script');
  const rawScript = workflowText
    .slice(bodyStart, end)
    .split(/\r?\n/)
    .map((line) => line.replace(/^ {10}/, ''))
    .join('\n');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-ci-filter-'));
  const outputPath = path.join(tmpDir, 'github-output');
  fs.writeFileSync(outputPath, '', 'utf8');
  try {
    const stub = `const _cp = require("child_process"); _cp.execFileSync = (cmd, args, opts) => (cmd === "git" ? ${JSON.stringify(changedFiles.join('\n'))} : "");\n`;
    execFileSync(process.execPath, ['-e', stub + rawScript], {
      env: {
        ...process.env,
        EVENT_NAME: eventName,
        BASE_SHA: 'HEAD',
        HEAD_SHA: 'HEAD',
        GITHUB_OUTPUT: outputPath,
      },
      encoding: 'utf8',
    });
    const out: Record<string, string> = {};
    for (const line of fs.readFileSync(outputPath, 'utf8').trim().split(/\r?\n/)) {
      if (!line) continue;
      const [k = '', v = ''] = line.split('=');
      out[k] = v;
    }
    return out;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe('ci.yml path filter', () => {
  it('runs the full browser matrix for shipped design assets and skips only markdown docs', () => {
    const cssOut = runCiFilter('pull_request', ['design/css/popup.css']);
    assert.ok(Object.keys(cssOut).length > 0);
    assert.ok(
      Object.values(cssOut).every((v) => v === 'true'),
      `expected full matrix for design/css/popup.css, got ${JSON.stringify(cssOut)}`,
    );

    const fontOut = runCiFilter('pull_request', ['design/fonts/next.woff2']);
    assert.ok(
      Object.values(fontOut).every((v) => v === 'true'),
      `expected full matrix for design/fonts/next.woff2, got ${JSON.stringify(fontOut)}`,
    );

    const mdOut = runCiFilter('pull_request', ['design/README.md']);
    assert.ok(
      Object.values(mdOut).every((v) => v === 'false'),
      `expected check-only for design/README.md, got ${JSON.stringify(mdOut)}`,
    );
  });
});
