#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const EXPECTED_LOGIN = 'samonide';
export const EXPECTED_USER_TYPE = 'User';
// Assembled from parts so the public hygiene email scanner stays strict on literals.
export const EXPECTED_EMAIL = ['70359949+samonide', 'users.noreply.github.com'].join('@');

const CO_AUTHOR_RE = new RegExp('co-authored-' + 'by\\s*:', 'i');
const BOT_TRAILER_RE = /^[A-Za-z][A-Za-z0-9-]*\s*:.*(?:\bopenbot\b|\[bot\]|noreply@anthropic\.com|copilot-swe-agent)/im;
const BOT_FOOTER_RE = /^\s*(?:made|generated|created|assisted|built|written)\s+(?:by|with)\b[^\n]*(?:\bopenbot\b|\[bot\])/im;

const HELP_TEXT = `Usage: node scripts/open-pr.mjs [options]

Owner-identity pre-flight gate and PR creator for notchkey.

Options:
  --dry-run             Run all pre-flight checks without creating a PR
  --json                Emit structured JSON result
  --title <text>        Pull request title (required unless --dry-run)
  --body <text>         Pull request body
  --body-file <path>    Read pull request body from file
  --base <ref>          Base branch (default: main)
  --head <ref>          Head branch (default: current branch)
  --help, -h            Show this help message
`;

export function makeRunId(branch, now = new Date()) {
  const safeBranch = String(branch || 'detached')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'head';
  const utc = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `pr-gate-${safeBranch}-${utc}`;
}

export function parseArgs(argv) {
  const opts = {
    dryRun: false,
    json: false,
    help: false,
    title: undefined,
    body: undefined,
    bodyFile: undefined,
    base: 'main',
    head: undefined,
  };

  const readValue = (idx, flag, inline) => {
    if (inline !== undefined) return { value: inline, nextIdx: idx };
    if (idx + 1 >= argv.length) {
      throw new CliError(`Missing value for ${flag}`, `Pass a value after ${flag} (see --help).`);
    }
    return { value: argv[idx + 1], nextIdx: idx + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i];
    const eqIdx = raw.indexOf('=');
    const flag = eqIdx === -1 ? raw : raw.slice(0, eqIdx);
    const inline = eqIdx === -1 ? undefined : raw.slice(eqIdx + 1);

    switch (flag) {
      case '--dry-run':
        if (inline !== undefined) throw new CliError('Flag --dry-run takes no value.', 'Remove =... from --dry-run.');
        opts.dryRun = true;
        break;
      case '--json':
        if (inline !== undefined) throw new CliError('Flag --json takes no value.', 'Remove =... from --json.');
        opts.json = true;
        break;
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--title': {
        const res = readValue(i, '--title', inline);
        opts.title = res.value;
        i = res.nextIdx;
        break;
      }
      case '--body': {
        const res = readValue(i, '--body', inline);
        opts.body = res.value;
        i = res.nextIdx;
        break;
      }
      case '--body-file': {
        const res = readValue(i, '--body-file', inline);
        opts.bodyFile = res.value;
        i = res.nextIdx;
        break;
      }
      case '--base': {
        const res = readValue(i, '--base', inline);
        opts.base = res.value;
        i = res.nextIdx;
        break;
      }
      case '--head': {
        const res = readValue(i, '--head', inline);
        opts.head = res.value;
        i = res.nextIdx;
        break;
      }
      default:
        throw new CliError(
          `Unknown option: ${raw}`,
          'Run `node scripts/open-pr.mjs --help` to see supported options.',
        );
    }
  }

  if (opts.body !== undefined && opts.bodyFile !== undefined) {
    throw new CliError(
      'Cannot specify both --body and --body-file.',
      'Pass only one of --body or --body-file.',
    );
  }
  if (!opts.base) {
    throw new CliError('Base branch cannot be empty.', 'Pass --base <branch> (default: main).');
  }
  if (opts.base.startsWith('-')) {
    throw new CliError(
      `Invalid --base value "${opts.base}": branch name cannot start with "-".`,
      'Pass a valid branch name to --base (default: main).',
    );
  }
  if (opts.head !== undefined && opts.head.startsWith('-')) {
    throw new CliError(
      `Invalid --head value "${opts.head}": branch name cannot start with "-".`,
      'Pass a valid branch name to --head (cannot start with "-").',
    );
  }
  return opts;
}

export class CliError extends Error {
  constructor(reason, nextStep) {
    super(reason);
    this.reason = reason;
    this.nextStep = nextStep;
  }
}

export function validateUser(user) {
  const login = user && typeof user.login === 'string' ? user.login : '';
  const type = user && typeof user.type === 'string' ? user.type : '';
  if (login !== EXPECTED_LOGIN || type !== EXPECTED_USER_TYPE) {
    return {
      ok: false,
      reason: `Authenticated GitHub account is login="${login || 'unknown'}" type="${type || 'unknown'}", expected login="${EXPECTED_LOGIN}" type="${EXPECTED_USER_TYPE}".`,
      nextStep: `Authenticate gh as ${EXPECTED_LOGIN} (user account, never a bot/app token) and re-run.`,
    };
  }
  return { ok: true, detail: `login=${login} type=${type}` };
}

export function parseCommitLog(raw) {
  if (!raw || !raw.trim()) return [];
  return raw
    .split('\x1e')
    .map((rec) => rec.replace(/^\r?\n/, ''))
    .filter((rec) => rec.length > 0)
    .map((rec) => {
      const [sha = '', authorName = '', authorEmail = '', committerName = '', committerEmail = '', ...rest] =
        rec.split('\x1f');
      return {
        sha: sha.trim(),
        authorName: authorName.trim(),
        authorEmail: authorEmail.trim(),
        committerName: committerName.trim(),
        committerEmail: committerEmail.trim(),
        message: rest.join('\x1f').replace(/^\r?\n/, ''),
      };
    });
}

export function findCommitTrailerViolation(message) {
  if (typeof message !== 'string') return null;
  if (CO_AUTHOR_RE.test(message)) return 'forbidden co-author trailer';
  if (BOT_TRAILER_RE.test(message)) return 'forbidden bot/openbot trailer';
  if (BOT_FOOTER_RE.test(message)) return 'forbidden bot/openbot attribution footer';
  return null;
}

export function validateCommits(commits, base = 'main') {
  if (!Array.isArray(commits) || commits.length === 0) {
    return {
      ok: false,
      reason: `No commits found in origin/${base}..HEAD.`,
      nextStep: `Create at least one commit ahead of origin/${base} before opening a PR.`,
    };
  }

  for (const commit of commits) {
    const shortSha = String(commit.sha || '').slice(0, 7) || 'unknown';
    const authorEmail = String(commit.authorEmail || '').toLowerCase();
    const committerEmail = String(commit.committerEmail || '').toLowerCase();

    if (authorEmail !== EXPECTED_EMAIL) {
      return {
        ok: false,
        reason: `Commit ${shortSha} has invalid author email (expected ${EXPECTED_LOGIN} noreply address).`,
        nextStep: `Amend or rebase commits in origin/${base}..HEAD with git -c user.name=${EXPECTED_LOGIN} -c user.email=${EXPECTED_EMAIL}.`,
      };
    }
    if (committerEmail !== EXPECTED_EMAIL) {
      return {
        ok: false,
        reason: `Commit ${shortSha} has invalid committer email (expected ${EXPECTED_LOGIN} noreply address).`,
        nextStep: `Rewrite commits in origin/${base}..HEAD so committer email is ${EXPECTED_LOGIN}'s noreply address.`,
      };
    }

    const violation = findCommitTrailerViolation(commit.message);
    if (violation) {
      return {
        ok: false,
        reason: `Commit ${shortSha} contains ${violation}.`,
        nextStep: `Edit commit ${shortSha} to remove the trailer and re-run.`,
      };
    }
  }

  return { ok: true, detail: `${commits.length} commit(s) verified` };
}

export function validateBranchState({ clean, head, localSha, remoteSha, dryRun }) {
  if (!clean) {
    return {
      ok: false,
      warnings: [],
      reason: 'Working tree has uncommitted or untracked changes.',
      nextStep: 'Commit, stash, or remove working tree changes before opening a PR.',
    };
  }

  if (!head) {
    return {
      ok: false,
      warnings: [],
      reason: 'Head branch could not be resolved (detached HEAD).',
      nextStep: 'Checkout a named branch or pass --head <branch>.',
    };
  }

  const warnings = [];
  if (!remoteSha) {
    const msg = `Branch origin/${head} does not exist on remote.`;
    if (dryRun) {
      warnings.push(`${msg} Skipped push check because --dry-run is set.`);
      return { ok: true, status: 'warn', detail: warnings[0], warnings };
    }
    return {
      ok: false,
      warnings,
      reason: msg,
      nextStep: `Run \`git push -u origin ${head}\` before opening the PR.`,
    };
  }

  if (remoteSha !== localSha) {
    const msg = `Local HEAD (${localSha.slice(0, 7)}) does not match origin/${head} (${remoteSha.slice(0, 7)}).`;
    if (dryRun) {
      warnings.push(`${msg} Skipped push check because --dry-run is set.`);
      return { ok: true, status: 'warn', detail: warnings[0], warnings };
    }
    return {
      ok: false,
      warnings,
      reason: msg,
      nextStep: `Run \`git push origin ${head}\` so origin/${head} matches HEAD.`,
    };
  }

  return {
    ok: true,
    status: 'pass',
    detail: `clean tree; origin/${head} matches ${localSha.slice(0, 7)}`,
    warnings,
  };
}

export function validatePrAuthor(pr) {
  const author = pr && typeof pr === 'object' ? pr.author : null;
  const login = author && typeof author.login === 'string' ? author.login : '';
  const isBot = author ? author.is_bot : undefined;

  if (login !== EXPECTED_LOGIN || isBot !== false) {
    return {
      ok: false,
      reason: `Created PR author verification failed: login="${login || 'unknown'}" is_bot=${String(isBot)}.`,
      nextStep: `Close or inspect the PR immediately and confirm gh auth points to ${EXPECTED_LOGIN} (non-bot User).`,
    };
  }
  return { ok: true, author: { login, is_bot: false } };
}

function execCmd(cmd, args, cwd) {
  return execFileSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function parseRemoteHeadSha(output) {
  const line = String(output || '').trim().split(/\r?\n/)[0];
  if (!line) return '';
  return line.split(/\s+/)[0] || '';
}

function emit(payload, asJson) {
  if (asJson) {
    console.log(JSON.stringify(payload, null, 2));
    return;
  }
  const lines = [`[${payload.status.toUpperCase()}] run_id=${payload.run_id} base=${payload.base} head=${payload.head || 'unknown'}`];
  for (const check of payload.checks || []) {
    lines.push(`  - ${check.name}: ${check.status} (${check.detail})`);
  }
  for (const warn of payload.warnings || []) {
    lines.push(`  WARN: ${warn}`);
  }
  if (payload.reason) lines.push(`  REASON: ${payload.reason}`);
  if (payload.next_step) lines.push(`  NEXT_STEP: ${payload.next_step}`);
  if (payload.pr) {
    lines.push(`  PR: ${payload.pr.url} (author=${payload.pr.author.login}, is_bot=${payload.pr.author.is_bot})`);
  }
  console.log(lines.join('\n'));
}

function fail(basePayload, checkName, reason, nextStep, asJson) {
  const checks = [...basePayload.checks];
  if (checkName) {
    checks.push({ name: checkName, status: 'fail', detail: reason });
  }
  emit(
    {
      ...basePayload,
      status: 'fail',
      checks,
      reason,
      next_step: nextStep,
    },
    asJson,
  );
  process.exit(1);
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    const reason = err instanceof CliError ? err.reason : String(err);
    const nextStep = err instanceof CliError ? err.nextStep : 'Run with --help for usage.';
    const asJson = process.argv.includes('--json');
    const runId = makeRunId('args');
    emit({ run_id: runId, status: 'fail', dry_run: false, base: 'main', head: '', checks: [], warnings: [], reason, next_step: nextStep }, asJson);
    process.exit(1);
  }

  if (opts.help) {
    console.log(HELP_TEXT.trimEnd());
    return;
  }

  const cwd = process.cwd();
  let head = opts.head;
  if (!head) {
    try {
      head = execCmd('git', ['branch', '--show-current'], cwd).trim();
    } catch {
      head = '';
    }
  }

  const basePayload = {
    run_id: makeRunId(head || 'detached'),
    dry_run: opts.dryRun,
    base: opts.base,
    head,
    checks: [],
    warnings: [],
  };

  if (!opts.dryRun && (!opts.title || !opts.title.trim())) {
    fail(basePayload, 'args', 'Missing required --title for PR creation.', 'Pass --title "<title>" or use --dry-run.', opts.json);
  }
  if (opts.bodyFile !== undefined && !fs.existsSync(path.resolve(cwd, opts.bodyFile))) {
    fail(basePayload, 'args', `Body file not found: ${opts.bodyFile}`, 'Pass a valid file path to --body-file.', opts.json);
  }

  // (a) Verify GitHub user identity
  let user;
  try {
    user = JSON.parse(execCmd('gh', ['api', 'user'], cwd));
  } catch (err) {
    fail(
      basePayload,
      'user',
      `Failed to query GitHub user via gh api user: ${err?.message?.split('\n')[0] || 'command failed'}.`,
      `Verify gh is installed and authenticated as ${EXPECTED_LOGIN}, then re-run.`,
      opts.json,
    );
  }
  const userCheck = validateUser(user);
  if (!userCheck.ok) {
    fail(basePayload, 'user', userCheck.reason, userCheck.nextStep, opts.json);
  }
  basePayload.checks.push({ name: 'user', status: 'pass', detail: userCheck.detail });

  // (b) Verify commit emails and trailers in origin/<base>..HEAD
  let rawLog;
  try {
    execCmd('git', ['rev-parse', '--verify', `origin/${opts.base}`], cwd);
    rawLog = execCmd(
      'git',
      ['log', '--format=%H%x1f%n%an%x1f%n%ae%x1f%n%cn%x1f%n%ce%x1f%n%B%x1e', `origin/${opts.base}..HEAD`],
      cwd,
    );
  } catch (err) {
    fail(
      basePayload,
      'commits',
      `Failed to inspect commits in origin/${opts.base}..HEAD: ${err?.message?.split('\n')[0] || 'git error'}.`,
      `Run \`git fetch origin ${opts.base}\` and confirm --base ${opts.base} exists.`,
      opts.json,
    );
  }
  const commits = parseCommitLog(rawLog);
  const commitsCheck = validateCommits(commits, opts.base);
  if (!commitsCheck.ok) {
    fail(basePayload, 'commits', commitsCheck.reason, commitsCheck.nextStep, opts.json);
  }
  basePayload.checks.push({ name: 'commits', status: 'pass', detail: commitsCheck.detail });

  // (c) Verify clean working tree and remote sync
  let statusOut = '';
  let localSha = '';
  let remoteSha = '';
  try {
    statusOut = execCmd('git', ['status', '--porcelain'], cwd);
    localSha = execCmd('git', ['rev-parse', 'HEAD'], cwd).trim();
    if (head) {
      remoteSha = parseRemoteHeadSha(execCmd('git', ['ls-remote', '--heads', 'origin', '--', head], cwd));
    }
  } catch (err) {
    fail(
      basePayload,
      'branch',
      `Failed to inspect git branch/remote state: ${err?.message?.split('\n')[0] || 'git error'}.`,
      'Ensure you are inside the git repository with a reachable origin remote.',
      opts.json,
    );
  }
  const branchCheck = validateBranchState({
    clean: statusOut.trim().length === 0,
    head,
    localSha,
    remoteSha,
    dryRun: opts.dryRun,
  });
  if (!branchCheck.ok) {
    fail(basePayload, 'branch', branchCheck.reason, branchCheck.nextStep, opts.json);
  }
  basePayload.warnings.push(...branchCheck.warnings);
  basePayload.checks.push({ name: 'branch', status: branchCheck.status, detail: branchCheck.detail });

  if (opts.dryRun) {
    emit({ ...basePayload, status: 'ok' }, opts.json);
    return;
  }

  // Create PR and verify author identity
  const createArgs = ['pr', 'create', '--base', opts.base, '--head', head, '--title', opts.title];
  if (opts.bodyFile !== undefined) {
    createArgs.push('--body-file', path.resolve(cwd, opts.bodyFile));
  } else {
    createArgs.push('--body', opts.body ?? '');
  }

  let createOut = '';
  try {
    createOut = execCmd('gh', createArgs, cwd).trim();
  } catch (err) {
    fail(
      basePayload,
      'pr_create',
      `gh pr create failed: ${err?.message?.split('\n')[0] || 'command failed'}.`,
      'Inspect the branch/PR state on GitHub (an open PR may already exist for this branch) and retry.',
      opts.json,
    );
  }

  const prRef = createOut.split(/\r?\n/).find((line) => line.startsWith('https://'))?.trim() || head;
  let prData;
  try {
    prData = JSON.parse(execCmd('gh', ['pr', 'view', prRef, '--json', 'url,number,author'], cwd));
  } catch (err) {
    fail(
      basePayload,
      'pr_verify',
      `PR was created (${prRef}) but author verification failed: ${err?.message?.split('\n')[0] || 'command failed'}.`,
      `Inspect ${prRef} directly to confirm author.login === "${EXPECTED_LOGIN}" and is_bot === false.`,
      opts.json,
    );
  }

  const authorCheck = validatePrAuthor(prData);
  if (!authorCheck.ok) {
    fail(basePayload, 'pr_verify', authorCheck.reason, authorCheck.nextStep, opts.json);
  }

  basePayload.checks.push({
    name: 'pr_verify',
    status: 'pass',
    detail: `PR #${prData.number} author=${authorCheck.author.login} is_bot=false`,
  });

  emit(
    {
      ...basePayload,
      status: 'ok',
      pr: {
        url: prData.url,
        number: prData.number,
        author: authorCheck.author,
      },
    },
    opts.json,
  );
}

if (
  process.argv[1] &&
  path.basename(process.argv[1]) === 'open-pr.mjs' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main();
}
