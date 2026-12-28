import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SKIP_EXACT = new Set([
  'package-lock.json',
  'core/psl/public_suffix_list.dat',
  'LICENSE',
  'NOTICE',
]);

const SKIP_PREFIXES = [
  'design/LICENSE',
  'design/fonts/',
];

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico',
  '.woff', '.woff2', '.ttf', '.otf',
  '.wasm', '.bin', '.zip', '.tar', '.gz',
]);

const GENERIC_HOME_USERS = new Set([
  'user',
  'runner',
  'example',
  'test',
  'alice',
  'bob',
  'someone',
  'dev',
  'node',
  'ubuntu',
  'vscode',
]);

const ALLOWED_EMAIL_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
]);

const ALLOWED_EMAIL_TLDS = [
  '.example',
  '.test',
  '.invalid',
  '.localhost',
];

const UNIX_HOME_RE = /(?:^|[\s"'`(=[\]:\/])\/(?:home|Users)\/([A-Za-z0-9._-]+)(?=[/\s"'`)\],;:]|$)/g;
const WIN_HOME_RE = /(?:[A-Za-z]:\\Users\\|\/mnt\/[a-z]\/Users\/)([A-Za-z0-9._-]+)(?=[\\/\s"'`)\],;:]|$)/g;
const REVIEW_LABEL_RE = /\bP[0-3]-\d+\b/gi;
const REVIEW_ROUND_RE = /\b(?:Delta\s+Review|Review\s+Round|Design\s+Review)\s+\d+\b/gi;
const PRIVATE_DOC_RE = /\b(?:brief|review|design-review)-\d[A-Za-z0-9._-]*\.md\b/gi;
const CO_AUTHOR_RE = new RegExp('co-authored-' + 'by\\s*:', 'i');
const EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b/g;

function isAllowedEmail(local, domain) {
  const lowerDomain = domain.toLowerCase();
  if (local.toLowerCase() === 'git' && lowerDomain === 'github.com') return true;
  if (ALLOWED_EMAIL_DOMAINS.has(lowerDomain)) return true;
  return ALLOWED_EMAIL_TLDS.some((tld) => lowerDomain.endsWith(tld));
}

export function shouldSkipFile(relPath) {
  if (SKIP_EXACT.has(relPath)) return true;
  if (SKIP_PREFIXES.some((p) => relPath.startsWith(p))) return true;
  const ext = path.extname(relPath).toLowerCase();
  return BINARY_EXTENSIONS.has(ext);
}

/**
 * Scans a text buffer for public-repo hygiene violations.
 * Never returns the matched text so logs cannot echo private data.
 */
export function scanText(text, filePath = '<input>') {
  const findings = [];
  const lines = text.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNo = idx + 1;

    UNIX_HOME_RE.lastIndex = 0;
    let m;
    while ((m = UNIX_HOME_RE.exec(line)) !== null) {
      if (!GENERIC_HOME_USERS.has(m[1].toLowerCase())) {
        findings.push({ file: filePath, line: lineNo, rule: 'local-home-path' });
        break;
      }
    }

    WIN_HOME_RE.lastIndex = 0;
    while ((m = WIN_HOME_RE.exec(line)) !== null) {
      if (!GENERIC_HOME_USERS.has(m[1].toLowerCase())) {
        findings.push({ file: filePath, line: lineNo, rule: 'local-home-path' });
        break;
      }
    }

    REVIEW_LABEL_RE.lastIndex = 0;
    if (REVIEW_LABEL_RE.test(line)) {
      findings.push({ file: filePath, line: lineNo, rule: 'review-label' });
    }

    REVIEW_ROUND_RE.lastIndex = 0;
    if (REVIEW_ROUND_RE.test(line)) {
      findings.push({ file: filePath, line: lineNo, rule: 'review-label' });
    }

    PRIVATE_DOC_RE.lastIndex = 0;
    if (PRIVATE_DOC_RE.test(line)) {
      findings.push({ file: filePath, line: lineNo, rule: 'private-doc-ref' });
    }

    if (CO_AUTHOR_RE.test(line)) {
      findings.push({ file: filePath, line: lineNo, rule: 'co-author-trailer' });
    }

    EMAIL_RE.lastIndex = 0;
    while ((m = EMAIL_RE.exec(line)) !== null) {
      if (!isAllowedEmail(m[1], m[2])) {
        findings.push({ file: filePath, line: lineNo, rule: 'non-placeholder-email' });
        break;
      }
    }
  }

  return findings;
}

/**
 * Scans a raw file buffer for public-repo hygiene violations.
 * Reports NUL bytes in tracked text files instead of skipping them silently.
 */
export function scanBuffer(buf, filePath = '<input>') {
  if (buf.includes(0)) {
    return [{ file: filePath, line: 1, rule: 'nul-byte-in-text-file' }];
  }
  return scanText(buf.toString('utf8'), filePath);
}

/**
 * Checks that every resolved package URL in package-lock.json uses the official npm registry.
 */
export function scanLockfileHosts(text, filePath = 'package-lock.json') {
  const findings = [];
  const lines = text.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const m = lines[idx].match(/"resolved"\s*:\s*"([^"]+)"/);
    if (!m) continue;
    let host = '';
    try {
      host = new URL(m[1]).origin;
    } catch {
      findings.push({ file: filePath, line: idx + 1, rule: 'lockfile-registry-host' });
      continue;
    }
    if (host !== 'https://registry.npmjs.org') {
      findings.push({ file: filePath, line: idx + 1, rule: 'lockfile-registry-host' });
    }
  }
  return findings;
}

function runRepoScan() {
  const root = path.resolve(import.meta.dirname, '..');
  const rawList = execFileSync('git', ['ls-files', '-z'], { cwd: root });
  const files = rawList
    .toString('utf8')
    .split('\0')
    .filter(Boolean);

  const allFindings = [];
  const lockPath = path.join(root, 'package-lock.json');
  if (fs.existsSync(lockPath)) {
    allFindings.push(...scanLockfileHosts(fs.readFileSync(lockPath, 'utf8'), 'package-lock.json'));
  }
  for (const relPath of files) {
    if (shouldSkipFile(relPath)) continue;
    const absPath = path.join(root, relPath);
    if (!fs.existsSync(absPath)) continue;
    const buf = fs.readFileSync(absPath);
    const findings = scanBuffer(buf, relPath);
    allFindings.push(...findings);
  }

  if (allFindings.length > 0) {
    console.error(`Public hygiene check failed (${allFindings.length} issue(s)):`);
    for (const f of allFindings) {
      console.error(`  ${f.file}:${f.line} [${f.rule}]`);
    }
    process.exit(1);
  }

  console.log(`Public hygiene check passed (${files.length} tracked files scanned).`);
}

if (
  process.argv[1] &&
  path.basename(process.argv[1]) === 'check-public-hygiene.mjs' &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  runRepoScan();
}
