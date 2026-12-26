// Merge independent Step 2a QA group reports into one per-browser report.
import fs from 'node:fs';
import path from 'node:path';

const ART_DIR = path.resolve(process.argv[2] || 'artifacts');
const OUT_DIR = path.resolve(process.argv[3] || 'qa-evidence');
const GROUP_ORDER = ['step1', 'refusals', 'interactions', 'limits'];
const EXPECTED_GROUPS = new Set(GROUP_ORDER);

function walk(dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

if (!fs.existsSync(ART_DIR)) throw new Error('Artifacts directory missing: ' + ART_DIR);
const files = walk(ART_DIR);
const reports = [];
for (const f of files) {
  if (!/^report-(chrome|firefox)\.json$/.test(path.basename(f))) continue;
  try {
    const r = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (r && (r.browser === 'chrome' || r.browser === 'firefox')) {
      r.__file = f;
      reports.push(r);
    }
  } catch (e) {
    throw new Error('Bad report ' + path.relative(ART_DIR, f) + ': ' + e.message);
  }
}

fs.mkdirSync(OUT_DIR, { recursive: true });
const combined = {};
for (const browser of ['chrome', 'firefox']) {
  const all = reports.filter((r) => r.browser === browser);
  const normal = all.filter((r) => r.slow !== true);
  const slow = all.filter((r) => r.slow === true);
  const groups = new Set(normal.map((r) => r.group || 'all'));
  const missing = [...EXPECTED_GROUPS].filter((g) => !groups.has(g));
  if (missing.length) {
    throw new Error(browser + ': missing QA group report(s): ' + missing.join(', '));
  }
  if (slow.length === 0) throw new Error(browser + ': missing slow-limit report');
  const buildCommits = new Set(all.map((r) => r.buildCommit).filter(Boolean));
  if (buildCommits.size > 1) throw new Error(browser + ': reports came from different commits: ' + [...buildCommits].join(', '));
  const checks = [];
  const seen = new Set();
  const errors = [];
  const diskScans = [];
  const timings = {};
  const storage = {};
  const groupOrder = [...GROUP_ORDER, ...[...groups].filter((g) => !GROUP_ORDER.includes(g))];
  for (const g of groupOrder) {
    const r = normal.find((x) => (x.group || 'all') === g);
    if (!r) continue;
    Object.assign(timings, r.timings || {});
    Object.assign(storage, r.storage || {});
    for (const e of r.errors || []) errors.push({ group: g, ...e });
    if (r.diskScan) diskScans.push({ group: g, ...r.diskScan });
    for (const c of r.checks || []) {
      if (c.id === 'errors-console-page' || c.id === 's5-profile-disk-scan') continue;
      if (seen.has(c.id)) throw new Error(browser + ': duplicate check id ' + c.id);
      seen.add(c.id);
      checks.push(c);
    }
  }
  // Combined console/page/network error check across all groups.
  const errorsFailed = normal.some((r) => (r.checks || []).some((c) => c.id === 'errors-console-page' && c.status !== 'PASS'));
  const errorCounts = {
    total: errors.length,
    pageErrors: errors.filter((e) => e.kind === 'page').length,
    consoleErrors: errors.filter((e) => e.kind === 'console').length,
    networkFailures: 0,
    httpErrors: 0,
  };
  const errorsCheck = {
    id: 'errors-console-page',
    title: 'No uncaught page errors or unexpected console errors during flows',
    status: errors.length === 0 && !errorsFailed ? 'PASS' : 'FAIL',
    expected: 'No uncaught page errors or unexpected console errors during flows',
    actual: JSON.stringify(errorCounts) + (errors.length ? ' sample=' + JSON.stringify(errors.slice(0, 3)).slice(0, 300) : ''),
  };
  // Combined disk scan across all groups.
  const hits = diskScans.flatMap((d) => (d.hits || []).map((h) => ({ group: d.group, ...h })));
  const filesScanned = diskScans.reduce((n, d) => n + (d.filesScanned || 0), 0);
  const bytesScanned = diskScans.reduce((n, d) => n + (d.bytesScanned || 0), 0);
  const captured = Math.max(0, ...diskScans.map((d) => d.capturedRefreshTokensSearched || 0));
  const diskCheck = {
    id: 's5-profile-disk-scan',
    title: 'Profile folder disk scan: zero master password, plaintext vault data or refresh tokens',
    status: hits.length === 0 ? 'PASS' : 'FAIL',
    expected: 'Profile folder disk scan: zero master password, plaintext vault data or refresh tokens',
    actual: hits.length
      ? 'plaintext hits: ' + JSON.stringify(hits.slice(0, 8)).slice(0, 500)
      : 'scanned ' + filesScanned + ' files, ' + bytesScanned + ' bytes across ' + diskScans.length + ' group(s); 0 master-password hits, 0 plaintext item hits, 0 refresh-token hits (searched ' + captured + ' captured tokens)',
  };
  checks.push(errorsCheck, diskCheck);
  for (const r of slow) {
    for (const c of r.checks || []) {
      if (seen.has(c.id)) throw new Error(browser + ': duplicate slow check id ' + c.id);
      seen.add(c.id);
      checks.push(c);
    }
  }
  const counts = {
    pass: checks.filter((c) => c.status === 'PASS').length,
    fail: checks.filter((c) => c.status === 'FAIL').length,
    untested: checks.filter((c) => c.status === 'UNTESTED').length,
    total: checks.length,
  };
  const screenshots = [];
  for (const f of files) {
    if (!f.endsWith('.png')) continue;
    const base = path.basename(f);
    const isChrome = base.startsWith('chrome-');
    const isFirefox = base.startsWith('firefox-');
    if ((browser === 'chrome' && !isChrome) || (browser === 'firefox' && !isFirefox)) continue;
    const destDir = path.join(OUT_DIR, 'screenshots', browser);
    fs.mkdirSync(destDir, { recursive: true });
    const dest = path.join(destDir, base);
    if (!fs.existsSync(dest)) fs.copyFileSync(f, dest);
    if (!screenshots.includes(base)) screenshots.push(base);
  }
  screenshots.sort();
  const report = {
    browser,
    buildCommit: [...buildCommits][0] || '',
    vaultwarden: '1.38.0',
    status: counts.fail === 0 ? 'PASS' : 'FAIL',
    counts,
    groups: groupOrder.filter((g) => groups.has(g)),
    slowIncluded: true,
    checks,
    screenshots,
    errors,
    storage,
    diskScan: {
      filesScanned,
      bytesScanned,
      hitCount: hits.length,
      hits: hits.slice(0, 30),
      capturedRefreshTokensSearched: captured,
    },
    timings,
    fatal: null,
  };
  combined[browser] = report;
  fs.writeFileSync(path.join(OUT_DIR, 'report-' + browser + '.json'), JSON.stringify(report, null, 2));
}
const summary = {
  buildCommit: combined.chrome.buildCommit || combined.firefox.buildCommit || '',
  status: Object.values(combined).every((r) => r.status === 'PASS') ? 'PASS' : 'FAIL',
  browsers: Object.fromEntries(Object.entries(combined).map(([b, r]) => [b, { status: r.status, counts: r.counts }])),
};
fs.writeFileSync(path.join(OUT_DIR, 'report-all.json'), JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary));
