import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scanBuffer, scanLockfileHosts, scanText } from '../scripts/check-public-hygiene.mjs';

describe('public hygiene scanner', () => {
  it('flags local home paths, review labels, private docs, co-author trailers, and real-domain emails without echoing them', () => {
    const unixPath = ['', 'home', 'jdoe', 'project', 'file.ts'].join('/');
    const unixHomeAtEol = ['', 'home', 'jdoe'].join('/');
    const unixHomeWord = `dir ${['', 'home', 'jdoe'].join('/')} done`;
    const macPath = ['', 'Users', 'jdoe', 'project', 'file.ts'].join('/');
    const macHomeAtEol = ['', 'Users', 'jdoe'].join('/');
    const winPath = ['C:', 'Users', 'jdoe', 'project', 'file.ts'].join('\\');
    const winHomeAtEol = ['C:', 'Users', 'jdoe'].join('\\');
    const reviewTag = 'P' + '1-1';
    const reviewTagLower = 'p' + '2-3';
    const reviewRound = 'Delta ' + 'Review 3';
    const privateDoc1 = 'brief-' + '2d2.md';
    const privateDoc2 = 'review-' + '14.md';
    const privateDoc3 = 'design-review-' + '3a.md';
    const coAuthor = 'Co-' + 'Authored-By: Test User';
    const realEmail = 'person' + '@' + 'company-real.com';

    const cases: Array<[string, string]> = [
      [unixPath, 'local-home-path'],
      [unixHomeAtEol, 'local-home-path'],
      [unixHomeWord, 'local-home-path'],
      [macPath, 'local-home-path'],
      [macHomeAtEol, 'local-home-path'],
      [winPath, 'local-home-path'],
      [winHomeAtEol, 'local-home-path'],
      [`// fix ${reviewTag}`, 'review-label'],
      [`// fix ${reviewTagLower}`, 'review-label'],
      [`// see ${reviewRound}`, 'review-label'],
      [`// read ${privateDoc1}`, 'private-doc-ref'],
      [`// read ${privateDoc2}`, 'private-doc-ref'],
      [`// read ${privateDoc3}`, 'private-doc-ref'],
      [coAuthor, 'co-author-trailer'],
      [`contact ${realEmail}`, 'non-placeholder-email'],
    ];

    for (const [sample, expectedRule] of cases) {
      const findings = scanText(sample, 'sample.ts');
      assert.ok(
        findings.some((f) => f.rule === expectedRule),
        `expected rule ${expectedRule} for synthetic input`,
      );
      const serialized = JSON.stringify(findings);
      assert.equal(serialized.includes(sample), false, 'findings must never echo matched input');
    }
  });

  it('allows generic placeholder paths, package versions, git@github.com, S0-S3 codes, and unnumbered docs', () => {
    const clean = [
      'const u1 = "file:///home/user/test.html";',
      'const u2 = "/home/dev/project/file.ts";',
      'const u3 = "/home/node";',
      'const u4 = "/home/ubuntu/work";',
      'const u5 = "/home/vscode";',
      'const e1 = "alice@example.test";',
      'const e2 = "mira@holt.example";',
      'const e3 = "you@example.com";',
      'const repo = "git@github.com:org/repo.git";',
      'const pkg1 = "esbuild@0.28.2";',
      'const pkg2 = "node@22.0";',
      'const code = "S0-1 S1-2 S2-3 S3-2";',
      'const doc1 = "review-checklist.md";',
      'const doc2 = "brief-overview.md";',
      'const doc3 = "design-review-guide.md";',
    ].join('\n');

    assert.deepEqual(scanText(clean, 'clean.ts'), []);
  });

  it('reports tracked text files containing a NUL byte instead of skipping them silently', () => {
    const buf = Buffer.from('hello\0world', 'utf8');
    const findings = scanBuffer(buf, 'utf16-or-corrupt.txt');
    assert.deepEqual(findings, [
      { file: 'utf16-or-corrupt.txt', line: 1, rule: 'nul-byte-in-text-file' },
    ]);
  });

  it('allows only https://registry.npmjs.org resolved URLs in package-lock.json', () => {
    const ok = JSON.stringify(
      {
        packages: {
          'node_modules/a': {
            resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
          },
        },
      },
      null,
      2,
    );
    assert.deepEqual(scanLockfileHosts(ok), []);

    const bad = JSON.stringify(
      {
        packages: {
          'node_modules/a': {
            resolved: 'https://registry.example.invalid/a/-/a-1.0.0.tgz',
          },
          'node_modules/b': {
            resolved: 'not-a-url',
          },
        },
      },
      null,
      2,
    );
    assert.deepEqual(
      scanLockfileHosts(bad).map((f) => f.rule),
      ['lockfile-registry-host', 'lockfile-registry-host'],
    );
  });
});

function findFixedSleepFlushHelpers(source: string): number[] {
  const declRe = /(?:(?:async\s+)?function\s+flush\b|(?:const|let)\s+flush\s*=)/g;
  const delayRe = /setTimeout\s*\([^,]+,\s*([1-9]\d*)\s*\)/;
  const lines: number[] = [];
  let m: RegExpExecArray | null;
  while ((m = declRe.exec(source)) !== null) {
    const start = m.index;
    const braceStart = source.indexOf('{', start);
    const semiEnd = source.indexOf(';', start);
    let body = '';
    if (braceStart !== -1 && (semiEnd === -1 || braceStart < semiEnd)) {
      let depth = 0;
      let i = braceStart;
      for (; i < source.length; i++) {
        if (source[i] === '{') depth++;
        else if (source[i] === '}') {
          depth--;
          if (depth === 0) {
            body = source.slice(braceStart, i + 1);
            break;
          }
        }
      }
      if (!body) body = source.slice(braceStart);
    } else if (semiEnd !== -1) {
      body = source.slice(start, semiEnd + 1);
    } else {
      body = source.slice(start);
    }
    if (delayRe.test(body)) {
      lines.push(source.slice(0, start).split('\n').length);
    }
  }
  return lines;
}

describe('test determinism guards', () => {
  it('rejects fixed-ms setTimeout flush() helpers in tests/', () => {
    const timer = 'set' + 'Timeout';
    assert.deepEqual(
      findFixedSleepFlushHelpers(`function flush() {\n  return new Promise((r) => ${timer}(r, 20));\n}`),
      [1],
    );
    assert.deepEqual(
      findFixedSleepFlushHelpers(`const flush = () => new Promise((r) => ${timer}(r, 10));`),
      [1],
    );
    assert.deepEqual(
      findFixedSleepFlushHelpers(`const flush = async () => {\n  await new Promise((r) => ${timer}(r, 0));\n};`),
      [],
    );
    assert.deepEqual(
      findFixedSleepFlushHelpers(`const flush = async () => {\n  await new Promise((r) => setImmediate(r));\n};`),
      [],
    );

    const testDir = path.join(process.cwd(), 'tests');
    const offenders: string[] = [];
    for (const entry of fs.readdirSync(testDir)) {
      if (!entry.endsWith('.ts')) continue;
      const content = fs.readFileSync(path.join(testDir, entry), 'utf8');
      for (const line of findFixedSleepFlushHelpers(content)) {
        offenders.push(`tests/${entry}:${line}`);
      }
    }
    assert.deepEqual(
      offenders,
      [],
      `Use condition-based waitFor() instead of fixed-ms setTimeout in flush(): ${offenders.join(', ')}`,
    );
  });
});
