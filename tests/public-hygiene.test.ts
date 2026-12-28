import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../scripts/check-public-hygiene.mjs';

describe('public hygiene scanner', () => {
  it('flags local home paths, review labels, private docs, co-author trailers, and real-domain emails without echoing them', () => {
    const unixPath = ['', 'home', 'jdoe', 'project', 'file.ts'].join('/');
    const macPath = ['', 'Users', 'jdoe', 'project', 'file.ts'].join('/');
    const winPath = ['C:', 'Users', 'jdoe', 'project', 'file.ts'].join('\\');
    const reviewTag = 'P' + '1-1';
    const reviewRound = 'Delta ' + 'Review 3';
    const privateDoc = 'brief-' + '2d2.md';
    const coAuthor = 'Co-' + 'Authored-By: Test User';
    const realEmail = 'person' + '@' + 'company-real.com';

    const cases: Array<[string, string]> = [
      [unixPath, 'local-home-path'],
      [macPath, 'local-home-path'],
      [winPath, 'local-home-path'],
      [`// fix ${reviewTag}`, 'review-label'],
      [`// see ${reviewRound}`, 'review-label'],
      [`// read ${privateDoc}`, 'private-doc-ref'],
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

  it('allows generic placeholder paths and RFC 2606 example/test emails', () => {
    const clean = [
      'const u = "file:///home/user/test.html";',
      'const e1 = "alice@example.test";',
      'const e2 = "mira@holt.example";',
      'const e3 = "you@example.com";',
    ].join('\n');

    assert.deepEqual(scanText(clean, 'clean.ts'), []);
  });
});
