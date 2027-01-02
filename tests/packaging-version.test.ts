import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

const ROOT = process.cwd();

describe('version single-sourcing and release packaging checks', () => {
  it('derives manifest version from package.json in build.mjs without hardcoding', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(typeof pkg.version, 'string');
    assert.match(pkg.version, /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/);

    const buildSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'build.mjs'), 'utf8');
    assert.match(buildSrc, /readFileSync\(path\.join\(ROOT,\s*'package\.json'\)/);
    assert.match(buildSrc, /\bversion:\s*PKG_VERSION\b/);
    assert.doesNotMatch(buildSrc, /\bversion:\s*['"][^'"]+['"]/);
  });

  it('verifies package-release.mjs enforces package.json version match', () => {
    const pkgScript = fs.readFileSync(path.join(ROOT, 'scripts', 'package-release.mjs'), 'utf8');
    assert.match(pkgScript, /readFileSync\(path\.join\(ROOT,\s*'package\.json'\)/);
    assert.match(pkgScript, /manifest\.version\s*!==\s*version/);
  });

  it('keeps any built dist manifests synced with package.json', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    for (const target of ['chrome', 'firefox']) {
      const manifestPath = path.join(ROOT, 'dist', target, 'manifest.json');
      if (!fs.existsSync(manifestPath)) continue;
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      assert.equal(manifest.version, pkg.version, `${target} manifest version mismatch`);
    }
  });
});
