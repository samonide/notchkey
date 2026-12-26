import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeServerUrl } from '../src/api/url.js';

describe('Server URL validation (HTTPS only except localhost)', () => {
  it('accepts HTTPS URLs and strips trailing slash', () => {
    assert.equal(normalizeServerUrl('https://vault.example.test/'), 'https://vault.example.test');
    assert.equal(
      normalizeServerUrl('https://vault.example.test:8443/sub/'),
      'https://vault.example.test:8443/sub',
    );
  });

  it('defaults bare hostnames to HTTPS', () => {
    assert.equal(normalizeServerUrl('vault.example.test'), 'https://vault.example.test');
  });

  it('allows plain HTTP only for localhost and loopback addresses', () => {
    assert.equal(normalizeServerUrl('http://localhost:8080/'), 'http://localhost:8080');
    assert.equal(normalizeServerUrl('http://127.0.0.1:18080'), 'http://127.0.0.1:18080');
    assert.equal(normalizeServerUrl('http://[::1]:8080'), 'http://[::1]:8080');
  });

  it('rejects plain HTTP for non-localhost hosts', () => {
    assert.throws(() => normalizeServerUrl('http://vault.example.test'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl('http://192.168.1.10:8080'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl('http://localhost.example.test'), /HTTPS/i);
  });

  it('rejects non-HTTP(S) schemes and empty/malformed values', () => {
    assert.throws(() => normalizeServerUrl(''), /address/i);
    assert.throws(() => normalizeServerUrl('javascript:alert(1)'), /HTTPS|address/i);
    assert.throws(() => normalizeServerUrl('file:///etc/passwd'), /HTTPS|address/i);
  });
});
