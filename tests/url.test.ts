import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeServerUrl, serverOriginPattern } from '../src/api/url.js';
import { fetchPrelogin, parseJsonOrNetworkError } from '../src/api/client.js';

describe('Server URL validation & permission patterns', () => {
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

  it('strips ports from WebExtension match patterns and preserves IPv6 loopback', () => {
    assert.equal(serverOriginPattern('https://vault.example.test:8443/sub'), 'https://vault.example.test/*');
    assert.equal(serverOriginPattern('http://127.0.0.1:18080'), 'http://127.0.0.1/*');
    assert.equal(serverOriginPattern('http://[::1]:8080'), 'http://[::1]/*');
  });

  it('rejects plain HTTP for non-localhost hosts and non-HTTP schemes', () => {
    assert.throws(() => normalizeServerUrl('http://vault.example.test'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl('http://192.168.1.10:8080'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl(''), /address/i);
    assert.throws(() => normalizeServerUrl('javascript:alert(1)'), /HTTPS|address/i);
  });
});

describe('Non-JSON server response handling', () => {
  it('throws NetworkError when response is HTML instead of JSON', async () => {
    const htmlRes = new Response('<html><body>Captive Portal Login</body></html>', {
      status: 401,
      headers: { 'Content-Type': 'text/html' },
    });
    await assert.rejects(() => parseJsonOrNetworkError(htmlRes), /NetworkError|Unexpected response/i);
  });

  it('D3: safeFetch turns raw browser fetch errors into plain user message', async () => {
    const failingFetch: typeof fetch = async () => {
      throw new TypeError('Failed to fetch');
    };
    await assert.rejects(
      () => fetchPrelogin('https://vault.example.test', 'alice@example.test', failingFetch),
      (err: unknown) =>
        err instanceof Error &&
        err.message === 'No answer. Check the address, or your VPN.' &&
        !err.message.includes('Failed to fetch'),
    );
  });
});
