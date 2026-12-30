import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isNonLocalHttp, normalizeServerUrl, serverOriginPattern } from '../src/api/url.js';
import {
  AuthError,
  fetchPrelogin,
  NetworkError,
  parseJsonOrNetworkError,
  requestPasswordToken,
  ServerError,
} from '../src/api/client.js';
import { isAllowedSender } from '../src/background/security.js';

describe('Server URL validation & permission patterns (H2)', () => {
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

  it('H2: strips ports from WebExtension match patterns and preserves IPv6 loopback', () => {
    assert.equal(
      serverOriginPattern('https://vault.example.test:8443/sub'),
      'https://vault.example.test/*',
    );
    assert.equal(serverOriginPattern('http://127.0.0.1:18080'), 'http://127.0.0.1/*');
    assert.equal(serverOriginPattern('http://[::1]:8080'), 'http://[::1]/*');
  });

  it('rejects plain HTTP for non-localhost hosts and non-HTTP schemes', () => {
    assert.throws(() => normalizeServerUrl('http://vault.example.test'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl('http://192.0.2.10:8080'), /HTTPS/i);
    assert.throws(() => normalizeServerUrl(''), /address/i);
    assert.throws(() => normalizeServerUrl('javascript:alert(1)'), /HTTPS|address/i);
  });

  it('allows explicit non-local plain HTTP only when allowHttp is true', () => {
    assert.equal(
      normalizeServerUrl('http://vault.example.test/', { allowHttp: true }),
      'http://vault.example.test',
    );
    assert.equal(
      normalizeServerUrl('http://192.0.2.10:8080/sub/', { allowHttp: true }),
      'http://192.0.2.10:8080/sub',
    );
    assert.equal(
      normalizeServerUrl('http://[2001:db8::1]:8080/', { allowHttp: true }),
      'http://[2001:db8::1]:8080',
    );
    // Bare hostnames still default to HTTPS even when allowHttp is true.
    assert.equal(
      normalizeServerUrl('vault.example.test', { allowHttp: true }),
      'https://vault.example.test',
    );
    assert.throws(() => normalizeServerUrl('ftp://vault.example.test', { allowHttp: true }), /HTTPS/i);
    assert.throws(() => normalizeServerUrl('javascript:alert(1)', { allowHttp: true }), /HTTPS|address/i);
  });

  it('classifies non-local plain HTTP URLs accurately', () => {
    assert.equal(isNonLocalHttp('http://vault.example.test'), true);
    assert.equal(isNonLocalHttp('http://192.0.2.10:8080'), true);
    assert.equal(isNonLocalHttp('http://[2001:db8::1]:8080'), true);
    assert.equal(isNonLocalHttp('http://localhost:8080'), false);
    assert.equal(isNonLocalHttp('http://127.0.0.1:8080'), false);
    assert.equal(isNonLocalHttp('http://[::1]:8080'), false);
    assert.equal(isNonLocalHttp('https://vault.example.test'), false);
    assert.equal(isNonLocalHttp('not-a-url'), false);
  });

  it('formats HTTP origin patterns without ports for domains, IPv4, and IPv6', () => {
    assert.equal(serverOriginPattern('http://vault.example.test:8080/sub'), 'http://vault.example.test/*');
    assert.equal(serverOriginPattern('http://192.0.2.10:8080'), 'http://192.0.2.10/*');
    assert.equal(serverOriginPattern('http://[2001:db8::1]:8080'), 'http://[2001:db8::1]/*');
  });
});

describe('H4: fail-closed message sender validation', () => {
  const ownId = 'ext-id-123';
  const ownOrigin = 'chrome-extension://ext-id-123/';

  it('accepts only known extension pages from our own extension ID', () => {
    assert.equal(
      isAllowedSender({ id: ownId, url: `${ownOrigin}popup.html` }, ownId, ownOrigin),
      true,
    );
    assert.equal(
      isAllowedSender(
        { id: ownId, url: `${ownOrigin}popup.html?theme=dark`, tab: { id: 1 } },
        ownId,
        ownOrigin,
      ),
      true,
    );
  });

  it('rejects missing id, wrong id, missing url, web pages, and unknown extension paths', () => {
    assert.equal(isAllowedSender({ url: `${ownOrigin}popup.html` }, ownId, ownOrigin), false);
    assert.equal(
      isAllowedSender({ id: 'other-ext', url: `${ownOrigin}popup.html` }, ownId, ownOrigin),
      false,
    );
    assert.equal(isAllowedSender({ id: ownId }, ownId, ownOrigin), false);
    assert.equal(
      isAllowedSender({ id: ownId, url: 'https://evil.example/popup.html' }, ownId, ownOrigin),
      false,
    );
    assert.equal(
      isAllowedSender({ id: ownId, url: `${ownOrigin}unknown.html` }, ownId, ownOrigin),
      false,
    );
    assert.equal(
      isAllowedSender({ id: ownId, url: `${ownOrigin}popup.html` }, undefined, ownOrigin),
      false,
    );
  });
});

describe('M3 & D3: captive portal / HTML and raw fetch error handling', () => {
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
        err.message === 'No answer. Check the address, your VPN, or that your browser trusts the server’s HTTPS certificate.' &&
        !err.message.includes('Failed to fetch'),
    );
  });

  it('R10: classifies Vaultwarden 1.38.0 errorModel/message replies, 429, disabled account, and 5xx without leaking raw text', async () => {
    const baseOpts = {
      serverUrl: 'https://vault.example.test',
      email: 'alice@example.test',
      passwordHash: 'hash',
      deviceId: 'dev-1',
    };

    // Exact Vaultwarden 1.38.0 wrong password (error and error_description are empty strings)
    const wrongPwFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          message: 'Username or password is incorrect. Try again',
          validationErrors: { '': ['Username or password is incorrect. Try again'] },
          errorModel: { message: 'Username or password is incorrect. Try again', object: 'error' },
          error: '',
          error_description: '',
          object: 'error',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );
    await assert.rejects(
      () => requestPasswordToken(baseOpts, wrongPwFetch),
      (err: unknown) =>
        err instanceof AuthError && err.message === 'Email or master password is wrong.',
    );

    // Exact Vaultwarden 1.38.0 wrong TOTP (includes server time and IP that must NOT be shown)
    const wrongTotpFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          message: 'Invalid TOTP code! Server time: 2026-12-26 12:41:24 UTC IP: 172.18.0.1',
          errorModel: {
            message: 'Invalid TOTP code! Server time: 2026-12-26 12:41:24 UTC IP: 172.18.0.1',
            object: 'error',
          },
          error: '',
          error_description: '',
          object: 'error',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );
    await assert.rejects(
      () => requestPasswordToken({ ...baseOpts, twoFactorCode: '000000' }, wrongTotpFetch),
      (err: unknown) =>
        err instanceof AuthError &&
        err.message === 'That code did not work. Try the current 6-digit code.' &&
        !err.message.includes('172.18.0.1') &&
        !err.message.includes('UTC'),
    );

    // Disabled account
    const disabledFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          message: 'This user has been disabled',
          errorModel: { message: 'This user has been disabled', object: 'error' },
          error: '',
          error_description: '',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );
    await assert.rejects(
      () => requestPasswordToken(baseOpts, disabledFetch),
      (err: unknown) => err instanceof AuthError && /disabled/i.test(err.message),
    );

    // 429 rate limit (even plain-text proxy reply) -> ServerError, never NetworkError/AuthError
    const rateLimitFetch: typeof fetch = async () =>
      new Response('Too Many Requests', { status: 429, headers: { 'Content-Type': 'text/plain' } });
    await assert.rejects(
      () => requestPasswordToken(baseOpts, rateLimitFetch),
      (err: unknown) =>
        err instanceof ServerError &&
        !(err instanceof NetworkError) &&
        /too many tries/i.test(err.message),
    );

    // 502 server fault -> ServerError, never NetworkError/AuthError
    const serverFaultFetch: typeof fetch = async () =>
      new Response('<html>502 Bad Gateway</html>', {
        status: 502,
        headers: { 'Content-Type': 'text/html' },
      });
    await assert.rejects(
      () => requestPasswordToken(baseOpts, serverFaultFetch),
      (err: unknown) =>
        err instanceof ServerError &&
        !(err instanceof NetworkError) &&
        /server had a problem/i.test(err.message),
    );
  });
});
