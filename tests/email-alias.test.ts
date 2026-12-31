import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AliasError,
  catchAll,
  isValidDomain,
  isValidEmail,
  plusAddressed,
  randomAliasToken,
  randomWordEmail,
  sanitizeAliasTag,
} from '../src/core/alias.js';
import {
  createProviderAlias,
  normalizeProviderBaseUrl,
} from '../src/background/alias.js';

function makeByteSeq(bytes: number[]) {
  let idx = 0;
  return (buf: Uint8Array<ArrayBuffer>) => {
    for (let i = 0; i < buf.length; i++) {
      buf[i] = bytes[idx % bytes.length]!;
      idx++;
    }
    return buf;
  };
}

describe('local zero-network email alias generators', () => {
  it('validates domains and emails strictly', () => {
    assert.equal(isValidDomain('example.test'), true);
    assert.equal(isValidDomain('mail.sub.example.test'), true);
    assert.equal(isValidDomain('localhost'), false);
    assert.equal(isValidDomain('https://example.test'), false);
    assert.equal(isValidDomain('bad..example.test'), false);

    assert.equal(isValidEmail('mira@example.test'), true);
    assert.equal(isValidEmail('mira+shop@example.test'), true);
    assert.equal(isValidEmail('mira @example.test'), false);
    assert.equal(isValidEmail('a@b@example.test'), false);
    assert.equal(isValidEmail(`${'a'.repeat(65)}@example.test`), false);
  });

  it('uses unbiased rejection sampling (skips bytes >= 252 for base-36 tokens)', () => {
    // Bytes 252..255 must be skipped; byte 0 -> 'a', byte 26 -> '0', byte 35 -> '9'.
    const token = randomAliasToken(4, makeByteSeq([255, 254, 253, 252, 0, 26, 35, 1]));
    assert.equal(token, 'a09b');
  });

  it('builds sanitized plus-addressed aliases, replaces existing +tag, and rejects bad inputs', () => {
    assert.equal(plusAddressed('Mira@Example.TEST', 'My Shop! 2027'), 'Mira+my-shop-2027@example.test');
    assert.equal(plusAddressed('mira+old@example.test', 'news'), 'mira+news@example.test');
    const rand = plusAddressed('mira@example.test', undefined, makeByteSeq([0, 1, 2, 3]));
    assert.match(rand, /^mira\+[a-z0-9]{10}@example\.test$/);
    assert.equal(sanitizeAliasTag('  --Hello..World!!  '), 'hello.world');

    assert.throws(() => plusAddressed('+onlytag@example.test', 'x'), (e) => e instanceof AliasError && e.code === 'invalid_email');
    assert.throws(() => plusAddressed('not-an-email', 'x'), (e) => e instanceof AliasError && e.code === 'invalid_email');
    assert.throws(() => plusAddressed('mira@example.test', '!!!'), (e) => e instanceof AliasError && e.code === 'invalid_label');
    assert.throws(
      () => plusAddressed(`${'a'.repeat(60)}@example.test`, 'longtag'),
      (e) => e instanceof AliasError && e.code === 'invalid_email',
    );
  });

  it('builds catch-all and random-word aliases using CSPRNG and validates bounds', () => {
    const bare = catchAll('EXAMPLE.TEST', undefined, makeByteSeq([0, 1, 2, 3, 4]));
    assert.match(bare, /^[a-z0-9]{10}@example\.test$/);
    const prefixed = catchAll('example.test', 'Shop', makeByteSeq([26, 27, 28, 29, 30, 31]));
    assert.match(prefixed, /^shop\.[a-z0-9]{6}@example\.test$/);

    const builtin = randomWordEmail('example.test', 2, undefined, makeByteSeq([0, 1, 2, 3]));
    assert.match(builtin, /^[a-z]+\.[a-z]+\.[a-z0-9]{4}@example\.test$/);

    const customList = Array.from({ length: 1024 }, (_, i) => `word${i}`);
    const custom = randomWordEmail('example.test', 3, customList, makeByteSeq([0, 0, 0, 1]));
    assert.match(custom, /^word\d+\.word\d+\.word\d+@example\.test$/);

    assert.throws(() => catchAll('bad..domain'), (e) => e instanceof AliasError && e.code === 'invalid_domain');
    assert.throws(() => randomWordEmail('example.test', 0), (e) => e instanceof AliasError && e.code === 'invalid_options');
    assert.throws(() => randomWordEmail('example.test', 5), (e) => e instanceof AliasError && e.code === 'invalid_options');
    assert.throws(() => randomWordEmail('localhost', 2), (e) => e instanceof AliasError && e.code === 'invalid_domain');
  });
});

describe('opt-in third-party email alias adapters', () => {
  it('hard-refuses with zero fetch calls when optIn is false, apiKey missing, or baseUrl is not HTTPS', async () => {
    let calls = 0;
    const neverFetch: typeof fetch = async () => {
      calls++;
      throw new Error('must never be called');
    };

    assert.deepEqual(
      await createProviderAlias('simplelogin', { apiKey: 'sk-test' }, { optIn: false, fetchFn: neverFetch }),
      { ok: false, reason: 'opt_in_required' },
    );
    assert.deepEqual(
      await createProviderAlias('addyio', { apiKey: '   ' }, { optIn: true, fetchFn: neverFetch }),
      { ok: false, reason: 'missing_api_key' },
    );
    assert.deepEqual(
      await createProviderAlias(
        'simplelogin',
        { apiKey: 'sk-test', baseUrl: 'http://selfhosted.example.test' },
        { optIn: true, fetchFn: neverFetch },
      ),
      { ok: false, reason: 'invalid_base_url' },
    );
    assert.equal(normalizeProviderBaseUrl('relay', 'https://u:p@relay.example.test'), null);
    assert.equal(normalizeProviderBaseUrl('relay', 'https://relay.example.test?x=1'), null);
    assert.equal(normalizeProviderBaseUrl('simplelogin', 'https://sl.example.test///'), 'https://sl.example.test');
    assert.equal(calls, 0);
  });

  it('calls mocked SimpleLogin, Addy.io, and Firefox Relay adapters cleanly', async () => {
    const seen: Array<{
      url: string;
      method: string;
      headers: Record<string, string>;
      body: string;
      credentials?: RequestCredentials;
      redirect?: RequestRedirect;
      cache?: RequestCache;
    }> = [];
    const responses: Record<string, unknown> = {
      'https://sl.example.test/api/alias/random/new': { alias: 'sl.demo@sl.example.test' },
      'https://app.addy.io/api/v1/aliases': { data: { email: 'addy.demo@addy.example.test' } },
      'https://relay.firefox.com/api/v1/relayaddresses/': { full_address: 'relay.demo@relay.example.test' },
    };
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      seen.push({
        url,
        method: init?.method ?? 'GET',
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: String(init?.body ?? ''),
        credentials: init?.credentials,
        redirect: init?.redirect,
        cache: init?.cache,
      });
      return new Response(JSON.stringify(responses[url]), { status: 201 });
    };

    const sl = await createProviderAlias(
      'simplelogin',
      { apiKey: 'sl-key-demo', baseUrl: 'https://sl.example.test/', note: 'shop' },
      { optIn: true, fetchFn: mockFetch },
    );
    assert.deepEqual(sl, { ok: true, provider: 'simplelogin', alias: 'sl.demo@sl.example.test' });
    assert.equal(seen[0]!.headers.Authentication, 'sl-key-demo');
    assert.equal(seen[0]!.body, JSON.stringify({ note: 'shop' }));

    const addy = await createProviderAlias(
      'addyio',
      { apiKey: 'addy-key-demo', domain: 'EXAMPLE.TEST', note: 'news' },
      { optIn: true, fetchFn: mockFetch },
    );
    assert.deepEqual(addy, { ok: true, provider: 'addyio', alias: 'addy.demo@addy.example.test' });
    assert.equal(seen[1]!.headers.Authorization, 'Bearer addy-key-demo');
    assert.equal(seen[1]!.body, JSON.stringify({ domain: 'example.test', description: 'news' }));

    const relay = await createProviderAlias(
      'relay',
      { apiKey: 'relay-key-demo', note: 'forum' },
      { optIn: true, fetchFn: mockFetch },
    );
    assert.deepEqual(relay, { ok: true, provider: 'relay', alias: 'relay.demo@relay.example.test' });
    assert.equal(seen[2]!.headers.Authorization, 'Token relay-key-demo');
    assert.equal(seen[2]!.body, JSON.stringify({ enabled: true, description: 'forum' }));
    for (const req of seen) {
      assert.equal(req.credentials, 'omit');
      assert.equal(req.redirect, 'error');
      assert.equal(req.cache, 'no-store');
    }
  });

  it('fails closed on HTTP error, malformed payload, network error, and timeout without leaking API key', async () => {
    const secretKey = 'super-secret-alias-key-999';

    const httpRes = await createProviderAlias(
      'simplelogin',
      { apiKey: secretKey },
      { optIn: true, fetchFn: async () => new Response(`bad key ${secretKey}`, { status: 401 }) },
    );
    assert.deepEqual(httpRes, { ok: false, reason: 'http' });
    assert.ok(!JSON.stringify(httpRes).includes(secretKey));

    const badEmailRes = await createProviderAlias(
      'addyio',
      { apiKey: secretKey },
      { optIn: true, fetchFn: async () => new Response(JSON.stringify({ data: { email: 'not-email' } }), { status: 200 }) },
    );
    assert.deepEqual(badEmailRes, { ok: false, reason: 'malformed' });

    const badJsonRes = await createProviderAlias(
      'relay',
      { apiKey: secretKey },
      { optIn: true, fetchFn: async () => new Response('not-json', { status: 200 }) },
    );
    assert.deepEqual(badJsonRes, { ok: false, reason: 'malformed' });

    const netRes = await createProviderAlias(
      'relay',
      { apiKey: secretKey },
      {
        optIn: true,
        fetchFn: async () => {
          throw new Error(`failed with ${secretKey}`);
        },
      },
    );
    assert.deepEqual(netRes, { ok: false, reason: 'network' });
    assert.ok(!JSON.stringify(netRes).includes(secretKey));

    const timeoutRes = await createProviderAlias(
      'simplelogin',
      { apiKey: secretKey },
      {
        optIn: true,
        timeoutMs: 10,
        fetchFn: async (_url, init) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const e = new Error('aborted');
              e.name = 'AbortError';
              reject(e);
            });
          }),
      },
    );
    assert.deepEqual(timeoutRes, { ok: false, reason: 'timeout' });
  });
});
