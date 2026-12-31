import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  auditVaultHealth,
  classifyWeakPassword,
  HIBP_RANGE_URL,
  hibpPrefixAndSuffix,
  parseHibpRangeResponse,
  passwordFingerprint,
  sha1HexUpper,
} from '../src/core/health.js';
import {
  checkHibpOptIn,
  createHibpPrefixCache,
} from '../src/background/health.js';

describe('password health local audit engine', () => {
  it('classifies weak passwords across length, diversity, repetition, sequence, common pattern, username, and domain', () => {
    assert.ok(classifyWeakPassword('Short!1a').includes('too_short'));
    assert.ok(classifyWeakPassword('abcdefghijkl').includes('low_diversity'));
    assert.ok(classifyWeakPassword('123456789012').includes('low_diversity'));
    assert.ok(classifyWeakPassword('aaaaBB11!!cc').includes('repeated_chars'));
    assert.ok(classifyWeakPassword('abababababab').includes('repeated_chars'));
    assert.ok(classifyWeakPassword('Abcd1234!xyz').includes('sequential'));
    assert.ok(classifyWeakPassword('Qwerty99!abc').includes('sequential'));
    assert.ok(classifyWeakPassword('MyPassword1!').includes('common_pattern'));
    assert.ok(
      classifyWeakPassword('Mira.Holt!99A', { username: 'mira.holt@example.test' }).includes(
        'matches_username',
      ),
    );
    assert.ok(
      classifyWeakPassword('Northstar!99X', { uris: ['https://app.northstar.example/login'] }).includes(
        'matches_domain',
      ),
    );

    // Long multi-word passphrase and strong random password pass cleanly.
    assert.deepEqual(classifyWeakPassword('correct-horse-battery-staple-42'), []);
    assert.deepEqual(classifyWeakPassword('V9!kP2#mQ7$xL4@zR8'), []);
  });

  it('groups reused passwords by SHA-256 fingerprint, flags old dates, tracks noTotp separately, and leaks zero plaintext', () => {
    const nowMs = Date.parse('2027-01-01T00:00:00.000Z');
    const sharedSecret = 'Shared!Secret98#ZxQ';
    const weakSecret = 'short1!';
    const freshSecret = 'Unique!Fresh77#KmN2';

    const report = auditVaultHealth(
      [
        {
          id: 'i-1',
          password: sharedSecret,
          passwordRevisionDate: '2025-12-31T00:00:00.000Z', // 366 days old
          hasTotp: false,
        },
        {
          id: 'i-2',
          password: sharedSecret,
          revisionDate: '2026-01-02T00:00:00.000Z', // 364 days old
          hasTotp: true,
        },
        {
          id: 'i-3',
          password: weakSecret,
          passwordRevisionDate: 'not-a-date',
          hasTotp: false,
        },
        {
          id: 'i-4',
          password: freshSecret,
          passwordRevisionDate: '2027-02-01T00:00:00.000Z', // future date ignored
          hasTotp: true,
        },
        { id: 'i-5', password: '', hasTotp: false },
        { id: 'i-6', password: sharedSecret, deleted: true, hasTotp: false },
      ],
      { nowMs },
    );

    assert.equal(report.scannedCount, 4);
    assert.deepEqual(report.weakIds, ['i-3']);
    assert.deepEqual(report.reusedGroups, [
      { fingerprint: passwordFingerprint(sharedSecret), itemIds: ['i-1', 'i-2'] },
    ]);
    assert.deepEqual(report.oldIds, ['i-1']);
    assert.deepEqual(report.noTotpIds, ['i-1', 'i-3']);
    assert.deepEqual(report.summary, {
      scannedCount: 4,
      weakCount: 1,
      reusedItemCount: 2,
      reusedGroupCount: 1,
      oldCount: 1,
      noTotpCount: 2,
    });

    const json = JSON.stringify(report);
    assert.doesNotMatch(json, /Shared!Secret98#ZxQ|short1!|Unique!Fresh77#KmN2/);
  });

  it('prefers passwordRevisionDate over revisionDate and respects custom oldAfterDays', () => {
    const nowMs = Date.parse('2027-01-01T00:00:00.000Z');
    const report = auditVaultHealth(
      [
        {
          id: 'a',
          password: 'Unique!Strong77#KmN1',
          passwordRevisionDate: '2026-12-01T00:00:00.000Z', // 31 days
          revisionDate: '2020-01-01T00:00:00.000Z',
        },
        {
          id: 'b',
          password: 'Unique!Strong77#KmN2',
          passwordRevisionDate: '2026-09-01T00:00:00.000Z', // 122 days
        },
      ],
      { nowMs, oldAfterDays: 90 },
    );
    assert.deepEqual(report.oldIds, ['b']);
  });
});

describe('HIBP k-anonymity helpers & opt-in background checker', () => {
  it('computes standard SHA-1 upper hex and 5-char prefix/35-char suffix split', () => {
    const full = sha1HexUpper('password');
    assert.equal(full, '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
    assert.deepEqual(hibpPrefixAndSuffix('password'), {
      prefix: '5BAA6',
      suffix: '1E4C9B93F3F0682250B6CF8331B7EE68FD8',
    });
  });

  it('parses range responses, ignores padded zero-count entries, and rejects malformed bodies', () => {
    const { suffix } = hibpPrefixAndSuffix('password');
    const body = [
      '00000000000000000000000000000000001:0',
      'junk-line',
      `${suffix}:9545824`,
      'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0',
    ].join('\r\n');
    assert.equal(parseHibpRangeResponse(body, suffix), 9545824);
    assert.equal(parseHibpRangeResponse(`${suffix}:0\n`, suffix), 0);
    assert.equal(parseHibpRangeResponse('00000000000000000000000000000000001:5\n', suffix), 0);
    assert.equal(parseHibpRangeResponse('not-valid-at-all', suffix), null);
    assert.equal(parseHibpRangeResponse('', suffix), null);
    assert.equal(parseHibpRangeResponse(body, 'BAD'), null);
  });

  it('hard-refuses with zero fetch calls when optIn is false', async () => {
    let calls = 0;
    const res = await checkHibpOptIn([{ id: '1', password: 'password' }], {
      optIn: false,
      fetchFn: async () => {
        calls++;
        throw new Error('must never be called');
      },
    });
    assert.deepEqual(res, { skipped: true, reason: 'opt_in_required', results: {} });
    assert.equal(calls, 0);
  });

  it('sends only 5-char SHA-1 prefix with Add-Padding: true, deduplicates prefixes, and caches with TTL/bounds', async () => {
    let nowMs = 1_000;
    const cache = createHibpPrefixCache(2, 10_000, () => nowMs);
    const seenRequests: Array<{ url: string; headers: Record<string, string>; method: string }> = [];
    const { prefix, suffix } = hibpPrefixAndSuffix('password');
    const fullHash = sha1HexUpper('password');
    const paddedSuffix = '11111111111111111111111111111111111';

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenRequests.push({ url, headers, method: init?.method ?? 'GET' });
      return new Response(`${suffix}:42\r\n${paddedSuffix}:0\r\n`, { status: 200 });
    };

    const res1 = await checkHibpOptIn(
      [
        { id: 'hit-1', password: 'password' },
        { id: 'hit-2', password: 'password' },
      ],
      { optIn: true, fetchFn: mockFetch, cache },
    );
    assert.equal(res1.skipped, false);
    if (!res1.skipped) {
      assert.equal(res1.requestsMade, 1);
      assert.equal(res1.cacheHits, 0);
      assert.deepEqual(res1.results['hit-1'], { breached: true, count: 42 });
      assert.deepEqual(res1.results['hit-2'], { breached: true, count: 42 });
    }
    assert.equal(seenRequests.length, 1);
    assert.equal(seenRequests[0]!.url, `${HIBP_RANGE_URL}${prefix}`);
    assert.equal(seenRequests[0]!.method, 'GET');
    assert.equal(seenRequests[0]!.headers['Add-Padding'], 'true');
    const reqPath = new URL(seenRequests[0]!.url).pathname;
    assert.equal(reqPath, `/range/${prefix}`);
    assert.ok(!reqPath.includes(fullHash));
    assert.ok(!reqPath.toLowerCase().includes('password'));

    // Cache hit within TTL => zero additional fetches.
    const res2 = await checkHibpOptIn([{ id: 'cached', password: 'password' }], {
      optIn: true,
      fetchFn: mockFetch,
      cache,
    });
    assert.equal(res2.skipped, false);
    if (!res2.skipped) {
      assert.equal(res2.requestsMade, 0);
      assert.equal(res2.cacheHits, 1);
      assert.deepEqual(res2.results.cached, { breached: true, count: 42 });
    }
    assert.equal(seenRequests.length, 1);

    // TTL expiry triggers re-fetch.
    nowMs += 10_001;
    await checkHibpOptIn([{ id: 'expired', password: 'password' }], {
      optIn: true,
      fetchFn: mockFetch,
      cache,
    });
    assert.equal(seenRequests.length, 2);

    // Max-size eviction keeps cache bounded to 2 entries.
    cache.set('AAAAA', `${paddedSuffix}:0`);
    cache.set('BBBBB', `${paddedSuffix}:0`);
    assert.equal(cache.size(), 2);
  });

  it('ignores padded zero-count responses and fails closed on malformed, HTTP error, network error, and timeout', async () => {
    const cache = createHibpPrefixCache();
    const { suffix } = hibpPrefixAndSuffix('Unique!PaddedDemo99#');

    const padRes = await checkHibpOptIn([{ id: 'pad', password: 'Unique!PaddedDemo99#' }], {
      optIn: true,
      cache,
      fetchFn: async () => new Response(`${suffix}:0\r\n`, { status: 200 }),
    });
    assert.equal(padRes.skipped, false);
    if (!padRes.skipped) assert.deepEqual(padRes.results.pad, { breached: false, count: 0 });

    const malCache = createHibpPrefixCache();
    const malRes = await checkHibpOptIn([{ id: 'mal', password: 'Unique!MalDemo99#' }], {
      optIn: true,
      cache: malCache,
      fetchFn: async () => new Response('corrupted body', { status: 200 }),
    });
    assert.equal(malRes.skipped, false);
    if (!malRes.skipped) assert.deepEqual(malRes.results.mal, { breached: false, count: 0, error: 'malformed' });
    assert.equal(malCache.size(), 0);

    const httpRes = await checkHibpOptIn([{ id: 'http', password: 'Unique!HttpDemo99#' }], {
      optIn: true,
      cache: malCache,
      fetchFn: async () => new Response('rate limit', { status: 429 }),
    });
    assert.equal(httpRes.skipped, false);
    if (!httpRes.skipped) assert.deepEqual(httpRes.results.http, { breached: false, count: 0, error: 'http' });
    assert.equal(malCache.size(), 0);

    const netSecret = 'Unique!NetSecret99#';
    const netRes = await checkHibpOptIn([{ id: 'net', password: netSecret }], {
      optIn: true,
      fetchFn: async () => {
        throw new Error(`network down for ${netSecret}`);
      },
    });
    assert.equal(netRes.skipped, false);
    if (!netRes.skipped) assert.deepEqual(netRes.results.net, { breached: false, count: 0, error: 'network' });
    assert.ok(!JSON.stringify(netRes).includes(netSecret));

    const timeoutRes = await checkHibpOptIn([{ id: 'to', password: 'Unique!Timeout99#' }], {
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
    });
    assert.equal(timeoutRes.skipped, false);
    if (!timeoutRes.skipped) assert.deepEqual(timeoutRes.results.to, { breached: false, count: 0, error: 'timeout' });
  });
});
