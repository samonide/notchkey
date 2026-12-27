import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { domainToASCII } from 'node:url';
import { CoreEngine } from '../src/core/engine.js';
import {
  MATCH_BASE_DOMAIN,
  MATCH_EXACT,
  MATCH_HOST,
  MATCH_NEVER,
  MATCH_REGEX,
  MATCH_STARTS_WITH,
  normalizeMatchType,
  parsePageUrl,
  parseSavedUri,
  STRENGTH_BASE_DOMAIN,
  STRENGTH_EXACT,
  STRENGTH_HOST,
  STRENGTH_NONE,
} from '../src/core/url-parts.js';
import {
  encodeItemsBuffer,
  encodePageBuffer,
  type CoreItemInput,
} from '../src/core/wire.js';
import {
  loadReferencePsl,
  refQueryMatchingOnly,
  refRegistrableDomain,
  type RefItem,
} from './core-reference.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const PSL_DAT_PATH = path.join(ROOT, 'core', 'psl', 'public_suffix_list.dat');
const PSL_TEST_PATH = path.join(ROOT, 'tests', 'fixtures', 'test_psl.txt');
const WASM_PATH = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');
const PSL_BIN_PATH = path.join(ROOT, 'out', 'core', 'psl.bin');

const refPsl = loadReferencePsl(PSL_DAT_PATH);
const hasWasm = fs.existsSync(WASM_PATH) && fs.existsSync(PSL_BIN_PATH);

function requireWasmIfCi(): boolean {
  if (hasWasm) return true;
  if (process.env.CI === 'true') {
    assert.fail(`Missing built WASM/PSL artifacts in CI: ${WASM_PATH}, ${PSL_BIN_PATH}`);
  }
  return false;
}

function toCoreItems(items: RefItem[]): CoreItemInput[] {
  return items.map((it) => ({
    numericId: it.numericId,
    name: it.name,
    username: it.username,
    noSiteMatch: Boolean(it.noSiteMatch),
    uris: it.uris.map((u) => ({
      parsed: parseSavedUri(u.uri),
      matchType: normalizeMatchType(u.match),
    })),
  }));
}

function parseOfficialPslVectors(): Array<{ input: string | null; expected: string | null }> {
  const lines = fs.readFileSync(PSL_TEST_PATH, 'utf8').split(/\r?\n/);
  const vectors: Array<{ input: string | null; expected: string | null }> = [];
  const re = /^checkPublicSuffix\((null|'[^']*'),\s*(null|'[^']*')\);$/;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//')) continue;
    const m = re.exec(trimmed);
    assert.ok(m && m[1] !== undefined && m[2] !== undefined, `Unparsed PSL test vector line: ${trimmed}`);
    const input = m[1] === 'null' ? null : m[1].slice(1, -1);
    const expected = m[2] === 'null' ? null : m[2].slice(1, -1);
    vectors.push({ input, expected });
  }
  return vectors;
}

describe('Official Public Suffix List test vectors', () => {
  const vectors = parseOfficialPslVectors();

  it('parses all official vectors from test_psl.txt', () => {
    assert.ok(vectors.length >= 60, `Expected >= 60 vectors, got ${vectors.length}`);
  });

  it('matches official PSL test vectors in TypeScript reference and Blood WASM', async () => {
    let engine: CoreEngine | null = null;
    if (requireWasmIfCi()) {
      engine = await CoreEngine.create(
        fs.readFileSync(WASM_PATH),
        new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
      );
    }

    try {
      for (const { input, expected } of vectors) {
        const asciiInput = input === null ? '' : domainToASCII(input).toLowerCase();
        const asciiExpected = expected === null ? null : domainToASCII(expected).toLowerCase();

        // Reference check
        const refGot =
          input === null || input.startsWith('.') ? null : refRegistrableDomain(refPsl, asciiInput);
        assert.equal(refGot, asciiExpected, `TS ref PSL mismatch for input=${JSON.stringify(input)}`);

        // Blood WASM check
        if (engine) {
          const wasmInput = input === null ? '' : input.startsWith('.') ? input : asciiInput;
          const wasmGot = engine.registrableDomain(wasmInput);
          assert.equal(
            wasmGot,
            asciiExpected,
            `Blood WASM PSL mismatch for input=${JSON.stringify(input)} (ascii=${wasmInput})`,
          );
        }
      }

      // Private section check: a.github.io and b.github.io must be distinct sites, github.io is a public suffix
      assert.equal(refRegistrableDomain(refPsl, 'a.github.io'), 'a.github.io');
      assert.equal(refRegistrableDomain(refPsl, 'b.github.io'), 'b.github.io');
      assert.equal(refRegistrableDomain(refPsl, 'github.io'), null);
      if (engine) {
        assert.equal(engine.registrableDomain('a.github.io'), 'a.github.io');
        assert.equal(engine.registrableDomain('b.github.io'), 'b.github.io');
        assert.equal(engine.registrableDomain('github.io'), null);
      }
    } finally {
      engine?.wipe();
    }
  });
});

describe('Site matching: fixed hostile table & rules', () => {
  const vaultItems: RefItem[] = [
    {
      numericId: 1,
      name: 'GitHub Base',
      username: 'alice',
      uris: [{ uri: 'https://github.com/login', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 2,
      name: 'GitHub StartsWith',
      username: 'alice',
      uris: [{ uri: 'https://github.com', match: MATCH_STARTS_WITH }],
    },
    {
      numericId: 3,
      name: 'GitHub Host Port',
      username: 'alice',
      uris: [{ uri: 'https://github.com:8443/app', match: MATCH_HOST }],
    },
    {
      numericId: 4,
      name: 'GitHub Exact',
      username: 'alice',
      uris: [{ uri: 'https://github.com/settings?tab=keys', match: MATCH_EXACT }],
    },
    {
      numericId: 5,
      name: 'GitHub Pages A',
      username: 'alice',
      uris: [{ uri: 'https://a.github.io/app', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 6,
      name: 'UK Shop',
      username: 'bob',
      uris: [{ uri: 'https://shop.example.co.uk', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 7,
      name: 'Local IPv4',
      username: 'admin',
      uris: [{ uri: 'http://127.0.0.1:8080/admin', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 8,
      name: 'Local IPv6',
      username: 'admin',
      uris: [{ uri: 'http://[::1]:8080/admin', match: MATCH_HOST }],
    },
    {
      numericId: 9,
      name: 'Localhost',
      username: 'dev',
      uris: [{ uri: 'http://localhost:3000', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 10,
      name: 'No Scheme Default HTTPS',
      username: 'carol',
      uris: [{ uri: 'bank.example.org/login', match: null }],
    },
    {
      numericId: 11,
      name: 'Regex Only',
      username: 'dave',
      uris: [{ uri: 'https://.*\\.github\\.com', match: MATCH_REGEX }],
    },
    {
      numericId: 12,
      name: 'Never Plus Valid',
      username: 'eve',
      uris: [
        { uri: 'https://github.com', match: MATCH_NEVER },
        { uri: 'https://gist.github.com', match: MATCH_BASE_DOMAIN },
      ],
    },
    {
      numericId: 13,
      name: 'Never Only',
      username: 'frank',
      uris: [{ uri: 'https://github.com', match: MATCH_NEVER }],
    },
    {
      numericId: 14,
      name: 'Trailing Dot Saved',
      username: 'grace',
      uris: [{ uri: 'https://github.com./login', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 15,
      name: 'Failed Decrypt Item',
      username: '',
      noSiteMatch: true,
      uris: [{ uri: 'https://github.com', match: MATCH_BASE_DOMAIN }],
    },
    {
      numericId: 16,
      name: 'Other Schemes',
      username: 'heidi',
      uris: [
        { uri: 'androidapp://com.github.android', match: MATCH_BASE_DOMAIN },
        { uri: 'ssh://github.com', match: MATCH_BASE_DOMAIN },
        { uri: 'not a url ::: ///', match: MATCH_BASE_DOMAIN },
      ],
    },
  ];

  // Every hostile page URL must produce ZERO matches for GitHub (or zero matches overall)
  const hostileZeroMatchPages = [
    'https://github.com.evil.test/login',
    'https://evilgithub.com/login',
    'https://github.com@evil.test/login',
    'https://user:pass@evil.test/github.com',
    'https://evil.test/github.com',
    'https://evil.test?u=https://github.com',
    'https://evil.test#github.com',
    'https://evil.test\\github.com',
    'https://git\thub.com/login',
    'https://github.com\n.evil.test/',
    'https://g\u0456thub.com/login', // Cyrillic 'і' lookalike
    'https://xn--gthub-8sa.com/login',
    'https://a..github.com/login',
    'https://.github.com/login',
    `https://${'a'.repeat(260)}.com/`,
    'https://b.github.io/app',
    'https://github.io/app',
    'https://co.uk/',
    'https://other.co.uk/',
    'about:blank',
    'file:///etc/passwd',
    'chrome-extension://abcdefghijklmnop/popup.html',
    'moz-extension://12345678-1234-1234-1234-123456789abc/popup.html',
    'data:text/html,<h1>github.com</h1>',
    'blob:https://github.com/12345',
    'javascript:alert(1)',
  ];

  it('rejects every hostile URL and matches Blood WASM == TS reference', async () => {
    let engine: CoreEngine | null = null;
    if (requireWasmIfCi()) {
      engine = await CoreEngine.create(
        fs.readFileSync(WASM_PATH),
        new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
      );
      assert.equal(engine.buildIndex(toCoreItems(vaultItems)), true);
    }

    try {
      for (const pageUrl of hostileZeroMatchPages) {
        const refRows = refQueryMatchingOnly(refPsl, vaultItems, pageUrl, { pageOnly: true });
        assert.deepEqual(refRows, [], `TS ref unexpectedly matched hostile URL: ${pageUrl}`);
        if (engine) {
          const wasmRes = engine.query(pageUrl, '', { pageOnly: true });
          assert.ok(wasmRes, `WASM query failed for ${pageUrl}`);
          assert.deepEqual(wasmRes.rows, [], `Blood WASM unexpectedly matched hostile URL: ${pageUrl}`);
        }
      }

      // IPv4 decimal/hex/octal canonicalization: must match 127.0.0.1 (item 7), never anything else
      for (const ipPage of [
        'http://2130706433:8080/x',
        'http://0x7f000001:8080/x',
        'http://0177.0.0.1:8080/x',
      ]) {
        const refRows = refQueryMatchingOnly(refPsl, vaultItems, ipPage, { pageOnly: true });
        assert.deepEqual(refRows.map((r) => r.numericId), [7], `IPv4 canonicalization failed for ${ipPage}`);
        if (engine) {
          const wasmRes = engine.query(ipPage, '', { pageOnly: true });
          assert.ok(wasmRes);
          assert.deepEqual(wasmRes.rows, refRows);
        }
      }

      // IPv6 host + port match (item 8)
      const ipv6Ref = refQueryMatchingOnly(refPsl, vaultItems, 'http://[::1]:8080/other', {
        pageOnly: true,
      });
      assert.deepEqual(ipv6Ref.map((r) => r.numericId), [8]);
      if (engine) {
        const wasmRes = engine.query('http://[::1]:8080/other', '', { pageOnly: true });
        assert.deepEqual(wasmRes?.rows, ipv6Ref);
      }

      // Uppercase + default port normalization + exact/host/base strength ordering + Never doesn't block sibling URI
      const ghExactPage = 'https://GITHUB.COM:443/settings?tab=keys';
      const ghRef = refQueryMatchingOnly(refPsl, vaultItems, ghExactPage, { pageOnly: true });
      // Expect item 4 (Exact=3), item 2 (StartsWith=3), item 1 (Base exact host=2), item 12 (Base subdomain=1)
      // Must NOT include item 3 (port 8443), item 11 (regex), item 13 (never), item 14 (trailing dot), item 15 (failed decrypt)
      assert.deepEqual(
        ghRef.map((r) => [r.numericId, r.siteStrength]),
        [
          [4, STRENGTH_EXACT],
          [2, STRENGTH_EXACT],
          [1, STRENGTH_HOST],
          [12, STRENGTH_BASE_DOMAIN],
        ],
      );
      if (engine) {
        const wasmRes = engine.query(ghExactPage, '', { pageOnly: true });
        assert.deepEqual(wasmRes?.rows, ghRef);
      }

      // Trailing-dot symmetry: github.com. matches ONLY item 14, not items 1/2/4/12
      const tdRef = refQueryMatchingOnly(refPsl, vaultItems, 'https://github.com./login', {
        pageOnly: true,
      });
      assert.deepEqual(tdRef.map((r) => r.numericId), [14]);
      if (engine) {
        const wasmRes = engine.query('https://github.com./login', '', { pageOnly: true });
        assert.deepEqual(wasmRes?.rows, tdRef);
      }

      // HTTPS-saved login offered on HTTP page sets httpDowngrade=true (including missing scheme -> https)
      const downgradeRef = refQueryMatchingOnly(refPsl, vaultItems, 'http://bank.example.org/', {
        pageOnly: true,
      });
      assert.equal(downgradeRef.length, 1);
      assert.equal(downgradeRef[0]?.numericId, 10);
      assert.equal(downgradeRef[0]?.httpDowngrade, true);
      if (engine) {
        const wasmRes = engine.query('http://bank.example.org/', '', { pageOnly: true });
        assert.deepEqual(wasmRes?.rows, downgradeRef);
      }

      // Regex URI is not matched, and is reported as unsupportedRegex=true in full/pageFirst query
      const fullRef = refQueryMatchingOnly(refPsl, vaultItems, 'https://sub.github.com/', {
        pageFirst: true,
      });
      const regexRow = fullRef.find((r) => r.numericId === 11);
      assert.ok(regexRow);
      assert.equal(regexRow.siteStrength, STRENGTH_NONE);
      assert.equal(regexRow.unsupportedRegex, true);
      if (engine) {
        const wasmRes = engine.query('https://sub.github.com/', '', { pageFirst: true });
        assert.deepEqual(wasmRes?.rows, fullRef);
      }
    } finally {
      engine?.wipe();
    }
  });
});

describe('Seeded random differential tests (Blood WASM vs TS reference)', () => {
  function mulberry32(seed: number) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  it('agrees with TS reference across 150 seeded random page queries', async () => {
    const seed = Number(process.env.TEST_SEED ?? 20261227);
    console.log(`  [seed] matching differential test seed = ${seed}`);
    const rand = mulberry32(seed);
    const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rand() * arr.length)] as T;

    const schemes = ['https://', 'http://', ''];
    const hosts = [
      'github.com',
      'gist.github.com',
      'github.com.',
      'github.com.evil.test',
      'a.github.io',
      'b.github.io',
      'shop.example.co.uk',
      'www.example.co.uk',
      'city.kobe.jp',
      'c.kobe.jp',
      'localhost',
      '127.0.0.1',
      '[::1]',
      'intranet',
    ];
    const ports = ['', ':443', ':80', ':8443', ':3000'];
    const paths = ['', '/', '/login', '/login/oauth', '/settings?tab=1', '/settings?tab=1#top'];
    const matchTypes: Array<number | null> = [null, 0, 1, 2, 3, 4, 5, 99];

    const items: RefItem[] = [];
    for (let i = 0; i < 120; i++) {
      const uriCount = 1 + Math.floor(rand() * 3);
      const uris = [];
      for (let u = 0; u < uriCount; u++) {
        uris.push({
          uri: `${pick(schemes)}${pick(hosts)}${pick(ports)}${pick(paths)}`,
          match: pick(matchTypes),
        });
      }
      items.push({
        numericId: i + 1,
        name: `Account ${i % 15} ${pick(['Alpha', 'Beta', 'Café', 'বাংলা'])}`,
        username: `user${i}@example.test`,
        noSiteMatch: rand() < 0.08,
        uris,
      });
    }

    if (!requireWasmIfCi()) return;

    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(engine.buildIndex(toCoreItems(items)), true);
      for (let q = 0; q < 150; q++) {
        const pageScheme = rand() < 0.5 ? 'https://' : 'http://';
        const pageUrl = `${pageScheme}${pick(hosts)}${pick(ports)}${pick(paths)}`;
        const pageOnly = rand() < 0.6;
        const pageFirst = !pageOnly && rand() < 0.5;
        const refRows = refQueryMatchingOnly(refPsl, items, pageUrl, { pageOnly, pageFirst });
        const wasmRes = engine.query(pageUrl, '', { pageOnly, pageFirst });
        assert.ok(wasmRes, `WASM query failed on seed=${seed} q=${q} url=${pageUrl}`);
        assert.deepEqual(
          wasmRes.rows,
          refRows,
          `Mismatch on seed=${seed} q=${q} url=${pageUrl} pageOnly=${pageOnly} pageFirst=${pageFirst}`,
        );
      }
    } finally {
      engine.wipe();
    }
  });
});

describe('Boundary safety & memory wipe', () => {
  it('returns clean errors on malformed/truncated/huge-count/broken-UTF8 buffers', async () => {
    if (!requireWasmIfCi()) return;
    const pslBuf = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const engine = await CoreEngine.create(fs.readFileSync(WASM_PATH), pslBuf);
    try {
      // Empty input
      assert.equal(engine.rawIndexSize(new Uint8Array(0)), 0);
      assert.equal(engine.rawIndexBuild(pslBuf, new Uint8Array(0), 64), 0);

      // Huge counts (0xFFFFFFFF) with tiny buffer
      const huge = new Uint8Array(16);
      const hv = new DataView(huge.buffer);
      hv.setUint32(0, 0x4e4b494e, true);
      hv.setUint32(4, 1, true);
      hv.setUint32(8, 0xffffffff, true);
      hv.setUint32(12, 0xffffffff, true);
      assert.equal(engine.rawIndexSize(huge), 0);

      // Truncated valid buffer at every prefix length
      const validItems = encodeItemsBuffer([
        {
          numericId: 1,
          name: 'Test',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri('https://example.com/a'), matchType: 0 }],
        },
      ]);
      assert.ok(engine.rawIndexSize(validItems) >= 24);
      for (let cut = 0; cut < validItems.length; cut++) {
        assert.equal(
          engine.rawIndexSize(validItems.subarray(0, cut)),
          0,
          `Truncated items buffer of len ${cut} must fail`,
        );
      }

      // Broken UTF-8 (lone continuation byte 0x80, overlong 0xC0 0xAF, UTF-16 surrogate 0xED 0xA0 0x80)
      for (const badSeq of [
        [0x80],
        [0xc0, 0xaf],
        [0xed, 0xa0, 0x80],
        [0xf4, 0x90, 0x80, 0x80],
      ]) {
        const corrupted = new Uint8Array(validItems);
        // Overwrite "Test" bytes (offset 16 + 12 = 28)
        for (let i = 0; i < badSeq.length; i++) corrupted[28 + i] = badSeq[i] ?? 0;
        assert.equal(engine.rawIndexSize(corrupted), 0, `Broken UTF-8 ${badSeq} must be rejected`);
      }

      // Corrupt index / offsets past the end passed to nk_query
      const badIdx = new Uint8Array(64);
      const bv = new DataView(badIdx.buffer);
      bv.setUint32(0, 0x4e4b4958, true);
      bv.setUint32(4, 1, true);
      bv.setUint32(8, 1, true);
      bv.setUint32(12, 0, true);
      bv.setUint32(16, 24, true);
      bv.setUint32(20, 56, true);
      // Item 0 name_off = 999999 (past end)
      bv.setUint32(24 + 8, 999999, true);
      bv.setUint32(24 + 12, 10, true);
      assert.notEqual(
        engine.rawQuery(pslBuf, badIdx, encodePageBuffer(parsePageUrl('https://a.com')), new Uint8Array(0), 0, 64),
        0,
      );

      // Bad PSL buffer
      assert.notEqual(
        engine.rawQuery(new Uint8Array(12), badIdx, new Uint8Array(0), new Uint8Array(0), 0, 64),
        0,
      );

      // Output buffer too small (< 8 bytes)
      assert.equal(
        engine.rawQuery(pslBuf, badIdx, new Uint8Array(0), new Uint8Array(0), 0, 4),
        4,
      );

      // Engine must still be alive (no WASM trap occurred)
      assert.equal(engine.isAlive(), true);
    } finally {
      engine.wipe();
    }
  });

  it('wipes all marker strings from WASM memory on wipe()', async () => {
    if (!requireWasmIfCi()) return;
    const pslBuf = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const engine = await CoreEngine.create(fs.readFileSync(WASM_PATH), pslBuf);
    const markerName = 'marker-vault-item-987654321';
    const markerUser = 'marker-user-alpha-123456789';
    const markerHost = 'marker-host-secret.example.test';

    assert.equal(
      engine.buildIndex([
        {
          numericId: 1,
          name: markerName,
          username: markerUser,
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(`https://${markerHost}/p`), matchType: 0 }],
        },
      ]),
      true,
    );

    const memView = engine.getMemoryBufferForTest();
    assert.ok(memView);
    const hasBytes = (needle: string) =>
      Buffer.from(memView.buffer, memView.byteOffset, memView.byteLength).includes(
        Buffer.from(needle, 'utf8'),
      );

    // Markers must be present before wipe
    assert.equal(hasBytes(markerName), true, 'Expected markerName in WASM memory before wipe');
    assert.equal(hasBytes(markerUser), true, 'Expected markerUser in WASM memory before wipe');
    assert.equal(hasBytes(markerHost), true, 'Expected markerHost in WASM memory before wipe');

    engine.wipe();
    assert.equal(engine.isAlive(), false);

    // Every marker must be completely gone from the linear memory buffer after wipe
    assert.equal(hasBytes(markerName), false, 'markerName survived wipe()');
    assert.equal(hasBytes(markerUser), false, 'markerUser survived wipe()');
    assert.equal(hasBytes(markerHost), false, 'markerHost survived wipe()');
  });
});
