import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  detectAllowedIconMime,
  getIconStoreUsage,
  isSafeLocalIconDataUrl,
  MAX_ICON_BYTES,
  MAX_ICON_COUNT,
  MAX_ICON_DIMENSION,
  MAX_TOTAL_ICON_BYTES,
  parseIconDimensions,
  pruneOrphanIcons,
  putIconWithQuota,
  removeIconFromStore,
  toSafeIconStoreRecord,
  validateAndEncodeIcon,
  validateLocalIconSource,
  type LocalIconStore,
} from '../src/core/custom-icons.js';

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u32be(n: number): Uint8Array {
  return Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

function u32le(n: number): Uint8Array {
  return Uint8Array.of(n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff);
}

function u24le(n: number): Uint8Array {
  return Uint8Array.of(n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff);
}

function u16be(n: number): Uint8Array {
  return Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
}

function u16le(n: number): Uint8Array {
  return Uint8Array.of(n & 0xff, (n >>> 8) & 0xff);
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  return concat(u32be(data.length), utf8(type), data, new Uint8Array(4));
}

function makePng(width: number, height: number, extraData?: Uint8Array): Uint8Array {
  const sig = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
  const ihdr = concat(u32be(width), u32be(height), Uint8Array.of(8, 6, 0, 0, 0));
  const parts = [sig, makePngChunk('IHDR', ihdr)];
  if (extraData) parts.push(makePngChunk('tEXt', extraData));
  parts.push(makePngChunk('IEND', new Uint8Array(0)));
  return concat(...parts);
}

function makeJpeg(width: number, height: number, marker = 0xc0): Uint8Array {
  const soi = Uint8Array.of(0xff, 0xd8);
  const app0Payload = concat(utf8('JFIF\0'), Uint8Array.of(1, 2, 0, 0, 1, 0, 1, 0, 0));
  const app0 = concat(Uint8Array.of(0xff, 0xe0), u16be(app0Payload.length + 2), app0Payload);
  const sofPayload = concat(Uint8Array.of(8), u16be(height), u16be(width), Uint8Array.of(3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1));
  const sof = concat(Uint8Array.of(0xff, marker), u16be(sofPayload.length + 2), sofPayload);
  const eoi = Uint8Array.of(0xff, 0xd9);
  return concat(soi, app0, sof, eoi);
}

function makeWebpVp8x(width: number, height: number): Uint8Array {
  const payload = concat(Uint8Array.of(0, 0, 0, 0), u24le(width - 1), u24le(height - 1));
  const chunk = concat(utf8('VP8X'), u32le(payload.length), payload);
  return concat(utf8('RIFF'), u32le(4 + chunk.length), utf8('WEBP'), chunk);
}

function makeWebpVp8l(width: number, height: number): Uint8Array {
  const bits = (((height - 1) & 0x3fff) << 14) | ((width - 1) & 0x3fff);
  const payload = concat(Uint8Array.of(0x2f), u32le(bits));
  const chunk = concat(utf8('VP8L'), u32le(payload.length), payload, Uint8Array.of(0));
  return concat(utf8('RIFF'), u32le(4 + chunk.length), utf8('WEBP'), chunk);
}

function makeWebpVp8(width: number, height: number): Uint8Array {
  const payload = concat(
    Uint8Array.of(0x00, 0x00, 0x00), // keyframe tag (bit 0 = 0)
    Uint8Array.of(0x9d, 0x01, 0x2a), // VP8 start code
    u16le(width),
    u16le(height),
  );
  const chunk = concat(utf8('VP8 '), u32le(payload.length), payload);
  return concat(utf8('RIFF'), u32le(4 + chunk.length), utf8('WEBP'), chunk);
}

describe('F9: custom icon magic-byte detection & dimension parsing', () => {
  it('accepts valid PNG, JPEG, and WebP (VP8X, VP8L, VP8) headers and extracts dimensions', () => {
    const png = makePng(64, 48);
    assert.equal(detectAllowedIconMime(png), 'image/png');
    assert.deepEqual(parseIconDimensions(png, 'image/png'), { width: 64, height: 48 });

    const jpg = makeJpeg(128, 96);
    assert.equal(detectAllowedIconMime(jpg), 'image/jpeg');
    assert.deepEqual(parseIconDimensions(jpg, 'image/jpeg'), { width: 128, height: 96 });

    const jpgProgressive = makeJpeg(32, 32, 0xc2);
    assert.deepEqual(parseIconDimensions(jpgProgressive, 'image/jpeg'), { width: 32, height: 32 });

    const vp8x = makeWebpVp8x(256, 128);
    assert.equal(detectAllowedIconMime(vp8x), 'image/webp');
    assert.deepEqual(parseIconDimensions(vp8x, 'image/webp'), { width: 256, height: 128 });

    const vp8l = makeWebpVp8l(80, 40);
    assert.equal(detectAllowedIconMime(vp8l), 'image/webp');
    assert.deepEqual(parseIconDimensions(vp8l, 'image/webp'), { width: 80, height: 40 });

    const vp8 = makeWebpVp8(100, 100);
    assert.equal(detectAllowedIconMime(vp8), 'image/webp');
    assert.deepEqual(parseIconDimensions(vp8, 'image/webp'), { width: 100, height: 100 });
  });

  it('rejects SVG, XML, HTML, GIF, ICO, scripts, and empty/tiny payloads', () => {
    const badInputs = [
      new Uint8Array(0),
      utf8('tiny'),
      utf8('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'),
      utf8('<?xml version="1.0"?><svg></svg>'),
      utf8('<!DOCTYPE html><html><body>x</body></html>'),
      utf8('<script>fetch("https://evil.test")</script>'),
      utf8('GIF89a\x01\x00\x01\x00\x00\x00\x00;'),
      Uint8Array.of(0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00),
    ];
    for (const input of badInputs) {
      assert.equal(detectAllowedIconMime(input), null);
      const res = validateAndEncodeIcon(input);
      assert.equal(res.ok, false);
    }
  });
});

describe('F9: validateAndEncodeIcon security & quota enforcement', () => {
  it('encodes valid PNG/JPEG/WebP into strictly canonical base64 data URLs', () => {
    const png = makePng(32, 32);
    const res = validateAndEncodeIcon(png, 'IMAGE/PNG');
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.mime, 'image/png');
      assert.equal(res.width, 32);
      assert.equal(res.height, 32);
      assert.equal(res.bytesLength, png.length);
      assert.match(res.dataUrl, /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/);
      assert.equal(isSafeLocalIconDataUrl(res.dataUrl), true);
      const decoded = Buffer.from(res.dataUrl.split(',')[1] ?? '', 'base64');
      assert.deepEqual(new Uint8Array(decoded), png);
    }

    const jpgRes = validateAndEncodeIcon(makeJpeg(16, 16), 'image/jpeg');
    assert.equal(jpgRes.ok, true);
    if (jpgRes.ok) {
      assert.match(jpgRes.dataUrl, /^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/);
    }

    const webpRes = validateAndEncodeIcon(makeWebpVp8x(24, 24), 'image/webp');
    assert.equal(webpRes.ok, true);
    if (webpRes.ok) {
      assert.match(webpRes.dataUrl, /^data:image\/webp;base64,[A-Za-z0-9+/]+={0,2}$/);
    }
  });

  it('rejects spoofed declaredMime mismatches and active-content polyglots without echoing input', () => {
    const png = makePng(32, 32);
    const mismatch = validateAndEncodeIcon(png, 'image/jpeg');
    assert.deepEqual(mismatch, { ok: false, reason: 'mime_mismatch' });

    const svgDeclared = validateAndEncodeIcon(png, 'image/svg+xml');
    assert.deepEqual(svgDeclared, { ok: false, reason: 'unsupported_mime' });

    const secretMarker = 'secret-script-payload-xyz';
    const remoteDeclared = validateAndEncodeIcon(png, `https://evil.test/${secretMarker}.png`);
    assert.deepEqual(remoteDeclared, { ok: false, reason: 'remote_url_forbidden' });
    assert.equal(JSON.stringify(remoteDeclared).includes(secretMarker), false);

    // PNG carrying embedded <svg><script> polyglot text chunk.
    const polyglotPng = makePng(32, 32, utf8(`<svg onload="alert(1)"><script>${secretMarker}</script></svg>`));
    const polyRes = validateAndEncodeIcon(polyglotPng, 'image/png');
    assert.deepEqual(polyRes, { ok: false, reason: 'unsupported_mime' });
    assert.equal(JSON.stringify(polyRes).includes(secretMarker), false);
  });

  it('rejects oversized bytes, oversized dimensions, and truncated/corrupt headers', () => {
    const oversized = new Uint8Array(MAX_ICON_BYTES + 1);
    oversized.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    assert.deepEqual(validateAndEncodeIcon(oversized), { ok: false, reason: 'too_large' });

    assert.deepEqual(validateAndEncodeIcon(makePng(MAX_ICON_DIMENSION + 1, 64)), {
      ok: false,
      reason: 'invalid_dimensions',
    });
    assert.deepEqual(validateAndEncodeIcon(makeJpeg(64, MAX_ICON_DIMENSION + 1)), {
      ok: false,
      reason: 'invalid_dimensions',
    });
    assert.deepEqual(validateAndEncodeIcon(makeWebpVp8x(512, 512)), {
      ok: false,
      reason: 'invalid_dimensions',
    });

    // Truncated PNG (missing IEND).
    const fullPng = makePng(32, 32);
    assert.deepEqual(validateAndEncodeIcon(fullPng.slice(0, 33)), {
      ok: false,
      reason: 'invalid_header',
    });

    // PNG with trailing garbage after IEND.
    const trailingPng = concat(fullPng, utf8('extra'));
    assert.deepEqual(validateAndEncodeIcon(trailingPng), {
      ok: false,
      reason: 'invalid_header',
    });

    // Truncated JPEG (SOI + APP0 only, no SOF).
    const noSofJpeg = Uint8Array.of(0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9, 0x00, 0x00);
    assert.deepEqual(validateAndEncodeIcon(noSofJpeg), { ok: false, reason: 'invalid_header' });

    // WebP with mismatched RIFF size (trailing bytes).
    const webpTrailing = concat(makeWebpVp8x(32, 32), Uint8Array.of(1, 2, 3, 4));
    assert.deepEqual(validateAndEncodeIcon(webpTrailing), { ok: false, reason: 'unsupported_mime' });
  });

  it('enforces total byte and count quotas', () => {
    const png = makePng(32, 32);
    assert.deepEqual(
      validateAndEncodeIcon(png, 'image/png', MAX_TOTAL_ICON_BYTES - png.length + 1, 0),
      { ok: false, reason: 'quota_bytes_exceeded' },
    );
    assert.deepEqual(validateAndEncodeIcon(png, 'image/png', 0, MAX_ICON_COUNT), {
      ok: false,
      reason: 'quota_count_exceeded',
    });
  });
});

describe('F9: local icon store record, remote URL refusal, and quota eviction', () => {
  it('refuses remote URLs and non-raster data URLs in validateLocalIconSource and toSafeIconStoreRecord', () => {
    for (const bad of [
      'https://example.test/favicon.ico',
      'http://example.test/icon.png',
      '//cdn.example.test/icon.png',
      'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
      'data:text/html;base64,PGh0bWw+',
      'javascript:alert(1)',
      'data:image/png;charset=utf-8;base64,AAAA',
    ]) {
      assert.equal(isSafeLocalIconDataUrl(bad), false);
      assert.equal(validateLocalIconSource(bad).ok, false);
    }

    assert.deepEqual(validateLocalIconSource('https://example.test/favicon.png'), {
      ok: false,
      reason: 'remote_url_forbidden',
    });

    const valid = validateAndEncodeIcon(makePng(32, 32), 'image/png');
    assert.equal(valid.ok, true);
    if (!valid.ok) return;

    assert.deepEqual(
      toSafeIconStoreRecord('item-1', { ...valid, dataUrl: 'https://evil.test/x.png' }),
      { ok: false, reason: 'remote_url_forbidden' },
    );
    assert.deepEqual(
      toSafeIconStoreRecord('item-1', { ...valid, mime: 'image/jpeg' }),
      { ok: false, reason: 'mime_mismatch' },
    );
    assert.deepEqual(toSafeIconStoreRecord('bad\nid', valid), {
      ok: false,
      reason: 'invalid_item_id',
    });
  });

  it('supports quota-enforced put, oldest-first eviction, remove, and orphan pruning', () => {
    const pngA = makePng(16, 16);
    const pngB = makePng(24, 24);
    const pngC = makePng(32, 32);

    const encA = validateAndEncodeIcon(pngA, 'image/png');
    const encB = validateAndEncodeIcon(pngB, 'image/png');
    const encC = validateAndEncodeIcon(pngC, 'image/png');
    assert.ok(encA.ok && encB.ok && encC.ok);

    const recA = toSafeIconStoreRecord('a', encA, 100);
    const recB = toSafeIconStoreRecord('b', encB, 200);
    const recC = toSafeIconStoreRecord('c', encC, 300);
    assert.ok(recA.ok && recB.ok && recC.ok);

    let store: LocalIconStore = {};
    const p1 = putIconWithQuota(store, recA.record, { maxCount: 2 });
    assert.ok(p1.ok);
    store = p1.store;

    const p2 = putIconWithQuota(store, recB.record, { maxCount: 2 });
    assert.ok(p2.ok);
    store = p2.store;
    assert.deepEqual(getIconStoreUsage(store), {
      totalBytes: pngA.length + pngB.length,
      count: 2,
    });

    // Without evictOldest, inserting a 3rd item fails.
    assert.deepEqual(putIconWithQuota(store, recC.record, { maxCount: 2 }), {
      ok: false,
      reason: 'quota_count_exceeded',
    });

    // With evictOldest, oldest item ('a') is evicted cleanly.
    const p3 = putIconWithQuota(store, recC.record, { maxCount: 2, evictOldest: true });
    assert.ok(p3.ok);
    assert.deepEqual(p3.evictedIds, ['a']);
    assert.deepEqual(Object.keys(p3.store).sort(), ['b', 'c']);

    // Removal and orphan pruning are immutable.
    const removed = removeIconFromStore(p3.store, 'b');
    assert.deepEqual(Object.keys(removed), ['c']);
    assert.deepEqual(Object.keys(p3.store).sort(), ['b', 'c']);

    const pruned = pruneOrphanIcons(p3.store, new Set(['c']));
    assert.deepEqual(pruned.removedIds, ['b']);
    assert.deepEqual(Object.keys(pruned.store), ['c']);
  });
});
