import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { decryptVaultItems, type RawCipher, type UnwrappedUserKey } from '../src/crypto/vault.js';
import {
  activeLetterAt,
  buildVirtualEntries,
  BusyGate,
  esc,
  fetchStateWithRetry,
  findEntryByItemIndex,
  findVisibleSlice,
  formatItemSubtitle,
  formatSearchResultCount,
  groupItemsByTab,
  headingLetter,
  highlightMatches,
  hostEnd,
  itemTypeLabel,
  LETTERS_FROM,
  mayShowVaultItems,
  PendingSearchEnter,
  queryCoreWithRetry,
  readActiveTab,
  RequestTracker,
  resolveCoreLockedAction,
  resolveSearchListItems,
  resolveSearchListState,
  resolveSiteViewState,
  shouldBumpVisitOnScreenChange,
  shouldKeepViewOnSync,
  shouldShowRetryButton,
} from '../src/popup/home-helpers.js';
import type { BgCoreRequest, BgCoreResponse } from '../src/types/messages.js';
import type { VaultItemSummary } from '../src/types/vault.js';

describe('escaping and host display', () => {
  it('escapes HTML special characters in esc()', () => {
    assert.equal(
      esc(`<img src=x onerror="alert('1')">&`),
      '&lt;img src=x onerror=&quot;alert(&#39;1&#39;)&quot;&gt;&amp;',
    );
  });

  it('keeps the registrable tail visible in hostEnd()', () => {
    const out = hostEnd('anmeldung.serviceportal.example.test');
    assert.equal(
      out,
      '<span class="he"><span class="trunc">anmeldung.serviceportal</span><span>.example.test</span></span>',
    );
    assert.equal(
      hostEnd('github.com'),
      '<span class="he"><span class="trunc"></span><span>github.com</span></span>',
    );
    const xss = hostEnd('<script>.example');
    assert.equal(xss.includes('<script>'), false);
    assert.equal(xss.includes('&lt;script&gt;'), true);
  });
});

describe('highlightMatches', () => {
  it('returns escaped plain text when query is empty', () => {
    assert.equal(highlightMatches('<b>GitHub</b>', ''), '&lt;b&gt;GitHub&lt;/b&gt;');
  });

  it('highlights single and multiple words and merges overlaps', () => {
    assert.equal(
      highlightMatches('Acme Cloud Admin', 'acme admin'),
      '<mark>Acme</mark> Cloud <mark>Admin</mark>',
    );
    assert.equal(
      highlightMatches('foobar', 'foob obar'),
      '<mark>foobar</mark>',
    );
    assert.equal(
      highlightMatches('test-test', 'test'),
      '<mark>test</mark>-<mark>test</mark>',
    );
  });

  it('highlights Bangla Unicode text accurately', () => {
    const text = 'আমার ব্যাংক অ্যাকাউন্ট';
    const out = highlightMatches(text, 'ব্যাংক');
    assert.equal(out, 'আমার <mark>ব্যাংক</mark> অ্যাকাউন্ট');
  });

  it('never emits unescaped HTML from item names or queries', () => {
    const name = '<script>alert("xss")</script>';
    const out1 = highlightMatches(name, 'script');
    assert.equal(out1.includes('<script>'), false);
    assert.equal(out1, '&lt;<mark>script</mark>&gt;alert(&quot;xss&quot;)&lt;/<mark>script</mark>&gt;');

    const out2 = highlightMatches('Hello <img src=x> World', '<img src=x>');
    assert.equal(out2.includes('<img'), false);
    assert.equal(out2, 'Hello <mark>&lt;img</mark> <mark>src=x&gt;</mark> World');
  });
});

describe('RequestTracker', () => {
  it('ignores older responses once a newer request starts or is invalidated', () => {
    const tracker = new RequestTracker();
    const r1 = tracker.next();
    assert.equal(tracker.isLatest(r1), true);
    const r2 = tracker.next();
    assert.equal(tracker.isLatest(r1), false);
    assert.equal(tracker.isLatest(r2), true);
    tracker.invalidate();
    assert.equal(tracker.isLatest(r2), false);
  });
});

describe('queryCoreWithRetry', () => {
  const req: BgCoreRequest = { type: 'queryCore', query: 'abc' };
  const okResp: BgCoreResponse = {
    ok: true,
    coreAvailable: true,
    totalMatched: 1,
    matches: [
      { id: 'item-1', siteStrength: 3, httpDowngrade: false, unsupportedRegex: false, searchScore: 100 },
    ],
  };

  it('retries once on stale and returns ready if retry succeeds', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return calls === 1
        ? { ok: true, coreAvailable: false, reason: 'stale', totalMatched: 0, matches: [] }
        : okResp;
    }, req);
    assert.equal(calls, 2);
    assert.equal(out.status, 'ready');
    if (out.status === 'ready') assert.equal(out.matches[0]?.id, 'item-1');
  });

  it('returns stale after a single retry stays stale', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return { ok: true, coreAvailable: false, reason: 'stale', totalMatched: 0, matches: [] };
    }, req);
    assert.equal(calls, 2);
    assert.equal(out.status, 'stale');
  });

  it('retries once on interrupted (null) and succeeds on recovery', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return calls === 1 ? null : okResp;
    }, req);
    assert.equal(calls, 2);
    assert.equal(out.status, 'ready');
  });

  it('returns failed if background stays interrupted after retry', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return null;
    }, req);
    assert.equal(calls, 2);
    assert.equal(out.status, 'failed');
  });

  it('returns locked immediately without retrying', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return { ok: true, coreAvailable: false, reason: 'locked', totalMatched: 0, matches: [] };
    }, req);
    assert.equal(calls, 1);
    assert.equal(out.status, 'locked');
  });

  it('returns failed immediately without retrying', async () => {
    let calls = 0;
    const out = await queryCoreWithRetry(async () => {
      calls++;
      return { ok: true, coreAvailable: false, reason: 'failed', totalMatched: 0, matches: [] };
    }, req);
    assert.equal(calls, 1);
    assert.equal(out.status, 'failed');
  });

  it('stops retrying when cancelled', async () => {
    let calls = 0;
    let cancelled = false;
    const out = await queryCoreWithRetry(
      async () => {
        calls++;
        cancelled = true;
        return null;
      },
      req,
      () => cancelled,
    );
    assert.equal(calls, 1);
    assert.equal(out.status, 'stale');
  });
});

describe('resolveSiteViewState', () => {
  it('treats non-websites and unreadable addresses as not_site', () => {
    for (const url of [
      null,
      undefined,
      '',
      'about:blank',
      'chrome://settings',
      'chrome-extension://abc/popup.html',
      'moz-extension://abc/popup.html',
      'file:///home/user/test.html',
      'data:text/html,hi',
    ]) {
      assert.equal(resolveSiteViewState(url, 'ready', []).kind, 'not_site', `expected not_site for ${url}`);
    }
  });

  it('never reports empty while loading, stale, or failed', () => {
    assert.equal(resolveSiteViewState('https://example.test', 'idle', []).kind, 'loading');
    assert.equal(resolveSiteViewState('https://example.test', 'loading', []).kind, 'loading');
    assert.equal(resolveSiteViewState('https://example.test', 'stale', []).kind, 'stale');
    assert.equal(resolveSiteViewState('https://example.test', 'failed', []).kind, 'failed');
    assert.equal(resolveSiteViewState('https://example.test', 'ready', []).kind, 'empty');
  });

  it('flags httpDowngrade when any matched login was downgraded', () => {
    const state = resolveSiteViewState('http://example.test', 'ready', [
      { id: '1', siteStrength: 3, httpDowngrade: true, unsupportedRegex: false, searchScore: 0 },
    ]);
    assert.equal(state.kind, 'matches');
    if (state.kind === 'matches') {
      assert.equal(state.hasHttpDowngrade, true);
      assert.equal(state.host, 'example.test');
    }
  });
});

describe('tabs, grouping, and other item types', () => {
  it('groups logins, favourites across types, cards, notes, and keeps identity/SSH in other', () => {
    const items: VaultItemSummary[] = [
      { id: 'l1', type: 1, name: 'Alpha', username: 'u1', host: 'alpha.test', favorite: true },
      { id: 'n1', type: 2, name: 'Router note', username: '', host: '', favorite: true },
      { id: 'c1', type: 3, name: 'Everyday card', username: '', host: '', favorite: false },
      { id: 'i1', type: 4, name: 'Work identity', username: '', host: '', favorite: false },
      { id: 'k1', type: 5, name: 'Deploy SSH', username: '', host: '', favorite: true },
      { id: 'x1', type: 99, name: 'Future type', username: '', host: '', favorite: false },
    ];
    const groups = groupItemsByTab(items);
    assert.deepEqual(groups.logins.map((i) => i.id), ['l1']);
    assert.deepEqual(groups.notes.map((i) => i.id), ['n1']);
    assert.deepEqual(groups.cards.map((i) => i.id), ['c1']);
    assert.deepEqual(groups.fav.map((i) => i.id), ['l1', 'n1', 'k1']);
    assert.deepEqual(groups.other.map((i) => i.id), ['i1', 'k1', 'x1']);
    assert.equal(itemTypeLabel(4), 'Identity');
    assert.equal(itemTypeLabel(5), 'SSH key');
    assert.equal(itemTypeLabel(99), 'Item');
  });

  it('shows favorite flag only (no extra fields) from decryptVaultItems', async () => {
    const rawKey = new Uint8Array(64).fill(0x22);
    const userKey: UnwrappedUserKey = { version: 1, rawKey };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), rawKey);
    const ciphers: RawCipher[] = [
      {
        id: 'fav-1',
        type: 1,
        favorite: true,
        name: await enc('Fav Site'),
        login: {
          username: await enc('alice'),
          password: await enc('secret-do-not-expose'),
          uris: [{ uri: await enc('https://fav.example.test') }],
        },
      },
      {
        id: 'norm-1',
        type: 1,
        favorite: false,
        name: await enc('Normal Site'),
        login: { username: await enc('bob'), uris: [] },
      },
    ];
    const summaries = await decryptVaultItems(ciphers, userKey, userKey.version);
    const fav = summaries.find((s) => s.id === 'fav-1')!;
    const norm = summaries.find((s) => s.id === 'norm-1')!;
    assert.equal(fav.favorite, true);
    assert.equal(norm.favorite, false);
    assert.deepEqual(Object.keys(fav).sort(), ['favorite', 'host', 'id', 'name', 'type', 'username']);
  });
});

describe('virtual list math and subtitles', () => {
  it('computes visible slices, active letters, and index lookup across 10,000 items', () => {
    const items: VaultItemSummary[] = Array.from({ length: 10000 }, (_, i) => ({
      id: `id-${i}`,
      type: 1,
      name: `${String.fromCharCode(65 + (i % 26))} Service ${i}`,
      username: `u${i}`,
      host: `s${i}.example.test`,
    })).sort((a, b) => a.name.localeCompare(b.name));

    const { entries, totalHeight } = buildVirtualEntries(items, true);
    assert.equal(entries.filter((e) => e.kind === 'letter').length, 26);
    assert.ok(totalHeight > 480000);

    const slice = findVisibleSlice(entries, 100000, 400, 4);
    assert.ok(slice.end - slice.start < 30, `expected small visible slice, got ${slice.end - slice.start}`);

    const midEntry = findEntryByItemIndex(entries, 5000);
    assert.ok(midEntry);
    assert.equal(midEntry.item.id, items[5000]!.id);
    assert.equal(activeLetterAt(entries, midEntry.y), headingLetter(items[5000]!.name));
  });

  it('handles emoji and Bangla heading letters without splitting surrogate pairs', () => {
    assert.equal(headingLetter('🔐 Vault'), '#');
    assert.equal(headingLetter('1Password'), '#');
    assert.equal(headingLetter('Łódź Transit'), 'L');
    assert.equal(headingLetter('étoile'), 'E');
    assert.equal(headingLetter('বাংলা ব্যাংক'), 'ব');
    assert.equal(headingLetter(''), '#');
  });

  it('shows letter headings only from 40 logins and keeps Ł/É under L/E in a sorted list', () => {
    assert.equal(LETTERS_FROM, 40);
    const makeLogins = (n: number): VaultItemSummary[] =>
      Array.from({ length: n }, (_, i) => ({
        id: `l-${i}`,
        type: 1,
        name: `Account ${String(i).padStart(2, '0')}`,
        username: `u${i}@example.test`,
        host: 'example.test',
      }));
    const list39 = groupItemsByTab(makeLogins(39)).logins;
    const built39 = buildVirtualEntries(list39, list39.length >= LETTERS_FROM);
    assert.equal(built39.entries.some((e) => e.kind === 'letter'), false, '39 logins must have no headings');

    const list40 = groupItemsByTab(makeLogins(40)).logins;
    const built40 = buildVirtualEntries(list40, list40.length >= LETTERS_FROM);
    assert.equal(built40.entries.some((e) => e.kind === 'letter'), true, '40 logins must show headings');

    const accented: VaultItemSummary[] = [
      { id: '1', type: 1, name: 'Lab', username: 'a', host: 'a.test' },
      { id: '2', type: 1, name: 'Łódź Transit', username: 'b', host: 'b.test' },
      { id: '3', type: 1, name: 'Linux', username: 'c', host: 'c.test' },
      { id: '4', type: 1, name: 'Echo', username: 'd', host: 'd.test' },
      { id: '5', type: 1, name: 'Étoile', username: 'e', host: 'e.test' },
      { id: '6', type: 1, name: 'Everest', username: 'f', host: 'f.test' },
    ];
    const sorted = groupItemsByTab(
      [...accented].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })),
    ).logins;
    const built = buildVirtualEntries(sorted, true);
    const headings = built.entries.filter((e) => e.kind === 'letter').map((e) => e.letter);
    assert.deepEqual(headings, ['E', 'L'], 'Ł and É must not split L and E headings');
  });

  it('shows host in subtitle when query matched host only', () => {
    const item: VaultItemSummary = {
      id: '1',
      type: 1,
      name: 'Cloud Console',
      username: 'admin',
      host: 'console.acme.example',
    };
    assert.equal(formatItemSubtitle(item, 'acme'), 'console.acme.example');
    assert.equal(formatItemSubtitle(item, 'admin'), 'admin');
    assert.equal(formatItemSubtitle(item, ''), 'admin');
    assert.equal(formatSearchResultCount(0, 'xyz'), 'Nothing matches xyz');
    assert.equal(formatSearchResultCount(1, 'xyz'), '1 result');
    assert.equal(formatSearchResultCount(1234, 'x'), '1,234 results');
  });
});

describe('race guards, search loading, sync view, and retry helpers', () => {
  it('#4: readActiveTab discards a slow older tabs.query after a newer one starts', async () => {
    const tracker = new RequestTracker();
    let resolveFirst!: (tabs: Array<{ id: number; windowId: number; url: string }>) => void;
    let calls = 0;
    const tabsApi = {
      query: async () => {
        calls++;
        if (calls === 1) {
          return new Promise<Array<{ id: number; windowId: number; url: string }>>((r) => {
            resolveFirst = r;
          });
        }
        return [{ id: 102, windowId: 1, url: 'https://new.example/' }];
      },
    };
    const firstP = readActiveTab(tabsApi, tracker);
    const second = await readActiveTab(tabsApi, tracker);
    resolveFirst([{ id: 101, windowId: 1, url: 'https://old.example/' }]);
    const first = await firstP;

    assert.equal(second.kind, 'ok');
    if (second.kind === 'ok') assert.equal(second.url, 'https://new.example/');
    assert.equal(first.kind, 'stale');
  });

  it('#5: held search results stay visible while loading and never show empty', () => {
    const item: VaultItemSummary = { id: 'a1', type: 1, name: 'Alpha', username: 'u', host: 'a.example' };
    const map = new Map<string, VaultItemSummary>([['a1', item]]);
    const matches = [{ id: 'a1', siteStrength: 0 as const, httpDowngrade: false, unsupportedRegex: false, searchScore: 10 }];

    const held = resolveSearchListItems(map, matches, 'loading');
    assert.equal(held.length, 1);
    assert.equal(held[0]?.id, 'a1');
    assert.equal(resolveSearchListState('loading', held.length), 'results');
    assert.equal(resolveSearchListState('loading', 0), 'loading');
    assert.equal(resolveSearchListState('idle', 0), 'loading');
    assert.equal(resolveSearchListState('ready', 0), 'empty');
    assert.equal(resolveSearchListState('stale', 0), 'stale');
    assert.equal(resolveSearchListState('failed', 0), 'failed');
  });

  it('#5: PendingSearchEnter only fires for the newest matching request', () => {
    const pending = new PendingSearchEnter();
    pending.arm(2, null);
    assert.equal(pending.consume(1, ['a', 'b']), null);
    assert.equal(pending.consume(2, ['a', 'b']), 'a');
    assert.equal(pending.consume(2, ['a', 'b']), null);

    pending.arm(3, null);
    pending.clear();
    assert.equal(pending.consume(3, ['a', 'b']), null);
  });

  it('PendingSearchEnter opens the login that was highlighted when a sync refreshed the search', () => {
    const pending = new PendingSearchEnter();
    pending.arm(1, 'c');
    assert.equal(pending.consume(1, ['b', 'c']), 'c', 'still there but moved');
    pending.arm(2, 'c');
    assert.equal(pending.consume(2, ['a', 'b']), null, 'deleted by the sync');
    pending.arm(3, null);
    assert.equal(pending.consume(3, ['a', 'c']), 'a', 'newly typed search');
    pending.arm(4, null);
    assert.equal(pending.consume(4, []), null);
    pending.arm(5, '');
    assert.equal(pending.consume(5, ['a']), null, 'nothing was highlighted when the sync began');
  });

  it('#7: sync preserves unlocked, item, and settings views when still unlocked', () => {
    assert.equal(shouldKeepViewOnSync('unlocked', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('item', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('settings', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('item', 'locked'), false);
    assert.equal(shouldKeepViewOnSync('unlocked', 'locked'), false);
  });

  it('#9: retry button shows on both stale and failed states', () => {
    assert.equal(shouldShowRetryButton('stale'), true);
    assert.equal(shouldShowRetryButton('failed'), true);
    assert.equal(shouldShowRetryButton('loading'), false);
    assert.equal(shouldShowRetryButton('ready'), false);
  });

  it('handleCoreLocked visit guard preserves a fresh unlock but never leaves items on screen when locked', () => {
    // Fresh unlock completed while getState was in flight -> do not clobber unlocked screen
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'unlocked', stateScreen: 'unlocked' }),
      { kind: 'ignore' },
    );
    // Visit changed (e.g. navigated to settings/item) while vault really is locked -> MUST apply locked
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'item', stateScreen: 'locked' }),
      { kind: 'apply', screen: 'locked' },
    );
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'unlocked', stateScreen: 'setup' }),
      { kind: 'apply', screen: 'setup' },
    );
    // Visit changed and getState failed while showing vault items -> fail closed
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'unlocked', stateScreen: null }),
      { kind: 'failClosed' },
    );
    // Visit changed and getState failed while already on locked/setup -> ignore
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'locked', stateScreen: null }),
      { kind: 'ignore' },
    );
    // Same visit: non-unlocked applies, unlocked or null fails closed
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: false, currentView: 'unlocked', stateScreen: 'locked' }),
      { kind: 'apply', screen: 'locked' },
    );
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: false, currentView: 'unlocked', stateScreen: 'unlocked' }),
      { kind: 'failClosed' },
    );
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: false, currentView: 'unlocked', stateScreen: null }),
      { kind: 'failClosed' },
    );
  });

  it('bumps visit on open<->locked transitions and retries failed getState once', async () => {
    assert.equal(shouldBumpVisitOnScreenChange('unlocked', 'locked'), true);
    assert.equal(shouldBumpVisitOnScreenChange('locked', 'unlocked'), true);
    assert.equal(shouldBumpVisitOnScreenChange('syncing', 'locked'), true);
    assert.equal(shouldBumpVisitOnScreenChange('unlocked', 'setup'), true);
    assert.equal(shouldBumpVisitOnScreenChange('unlocked', 'unlocked'), false);
    assert.equal(shouldBumpVisitOnScreenChange('locked', 'locked'), false);
    assert.equal(shouldBumpVisitOnScreenChange('locked', 'setup'), false);
    assert.equal(shouldBumpVisitOnScreenChange(undefined, 'unlocked'), false);

    let calls = 0;
    const ok = await fetchStateWithRetry(async () => {
      calls++;
      return calls === 1 ? null : ({ ok: true, state: { screen: 'locked' } } as never);
    });
    assert.equal(calls, 2);
    assert.equal(ok?.ok, true);

    calls = 0;
    const fail = await fetchStateWithRetry(async () => {
      calls++;
      return null;
    });
    assert.equal(calls, 2);
    assert.equal(fail, null);
  });

  it('BusyGate prevents abandoned requests from clearing a newer request busy state, and mayShowVaultItems gates safe-error fallback', () => {
    const gate = new BusyGate();
    const t1 = gate.start();
    assert.equal(gate.busy, true);
    gate.reset();
    assert.equal(gate.busy, false);
    const t2 = gate.start();
    assert.equal(gate.busy, true);
    // Abandoned request t1 finishes -> must NOT clear t2's busy state!
    assert.equal(gate.finish(t1), false);
    assert.equal(gate.busy, true);
    // Active request t2 finishes -> clears busy.
    assert.equal(gate.finish(t2), true);
    assert.equal(gate.busy, false);

    assert.equal(mayShowVaultItems('unlocked', 'unlocked', 0), true);
    assert.equal(mayShowVaultItems('item', 'unlocked', 0), true);
    assert.equal(mayShowVaultItems('settings', 'unlocked', 0), true);
    assert.equal(mayShowVaultItems('locked', 'locked', 1), true);
    assert.equal(mayShowVaultItems('locked', 'locked', 0), false);
    assert.equal(mayShowVaultItems('setup', 'setup', 0), false);
    assert.equal(mayShowVaultItems('2fa', 'locked', 0), false);
    assert.equal(mayShowVaultItems('weak', 'setup', 0), false);
  });
});
