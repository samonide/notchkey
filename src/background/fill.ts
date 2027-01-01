import {
  MATCH_BASE_DOMAIN,
  MATCH_HOST,
  normalizeMatchType,
  parsePageUrl,
  parseSavedUri,
  STRENGTH_EXACT,
  type ParsedUrlParts,
} from '../core/url-parts.js';
import type { DecryptedUriEntry } from '../crypto/vault.js';
import { fillPage, type PageAnswer, type PageArgs } from '../fill/page.js';
import type { ExtPort, WebExtApi } from '../platform/ext.js';
import type {
  BgCoreResponse,
  BgItemErrorReason,
  BgVerifyRepromptResponse,
  FillDone,
  FillRequest,
  FillResult,
  FillWarning,
} from '../types/messages.js';

/** A second press sooner than this can't have read the warning. */
const MIN_READ_MS = 600;
/** A page that is stuck must not get the password long after the press. */
const WRITE_WITHIN_MS = 3000;
/** Browsers may never answer for a page that is gone or stuck. Longer than the write may wait. */
const ANSWER_WITHIN_MS = 4000;
const KEPT_WITHIN_MS = 1000;

export interface FillLogin {
  username: string;
  password: string | null;
  uris: DecryptedUriEntry[];
}

type ItemError = { ok: false; reason: BgItemErrorReason; error: string };

export interface FillDeps<Snap> {
  ext: WebExtApi;
  now: () => number;
  loadItem(
    itemId: string,
  ): Promise<{ ok: true; snap: Snap; reprompt: boolean; fingerprint: string } | ItemError>;
  /** Answers at once, so nothing can happen between this check and the write call. */
  checkSnapshot(snap: Snap): 'ok' | 'locked' | 'stale';
  openLogin(snap: Snap): Promise<({ ok: true } & FillLogin) | ItemError | 'stale'>;
  matchPage(url: string): Promise<BgCoreResponse>;
  /** Undefined while there is no index to ask, null when only the exact host counts. */
  registrableDomain(host: string): string | null | undefined;
  /** Good for this one fill: never opens Copy or Show. */
  verifyPassword(itemId: string, masterPassword: string): Promise<BgVerifyRepromptResponse>;
  /** Optional hook notified with filled values so auto-save can hash-suppress unchanged submits. */
  onFilled?(info: { itemId: string; tabId: number; url: string; username: string; password: string | null }): void;
}

interface Session<Snap> {
  open: boolean;
  busy: boolean;
  tabId: number;
  url: string | null;
  access: 'none' | 'ready' | 'blocked';
  doc: string;
  /** The warnings that were on screen, and for which login and sync. */
  armed: { itemId: string; seen: string[]; at: number; snap: Snap } | null;
}

type Look = Extract<PageAnswer, { url: string }>;
type PressRequest = Extract<FillRequest, { type: 'press' }>;

const stop = (name: Extract<FillResult, { kind: 'stop' }>['stop']): FillResult =>
  ({ kind: 'stop', stop: name }) as FillResult;
const failed = (reason: BgItemErrorReason, error: string): FillResult =>
  reason === 'locked' ? stop('locked') : { kind: 'error', reason, error };
const warningKey = (w: FillWarning) => (w.k === 'http' ? 'http' : `${w.k} ${w.to}`);
const originOf = (p: ParsedUrlParts) =>
  `${p.scheme === 1 ? 'http' : 'https'}://${p.host}${p.port ? `:${p.port}` : ''}`;
const withoutWww = (host: string) => host.replace(/^www\./, '');

/** The address without `user:password@`, which browsers show in some places only. */
function cleanUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    url.username = '';
    url.password = '';
    return url.href;
  } catch {
    return null;
  }
}

export function createFillHandler<Snap>(deps: FillDeps<Snap>) {
  const { ext } = deps;

  function isSameSite(a: string, b: string): boolean | 'stale' {
    if (a === b) return true;
    if (a.endsWith('.') !== b.endsWith('.')) return false;
    const [ra, rb] = [deps.registrableDomain(a), deps.registrableDomain(b)];
    if (ra === undefined || rb === undefined) return 'stale';
    return ra !== null && ra === rb;
  }

  /** The saved address to name when this login belongs to a neighbour address. */
  function neighbour(page: ParsedUrlParts, uris: DecryptedUriEntry[]): string | null | 'stale' {
    const saved: ParsedUrlParts[] = [];
    for (const u of uris) {
      const parsed = parseSavedUri(u.uri);
      const type = normalizeMatchType(u.match);
      if (!parsed || (type !== MATCH_BASE_DOMAIN && type !== MATCH_HOST)) continue;
      if (withoutWww(parsed.host) === withoutWww(page.host) && parsed.port === page.port) return null;
      if (type !== MATCH_BASE_DOMAIN) continue;
      const same = isSameSite(parsed.host, page.host);
      if (same === 'stale') return 'stale';
      if (same) saved.push(parsed);
    }
    const best = saved.find((p) => p.host === page.host) ?? saved[0];
    return best ? originOf(best) : 'stale';
  }

  /** What the addresses say: refuse, warn, or nothing to say. */
  function judge(
    pageUrl: string,
    destinations: string[],
    uris: DecryptedUriEntry[],
    strength: number,
    unmatched = false,
  ): FillResult | FillWarning[] | 'stale' {
    const page = parsePageUrl(pageUrl);
    if (!page) return stop('blocked');
    const pageOrigin = originOf(page);
    const warn: FillWarning[] = [];
    if (page.scheme === 1) warn.push({ k: 'http' });
    if (unmatched) {
      warn.push({ k: 'unmatched', to: pageOrigin });
    } else if (strength < STRENGTH_EXACT) {
      const saved = neighbour(page, uris);
      if (saved === 'stale') return 'stale';
      if (saved) warn.push({ k: 'saved', to: saved });
    }
    let insecure: string | null = null;
    for (const to of destinations) {
      const target = parsePageUrl(to);
      const same = target ? isSameSite(target.host, page.host) : false;
      if (same === 'stale') return 'stale';
      if (!target || !same) return { kind: 'stop', stop: 'refused', to };
      if (page.scheme === 2 && target.scheme === 1) insecure ??= to;
      else if (originOf(target) !== pageOrigin) warn.push({ k: 'dest', to });
    }
    return insecure ? { kind: 'stop', stop: 'tohttp', to: insecure } : warn;
  }

  /** Null for every kind of refusal and for no answer: the browsers' own errors can't tell them apart. */
  async function run(tabId: number, args: PageArgs): Promise<PageAnswer | null> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tooLate = new Promise<null>((resolve) => {
      timer = setTimeout(resolve, args.mode === 'kept' ? KEPT_WITHIN_MS : ANSWER_WITHIN_MS, null);
    });
    try {
      const answer = ext.scripting!.executeScript({
        target: { tabId, allFrames: false },
        func: fillPage,
        args: [args],
        world: 'ISOLATED',
        injectImmediately: true,
      });
      const results = await Promise.race([answer, tooLate]);
      return (results?.[0]?.result as PageAnswer | null | undefined) ?? null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  async function activeTab() {
    const [tab] = (await ext.tabs?.query({ active: true, lastFocusedWindow: true })) ?? [];
    return tab?.id === undefined ? null : { id: tab.id, url: cleanUrl(tab.url) };
  }

  /** One look when the popup opens. It marks the page, so "blocked" and "changed" can be told apart later. */
  async function open(s: Session<Snap>, allowUnmatched = false): Promise<FillResult> {
    if (s.access === 'ready') return { kind: 'ready' };
    if (s.access === 'blocked') return stop('blocked');
    const tab = await activeTab();
    if (!tab) return stop('blocked');
    const page = tab.url ? parsePageUrl(tab.url) : null;
    if (!tab.url || !page) return stop('blocked');
    const found = await deps.matchPage(tab.url);
    if (!found.coreAvailable) {
      return found.reason === 'locked'
        ? stop('locked')
        : failed('failed', 'Couldn’t check this site. Try again.');
    }
    if (found.matches.length === 0 && !allowUnmatched) return { kind: 'nologin' };
    s.tabId = tab.id;
    s.url = tab.url;
    s.doc = crypto.randomUUID();
    const answer = await run(tab.id, { mode: 'open', doc: s.doc });
    s.access = answer && 'ok' in answer ? 'ready' : 'blocked';
    return s.access === 'ready' ? { kind: 'ready' } : stop('blocked');
  }

  async function look(
    s: Session<Snap>,
    itemId: string,
    uris: DecryptedUriEntry[],
    force = false,
  ): Promise<{ page: Look; mark: string; warn: FillWarning[] } | FillResult | 'stale'> {
    const tab = await activeTab();
    if (!tab || tab.id !== s.tabId || !tab.url) return stop('changed');
    const mark = crypto.randomUUID();
    const page = await run(tab.id, { mode: 'look', doc: s.doc, mark });
    if (!page) return stop('changed');
    if ('stop' in page) return stop(page.stop);
    if (!('url' in page) || cleanUrl(page.url) !== tab.url) return stop('changed');
    const found = await deps.matchPage(tab.url);
    if (!found.coreAvailable) return found.reason === 'locked' ? stop('locked') : 'stale';
    const match = found.matches.find((m) => m.id === itemId);
    if (!match && !force) return stop('changed');
    const warn = judge(tab.url, page.destinations, uris, match?.siteStrength ?? 0, !match);
    return Array.isArray(warn) ? { page, mark, warn } : warn;
  }

  async function pressOnce(
    s: Session<Snap>,
    req: PressRequest,
    memory: { fingerprint?: string },
  ): Promise<FillResult | 'stale'> {
    if (s.access === 'none') {
      const opened = await open(s, Boolean(req.force));
      if (opened.kind === 'nologin') return stop('changed');
      if (opened.kind !== 'ready') return opened;
    } else if (s.access === 'blocked') {
      const tab = await activeTab();
      return stop(tab?.id === s.tabId && tab.url === s.url ? 'blocked' : 'changed');
    }

    const item = await deps.loadItem(req.itemId);
    if (!item.ok) {
      return memory.fingerprint && item.reason === 'not_found'
        ? stop('stale')
        : failed(item.reason, item.error);
    }
    const { snap } = item;
    // A sync that didn't touch this login only starts the press over
    memory.fingerprint ??= item.fingerprint;
    if (memory.fingerprint !== item.fingerprint) return stop('stale');
    if (s.armed && (s.armed.itemId !== req.itemId || deps.checkSnapshot(s.armed.snap) !== 'ok')) {
      s.armed = null;
    }

    const login = await deps.openLogin(snap);
    if (login === 'stale') return 'stale';
    if (!login.ok) return failed(login.reason, login.error);

    const check = async () => {
      const seen = await look(s, req.itemId, login.uris, Boolean(req.force));
      if (seen === 'stale') return seen;
      if ('kind' in seen) {
        s.armed = null;
        return seen;
      }
      const { hasUser, hasPassword } = seen.page;
      const username = hasUser && login.username ? login.username : null;
      const password = hasPassword && login.password ? login.password : null;
      if (username === null && password === null) {
        s.armed = null;
        const what =
          hasUser && hasPassword ? 'username or password' : hasPassword ? 'password' : 'username';
        return { kind: 'stop', stop: 'unsaved', what } satisfies FillResult;
      }
      const keys = seen.warn.map(warningKey);
      const before = s.armed?.seen ?? [];
      if (keys.some((k) => !before.includes(k))) {
        const again = s.armed !== null;
        s.armed = { itemId: req.itemId, seen: keys, at: deps.now(), snap };
        return { kind: 'warn', warn: seen.warn, again, ask: item.reprompt } satisfies FillResult;
      }
      return { ...seen, username, password };
    };

    let ready = await check();
    if (ready === 'stale' || 'kind' in ready) return ready;
    if (item.reprompt) {
      if (!req.masterPassword) return { kind: 'ask' };
      const verified = await deps.verifyPassword(req.itemId, req.masterPassword);
      if (!verified.ok) {
        const { reason, error, retryAfterMs } = verified;
        return reason === 'wrong_password' || reason === 'rate_limited'
          ? { kind: 'password', reason, error, retryAfterMs }
          : failed(reason, error);
      }
      // Checking it takes a moment, so look again
      ready = await check();
      if (ready === 'stale' || 'kind' in ready) return ready;
    }

    const { page, mark, username, password } = ready;
    const tab = await ext.tabs!.get!(s.tabId).catch(() => null);
    if (!tab?.active || cleanUrl(tab.url) !== cleanUrl(page.url)) return stop('changed');
    // Nothing may wait between these two checks and the write call
    if (!s.open) return stop('changed');
    const vault = deps.checkSnapshot(snap);
    if (vault !== 'ok') return vault === 'locked' ? stop('locked') : 'stale';
    const answer = await run(s.tabId, {
      mode: 'fill',
      mark,
      url: page.url,
      destinations: page.destinations,
      username,
      password,
      deadline: Date.now() + WRITE_WITHIN_MS,
    });
    s.armed = null;
    if (!answer) return stop('changed');
    if ('stop' in answer) return stop(answer.stop);

    // No answer here means the page moved on with the values, for example because it signed in by itself
    const kept = await run(s.tabId, { mode: 'kept' });
    if (kept && 'kept' in kept && !kept.kept) return stop('gone');
    deps.onFilled?.({ itemId: req.itemId, tabId: s.tabId, url: page.url, username: username ?? '', password });
    const what: FillDone = !page.hasPassword
      ? 'userStep'
      : !page.hasUser
        ? 'passStep'
        : password === null
          ? 'noPass'
          : username === null
            ? 'noUser'
            : 'filled';
    return { kind: 'done', done: what };
  }

  async function press(s: Session<Snap>, req: PressRequest): Promise<FillResult> {
    if (req.repeat) return { kind: 'ignored' };
    if (
      s.armed?.itemId === req.itemId &&
      !req.masterPassword &&
      deps.now() - s.armed.at < MIN_READ_MS
    ) {
      return { kind: 'ignored' };
    }
    const memory = {};
    for (let i = 0; i < 2; i++) {
      const result = await pressOnce(s, req, memory);
      if (result !== 'stale') return result;
    }
    return stop('stale');
  }

  /** One connection per open popup. When it drops, whatever was still on its way stops. */
  function connect(port: ExtPort): void {
    const s: Session<Snap> = {
      open: true,
      busy: false,
      tabId: -1,
      url: null,
      access: 'none',
      doc: '',
      armed: null,
    };
    port.onDisconnect.addListener(() => {
      const g = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
      void g.chrome?.runtime?.lastError;
      void g.browser?.runtime?.lastError;
      s.open = false;
      s.armed = null;
    });
    port.onMessage.addListener((message) => {
      const req = message as FillRequest | null;
      if (!req || typeof req !== 'object' || typeof req.id !== 'number') return;
      const answer = (result: FillResult) => {
        if (s.open) port.postMessage({ id: req.id, result });
      };
      if (req.type === 'reset') {
        s.armed = null;
        return answer({ kind: 'ignored' });
      }
      if (req.type !== 'open' && req.type !== 'press') return;
      if (s.busy) return answer({ kind: 'ignored' });
      s.busy = true;
      void (req.type === 'open' ? open(s) : press(s, req))
        .catch(() => failed('failed', 'Couldn’t fill this login. Try again.'))
        .then((result) => {
          s.busy = false;
          answer(result);
        });
    });
  }

  /**
   * Shared inline fill entry point reusing judge/loadItem/openLogin/look/run guards.
   * Zero popup warning UI: on any warning, HTTP downgrade, or reprompt item, refuses with a
   * fixed non-secret stop code so the user confirms in the toolbar popup.
   */
  async function fillFromInline(
    tabId: number,
    expectedUrl: string,
    itemId: string,
  ): Promise<{ kind: 'filled' | 'userStep' | 'passStep' | 'warn' | 'stop'; code?: string }> {
    const cleanExpected = cleanUrl(expectedUrl);
    if (!cleanExpected || !parsePageUrl(cleanExpected)) {
      return { kind: 'stop', code: 'blocked' };
    }

    const tabMatchesExpected = async (): Promise<boolean> => {
      const tab = await ext.tabs?.get?.(tabId).catch(() => null);
      if (!tab) return false;
      if (tab.active === false) return false;
      return cleanUrl(tab.url) === cleanExpected;
    };

    if (!(await tabMatchesExpected())) return { kind: 'stop', code: 'changed' };

    const found = await deps.matchPage(cleanExpected);
    if (!found.coreAvailable) {
      return { kind: 'stop', code: found.reason === 'locked' ? 'locked' : 'unavailable' };
    }
    if (!found.matches.some((m) => m.id === itemId)) {
      return { kind: 'stop', code: 'changed' };
    }

    const doc = crypto.randomUUID();
    const opened = await run(tabId, { mode: 'open', doc });
    if (!opened || !('ok' in opened)) return { kind: 'stop', code: 'blocked' };

    const item = await deps.loadItem(itemId);
    if (!item.ok) {
      return { kind: 'stop', code: item.reason === 'locked' ? 'locked' : 'unavailable' };
    }
    if (item.reprompt) {
      return { kind: 'stop', code: 'reprompt' };
    }

    const login = await deps.openLogin(item.snap);
    if (login === 'stale') return { kind: 'stop', code: 'stale' };
    if (!login.ok) {
      return { kind: 'stop', code: login.reason === 'locked' ? 'locked' : 'unavailable' };
    }

    if (!(await tabMatchesExpected())) return { kind: 'stop', code: 'changed' };
    const mark = crypto.randomUUID();
    const page = await run(tabId, { mode: 'look', doc, mark });
    if (!page) return { kind: 'stop', code: 'changed' };
    if ('stop' in page) return { kind: 'stop', code: page.stop };
    if (!('url' in page) || cleanUrl(page.url) !== cleanExpected) {
      return { kind: 'stop', code: 'changed' };
    }

    const recheck = await deps.matchPage(cleanExpected);
    if (!recheck.coreAvailable) {
      return { kind: 'stop', code: recheck.reason === 'locked' ? 'locked' : 'stale' };
    }
    const match = recheck.matches.find((m) => m.id === itemId);
    if (!match) return { kind: 'stop', code: 'changed' };

    const judged = judge(cleanExpected, page.destinations, login.uris, match.siteStrength);
    if (judged === 'stale') return { kind: 'stop', code: 'stale' };
    if (!Array.isArray(judged)) {
      if (judged.kind === 'stop') return { kind: 'stop', code: judged.stop };
      return { kind: 'stop', code: 'confirm_in_popup' };
    }
    if (judged.length > 0) {
      return { kind: 'stop', code: 'confirm_in_popup' };
    }

    const username = page.hasUser && login.username ? login.username : null;
    const password = page.hasPassword && login.password ? login.password : null;
    if (username === null && password === null) {
      return { kind: 'stop', code: 'unsaved' };
    }

    if (!(await tabMatchesExpected())) return { kind: 'stop', code: 'changed' };
    // Synchronous snapshot check immediately before executeScript.
    const vault = deps.checkSnapshot(item.snap);
    if (vault !== 'ok') return { kind: 'stop', code: vault === 'locked' ? 'locked' : 'stale' };

    const answer = await run(tabId, {
      mode: 'fill',
      mark,
      url: page.url,
      destinations: page.destinations,
      username,
      password,
      deadline: Date.now() + WRITE_WITHIN_MS,
    });
    if (!answer) return { kind: 'stop', code: 'changed' };
    if ('stop' in answer) return { kind: 'stop', code: answer.stop };

    const kept = await run(tabId, { mode: 'kept' });
    if (kept && 'kept' in kept && !kept.kept) return { kind: 'stop', code: 'gone' };
    deps.onFilled?.({ itemId, tabId, url: page.url, username: username ?? '', password });
    if (!page.hasPassword) return { kind: 'userStep' };
    if (!page.hasUser) return { kind: 'passStep' };
    if (password === null) return { kind: 'filled', code: 'no_pass' };
    if (username === null) return { kind: 'filled', code: 'no_user' };
    return { kind: 'filled' };
  }

  return { connect, fillFromInline };
}
