// Saves a new or changed login, in one fixed order: check the account, load the item again, build, note,
// send once, look at the server. A save is never repeated by itself, and only a look says how it ended.

import {
  fetchCipher,
  fetchProfile,
  fetchSync,
  NetworkError,
  sendCipher,
  ServerError,
  SessionEndedError,
} from '../api/client.js';
import {
  asNewLogin,
  buildCreate,
  buildEdit,
  changedParts,
  isStored,
  readFormValues,
  SaveRefusedError,
  type LoginChanges,
  type LoginFormValues,
  type SaveAccount,
  type SaveBody,
  type StoredItem,
} from '../crypto/save.js';
import { checkAccountKeys, checkSameAccount } from '../crypto/signature.js';
import { openForDevice, sealForDevice } from '../crypto/token.js';
import type { UnwrappedUserKey } from '../crypto/vault.js';
import type { GeneratorOptions } from '../core/generator.js';
import type { WebExtApi } from '../platform/ext.js';
import {
  NEW_LOGIN,
  type BgDraftResponse,
  type BgGeneratorResponse,
  type BgItemErrorReason,
  type BgOpenFormResponse,
  type BgSaveRequest,
  type BgSaveResponse,
  type BgSaveStatusResponse,
  type LeftBehind,
  type BgVerifyRepromptResponse,
  type SaveForm,
  type SaveProblem,
  type SaveResult,
} from '../types/messages.js';
import type { StoredAccount, StoredSyncCache } from '../types/vault.js';

const DRAFTS = 'saveDrafts';
const PENDING = 'savePending';
const AHEAD = 'saveAhead';
const DRAFT_LOST = 'saveDraftLost';
/** Everything in it is encrypted, except ids, dates and flags. Stays when locking, goes when signing out. */
export const SAVE_SESSION_KEYS = [DRAFTS, PENDING, AHEAD, DRAFT_LOST];
/** The logins of forms as they were opened, as the server sent them. Goes when locking too: a draft has its own copy. */
export const SAVE_SEEN_KEY = 'saveSeen';
const MAX_SEEN = 3;

/** A request without an answer may still be on its way for this long. */
const LATE_MS = 30_000;
const PURPOSE = 'notchkey:save-draft:v1';

interface Draft {
  /** Tells one new login from the next. */
  start: number;
  /** `revisionDate` of the login that the user saw. */
  base: string | null;
  changes: LoginChanges;
  /** That login. Null for a new one, or when not known. */
  seen: StoredItem | null;
  /** A new login made from one that asks for the master password. */
  reprompt?: true;
}

interface StoredDraft {
  deviceId: string;
  rev: number;
  box: string;
}

interface Pending {
  form: SaveForm;
  itemId: string | null;
  deviceId: string;
  start: number;
  rev: number;
  sentAt: number;
  base: string | null;
  /** The item as it was, until the save is certain. */
  before: StoredItem | null;
  sent: SaveBody;
  /** The changes that were sent, encrypted. */
  box: string;
  /** `lost`: seen as not saved, though it had no answer. Kept so that a late arrival is found before the next send. */
  state: 'sent' | 'lost';
}

/** A login that is saved on the server while this device could not write it down. */
export interface AheadItem {
  deviceId: string;
  epoch: number;
  savedAt: number;
  item: StoredItem;
}

export interface SaveSession {
  userKey: UnwrappedUserKey;
  account: StoredAccount;
  accessToken: string | null;
  epoch: number;
  /** Another one after every lock and unlock. */
  stamp: string;
}

export interface SaveDeps<S extends SaveSession> {
  ext: WebExtApi;
  fetch: typeof fetch;
  now: () => number;
  openSession(): Promise<S | null>;
  /** Answers at once, so nothing can happen between this check and the request. */
  isOpen(session: S): boolean;
  /** One at a time with every other change of what is stored. */
  queue<T>(fn: () => Promise<T>): Promise<T>;
  /** The same, or null without running when this session is over. */
  inSession<T>(session: S, fn: () => Promise<T>): Promise<T | null>;
  /** A sync, which also gets a new access token. */
  renew(): Promise<S | null>;
  cachedItem(id: string): Promise<{ ok: true; item: StoredItem } | { ok: false; reason: BgItemErrorReason; error: string }>;
  /** Puts the server's item into the local copy. `behind`: the disk refused. Null: locked. */
  storeItem(session: S, item: StoredItem, savedAt: number): Promise<'ok' | 'behind' | null>;
  hasPasswordAllowance(itemId: string): boolean;
  verifyPassword(masterPassword: string, itemId?: string): Promise<BgVerifyRepromptResponse>;
  /** What the last sync found wrong with the account. */
  syncBlock(): Promise<'keys_changed' | 'sync_stopped' | null>;
  generate(options: GeneratorOptions): Promise<BgGeneratorResponse>;
  notify(): void;
}

const UNREADABLE = 'Can’t read this login. It may be damaged. Nothing was changed.';
const NOT_ALL_KNOWN = 'This login has parts that notchkey doesn’t know and could lose. Edit it in the official app.';
const ERRORS: Record<SaveProblem, string> = {
  not_login: 'This item is not a login.',
  shared: 'Shared logins can’t be edited in notchkey yet.',
  not_allowed: 'You’re not allowed to change this login.',
  deleted: 'This login was deleted.',
  protection: 'This login has a protection setting that notchkey doesn’t know.',
  old_format: 'This login is stored in a format that doesn’t match your account. Edit it in the official app.',
  unknown_parts: NOT_ALL_KNOWN,
  unreadable: UNREADABLE,
  bad_address: 'A website address of this login doesn’t pass its check, so the server may have changed it. Fix it in the official app.',
  addresses_changed: 'The website addresses changed on another device. Look at them and try again.',
  no_name: 'Enter a name.',
  nothing_changed: 'Nothing was changed.',
  too_big: 'This login is too big for your server.',
  self_check: 'notchkey checked the login before sending and it wasn’t right, so nothing was sent.',
  locked: 'Vault is locked.',
  behind: 'This login was changed in another notchkey window.',
  busy: 'This login is being saved in another window.',
  not_found: 'This login is no longer in your vault.',
  draft_exists: 'There is another new login that isn’t saved yet.',
  reprompt_required: 'Enter your master password.',
  wrong_password: 'That master password didn’t match.',
  rate_limited: 'Too many wrong tries. Wait a moment and try again.',
  keys_changed: 'Your keys changed. Sign in again.',
  sync_stopped: 'Sync stopped for your safety, so nothing was sent.',
  account_check: 'Your account’s keys couldn’t be checked, so nothing was sent. Sync, then try again.',
  offline: 'Can’t reach your server. Nothing was sent.',
  server: 'Your server had a problem. Nothing was sent.',
  session: 'Your server ended the session. Nothing was sent.',
  policy: 'An organisation you belong to doesn’t allow personal logins.',
  refused: 'Your server refused the change.',
  never_arrived: 'The login didn’t reach your server.',
  no_room: 'The browser has no room to save this safely, so nothing was sent.',
  failed: 'Something went wrong. Try again.',
};

type NotSaved = Extract<SaveResult, { kind: 'notSaved' }>;
const no = (reason: SaveProblem, more: Partial<NotSaved> = {}): NotSaved => ({
  kind: 'notSaved',
  reason,
  error: ERRORS[reason],
  ...more,
});
const problem = ({ kind: _kind, ...rest }: NotSaved) => ({ ok: false as const, ...rest });

class Refused extends Error {
  readonly result: NotSaved;
  constructor(result: NotSaved) {
    super(result.reason);
    this.result = result;
  }
}

/** For errors before anything was sent. */
function beforeSending(err: unknown): NotSaved {
  if (err instanceof Refused) return err.result;
  if (err instanceof SaveRefusedError) return no(err.reason, err.addresses === undefined ? {} : { addresses: err.addresses });
  if (err instanceof SessionEndedError) return no('session');
  if (err instanceof NetworkError) return no('offline');
  if (err instanceof ServerError) return no('server');
  return no('failed');
}

const isNewer = (a: string | null | undefined, b: string | null | undefined) => {
  if (!a || !b) return false;
  const pa = Date.parse(a);
  const pb = Date.parse(b);
  return Number.isFinite(pa) && Number.isFinite(pb) && pa > pb;
};

/**
 * The local copy with logins on top that were saved after it was written. A sync that wrote the copy later
 * knows better, and so does a copy that is as new: neither is ever hidden.
 */
export function layOver(
  cache: StoredSyncCache | null,
  ahead: unknown,
  account: Pick<StoredAccount, 'deviceId'> | null,
  epoch: number,
): StoredSyncCache | null {
  if (!cache || !account || !ahead || typeof ahead !== 'object') return cache;
  let ciphers = cache.ciphers as StoredItem[];
  for (const a of Object.values(ahead as Record<string, AheadItem>)) {
    if (a.deviceId !== account.deviceId || a.epoch > epoch || cache.syncedAt > a.savedAt) continue;
    const next = withItem(ciphers, a.item);
    if (next) ciphers = next;
  }
  return ciphers === cache.ciphers ? cache : { ...cache, ciphers };
}

/** Null when the list has this item already, as new or newer. */
export function withItem(ciphers: StoredItem[], item: StoredItem): StoredItem[] | null {
  const at = ciphers.findIndex((c) => c?.id === item.id);
  if (at < 0) return [...ciphers, item];
  if (!isNewer(item.revisionDate, ciphers[at]!.revisionDate)) return null;
  return ciphers.map((c, i) => (i === at ? item : c));
}

/** Remembers in the session what the disk refused. Only inside the write queue. */
export async function setAhead(ext: WebExtApi, id: string, ahead: AheadItem | null): Promise<void> {
  const all = ((await ext.storage.session.get(AHEAD))[AHEAD] ?? {}) as Record<string, AheadItem>;
  if (!ahead && !all[id]) return;
  if (ahead) all[id] = ahead;
  else delete all[id];
  await ext.storage.session.set({ [AHEAD]: all });
}

export const readAhead = async (ext: WebExtApi): Promise<unknown> => (await ext.storage.session.get(AHEAD))[AHEAD];

/** The same draft, for the addresses as they are after the first save. */
function afterSave(changes: LoginChanges, sent: LoginChanges): LoginChanges {
  if (!changes.uris) return changes;
  const free = [...(sent.uris ?? [])];
  const uris = changes.uris.map((row) => {
    const at = free.findIndex((s) => (row.was === null ? s.was === null && s.uri === row.uri : s.was === row.was));
    return at < 0 ? row : { ...row, was: free.splice(at, 1)[0]!.uri };
  });
  return { ...changes, uris };
}

export function createSaver<S extends SaveSession>(deps: SaveDeps<S>) {
  const area = deps.ext.storage.session;
  const running = new Map<SaveForm, { what: string; done: Promise<SaveResult> }>();
  // Both are only for the session they were made in. Results can hold a user name or notes.
  let results = new Map<SaveForm, SaveResult>();
  let allowed = new Map<SaveForm, string>();
  let lastRev = 0;

  const read = async <T>(key: string): Promise<Record<string, T>> => ((await area.get(key))[key] ?? {}) as Record<string, T>;
  const change = async <T>(key: string, fn: (all: Record<string, T>) => void): Promise<void> => {
    const all = await read<T>(key);
    fn(all);
    await area.set({ [key]: all });
  };

  const sealBox = (s: S, form: SaveForm, value: unknown) =>
    sealForDevice(`${PURPOSE}:${form}`, JSON.stringify(value), s.userKey, s.account);
  const openBox = async <T>(s: S, form: SaveForm, box: string): Promise<T> =>
    JSON.parse(await openForDevice(`${PURPOSE}:${form}`, box, s.userKey, s.account)) as T;

  // --- Drafts. Only inside the write queue. ---

  /** A draft that can't be opened was made with a user key that is gone. */
  async function readDraft(s: S, form: SaveForm): Promise<(Draft & { rev: number }) | null> {
    const stored = (await read<StoredDraft>(DRAFTS))[form];
    if (!stored) return null;
    const isOurs = stored.deviceId === s.account.deviceId;
    try {
      if (isOurs) return { ...(await openBox<Draft>(s, form, stored.box)), rev: stored.rev };
    } catch {
      await area.set({ [DRAFT_LOST]: true });
    }
    await change<StoredDraft>(DRAFTS, (all) => delete all[form]);
    return null;
  }

  async function writeDraft(s: S, form: SaveForm, draft: Draft, oldRev: number): Promise<number> {
    // Never used twice, also not after the draft was deleted and another one started.
    const rev = (lastRev = Math.max(deps.now(), oldRev + 1, lastRev + 1));
    const box = await sealBox(s, form, draft);
    await change<StoredDraft>(DRAFTS, (all) => (all[form] = { deviceId: s.account.deviceId, rev, box }));
    return rev;
  }

  type Put = { ok: true; draft: Draft & { rev: number } } | { ok: false; rev: number } | null;
  /** Writes only on top of the draft that the window knows. Without `changes` the draft stays as it is. */
  const putDraft = (s: S, form: SaveForm, rev: number, base: string | null, changes?: LoginChanges): Promise<Put> =>
    deps.inSession(s, async () => {
      const old = await readDraft(s, form);
      if ((old?.rev ?? 0) !== rev) return { ok: false as const, rev: old?.rev ?? 0 };
      let seen = old?.seen ?? null;
      if (base === null) seen = null;
      else if (!old || old.base !== base) {
        const opened = (await read<StoredItem>(SAVE_SEEN_KEY))[form];
        seen = opened?.revisionDate === base ? opened : null;
      }
      const next: Draft = {
        start: old?.start ?? deps.now(),
        base,
        changes: changes ?? old?.changes ?? {},
        seen,
        ...(old?.reprompt && { reprompt: true as const }),
      };
      const isSame = old && old.base === base && JSON.stringify(old.changes) === JSON.stringify(next.changes);
      return { ok: true as const, draft: { ...next, rev: isSame ? rev : await writeDraft(s, form, next, rev) } };
    });

  /** Remembers the version that the user gets to see. Without room for it, only `changed` stays unknown. */
  const noteSeen = (s: S, form: SaveForm, item: StoredItem) =>
    deps
      .inSession(s, async () => {
        const { [form]: _old, ...others } = await read<StoredItem>(SAVE_SEEN_KEY);
        const latest = Object.entries(others).slice(1 - MAX_SEEN);
        await area.set({ [SAVE_SEEN_KEY]: { ...Object.fromEntries(latest), [form]: item } });
      })
      .catch(() => null);

  const compare = (s: S, before: StoredItem | null, after: StoredItem) =>
    before ? changedParts(before, after, savedAccount(s)).catch(() => null) : Promise.resolve(null);

  // --- Pending saves ---

  const sameSession = (prev: S, next: S | null): next is S =>
    Boolean(next && next.account.deviceId === prev.account.deviceId && next.stamp === prev.stamp && deps.isOpen(next));

  const pendingKey = (form: SaveForm, start: number) => (form === NEW_LOGIN ? `${form}:${start}` : form);
  const deletePending = async (p: Pending) => {
    const key = pendingKey(p.form, p.start);
    if ((await read<Pending>(PENDING))[key]) await change<Pending>(PENDING, (all) => delete all[key]);
  };
  const dropPending = (p: Pending) => deps.queue(() => deletePending(p));
  const dropPendingIn = (s: S, p: Pending) =>
    deps.inSession(s, async () => {
      await deletePending(p);
      return true as const;
    });

  /** Runs with the session's token. When that ran out, once more after a sync. */
  async function withToken<T>(ctx: { s: S }, fn: (token: string) => Promise<T>): Promise<T> {
    try {
      if (!ctx.s.accessToken) throw new SessionEndedError('No access token');
      return await fn(ctx.s.accessToken);
    } catch (err) {
      if (!(err instanceof SessionEndedError)) throw err;
      const prev = ctx.s;
      const next = await deps.renew();
      if (!sameSession(prev, next)) throw deps.isOpen(prev) ? err : new Refused(no('locked'));
      if (!next.accessToken) throw err;
      ctx.s = next;
      return fn(next.accessToken);
    }
  }

  const loadItem = (ctx: { s: S }, id: string) =>
    withToken(ctx, async (token) => {
      const item = await fetchCipher(ctx.s.account.serverUrl, token, id, deps.fetch);
      if (item && (item.id !== id || typeof item.revisionDate !== 'string' || !Number.isFinite(Date.parse(item.revisionDate)))) {
        throw new ServerError('Not the item we asked for');
      }
      return item as StoredItem | null;
    });

  /** A new login has no id before the server gives one, but its item key is random. */
  async function findCreated(ctx: { s: S }, p: Pending, id: string | null): Promise<StoredItem | null> {
    if (id) {
      const item = await loadItem(ctx, id);
      if (item?.key === p.sent.key) return item;
    }
    const { ciphers } = await withToken(ctx, (token) => fetchSync(ctx.s.account.serverUrl, token, deps.fetch));
    return (ciphers as StoredItem[]).find((c) => c?.key === p.sent.key) ?? null;
  }

  /** Someone else's version, now also in the local copy. Null if the session ended meanwhile. */
  async function changedElsewhere(ctx: { s: S }, item: StoredItem, seen: StoredItem | null): Promise<SaveResult | null> {
    const copy = await deps.storeItem(ctx.s, item, deps.now());
    if (!copy || !deps.isOpen(ctx.s)) return null;
    await noteSeen(ctx.s, item.id, item);
    if (!deps.isOpen(ctx.s)) return null;
    const [changed, current] = [await compare(ctx.s, seen, item), await readFormValues(item, savedAccount(ctx.s)).catch(() => null)];
    if (!deps.isOpen(ctx.s)) return null;
    return { kind: 'changed', id: item.id, revision: item.revisionDate!, changed, current };
  }

  /** The values of a login that asks for the master password only after `openForm` got it. */
  function withoutSecrets(result: SaveResult, stamp: string | null): SaveResult {
    if (result.kind !== 'changed' || !result.current?.reprompt || (stamp && allowed.get(result.id) === stamp)) return result;
    const { current: _current, ...rest } = result;
    return { ...rest, needsPassword: true };
  }

  /** What was typed since the save goes on as an edit of the saved login. Only inside the write queue. */
  async function settleDraftIn(s: S, p: Pending, item: StoredItem, isSaved: boolean): Promise<boolean> {
    const draft = await readDraft(s, p.form);
    const isOther = p.form === NEW_LOGIN && draft?.start !== p.start;
    if (!draft || isOther) return false;
    const isDone = isSaved && draft.rev === p.rev;
    if (!isDone) {
      const sent = await openBox<LoginChanges>(s, p.form, p.box);
      const next = { start: draft.start, base: item.revisionDate!, changes: afterSave(draft.changes, sent), seen: item };
      await writeDraft(s, item.id, next, draft.rev);
    }
    if (isDone || p.form !== item.id) await change<StoredDraft>(DRAFTS, (all) => delete all[p.form]);
    return !isDone;
  }

  /** Looks at the server and says how a save ended. `answer` is null when there was no clear one. */
  async function settle(
    ctx: { s: S },
    p: Pending,
    answer: { id: string | null; refusal: string | null; status?: number } | null,
  ): Promise<SaveResult> {
    const checkAfter = p.sentAt + LATE_MS;
    // Taken first: a look that started too early proves nothing.
    const isLate = deps.now() >= checkAfter;
    let item: StoredItem | null;
    try {
      item = p.itemId ? await loadItem(ctx, p.itemId) : await findCreated(ctx, p, answer?.id ?? null);
    } catch {
      return { kind: 'unsure', checkAfter };
    }
    // Locked meanwhile: show and store nothing. The note stays for the next unlock.
    if (!deps.isOpen(ctx.s)) return { kind: 'unsure', checkAfter };

    if (item && isStored(p.sent, item)) {
      const copy = await deps.storeItem(ctx.s, item, deps.now());
      if (!copy) return { kind: 'unsure', checkAfter };
      const draftLeft = await deps.inSession(ctx.s, async () => {
        const left = await settleDraftIn(ctx.s, p, item, true);
        if (!deps.isOpen(ctx.s)) return null;
        await deletePending(p);
        return left;
      }).catch(() => null);
      if (draftLeft === null) return { kind: 'unsure', checkAfter };
      return { kind: 'saved', id: item.id, copy, ...(draftLeft && { draftLeft: true as const }) };
    }
    if (p.itemId && (!item || item.deletedDate)) {
      if (!(await dropPendingIn(ctx.s, p))) return { kind: 'unsure', checkAfter };
      return no('deleted');
    }
    if (item && (!p.itemId || item.revisionDate !== p.base)) {
      const result = await changedElsewhere(ctx, item, p.before);
      if (!result) return { kind: 'unsure', checkAfter };
      const dropped = await deps.inSession(ctx.s, async () => {
        if (!p.itemId) await settleDraftIn(ctx.s, p, item, false);
        if (!deps.isOpen(ctx.s)) return null;
        await deletePending(p);
        return true as const;
      });
      if (!dropped) return { kind: 'unsure', checkAfter };
      return result;
    }
    if (answer) {
      if (!(await dropPendingIn(ctx.s, p))) return { kind: 'unsure', checkAfter };
      const why = answer.refusal ?? '';
      const more = typeof answer.status === 'number' ? { httpStatus: answer.status } : {};
      if (/restricted from saving items to your personal vault/i.test(why)) return no('policy', more);
      return no(/exceeds the maximum encrypted value length/i.test(why) ? 'too_big' : 'refused', more);
    }
    if (!isLate) return { kind: 'unsure', checkAfter, notThereYet: true };
    await deps.inSession(ctx.s, () =>
      change<Pending>(PENDING, (all) => (all[pendingKey(p.form, p.start)] = { ...p, state: 'lost' })),
    );
    return no('never_arrived');
  }

  // --- Saving ---

  /** With the signatures as they were checked at the last sync. Good for reading, not for sending. */
  const savedAccount = (s: S): SaveAccount => ({ userKey: s.userKey, v2: s.account.v2 ?? null, userId: '' });
  const isChecked = (s: S) => s.userKey.version === 1 || Boolean(s.account.v2);

  async function checkAccount(ctx: { s: S }): Promise<SaveAccount> {
    const profile = await withToken(ctx, (token) => fetchProfile(ctx.s.account.serverUrl, token, deps.fetch));
    const { userKey, account } = ctx.s;
    // An old session can keep working after the keys were replaced. Nobody could open what we'd send.
    if (profile.key !== account.wrappedUserKey) throw new Refused(no('keys_changed'));
    // Only a whole sync that passes ends this, not one good answer.
    if ((await deps.syncBlock()) === 'sync_stopped') throw new Refused(no('sync_stopped'));
    try {
      const v2 = await checkAccountKeys(profile.accountKeys, profile.privateKey, userKey);
      checkSameAccount(v2, userKey.version, account.v2 ?? null);
      if (isChecked(ctx.s) && typeof profile.id === 'string') return { userKey, v2, userId: profile.id };
    } catch {
      // Told below
    }
    throw new Refused(no('account_check'));
  }

  async function checkPassword(s: S, id: string, masterPassword: string | undefined): Promise<NotSaved | null> {
    if (deps.hasPasswordAllowance(id)) return null;
    if (!masterPassword) return no('reprompt_required');
    const res = await deps.verifyPassword(masterPassword, id === NEW_LOGIN ? undefined : id);
    if (res.ok) return null;
    const { retryAfterMs } = res;
    const reason = res.reason === 'wrong_password' || res.reason === 'rate_limited' || res.reason === 'locked' ? res.reason : 'failed';
    return no(reason, retryAfterMs === undefined ? {} : { retryAfterMs });
  }

  type SaveRequest = Extract<BgSaveRequest, { type: 'save' }>;

  /** Null when the server says the token ran out, which it does before anything else. */
  async function sendOnce(ctx: { s: S }, req: SaveRequest, draft: Draft & { rev: number }): Promise<SaveResult | null> {
    const isNew = req.form === NEW_LOGIN;
    const account = await checkAccount(ctx);
    let raw: StoredItem | null = null;
    if (!isNew) {
      raw = await loadItem(ctx, req.form);
      if (!raw || raw.deletedDate) return no('deleted');
      if (raw.revisionDate !== draft.base) return (await changedElsewhere(ctx, raw, draft.seen)) ?? no('locked');
    }
    if ((raw ? raw.reprompt : draft.reprompt) && allowed.get(req.form) !== ctx.s.stamp) {
      const refusal = await checkPassword(ctx.s, req.form, req.masterPassword);
      if (refusal) return refusal;
    }
    const sent = raw
      ? await buildEdit(raw, draft.changes, account, new Date(deps.now()))
      : await buildCreate(draft.changes, account, draft.reprompt);
    const { s } = ctx;
    const box = await sealBox(s, req.form, draft.changes);
    const p: Pending = {
      form: req.form,
      itemId: raw?.id ?? null,
      deviceId: s.account.deviceId,
      start: draft.start,
      rev: draft.rev,
      sentAt: deps.now(),
      base: draft.base,
      before: raw,
      sent,
      box,
      state: 'sent',
    };
    let noted: true | null;
    try {
      noted = await deps.inSession(s, async () => {
        await change<Pending>(PENDING, (all) => (all[pendingKey(p.form, p.start)] = p));
        return true as const;
      });
    } catch {
      return no('no_room');
    }
    if (!noted || !deps.isOpen(s)) {
      await dropPending(p);
      return no('locked');
    }
    let answer = null;
    try {
      answer = await sendCipher(s.account.serverUrl, s.accessToken!, p.itemId, JSON.stringify(sent), deps.fetch);
    } catch (err) {
      if (err instanceof SessionEndedError) {
        await dropPending(p);
        return null;
      }
      // Anything else can come after the server wrote it.
    }
    // From here on, nothing that goes wrong on this device may read as "not saved".
    return settle(ctx, p, answer).catch(() => ({ kind: 'unsure' as const, checkAfter: p.sentAt + LATE_MS }));
  }

  async function save(req: SaveRequest): Promise<SaveResult> {
    const first = await deps.openSession();
    if (!first) return no('locked');
    const ctx = { s: first };
    let put: Put;
    try {
      put = await putDraft(ctx.s, req.form, req.rev, req.base, req.changes);
    } catch {
      return no('no_room');
    }
    if (!put) return no('locked');
    if (!put.ok) return no('behind');
    const { draft } = put;
    if (Object.keys(draft.changes).length === 0) return no('nothing_changed');
    try {
      // An earlier try without an answer comes first. It may have arrived after all.
      const earlier = (await read<Pending>(PENDING))[pendingKey(req.form, draft.start)];
      if (earlier?.deviceId === ctx.s.account.deviceId) {
        const result = await settle(ctx, earlier, null);
        if (result.kind === 'saved' || result.kind === 'unsure') return result;
        if (result.kind === 'changed' && !earlier.itemId) return result;
      }
      const result = await sendOnce(ctx, req, draft);
      if (result) return result;
      const prev = ctx.s;
      const next = await deps.renew();
      if (!sameSession(prev, next)) return no(deps.isOpen(prev) ? 'session' : 'locked');
      if (!next.accessToken) return no('session');
      ctx.s = next;
      return (await sendOnce(ctx, req, draft)) ?? no('session');
    } catch (err) {
      return beforeSending(err);
    }
  }

  /** One at a time for each form, here and not in the popup, which can close and open again. */
  function runOne(form: SaveForm, what: string, fn: () => Promise<SaveResult>): Promise<SaveResult> {
    const already = running.get(form);
    // The same press twice is one save. Something else typed elsewhere must not look saved.
    if (already) return already.what === what ? already.done : Promise.resolve(no('busy'));
    const mine = results;
    const done = fn()
      .catch(() => no('failed'))
      .then((result) => {
        running.delete(form);
        mine.set(form, result);
        deps.notify();
        return result;
      });
    running.set(form, { what, done });
    return done;
  }

  async function pendingOf(s: S): Promise<Pending[]> {
    const all = Object.values(await read<Pending>(PENDING));
    return all.filter((p) => p.deviceId === s.account.deviceId).sort((a, b) => b.sentAt - a.sentAt);
  }

  async function check(form: SaveForm): Promise<SaveResult> {
    const s = await deps.openSession();
    if (!s) return no('locked');
    const p = (await pendingOf(s)).find((x) => x.form === form);
    return p ? settle({ s }, p, null) : (results.get(form) ?? no('nothing_changed'));
  }

  /** After a start or an unlock: how did saves end that were cut off, and can the disk take what it refused? */
  async function resume(): Promise<void> {
    const s = await deps.openSession();
    if (!s) return;
    for (const p of await pendingOf(s)) {
      if (p.state === 'sent' && !running.has(p.form)) await runOne(p.form, 'check', () => settle({ s }, p, null));
    }
    for (const a of Object.values((await read<AheadItem>(AHEAD)) ?? {})) {
      if (a.deviceId === s.account.deviceId) await deps.storeItem(s, a.item, a.savedAt);
    }
  }

  // --- Messages ---

  async function openForm(req: Extract<BgSaveRequest, { type: 'openForm' }>): Promise<BgOpenFormResponse> {
    const s = await deps.openSession();
    if (!s) return problem(no('locked'));
    const form = req.itemId ?? NEW_LOGIN;
    if (!isChecked(s)) return problem(no('account_check'));
    const getDraft = () => deps.inSession(s, async () => ({ draft: await readDraft(s, form) }));
    let item: StoredItem | null = null;
    let values: LoginFormValues | null = null;
    if (req.itemId !== null) {
      const found = await deps.cachedItem(req.itemId);
      if (!found.ok) {
        const left = found.reason === 'not_found' ? (await getDraft())?.draft : null;
        if (left) return { ...problem(no('deleted')), rev: left.rev };
        const known = found.reason === 'locked' || found.reason === 'not_found' || found.reason === 'not_login';
        return { ...problem(no(known ? (found.reason as SaveProblem) : 'failed')), error: found.error };
      }
      try {
        item = found.item;
        values = await readFormValues(item, savedAccount(s));
      } catch (err) {
        return problem(beforeSending(err));
      }
    }
    const got = await getDraft();
    if (!got) return problem(no('locked'));
    const { draft } = got;
    const asks = values?.reprompt || draft?.reprompt;
    if (asks && !(values === null && allowed.get(form) === s.stamp)) {
      const refusal = await checkPassword(s, form, req.masterPassword);
      if (refusal) return problem(refusal);
    }
    const revision = item?.revisionDate ?? null;
    const isBehind = draft !== null && draft.base !== revision;
    const changed = isBehind && item ? await compare(s, draft.seen, item) : [];
    const blocked = await deps.syncBlock();
    if (item) await noteSeen(s, form, item);
    if (!deps.isOpen(s)) return problem(no('locked'));
    if (asks) allowed.set(form, s.stamp);
    return {
      ok: true,
      form,
      rev: draft?.rev ?? 0,
      values,
      revision,
      draft: draft && { changes: draft.changes, base: draft.base, changed },
      blocked,
    };
  }

  async function storeDraft(
    req: Extract<BgSaveRequest, { type: 'putDraft' | 'generateIntoDraft' }>,
  ): Promise<BgDraftResponse> {
    const s = await deps.openSession();
    if (!s) return problem(no('locked'));
    let { changes } = req;
    let value: string | undefined;
    if (req.type === 'generateIntoDraft') {
      const made = await deps.generate(req.options);
      if (!made.ok) return { ...problem(no('failed')), error: made.error };
      value = made.value;
      changes = { ...changes, password: value };
    }
    const put = await putDraft(s, req.form, req.rev, req.base, changes).catch(() => undefined);
    if (put === undefined) return problem(no('no_room'));
    if (put === null || !deps.isOpen(s)) return problem(no('locked'));
    if (!put.ok) return { ...problem(no('behind')), rev: put.rev };
    return { ok: true, rev: put.draft.rev, ...(value !== undefined && { value }) };
  }

  async function status(): Promise<BgSaveStatusResponse> {
    const s = await deps.openSession();
    const locked = async () => {
      const hasDraft = await deps.queue(async () => Object.keys(await read(DRAFTS)).length > 0).catch(() => false);
      return { ...problem(no('locked')), hasDraft };
    };
    if (!s) return locked();
    const got = await deps.inSession(s, async () => {
      const drafts: SaveForm[] = [];
      for (const form of Object.keys(await read<StoredDraft>(DRAFTS))) if (await readDraft(s, form)) drafts.push(form);
      const draftLost = (await area.get(DRAFT_LOST))[DRAFT_LOST] === true;
      return { drafts, draftLost, pending: await pendingOf(s) };
    });
    if (!got) return locked();
    const unsure = new Map<SaveForm, SaveResult>();
    for (const p of got.pending) if (p.state === 'sent') unsure.set(p.form, { kind: 'unsure', checkAfter: p.sentAt + LATE_MS });
    const resultOf = (form: SaveForm) => {
      const result = results.get(form) ?? unsure.get(form);
      return result ? withoutSecrets(result, s.stamp) : null;
    };
    const forms = [...new Set([...got.drafts, ...running.keys(), ...unsure.keys(), ...results.keys()])];
    return {
      ok: true,
      draftLost: got.draftLost,
      forms: forms.map((form) => ({
        form,
        hasDraft: got.drafts.includes(form),
        saving: running.has(form),
        result: running.has(form) ? null : resultOf(form),
      })),
    };
  }

  async function discard(form: SaveForm, rev: number): Promise<BgDraftResponse> {
    const s = await deps.openSession();
    if (!s) return problem(no('locked'));
    if (running.has(form)) return problem(no('busy'));
    const now = await deps.inSession(s, async () => {
      const draft = await readDraft(s, form);
      if ((draft?.rev ?? 0) !== rev) return draft?.rev ?? 0;
      await change<StoredDraft>(DRAFTS, (all) => delete all[form]);
      const key = pendingKey(form, draft?.start ?? 0);
      if ((await read<Pending>(PENDING))[key]?.state === 'lost') await change<Pending>(PENDING, (all) => delete all[key]);
      return rev;
    });
    if (now === null) return problem(no('locked'));
    if (now !== rev) return { ...problem(no('behind')), rev: now };
    results.delete(form);
    allowed.delete(form);
    return { ok: true, rev: 0 };
  }

  async function toNew(req: Extract<BgSaveRequest, { type: 'draftToNew' }>): Promise<BgDraftResponse> {
    const s = await deps.openSession();
    if (!s) return problem(no('locked'));
    const { form } = req;
    if (form === NEW_LOGIN) return problem(no('failed'));
    if (running.has(form) || running.has(NEW_LOGIN)) return problem(no('busy'));
    const first = await deps.inSession(s, async () => ({ draft: await readDraft(s, form) }));
    if (!first) return problem(no('locked'));
    if (!first.draft) return { ...problem(no('behind')), rev: 0 };
    // Without a copy of the old login nobody knows whether it asked for the password.
    const asks = !first.draft.seen || first.draft.seen.reprompt === 1;
    if (asks && allowed.get(form) !== s.stamp) {
      const refusal = await checkPassword(s, form, req.masterPassword);
      if (refusal) return problem(refusal);
    }
    const moved = await deps.inSession(s, async (): Promise<BgDraftResponse> => {
      const draft = await readDraft(s, form);
      if (!draft || draft.rev !== req.rev) return { ...problem(no('behind')), rev: draft?.rev ?? 0 };
      if (await readDraft(s, NEW_LOGIN)) return problem(no('draft_exists'));
      const { seen } = draft;
      const values = seen && (await readFormValues(seen, savedAccount(s)));
      const typed = { ...draft.changes, uris: draft.changes.uris?.map(({ uri }) => ({ was: null, uri })) ?? [] };
      const changes = seen ? await asNewLogin(seen, draft.changes, savedAccount(s)) : typed;
      const next: Draft = { start: deps.now(), base: null, changes, seen: null, ...(asks && { reprompt: true as const }) };
      const rev = await writeDraft(s, NEW_LOGIN, next, 0);
      await change<StoredDraft>(DRAFTS, (all) => delete all[form]);
      if ((await read<Pending>(PENDING))[form]?.state === 'lost') await change<Pending>(PENDING, (all) => delete all[form]);
      if (asks) allowed.set(NEW_LOGIN, s.stamp);
      const left: LeftBehind | null = values && { attachments: values.attachments, passkeys: values.passkeys, fields: values.fields };
      return { ok: true, rev, left };
    }).catch((err: unknown) => problem(beforeSending(err)));
    if (moved === null) return problem(no('locked'));
    if (moved.ok) {
      results.delete(form);
      results.delete(NEW_LOGIN);
      allowed.delete(form);
    }
    return moved;
  }

  async function lostSeen(): Promise<BgDraftResponse> {
    const s = await deps.openSession();
    const done = s && (await deps.inSession(s, async () => (await area.remove(DRAFT_LOST), true)));
    return done ? { ok: true, rev: 0 } : problem(no('locked'));
  }

  /** For the window: the session that is open now decides what it may see. */
  const answer = async (result: Promise<SaveResult>) => {
    const done = await result;
    return done.kind === 'changed' ? withoutSecrets(done, (await deps.openSession())?.stamp ?? null) : done;
  };

  async function handleMessage(req: BgSaveRequest): Promise<BgSaveResponse> {
    switch (req.type) {
      case 'openForm':
        return openForm(req);
      case 'putDraft':
      case 'generateIntoDraft':
        return storeDraft(req);
      case 'save':
        return answer(runOne(req.form, JSON.stringify([req.rev, req.base, req.changes]), () => save(req)));
      case 'checkSave':
        return answer(runOne(req.form, 'check', () => check(req.form)));
      case 'saveStatus':
        return status();
      case 'discardForm':
        return discard(req.form, req.rev);
      case 'draftLostSeen':
        return lostSeen();
      case 'draftToNew':
        return toNew(req);
    }
  }

  async function hasNewLoginDraft(): Promise<boolean> {
    const s = await deps.openSession();
    if (!s) return false;
    const found = await deps.inSession(s, async () => Boolean(await readDraft(s, NEW_LOGIN)));
    return found === true;
  }

  /** Reuses the exact serialized openForm/putDraft/save/settle/conflict path without clobbering popup drafts. */
  async function autoSaveCreate(changes: LoginChanges): Promise<SaveResult> {
    const s = await deps.openSession();
    if (!s) return no('locked');
    const existing = await deps.inSession(s, async () => ({ draft: await readDraft(s, NEW_LOGIN) }));
    if (existing === null) return no('locked');
    if (existing.draft) return no('draft_exists');
    const opened = await openForm({ type: 'openForm', itemId: null });
    if (!opened.ok) return no(opened.reason);
    if (opened.draft) return no('draft_exists');
    return answer(
      runOne(opened.form, `autosave-create:${opened.rev}`, () =>
        save({ type: 'save', form: opened.form, rev: opened.rev, base: null, changes }),
      ),
    );
  }

  /** Reuses the exact serialized openForm/putDraft/save/settle/conflict path; refuses to overwrite changed items. */
  async function autoSaveUpdate(
    itemId: string,
    baseRevision: string,
    changes: LoginChanges,
  ): Promise<SaveResult> {
    const opened = await openForm({ type: 'openForm', itemId });
    if (!opened.ok) return no(opened.reason);
    if (opened.draft) return no('draft_exists');
    return answer(
      runOne(opened.form, `autosave-update:${opened.rev}`, () =>
        save({ type: 'save', form: opened.form, rev: opened.rev, base: baseRevision, changes }),
      ),
    );
  }

  return {
    handleMessage,
    resume,
    hasNewLoginDraft,
    autoSaveCreate,
    autoSaveUpdate,
    /** When locking: a save that is still running can't bring its result back. */
    forget(): void {
      results = new Map();
      allowed = new Map();
    },
  };
}
