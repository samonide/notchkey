// Pure formatting helpers for the login detail screen (popup-only, zero secrets stored).
import { esc } from './home-helpers.js';

/** Formats 6-, 7-, or 8-digit TOTP codes in groups matching design/js/data.js. */
export function formatTotpCode(code: string): string {
  const clean = code.replace(/\s+/g, '');
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 7) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
  return clean;
}

/**
 * Renders a revealed password in mono HTML:
 * - Digits: bold + --digit colour (<b class="d">)
 * - Symbols: semibold + --symbol colour (<span class="s">)
 * - Letters of any alphabet: regular weight + default ink
 * - Leading and trailing whitespace: visibly framed (<span class="pw-sp">)
 * Everything is HTML-escaped.
 */
export function renderPasswordHtml(pw: string): string {
  const chars = Array.from(pw);
  let firstNonSpace = 0;
  while (firstNonSpace < chars.length && /\s/.test(chars[firstNonSpace]!)) {
    firstNonSpace++;
  }
  let lastNonSpace = chars.length - 1;
  while (lastNonSpace >= firstNonSpace && /\s/.test(chars[lastNonSpace]!)) {
    lastNonSpace--;
  }

  let out = '';
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const isEdgeSpace = /\s/.test(ch) && (i < firstNonSpace || i > lastNonSpace);
    if (isEdgeSpace) {
      out += `<span class="pw-sp">${esc(ch)}</span>`;
    } else if (/^[0-9]$/.test(ch)) {
      out += `<b class="d">${ch}</b>`;
    } else if (/^[\p{L}\p{M}]$/u.test(ch) || /\s/.test(ch)) {
      out += esc(ch);
    } else {
      out += `<span class="s">${esc(ch)}</span>`;
    }
  }
  return out;
}

/** Formats a real ISO revision date from the server ("11 November 2025"), or null if invalid. */
export function formatRevisionDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  const year = d.getUTCFullYear();
  if (year < 1970 || year > 2100) return null;
  return d.toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

/** Computes remaining seconds and [0, 1] progress ratio for the TOTP drain bar. */
export function computeTotpRemaining(
  validUntil: number,
  period: number,
  nowMs: number = Date.now(),
): { secondsLeft: number; ratio: number } {
  const periodMs = Math.max(1, period) * 1000;
  const remMs = Math.max(0, Math.min(periodMs, validUntil - nowMs));
  const secondsLeft = Math.max(0, Math.ceil(remMs / 1000));
  const ratio = Math.max(0, Math.min(1, remMs / periodMs));
  return { secondsLeft, ratio };
}

/** Detail-screen status note for logins that carry a saved passkey. */
export function passkeyDetailText(enabled: boolean): string {
  return enabled
    ? 'Saved in vault. Passkey sign-in is on.'
    : 'Saved in vault. Turn on Passkeys in Settings to use it.';
}

/** Validates a URI strictly for safe http/https tab launch; returns null otherwise. */
export function safeLaunchUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(trimmed);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.href;
  } catch {
    return null;
  }
}

export interface DetailRepromptFields<P> {
  repromptOpen: boolean;
  repromptBusy: boolean;
  repromptPending: P | null;
  repromptError: string;
}

/**
 * Computes next reprompt prompt state when getItemDetail resolves.
 * Preserves an active pending reprompt action (e.g. rowToggleFav) while locked.
 */
export function resolveDetailLoadRepromptState<P>(
  cur: DetailRepromptFields<P>,
  opts: {
    unchanged: boolean;
    resRepromptGranted: boolean;
    currentItemId: string | null;
    loadedItemId: string;
  },
): DetailRepromptFields<P> {
  const keepPending =
    !opts.resRepromptGranted &&
    cur.repromptOpen &&
    opts.currentItemId === opts.loadedItemId &&
    cur.repromptPending !== null;
  if (!opts.unchanged) {
    if (keepPending) {
      return {
        repromptOpen: true,
        repromptBusy: cur.repromptBusy,
        repromptPending: cur.repromptPending,
        repromptError: cur.repromptError,
      };
    }
    return {
      repromptOpen: !opts.resRepromptGranted,
      repromptBusy: false,
      repromptPending: null,
      repromptError: '',
    };
  }
  if (!opts.resRepromptGranted && !cur.repromptOpen) {
    return {
      repromptOpen: true,
      repromptBusy: cur.repromptBusy,
      repromptPending: null,
      repromptError: cur.repromptError,
    };
  }
  return { ...cur };
}

/** Returns true when cancelling #rf should return straight to Home in one click. */
export function shouldReturnHomeOnRepromptCancel(opts: {
  hasRepromptDetail: boolean;
  repromptGranted: boolean;
  repromptPending: { kind: string; fromHome?: boolean } | null;
}): boolean {
  return Boolean(
    (opts.repromptPending?.kind === 'fav' && opts.repromptPending.fromHome) ||
      (opts.hasRepromptDetail && !opts.repromptGranted),
  );
}

/**
 * Gates detail-screen personal actions.
 * Trash is restricted to ready logins so non-login reprompt status is never bypassed.
 */
export function computeDetailActionAccess(opts: {
  itemType: number;
  hasError: boolean;
  isClosed: boolean;
  shared: boolean;
  organisation: boolean;
  isRepromptLocked: boolean;
  detailStatus: string;
}): { canFavorite: boolean; canTrash: boolean } {
  const base =
    !opts.hasError &&
    !opts.isClosed &&
    !opts.shared &&
    !opts.organisation &&
    !opts.isRepromptLocked;
  return {
    canFavorite: base && (opts.itemType !== 1 || opts.detailStatus === 'ready'),
    canTrash: base && opts.itemType === 1 && opts.detailStatus === 'ready',
  };
}
