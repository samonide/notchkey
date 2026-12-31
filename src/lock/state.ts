import type { LockReason, StayDuration } from '../types/vault.js';

export type { LockReason, StayDuration };

export const CUSTOM_LOCK_MIN_MINUTES = 1;
export const CUSTOM_LOCK_MAX_MINUTES = 10080; // 7 days
export const DEFAULT_CUSTOM_LOCK_MINUTES = 30;
export const DEFAULT_IDLE_LOCK_MINUTES = 15;

export const STAY_LABELS: Record<StayDuration, string> = {
  browser: 'Until the browser closes',
  '15m': '15 minutes',
  '1h': '1 hour',
  '4h': '4 hours',
  '12h': '12 hours',
  '24h': '24 hours',
  '7d': '7 days',
  custom: 'Custom…',
};

export const STAY_DURATIONS_MS: Record<Exclude<StayDuration, 'browser' | 'custom'>, number> = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '4h': 4 * 60 * 60 * 1000,
  '12h': 12 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
};

export function isStayDuration(value: unknown): value is StayDuration {
  return typeof value === 'string' && Object.hasOwn(STAY_LABELS, value);
}

export function isValidCustomLockMinutes(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value >= CUSTOM_LOCK_MIN_MINUTES &&
    value <= CUSTOM_LOCK_MAX_MINUTES
  );
}

export function clampLockMinutes(
  value: unknown,
  fallback: number = DEFAULT_CUSTOM_LOCK_MINUTES,
): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  const rounded = Math.floor(value);
  if (rounded < CUSTOM_LOCK_MIN_MINUTES) return CUSTOM_LOCK_MIN_MINUTES;
  if (rounded > CUSTOM_LOCK_MAX_MINUTES) return CUSTOM_LOCK_MAX_MINUTES;
  return rounded;
}

export function formatMinutesLabel(minutes: number): string {
  const m = clampLockMinutes(minutes);
  if (m === 1) return '1 minute';
  if (m === 60) return '1 hour';
  if (m % 1440 === 0) {
    const days = m / 1440;
    return days === 1 ? '1 day' : `${days} days`;
  }
  if (m % 60 === 0) return `${m / 60} hours`;
  return `${m} minutes`;
}

export function computeLockAt(
  duration: StayDuration,
  now: number = Date.now(),
  customMinutes?: number,
): number | null {
  if (duration === 'browser') return null;
  if (duration === 'custom') {
    return now + clampLockMinutes(customMinutes, DEFAULT_CUSTOM_LOCK_MINUTES) * 60 * 1000;
  }
  return now + STAY_DURATIONS_MS[duration];
}

export function isSessionExpired(lockAt: number | null, now: number = Date.now()): boolean {
  if (lockAt === null) return false;
  return now >= lockAt;
}

export interface SessionStatusInput {
  hasAccount: boolean;
  hasSessionKey: boolean;
  lockAt: number | null;
  stayDuration: StayDuration;
  customLockMinutes?: number;
  storedLockReason: LockReason | null;
  now?: number;
}

export interface SessionStatusResult {
  state: 'setup' | 'locked' | 'unlocked';
  lockReason: LockReason | null;
  expiredNow: boolean;
}

export function resolveSessionStatus(input: SessionStatusInput): SessionStatusResult {
  const now = input.now ?? Date.now();
  if (!input.hasAccount) {
    return { state: 'setup', lockReason: null, expiredNow: false };
  }

  if (input.hasSessionKey) {
    if (isSessionExpired(input.lockAt, now)) {
      const duration: Exclude<StayDuration, 'browser'> =
        input.stayDuration === 'browser' ? '12h' : input.stayDuration;
      return {
        state: 'locked',
        lockReason: {
          kind: 'timeout',
          at: input.lockAt ?? now,
          duration,
          ...(duration === 'custom'
            ? { customMinutes: clampLockMinutes(input.customLockMinutes) }
            : {}),
        },
        expiredNow: true,
      };
    }
    return { state: 'unlocked', lockReason: null, expiredNow: false };
  }

  if (input.storedLockReason) {
    return { state: 'locked', lockReason: input.storedLockReason, expiredNow: false };
  }

  return {
    state: 'locked',
    lockReason: { kind: 'restart', at: now },
    expiredNow: false,
  };
}

function formatClockTime(ts: number): string {
  return new Date(ts).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
}

export function formatLockReason(reason: LockReason | null): string {
  if (!reason) return '';
  switch (reason.kind) {
    case 'manual':
      return `You locked the vault at ${formatClockTime(reason.at)}.`;
    case 'timeout': {
      const span =
        reason.duration === 'custom'
          ? formatMinutesLabel(clampLockMinutes(reason.customMinutes))
          : STAY_LABELS[reason.duration];
      return `Your ${span} ran out at ${formatClockTime(reason.at)}.`;
    }
    case 'idle':
      return `Locked after ${formatMinutesLabel(clampLockMinutes(reason.minutes, DEFAULT_IDLE_LOCK_MINUTES))} of inactivity at ${formatClockTime(reason.at)}.`;
    case 'restart':
      return 'Locked because the browser restarted.';
    case 'session_ended':
      return 'Your server ended the session. Enter your master password to sign in again.';
    case 'disabled':
      return 'This account is disabled. Contact whoever runs your server.';
  }
}

export function formatUntilLabel(
  duration: StayDuration,
  lockAt: number | null,
  now: number = Date.now(),
): string {
  if (lockAt === null) return 'the browser closes';
  const target = new Date(lockAt);
  const current = new Date(now);
  const time = formatClockTime(lockAt);
  if (target.toDateString() === current.toDateString()) {
    return time;
  }
  // D11: from 6 days ahead, show the calendar date ("2 January 18:05") instead of weekday.
  if (lockAt - now >= 6 * 24 * 60 * 60 * 1000) {
    const date = target.toLocaleDateString('en-GB', { day: 'numeric', month: 'long' });
    return `${date} ${time}`;
  }
  const weekday = target.toLocaleDateString('en-GB', { weekday: 'long' });
  return `${weekday} ${time}`;
}
