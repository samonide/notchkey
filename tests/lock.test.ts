import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeLockAt,
  isSessionExpired,
  resolveSessionStatus,
  formatLockReason,
  formatUntilLabel,
  STAY_DURATIONS_MS,
  type LockReason,
} from '../src/lock/state.js';

describe('Lock & session state machine', () => {
  const T0 = Date.UTC(2026, 11, 26, 9, 0, 0); // 2026-12-26 09:00:00 UTC

  it('honours "Stay unlocked for" durations exactly', () => {
    assert.equal(STAY_DURATIONS_MS['4h'], 4 * 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['12h'], 12 * 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['7d'], 7 * 24 * 60 * 60 * 1000);

    assert.equal(computeLockAt('browser', T0), null);
    assert.equal(computeLockAt('4h', T0), T0 + 4 * 60 * 60 * 1000);
    assert.equal(computeLockAt('12h', T0), T0 + 12 * 60 * 60 * 1000);
    assert.equal(computeLockAt('7d', T0), T0 + 7 * 24 * 60 * 60 * 1000);
  });

  it('detects expiry including after computer sleep past lockAt', () => {
    const lockAt = computeLockAt('4h', T0)!;
    assert.equal(isSessionExpired(lockAt, lockAt - 1), false);
    assert.equal(isSessionExpired(lockAt, lockAt), true);
    // Simulate waking from computer sleep 3 hours after deadline
    assert.equal(isSessionExpired(lockAt, lockAt + 3 * 3600 * 1000), true);
    // "Until the browser closes" never expires by clock
    assert.equal(isSessionExpired(null, T0 + 365 * 24 * 3600 * 1000), false);
  });

  it('stays unlocked across background SW/event-page restart when session key exists and not expired', () => {
    const lockAt = computeLockAt('12h', T0)!;
    const status = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: true,
      lockAt,
      stayDuration: '12h',
      storedLockReason: null,
      now: T0 + 60 * 1000,
    });
    assert.equal(status.state, 'unlocked');
    assert.equal(status.lockReason, null);
  });

  it('locks with timeout reason when waking after lockAt (alarm or sleep)', () => {
    const lockAt = computeLockAt('4h', T0)!;
    const status = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: true,
      lockAt,
      stayDuration: '4h',
      storedLockReason: null,
      now: lockAt + 5000,
    });
    assert.equal(status.state, 'locked');
    assert.equal(status.lockReason?.kind, 'timeout');
    assert.equal(status.lockReason?.at, lockAt);
    assert.equal(status.lockReason?.duration, '4h');
  });

  it('reports browser restart when account exists, session key is gone, and no explicit lock reason was recorded', () => {
    const status = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: false,
      lockAt: null,
      stayDuration: '12h',
      storedLockReason: null,
      now: T0,
    });
    assert.equal(status.state, 'locked');
    assert.equal(status.lockReason?.kind, 'restart');
  });

  it('preserves explicit manual lock and session_ended reasons', () => {
    const manual: LockReason = { kind: 'manual', at: T0 };
    const s1 = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: false,
      lockAt: null,
      stayDuration: '12h',
      storedLockReason: manual,
      now: T0 + 1000,
    });
    assert.equal(s1.state, 'locked');
    assert.equal(s1.lockReason?.kind, 'manual');

    const ended: LockReason = { kind: 'session_ended', at: T0 };
    const s2 = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: false,
      lockAt: null,
      stayDuration: '12h',
      storedLockReason: ended,
      now: T0 + 1000,
    });
    assert.equal(s2.state, 'locked');
    assert.equal(s2.lockReason?.kind, 'session_ended');
  });

  it('returns setup state when no account is configured', () => {
    const status = resolveSessionStatus({
      hasAccount: false,
      hasSessionKey: false,
      lockAt: null,
      stayDuration: '12h',
      storedLockReason: null,
      now: T0,
    });
    assert.equal(status.state, 'setup');
  });

  it('formats distinct, clear human-readable messages for every lock reason', () => {
    const msgManual = formatLockReason({ kind: 'manual', at: T0 });
    const msgTimeout = formatLockReason({ kind: 'timeout', at: T0, duration: '12h' });
    const msgRestart = formatLockReason({ kind: 'restart', at: T0 });
    const msgEnded = formatLockReason({ kind: 'session_ended', at: T0 });

    assert.match(msgManual, /locked/i);
    assert.match(msgTimeout, /12 hours/i);
    assert.match(msgRestart, /browser/i);
    assert.match(msgEnded, /server|session/i);
    assert.equal(new Set([msgManual, msgTimeout, msgRestart, msgEnded]).size, 4);
  });

  it('formats "Unlocked until" label for browser vs timed durations (D11: 6+ days shows date)', () => {
    assert.equal(formatUntilLabel('browser', null), 'the browser closes');
    const label4h = formatUntilLabel('4h', T0 + 4 * 3600 * 1000, T0);
    assert.ok(label4h.length >= 4);
    // D11: 7 days ahead from 2026-12-26 09:00 UTC is 2 January 2027 — must include day & month name, not weekday
    const label7d = formatUntilLabel('7d', T0 + 7 * 24 * 3600 * 1000, T0);
    assert.match(label7d, /\b2 January\b/i);
  });
});
