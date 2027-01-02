import type { WebExtApi } from '../platform/ext.js';
import type { ClipboardClearSetting } from '../types/vault.js';

export const ALARM_CLIPBOARD_CLEAR = 'nk-clipboard-clear';
export const SESSION_CLIPBOARD_CLEAR_AT = 'clipboardClearAt';

export const CLIPBOARD_CLEAR_OPTIONS: readonly ClipboardClearSetting[] = [
  'off',
  '30s',
  '60s',
  '120s',
];

export const CLIPBOARD_CLEAR_SECONDS: Record<ClipboardClearSetting, number> = {
  off: 0,
  '30s': 30,
  '60s': 60,
  '120s': 120,
};

export function parseClipboardClearSetting(raw: unknown): ClipboardClearSetting {
  return raw === '30s' || raw === '60s' || raw === '120s' ? raw : 'off';
}

export function clipboardClearSeconds(setting: ClipboardClearSetting | undefined): number {
  return setting ? CLIPBOARD_CLEAR_SECONDS[setting] : 0;
}

export interface ClipboardManagerDeps {
  now?: () => number;
  writeDirect?: (text: string) => Promise<boolean>;
  offscreenPath?: string;
}

export interface ClipboardManager {
  hasPermission(): Promise<boolean>;
  write(text: string): Promise<boolean>;
  scheduleClear(seconds: number): Promise<void>;
  cancelClear(): Promise<void>;
  clearIfArmed(): Promise<boolean>;
  handleAlarm(alarmName: string): Promise<boolean>;
  hasPendingClear(): Promise<boolean>;
}

const OFFSCREEN_PATH_DEFAULT = 'offscreen.html';

/**
 * Minimal clipboard helper for MV3 background scripts/service workers.
 *
 * - Never requests or uses `clipboardRead`.
 * - Never stores or logs secret plaintext.
 * - Uses Chrome's minimal offscreen document (`offscreen.html`) when available
 *   (and closes it immediately after copying so no hidden page lingers).
 * - Falls back to `navigator.clipboard.writeText` (Firefox / tests / SW 157+).
 * - Scheduled clears use both an alarm (survives SW restart) and an optional
 *   in-memory timeout for sub-minute intervals while the worker stays alive.
 */
export function createClipboardManager(
  ext: WebExtApi,
  deps: ClipboardManagerDeps = {},
): ClipboardManager {
  const nowFn = deps.now ?? Date.now;
  const offscreenPath = deps.offscreenPath ?? OFFSCREEN_PATH_DEFAULT;
  let clearTimer: ReturnType<typeof setTimeout> | null = null;
  let pendingInMemoryAt: number | null = null;
  // Serialize offscreen/clipboard operations so one call cannot close the offscreen doc mid-write.
  let opQueue: Promise<void> = Promise.resolve();

  function enqueue<T>(op: () => Promise<T>): Promise<T> {
    const run = opQueue.then(op, op);
    opQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async function hasPermission(): Promise<boolean> {
    if (typeof ext.permissions?.contains !== 'function') return false;
    try {
      return await ext.permissions.contains({ permissions: ['clipboardWrite'] });
    } catch {
      return false;
    }
  }

  async function ensureOffscreen(): Promise<boolean> {
    const offscreen = ext.offscreen;
    if (!offscreen) return false;
    try {
      if (typeof ext.runtime.getContexts === 'function') {
        const contexts = await ext.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] });
        if (contexts.length > 0) return true;
      }
      await offscreen.createDocument({
        url: offscreenPath,
        reasons: ['CLIPBOARD'],
        justification: 'Write copied login values or clear clipboard after opt-in timer.',
      });
      return true;
    } catch {
      return false;
    }
  }

  async function closeOffscreen(): Promise<void> {
    if (!ext.offscreen) return;
    try {
      if (typeof ext.runtime.getContexts === 'function') {
        const contexts = await ext.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] });
        if (contexts.length === 0) return;
      }
      await ext.offscreen.closeDocument();
    } catch {
      // Best-effort cleanup.
    }
  }

  async function writeImpl(text: string): Promise<boolean> {
    if (deps.writeDirect) {
      try {
        return await deps.writeDirect(text);
      } catch {
        return false;
      }
    }

    // Firefox / newer service workers with direct writeText support.
    const navClip = (globalThis as { navigator?: { clipboard?: { writeText?: (s: string) => Promise<void> } } })
      .navigator?.clipboard;
    if (navClip && typeof navClip.writeText === 'function' && !ext.offscreen) {
      try {
        await navClip.writeText(text);
        return true;
      } catch {
        return false;
      }
    }

    // Chrome MV3 offscreen document path.
    if (ext.offscreen) {
      const opened = await ensureOffscreen();
      if (!opened) return false;
      try {
        const res = (await ext.runtime.sendMessage({
          target: 'offscreen',
          type: 'clipboardWrite',
          text,
        })) as { ok?: boolean } | undefined;
        return Boolean(res?.ok);
      } catch {
        return false;
      } finally {
        await closeOffscreen();
      }
    }

    if (navClip && typeof navClip.writeText === 'function') {
      try {
        await navClip.writeText(text);
        return true;
      } catch {
        return false;
      }
    }

    return false;
  }

  function write(text: string): Promise<boolean> {
    return enqueue(() => writeImpl(text));
  }

  function clearMemoryTimer(): void {
    if (clearTimer !== null) {
      clearTimeout(clearTimer);
      clearTimer = null;
    }
    pendingInMemoryAt = null;
  }

  async function removeMarker(): Promise<void> {
    try {
      await ext.storage.session.remove(SESSION_CLIPBOARD_CLEAR_AT);
    } catch {
      // Best-effort marker cleanup.
    }
  }

  async function hasPendingClear(): Promise<boolean> {
    if (pendingInMemoryAt !== null) return true;
    try {
      const res = await ext.storage.session.get(SESSION_CLIPBOARD_CLEAR_AT);
      const at = res[SESSION_CLIPBOARD_CLEAR_AT];
      return typeof at === 'number' && Number.isFinite(at) && at > 0;
    } catch {
      return false;
    }
  }

  async function cancelClear(): Promise<void> {
    clearMemoryTimer();
    await removeMarker();
    try {
      await ext.alarms.clear(ALARM_CLIPBOARD_CLEAR);
    } catch {
      // Best-effort alarm clear.
    }
  }

  function runArmedClear(): Promise<boolean> {
    return enqueue(async () => {
      const armed = await hasPendingClear();
      clearMemoryTimer();
      await removeMarker();
      try {
        await ext.alarms.clear(ALARM_CLIPBOARD_CLEAR);
      } catch {
        // Best-effort alarm clear.
      }
      if (!armed) return false;
      if (!(await hasPermission())) return false;
      return writeImpl('');
    });
  }

  async function scheduleClear(seconds: number): Promise<void> {
    await cancelClear();
    if (!Number.isFinite(seconds) || seconds <= 0) return;
    if (!(await hasPermission())) return;
    const ms = Math.round(seconds * 1000);
    const when = nowFn() + ms;
    pendingInMemoryAt = when;
    try {
      await ext.storage.session.set({ [SESSION_CLIPBOARD_CLEAR_AT]: when });
    } catch {
      // Non-fatal: in-memory timer and alarm still cover this wake cycle.
    }
    try {
      await ext.alarms.create(ALARM_CLIPBOARD_CLEAR, { when });
    } catch {
      // Non-fatal when alarms unavailable.
    }
    clearTimer = setTimeout(() => {
      void runArmedClear();
    }, ms);
    if (typeof (clearTimer as unknown as { unref?: () => void }).unref === 'function') {
      (clearTimer as unknown as { unref: () => void }).unref();
    }
  }

  async function clearIfArmed(): Promise<boolean> {
    if (!(await hasPendingClear())) return false;
    return runArmedClear();
  }

  async function handleAlarm(alarmName: string): Promise<boolean> {
    if (alarmName !== ALARM_CLIPBOARD_CLEAR) return false;
    return runArmedClear();
  }

  return {
    hasPermission,
    write,
    scheduleClear,
    cancelClear,
    clearIfArmed,
    handleAlarm,
    hasPendingClear,
  };
}
