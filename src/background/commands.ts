import type { WebExtApi } from '../platform/ext.js';

export const COMMAND_IDS = {
  autofillLogin: 'autofill-login',
  lockVault: 'lock-vault',
  copyTotp: 'copy-totp',
  generatePassword: 'generate-password',
} as const;

export interface ShortcutInfo {
  name: string;
  description: string;
  shortcut: string;
}

export type ActionOutcome =
  | 'ok'
  | 'locked'
  | 'no_match'
  | 'ambiguous'
  | 'reprompt_required'
  | 'unsafe_page'
  | 'failed';

export type CommandFailureReason = Exclude<ActionOutcome, 'ok'> | 'unknown';

export type CommandResult =
  | { ok: true; command: string }
  | { ok: false; reason: CommandFailureReason };

export interface CommandsManagerDeps {
  isUnlocked(): boolean | Promise<boolean>;
  lockVault(): Promise<unknown>;
  autofillActiveTab(): Promise<unknown>;
  copyActiveTabTotp(): Promise<unknown>;
  generateAndCopy(): Promise<unknown>;
  onFailure?(reason: 'locked' | 'failed'): void;
}

export interface CommandsManager {
  attach(): void;
  handleCommand(command: string): Promise<CommandResult>;
  listShortcuts(): Promise<ShortcutInfo[]>;
}

const KNOWN_COMMANDS = new Set<string>(Object.values(COMMAND_IDS));
const ACTION_FAILURE_OUTCOMES = new Set<string>([
  'locked',
  'no_match',
  'ambiguous',
  'reprompt_required',
  'unsafe_page',
  'failed',
]);

/**
 * MV3 keyboard command dispatcher.
 *
 * - Refuses fill/TOTP/generate commands cleanly when the vault is locked.
 * - `lock-vault` always delegates to lock (safe when already locked).
 * - Never writes generated passwords into page DOM or content scripts.
 */
export function createCommandsManager(ext: WebExtApi, deps: CommandsManagerDeps): CommandsManager {
  let attached = false;

  async function handleCommand(command: string): Promise<CommandResult> {
    if (!KNOWN_COMMANDS.has(command)) {
      return { ok: false, reason: 'unknown' };
    }
    try {
      if (command === COMMAND_IDS.lockVault) {
        await deps.lockVault();
        return { ok: true, command };
      }
      if (!(await deps.isUnlocked())) {
        deps.onFailure?.('locked');
        return { ok: false, reason: 'locked' };
      }
      let outcome: unknown;
      switch (command) {
        case COMMAND_IDS.autofillLogin:
          outcome = await deps.autofillActiveTab();
          break;
        case COMMAND_IDS.copyTotp:
          outcome = await deps.copyActiveTabTotp();
          break;
        case COMMAND_IDS.generatePassword:
          outcome = await deps.generateAndCopy();
          break;
        default:
          return { ok: false, reason: 'unknown' };
      }
      if (typeof outcome === 'string' && ACTION_FAILURE_OUTCOMES.has(outcome)) {
        return { ok: false, reason: outcome as Exclude<ActionOutcome, 'ok'> };
      }
      return { ok: true, command };
    } catch {
      deps.onFailure?.('failed');
      return { ok: false, reason: 'failed' };
    }
  }

  function attach(): void {
    if (attached || !ext.commands) return;
    ext.commands.onCommand.addListener((command) => {
      void handleCommand(command);
    });
    attached = true;
  }

  async function listShortcuts(): Promise<ShortcutInfo[]> {
    if (!ext.commands || typeof ext.commands.getAll !== 'function') return [];
    try {
      const all = await ext.commands.getAll();
      return all
        .filter((c) => typeof c?.name === 'string' && KNOWN_COMMANDS.has(c.name))
        .map((c) => ({
          name: c.name,
          description: typeof c.description === 'string' ? c.description : c.name,
          shortcut: typeof c.shortcut === 'string' ? c.shortcut : '',
        }));
    } catch {
      return [];
    }
  }

  return {
    attach,
    handleCommand,
    listShortcuts,
  };
}
