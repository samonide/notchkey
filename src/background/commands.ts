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

export type CommandResult =
  | { ok: true; command: string }
  | { ok: false; reason: 'locked' | 'unknown' | 'failed' };

export interface CommandsManagerDeps {
  isUnlocked(): boolean | Promise<boolean>;
  lockVault(): Promise<unknown>;
  autofillActiveTab(): Promise<unknown>;
  copyActiveTabTotp(): Promise<unknown>;
  generateAndCopy(): Promise<unknown>;
}

export interface CommandsManager {
  attach(): void;
  handleCommand(command: string): Promise<CommandResult>;
  listShortcuts(): Promise<ShortcutInfo[]>;
}

const KNOWN_COMMANDS = new Set<string>(Object.values(COMMAND_IDS));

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
        return { ok: false, reason: 'locked' };
      }
      switch (command) {
        case COMMAND_IDS.autofillLogin:
          await deps.autofillActiveTab();
          return { ok: true, command };
        case COMMAND_IDS.copyTotp:
          await deps.copyActiveTabTotp();
          return { ok: true, command };
        case COMMAND_IDS.generatePassword:
          await deps.generateAndCopy();
          return { ok: true, command };
        default:
          return { ok: false, reason: 'unknown' };
      }
    } catch {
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
