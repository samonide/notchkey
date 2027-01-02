import type { ContextMenuClickInfo, TabInfo, WebExtApi } from '../platform/ext.js';

export const MENU_IDS = {
  root: 'nk-root',
  fillLogin: 'nk-fill-login',
  copyUser: 'nk-copy-user',
  copyPass: 'nk-copy-pass',
  copyTotp: 'nk-copy-totp',
  genPass: 'nk-gen-pass',
} as const;

export type MenuCopyKind = 'username' | 'password' | 'totp';

export interface MenusManagerDeps {
  isUnlocked(): boolean | Promise<boolean>;
  onPermissionRemoved(): Promise<void> | void;
  fillActiveTab(tab?: TabInfo): Promise<unknown>;
  copyFromActiveTab(tab: TabInfo | undefined, kind: MenuCopyKind): Promise<unknown>;
  generateAndCopy(): Promise<unknown>;
  onLocked?(): void;
}

export interface MenusManager {
  attach(): void;
  hasPermission(): Promise<boolean>;
  sync(opts: { enabled: boolean; unlocked: boolean }): Promise<boolean>;
  removeAll(): Promise<void>;
  handleClick(info: ContextMenuClickInfo, tab?: TabInfo): Promise<boolean>;
}

const HTTP_PATTERNS = ['https://*/*', 'http://*/*'];

const MENU_SPECS: ReadonlyArray<{ id: string; title: string; contexts: string[] }> = [
  { id: MENU_IDS.fillLogin, title: 'Fill login', contexts: ['editable', 'page'] },
  { id: MENU_IDS.copyUser, title: 'Copy username', contexts: ['editable', 'page'] },
  { id: MENU_IDS.copyPass, title: 'Copy password', contexts: ['editable', 'page'] },
  { id: MENU_IDS.copyTotp, title: 'Copy 2FA code', contexts: ['editable', 'page'] },
  { id: MENU_IDS.genPass, title: 'Generate password', contexts: ['editable', 'page'] },
];

/**
 * Opt-in right-click context menus backed by the optional `contextMenus` permission.
 *
 * - Never includes secrets in menu IDs or titles.
 * - Creates entries only when enabled, permitted, and vault is unlocked.
 * - Removes all entries on lock, sign-out, toggle-off, or permission revocation.
 */
export function createMenusManager(ext: WebExtApi, deps: MenusManagerDeps): MenusManager {
  let listenersAttached = false;

  async function hasPermission(): Promise<boolean> {
    if (!ext.contextMenus || typeof ext.permissions?.contains !== 'function') return false;
    try {
      return await ext.permissions.contains({ permissions: ['contextMenus'] });
    } catch {
      return false;
    }
  }

  async function removeAll(): Promise<void> {
    if (!ext.contextMenus) return;
    try {
      await ext.contextMenus.removeAll();
    } catch {
      // Safe when permission was already revoked.
    }
  }

  function attach(): void {
    if (listenersAttached) return;
    ext.contextMenus?.onClicked.addListener((info, tab) => {
      void handleClick(info, tab);
    });
    ext.permissions.onRemoved?.addListener((perms) => {
      if (!perms.permissions?.includes('contextMenus')) return;
      void removeAll();
      void deps.onPermissionRemoved();
    });
    listenersAttached = true;
  }

  async function handleClick(info: ContextMenuClickInfo, tab?: TabInfo): Promise<boolean> {
    if (!(await hasPermission())) {
      await removeAll();
      return false;
    }
    if (!(await deps.isUnlocked())) {
      await removeAll();
      deps.onLocked?.();
      return false;
    }
    switch (info.menuItemId) {
      case MENU_IDS.fillLogin:
        await deps.fillActiveTab(tab);
        return true;
      case MENU_IDS.copyUser:
        await deps.copyFromActiveTab(tab, 'username');
        return true;
      case MENU_IDS.copyPass:
        await deps.copyFromActiveTab(tab, 'password');
        return true;
      case MENU_IDS.copyTotp:
        await deps.copyFromActiveTab(tab, 'totp');
        return true;
      case MENU_IDS.genPass:
        await deps.generateAndCopy();
        return true;
      default:
        return false;
    }
  }

  async function sync(opts: { enabled: boolean; unlocked: boolean }): Promise<boolean> {
    attach();
    if (!ext.contextMenus) return false;
    if (!opts.enabled || !opts.unlocked) {
      await removeAll();
      return false;
    }
    if (!(await hasPermission())) {
      await removeAll();
      return false;
    }
    await removeAll();
    try {
      await ext.contextMenus.create({
        id: MENU_IDS.root,
        title: 'notchkey',
        contexts: ['editable', 'page'],
        documentUrlPatterns: HTTP_PATTERNS,
      });
      for (const spec of MENU_SPECS) {
        await ext.contextMenus.create({
          id: spec.id,
          parentId: MENU_IDS.root,
          title: spec.title,
          contexts: spec.contexts,
          documentUrlPatterns: HTTP_PATTERNS,
        });
      }
      return true;
    } catch {
      await removeAll();
      return false;
    }
  }

  return {
    attach,
    hasPermission,
    sync,
    removeAll,
    handleClick,
  };
}
