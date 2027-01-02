// Full-tab pop-out workspace detection, singleton tab reuse, and mode activation.
// Pure helpers with injectable browser APIs for unit testing (Chrome + Firefox MV3).
// Uses hash fragment (#tab) rather than query parameters so shipped popup.js adds zero query-string reads.

export const WORKSPACE_TAB_HASH = '#tab';
export const WORKSPACE_TAB_PATH = 'tab.html';
export const WORKSPACE_TAB_ID_KEY = 'nk_workspace_tab_id';

export interface WorkspaceTabInfo {
  id?: number;
  url?: string;
  windowId?: number;
  active?: boolean;
}

export interface WorkspaceSessionStorage {
  get?(keys?: string | string[] | null): Promise<Record<string, unknown>>;
  set?(items: Record<string, unknown>): Promise<void>;
  remove?(keys: string | string[]): Promise<void>;
}

export interface WorkspaceBrowserApi {
  runtime?: {
    getURL?(path: string): string;
  };
  storage?: {
    session?: WorkspaceSessionStorage;
  };
  tabs?: {
    get?(tabId: number): Promise<WorkspaceTabInfo | undefined>;
    getCurrent?(): Promise<WorkspaceTabInfo | undefined>;
    query?(info: { url?: string | string[] }): Promise<WorkspaceTabInfo[]>;
    update?(tabId: number, props: { active?: boolean }): Promise<WorkspaceTabInfo | undefined>;
    create?(info: { url?: string; active?: boolean }): Promise<WorkspaceTabInfo | undefined>;
  };
  windows?: {
    update?(windowId: number, info: { focused?: boolean }): Promise<unknown>;
  };
}

export type OpenWorkspaceResult =
  | { action: 'focused'; tabId: number }
  | { action: 'created'; tabId?: number }
  | { action: 'unavailable' };

export function isWorkspaceTabMode(hash: string = typeof location !== 'undefined' ? location.hash : ''): boolean {
  return hash.trim() === WORKSPACE_TAB_HASH;
}

export function shouldShowPopoutButton(hash?: string): boolean {
  return !isWorkspaceTabMode(hash);
}

export function applyWorkspaceMode(
  docEl: { dataset: Record<string, string | undefined> },
  hash?: string,
  doc?: { querySelector?(selector: string): { setAttribute(name: string, value: string): void } | null },
): boolean {
  if (!isWorkspaceTabMode(hash)) return false;
  docEl.dataset.mode = 'tab';
  const viewportMeta = doc?.querySelector?.('meta[name="viewport"]');
  if (viewportMeta) {
    viewportMeta.setAttribute('content', 'width=device-width, initial-scale=1');
  }
  return true;
}

function isMatchingWorkspaceUrl(tabUrl: string | undefined, targetUrl: string): boolean {
  if (!tabUrl) return false;
  if (tabUrl === targetUrl) return true;
  try {
    const a = new URL(tabUrl);
    const b = new URL(targetUrl);
    return a.origin === b.origin && a.pathname === b.pathname && (!b.hash || a.hash === b.hash);
  } catch {
    return false;
  }
}

function defaultBrowserApi(): WorkspaceBrowserApi | null {
  const g = globalThis as unknown as {
    browser?: WorkspaceBrowserApi;
    chrome?: WorkspaceBrowserApi;
  };
  return g.browser ?? g.chrome ?? null;
}

async function readStoredTabId(session: WorkspaceSessionStorage | undefined): Promise<number | null> {
  if (!session?.get) return null;
  try {
    const res = await session.get(WORKSPACE_TAB_ID_KEY);
    const val = res?.[WORKSPACE_TAB_ID_KEY];
    return typeof val === 'number' && Number.isInteger(val) && val >= 0 ? val : null;
  } catch {
    return null;
  }
}

async function writeStoredTabId(session: WorkspaceSessionStorage | undefined, tabId: number): Promise<void> {
  if (!session?.set) return;
  try {
    await session.set({ [WORKSPACE_TAB_ID_KEY]: tabId });
  } catch {
    // Best-effort session tracking.
  }
}

async function removeStoredTabId(session: WorkspaceSessionStorage | undefined): Promise<void> {
  if (!session?.remove) return;
  try {
    await session.remove(WORKSPACE_TAB_ID_KEY);
  } catch {
    // Best-effort cleanup.
  }
}

async function focusTab(
  api: WorkspaceBrowserApi,
  tabId: number,
  windowId: number | undefined,
): Promise<OpenWorkspaceResult> {
  await api.tabs!.update!(tabId, { active: true });
  if (typeof windowId === 'number' && api.windows?.update) {
    try {
      await api.windows.update(windowId, { focused: true });
    } catch {
      // Best-effort window focus; tab activation already succeeded.
    }
  }
  return { action: 'focused', tabId };
}

export async function registerWorkspaceTabId(
  api: WorkspaceBrowserApi | null = defaultBrowserApi(),
): Promise<number | null> {
  const getCurrent = api?.tabs?.getCurrent;
  const session = api?.storage?.session;
  if (!getCurrent || !session?.set) return null;
  try {
    const tab = await getCurrent();
    if (typeof tab?.id !== 'number') return null;
    await writeStoredTabId(session, tab.id);
    return tab.id;
  } catch {
    return null;
  }
}

export async function clearWorkspaceTabId(
  api: WorkspaceBrowserApi | null = defaultBrowserApi(),
): Promise<boolean> {
  const getCurrent = api?.tabs?.getCurrent;
  const session = api?.storage?.session;
  if (!getCurrent || !session?.get || !session?.remove) return false;
  try {
    const [tab, storedId] = await Promise.all([getCurrent(), readStoredTabId(session)]);
    if (typeof tab?.id !== 'number' || storedId !== tab.id) return false;
    await removeStoredTabId(session);
    return true;
  } catch {
    return false;
  }
}

export async function openOrFocusWorkspaceTab(
  api: WorkspaceBrowserApi | null = defaultBrowserApi(),
): Promise<OpenWorkspaceResult> {
  const getURL = api?.runtime?.getURL;
  const tabsApi = api?.tabs;
  if (!getURL || !tabsApi?.create) {
    return { action: 'unavailable' };
  }

  const targetUrl = getURL(WORKSPACE_TAB_PATH);
  const baseUrl = targetUrl.split('#')[0] ?? targetUrl;
  const session = api?.storage?.session;

  // Prefer the session-tracked tab id: works without the `tabs` permission,
  // where `tabs.query({ url })` can throw or omit `tab.url`.
  if (session?.get && tabsApi.get && tabsApi.update) {
    const storedId = await readStoredTabId(session);
    if (storedId !== null) {
      let storedTab: WorkspaceTabInfo | undefined;
      try {
        storedTab = await tabsApi.get(storedId);
      } catch {
        storedTab = undefined;
      }

      const validUrl = !storedTab?.url || isMatchingWorkspaceUrl(storedTab.url, targetUrl);
      if (storedTab && typeof storedTab.id === 'number' && validUrl) {
        try {
          return await focusTab(api, storedTab.id, storedTab.windowId);
        } catch {
          await removeStoredTabId(session);
        }
      } else {
        await removeStoredTabId(session);
      }
    }
  }

  if (tabsApi.query && tabsApi.update) {
    let existing: WorkspaceTabInfo[] = [];
    try {
      existing = await tabsApi.query({ url: `${baseUrl}*` });
    } catch {
      try {
        existing = await tabsApi.query({});
      } catch {
        existing = [];
      }
    }

    const match = existing.find((t) => typeof t.id === 'number' && isMatchingWorkspaceUrl(t.url, targetUrl));
    if (match && typeof match.id === 'number') {
      await writeStoredTabId(session, match.id);
      return await focusTab(api, match.id, match.windowId);
    }
  }

  const created = await tabsApi.create({ url: targetUrl, active: true });
  if (typeof created?.id === 'number') {
    await writeStoredTabId(session, created.id);
  }
  return { action: 'created', tabId: created?.id };
}
