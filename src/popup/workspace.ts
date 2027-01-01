// Full-tab pop-out workspace detection, singleton tab reuse, and mode activation.
// Pure helpers with injectable browser APIs for unit testing (Chrome + Firefox MV3).

export const WORKSPACE_TAB_PATH = 'popup.html?mode=tab';

export interface WorkspaceTabInfo {
  id?: number;
  url?: string;
  windowId?: number;
  active?: boolean;
}

export interface WorkspaceBrowserApi {
  runtime?: {
    getURL?(path: string): string;
  };
  tabs?: {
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

export function isWorkspaceTabMode(search: string = typeof location !== 'undefined' ? location.search : ''): boolean {
  try {
    return new URLSearchParams(search).get('mode') === 'tab';
  } catch {
    return false;
  }
}

export function shouldShowPopoutButton(search?: string): boolean {
  return !isWorkspaceTabMode(search);
}

export function applyWorkspaceMode(
  docEl: { dataset: Record<string, string | undefined> },
  search?: string,
  doc?: { querySelector?(selector: string): { setAttribute(name: string, value: string): void } | null },
): boolean {
  if (!isWorkspaceTabMode(search)) return false;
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
    return a.origin === b.origin && a.pathname === b.pathname && a.searchParams.get('mode') === 'tab';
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

export async function openOrFocusWorkspaceTab(
  api: WorkspaceBrowserApi | null = defaultBrowserApi(),
): Promise<OpenWorkspaceResult> {
  const getURL = api?.runtime?.getURL;
  const tabsApi = api?.tabs;
  if (!getURL || !tabsApi?.create) {
    return { action: 'unavailable' };
  }

  const targetUrl = getURL(WORKSPACE_TAB_PATH);
  const baseUrl = targetUrl.split('?')[0] ?? targetUrl;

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
      await tabsApi.update(match.id, { active: true });
      if (typeof match.windowId === 'number' && api?.windows?.update) {
        try {
          await api.windows.update(match.windowId, { focused: true });
        } catch {
          // Best-effort window focus; tab activation already succeeded.
        }
      }
      return { action: 'focused', tabId: match.id };
    }
  }

  const created = await tabsApi.create({ url: targetUrl, active: true });
  return { action: 'created', tabId: created?.id };
}
