// Minimal cross-browser MV3 WebExtension API wrapper (Chrome + Firefox).

interface StorageArea {
  get(keys?: string | string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
  clear(): Promise<void>;
  setAccessLevel?: (opts: { accessLevel: 'TRUSTED_CONTEXTS' | 'TRUSTED_AND_UNTRUSTED_CONTEXTS' }) => Promise<void>;
}

interface AlarmsApi {
  create(
    name: string,
    info: { when?: number; delayInMinutes?: number; periodInMinutes?: number },
  ): Promise<void> | void;
  clear(name: string): Promise<boolean>;
  onAlarm: {
    addListener(cb: (alarm: { name: string }) => void): void;
  };
}

interface PermissionsApi {
  contains(perms: { origins?: string[]; permissions?: string[] }): Promise<boolean>;
  request(perms: { origins?: string[]; permissions?: string[] }): Promise<boolean>;
  onRemoved?: {
    addListener(cb: (perms: { origins?: string[]; permissions?: string[] }) => void): void;
  };
}

export type IdleState = 'active' | 'idle' | 'locked';

export interface IdleApi {
  setDetectionInterval(intervalInSeconds: number): void;
  onStateChanged: {
    addListener(cb: (newState: IdleState) => void): void;
    removeListener?(cb: (newState: IdleState) => void): void;
  };
}

export interface ContextMenuClickInfo {
  menuItemId: string | number;
  pageUrl?: string;
}

export interface ContextMenuCreateProps {
  id: string;
  parentId?: string;
  title: string;
  contexts: string[];
  documentUrlPatterns?: string[];
}

export interface ContextMenusApi {
  create(props: ContextMenuCreateProps, callback?: () => void): unknown;
  removeAll(): Promise<void> | void;
  onClicked: {
    addListener(cb: (info: ContextMenuClickInfo, tab?: TabInfo) => void): void;
    removeListener?(cb: (info: ContextMenuClickInfo, tab?: TabInfo) => void): void;
  };
}

export interface CommandInfo {
  name: string;
  description?: string;
  shortcut?: string;
}

export interface CommandsApi {
  getAll?(): Promise<CommandInfo[]>;
  onCommand: {
    addListener(cb: (command: string, tab?: TabInfo) => void): void;
    removeListener?(cb: (command: string, tab?: TabInfo) => void): void;
  };
}

export interface OffscreenApi {
  createDocument(opts: { url: string; reasons: string[]; justification: string }): Promise<void>;
  closeDocument(): Promise<void>;
}

export interface ExtSender {
  id?: string;
  url?: string;
  origin?: string;
  frameId?: number;
  tab?: TabInfo;
}

export interface ExtPort {
  name: string;
  sender?: ExtSender;
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (message: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
}

export interface RegisteredContentScript {
  id: string;
  matches?: string[];
  js?: string[];
  runAt?: 'document_start' | 'document_end' | 'document_idle';
  allFrames?: boolean;
  world?: 'ISOLATED' | 'MAIN';
  persistAcrossSessions?: boolean;
}

interface ScriptingApi {
  executeScript<A extends unknown[]>(injection: {
    target: { tabId: number; allFrames?: boolean };
    func: (...args: A) => unknown;
    args: A;
    world?: 'ISOLATED' | 'MAIN';
    injectImmediately?: boolean;
  }): Promise<Array<{ result?: unknown } | undefined> | undefined>;
  registerContentScripts?(scripts: RegisteredContentScript[]): Promise<void>;
  unregisterContentScripts?(filter?: { ids?: string[] }): Promise<void>;
  getRegisteredContentScripts?(filter?: { ids?: string[] }): Promise<RegisteredContentScript[]>;
}

interface RuntimeApi {
  sendMessage<T = unknown>(message: unknown): Promise<T>;
  getURL(path: string): string;
  getContexts?(filter: { contextTypes?: string[] }): Promise<Array<Record<string, unknown>>>;
  getPlatformInfo?: () => Promise<unknown>;
  reload?: () => void;
  onMessage: {
    addListener(
      cb: (
        message: unknown,
        sender: ExtSender,
        sendResponse: (response: unknown) => void,
      ) => boolean | Promise<unknown> | void,
    ): void;
  };
  connect?(info: { name: string }): ExtPort;
  onConnect?: { addListener(cb: (port: ExtPort) => void): void };
  onInstalled?: {
    addListener(cb: (details: { reason: string }) => void): void;
  };
  onStartup?: {
    addListener(cb: () => void): void;
  };
  id?: string;
}

export interface TabInfo {
  id?: number;
  url?: string;
  windowId?: number;
  active?: boolean;
  discarded?: boolean;
}

export interface TabChangeInfo {
  url?: string;
  status?: string;
}

interface TabsApi {
  query(info: {
    active?: boolean;
    currentWindow?: boolean;
    lastFocusedWindow?: boolean;
  }): Promise<TabInfo[]>;
  get?(tabId: number): Promise<TabInfo>;
  create?(info: { url?: string; active?: boolean }): Promise<TabInfo>;
  onUpdated?: {
    addListener(cb: (tabId: number, changeInfo: TabChangeInfo, tab: TabInfo) => void): void;
    removeListener?(cb: (tabId: number, changeInfo: TabChangeInfo, tab: TabInfo) => void): void;
  };
  onActivated?: {
    addListener(cb: (activeInfo: { tabId: number; windowId: number }) => void): void;
    removeListener?(cb: (activeInfo: { tabId: number; windowId: number }) => void): void;
  };
  onRemoved?: {
    addListener(cb: (tabId: number) => void): void;
    removeListener?(cb: (tabId: number) => void): void;
  };
}

export interface WebExtApi {
  storage: {
    local: StorageArea;
    session: StorageArea;
  };
  alarms: AlarmsApi;
  permissions: PermissionsApi;
  idle?: IdleApi;
  contextMenus?: ContextMenusApi;
  commands?: CommandsApi;
  offscreen?: OffscreenApi;
  action?: {
    openPopup?(): Promise<void>;
    setBadgeText?(details: { text: string; tabId?: number }): Promise<void> | void;
    setBadgeBackgroundColor?(details: { color: string; tabId?: number }): Promise<void> | void;
    setTitle?(details: { title: string; tabId?: number }): Promise<void> | void;
  };
  tabs?: TabsApi;
  scripting?: ScriptingApi;
  runtime: RuntimeApi;
}

function getRawApi(): WebExtApi {
  const g = globalThis as unknown as { browser?: WebExtApi; chrome?: WebExtApi };
  const api = g.browser ?? g.chrome;
  if (!api) throw new Error('WebExtension API not available');
  return api;
}

export const ext: WebExtApi = getRawApi();
