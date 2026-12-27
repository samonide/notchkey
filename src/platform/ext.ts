// Minimal cross-browser MV3 WebExtension API wrapper (Chrome + Firefox).

interface StorageArea {
  get(keys?: string | string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
  clear(): Promise<void>;
  setAccessLevel?: (opts: { accessLevel: 'TRUSTED_CONTEXTS' | 'TRUSTED_AND_UNTRUSTED_CONTEXTS' }) => Promise<void>;
}

interface AlarmsApi {
  create(name: string, info: { when?: number; delayInMinutes?: number }): Promise<void> | void;
  clear(name: string): Promise<boolean>;
  onAlarm: {
    addListener(cb: (alarm: { name: string }) => void): void;
  };
}

interface PermissionsApi {
  contains(perms: { origins?: string[] }): Promise<boolean>;
  request(perms: { origins?: string[] }): Promise<boolean>;
}

interface RuntimeApi {
  sendMessage<T = unknown>(message: unknown): Promise<T>;
  getURL(path: string): string;
  getPlatformInfo?: () => Promise<unknown>;
  reload?: () => void;
  onMessage: {
    addListener(
      cb: (
        message: unknown,
        sender: { id?: string; url?: string; tab?: unknown },
        sendResponse: (response: unknown) => void,
      ) => boolean | Promise<unknown> | void,
    ): void;
  };
  onStartup?: {
    addListener(cb: () => void): void;
  };
  id?: string;
}

export interface WebExtApi {
  storage: {
    local: StorageArea;
    session: StorageArea;
  };
  alarms: AlarmsApi;
  permissions: PermissionsApi;
  runtime: RuntimeApi;
}

function getRawApi(): WebExtApi {
  const g = globalThis as unknown as { browser?: WebExtApi; chrome?: WebExtApi };
  const api = g.browser ?? g.chrome;
  if (!api) throw new Error('WebExtension API not available');
  return api;
}

export const ext: WebExtApi = getRawApi();
