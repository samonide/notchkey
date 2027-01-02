import type { ChildProcess } from 'node:child_process';

export interface LaunchWithReadyUrlOptions {
  label: string;
  command: string;
  args: string[];
  env?: NodeJS.ProcessEnv;
  readyRe: RegExp;
  timeoutMs?: number;
  maxAttempts?: number;
  killTimeoutMs?: number;
  retryDelayMs?: number;
  spawnFn?: (command: string, args: string[], options: object) => ChildProcess;
}

export const CHROME_READY_RE: RegExp;
export const FIREFOX_READY_RE: RegExp;

export function sanitizeStderrTail(raw: string, maxLen?: number): string;

export function launchWithReadyUrl(
  options: LaunchWithReadyUrlOptions,
): Promise<{ proc: ChildProcess; wsUrl: string }>;

export function launchBrowserSession(
  browserName: string,
  opts: { extDir: string; profileDir: string; firefoxIdleMs?: number },
): Promise<{ session: unknown; popup: unknown }>;
