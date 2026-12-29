export interface HygieneFinding {
  file: string;
  line: number;
  rule: string;
}

export function shouldSkipFile(relPath: string): boolean;
export function scanText(text: string, filePath?: string): HygieneFinding[];
export function scanBuffer(buf: Uint8Array, filePath?: string): HygieneFinding[];
export function scanLockfileHosts(text: string, filePath?: string): HygieneFinding[];
