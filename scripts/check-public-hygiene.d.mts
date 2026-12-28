export interface HygieneFinding {
  file: string;
  line: number;
  rule: string;
}

export function shouldSkipFile(relPath: string): boolean;
export function scanText(text: string, filePath?: string): HygieneFinding[];
