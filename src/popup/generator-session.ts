import type { GeneratorOptions } from '../core/generator.js';
import type { BgGeneratorResponse } from '../types/messages.js';

export interface GeneratorChoices {
  kind: 'random' | 'words';
  length: number;
  words: number;
  caps: boolean;
  num: boolean;
  sym: boolean;
}

export type GeneratorStatus = 'idle' | 'loading' | 'ready' | 'error';
export type GeneratorCopyResult = 'copied' | 'refused' | 'dropped';

export interface GeneratorSessionDeps {
  send: (options: GeneratorOptions) => Promise<BgGeneratorResponse | null | undefined>;
  writeClipboard: (text: string) => Promise<void>;
  onChange: () => void;
}

export class GeneratorSession {
  readonly choices: GeneratorChoices = {
    kind: 'random',
    length: 0,
    words: 0,
    caps: false,
    num: false,
    sym: false,
  };
  status: GeneratorStatus = 'idle';
  value = '';

  constructor(private readonly deps: GeneratorSessionDeps) {}

  async request(): Promise<void> {}

  choose(_next: Partial<GeneratorChoices>): Promise<void> {
    return Promise.resolve();
  }

  async copy(): Promise<GeneratorCopyResult> {
    return 'dropped';
  }

  close(): void {}
}
