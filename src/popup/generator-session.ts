import {
  GEN_CHARSET_SYMBOLS,
  GEN_DEFAULT_LENGTH,
  GEN_DEFAULT_WORDS,
  type GeneratorOptions,
} from '../core/generator.js';
import type { BgGeneratorResponse } from '../types/messages.js';
import { RequestTracker } from './home-helpers.js';

export interface GeneratorChoices {
  kind: 'random' | 'words';
  length: number;
  words: number;
  caps: boolean;
  num: boolean;
  sym: boolean;
  excludeAmbiguous: boolean;
  symbols: string;
  excludeSymbols: string;
}

export type GeneratorStatus = 'idle' | 'loading' | 'ready' | 'error';
export type GeneratorCopyResult = 'copied' | 'refused' | 'dropped';

export interface GeneratorSessionDeps {
  send: (options: GeneratorOptions) => Promise<BgGeneratorResponse | null | undefined>;
  writeClipboard: (text: string) => Promise<void>;
  onChange: () => void;
}

/**
 * State behind the generator screen. The result lives only here, in popup memory:
 * it is dropped the moment a newer one is asked for, and only the newest answer counts.
 */
export class GeneratorSession {
  readonly choices: GeneratorChoices = {
    kind: 'random',
    length: GEN_DEFAULT_LENGTH,
    words: GEN_DEFAULT_WORDS,
    caps: true,
    num: true,
    sym: true,
    excludeAmbiguous: true,
    symbols: GEN_CHARSET_SYMBOLS,
    excludeSymbols: '',
  };
  status: GeneratorStatus = 'idle';
  value = '';
  private readonly tracker = new RequestTracker();

  constructor(private readonly deps: GeneratorSessionDeps) {}

  async request(): Promise<void> {
    const id = this.tracker.next();
    this.set('loading');
    const options = this.options();
    let res = await this.trySend(options);
    if (!this.tracker.isLatest(id)) return;
    if (!res) {
      // The browser may have stopped the background part; asking again starts it.
      res = await this.trySend(options);
      if (!this.tracker.isLatest(id)) return;
    }
    if (res?.ok && res.value) this.set('ready', res.value);
    else this.set('error');
  }

  choose(next: Partial<GeneratorChoices>): Promise<void> {
    Object.assign(this.choices, next);
    return this.request();
  }

  async copy(): Promise<GeneratorCopyResult> {
    if (this.status !== 'ready') return 'dropped';
    const shown = this.value;
    let result: GeneratorCopyResult = 'copied';
    try {
      await this.deps.writeClipboard(shown);
    } catch {
      result = 'refused';
    }
    return this.value === shown ? result : 'dropped';
  }

  close(): void {
    this.tracker.invalidate();
    if (this.status !== 'idle') this.set('idle');
  }

  private options(): GeneratorOptions {
    const { kind, length, words, caps, num, sym, excludeAmbiguous, symbols, excludeSymbols } =
      this.choices;
    if (kind === 'words') return { kind, words, caps, num };
    return {
      kind,
      length,
      caps,
      num,
      sym,
      ...(excludeAmbiguous ? {} : { excludeAmbiguous: false }),
      ...(sym && symbols !== GEN_CHARSET_SYMBOLS ? { symbols } : {}),
      ...(sym && excludeSymbols ? { excludeSymbols } : {}),
    };
  }

  private async trySend(options: GeneratorOptions): Promise<BgGeneratorResponse | null> {
    try {
      return (await this.deps.send(options)) ?? null;
    } catch {
      return null;
    }
  }

  private set(status: GeneratorStatus, value = ''): void {
    this.status = status;
    this.value = value;
    this.deps.onChange();
  }
}
