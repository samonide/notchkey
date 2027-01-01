import type { ExtPort } from '../platform/ext.js';
import type { FillDone, FillRequest, FillResponse, FillResult } from '../types/messages.js';

export type FillMessage = Extract<FillResult, { kind: 'warn' | 'stop' | 'error' }>;
type WithoutId<R> = R extends unknown ? Omit<R, 'id'> : never;

/** Browsers stop an idle background after 30 s, and a warning on screen has to outlive that. */
const STAY_AWAKE_MS = 20_000;

/**
 * What Fill shows in the popup, for one login at a time. Never holds a value from the login.
 * The background decides everything. This only asks and remembers its answer.
 */
export class FillSession {
  itemId: string | null = null;
  busy = false;
  asking = false;
  askError = '';
  reveal = false;
  force = false;
  done: FillDone | null = null;

  private shown: FillMessage | null = null;
  private port: ExtPort | null = null;
  private nextId = 1;
  private readonly waiting = new Map<number, (result: FillResult | null) => void>();
  private opening: Promise<unknown> = Promise.resolve();
  private hadAccess = false;
  private run = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly deps: { connect: () => ExtPort; onChange: () => void }) {}

  get message(): FillMessage | null {
    return this.shown;
  }

  /** Every change goes through here: without its warning on screen, a press may not count as the second one. */
  private set message(next: FillMessage | null) {
    if (this.shown?.kind === 'warn' && next?.kind !== 'warn') this.reset();
    this.shown = next;
  }

  /** For each time the popup shows an unlocked vault. */
  start(): void {
    this.run++;
    this.wipe();
    this.open();
  }

  /** Null when this press didn't count or something newer replaced it. */
  async press(
    itemId: string,
    opts: { repeat?: boolean; masterPassword?: string; force?: boolean } = {},
  ): Promise<FillResult | null> {
    if (this.busy || this.done) return null;
    if (this.itemId !== itemId) this.wipe();
    const run = ++this.run;
    const useForce = opts.force ?? this.force;
    this.itemId = itemId;
    this.force = useForce;
    this.busy = true;
    this.askError = '';
    this.deps.onChange();

    if (!this.port) this.open();
    await this.opening; // The background ignores a press while it still looks at the page
    if (run !== this.run) return null;
    let result = (await this.send({
      type: 'press',
      itemId,
      repeat: opts.repeat ?? false,
      ...(opts.masterPassword !== undefined && { masterPassword: opts.masterPassword }),
      ...(useForce && { force: true }),
    })) ?? { kind: 'error' as const, reason: 'failed' as const, error: 'notchkey didn’t answer. Try again.' };
    if (run !== this.run) {
      if (result.kind === 'warn') this.reset(); // Too late for the screen
      return null;
    }
    // It worked when the popup opened, so this page isn't one that can never be filled
    if (result.kind === 'stop' && result.stop === 'blocked' && this.hadAccess) {
      result = { kind: 'stop', stop: 'changed' };
    }

    this.busy = false;
    if (result.kind === 'done') {
      this.wipe();
      this.itemId = itemId;
      this.done = result.done;
    } else if (result.kind === 'warn' || result.kind === 'stop' || result.kind === 'error') {
      this.message = result;
      this.asking = result.kind === 'warn' && result.ask;
    } else if (result.kind === 'ask' || result.kind === 'password') {
      this.asking = true;
      this.askError = result.kind === 'password' ? result.error : '';
    }
    this.stayAwake();
    this.deps.onChange();
    return result;
  }

  /** The person did something else. Also stops a fill that is still on its way. */
  cancel(): void {
    if (!this.busy && !this.message && !this.asking && !this.done) return;
    this.run++;
    if (this.busy) this.disconnect();
    this.wipe();
    this.deps.onChange();
  }

  /** A sync takes a warning back to the start. A result stays. */
  onSync(): void {
    if (this.message?.kind !== 'warn' && !this.asking) return;
    if (this.message?.kind === 'warn') this.message = null;
    this.asking = false;
    this.askError = '';
    this.stayAwake();
    this.deps.onChange();
  }

  /** Another tab or page. What is still on its way gets its own answer from the background. */
  onPageChange(): void {
    const { message } = this;
    if (message?.kind === 'stop' && ['changed', 'half', 'gone'].includes(message.stop)) return;
    if (!message && !this.asking) return;
    this.message = null;
    this.asking = false;
    this.stayAwake();
    this.deps.onChange();
  }

  /** Locked: nothing stays on screen, but the answer still comes, to say whether anything was filled. */
  onLock(): void {
    const { busy, itemId } = this;
    this.wipe();
    this.busy = busy;
    this.itemId = itemId;
  }

  private wipe(): void {
    this.itemId = null;
    this.busy = false;
    this.message = null;
    this.asking = false;
    this.askError = '';
    this.reveal = false;
    this.force = false;
    this.done = null;
    this.stayAwake();
  }

  private open(): void {
    this.opening = this.send({ type: 'open' }).then((result) => {
      if (result?.kind === 'ready') this.hadAccess = true;
    });
  }

  /** The background forgets the warning. A dropped connection already did that. */
  private reset(): void {
    if (this.port) void this.send({ type: 'reset' });
  }

  private stayAwake(): void {
    clearTimeout(this.timer);
    if (this.message?.kind !== 'warn' && !this.asking) return;
    this.timer = setTimeout(() => {
      void this.send({ type: 'open' }); // Changes nothing on an open connection
      this.stayAwake();
    }, STAY_AWAKE_MS);
  }

  /** Null when the connection dropped before the answer. */
  private send(req: WithoutId<FillRequest>): Promise<FillResult | null> {
    return new Promise((resolve) => {
      const id = this.nextId++;
      this.waiting.set(id, resolve);
      try {
        this.port ??= this.connect();
        this.port.postMessage({ id, ...req });
      } catch {
        this.disconnect();
      }
    });
  }

  private connect(): ExtPort {
    const port = this.deps.connect();
    port.onMessage.addListener((message) => {
      const { id, result } = message as FillResponse;
      this.waiting.get(id)?.(result);
      this.waiting.delete(id);
    });
    port.onDisconnect.addListener(() => {
      const g = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
      void g.chrome?.runtime?.lastError;
      void g.browser?.runtime?.lastError;
      if (this.port === port) this.disconnect();
    });
    return port;
  }

  private disconnect(): void {
    const { port } = this;
    this.port = null;
    try {
      port?.disconnect();
    } catch {}
    for (const resolve of this.waiting.values()) resolve(null);
    this.waiting.clear();
  }
}
