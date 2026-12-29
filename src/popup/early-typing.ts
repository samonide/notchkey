/**
 * Holds plain characters typed before the popup draws its first screen.
 * Strictly in-memory (may hold a master password): never stored, sent, or logged.
 */
export class EarlyTyping {
  private chars: string[] = [];
  private active = true;

  onKey(e: {
    key: string;
    ctrlKey?: boolean;
    metaKey?: boolean;
    altKey?: boolean;
    isComposing?: boolean;
    keyCode?: number;
    getModifierState?: (key: string) => boolean;
  }): void {
    if (!this.active) return;
    if (
      e.isComposing ||
      e.key === 'Process' ||
      e.key === 'Dead' ||
      e.keyCode === 229 ||
      e.key === 'ArrowLeft' ||
      e.key === 'ArrowRight' ||
      e.key === 'Home' ||
      e.key === 'End' ||
      e.key === 'Delete'
    ) {
      this.drop();
      return;
    }
    const printable =
      (e.key.length === 1 && e.key.charCodeAt(0) >= 0x20) ||
      (e.key.length === 2 && [...e.key].length === 1);
    const altGraph = Boolean(e.getModifierState?.('AltGraph'));
    // Keep every character or drop the lot: a silently missing character is worse than none.
    if (e.key === 'Backspace') {
      if (e.ctrlKey || e.altKey || e.metaKey || altGraph) this.drop();
      else this.chars.pop();
      return;
    }
    if (altGraph && !e.metaKey) {
      if (printable) this.chars.push(e.key);
      return;
    }
    if (e.altKey && !e.metaKey && printable) {
      this.drop();
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      if (['a', 'v', 'x', 'z'].includes(e.key.toLowerCase())) this.drop();
      return;
    }
    if (e.altKey) return;
    if (printable) {
      this.chars.push(e.key);
    }
  }

  /** Returns kept text once and drops it. Non-empty only for the first home (#q) or Locked (#mp) field. */
  drain(view: string, fieldId: string): string {
    if (!this.active) return '';
    const allowed =
      (view === 'unlocked' && fieldId === 'q') ||
      (view === 'locked' && fieldId === 'mp');
    const text = allowed ? this.chars.join('') : '';
    this.drop();
    return text;
  }

  drop(): void {
    this.active = false;
    this.chars.length = 0;
  }

  get isActive(): boolean {
    return this.active;
  }
}
