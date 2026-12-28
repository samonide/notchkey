import type { HighlightTarget } from './home-helpers.js';

/** The rows home would show right now, also while another screen covers it. */
export interface HomeRows {
  searching(): boolean;
  siteIds(): string[];
  listIds(): string[];
}

/** Today's behaviour in one place: a row number that nobody corrects behind another screen. */
export class HomeSelection {
  private cur = -1;
  private siteId: string | null = null;

  constructor(private readonly rows: HomeRows) {}

  get target(): HighlightTarget | null {
    const siteIds = this.siteIds();
    if (this.cur < 0) return null;
    if (this.cur < siteIds.length) return { section: 'site', itemId: siteIds[this.cur]! };
    const itemId = this.rows.listIds()[this.cur - siteIds.length];
    return itemId ? { section: 'list', itemId } : null;
  }

  reconcile(): void {
    if (this.rows.searching() && this.cur < 0) this.cur = 0;
  }

  move(delta: 1 | -1): boolean {
    const total = this.siteIds().length + this.rows.listIds().length;
    this.cur = Math.max(this.rows.searching() ? 0 : -1, Math.min(total - 1, this.cur + delta));
    return true;
  }

  siteLogin(): string | null {
    const ids = this.siteIds();
    const target = this.target;
    if (target?.section === 'site') this.siteId = target.itemId;
    if (!this.siteId || !ids.includes(this.siteId)) this.siteId = ids[0] ?? null;
    return this.siteId;
  }

  enterTarget(): HighlightTarget | null {
    if (this.target) return this.target;
    const itemId = this.siteLogin();
    return itemId ? { section: 'site', itemId } : null;
  }

  private siteIds(): string[] {
    return this.rows.searching() ? [] : this.rows.siteIds();
  }
}
