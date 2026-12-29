import { resolveHighlightIndex, type HighlightTarget } from './home-helpers.js';

/** The rows home would show right now, also while another screen covers it. */
export interface HomeRows {
  searching(): boolean;
  siteIds(): string[];
  listIds(): string[];
}

/**
 * The highlighted login, and the site login that Fill and Copy use. Kept as item ids: a row number would
 * point at another login as soon as a sync changes the rows.
 */
export class HomeSelection {
  private highlighted: HighlightTarget | null = null;
  private siteId: string | null = null;

  constructor(private readonly rows: HomeRows) {}

  get target(): HighlightTarget | null {
    return this.highlighted;
  }

  isAt(section: HighlightTarget['section'], itemId: string): boolean {
    return this.highlighted?.section === section && this.highlighted.itemId === itemId;
  }

  choose(target: HighlightTarget | null): void {
    this.highlighted = target;
    if (target?.section === 'site') this.siteId = target.itemId;
  }

  /** Call after any change to the rows. Keeps the same login when it is still there. */
  reconcile(): void {
    if (!this.rows.searching() && this.siteIds().length === 0) this.siteId = null;
    this.choose(this.resolve().target);
  }

  /** One arrow key step. Returns false when there is nothing to highlight. */
  move(delta: 1 | -1): boolean {
    const siteIds = this.siteIds();
    const ids = [...siteIds, ...this.rows.listIds()];
    if (ids.length === 0) return false;
    const min = this.rows.searching() || siteIds.length > 0 ? 0 : -1;
    // With nothing highlighted, the login that Fill uses is already the chosen one
    const row = this.row();
    const from = row < 0 && siteIds.length > 0 ? siteIds.indexOf(this.siteLogin()!) : row;
    const next = Math.max(min, Math.min(ids.length - 1, from + delta));
    this.choose(
      next < 0
        ? null
        : { section: next < siteIds.length ? 'site' : 'list', itemId: ids[next]! },
    );
    return true;
  }

  /** Where the highlight is drawn now, counted over site logins and list; -1 for none. */
  row(): number {
    return this.resolve().cur;
  }

  /** The site login that Copy uses: the chosen one, or the first when that is gone. */
  siteLogin(): string | null {
    const ids = this.siteIds();
    if (ids.length === 0) {
      if (!this.rows.searching()) this.siteId = null;
      return null;
    }
    if (!this.siteId || !ids.includes(this.siteId)) this.siteId = ids[0]!;
    return this.siteId;
  }

  /** What Enter fills (a site login) or opens (a list row). */
  enterTarget(): HighlightTarget | null {
    const { target } = this.resolve();
    if (target) return target;
    const itemId = this.siteLogin();
    return itemId ? { section: 'site', itemId } : null;
  }

  clear(): void {
    this.highlighted = null;
    this.siteId = null;
  }

  private siteIds(): string[] {
    return this.rows.searching() ? [] : this.rows.siteIds();
  }

  private resolve(): { cur: number; target: HighlightTarget | null } {
    return resolveHighlightIndex(this.highlighted, this.siteIds(), this.rows.listIds(), {
      searching: this.rows.searching(),
    });
  }
}
