/**
 * Bounded, cycle-safe open Shadow DOM traversal helpers for content scripts.
 *
 * Security invariants:
 * - Crosses only open shadow roots (`shadowRoot.mode === 'open'`).
 * - Never pierces closed shadow roots (including extension UI hosts) or iframe documents.
 * - Caps recursion depth, visited roots, scanned elements, and collected matches so
 *   adversarial shadow trees cannot stall the page.
 */

export const MAX_SHADOW_DEPTH = 8;
export const MAX_SHADOW_ROOTS = 64;
export const MAX_SHADOW_VISITED_NODES = 4096;

export type OpenShadowContainer = Document | Element | ShadowRoot;

export interface OpenShadowQueryOptions {
  /** Maximum shadow-root nesting depth relative to the starting root (default 8). */
  maxDepth?: number;
  /** Maximum number of roots visited, including the starting root (default 64). */
  maxRoots?: number;
  /** Maximum number of elements inspected while discovering open shadow roots (default 4096). */
  maxVisitedNodes?: number;
  /** Maximum number of matching elements returned. */
  maxResults?: number;
  /** Host elements to skip (never matched and never descended into). */
  skipElements?: ReadonlySet<Element>;
}

/** Returns an element's open ShadowRoot, or `null` if absent, closed, or inaccessible. */
export function openShadowOf(el: Element | null | undefined): ShadowRoot | null {
  if (!el) return null;
  try {
    const sr = (el as Element & { shadowRoot?: ShadowRoot | null }).shadowRoot;
    if (!sr || sr.mode !== 'open') return null;
    return sr;
  } catch {
    return null;
  }
}

/** Steps to the parent element, crossing an open ShadowRoot boundary to its host. */
export function parentElementCrossingOpenShadow(el: Element | null): Element | null {
  if (!el) return null;
  if (el.parentElement) return el.parentElement;
  try {
    const parentNode = (el as { parentNode?: unknown }).parentNode;
    if (
      parentNode &&
      typeof parentNode === 'object' &&
      (parentNode as { nodeType?: unknown }).nodeType === 11 &&
      (parentNode as { mode?: unknown }).mode === 'open' &&
      'host' in parentNode
    ) {
      const host = (parentNode as { host?: unknown }).host;
      if (host && typeof host === 'object') return host as Element;
    }
  } catch {
    return null;
  }
  return null;
}

function queryRoot<T extends Element>(root: OpenShadowContainer, selector: string): T[] {
  try {
    if (typeof Document !== 'undefined' && root instanceof Document) {
      return Array.from(Document.prototype.querySelectorAll.call(root, selector)) as T[];
    }
    if (typeof ShadowRoot !== 'undefined' && root instanceof ShadowRoot) {
      return Array.from(ShadowRoot.prototype.querySelectorAll.call(root, selector)) as T[];
    }
    if (typeof Element !== 'undefined' && root instanceof Element) {
      return Array.from(Element.prototype.querySelectorAll.call(root, selector)) as T[];
    }
    if (typeof (root as { querySelectorAll?: unknown }).querySelectorAll === 'function') {
      return Array.from((root as ParentNode).querySelectorAll(selector)) as T[];
    }
    return [];
  } catch {
    return [];
  }
}

function isElementRoot(root: OpenShadowContainer): root is Element {
  if (typeof Element !== 'undefined' && root instanceof Element) return true;
  return (root as { nodeType?: unknown }).nodeType === 1;
}

/**
 * Queries elements matching `selector` across `root` and any nested open shadow roots.
 * Uses breadth-first traversal bounded by depth, root count, scanned node count, and result cap.
 */
export function queryAllOpenShadow<T extends Element = Element>(
  root: OpenShadowContainer | null | undefined,
  selector: string,
  opts: OpenShadowQueryOptions = {},
): T[] {
  if (!root) return [];
  const skipElements = opts.skipElements;
  if (skipElements?.size && isElementRoot(root) && skipElements.has(root)) {
    return [];
  }

  const maxDepth = opts.maxDepth ?? MAX_SHADOW_DEPTH;
  const maxRoots = opts.maxRoots ?? MAX_SHADOW_ROOTS;
  const maxVisitedNodes = opts.maxVisitedNodes ?? MAX_SHADOW_VISITED_NODES;
  const maxResults = opts.maxResults ?? Number.POSITIVE_INFINITY;
  if (maxRoots <= 0 || maxResults <= 0) return [];

  const out: T[] = [];
  const seenMatches = new Set<Element>();
  const visitedRoots = new Set<object>();
  const queue: Array<{ root: OpenShadowContainer; depth: number }> = [{ root, depth: 0 }];
  let rootCount = 0;
  let visitedNodes = 0;

  while (queue.length > 0 && rootCount < maxRoots && out.length < maxResults) {
    const { root: cur, depth } = queue.shift()!;
    if (visitedRoots.has(cur)) continue;
    visitedRoots.add(cur);
    rootCount += 1;

    const matches = queryRoot<T>(cur, selector);
    for (let i = 0; i < matches.length && out.length < maxResults; i += 1) {
      const el = matches[i];
      if (!el || seenMatches.has(el)) continue;
      if (skipElements?.size && skipElements.has(el)) continue;
      seenMatches.add(el);
      out.push(el);
    }
    if (out.length >= maxResults) break;
    if (depth >= maxDepth || rootCount >= maxRoots || visitedNodes >= maxVisitedNodes) continue;

    // If the starting container is itself a custom element, also inspect its open shadow root.
    if (isElementRoot(cur) && !(skipElements?.size && skipElements.has(cur))) {
      const ownShadow = openShadowOf(cur);
      if (ownShadow && !visitedRoots.has(ownShadow)) {
        queue.push({ root: ownShadow, depth: depth + 1 });
      }
    }

    const candidates = queryRoot<Element>(cur, '*');
    for (let i = 0; i < candidates.length && visitedNodes < maxVisitedNodes; i += 1) {
      visitedNodes += 1;
      const el = candidates[i];
      if (!el || (skipElements?.size && skipElements.has(el))) continue;
      const sr = openShadowOf(el);
      if (sr && !visitedRoots.has(sr)) {
        queue.push({ root: sr, depth: depth + 1 });
      }
    }
  }

  return out;
}
