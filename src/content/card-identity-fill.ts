/**
 * Click-only Card & Identity content-script fill executor + F8 identifier choice bridge.
 *
 * Security invariants:
 * - Strictly click-only: executes ONLY on explicit one-shot runtime messages
 *   (`notchkey:fillCard` / `notchkey:fillIdentity`); never auto-fills on load or focus.
 * - Reuses `checkFieldEligibility`, `planCardFill`, `planIdentityFill`,
 *   `classifyIdentifierField`, and `buildIdentifierFillChoices` from `src/fill/card-identity.ts`.
 * - Skips hidden, zero-rect, offscreen/cross-origin iframe, aria-hidden, disabled,
 *   readonly, inert, CAPTCHA, and honeypot fields.
 * - CVV (`includeCvv`) and government IDs (`includeSensitiveGovIds`) default to `false`.
 * - Rejects runtime messages from mismatched extension sender IDs when `runtime.id` is set.
 * - Returns `{ ok, filledCount, skippedCount }` only — zero secret values in responses or logs.
 */

import {
  buildIdentifierFillChoices,
  classifyIdentifierField,
  planCardFill,
  planIdentityFill,
  type CardFillData,
  type FormFieldDescriptor,
  type IdentifierFieldKind,
  type IdentifierFillChoice,
  type IdentityFillData,
  type PlannedFillAction,
  type SelectOptionDescriptor,
} from '../fill/card-identity.js';
import { parentElementCrossingOpenShadow, queryAllOpenShadow } from './shadow-dom.js';

export const FILL_CARD_MSG = 'notchkey:fillCard' as const;
export const FILL_IDENTITY_MSG = 'notchkey:fillIdentity' as const;

export type CardIdentityFillRequest =
  | { type: typeof FILL_CARD_MSG; data: CardFillData; includeCvv?: boolean }
  | { type: typeof FILL_IDENTITY_MSG; data: IdentityFillData; includeSensitiveGovIds?: boolean };

export interface CardIdentityFillResponse {
  ok: boolean;
  filledCount: number;
  skippedCount: number;
}

export interface CollectedField {
  descriptor: FormFieldDescriptor;
  element: Element;
}

export interface CollectOptions {
  inCrossOriginIframe?: boolean;
}

export interface MinimalMessageSender {
  id?: string;
}

export interface MinimalMessageRuntime {
  id?: string;
  onMessage?: {
    addListener(
      cb: (
        message: unknown,
        sender: MinimalMessageSender,
        sendResponse: (response?: unknown) => void,
      ) => boolean | void,
    ): void;
    removeListener?(
      cb: (
        message: unknown,
        sender: MinimalMessageSender,
        sendResponse: (response?: unknown) => void,
      ) => boolean | void,
    ): void;
  };
}

const CAPTCHA_ANCESTOR_RE = /captcha|g-recaptcha|h-captcha|cf-turnstile|turnstile/i;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function getAttr(el: Element, name: string): string {
  try {
    return typeof el.getAttribute === 'function' ? (el.getAttribute(name) ?? '') : '';
  } catch {
    return '';
  }
}

function hasAttr(el: Element, name: string): boolean {
  try {
    return typeof el.hasAttribute === 'function' ? el.hasAttribute(name) : getAttr(el, name) !== '';
  } catch {
    return false;
  }
}

function hasAncestor(el: Element, predicate: (node: Element) => boolean): boolean {
  let cur: Element | null = el;
  let depth = 0;
  while (cur && depth < 16) {
    if (predicate(cur)) return true;
    cur = parentElementCrossingOpenShadow(cur);
    depth += 1;
  }
  return false;
}

function findLabelText(el: Element, doc: Document): string {
  const id = (el as { id?: string }).id || getAttr(el, 'id');
  const rootNode =
    typeof el.getRootNode === 'function' ? (el.getRootNode() as { querySelector?: Document['querySelector'] }) : null;
  const labelRoot = rootNode && typeof rootNode.querySelector === 'function' ? rootNode : doc;
  if (id && typeof labelRoot.querySelector === 'function') {
    try {
      const escaped = id.replace(/["\\]/g, '\\$&');
      const lbl = labelRoot.querySelector(`label[for="${escaped}"]`);
      if (lbl?.textContent?.trim()) return lbl.textContent.trim();
    } catch {
      // Ignore invalid selector edge cases cleanly.
    }
  }
  let cur: Element | null = el.parentElement ?? null;
  let depth = 0;
  while (cur && depth < 4) {
    if ((cur.tagName || '').toLowerCase() === 'label') {
      return (cur.textContent ?? '').trim();
    }
    cur = cur.parentElement ?? null;
    depth += 1;
  }
  return '';
}

function readComputedDisplayAndVisibility(el: Element, doc: Document): {
  display: string;
  visibility: string;
} {
  let display = '';
  let visibility = '';
  const win = doc.defaultView;
  if (win && typeof win.getComputedStyle === 'function') {
    try {
      const cs = win.getComputedStyle(el);
      display = (cs?.display ?? '').toLowerCase();
      visibility = (cs?.visibility ?? '').toLowerCase();
    } catch {
      // Fallback to inline style inspection below.
    }
  }
  const inlineStyle = (el as { style?: { display?: string; visibility?: string } }).style;
  if (!display && inlineStyle?.display) display = inlineStyle.display.toLowerCase();
  if (!visibility && inlineStyle?.visibility) visibility = inlineStyle.visibility.toLowerCase();
  return { display, visibility };
}

function isZeroRect(el: Element): boolean {
  const rectFn = (el as { getBoundingClientRect?: () => { width: number; height: number } })
    .getBoundingClientRect;
  if (typeof rectFn !== 'function') return false;
  try {
    const r = rectFn.call(el);
    return Boolean(r && r.width === 0 && r.height === 0);
  } catch {
    return false;
  }
}

function isCrossOriginFrame(doc: Document, opts?: CollectOptions): boolean {
  if (opts?.inCrossOriginIframe) return true;
  const win = doc.defaultView;
  if (!win || win === win.top) return false;
  try {
    // Accessing top.location.href throws SecurityError across origins.
    void win.top?.location?.href;
    return false;
  } catch {
    return true;
  }
}

function readSelectOptions(el: Element): SelectOptionDescriptor[] {
  const rawOptions = (el as { options?: ArrayLike<HTMLOptionElement> }).options;
  if (!rawOptions) return [];
  const out: SelectOptionDescriptor[] = [];
  for (let i = 0; i < rawOptions.length; i += 1) {
    const opt = rawOptions[i];
    if (!opt) continue;
    out.push({
      value: String(opt.value ?? ''),
      label: String(opt.label ?? opt.textContent ?? ''),
      disabled: Boolean(opt.disabled),
    });
  }
  return out;
}

/** Convert a live `<input>` or `<select>` element into a pure `FormFieldDescriptor`. */
export function toFieldDescriptor(
  el: Element,
  fieldId: string,
  doc: Document,
  opts?: CollectOptions,
): FormFieldDescriptor {
  const tagName = (el.tagName || '').toLowerCase();
  const { display, visibility } = readComputedDisplayAndVisibility(el, doc);
  const zeroRect = isZeroRect(el);
  const rawMaxLen = (el as { maxLength?: number }).maxLength;
  const attrMaxLen = getAttr(el, 'maxlength');
  const parsedMaxLen =
    typeof rawMaxLen === 'number' && rawMaxLen > 0
      ? rawMaxLen
      : /^\d+$/.test(attrMaxLen)
        ? Number.parseInt(attrMaxLen, 10)
        : undefined;

  const ariaHidden = hasAncestor(el, (n) => getAttr(n, 'aria-hidden').toLowerCase() === 'true');
  const inert = hasAncestor(el, (n) => Boolean((n as { inert?: boolean }).inert) || hasAttr(n, 'inert'));
  const hasCaptchaWrapper = hasAncestor(
    el,
    (n) =>
      hasAttr(n, 'data-sitekey') ||
      CAPTCHA_ANCESTOR_RE.test(`${getAttr(n, 'class')} ${getAttr(n, 'id')}`),
  );

  const descriptor: FormFieldDescriptor = {
    fieldId,
    tagName,
    inputType: tagName === 'input' ? ((el as HTMLInputElement).type || getAttr(el, 'type') || 'text') : undefined,
    autocomplete: (el as { autocomplete?: string }).autocomplete || getAttr(el, 'autocomplete') || undefined,
    name: (el as { name?: string }).name || getAttr(el, 'name') || undefined,
    id: (el as { id?: string }).id || getAttr(el, 'id') || undefined,
    placeholder: (el as { placeholder?: string }).placeholder || getAttr(el, 'placeholder') || undefined,
    ariaLabel: getAttr(el, 'aria-label') || undefined,
    label: findLabelText(el, doc) || undefined,
    ...(parsedMaxLen !== undefined && parsedMaxLen > 0 ? { maxLength: parsedMaxLen } : {}),
    display: zeroRect ? 'none' : display || undefined,
    visibility: visibility || undefined,
    disabled: Boolean((el as { disabled?: boolean }).disabled) || hasAttr(el, 'disabled'),
    readOnly: Boolean((el as { readOnly?: boolean }).readOnly) || hasAttr(el, 'readonly'),
    hidden: Boolean((el as { hidden?: boolean }).hidden) || hasAttr(el, 'hidden'),
    ariaHidden,
    inert,
    inCrossOriginIframe: isCrossOriginFrame(doc, opts),
    hasCaptchaWrapper,
  };

  if (tagName === 'select') {
    descriptor.options = readSelectOptions(el);
  }
  return descriptor;
}

/** Collect all candidate `<input>` and `<select>` descriptors from a document. */
export function collectFormFieldDescriptors(
  doc: Document,
  opts?: CollectOptions,
): CollectedField[] {
  if (!doc || typeof doc.querySelectorAll !== 'function') return [];
  const nodes = queryAllOpenShadow(doc, 'input, select');
  const out: CollectedField[] = [];
  for (let i = 0; i < nodes.length; i += 1) {
    const element = nodes[i];
    if (!element) continue;
    const fieldId = `ci-field-${i}`;
    out.push({
      descriptor: toFieldDescriptor(element, fieldId, doc, opts),
      element,
    });
  }
  return out;
}

function setValueWithNativeSetter(element: Element, value: string, target: 'input' | 'select'): void {
  const proto =
    target === 'select'
      ? typeof HTMLSelectElement !== 'undefined'
        ? HTMLSelectElement.prototype
        : null
      : typeof HTMLInputElement !== 'undefined'
        ? HTMLInputElement.prototype
        : null;
  const setter = proto ? Object.getOwnPropertyDescriptor(proto, 'value')?.set : undefined;
  if (setter && proto && element instanceof (target === 'select' ? HTMLSelectElement : HTMLInputElement)) {
    setter.call(element, value);
  } else {
    (element as unknown as { value: string }).value = value;
  }
}

function dispatchFillEvents(element: Element): void {
  if (typeof element.dispatchEvent !== 'function' || typeof Event !== 'function') return;
  element.dispatchEvent(new Event('input', { bubbles: true }));
  element.dispatchEvent(new Event('change', { bubbles: true }));
}

/** Apply a single planned card or identity fill action using framework-safe setters + events. */
export function applyPlannedFillAction(element: Element, action: PlannedFillAction): boolean {
  try {
    if (action.target === 'select') {
      if (typeof action.optionIndex === 'number' && action.optionIndex >= 0) {
        (element as unknown as { selectedIndex: number }).selectedIndex = action.optionIndex;
      }
      setValueWithNativeSetter(element, action.value, 'select');
    } else {
      setValueWithNativeSetter(element, action.value, 'input');
    }
    dispatchFillEvents(element);
    return true;
  } catch {
    return false;
  }
}

function applyPlan(
  collected: readonly CollectedField[],
  actions: readonly PlannedFillAction[],
  initialSkipped: number,
): CardIdentityFillResponse {
  const byId = new Map<string, Element>();
  for (const c of collected) byId.set(c.descriptor.fieldId, c.element);

  let filledCount = 0;
  let skippedCount = initialSkipped;
  for (const action of actions) {
    const el = byId.get(action.fieldId);
    if (!el || !applyPlannedFillAction(el, action)) {
      skippedCount += 1;
      continue;
    }
    filledCount += 1;
  }
  return { ok: true, filledCount, skippedCount };
}

/** Execute click-only Card fill on the provided document (CVV opt-in defaults to false). */
export function executeCardFill(
  doc: Document,
  data: CardFillData,
  opts?: CollectOptions & { includeCvv?: boolean },
): CardIdentityFillResponse {
  const collected = collectFormFieldDescriptors(doc, opts);
  const plan = planCardFill(
    collected.map((c) => c.descriptor),
    data,
    { includeCvv: opts?.includeCvv === true },
  );
  return applyPlan(collected, plan.actions, plan.skipped.length);
}

/** Execute click-only Identity fill on the provided document (gov IDs opt-in defaults to false). */
export function executeIdentityFill(
  doc: Document,
  data: IdentityFillData,
  opts?: CollectOptions & { includeSensitiveGovIds?: boolean },
): CardIdentityFillResponse {
  const collected = collectFormFieldDescriptors(doc, opts);
  const plan = planIdentityFill(
    collected.map((c) => c.descriptor),
    data,
    { includeSensitiveGovIds: opts?.includeSensitiveGovIds === true },
  );
  return applyPlan(collected, plan.actions, plan.skipped.length);
}

/**
 * Handle an explicit one-shot `notchkey:fillCard` or `notchkey:fillIdentity` message.
 * Returns `null` for unrelated message types so other listeners continue unaffected.
 */
export function handleCardIdentityFillMessage(
  raw: unknown,
  doc: Document,
  opts?: CollectOptions,
): CardIdentityFillResponse | null {
  if (!isPlainObject(raw)) return null;
  const type = raw.type;
  if (type !== FILL_CARD_MSG && type !== FILL_IDENTITY_MSG) return null;
  if (!isPlainObject(raw.data)) {
    return { ok: false, filledCount: 0, skippedCount: 0 };
  }
  if (type === FILL_CARD_MSG) {
    return executeCardFill(doc, raw.data as CardFillData, {
      ...opts,
      includeCvv: raw.includeCvv === true,
    });
  }
  return executeIdentityFill(doc, raw.data as IdentityFillData, {
    ...opts,
    includeSensitiveGovIds: raw.includeSensitiveGovIds === true,
  });
}

/**
 * Register the click-only card/identity runtime message listener.
 * Returns a cleanup callback that removes the listener if `removeListener` exists.
 */
export function installCardIdentityFillListener(
  runtime: MinimalMessageRuntime | null | undefined,
  doc: Document,
  opts?: CollectOptions,
): () => void {
  const onMessage = runtime?.onMessage;
  if (!onMessage?.addListener) return () => {};

  const listener = (
    raw: unknown,
    sender: MinimalMessageSender,
    sendResponse: (response?: unknown) => void,
  ): boolean | void => {
    if (runtime?.id && sender?.id !== runtime.id) return false;
    const res = handleCardIdentityFillMessage(raw, doc, opts);
    if (res === null) return false;
    sendResponse(res);
    return false;
  };

  onMessage.addListener(listener);
  return () => {
    try {
      onMessage.removeListener?.(listener);
    } catch {
      // Ignore teardown errors on unloaded extensions.
    }
  };
}

/**
 * F8: Classify a live `<input>` element as `'email' | 'username' | 'either' | null`
 * and build explicit click-choice fill options (`Fill username` / `Fill email`).
 */
export function resolveElementIdentifierChoices(
  element: Element,
  doc: Document,
  params: {
    username?: string | null;
    emailCandidates?: readonly (string | null | undefined)[];
  },
  opts?: CollectOptions,
): {
  targetKind: IdentifierFieldKind | null;
  choices: IdentifierFillChoice[];
  recommended: 'username' | 'email' | null;
} {
  const descriptor = toFieldDescriptor(element, 'ident-active', doc, opts);
  return buildIdentifierFillChoices({
    field: descriptor,
    username: params.username,
    emailCandidates: params.emailCandidates,
  });
}

/** F8: Lightweight live identifier classification for inline focus evaluation. */
export function classifyLiveIdentifierElement(
  element: Element,
  doc: Document,
  opts?: CollectOptions,
): IdentifierFieldKind | null {
  const descriptor = toFieldDescriptor(element, 'ident-active', doc, opts);
  return classifyIdentifierField(descriptor);
}
