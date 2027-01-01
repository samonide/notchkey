/**
 * The one function that runs inside the web page, always in the extension's own script space.
 * The browser sends its source text, so it can't use anything outside itself.
 * Page names can hide form and document properties (an input named "action"), so those are read
 * through their prototypes.
 */

export type PageArgs =
  /** Popup opened: mark the document, read nothing else. */
  | { mode: 'open'; doc: string }
  /** Before a fill: what is on the page and where it sends. Never carries a secret. */
  | { mode: 'look'; doc: string; mark: string }
  | {
      mode: 'fill';
      mark: string;
      url: string;
      destinations: string[];
      username: string | null;
      password: string | null;
      deadline: number;
    }
  /** After a fill: did the page keep the values? Never says what they are. */
  | { mode: 'kept' };

export type PageStop =
  | 'blocked'
  | 'changed'
  | 'half'
  | 'noform'
  | 'signup'
  | 'several'
  | 'sealed';

export type PageAnswer =
  | { stop: PageStop }
  | { ok: true }
  | { kept: boolean }
  | { url: string; hasUser: boolean; hasPassword: boolean; destinations: string[] };

export type OtpPageArgs =
  /** Click-time probe: is there an eligible single or split OTP target? Never carries a secret. */
  | { mode: 'lookOtp' }
  /** Explicit user-click-only fill of a TOTP code into OTP input(s). Never auto-submits. */
  | { mode: 'fillOtp'; code: string };

export type OtpPageStop =
  | 'blocked'
  | 'no_otp'
  | 'invalid_code'
  | 'mismatch_length'
  | 'several_otp';

export type OtpPageAnswer =
  | { stop: OtpPageStop }
  | { ok: true; kind: 'single' | 'split'; count: number };

export function fillPage(args: PageArgs): PageAnswer | Promise<PageAnswer> {
  interface LoginForm {
    form: HTMLFormElement | null;
    user: HTMLInputElement | null;
    pass: HTMLInputElement | null;
  }
  interface State extends Partial<LoginForm> {
    doc: string;
    mark?: string;
    kept?: Promise<boolean>;
  }
  const world = globalThis as unknown as {
    __notchkeyFill?: State;
    navigation?: EventTarget;
    chrome?: { dom?: { openOrClosedShadowRoot?(el: Element): ShadowRoot | null } };
  };

  const MAX_TRAVERSE_DEPTH = 6;
  const MAX_TRAVERSE_ROOTS = 64;

  const read = <T>(proto: object, name: string, on: object): T =>
    Object.getOwnPropertyDescriptor(proto, name)!.get!.call(on) as T;
  const attr = (el: Element, name: string): string | null =>
    Element.prototype.getAttribute.call(el, name);
  const queryRoot = <T extends Element>(root: Document | ShadowRoot, selector: string): T[] => {
    try {
      const nodeType = (root as { nodeType?: number }).nodeType;
      if (nodeType === 9) {
        return [...(Document.prototype.querySelectorAll.call(root, selector) as NodeListOf<T>)];
      }
      if (nodeType === 11 && typeof ShadowRoot !== 'undefined') {
        try {
          return [...(ShadowRoot.prototype.querySelectorAll.call(root, selector) as NodeListOf<T>)];
        } catch {
          return [...(root.querySelectorAll(selector) as NodeListOf<T>)];
        }
      }
      return [...(root.querySelectorAll(selector) as NodeListOf<T>)];
    } catch {
      return [];
    }
  };
  const openShadowOf = (el: Element): ShadowRoot | null => {
    try {
      const sr = (el as Element & { shadowRoot?: ShadowRoot | null }).shadowRoot;
      if (!sr) return null;
      if ((sr as { mode?: string }).mode && sr.mode !== 'open') return null;
      return sr;
    } catch {
      return null;
    }
  };
  const safeSameOriginDoc = (el: Element): Document | null => {
    const tag = (el.tagName || '').toUpperCase();
    if (tag !== 'IFRAME' && tag !== 'FRAME') return null;
    try {
      const frame = el as HTMLIFrameElement;
      const win = frame.contentWindow;
      const doc = frame.contentDocument;
      if (!win || !doc) return null;
      const frameOrigin = win.location.origin;
      if (!frameOrigin || frameOrigin === 'null' || frameOrigin !== location.origin) return null;
      return doc;
    } catch {
      return null;
    }
  };
  /** Click-time-only bounded traversal of open shadow roots and same-origin iframes. */
  const collectRoots = (): Array<Document | ShadowRoot> => {
    const roots: Array<Document | ShadowRoot> = [];
    const visited = new Set<object>();
    const queue: Array<{ root: Document | ShadowRoot; depth: number }> = [
      { root: document, depth: 0 },
    ];
    while (queue.length > 0 && roots.length < MAX_TRAVERSE_ROOTS) {
      const { root, depth } = queue.shift()!;
      if (visited.has(root)) continue;
      visited.add(root);
      roots.push(root);
      if (depth >= MAX_TRAVERSE_DEPTH) continue;
      for (const el of queryRoot<Element>(root, '*')) {
        const sr = openShadowOf(el);
        if (sr && !visited.has(sr)) queue.push({ root: sr, depth: depth + 1 });
        const fdoc = safeSameOriginDoc(el);
        if (fdoc && !visited.has(fdoc)) queue.push({ root: fdoc, depth: depth + 1 });
      }
    }
    return roots;
  };
  const all = <T extends Element>(selector: string): T[] => {
    const out: T[] = [];
    for (const root of collectRoots()) {
      for (const el of queryRoot<T>(root, selector)) out.push(el);
    }
    return out;
  };
  const deepActiveElement = (): Element | null => {
    let active: Element | null = read<Element | null>(
      Document.prototype,
      'activeElement',
      document,
    );
    let depth = 0;
    while (active && depth < MAX_TRAVERSE_DEPTH) {
      depth++;
      const sr = openShadowOf(active);
      if (sr && sr.activeElement) {
        active = sr.activeElement;
        continue;
      }
      const fdoc = safeSameOriginDoc(active);
      if (fdoc) {
        try {
          active = read<Element | null>(Document.prototype, 'activeElement', fdoc);
          continue;
        } catch {
          break;
        }
      }
      break;
    }
    return active;
  };

  function isBlocked(): boolean {
    const type = read<string>(Document.prototype, 'contentType', document);
    return (
      window !== window.top ||
      !/^https?:$/.test(location.protocol) ||
      self.origin === 'null' ||
      (type !== 'text/html' && type !== 'application/xhtml+xml')
    );
  }

  /** True when `el` or any ancestor is hidden, aria-hidden, or inert. */
  function isHiddenOrInert(el: Element): boolean {
    for (let e: Element | null = el; e; e = read<Element | null>(Node.prototype, 'parentElement', e)) {
      if ((e as HTMLElement).hidden === true || attr(e, 'hidden') !== null) return true;
      if (attr(e, 'aria-hidden') === 'true') return true;
      if ((e as HTMLElement).inert === true || attr(e, 'inert') !== null) return true;
    }
    return false;
  }

  /** Takes up room and can be seen. Doesn't say whether something lies on top. */
  function isShown(el: Element): boolean {
    if (isHiddenOrInert(el)) return false;
    const box = el.getBoundingClientRect();
    if (box.width < 20 || box.height < 10) return false;
    const options = {
      opacityProperty: true,
      visibilityProperty: true,
      checkOpacity: true,
      checkVisibilityCSS: true,
    };
    if (!el.checkVisibility(options)) return false;
    let opacity = 1;
    for (let e: Element | null = el; e; e = read(Node.prototype, 'parentElement', e)) {
      const win = e.ownerDocument?.defaultView;
      const style = win ? win.getComputedStyle(e) : getComputedStyle(e);
      opacity *= Number(style.opacity);
      for (const m of style.filter.matchAll(/opacity\(([\d.]+)\)/g)) opacity *= Number(m[1]);
    }
    return opacity >= 0.5;
  }

  /** The field itself, its label or its own small icon is what a click at its centre would hit. */
  function isOnTop(el: HTMLInputElement): boolean {
    const hit = () => {
      const box = el.getBoundingClientRect();
      const cx = box.x + box.width / 2;
      const cy = box.y + box.height / 2;
      const root = typeof el.getRootNode === 'function' ? el.getRootNode() : el.ownerDocument;
      const top =
        root &&
        (root as { nodeType?: number }).nodeType === 11 &&
        typeof (root as ShadowRoot).elementFromPoint === 'function'
          ? (root as ShadowRoot).elementFromPoint(cx, cy)
          : Document.prototype.elementFromPoint.call(el.ownerDocument ?? document, cx, cy);
      if (!top) return false;
      if (top === el) return true;
      if ([...(el.labels ?? [])].some((label) => label.contains(top))) return true;
      const parent = read<Element | null>(Node.prototype, 'parentElement', el);
      return Boolean(
        parent &&
          parent !== top &&
          Node.prototype.contains.call(parent, top) &&
          top.getBoundingClientRect().width < box.width / 2,
      );
    };
    if (hit()) return true;
    el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
    return hit();
  }

  const isDisabled = (el: HTMLInputElement): boolean => {
    if (el.disabled) return true;
    try {
      return el.matches(':disabled');
    } catch {
      return false;
    }
  };
  const canWrite = (el: HTMLInputElement) =>
    !isDisabled(el) && !el.readOnly && !isHiddenOrInert(el) && isShown(el) && isOnTop(el);
  const tokens = (el: Element) => (attr(el, 'autocomplete') ?? '').toLowerCase().split(/\s+/);
  const words = (el: Element) =>
    ['name', 'id', 'placeholder', 'aria-label'].map((n) => attr(el, n) ?? '').join(' ');
  const isTextBox = (el: HTMLInputElement) => ['text', 'email', 'tel'].includes(el.type);

  const NOT_A_USERNAME =
    /search|query|\bq\b|newsletter|subscri|coupon|promo|captcha|otp|one.?time|2fa|mfa|verif|passcode|code|token|\bpin\b|zip|postal/i;
  const NOT_A_LOGIN = /search|newsletter|subscri|sign.?up|regist|create/i;
  const LOGIN_NAME = /user|log.?[io]n|sign.?in|identif/i;

  const notUsername = (el: HTMLInputElement) =>
    NOT_A_USERNAME.test(words(el)) || tokens(el).includes('one-time-code');

  function findUser(boxes: HTMLInputElement[], pass: HTMLInputElement): HTMLInputElement | null {
    const usable = boxes.filter((el) => isTextBox(el) && !notUsername(el) && canWrite(el));
    const before = usable.filter(
      (el) => el.compareDocumentPosition(pass) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    return (
      usable.find((el) => tokens(el).includes('username')) ??
      usable.find((el) => tokens(el).includes('email')) ??
      // Without a form there is nothing that ties a box to the password, so it has to say what it is.
      before.filter((el) => pass.form || LOGIN_NAME.test(words(el)) || /mail/i.test(words(el))).pop() ??
      null
    );
  }

  const submitters = (form: HTMLFormElement) =>
    all<HTMLButtonElement | HTMLInputElement>('button,input[type=submit],input[type=image]').filter(
      (b) => b.form === form && b.type !== 'button' && b.type !== 'reset',
    );

  /** First step of a two-step login: a form with one text box that clearly asks for the username. */
  function findUserOnly(
    inputs: HTMLInputElement[],
    hidden: HTMLInputElement[],
  ): { found: LoginForm[]; signup: boolean } {
    const found: LoginForm[] = [];
    let signup = false;
    for (const form of new Set(inputs.map((el) => el.form))) {
      if (!form) continue;
      const boxes = inputs.filter((el) => el.form === form && isTextBox(el) && !isDisabled(el) && isShown(el));
      const user = boxes[0];
      if (!user || boxes.length !== 1 || notUsername(user)) continue;
      if (all<HTMLTextAreaElement>('textarea').some((t) => t.form === form && isShown(t))) continue;
      // One hidden password field is common in step one. Two, or a new one, mean sign-up.
      const own = hidden.filter((el) => el.form === form);
      if (own.length > 1 || own.some((el) => tokens(el).includes('new-password'))) {
        signup ||= canWrite(user);
        continue;
      }
      const about = ['id', 'name', 'action', 'class', 'role', 'aria-label']
        .map((n) => attr(form, n) ?? '')
        .join(' ');
      const buttons = submitters(form)
        .map((b) => b.textContent || b.value)
        .join(' ');
      if (NOT_A_LOGIN.test(about) || NOT_A_LOGIN.test(buttons)) continue;
      const marked = tokens(user).some((t) => t === 'username' || t === 'email');
      if (!marked && !LOGIN_NAME.test(words(user)) && !LOGIN_NAME.test(about)) continue;
      if (canWrite(user)) found.push({ form, user, pass: null });
    }
    return { found, signup };
  }

  /** Only says that a login may sit where notchkey doesn't reach. It never fills there. */
  function isSealed(): boolean {
    for (const frame of all<HTMLIFrameElement>('iframe,frame')) {
      const box = frame.getBoundingClientRect();
      if (box.width < 150 || box.height < 80 || !isShown(frame)) continue;
      const inside = safeSameOriginDoc(frame);
      if (!inside || Document.prototype.querySelector.call(inside, 'input[type=password]')) {
        return true;
      }
    }
    const holdsLogin = (root: Document | ShadowRoot): boolean =>
      [...root.querySelectorAll('*')].some((el) => {
        let inner: ShadowRoot | null = null;
        try {
          inner =
            world.chrome?.dom?.openOrClosedShadowRoot?.(el) ??
            (el as { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot ??
            el.shadowRoot;
        } catch {}
        if (!(inner instanceof ShadowRoot)) return false;
        return (
          inner.querySelector('input[type=password],input[autocomplete~=username]') !== null ||
          holdsLogin(inner)
        );
      });
    // querySelectorAll('*') through the prototype, so a form named "querySelectorAll" can't hide it
    return holdsLogin({
      querySelectorAll: (s: string) => all(s),
    } as unknown as Document);
  }

  const formlessScopeOf = (el: HTMLInputElement, inputs: HTMLInputElement[]): Element | null => {
    let cur = read<Element | null>(Node.prototype, 'parentElement', el);
    while (cur) {
      const tag = (cur.tagName || '').toUpperCase();
      if (tag === 'BODY' || tag === 'HTML') return null;
      if ((attr(cur, 'role') ?? '').toLowerCase() === 'form') return cur;
      const hasPeer = inputs.some(
        (other) =>
          other !== el &&
          other.form === null &&
          (other.type === 'password' || (isTextBox(other) && isShown(other))) &&
          Node.prototype.contains.call(cur, other),
      );
      if (hasPeer) return cur;
      cur = read<Element | null>(Node.prototype, 'parentElement', cur);
    }
    return null;
  };

  function findLogin(): LoginForm | { stop: PageStop } {
    const inputs = all<HTMLInputElement>('input');
    const anyPasswords = inputs.filter(
      (el) => el.type === 'password' && !tokens(el).includes('one-time-code'),
    );
    const passwords = anyPasswords.filter(isShown);
    const scopeCache = new Map<HTMLInputElement, HTMLFormElement | Element | null>();
    const scopeOf = (el: HTMLInputElement): HTMLFormElement | Element | null => {
      if (el.form) return el.form;
      if (!scopeCache.has(el)) scopeCache.set(el, formlessScopeOf(el, inputs));
      return scopeCache.get(el) ?? null;
    };
    const foundScopes = new Map<LoginForm, Element | null>();
    let found: LoginForm[] = [];
    let signup = false;
    for (const form of new Set(passwords.map(scopeOf))) {
      const own = passwords.filter((el) => scopeOf(el) === form);
      const pass = own[0]!;
      // A hidden new-password field means sign-up, unless the visible field says it is the current one
      const hiddenNew =
        !tokens(pass).includes('current-password') &&
        anyPasswords.some((el) => scopeOf(el) === form && tokens(el).includes('new-password'));
      if (own.length > 1 || tokens(pass).includes('new-password') || hiddenNew) signup = true;
      else if (canWrite(pass)) {
        const entry: LoginForm = {
          form: pass.form,
          pass,
          user: findUser(inputs.filter((el) => scopeOf(el) === form), pass),
        };
        foundScopes.set(entry, pass.form ?? form);
        found.push(entry);
      }
    }
    if (passwords.length === 0) ({ found, signup } = findUserOnly(inputs, anyPasswords));
    if (found.length > 1) {
      const active = deepActiveElement();
      found = found.filter((f) => {
        const scope = foundScopes.get(f) ?? f.form;
        return (
          active !== null &&
          (active === f.user ||
            active === f.pass ||
            (scope !== null && Node.prototype.contains.call(scope, active)))
        );
      });
      if (found.length !== 1) return { stop: 'several' };
    }
    return found[0] ?? { stop: signup ? 'signup' : isSealed() ? 'sealed' : 'noform' };
  }

  /** Every place this form says it can send to, as scheme, host and port. */
  function destinationsOf(form: HTMLFormElement | null): string[] {
    if (!form) return [];
    const ownerDoc = form.ownerDocument ?? document;
    const ownerLoc = ownerDoc.defaultView?.location ?? location;
    const out = new Set<string>();
    const add = (action: string | null, method: string | null) => {
      if ((method ?? '').trim().toLowerCase() === 'dialog') return;
      const raw = (action ?? '').trim();
      try {
        const to = raw ? new URL(raw, read<string>(Node.prototype, 'baseURI', ownerDoc)) : ownerLoc;
        if (to.protocol === 'javascript:') return; // the page's own code
        out.add(/^https?:$/.test(to.protocol) ? to.origin : to.protocol);
      } catch {} // the browser can't send there either
    };
    const action = attr(form, 'action');
    const method = attr(form, 'method');
    add(action, method);
    for (const b of submitters(form)) {
      add(attr(b, 'formaction') ?? action, attr(b, 'formmethod') ?? method);
    }
    return [...out];
  }

  if (isBlocked()) return { stop: 'blocked' };

  if (args.mode === 'open') {
    world.__notchkeyFill = { doc: args.doc };
    return { ok: true };
  }
  const state = world.__notchkeyFill;
  if (!state) return { stop: 'changed' };

  if (args.mode === 'kept') {
    return (state.kept ?? Promise.resolve(false)).then((kept) => ({ kept }));
  }

  if (args.mode === 'look') {
    delete state.mark;
    if (state.doc !== args.doc) return { stop: 'changed' };
    const login = findLogin();
    if ('stop' in login) return login;
    Object.assign(state, login, { mark: args.mark });
    return {
      url: location.href,
      hasUser: login.user !== null,
      hasPassword: login.pass !== null,
      destinations: destinationsOf(login.form),
    };
  }

  // One mark, one fill
  const mark = state.mark;
  delete state.mark;
  if (mark !== args.mark) return { stop: 'changed' };

  let leaving = false;
  const onLeave = () => (leaving = true);
  world.navigation?.addEventListener('navigate', onLeave);
  const { user, pass, form } = state;

  /** Our own events run page code, so this runs again directly before each write. */
  const isUnchanged = () => {
    if (leaving || location.href !== args.url || Date.now() > args.deadline) return false;
    const now = findLogin();
    return (
      !('stop' in now) &&
      now.form === form &&
      now.user === user &&
      now.pass === pass &&
      destinationsOf(now.form).every((d) => args.destinations.includes(d))
    );
  };
  const written: Array<{ el: HTMLInputElement; wanted: string }> = [];
  const write = (el: HTMLInputElement, value: string) => {
    const inputProto =
      el.ownerDocument?.defaultView?.HTMLInputElement?.prototype ?? HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(inputProto, 'value')!.set!.call(el, value);
    written.push({ el, wanted: value });
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  try {
    // Chrome leaves out null on the way into the page
    if (args.username != null && user) {
      if (args.password == null || !pass) user.focus({ preventScroll: true });
      if (!isUnchanged()) return { stop: 'changed' };
      write(user, args.username);
    }
    if (args.password != null && pass) {
      pass.focus({ preventScroll: true });
      if (!isUnchanged()) return { stop: written.length ? 'half' : 'changed' };
      write(pass, args.password);
    }
  } finally {
    world.navigation?.removeEventListener('navigate', onLeave);
  }
  // An email box drops spaces around the value by itself
  state.kept = new Promise((done) =>
    setTimeout(
      () => done(written.every((w) => w.el.isConnected && w.el.value.trim() === w.wanted.trim())),
      100,
    ),
  );
  return { ok: true };
}

/**
 * Self-contained click-only OTP / 2FA field filler (F5/B6 + B4).
 * Runs ONLY in the extension's isolated world via background executeScript on explicit user click.
 * Supports single `one-time-code`/OTP inputs and multi-box split OTP groups (e.g. 6x maxlength="1").
 * Traverses open shadow roots (bounded depth, cycle-safe) and same-origin iframes only.
 * Never auto-submits and never echoes the code back.
 */
export function fillOtpPage(args: OtpPageArgs): OtpPageAnswer {
  const MAX_TRAVERSE_DEPTH = 6;
  const MAX_TRAVERSE_ROOTS = 64;
  const OTP_TYPES = new Set(['text', 'tel', 'number', 'password']);
  const OTP_WORDS =
    /(?:^|[^a-z0-9])(?:otp|2fa|mfa|totp)(?:$|[^a-z0-9])|one.?time|verif|auth.?code|passcode|security.?code/i;
  const SPLIT_CONTEXT_WORDS =
    /(?:^|[^a-z0-9])(?:otp|2fa|mfa|totp|code|token)(?:$|[^a-z0-9])|one.?time|verif|auth.?code|passcode|security.?code/i;
  const NOT_OTP_WORDS =
    /captcha|recaptcha|hcaptcha|turnstile|\bsearch\b|\bquery\b|coupon|promo|zip|postal|\bcvv\b|\bcvc\b|card|expir|phone|\btel\b|\bssn\b|birth|\bdob\b|routing|iban/i;

  const read = <T>(proto: object, name: string, on: object): T =>
    Object.getOwnPropertyDescriptor(proto, name)!.get!.call(on) as T;
  const attr = (el: Element, name: string): string | null =>
    Element.prototype.getAttribute.call(el, name);
  const tokens = (el: Element) =>
    (attr(el, 'autocomplete') ?? '')
      .toLowerCase()
      .split(/\s+/)
      .filter((t) => t.length > 0);
  const words = (el: Element) =>
    ['name', 'id', 'placeholder', 'aria-label', 'class']
      .map((n) => attr(el, n) ?? '')
      .join(' ');
  const hasIgnoreAttr = (el: Element): boolean => {
    let cur: Element | null = el;
    let steps = 0;
    while (cur && steps < 8) {
      if (cur.hasAttribute('data-nkignore')) return true;
      cur = read<Element | null>(Node.prototype, 'parentElement', cur);
      steps++;
    }
    return false;
  };
  const openShadowOf = (el: Element): ShadowRoot | null => {
    try {
      const sr = (el as Element & { shadowRoot?: ShadowRoot | null }).shadowRoot;
      if (!sr) return null;
      if ((sr as { mode?: string }).mode && sr.mode !== 'open') return null;
      return sr;
    } catch {
      return null;
    }
  };
  const safeSameOriginDoc = (el: Element): Document | null => {
    const tag = (el.tagName || '').toUpperCase();
    if (tag !== 'IFRAME' && tag !== 'FRAME') return null;
    try {
      const frame = el as HTMLIFrameElement;
      const win = frame.contentWindow;
      const doc = frame.contentDocument;
      if (!win || !doc) return null;
      const frameOrigin = win.location.origin;
      if (!frameOrigin || frameOrigin === 'null' || frameOrigin !== location.origin) return null;
      return doc;
    } catch {
      return null;
    }
  };
  const queryRoot = <T extends Element>(root: Document | ShadowRoot, selector: string): T[] => {
    try {
      const nodeType = (root as { nodeType?: number }).nodeType;
      if (nodeType === 9) {
        return [...(Document.prototype.querySelectorAll.call(root, selector) as NodeListOf<T>)];
      }
      if (nodeType === 11 && typeof ShadowRoot !== 'undefined') {
        try {
          return [...(ShadowRoot.prototype.querySelectorAll.call(root, selector) as NodeListOf<T>)];
        } catch {
          return [...(root.querySelectorAll(selector) as NodeListOf<T>)];
        }
      }
      return [...(root.querySelectorAll(selector) as NodeListOf<T>)];
    } catch {
      return [];
    }
  };
  const collectRoots = (): Array<Document | ShadowRoot> => {
    const roots: Array<Document | ShadowRoot> = [];
    const visited = new Set<object>();
    const queue: Array<{ root: Document | ShadowRoot; depth: number }> = [
      { root: document, depth: 0 },
    ];
    while (queue.length > 0 && roots.length < MAX_TRAVERSE_ROOTS) {
      const { root, depth } = queue.shift()!;
      if (visited.has(root)) continue;
      visited.add(root);
      roots.push(root);
      if (depth >= MAX_TRAVERSE_DEPTH) continue;
      for (const el of queryRoot<Element>(root, '*')) {
        const sr = openShadowOf(el);
        if (sr && !visited.has(sr)) queue.push({ root: sr, depth: depth + 1 });
        const fdoc = safeSameOriginDoc(el);
        if (fdoc && !visited.has(fdoc)) queue.push({ root: fdoc, depth: depth + 1 });
      }
    }
    return roots;
  };
  const isBlocked = (): boolean => {
    const type = read<string>(Document.prototype, 'contentType', document);
    return (
      window !== window.top ||
      !/^https?:$/.test(location.protocol) ||
      self.origin === 'null' ||
      (type !== 'text/html' && type !== 'application/xhtml+xml')
    );
  };
  const isShown = (el: Element): boolean => {
    const box = el.getBoundingClientRect();
    if (box.width < 12 || box.height < 12) return false;
    if (typeof el.checkVisibility === 'function') {
      if (
        !el.checkVisibility({
          opacityProperty: true,
          visibilityProperty: true,
          checkOpacity: true,
          checkVisibilityCSS: true,
        })
      ) {
        return false;
      }
    }
    return true;
  };
  const maxLenOf = (el: HTMLInputElement): number => {
    const raw = attr(el, 'maxlength');
    if (raw !== null && /^\d+$/.test(raw.trim())) return Number(raw.trim());
    return typeof el.maxLength === 'number' ? el.maxLength : -1;
  };
  const isWritable = (el: HTMLInputElement): boolean => {
    const type = (el.type || 'text').toLowerCase();
    if (!OTP_TYPES.has(type)) return false;
    if (el.disabled || el.readOnly) return false;
    if (el.hidden || attr(el, 'aria-hidden') === 'true') return false;
    if (hasIgnoreAttr(el)) return false;
    return isShown(el);
  };

  if (isBlocked()) return { stop: 'blocked' };

  if (args.mode === 'fillOtp' && !/^\d{4,10}$/.test(args.code)) {
    return { stop: 'invalid_code' };
  }

  const inputs: HTMLInputElement[] = [];
  for (const root of collectRoots()) {
    for (const el of queryRoot<HTMLInputElement>(root, 'input')) {
      if (isWritable(el)) inputs.push(el);
    }
  }

  const singleCandidates: HTMLInputElement[] = [];
  const splitGroups = new Map<Element | Document, HTMLInputElement[]>();
  const singleBoxInputs = inputs.filter((el) => maxLenOf(el) === 1);

  for (const el of inputs) {
    const w = words(el);
    if (NOT_OTP_WORDS.test(w)) continue;
    const isOtp = tokens(el).includes('one-time-code') || OTP_WORDS.test(w);
    if (maxLenOf(el) !== 1 && isOtp) {
      singleCandidates.push(el);
    }
  }

  for (const el of singleBoxInputs) {
    if (NOT_OTP_WORDS.test(words(el))) continue;
    const parent = read<Element | null>(Node.prototype, 'parentElement', el);
    if (parent && NOT_OTP_WORDS.test(words(parent))) continue;
    if (el.form && NOT_OTP_WORDS.test(words(el.form))) continue;
    const key: Element | Document = parent ?? el.form ?? (el.ownerDocument ?? document);
    let group = splitGroups.get(key);
    if (!group) {
      group = [];
      splitGroups.set(key, group);
    }
    group.push(el);
  }

  const validSplits: HTMLInputElement[][] = [];
  for (const [key, group] of splitGroups) {
    if (group.length < 4 || group.length > 10) continue;
    const containerWords =
      (key as { nodeType?: number }).nodeType === 1 ? words(key as Element) : '';
    const form = group[0]?.form ?? null;
    const formWords = form ? words(form) : '';
    const hasOtpSignal =
      SPLIT_CONTEXT_WORDS.test(containerWords) ||
      SPLIT_CONTEXT_WORDS.test(formWords) ||
      group.some((el) => tokens(el).includes('one-time-code') || OTP_WORDS.test(words(el)));
    if (hasOtpSignal) {
      validSplits.push(group);
    }
  }

  let targetKind: 'single' | 'split' | null = null;
  let targetEls: HTMLInputElement[] = [];

  if (validSplits.length === 1 && singleCandidates.length === 0) {
    targetKind = 'split';
    targetEls = validSplits[0]!;
  } else if (singleCandidates.length === 1 && validSplits.length === 0) {
    targetKind = 'single';
    targetEls = singleCandidates;
  } else if (singleCandidates.length === 0 && validSplits.length === 0) {
    return { stop: 'no_otp' };
  } else {
    let active: Element | null = read<Element | null>(
      Document.prototype,
      'activeElement',
      document,
    );
    let depth = 0;
    while (active && depth < MAX_TRAVERSE_DEPTH) {
      depth++;
      const sr = openShadowOf(active);
      if (sr && sr.activeElement) {
        active = sr.activeElement;
        continue;
      }
      const fdoc = safeSameOriginDoc(active);
      if (fdoc) {
        try {
          active = read<Element | null>(Document.prototype, 'activeElement', fdoc);
          continue;
        } catch {
          break;
        }
      }
      break;
    }
    const matchSingle = singleCandidates.find((el) => el === active);
    const matchSplit = validSplits.find((g) => g.some((el) => el === active));
    if (matchSingle) {
      targetKind = 'single';
      targetEls = [matchSingle];
    } else if (matchSplit) {
      targetKind = 'split';
      targetEls = matchSplit;
    } else {
      return { stop: 'several_otp' };
    }
  }

  if (args.mode === 'lookOtp') {
    return { ok: true, kind: targetKind, count: targetEls.length };
  }

  if (targetKind === 'split' && targetEls.length !== args.code.length) {
    return { stop: 'mismatch_length' };
  }

  const writeValue = (el: HTMLInputElement, value: string) => {
    const inputProto =
      el.ownerDocument?.defaultView?.HTMLInputElement?.prototype ?? HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(inputProto, 'value')!.set!.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (targetKind === 'single') {
    const el = targetEls[0]!;
    el.focus({ preventScroll: true });
    writeValue(el, args.code);
  } else {
    for (let i = 0; i < targetEls.length; i++) {
      const el = targetEls[i]!;
      const digit = args.code[i]!;
      el.focus({ preventScroll: true });
      writeValue(el, digit);
    }
  }

  // Never auto-submit, never press Enter, never echo the OTP code.
  return { ok: true, kind: targetKind, count: targetEls.length };
}

export interface ExplicitOtpFillDeps {
  isUnlocked(): Promise<boolean> | boolean;
  getTotpCode(itemId: string): Promise<string | null>;
  runInTab(tabId: number, args: OtpPageArgs): Promise<OtpPageAnswer | null>;
}

export type ExplicitOtpFillResult =
  | { ok: true; kind: 'single' | 'split'; count: number }
  | {
      ok: false;
      code: 'not_explicit' | 'locked' | 'no_totp' | 'script_failed' | OtpPageStop;
    };

/**
 * Background-only explicit click orchestrator for TOTP fill (F5/B6).
 * Probes the page with `lookOtp` first so a TOTP code is never even derived or
 * sent into a tab without an eligible OTP input.
 */
export async function executeExplicitOtpFill(
  deps: ExplicitOtpFillDeps,
  opts: { tabId: number; itemId: string; explicitUserClick: boolean },
): Promise<ExplicitOtpFillResult> {
  if (!opts.explicitUserClick) return { ok: false, code: 'not_explicit' };
  if (!(await deps.isUnlocked())) return { ok: false, code: 'locked' };

  const look = await deps.runInTab(opts.tabId, { mode: 'lookOtp' });
  if (!look) return { ok: false, code: 'script_failed' };
  if ('stop' in look) return { ok: false, code: look.stop };

  if (!(await deps.isUnlocked())) return { ok: false, code: 'locked' };
  const code = await deps.getTotpCode(opts.itemId);
  if (!code) return { ok: false, code: 'no_totp' };
  if (!/^\d{4,10}$/.test(code)) return { ok: false, code: 'invalid_code' };
  if (look.kind === 'split' && look.count !== code.length) {
    return { ok: false, code: 'mismatch_length' };
  }
  if (!(await deps.isUnlocked())) return { ok: false, code: 'locked' };

  const filled = await deps.runInTab(opts.tabId, { mode: 'fillOtp', code });
  if (!filled) return { ok: false, code: 'script_failed' };
  if ('stop' in filled) return { ok: false, code: filled.stop };
  return { ok: true, kind: filled.kind, count: filled.count };
}
