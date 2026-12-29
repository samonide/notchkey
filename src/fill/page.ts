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

  const read = <T>(proto: object, name: string, on: object): T =>
    Object.getOwnPropertyDescriptor(proto, name)!.get!.call(on) as T;
  const all = <T extends Element>(selector: string): T[] => [
    ...(Document.prototype.querySelectorAll.call(document, selector) as NodeListOf<T>),
  ];
  const attr = (el: Element, name: string): string | null =>
    Element.prototype.getAttribute.call(el, name);

  function isBlocked(): boolean {
    const type = read<string>(Document.prototype, 'contentType', document);
    return (
      window !== window.top ||
      !/^https?:$/.test(location.protocol) ||
      self.origin === 'null' ||
      (type !== 'text/html' && type !== 'application/xhtml+xml')
    );
  }

  /** Takes up room and can be seen. Doesn't say whether something lies on top. */
  function isShown(el: Element): boolean {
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
      const style = getComputedStyle(e);
      opacity *= Number(style.opacity);
      for (const m of style.filter.matchAll(/opacity\(([\d.]+)\)/g)) opacity *= Number(m[1]);
    }
    return opacity >= 0.5;
  }

  /** The field itself, its label or its own small icon is what a click at its centre would hit. */
  function isOnTop(el: HTMLInputElement): boolean {
    const hit = () => {
      const box = el.getBoundingClientRect();
      const top = Document.prototype.elementFromPoint.call(
        document,
        box.x + box.width / 2,
        box.y + box.height / 2,
      );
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

  const canWrite = (el: HTMLInputElement) =>
    !el.matches(':disabled') && !el.readOnly && isShown(el) && isOnTop(el);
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
      const boxes = inputs.filter((el) => el.form === form && isTextBox(el) && isShown(el));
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
      let inside: Document | null = null;
      try {
        inside = frame.contentDocument;
      } catch {}
      if (!inside || Document.prototype.querySelector.call(inside, 'input[type=password]')) return true;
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

  function findLogin(): LoginForm | { stop: PageStop } {
    const inputs = all<HTMLInputElement>('input');
    const anyPasswords = inputs.filter(
      (el) => el.type === 'password' && !tokens(el).includes('one-time-code'),
    );
    const passwords = anyPasswords.filter(isShown);
    let found: LoginForm[] = [];
    let signup = false;
    for (const form of new Set(passwords.map((el) => el.form))) {
      const own = passwords.filter((el) => el.form === form);
      const pass = own[0]!;
      // A hidden new-password field means sign-up, unless the visible field says it is the current one
      const hiddenNew =
        !tokens(pass).includes('current-password') &&
        anyPasswords.some((el) => el.form === form && tokens(el).includes('new-password'));
      if (own.length > 1 || tokens(pass).includes('new-password') || hiddenNew) signup = true;
      else if (canWrite(pass)) {
        found.push({ form, pass, user: findUser(inputs.filter((el) => el.form === form), pass) });
      }
    }
    if (passwords.length === 0) ({ found, signup } = findUserOnly(inputs, anyPasswords));
    if (found.length > 1) {
      const active = read<Element | null>(Document.prototype, 'activeElement', document);
      found = found.filter(
        (f) =>
          active !== null &&
          (active === f.user ||
            active === f.pass ||
            (f.form !== null && Node.prototype.contains.call(f.form, active))),
      );
      if (found.length !== 1) return { stop: 'several' };
    }
    return found[0] ?? { stop: signup ? 'signup' : isSealed() ? 'sealed' : 'noform' };
  }

  /** Every place this form says it can send to, as scheme, host and port. */
  function destinationsOf(form: HTMLFormElement | null): string[] {
    if (!form) return [];
    const out = new Set<string>();
    const add = (action: string | null, method: string | null) => {
      if ((method ?? '').trim().toLowerCase() === 'dialog') return;
      const raw = (action ?? '').trim();
      try {
        const to = raw ? new URL(raw, read<string>(Node.prototype, 'baseURI', document)) : location;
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
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(el, value);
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
