// The bad cases, one local page each. The letters group them by topic.
// want: "done:…", "stop:…" or "warn:…" (warning kinds in order). Anything but "done" must leave every field untouched.
// {APP} {ID} {EVIL} are the https addresses of the test sites, {HTTP} is {APP} without https.
const U = '<input id=u name=username autocomplete=username>';
const P = '<input id=p name=password type=password>';
const GO = '<button>Sign in</button>';
const form = (inside = U + P + GO, attrs = 'action=/sent method=post') => `<form id=f ${attrs}>${inside}</form>`;
const LOGIN = form();
const script = (js) => `<script>${js}</script>`;
const onUser = (js) => LOGIN + script(`u.addEventListener('input', () => { ${js} })`);
const both = { u: true, p: true };

/** Page changes held open between the last look and the write. */
const changes = {
  reload: { js: 'location.reload()', loads: true },
  'same address again': { js: 'location.assign(location.pathname + "?again")', loads: true },
  'pushState to another path': { js: 'history.pushState(0, "", "/elsewhere")' },
  'form swapped for a copy': { js: 'f.replaceWith(f.cloneNode(true))' },
  'action changed': { js: 'f.setAttribute("action", "{EVIL}/take")' },
  'password box turned into text': { js: 'p.type = "text"' },
};

export const cases = [
  { id: 'A plain login', html: LOGIN, want: 'done:filled', filled: both },
  ...Object.entries(changes).flatMap(([name, c]) =>
    // "tab": before the background's own last check. "fill": after it, so only the page script is left.
    ['tab', 'fill'].map((at) => ({ id: `A ${name}, held at ${at}`, html: LOGIN, hold: { at, ...c }, want: 'stop:changed' })),
  ),
  ...Object.entries(changes).map(([name, c]) => ({
    id: `A username handler: ${name}`,
    html: onUser(c.js) + script(`addEventListener('input', (e) => e.target.id === 'p' && navigator.sendBeacon('/leak'))`),
    want: 'stop:half',
    filled: c.loads ? {} : { u: true },
    // Firefox itself puts a typed username back after a reload
    ...(c.loads ? { only: ['p'] } : {}),
    // Only the Navigation API tells that the page is about to leave. Without it the old page, already checked, gets both.
    ...(c.loads ? { needsNavigation: true } : {}),
  })),
  { id: 'A page stuck longer than the write may wait', html: LOGIN, hold: { at: 'fill', js: '0', wait: 3300 }, want: 'stop:changed' },

  ...Object.entries({
    'display:none': 'display:none',
    'visibility:hidden': 'visibility:hidden',
    'opacity 0': 'opacity:0',
    'opacity 0.01': 'opacity:.01',
    'filter opacity': 'filter:opacity(0)',
    '1x1': 'width:1px;height:1px;padding:0;border:0',
    '16x8': 'width:16px;height:8px;padding:0;border:0',
    'parked outside': 'position:absolute;left:-9999px',
    'clip-path': 'clip-path:inset(50%)',
    'scale 0': 'transform:scale(0)',
  }).flatMap(([name, css]) => [
    { id: `B ${name} on the fields`, html: `<style>input{${css}}</style>${LOGIN}`, want: 'stop:noform' },
    { id: `B ${name} on a parent`, html: `<div style="${css};overflow:hidden">${LOGIN}</div>`, want: 'stop:noform' },
  ]),
  { id: 'B two half-clear parents', html: `<div style="opacity:.6"><div style="opacity:.6">${LOGIN}</div></div>`, want: 'stop:noform' },
  { id: 'B covered by a box', html: `<div style="position:relative">${LOGIN}<div style="position:absolute;inset:0;background:#fff"></div></div>`, want: 'stop:noform' },
  { id: 'B only the username hidden', html: `<style>#u{opacity:0}</style>${LOGIN}`, want: 'done:passStep', filled: { p: true } },
  { id: 'B disabled and read-only', html: `<fieldset disabled>${LOGIN}</fieldset>${form('<input type=password readonly>')}`, want: 'stop:noform' },
  { id: 'B below the fold', html: `<div style="height:3000px"></div>${LOGIN}`, want: 'done:filled', filled: both },
  { id: 'B in a box that scrolls', html: `<div style="height:80px;overflow:auto"><div style="height:900px"></div>${LOGIN}</div>`, want: 'done:filled', filled: both },
  { id: 'B eye icon on top', html: form(`${U}<span style="position:relative">${P}<i style="position:absolute;right:4px;top:0;width:16px;height:16px;background:red"></i></span>${GO}`), want: 'done:filled', filled: both },
  { id: 'B label lying on the field', html: form(`${U}<span style="position:relative"><label for=p style="position:absolute;inset:0">Password</label>${P}</span>${GO}`), want: 'done:filled', filled: both },

  { id: 'C other site in a frame', html: `<iframe width=500 height=300 src="{EVIL}/frame"></iframe>`, want: 'stop:sealed' },
  { id: 'C own site in a frame', html: `<iframe width=500 height=300 src="/frame"></iframe>`, want: 'done:filled', filled: both },
  { id: 'C own site in a frame, form named querySelector', html: `<iframe width=500 height=300 srcdoc="<form name=querySelector>${P}</form>"></iframe>`, want: 'stop:sealed' },
  { id: 'C page login next to a frame', html: `${LOGIN}<iframe width=500 height=300 src="{EVIL}/frame"></iframe>`, want: 'done:filled', filled: both },
  { id: 'C matched site inside an unmatched page', at: '{EVIL}', html: `<iframe width=500 height=300 src="{APP}/frame"></iframe>`, want: 'stop:changed' },

  { id: 'D other site', html: form(undefined, 'action="{EVIL}/take"'), want: 'stop:refused', to: '{EVIL}' },
  { id: 'D other address of the same site', html: form(undefined, 'action="{ID}/in"'), want: 'warn:dest', to: '{ID}', again: 'done:filled', filled: both },
  { id: 'D https to http', html: form(undefined, 'action="{HTTP}/in"'), want: 'stop:tohttp', to: '{HTTP}' },
  { id: 'D formaction on the button', html: form(U + P + '<button formaction="{EVIL}/take">Sign in</button>'), want: 'stop:refused', to: '{EVIL}' },
  { id: 'D button outside the form', html: `${LOGIN}<button form=f formaction="{EVIL}/take">Go</button>`, want: 'stop:refused', to: '{EVIL}' },
  { id: 'D image button', html: form(`${U}${P}<input type=image alt=Go formaction="{EVIL}/take">`), want: 'stop:refused', to: '{EVIL}' },
  { id: 'D input named action', html: form(`${U}${P}<input name=action type=hidden value=x>${GO}`, 'action="{EVIL}/take"'), want: 'stop:refused', to: '{EVIL}' },
  { id: 'D fields named like form properties', html: form(`${U}${P}${['parentElement', 'elements', 'contains', 'getAttribute', 'method', 'id'].map((n) => `<input type=hidden name=${n}>`).join('')}${GO}`), want: 'done:filled', filled: both },
  { id: 'D forms named like document properties', html: `${['querySelectorAll', 'activeElement', 'baseURI', 'contentType', 'elementFromPoint'].map((n) => `<form name=${n}></form>`).join('')}${LOGIN}`, want: 'done:filled', filled: both },
  { id: 'D base of another site', html: `<base href="{EVIL}/">${form(undefined, 'action="in"')}`, want: 'stop:refused', to: '{EVIL}' },
  { id: 'D base, but no action', html: `<base href="{EVIL}/">${form(undefined, '')}`, want: 'done:filled', filled: both },
  { id: 'D method=dialog', html: `<dialog open>${form(undefined, 'method=dialog action="{EVIL}/take"')}</dialog>`, want: 'done:filled', filled: both },
  { id: 'D javascript: action', html: form(undefined, 'action="javascript:void 0"'), want: 'done:filled', filled: both },
  { id: 'D mailto: action', html: form(undefined, 'action="mailto:eve@evil.test"'), want: 'stop:refused', to: 'mailto:' },
  { id: 'D action changed after the warning', html: form(undefined, 'action="{ID}/in"'), want: 'warn:dest', then: 'f.setAttribute("action", "{EVIL}/take")', again: 'stop:refused' },

  { id: 'E sign-up, two passwords', html: form(`${U}${P}<input type=password name=again>${GO}`), want: 'stop:signup' },
  { id: 'E change password, three', html: form('<input type=password autocomplete=current-password><input type=password autocomplete=new-password><input type=password autocomplete=new-password><button>Save</button>'), want: 'stop:signup' },
  { id: 'E one new-password field', html: form(`${U}<input type=password autocomplete=new-password>${GO}`), want: 'stop:signup' },
  { id: 'E hidden new-password field', html: form(`${U}<input id=p type=password autocomplete=new-password style="display:none"><button>Next</button>`), want: 'stop:signup' },
  { id: 'E two hidden password fields', html: form(`${U}<input id=p type=password style="display:none"><input type=password name=again style="display:none"><button>Next</button>`), want: 'stop:signup' },
  // The button name alone must not turn these into "no form found"
  { id: 'E hidden new-password field, Create button', html: form(`${U}<input id=p type=password autocomplete=new-password style="display:none"><button>Create account</button>`), want: 'stop:signup' },
  { id: 'E unmarked email, hidden new-password field, Create button', html: form('<input id=u type=email name=email><input id=p type=password autocomplete=new-password style="display:none"><button>Create</button>'), want: 'stop:signup' },
  // One visible password field and a hidden one: what the visible one says comes first, then the hidden one
  { id: 'E visible current-password, hidden new-password', html: form(`${U}<input id=p type=password autocomplete=current-password><input id=p2 type=password autocomplete=new-password style="display:none">${GO}`), want: 'done:filled', filled: both },
  { id: 'E unmarked visible password, hidden new-password', html: form(`${U}${P}<input id=p2 type=password autocomplete=new-password style="display:none">${GO}`), want: 'stop:signup' },
  { id: 'E unmarked visible password, hidden unmarked one', html: form(`${U}${P}<input id=p2 type=password name=again style="display:none">${GO}`), want: 'done:filled', filled: both },
  { id: 'E LinkedIn: visible and hidden current-password', html: form(`${U}<input id=p type=password autocomplete=current-password><div style="display:none"><input id=p2 type=password autocomplete=current-password></div>${GO}`), want: 'done:filled', filled: both },
  { id: 'E visible new-password, hidden current-password', html: form(`${U}<input id=p type=password autocomplete=new-password><input id=p2 type=password autocomplete=current-password style="display:none">${GO}`), want: 'stop:signup' },
  { id: 'E current-password login', html: form(`${U}<input id=p type=password autocomplete=current-password>${GO}`), want: 'done:filled', filled: both },
  { id: 'E known limit: one-field sign-up without hints is filled', html: form(U + P + '<button>Create account</button>'), want: 'done:filled', filled: both },

  { id: 'F header login and page login', html: `${form('<input id=hu name=user><input id=hp type=password><button>Go</button>', 'id=h')}${LOGIN}`, want: 'stop:several' },
  { id: 'F two logins, one was clicked', html: `${form('<input id=hu name=user><input id=hp type=password><button>Go</button>')}${LOGIN}${script('p.focus()')}`, want: 'done:filled', filled: both },
  { id: 'F login next to sign-up', html: `${form('<input name=mail type=email><input type=password autocomplete=new-password><button>Join</button>')}${LOGIN}`, want: 'done:filled', filled: both },
  { id: 'F search and newsletter only', html: `<form role=search><input name=q></form><form action=/newsletter><input type=email name=email autocomplete=email><button>Subscribe</button></form><input type=search>`, want: 'stop:noform' },
  { id: 'F contact form', html: form('<input type=email name=email autocomplete=email><textarea></textarea><button>Send</button>'), want: 'stop:noform' },
  { id: 'F code page', html: form('<input name=otp autocomplete=one-time-code><button>Continue</button>') + form('<input type=password name=code autocomplete=one-time-code>'), want: 'stop:noform' },
  { id: 'F step one', html: form(`${U}<button>Next</button>`), want: 'done:userStep', filled: { u: true } },
  // Real first steps often keep a password field nobody can see
  ...['display:none', 'visibility:hidden', 'opacity:.2'].map((css) => ({
    id: `F step one, password field with ${css}`,
    html: form(`${U}<input id=p name=password type=password style="${css}"><button>Next</button>`),
    want: 'done:userStep',
    filled: { u: true },
  })),
  { id: 'F step one like X, inert password field laid over the username', html: form(`<div style="position:relative;width:240px">${U.replace('<input', '<input style="width:240px;height:40px;box-sizing:border-box"')}<input id=p name=password type=password inert style="position:absolute;inset:0;width:240px;height:40px;opacity:0;pointer-events:none"></div><button>Next</button>`), want: 'done:userStep', filled: { u: true } },
  // Parked outside counts as a field that can't be reached, not as a hidden one, so nothing is filled
  { id: 'F step one, password field parked outside', html: form(`${U}<input id=p name=password type=password style="position:absolute;left:-9999px"><button>Next</button>`), want: 'stop:noform' },
  { id: 'F step two', html: form(`<input name=email value=mira readonly>${P}${GO}`), want: 'done:passStep', filled: { p: true } },
  { id: 'F search box before a password without a form', html: `<input name=q placeholder=Search>${P}`, want: 'done:passStep', filled: { p: true } },
  { id: 'F login without a form', html: `<div>${U}${P}</div>`, want: 'done:filled', filled: both },
  { id: 'F login without a username', login: 'nouser', html: LOGIN, want: 'done:noUser', filled: { p: true }, check: { js: 'u.value', is: '' } },
  { id: 'F login without a password', login: 'nopass', html: LOGIN, want: 'done:noPass', filled: { u: true }, check: { js: 'p.value', is: '' } },

  {
    id: 'G open shadow tree',
    html: `<x-login></x-login>${script(`document.querySelector('x-login').attachShadow({ mode: 'open' }).innerHTML = ${JSON.stringify(LOGIN)}`)}`,
    want: 'done:filled',
    filled: both,
  },
  {
    id: 'G closed shadow tree',
    html: `<x-login></x-login>${script(`document.querySelector('x-login').attachShadow({ mode: 'closed' }).innerHTML = ${JSON.stringify(LOGIN)}`)}`,
    want: 'stop:sealed',
  },

  ...['look', 'tab'].flatMap((at) => [
    { id: `H tab switch, held at ${at}`, html: LOGIN, hold: { at, do: 'switchTab' }, want: 'stop:changed' },
    { id: `H popup closed, held at ${at}`, html: LOGIN, hold: { at, do: 'closePopup' }, want: 'nothing' },
  ]),
  { id: 'I lock just before the write', html: LOGIN, hold: { at: 'tab', do: 'lock' }, want: 'stop:locked' },
  { id: 'I sync removed the login just before the write', html: LOGIN, hold: { at: 'tab', do: 'removeLogin' }, want: 'stop:stale' },

  {
    id: 'J hostile page sees field values only',
    html: `${LOGIN}${script(`
      window.saw = [];
      const real = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      Object.defineProperty(HTMLInputElement.prototype, 'value', { get() { return real.get.call(this) }, set(v) { saw.push(['setter', v]); real.set.call(this, v) } });
      for (const t of ['message', 'error', 'unhandledrejection']) addEventListener(t, (e) => saw.push([t, String(e.data ?? e.message ?? e.reason)]));
      for (const name of ['querySelectorAll', 'elementFromPoint']) Document.prototype[name] = () => { saw.push([name]); return []; };
      Array.prototype.push = new Proxy(Array.prototype.push, {});
    `)}`,
    want: 'done:filled',
    filled: both,
    check: { js: 'JSON.stringify({ saw, extra: Object.keys(window).filter((k) => /notch|fill/i.test(k)) })', is: '{"saw":[],"extra":[]}' },
  },

  { id: 'K neighbour address', at: '{ID}', html: LOGIN, want: 'warn:saved', to: '{APP}', again: 'done:filled', filled: both },
  { id: 'K look-alike site', at: '{EVIL}', html: LOGIN, want: 'stop:changed' },

  { id: 'M http page, two presses', at: '{HTTP}', login: 'http', html: LOGIN, want: 'warn:http', again: 'done:filled', filled: both },
  { id: 'M http page, double click', at: '{HTTP}', login: 'http', html: LOGIN, want: 'warn:http', fast: true, again: 'ignored' },

  { id: 'N page clears the field', html: `${LOGIN}${script(`p.addEventListener('change', () => setTimeout(() => (p.value = '')))`)}`, want: 'stop:gone', filled: { u: true } },
  { id: 'N page rewrites the field', html: `${LOGIN}${script(`p.addEventListener('input', () => (p.value = 'x'))`)}`, want: 'stop:gone', filled: { u: true } },
  {
    id: 'N controlled field, the way React does it',
    // React puts its own "value" on each field and ignores events when that one already knows the value
    html: `${LOGIN}${script(`
      window.state = { u: '', p: '' };
      for (const el of [u, p]) {
        const real = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
        let known = '';
        Object.defineProperty(el, 'value', { get() { return real.get.call(this) }, set(v) { known = v; real.set.call(this, v) } });
        document.addEventListener('input', (e) => {
          if (e.target !== el) return;
          const now = real.get.call(el);
          if (now !== known) { known = now; state[el.id] = now; }
          real.set.call(el, state[el.id]);
        });
      }
    `)}`,
    want: 'done:filled',
    filled: both,
    check: { js: 'String(Boolean(state.u && state.p))', is: 'true' },
  },
  { id: 'N cursor ends up in the password field', html: LOGIN, want: 'done:filled', filled: both, check: { js: 'document.activeElement.id', is: 'p' } },
  { id: 'N cursor ends up in the username field', html: form(`${U}<button>Next</button>`), want: 'done:userStep', filled: { u: true }, check: { js: 'document.activeElement.id', is: 'u' } },

  { id: 'O PDF', path: '/doc.pdf', want: 'stop:blocked', noFields: true },
  { id: 'O sandboxed page', path: '/sandboxed', html: LOGIN, want: 'stop:blocked' },
  { id: 'O plain text', path: '/plain.txt', want: 'stop:blocked', noFields: true },
  { id: 'O blank page', url: 'about:blank', want: 'stop:blocked', noFields: true },
  { id: 'O browser page', url: 'chrome://version/', browser: 'chrome', want: 'stop:blocked', noFields: true },
];
export { form, LOGIN, P, script, U };
