// Only in the test copy of the extension: added to popup.html and background.js.
// Takes orders from the local test server, so no debugger is attached to the popup or the page.
{
  const api = globalThis.browser ?? globalThis.chrome;
  const SERVER = '__SERVER__';
  const who = !location.pathname.endsWith('/popup.html') ? 'bg' : location.hash ? 'tab' : 'popup';
  const plain = (e) => String(e?.message ?? e);

  let hold = null;
  if (who === 'bg') {
    const pause = async (at) => {
      if (hold?.at !== at) return;
      const h = hold;
      hold = null;
      h.reached();
      await h.released;
    };
    const get = api.tabs.get.bind(api.tabs);
    api.tabs.get = async (id) => (await pause('tab'), get(id));
    const run = api.scripting.executeScript.bind(api.scripting);
    api.scripting.executeScript = async (injection) => {
      await pause(injection.args?.[0]?.mode);
      return run(injection);
    };
    globalThis.__run = run;
  }
  const inject = globalThis.__run ?? api.scripting.executeScript.bind(api.scripting);
  let holding = null;

  let port = null;
  const heard = [];
  const waiting = new Map();
  let nextId = 1;

  // What the popup's own connection hears, and how often a held key repeats
  const popupHeard = [];
  let repeats = 0;
  let siteHold = null;
  let heldTabEvents = null;
  // Focus trace for diagnosing intermittent missing #q cursor in Firefox 140 ESR
  const t0 = performance.now();
  const trace = [];
  let traceTimer = null;
  let qSeen = false;
  let qElRef = null;
  const dt = () => Math.round((performance.now() - t0) * 10) / 10;
  const desc = (el) => {
    if (!el) return null;
    if (el === document.body) return 'BODY';
    if (el === document.documentElement) return 'HTML';
    const id = el.id ? `#${el.id}` : '';
    const act = el.dataset?.act ? `[data-act=${el.dataset.act}]` : '';
    return `${el.tagName}${id}${act}${el.disabled ? ':disabled' : ''}${el.isConnected ? '' : ':detached'}`;
  };
  const log = (ev, extra = {}) => {
    if (trace.length < 400) {
      trace.push({ t: dt(), ev, hasFocus: document.hasFocus(), active: desc(document.activeElement), ...extra });
    }
  };
  if (who === 'popup') {
    log('agent-start', { wall: Date.now(), vis: document.visibilityState, w: innerWidth, h: innerHeight });
    const origFocus = HTMLElement.prototype.focus;
    HTMLElement.prototype.focus = function (opts) {
      const before = desc(document.activeElement);
      const hasBefore = document.hasFocus();
      const target = desc(this);
      const stack = (new Error().stack || '').split('\n')[2]?.trim() ?? '';
      const out = origFocus.call(this, opts);
      const after = desc(document.activeElement);
      log('focus-call', {
        target,
        worked: document.activeElement === this,
        before,
        after,
        hasBefore,
        stack: stack.slice(0, 120),
      });
      return out;
    };
    const obs = new MutationObserver(() => {
      const q = document.getElementById('q');
      if (q && (!qSeen || q !== qElRef)) {
        log(qSeen ? 'q-replaced' : 'q-drawn', { disabled: q.disabled });
        qSeen = true;
        qElRef = q;
      } else if (!q && qSeen) {
        log('q-removed');
        qElRef = null;
      }
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
    for (const name of ['focus', 'blur', 'pageshow', 'visibilitychange', 'resize']) {
      window.addEventListener(name, () => log(`win:${name}`, name === 'resize' ? { w: innerWidth, h: innerHeight } : {}), true);
    }
    for (const name of ['focusin', 'focusout']) {
      document.addEventListener(name, (e) => log(`doc:${name}`, { target: desc(e.target), related: desc(e.relatedTarget) }), true);
    }
    let polls = 0;
    traceTimer = setInterval(() => {
      polls++;
      log('poll', {
        q: Boolean(document.getElementById('q')),
        chosen: document.querySelector('#site-accts .fill')?.dataset.itemId ?? null,
      });
      if (polls >= 260) {
        clearInterval(traceTimer);
        traceTimer = null;
      }
    }, 50);
    const realConnect = api.runtime.connect.bind(api.runtime);
    api.runtime.connect = (...a) => {
      const p = realConnect(...a);
      p.onMessage.addListener((m) => void popupHeard.push(JSON.stringify(m)));
      return p;
    };
    addEventListener('keydown', (e) => (repeats += Number(e.repeat)), true);
    for (const event of [api.tabs.onActivated, api.tabs.onUpdated]) {
      const add = event.addListener.bind(event);
      event.addListener = (cb) => add((...a) => (heldTabEvents ? void heldTabEvents.push(() => cb(...a)) : cb(...a)));
    }
    const realSend = api.runtime.sendMessage.bind(api.runtime);
    api.runtime.sendMessage = async (...a) => {
      const type = a[0]?.type;
      if (type === 'getState' || (type === 'queryCore' && a[0].pageOnly)) {
        log('msg-send', { type, pageOnly: Boolean(a[0]?.pageOnly) });
      }
      if (a[0]?.type === 'queryCore' && a[0].pageOnly && siteHold) {
        siteHold.asked = true;
        await siteHold.released;
      }
      const res = await realSend(...a);
      if (type === 'getState') {
        log('msg-recv', { type, ok: res?.ok, screen: res?.state?.screen, items: res?.state?.items?.length });
      } else if (type === 'queryCore' && a[0].pageOnly) {
        log('msg-recv', { type, pageOnly: true, ok: res?.ok, matches: res?.matches?.length ?? res?.results?.length ?? null });
      }
      return res;
    };
  }
  const realClose = globalThis.window?.close.bind(window);
  const corner = () =>
    'mozInnerScreenX' in window ? [mozInnerScreenX, mozInnerScreenY] : [screenX, screenY + outerHeight - innerHeight];

  const ops = {
    call: ({ path, args = [] }) => {
      const [ns, name] = path.split('.');
      return api[ns][name](...args);
    },
    ready: async ({ tabId }) =>
      (await inject({ target: { tabId }, func: () => [document.documentURI, document.readyState] }))[0]?.result ?? null,
    // In the page's own world, like the page's own code
    page: async ({ tabId, js }) =>
      (await inject({ target: { tabId }, world: 'MAIN', func: (code) => (0, eval)(code), args: [js] }))[0]?.result ?? null,
    // Every field in every frame and shadow tree
    fields: async ({ tabId, allFrames }) => {
      const results = await inject({
        target: { tabId, allFrames },
        func: () => {
          const out = [];
          const walk = (root) => {
            for (const el of root.querySelectorAll('*')) {
              if (el.matches('input,textarea')) out.push([el.id, el.value]);
              const inner = globalThis.chrome?.dom?.openOrClosedShadowRoot
                ? el instanceof HTMLElement && chrome.dom.openOrClosedShadowRoot(el)
                : el.openOrClosedShadowRoot;
              if (inner) walk(inner);
            }
          };
          walk(document);
          return out;
        },
      });
      return results.flatMap((r) => r?.result ?? []);
    },
    connect: () => {
      port?.disconnect();
      port = api.runtime.connect({ name: 'fill' });
      port.onMessage.addListener((m) => {
        heard.push(m);
        waiting.get(m.id)?.(m.result);
      });
      port.onDisconnect.addListener(() => {
        for (const done of waiting.values()) done({ kind: 'dropped' });
      });
    },
    disconnect: () => {
      port?.disconnect();
      port = null;
    },
    send: ({ req }) =>
      new Promise((resolve) => {
        const id = nextId++;
        waiting.set(id, resolve);
        port.postMessage({ id, ...req });
      }),
    heard: () => heard.splice(0),
    hold: ({ at }) => {
      let reached;
      let release;
      holding = { reached: new Promise((r) => (reached = r)), release: () => release() };
      hold = { at, reached, released: new Promise((r) => (release = r)) };
    },
    reached: () => holding.reached.then(() => true),
    release: () => holding.release(),
    unhold: () => {
      hold = null;
    },
    // The popup's question which logins belong to this site stays without an answer
    holdSite: () => {
      siteHold = { asked: false };
      siteHold.released = new Promise((r) => (siteHold.release = r));
    },
    siteHeld: () => Boolean(siteHold?.asked),
    releaseSite: () => {
      siteHold?.release();
      siteHold = null;
    },
    // The popup hears about another tab or page only later
    holdTabEvents: () => void (heldTabEvents = []),
    tabEventsHeld: () => heldTabEvents.length,
    releaseTabEvents: () => {
      const late = heldTabEvents;
      heldTabEvents = null;
      for (const one of late) one();
    },
    // Whether the popup drops the repeats of a held Enter there
    heldEnterDropped: ({ sel }) => {
      const el = document.querySelector(sel);
      el.focus();
      return !el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', repeat: true, bubbles: true, cancelable: true }));
    },
    // For real clicks and pictures: the popup's place on the screen, and what it shows
    spot: ({ sel }) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      el.scrollIntoView({ block: 'nearest' });
      const r = el.getBoundingClientRect();
      return corner().map((c, i) => Math.round(c + (i ? r.y + r.height / 2 : r.x + r.width / 2)));
    },
    see: ({ secret }) => ({
      text: document.getElementById('app').innerText.replace(/\s+/g, ' '),
      fill: document.querySelector('[data-act=fill]')?.getAttribute('aria-label') ?? document.querySelector('[data-act=fill]')?.textContent ?? null,
      chosen: document.querySelector('#site-accts .fill')?.dataset.itemId ?? null,
      message: document.getElementById('fill-msg')?.innerText.replace(/\s+/g, ' ') ?? null,
      foot: document.querySelector('.foot .msg')?.textContent ?? '',
      focus: document.activeElement?.id || document.activeElement?.dataset.act || document.activeElement?.tagName,
      hasFocus: document.hasFocus(),
      prompt: Boolean(document.getElementById('hrf')),
      promptEmpty: !document.getElementById('hrmp')?.value,
      wide: document.documentElement.scrollWidth > innerWidth,
      heard: popupHeard.length,
      leak: document.documentElement.outerHTML.includes(secret) || popupHeard.some((m) => m.includes(secret)),
      repeats,
    }),
    theme: async ({ theme }) => {
      document.documentElement.dataset.theme = theme;
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return [...corner(), innerWidth, innerHeight].map(Math.round);
    },
    stayOpen: () => void (window.close = () => {}), // `close` below still works
    probe: () => {
      const q = document.getElementById('q');
      return {
        hasFocus: document.hasFocus(),
        active: desc(document.activeElement),
        qVal: q?.value ?? null,
        qMatchesFocus: q?.matches(':focus') ?? false,
        qMatchesVis: q?.matches(':focus-visible') ?? false,
        docVis: document.visibilityState,
        t: dt(),
      };
    },
    winFocus: async () => {
      window.focus();
      await new Promise((r) => setTimeout(r, 250));
      return { hasFocus: document.hasFocus(), active: desc(document.activeElement), qMatchesFocus: document.getElementById('q')?.matches(':focus') ?? false };
    },
    refocusQ: async () => {
      const q = document.getElementById('q');
      q?.blur();
      q?.focus({ preventScroll: true });
      await new Promise((r) => setTimeout(r, 250));
      return { hasFocus: document.hasFocus(), active: desc(document.activeElement), qMatchesFocus: q?.matches(':focus') ?? false };
    },
    trace: () => ({ tNow: dt(), t0, qSeen, count: trace.length, events: trace }),
    self: () => ({ hasFocus: globalThis.document?.hasFocus() }),
    close: () => void setTimeout(realClose, 50),
  };

  const answer = async (cmd) => {
    let out;
    try {
      out = { ok: (await ops[cmd.op](cmd.args ?? {})) ?? null };
    } catch (e) {
      out = { error: plain(e) };
    }
    await fetch(`${SERVER}/res?id=${cmd.id}`, { method: 'POST', body: JSON.stringify(out) }).catch(() => {});
  };
  void (async () => {
    for (;;) {
      try {
        const cmd = await (await fetch(`${SERVER}/next?who=${who}`)).json();
        if (cmd.id) void answer(cmd);
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
  })();
}
