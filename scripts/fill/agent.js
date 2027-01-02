// Only in the test copy of the extension: added to popup.html and background.js.
// Takes orders from the local test server, so no debugger is attached to the popup or the page.
(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const SERVER = '__SERVER__';
  if (location.pathname.endsWith('/popup.html') && new URLSearchParams(location.search).get('onboarding') === '1') return;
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
  if (who === 'popup') {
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
      if (a[0]?.type === 'queryCore' && a[0].pageOnly && siteHold) {
        siteHold.asked = true;
        await siteHold.released;
      }
      return realSend(...a);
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
    // Wait for loading -> complete on tabs.onUpdated so reload works even after Firefox drops activeTab.
    reload: ({ tabId }) =>
      new Promise((resolve, reject) => {
        let loading = false;
        const done = (fn, value) => {
          clearTimeout(timer);
          api.tabs.onUpdated.removeListener(onUpdated);
          fn(value);
        };
        const timer = setTimeout(() => done(reject, new Error('timed out: reload')), 10000);
        const onUpdated = (id, info) => {
          if (id !== tabId) return;
          if (info.status === 'loading') loading = true;
          else if (loading && info.status === 'complete') done(resolve, true);
        };
        api.tabs.onUpdated.addListener(onUpdated);
        try {
          Promise.resolve(api.tabs.reload(tabId)).catch((e) => done(reject, e));
        } catch (e) {
          done(reject, e);
        }
      }),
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
      footCut: [...document.querySelectorAll('.foot .msg .trunc')].some((el) => el.scrollWidth > el.clientWidth),
      locks: document.querySelectorAll('.foot .ib[data-act=lock]').length,
      focus: document.activeElement?.id || document.activeElement?.dataset.act || document.activeElement?.tagName,
      hasFocus: document.hasFocus(),
      prompt: Boolean(document.getElementById('hrf')),
      promptEmpty: !document.getElementById('hrmp')?.value,
      wide: document.documentElement.scrollWidth > innerWidth,
      heard: popupHeard.length,
      leak: document.documentElement.outerHTML.includes(secret) || popupHeard.some((m) => m.includes(secret)),
      repeats,
    }),
    // Each "Not secure" tag against the space between the username and the end of its row
    tags: () =>
      [...document.querySelectorAll('#site-accts .acct .http-tag')].map((tag) => {
        const row = tag.closest('.acct');
        const [t, r, name] = [tag, row, row.querySelector('.trunc')].map((el) => el.getBoundingClientRect());
        return { id: row.dataset.itemId, inside: t.width > 0 && t.right <= r.right && t.left >= name.right, tag: [t.left, t.right], name: name.right, row: r.right };
      }),
    theme: async ({ theme }) => {
      document.documentElement.dataset.theme = theme;
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return [...corner(), innerWidth, innerHeight].map(Math.round);
    },
    stayOpen: () => void (window.close = () => {}), // `close` below still works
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
})();
