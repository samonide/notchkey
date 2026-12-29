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
    self: () => ({ hasFocus: globalThis.document?.hasFocus() }),
    close: () => void setTimeout(() => window.close(), 50),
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
