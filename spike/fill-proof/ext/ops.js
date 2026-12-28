// Runs in the popup and in the background. Takes orders from the local test server over plain fetch,
// so no debugger is ever attached to the popup or the page (that would change how they behave).
const api = globalThis.browser?.runtime ? globalThis.browser : globalThis.chrome;
const SERVER = '__SERVER__';

// ---- functions that get injected; each must stand alone ----
const injected = {
  probe: function () {
    const a = document.activeElement;
    return { href: location.href, active: a ? a.id || a.tagName : null, hasFocus: document.hasFocus(), origin: self.origin, contentType: document.contentType };
  },
  // Sets username and password of the form around `form`, optionally with events and focus
  fill: function ({ form = '', events = true, focus = true, token = null }) {
    if (token !== null && globalThis.__mark !== token) return { filled: false, why: 'mark missing', href: location.href };
    for (const [id, value] of [['u', 'made-up-user'], ['p', 'made-up-pass']]) {
      const el = document.getElementById(form + id);
      if (!el) return { filled: false, why: 'no field', href: location.href };
      if (id === 'p' && focus) el.focus();
      el.value = value;
      if (events) {
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
    return { filled: true, href: location.href, active: document.activeElement?.id };
  },
  mark: function (token) {
    globalThis.__mark = token;
    return { marked: true, href: location.href };
  },
};

const plain = (e) => ({ name: e?.name, message: String(e?.message ?? e) });

const ops = {
  async tab() {
    const [t] = await api.tabs.query({ active: true, lastFocusedWindow: true });
    return { id: t.id, url: t.url ?? null };
  },
  async permissions() {
    return api.permissions.getAll();
  },
  async inject({ tabId, documentIds, func, arg, world }) {
    const target = { tabId, ...(documentIds && { documentIds }) };
    const r = await api.scripting.executeScript({
      target,
      func: injected[func],
      args: arg === undefined ? [] : [arg],
      ...(world && { world }),
    });
    return r.map((x) => !x ? { result: { emptyAnswer: String(x) } } : ({
      result: x.result ?? null,
      documentId: x.documentId ?? null,
      frameId: x.frameId,
      ...(x.error && { error: plain(x.error) }),
    }));
  },
  async open({ url }) {
    const t = await api.tabs.create({ url });
    return { id: t.id };
  },
  async back({ tabId }) {
    await api.tabs.goBack(tabId);
    return true;
  },
  async closeTabs({ ids }) {
    await api.tabs.remove(ids);
    return true;
  },
  self: async () => ({ hasFocus: globalThis.document?.hasFocus(), active: globalThis.document?.activeElement?.id }),
  async close() {
    setTimeout(() => window.close(), 100);
    return true;
  },
};

async function agent(who) {
  for (;;) {
    let cmd;
    try {
      cmd = await (await fetch(`${SERVER}/next?who=${who}`)).json();
    } catch {
      await new Promise((r) => setTimeout(r, 200));
      continue;
    }
    if (!cmd.id) continue;
    let out;
    try {
      out = { ok: await ops[cmd.op](cmd.args ?? {}) };
    } catch (e) {
      out = { error: plain(e) };
    }
    await fetch(`${SERVER}/res?id=${cmd.id}`, { method: 'POST', body: JSON.stringify(out) }).catch(() => {});
  }
}
