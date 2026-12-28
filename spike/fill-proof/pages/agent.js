// Test page side: logs focus and form events, and answers questions from the test server
const name = new URLSearchParams(location.search).get('name');
window.log = [];
for (const t of ['focus', 'blur']) window.addEventListener(t, (e) => log.push(`${t}:${e.target === window ? 'window' : e.target.id || e.target.nodeName}`), true);
document.addEventListener('submit', (e) => { e.preventDefault(); log.push('submit:' + (e.target.id || '?')); }, true);
window.state = () => ({ active: document.activeElement?.id || document.activeElement?.tagName, hasFocus: document.hasFocus(), log: log.slice() });
// Let go of the connection when the page is left, so the browser may keep it for the back button
let stop = new AbortController();
let shown = Promise.resolve(), show;
window.leave = () => { if (!stop.signal.aborted) { shown = new Promise((r) => { show = r; }); stop.abort(); } };
addEventListener('pagehide', leave);
addEventListener('pageshow', () => { if (stop.signal.aborted) { stop = new AbortController(); show(); } });
(async () => {
  for (;;) {
    try {
      await shown;
      const cmd = await (await fetch(`/next?who=page:${name}`, { signal: stop.signal })).json();
      if (!cmd.id) continue;
      let out;
      try { out = { ok: await (0, eval)(cmd.args.js) }; } catch (e) { out = { error: { message: String(e) } }; }
      await fetch(`/res?id=${cmd.id}`, { method: 'POST', body: JSON.stringify(out ?? null) });
    } catch { await new Promise((r) => setTimeout(r, 200)); }
  }
})();
