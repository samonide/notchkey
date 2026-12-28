// Lightweight HTTP proxy in front of real throwaway Vaultwarden 1.38.0.
// Forwards everything untouched except when the QA runner explicitly enables:
//   - corruptOrgId: rewrites that org's key in /api/sync to an unknown key type ('9.bad-qa-key-type')
//   - delaySyncMs: delays /api/sync response so the QA runner can type into inputs during a live sync
//   - blockSync: returns an HTTP status code (e.g. 503) for /api/sync
import http from 'node:http';

const TARGET_HOST = process.env.TARGET_HOST || '127.0.0.1';
const TARGET_PORT = Number(process.env.TARGET_PORT || '8080');
const LISTEN_PORT = Number(process.env.LISTEN_PORT || '8090');
const CONTROL_PORT = Number(process.env.CONTROL_PORT || '8091');

const state = {
  corruptOrgId: null,
  delaySyncMs: 0,
  blockSync: null,
  syncCalls: 0,
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const proxyServer = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0];
  if (urlPath === '/paste-probe') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><input id="clip" autofocus>');
    return;
  }

  const isSync = urlPath === '/api/sync' && req.method === 'GET';
  if (isSync) {
    state.syncCalls += 1;
    if (state.delaySyncMs > 0) {
      await new Promise((r) => setTimeout(r, state.delaySyncMs));
    }
    if (state.blockSync) {
      res.writeHead(state.blockSync, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: `Injected QA error ${state.blockSync}` }));
      return;
    }
  }

  const body = await readBody(req);
  const headers = { ...req.headers, host: `${TARGET_HOST}:${TARGET_PORT}` };
  if (isSync && state.corruptOrgId) {
    delete headers['accept-encoding'];
  }

  const upstream = http.request(
    { host: TARGET_HOST, port: TARGET_PORT, path: req.url, method: req.method, headers },
    async (upRes) => {
      const chunks = [];
      upRes.on('data', (c) => chunks.push(c));
      upRes.on('end', () => {
        let payload = Buffer.concat(chunks);
        const resHeaders = { ...upRes.headers };

        if (isSync && state.corruptOrgId && (upRes.statusCode || 0) >= 200 && (upRes.statusCode || 0) < 300) {
          try {
            const json = JSON.parse(payload.toString('utf8'));
            const orgs = json?.profile?.organizations || [];
            for (const o of orgs) {
              if (o.id === state.corruptOrgId) {
                o.key = '9.bad-qa-key-type';
              }
            }
            payload = Buffer.from(JSON.stringify(json), 'utf8');
            resHeaders['content-length'] = String(payload.length);
            delete resHeaders['content-encoding'];
            delete resHeaders['transfer-encoding'];
          } catch {}
        }

        res.writeHead(upRes.statusCode || 502, resHeaders);
        res.end(payload);
      });
    },
  );
  upstream.on('error', (err) => {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: String(err) }));
  });
  if (body.length > 0) upstream.write(body);
  upstream.end();
});

const controlServer = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  if (req.url === '/state' && req.method === 'GET') {
    res.end(JSON.stringify(state));
    return;
  }
  if (req.url === '/mode' && req.method === 'POST') {
    const raw = await readBody(req);
    const next = JSON.parse(raw.toString('utf8') || '{}');
    if ('corruptOrgId' in next) state.corruptOrgId = next.corruptOrgId ?? null;
    if ('delaySyncMs' in next) state.delaySyncMs = Number(next.delaySyncMs) || 0;
    if ('blockSync' in next) state.blockSync = next.blockSync ?? null;
    res.end(JSON.stringify(state));
    return;
  }
  res.writeHead(404);
  res.end(JSON.stringify({ error: 'not found' }));
});

await new Promise((r) => proxyServer.listen(LISTEN_PORT, '127.0.0.1', r));
await new Promise((r) => controlServer.listen(CONTROL_PORT, '127.0.0.1', r));
console.log(`[qa-proxy] listening on 127.0.0.1:${LISTEN_PORT} -> ${TARGET_HOST}:${TARGET_PORT} (control :${CONTROL_PORT})`);
