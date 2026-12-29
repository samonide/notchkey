// Lightweight HTTP proxy in front of real throwaway Vaultwarden 1.38.0.
// Supports:
//  - corruptOrgId: rewrites matching org's key in /api/sync to an unsupported type ('9.bad-qa-key-type')
//  - blankOrgName: clears matching org's name in /api/sync (to test nameless closed org fallback)
//  - addOrphanCipher: appends a fake non-deleted shared cipher with no matching org (triggers __shared_closed__)
import http from 'node:http';

const TARGET_HOST = process.env.TARGET_HOST || '127.0.0.1';
const TARGET_PORT = Number(process.env.TARGET_PORT || '8080');
const LISTEN_PORT = Number(process.env.LISTEN_PORT || '8090');
const CONTROL_PORT = Number(process.env.CONTROL_PORT || '8091');

const state = {
  corruptOrgId: null,
  blankOrgName: false,
  addOrphanCipher: false,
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
  const isSync = urlPath === '/api/sync' && req.method === 'GET';
  if (isSync) state.syncCalls += 1;

  const body = await readBody(req);
  const headers = { ...req.headers, host: `${TARGET_HOST}:${TARGET_PORT}` };
  const mutateSync = isSync && (state.corruptOrgId || state.blankOrgName || state.addOrphanCipher);
  if (mutateSync) delete headers['accept-encoding'];

  const upstream = http.request(
    { host: TARGET_HOST, port: TARGET_PORT, path: req.url, method: req.method, headers },
    (upRes) => {
      const chunks = [];
      upRes.on('data', (c) => chunks.push(c));
      upRes.on('end', () => {
        let payload = Buffer.concat(chunks);
        const resHeaders = { ...upRes.headers };

        if (mutateSync && (upRes.statusCode || 0) >= 200 && (upRes.statusCode || 0) < 300) {
          try {
            const json = JSON.parse(payload.toString('utf8'));
            const orgs = json?.profile?.organizations || [];
            for (const o of orgs) {
              if (state.corruptOrgId && o.id === state.corruptOrgId) {
                o.key = '9.bad-qa-key-type';
                if (state.blankOrgName) o.name = '';
              }
            }
            if (state.addOrphanCipher && Array.isArray(json?.ciphers)) {
              json.ciphers.push({
                id: 'qa-orphan-shared-cipher-1',
                organizationId: '00000000-0000-0000-0000-000000000099',
                type: 1,
                name: '2.fake|fake',
                favorite: false,
                deletedDate: null,
                login: { username: null, password: null, totp: null, uris: [] },
              });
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
    if ('blankOrgName' in next) state.blankOrgName = Boolean(next.blankOrgName);
    if ('addOrphanCipher' in next) state.addOrphanCipher = Boolean(next.addOrphanCipher);
    res.end(JSON.stringify(state));
    return;
  }
  res.writeHead(404);
  res.end(JSON.stringify({ error: 'not found' }));
});

await new Promise((r) => proxyServer.listen(LISTEN_PORT, '127.0.0.1', r));
await new Promise((r) => controlServer.listen(CONTROL_PORT, '127.0.0.1', r));
console.log(`[qa-pr34-proxy] listening on 127.0.0.1:${LISTEN_PORT} -> ${TARGET_HOST}:${TARGET_PORT} (control :${CONTROL_PORT})`);
