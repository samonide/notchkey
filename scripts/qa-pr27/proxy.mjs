// TLS front for throwaway Vaultwarden 1.38.0.
// - With STATIC_DIR: serves old official web vault 2026.10.1 and forwards API to Vaultwarden.
// - With INJECT_BROKEN_ORG=1: passes through the real /api/sync response and appends a second
//   organisation with a corrupted key (plus a cipher assigned to it) to test Check 5 against
//   real Vaultwarden data.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import zlib from 'node:zlib';

const { TLS_KEY, TLS_CERT, LISTEN_PORT, STATIC_DIR, INJECT_BROKEN_ORG } = process.env;
const TYPES = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ico': 'image/x-icon',
};
const root = STATIC_DIR ? path.resolve(STATIC_DIR) : null;
const injectBroken = INJECT_BROKEN_ORG === '1';

function decodeBody(buf, encoding) {
  if (!encoding) return buf;
  const enc = String(encoding).toLowerCase();
  if (enc.includes('gzip')) return zlib.gunzipSync(buf);
  if (enc.includes('deflate')) return zlib.inflateSync(buf);
  if (enc.includes('br')) return zlib.brotliDecompressSync(buf);
  return buf;
}

https
  .createServer({ key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) }, (req, res) => {
    const pathname = new URL(req.url || '/', 'https://localhost').pathname;
    if (root && req.method === 'GET') {
      const p = decodeURIComponent(pathname);
      const file = path.join(root, p === '/' ? 'index.html' : p);
      if (file.startsWith(root + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()) {
        res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' });
        fs.createReadStream(file).pipe(res);
        return;
      }
    }

    const wantModifySync = injectBroken && req.method === 'GET' && pathname === '/api/sync';
    const reqHeaders = { ...req.headers, 'x-forwarded-proto': 'https' };
    if (wantModifySync) delete reqHeaders['accept-encoding'];

    const up = http.request(
      { hostname: '127.0.0.1', port: 8080, path: req.url, method: req.method, headers: reqHeaders },
      (r) => {
        if (!wantModifySync || r.statusCode !== 200) {
          res.writeHead(r.statusCode || 502, r.headers);
          r.pipe(res);
          return;
        }
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => {
          try {
            const raw = decodeBody(Buffer.concat(chunks), r.headers['content-encoding']);
            const data = JSON.parse(raw.toString('utf8'));
            const orgs = Array.isArray(data?.profile?.organizations) ? data.profile.organizations : [];
            const brokenId = '99999999-9999-4999-8999-999999999999';
            if (!orgs.some((o) => o && o.id === brokenId)) {
              orgs.push({
                id: brokenId,
                name: 'Broken Key Org',
                status: 2,
                enabled: true,
                key: '4.not-a-valid-rsa-wrapped-key!!!',
                object: 'profileOrganization',
              });
              data.profile.organizations = orgs;
            }
            const ciphers = Array.isArray(data.ciphers) ? data.ciphers : [];
            const brokenCipherId = '88888888-8888-4888-8888-888888888888';
            if (!ciphers.some((c) => c && c.id === brokenCipherId)) {
              ciphers.push({
                id: brokenCipherId,
                type: 1,
                organizationId: brokenId,
                reprompt: 0,
                viewPassword: true,
                key: '2.AAAA|AAAA|AAAA',
                name: '2.AAAA|AAAA|AAAA',
                login: {
                  username: '2.AAAA|AAAA|AAAA',
                  password: '2.AAAA|AAAA|AAAA',
                  uris: [],
                },
              });
              data.ciphers = ciphers;
            }
            const out = Buffer.from(JSON.stringify(data), 'utf8');
            const outHeaders = { ...r.headers };
            delete outHeaders['content-encoding'];
            delete outHeaders['transfer-encoding'];
            outHeaders['content-length'] = String(out.length);
            outHeaders['content-type'] = 'application/json; charset=utf-8';
            res.writeHead(200, outHeaders);
            res.end(out);
          } catch {
            res.writeHead(502);
            res.end('proxy sync rewrite failed');
          }
        });
      },
    );
    up.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  })
  .listen(Number(LISTEN_PORT), '127.0.0.1');
