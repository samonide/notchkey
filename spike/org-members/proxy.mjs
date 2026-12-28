// TLS front for one Vaultwarden. With STATIC_DIR it serves another official web vault build
// and passes everything that is not a file in that build to the same server.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

const { TLS_KEY, TLS_CERT, LISTEN_PORT, STATIC_DIR } = process.env;
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.woff': 'font/woff', '.ico': 'image/x-icon' };
const root = STATIC_DIR ? path.resolve(STATIC_DIR) : null;

https.createServer({ key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) }, (req, res) => {
  if (root && req.method === 'GET') {
    const p = decodeURIComponent(new URL(req.url, 'https://localhost').pathname);
    const file = path.join(root, p === '/' ? 'index.html' : p);
    if (file.startsWith(root + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()) {
      res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' });
      fs.createReadStream(file).pipe(res);
      return;
    }
  }
  const up = http.request({ hostname: '127.0.0.1', port: 8080, path: req.url, method: req.method, headers: { ...req.headers, 'x-forwarded-proto': 'https' } }, (r) => {
    res.writeHead(r.statusCode || 502, r.headers);
    r.pipe(res);
  });
  up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
  req.pipe(up);
}).listen(Number(LISTEN_PORT), '127.0.0.1');
