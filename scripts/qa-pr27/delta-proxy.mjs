// Controllable TLS proxy in front of real throwaway Vaultwarden 1.38.0 for PR 27 delta QA.
// Forwards all traffic unchanged except /api/sync when a test mode is set via http://127.0.0.1:8447.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';

const { TLS_KEY, TLS_CERT, LISTEN_PORT = '8446', CONTROL_PORT = '8447' } = process.env;

let mode = 'normal';
let targetItemId = null;
let holdMs = 0;
let heldResolvers = [];

function decodeBody(buf, encoding) {
  if (!encoding) return buf;
  const enc = String(encoding).toLowerCase();
  if (enc.includes('gzip')) return zlib.gunzipSync(buf);
  if (enc.includes('deflate')) return zlib.inflateSync(buf);
  if (enc.includes('br')) return zlib.brotliDecompressSync(buf);
  return buf;
}

http
  .createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.url === '/mode' && req.method === 'POST') {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          mode = body.mode || 'normal';
          targetItemId = body.targetItemId || null;
          holdMs = Number(body.holdMs || 0);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, mode, targetItemId, holdMs }));
        } catch {
          res.writeHead(400);
          res.end('bad json');
        }
        return;
      }
      if (req.url === '/release' && req.method === 'POST') {
        const list = heldResolvers;
        heldResolvers = [];
        for (const fn of list) fn();
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, released: list.length }));
        return;
      }
      if (req.url === '/status') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ mode, targetItemId, holdMs, held: heldResolvers.length }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
  })
  .listen(Number(CONTROL_PORT), '127.0.0.1');

https
  .createServer({ key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) }, (req, res) => {
    const pathname = new URL(req.url || '/', 'https://localhost').pathname;
    const isSync = req.method === 'GET' && pathname === '/api/sync' && mode !== 'normal';
    const reqHeaders = { ...req.headers, 'x-forwarded-proto': 'https' };
    if (isSync) delete reqHeaders['accept-encoding'];

    const up = http.request(
      { hostname: '127.0.0.1', port: 8080, path: req.url, method: req.method, headers: reqHeaders },
      (r) => {
        if (!isSync || r.statusCode !== 200) {
          res.writeHead(r.statusCode || 502, r.headers);
          r.pipe(res);
          return;
        }
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', async () => {
          try {
            const raw = decodeBody(Buffer.concat(chunks), r.headers['content-encoding']);
            let data = JSON.parse(raw.toString('utf8'));
            if (mode === 'empty-obj') {
              data = {};
            } else if (mode === 'missing-ciphers') {
              delete data.ciphers;
            } else if (mode === 'empty-ciphers') {
              data.ciphers = [];
            } else if (mode === 'remove-item' && targetItemId) {
              data.ciphers = (data.ciphers || []).filter((c) => c && c.id !== targetItemId);
            } else if (mode === 'hide-password' && targetItemId) {
              data.ciphers = (data.ciphers || []).map((c) =>
                c && c.id === targetItemId ? { ...c, viewPassword: false } : c,
              );
            } else if (mode === 'add-reprompt' && targetItemId) {
              data.ciphers = (data.ciphers || []).map((c) =>
                c && c.id === targetItemId ? { ...c, reprompt: 1 } : c,
              );
            }

            if (holdMs > 0) {
              await new Promise((resolve) => {
                const timer = setTimeout(resolve, holdMs);
                heldResolvers.push(() => {
                  clearTimeout(timer);
                  resolve();
                });
              });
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
            res.end('delta proxy rewrite failed');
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
