import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';

const key = fs.readFileSync(process.env.TLS_KEY);
const cert = fs.readFileSync(process.env.TLS_CERT);
const LISTEN_PORT = Number(process.env.LISTEN_PORT || 8443);
const TARGET_HOST = process.env.TARGET_HOST || '127.0.0.1';
const TARGET_PORT = Number(process.env.TARGET_PORT || 8080);

const server = https.createServer({ key, cert }, (req, res) => {
  const headers = { ...req.headers };
  headers['x-forwarded-proto'] = 'https';
  headers['x-forwarded-for'] = req.socket.remoteAddress || '127.0.0.1';
  const proxyReq = http.request(
    {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: req.url,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res, { end: true });
    },
  );
  proxyReq.on('error', (err) => {
    if (!res.headersSent) res.writeHead(502);
    res.end('proxy error: ' + err.message);
  });
  req.pipe(proxyReq, { end: true });
});

server.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`HTTPS proxy listening on https://localhost:${LISTEN_PORT} -> http://${TARGET_HOST}:${TARGET_PORT}`);
});
