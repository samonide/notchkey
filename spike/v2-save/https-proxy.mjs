import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';

const key = fs.readFileSync(process.env.TLS_KEY);
const cert = fs.readFileSync(process.env.TLS_CERT);
const LISTEN_PORT = Number(process.env.LISTEN_PORT || 8443);
const TARGET_HOST = process.env.TARGET_HOST || '127.0.0.1';
const TARGET_PORT = Number(process.env.TARGET_PORT || 8080);
const CAPTURE_FILE = process.env.CAPTURE_FILE || '';

function shouldCapture(reqPath) {
  return (
    reqPath.startsWith('/api/ciphers') ||
    reqPath.startsWith('/api/sync') ||
    reqPath.startsWith('/api/config') ||
    reqPath.startsWith('/identity/accounts/register')
  );
}

function decodeBody(buf, contentEncoding) {
  try {
    if (contentEncoding === 'gzip') return zlib.gunzipSync(buf).toString('utf8');
    if (contentEncoding === 'br') return zlib.brotliDecompressSync(buf).toString('utf8');
    if (contentEncoding === 'deflate') return zlib.inflateSync(buf).toString('utf8');
  } catch {
    return null;
  }
  return buf.toString('utf8');
}

let seq = 0;

const server = https.createServer({ key, cert }, (req, res) => {
  const reqPath = req.url || '/';
  const capture = Boolean(CAPTURE_FILE) && shouldCapture(reqPath);
  const reqChunks = [];
  if (capture) {
    req.on('data', (c) => reqChunks.push(c));
  }

  const headers = { ...req.headers };
  headers['x-forwarded-proto'] = 'https';
  headers['x-forwarded-for'] = req.socket.remoteAddress || '127.0.0.1';
  if (capture) {
    delete headers['accept-encoding'];
  }

  const id = ++seq;
  const startedAt = new Date().toISOString();

  const proxyReq = http.request(
    {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: reqPath,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      const resChunks = [];
      if (capture) {
        proxyRes.on('data', (c) => resChunks.push(c));
        proxyRes.on('end', () => {
          const reqBodyText = decodeBody(Buffer.concat(reqChunks), req.headers['content-encoding']);
          const resBodyText = decodeBody(Buffer.concat(resChunks), proxyRes.headers['content-encoding']);
          const safeClientVer = req.headers['bitwarden-client-version'] || null;
          const safeDeviceType = req.headers['device-type'] || null;
          const safeClientName = req.headers['bitwarden-client-name'] || null;
          const entry = {
            id,
            ts: startedAt,
            method: req.method,
            path: reqPath,
            status: proxyRes.statusCode || 0,
            clientName: safeClientName,
            clientVersion: safeClientVer,
            deviceType: safeDeviceType,
            reqBody: reqBodyText ? safeParseJson(reqBodyText) : null,
            resBody: resBodyText ? safeParseJson(resBodyText) : null,
          };
          fs.appendFileSync(CAPTURE_FILE, JSON.stringify(entry) + '\n');
        });
      }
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

function safeParseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text.slice(0, 2000);
  }
}

server.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`HTTPS proxy listening on https://localhost:${LISTEN_PORT} -> http://${TARGET_HOST}:${TARGET_PORT}`);
});
