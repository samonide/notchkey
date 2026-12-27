// HTTP proxy in front of throwaway Vaultwarden 1.38.0 for independent Step 2d1 QA.
// Supports offline mode, /api/sync delay, and /api/sync JSON transforms (e.g., injecting viewPassword: false).
import http from 'node:http';

export class QaProxy {
  constructor(targetBase) {
    this.targetBase = targetBase.replace(/\/+$/, '');
    this.server = null;
    this.port = 0;
    this.url = '';
    this.offline = false;
    this.syncDelayMs = 0;
    this.syncGate = null; // Promise to await before returning /api/sync
    this.syncSeen = 0;
    this.syncTransform = null; // (json) => json
    this.onSyncStart = null;
  }

  reset() {
    this.offline = false;
    this.syncDelayMs = 0;
    this.syncGate = null;
    this.syncTransform = null;
    this.onSyncStart = null;
  }

  async start() {
    this.server = http.createServer((req, res) => {
      void this._handle(req, res);
    });
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => {
        const addr = this.server.address();
        this.port = addr.port;
        this.url = `http://127.0.0.1:${this.port}`;
        resolve();
      });
    });
    return this.url;
  }

  async stop() {
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(resolve));
    this.server = null;
  }

  async _handle(req, res) {
    if (this.offline) {
      req.socket?.destroy();
      return;
    }
    const reqUrl = new URL(req.url || '/', this.targetBase);
    const isSync = req.method === 'GET' && reqUrl.pathname.endsWith('/api/sync');
    if (isSync) {
      this.syncSeen++;
      if (this.onSyncStart) {
        try {
          this.onSyncStart(reqUrl.pathname);
        } catch {}
      }
      if (this.syncDelayMs > 0) {
        await new Promise((r) => setTimeout(r, this.syncDelayMs));
      }
      if (this.syncGate) {
        await this.syncGate;
      }
    }

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const headers = { ...req.headers, host: reqUrl.host };
    delete headers['content-length'];
    if (body.length > 0) headers['content-length'] = String(body.length);

    try {
      const upstream = await fetch(reqUrl, {
        method: req.method,
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : body,
        redirect: 'manual',
      });
      const outHeaders = {};
      upstream.headers.forEach((v, k) => {
        const lk = k.toLowerCase();
        if (lk !== 'content-encoding' && lk !== 'transfer-encoding') {
          outHeaders[k] = v;
        }
      });
      let data = Buffer.from(await upstream.arrayBuffer());
      if (isSync && upstream.ok && this.syncTransform) {
        try {
          const parsed = JSON.parse(data.toString('utf8'));
          const next = await this.syncTransform(parsed);
          if (next !== undefined) {
            data = Buffer.from(JSON.stringify(next), 'utf8');
          }
        } catch {}
      }
      outHeaders['content-length'] = String(data.length);
      res.writeHead(upstream.status, outHeaders);
      res.end(data);
    } catch {
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_gateway' }));
      }
    }
  }
}

export function startProbePageServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><head><title>Probe Page</title></head><body><h1>Probe</h1></body></html>');
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/probe`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}
