import http from 'node:http';

export class FaultProxy {
  constructor({ listenPort, targetBase }) {
    this.listenPort = listenPort;
    this.targetBase = targetBase.replace(/\/+$/, '');
    this.url = `http://127.0.0.1:${listenPort}`;
    this.server = null;
    this.config = { offline: false };
  }

  reset() {
    this.config = { offline: false };
  }

  setConfig(partial) {
    this.config = { ...this.config, ...partial };
  }

  async handle(req, res) {
    if (this.config.offline) {
      req.socket?.destroy();
      return;
    }
    const targetUrl = new URL(req.url || '/', this.targetBase);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const headers = { ...req.headers, host: targetUrl.host };
    delete headers['content-length'];
    if (body.length > 0) headers['content-length'] = String(body.length);

    try {
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : body,
        redirect: 'manual',
      });
      const outHeaders = {};
      upstream.headers.forEach((v, k) => {
        if (k.toLowerCase() !== 'content-encoding' && k.toLowerCase() !== 'transfer-encoding') {
          outHeaders[k] = v;
        }
      });
      const data = Buffer.from(await upstream.arrayBuffer());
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

  async start() {
    this.server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.listenPort, '127.0.0.1', resolve);
    });
  }

  async stop() {
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(resolve));
    this.server = null;
  }
}
