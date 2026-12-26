import http from 'node:http';

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

export class FaultProxy {
  constructor({ listenPort, targetBase, knownMasterPasswords = [], onRefreshToken = null }) {
    this.listenPort = listenPort;
    this.targetBase = String(targetBase).replace(/\/+$/, '');
    this.knownMasterPasswords = knownMasterPasswords.filter(Boolean);
    this.onRefreshToken = onRefreshToken;
    this.config = this.defaultConfig();
    this.requests = [];
    this.bodyLeakPaths = new Set();
    this.server = null;
  }

  defaultConfig() {
    return {
      offline: false,
      htmlOnPrefix: null,
      delaySyncMs: 0,
      delayTokenMs: 0,
      failSync401: false,
      failToken401: false,
      twoFactorProviderForEmail: null,
      twoFactorProviders: ['1'],
    };
  }

  reset() {
    this.config = this.defaultConfig();
  }

  setConfig(partial) {
    this.config = { ...this.config, ...partial };
  }

  mark() {
    return this.requests.length;
  }

  requestsSince(mark) {
    return this.requests.slice(mark).map((r) => ({ ...r }));
  }

  scanForMasterPassword(bodyText, path) {
    for (const pw of this.knownMasterPasswords) {
      if (bodyText.includes(pw)) {
        this.bodyLeakPaths.add(path);
        return true;
      }
    }
    return false;
  }

  async handle(req, res) {
    const path = (req.url || '/').split('?')[0];
    const method = req.method || 'GET';
    const body = await readBody(req);
    const bodyText = body.toString('utf8');
    const masterLeak = this.scanForMasterPassword(bodyText, path);
    const rec = {
      method,
      path,
      status: null,
      masterLeak,
      delayed: false,
      intercepted: false,
    };
    this.requests.push(rec);

    if (this.config.offline) {
      req.socket.destroy();
      return;
    }

    const json = (status, obj) => {
      rec.status = status;
      rec.intercepted = true;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
      return;
    };

    if (this.config.htmlOnPrefix && path.startsWith(this.config.htmlOnPrefix)) {
      rec.status = 200;
      rec.intercepted = true;
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<!doctype html><html><body><h1>Network sign-in</h1><p>Please sign in to continue.</p></body></html>');
      return;
    }

    if (this.config.failSync401 && path === '/api/sync') {
      json(401, { error: 'unauthorized' });
      return;
    }

    const isToken = path === '/identity/connect/token' && method === 'POST';
    const params = isToken ? new URLSearchParams(bodyText) : null;

    if (this.config.failToken401 && isToken) {
      json(401, { error: 'invalid_grant' });
      return;
    }

    if (
      this.config.twoFactorProviderForEmail &&
      isToken &&
      params.get('grant_type') === 'password' &&
      String(params.get('username') || '').toLowerCase() ===
        this.config.twoFactorProviderForEmail.toLowerCase()
    ) {
      json(400, {
        error: 'invalid_grant',
        error_description: 'Two factor required.',
        TwoFactorProviders: this.config.twoFactorProviders,
      });
      return;
    }

    if (this.config.delaySyncMs > 0 && path === '/api/sync') {
      rec.delayed = true;
      await sleep(this.config.delaySyncMs);
    }
    if (this.config.delayTokenMs > 0 && isToken) {
      rec.delayed = true;
      await sleep(this.config.delayTokenMs);
    }

    const target = new URL(this.targetBase);
    const headers = { ...req.headers };
    headers.host = target.host;
    if (body.length > 0) headers['content-length'] = String(body.length);
    else delete headers['content-length'];

    await new Promise((resolve) => {
      const up = http.request(
        {
          hostname: target.hostname,
          port: target.port || 80,
          path: req.url,
          method,
          headers,
        },
        (upRes) => {
          const chunks = [];
          upRes.on('data', (c) => chunks.push(c));
          upRes.on('end', () => {
            const buf = Buffer.concat(chunks);
            rec.status = upRes.statusCode || 0;
            if (
              rec.status === 200 &&
              path === '/identity/connect/token' &&
              method === 'POST'
            ) {
              try {
                const parsed = JSON.parse(buf.toString('utf8'));
                if (parsed && typeof parsed.refresh_token === 'string' && this.onRefreshToken) {
                  this.onRefreshToken(parsed.refresh_token);
                }
              } catch {}
            }
            const outHeaders = { ...upRes.headers };
            delete outHeaders['transfer-encoding'];
            outHeaders['content-length'] = String(buf.length);
            res.writeHead(rec.status, outHeaders);
            res.end(buf);
            resolve();
          });
        },
      );
      up.on('error', () => {
        rec.status = 502;
        if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('Bad gateway');
        resolve();
      });
      if (body.length > 0) up.write(body);
      up.end();
    });
  }

  async start() {
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch(() => {
        try {
          res.destroy();
        } catch {}
      });
    });
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.listenPort, '127.0.0.1', resolve);
    });
    return this;
  }

  async stop() {
    if (!this.server) return;
    await new Promise((resolve) => {
      this.server.close(() => resolve());
      try {
        this.server.closeAllConnections?.();
      } catch {}
    });
    this.server = null;
  }

  get url() {
    return 'http://127.0.0.1:' + this.listenPort;
  }

  summary() {
    const paths = {};
    for (const r of this.requests) {
      const key = r.method + ' ' + r.path;
      paths[key] = (paths[key] || 0) + 1;
    }
    return {
      requestCount: this.requests.length,
      paths,
      masterPasswordInRequestBody: this.bodyLeakPaths.size > 0,
      leakPathCount: this.bodyLeakPaths.size,
      capturedRefreshTokenCount: this.capturedRefreshTokenCount || 0,
    };
  }
}

export async function startHtmlLoginServer(port) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>Router login</title></head><body><h1>Router sign-in page</h1><p>Please log in to your internet provider.</p></body></html>');
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    server,
    url: 'http://127.0.0.1:' + port,
    stop: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}
