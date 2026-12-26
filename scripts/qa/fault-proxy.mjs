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
    this.hung = new Set();
  }

  defaultConfig() {
    return {
      offline: false,
      htmlOnPrefix: null,
      delaySyncMs: 0,
      delayTokenMs: 0,
      delayTokenResponseMs: 0,
      delayPreloginMs: 0,
      failSync401: false,
      failSync500: false,
      failToken401: false,
      failRefresh401: false,
      twoFactorProviderForEmail: null,
      twoFactorProviders: ['1'],
      hangPrelogin: false,
      hangToken: false,
      hangTokenGrant: null,
      hangRefresh: false,
      hangSync: false,
      delayRefreshMs: 0,
      failRefresh500: false,
      downgradeClientVersion: false,
      tokenRefusal: null,
      redirectOnPrefix: null,
      redirectStatus: 307,
      redirectLocation: null,
      oversizePrefix: null,
      oversizeBytes: 0,
      bigSyncBytes: 0,
      bigSyncItemBytes: 10000,
      dripSyncTotalMs: 0,
      dripSyncIntervalMs: 2000,
    };
  }

  reset() {
    this.config = this.defaultConfig();
    for (const res of this.hung || []) {
      try { res.destroy(); } catch {}
    }
    this.hung = new Set();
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

    const isTokenPath = path === '/identity/connect/token' && method === 'POST';
    const tokenParams = isTokenPath ? new URLSearchParams(bodyText) : null;
    const tokenGrant = tokenParams ? tokenParams.get('grant_type') : null;

    if (this.config.redirectOnPrefix && path.startsWith(this.config.redirectOnPrefix)) {
      rec.status = this.config.redirectStatus;
      rec.intercepted = true;
      res.writeHead(this.config.redirectStatus, {
        Location: this.config.redirectLocation || this.url + '/__redirect_target',
        'Content-Type': 'application/json',
      });
      res.end(JSON.stringify({ redirect: true }));
      return;
    }

    if (this.config.bigSyncBytes > 0 && path === '/api/sync' && method === 'GET') {
      rec.status = 200;
      rec.intercepted = true;
      rec.oversized = true;
      const itemSize = Math.max(64, this.config.bigSyncItemBytes || 10000);
      const count = Math.ceil(this.config.bigSyncBytes / (itemSize + 80));
      const pad = 'A'.repeat(itemSize);
      const parts = [];
      for (let i = 0; i < count; i++) {
        parts.push(JSON.stringify({
          id: 'qa-big-' + i,
          type: 1,
          name: 'x',
          key: 'invalid-key',
          data: pad,
        }));
      }
      const payload = '{"ciphers":[' + parts.join(',') + ']}';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
      return;
    }

    if (
      this.config.oversizePrefix &&
      this.config.oversizeBytes > 0 &&
      path.startsWith(this.config.oversizePrefix)
    ) {
      rec.status = 200;
      rec.intercepted = true;
      rec.oversized = true;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const prefix = '{"ciphers":[],"padding":"';
      const suffix = '"}';
      res.write(prefix);
      const chunk = 'A'.repeat(64 * 1024);
      let sent = prefix.length;
      const limit = this.config.oversizeBytes;
      const pump = () => {
        while (sent + chunk.length < limit - suffix.length) {
          if (res.destroyed) return;
          sent += chunk.length;
          if (!res.write(chunk)) {
            res.once('drain', pump);
            return;
          }
        }
        if (!res.destroyed) res.end(suffix);
      };
      res.on('error', () => {});
      pump();
      return;
    }

    if (
      (this.config.hangPrelogin && path.startsWith('/identity/accounts/prelogin')) ||
      (this.config.hangToken && isTokenPath && (!this.config.hangTokenGrant || tokenGrant === this.config.hangTokenGrant)) ||
      (this.config.hangRefresh && isTokenPath && tokenGrant === 'refresh_token') ||
      (this.config.hangSync && path === '/api/sync')
    ) {
      rec.status = 'hung';
      rec.hung = true;
      this.hung.add(res);
      res.on('close', () => this.hung.delete(res));
      return;
    }

    if (this.config.tokenRefusal && isTokenPath) {
      if (this.config.delayTokenMs > 0) {
        rec.delayed = true;
        await sleep(this.config.delayTokenMs);
      }
      json(this.config.tokenRefusal.status || 400, this.config.tokenRefusal.body || {
        message: 'The request could not be completed.',
        errorModel: { message: 'The request could not be completed.' },
      });
      return;
    }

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
    if (this.config.failSync500 && path === '/api/sync') {
      json(500, { error: 'server_error', message: 'Server error' });
      return;
    }

    const isToken = isTokenPath;
    const params = tokenParams;

    if (this.config.failToken401 && isToken) {
      json(401, { error: 'invalid_grant' });
      return;
    }
    if (this.config.failRefresh401 && isToken && tokenGrant === 'refresh_token') {
      json(401, { error: 'invalid_grant' });
      return;
    }
    if (this.config.failRefresh500 && isToken && tokenGrant === 'refresh_token') {
      json(500, { error: 'server_error', message: 'Server error' });
      return;
    }
    if (this.config.delayRefreshMs > 0 && isToken && tokenGrant === 'refresh_token') {
      rec.delayed = true;
      await sleep(this.config.delayRefreshMs);
      if (res.destroyed) return;
    }

    if (
      this.config.twoFactorProviderForEmail &&
      isToken &&
      params.get('grant_type') === 'password' &&
      !params.get('twoFactorToken') &&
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

    if (this.config.delayPreloginMs > 0 && path.startsWith('/identity/accounts/prelogin')) {
      rec.delayed = true;
      await sleep(this.config.delayPreloginMs);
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
    if (this.config.downgradeClientVersion && isToken) {
      headers['bitwarden-client-version'] = '2026.10.0';
    }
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
          upRes.on('end', async () => {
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
            if (this.config.delayTokenResponseMs > 0 && isToken && rec.status === 200) {
              rec.responseDelayed = true;
              await sleep(this.config.delayTokenResponseMs);
              if (res.destroyed) { resolve(); return; }
            }
            const outHeaders = { ...upRes.headers };
            delete outHeaders['transfer-encoding'];
            const dripMs = path === '/api/sync' ? this.config.dripSyncTotalMs : 0;
            if (dripMs > 0 && rec.status === 200) {
              delete outHeaders['content-length'];
              rec.dripped = true;
              res.writeHead(rec.status, outHeaders);
              const interval = Math.max(250, this.config.dripSyncIntervalMs || 2000);
              const steps = Math.max(2, Math.ceil(dripMs / interval));
              const pieceSize = Math.max(1, Math.ceil(buf.length / steps));
              let offset = 0;
              let step = 0;
              const sendNext = () => {
                if (res.destroyed) return;
                if (offset >= buf.length) {
                  res.end();
                  resolve();
                  return;
                }
                res.write(buf.subarray(offset, offset + pieceSize));
                offset += pieceSize;
                step++;
                if (offset >= buf.length) {
                  // Keep the connection open for the remaining planned duration so the total
                  // exceeds the silence limit even though the last bytes arrived.
                  const remaining = dripMs - step * interval;
                  setTimeout(() => { if (!res.destroyed) res.end(); resolve(); }, Math.max(0, remaining));
                  return;
                }
                setTimeout(sendNext, interval);
              };
              sendNext();
              return;
            }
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
