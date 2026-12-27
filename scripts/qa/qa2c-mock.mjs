// Independent synthetic Vaultwarden server for Step 2c QA.
// Made-up accounts and data only. Never logs secrets.
import crypto from 'node:crypto';
import http from 'node:http';

function pbkdf2(password, salt, iterations, len) {
  return crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), Buffer.from(salt, 'utf8'), iterations, len, 'sha256');
}

function hkdfExpand(prk, info, len) {
  const out = [];
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(out).length < len) {
    const hmac = crypto.createHmac('sha256', prk);
    hmac.update(prev);
    hmac.update(Buffer.from(info, 'utf8'));
    hmac.update(Buffer.from([counter++]));
    prev = hmac.digest();
    out.push(prev);
  }
  return Buffer.concat(out).subarray(0, len);
}

export function deriveKeys(email, password, iterations = 600000) {
  const normEmail = email.trim().toLowerCase();
  const masterKey = pbkdf2(password, normEmail, iterations, 32);
  const loginHash = crypto.pbkdf2Sync(masterKey, Buffer.from(password, 'utf8'), 1, 32, 'sha256').toString('base64');
  const encKey = hkdfExpand(masterKey, 'enc', 32);
  const macKey = hkdfExpand(masterKey, 'mac', 32);
  return { masterKey, loginHash, encKey, macKey };
}

export function encryptV1(plaintext, encKey, macKey) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', encKey, iv);
  const ptBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const ct = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
  const mac = crypto.createHmac('sha256', macKey).update(iv).update(ct).digest();
  return `2.${iv.toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}`;
}

export function createAccount({ email, password, iterations = 600000, twoFactorCode = null }) {
  const keys = deriveKeys(email, password, iterations);
  const userEncKey = crypto.randomBytes(32);
  const userMacKey = crypto.randomBytes(32);
  const userRawKey = Buffer.concat([userEncKey, userMacKey]);
  const wrappedUserKey = encryptV1(userRawKey, keys.encKey, keys.macKey);
  return {
    email: email.trim().toLowerCase(),
    password,
    iterations,
    loginHash: keys.loginHash,
    userEncKey,
    userMacKey,
    wrappedUserKey,
    twoFactorCode,
    ciphers: [],
  };
}

export function makeCipher(acct, opts) {
  const enc = (val) => (val == null ? null : encryptV1(String(val), acct.userEncKey, acct.userMacKey));
  const id = opts.id || crypto.randomUUID();
  const type = opts.type ?? 1;
  const base = {
    Id: id,
    Type: type,
    Name: enc(opts.name ?? 'Untitled'),
    Favorite: Boolean(opts.favorite),
    DeletedDate: null,
    RevisionDate: '2026-01-01T00:00:00.000Z',
  };
  if (type === 1) {
    base.Login = {
      Username: opts.username != null ? enc(opts.username) : null,
      Password: opts.password != null ? enc(opts.password) : enc('demo-pass-' + id.slice(0, 6)),
      Uris: (opts.uris || []).map((u) =>
        typeof u === 'string'
          ? { Uri: enc(u), Match: null }
          : { Uri: enc(u.uri), Match: u.match ?? null },
      ),
    };
  } else if (type === 2) {
    base.Notes = enc(opts.notes ?? 'Demo note body');
  } else if (type === 3) {
    base.Card = {
      Brand: enc(opts.brand ?? 'Visa'),
      Number: enc(opts.number ?? '4111111111111111'),
    };
  } else if (type === 4) {
    base.Identity = {
      FirstName: enc(opts.firstName ?? 'Alex'),
      LastName: enc(opts.lastName ?? 'Example'),
    };
  } else if (type === 5) {
    base.SshKey = {
      PublicKey: enc(opts.publicKey ?? 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKey'),
    };
  }
  return base;
}

export function makeBatchCiphers(acct, count) {
  const out = [];
  const hosts = [
    'bank.example.test',
    'mail.example.test',
    'git.example.test',
    'shop.example.test',
    'cloud.example.test',
    'docs.example.test',
    'billing.example.test',
    'forum.example.test',
  ];
  for (let i = 0; i < count; i++) {
    const h = hosts[i % hosts.length];
    const num = String(i + 1).padStart(5, '0');
    out.push(
      makeCipher(acct, {
        id: `batch-item-${num}`,
        type: 1,
        name: i === 0 ? 'Needle Alpha Prime' : `Entry ${num} ${h.split('.')[0]}`,
        username: `user${num}@${h}`,
        uris: [`https://${h}/login`],
        favorite: i < 5,
      }),
    );
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

export async function startMockServer(initialAccounts = []) {
  const accounts = new Map();
  for (const a of initialAccounts) accounts.set(a.email, a);

  const tokens = new Map(); // accessToken -> email
  const refreshTokens = new Map(); // refreshToken -> email
  const stats = { prelogin: 0, token: 0, sync: 0, tokenByEmail: new Map() };

  // Optional gates to hold specific requests open for race tests
  const tokenGates = new Map(); // email -> { promise, resolve, hitResolve, hitPromise }
  let syncGate = null;

  function makeGate() {
    let resolve;
    let hitResolve;
    const promise = new Promise((r) => {
      resolve = r;
    });
    const hitPromise = new Promise((r) => {
      hitResolve = r;
    });
    return { promise, resolve, hitResolve, hitPromise };
  }

  function makeOpaqueToken(prefix) {
    return [prefix, crypto.randomBytes(12).toString('hex'), Date.now().toString(36)].join('_');
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const p = url.pathname;

    if (p === '/alive') {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (p === '/identity/accounts/prelogin' && req.method === 'POST') {
      stats.prelogin++;
      const raw = await readBody(req);
      let email = '';
      try {
        email = String(JSON.parse(raw).email || '').trim().toLowerCase();
      } catch {}
      const acct = accounts.get(email);
      sendJson(res, 200, {
        kdf: 0,
        kdfIterations: acct ? acct.iterations : 600000,
      });
      return;
    }

    if (p === '/identity/connect/token' && req.method === 'POST') {
      stats.token++;
      const raw = await readBody(req);
      const params = new URLSearchParams(raw);
      const grantType = params.get('grant_type');

      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') || '';
        const email = refreshTokens.get(rt);
        const acct = email ? accounts.get(email) : null;
        if (!acct) {
          sendJson(res, 400, { error: 'invalid_grant' });
          return;
        }
        const at = makeOpaqueToken('qa_at');
        tokens.set(at, acct.email);
        sendJson(res, 200, {
          access_token: at,
          expires_in: 3600,
          token_type: 'Bearer',
          refresh_token: rt,
          Key: acct.wrappedUserKey,
          Kdf: 0,
          KdfIterations: acct.iterations,
        });
        return;
      }

      const email = String(params.get('username') || '').trim().toLowerCase();
      const pwHash = params.get('password') || '';
      stats.tokenByEmail.set(email, (stats.tokenByEmail.get(email) || 0) + 1);

      const gate = tokenGates.get(email);
      if (gate) {
        gate.hitResolve();
        await gate.promise;
      }

      const acct = accounts.get(email);
      if (!acct || pwHash !== acct.loginHash) {
        sendJson(res, 400, {
          error: 'invalid_grant',
          error_description: 'invalid_username_or_password',
        });
        return;
      }

      if (acct.twoFactorCode) {
        const provided = params.get('twoFactorToken') || '';
        if (!provided) {
          sendJson(res, 400, {
            error: 'invalid_grant',
            TwoFactorProviders: ['0'],
            TwoFactorProviders2: { '0': null },
          });
          return;
        }
        if (provided !== acct.twoFactorCode) {
          sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'Two-step token is invalid.',
          });
          return;
        }
      }

      const at = makeOpaqueToken('qa_at');
      const rt = makeOpaqueToken('qa_rt');
      tokens.set(at, acct.email);
      refreshTokens.set(rt, acct.email);
      sendJson(res, 200, {
        access_token: at,
        expires_in: 3600,
        token_type: 'Bearer',
        refresh_token: rt,
        Key: acct.wrappedUserKey,
        Kdf: 0,
        KdfIterations: acct.iterations,
      });
      return;
    }

    if (p === '/api/sync' && req.method === 'GET') {
      stats.sync++;
      const auth = req.headers.authorization || '';
      const tok = auth.replace(/^Bearer\s+/i, '');
      const email = tokens.get(tok);
      const acct = email ? accounts.get(email) : null;
      if (!acct) {
        sendJson(res, 401, { error: 'unauthorized' });
        return;
      }
      if (syncGate) {
        const g = syncGate;
        g.hitResolve();
        await g.promise;
      }
      sendJson(res, 200, {
        Profile: {
          Email: acct.email,
          Key: acct.wrappedUserKey,
        },
        Ciphers: acct.ciphers,
      });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    port: addr.port,
    stats,
    addAccount(acct) {
      accounts.set(acct.email, acct);
    },
    holdToken(email) {
      const key = email.trim().toLowerCase();
      const g = makeGate();
      tokenGates.set(key, g);
      return {
        waitHit: () => g.hitPromise,
        release: () => {
          tokenGates.delete(key);
          g.resolve();
        },
      };
    },
    holdSync() {
      const g = makeGate();
      syncGate = g;
      return {
        waitHit: () => g.hitPromise,
        release: () => {
          if (syncGate === g) syncGate = null;
          g.resolve();
        },
      };
    },
    close() {
      for (const g of tokenGates.values()) g.resolve();
      tokenGates.clear();
      if (syncGate) {
        syncGate.resolve();
        syncGate = null;
      }
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

export async function startStaticSiteServer() {
  const server = http.createServer((req, res) => {
    const html = `<!doctype html><meta charset="utf-8"><title>QA Site ${req.url}</title><h1>${req.url}</h1>`;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    port: addr.port,
    url: (pathStr = '/') => `http://127.0.0.1:${addr.port}${pathStr}`,
    localhostUrl: (pathStr = '/') => `http://localhost:${addr.port}${pathStr}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
