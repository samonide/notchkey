// Lightweight local mock Vaultwarden API server for QA browser tests.
// Uses only made-up accounts and data; binds strictly to 127.0.0.1 ephemeral port.
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { buildAttackTable, generateRandomCorpus, SEED } from './independent-rules.mjs';

export async function loadCryptoFromTarget(targetRoot) {
  const outPath = path.join(targetRoot, 'out', 'qa-crypto-helper.mjs');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  await esbuild.build({
    stdin: {
      contents: `
        export * from './src/crypto/bytes.ts';
        export * from './src/crypto/kdf.ts';
        export * from './src/crypto/enc-v1.ts';
        export * from './src/crypto/cose.ts';
      `,
      resolveDir: targetRoot,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: outPath,
  });
  return import(outPath);
}

export async function makeV1Enc(c, key) {
  return (text) => c.encryptV1(c.utf8ToBytes(text), key);
}

export async function buildQaMockServer(targetRoot, { includeBigVault = true } = {}) {
  const c = await loadCryptoFromTarget(targetRoot);
  const accounts = new Map();
  const tokenToEmail = new Map();
  const state = { syncDelayMs: 0, syncCount: 0 };

  const defaultKdf = { kdf: 0, iterations: 600000 };
  const makeAccount = async (email, password, ciphers, opts = {}) => {
    const kdf = opts.kdf ?? defaultKdf;
    const mk = await c.deriveMasterKey(password, email, kdf);
    const stretched = await c.stretchMasterKey(mk);
    const loginHash = await c.hashMasterPassword(mk, password);
    const v2 = Boolean(opts.v2);
    const rawKey = opts.rawKey ?? (v2 ? (() => {
      const rawCose = c.cborEncode(new Map([[1, 4], [2, new Uint8Array(16).fill(0x11)], [3, -70010], [4, [3, 4, 5, 6]], [-1, new Uint8Array(32).fill(0x22)]]));
      const out = new Uint8Array(69);
      out.set(rawCose);
      out.fill(69 - rawCose.length, rawCose.length);
      return out;
    })() : new Uint8Array(64).fill(opts.keyByte ?? 0x42));
    const wrappedUserKey = await c.encryptV1(rawKey, stretched);
    accounts.set(email, { email, password, kdf, loginHash, wrappedUserKey, ciphers, v2, rawKey });
    return { email, password, rawKey };
  };

  // Helper to wrap a V2 cipher using COSE Encrypt0 envelope via target crypto
  const encV2Item = async (rawUserKey, { name, username, password, notes, totp, fields = [], uris = [] }) => {
    const typeData = new Map([
      ['username', username ?? ''],
      ['password', password ?? ''],
      ['totp', totp ?? ''],
      ['uris', uris.map((u) => new Map([['uri', u.uri], ['match', u.match ?? null]]))],
    ]);
    const content = new Map([
      ['name', name],
      ['notes', notes ?? ''],
      ['typeData', typeData],
      ['fields', fields.map((f) => new Map([['name', f.name], ['value', f.value], ['type', f.type ?? 0]]))],
    ]);
    const { envelope, key } = await c.sealV2Item(content);
    const wrappedCek = await c.wrapV1KeyWithV2(key, rawUserKey);
    return JSON.stringify({
      format_version: 2,
      wrapped_cek: c.bytesToBase64(wrappedCek),
      envelope: c.bytesToBase64(envelope),
    });
  };

  // 1. Attack table account (1 item per attack case + multi-URI edge cases)
  const attackKey = new Uint8Array(64).fill(0x51);
  const aEnc = await makeV1Enc(c, attackKey);
  const attackTable = buildAttackTable();
  const attackCiphers = [];
  for (let i = 0; i < attackTable.length; i++) {
    const row = attackTable[i];
    attackCiphers.push({
      id: `atk-${String(i).padStart(3, '0')}`,
      type: 1,
      name: await aEnc(`Attack ${i}: ${row.name}`),
      login: {
        username: await aEnc(`u${i}@example.test`),
        password: await aEnc(`MadeUpPw-${i}`),
        uris: [{ uri: await aEnc(row.saved), match: row.match }],
      },
      deletedDate: null,
    });
  }
  // Multi-URI items:
  // (a) never on first URI does NOT block base domain on second URI
  attackCiphers.push({
    id: 'atk-multi-never-ok',
    type: 1,
    name: await aEnc('Multi URI never plus base'),
    login: {
      username: await aEnc('multi1@example.test'),
      uris: [
        { uri: await aEnc('https://multi-never.example/'), match: 5 },
        { uri: await aEnc('https://sub.multi-never.example/'), match: 0 },
      ],
    },
    deletedDate: null,
  });
  // (b) regex on first URI flags unsupportedRegex even when second URI matches
  attackCiphers.push({
    id: 'atk-multi-regex-ok',
    type: 1,
    name: await aEnc('Multi URI regex plus host'),
    login: {
      username: await aEnc('multi2@example.test'),
      uris: [
        { uri: await aEnc('^https://multi-regex\\.example/.*$'), match: 4 },
        { uri: await aEnc('https://multi-regex.example/'), match: 1 },
      ],
    },
    deletedDate: null,
  });
  // (c) https AND http URIs at same strength -> httpDowngrade should be false on http page
  attackCiphers.push({
    id: 'atk-multi-both-schemes',
    type: 1,
    name: await aEnc('Multi URI http and https'),
    login: {
      username: await aEnc('multi3@example.test'),
      uris: [
        { uri: await aEnc('https://both-schemes.example/'), match: 1 },
        { uri: await aEnc('http://both-schemes.example/'), match: 1 },
      ],
    },
    deletedDate: null,
  });
  // (d) bin item (deletedDate set) and failed-decrypt item must never match a site
  attackCiphers.push({
    id: 'atk-binned-item',
    type: 1,
    name: await aEnc('Binned Secret Site'),
    login: {
      username: await aEnc('bin@example.test'),
      uris: [{ uri: await aEnc('https://binned-check.example/'), match: 0 }],
    },
    deletedDate: '2026-01-01T00:00:00.000Z',
  });
  attackCiphers.push({
    id: 'atk-corrupt-item',
    type: 1,
    name: '2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|BBBBBBBBBBBBBBBB|CCCCCCCCCCCC',
    login: {
      username: await aEnc('bad@example.test'),
      uris: [{ uri: await aEnc('https://corrupt-check.example/'), match: 0 }],
    },
    deletedDate: null,
  });
  await makeAccount('attack@example.test', 'Attack-Pass-1!', attackCiphers, { rawKey: attackKey });

  // 2. Random 125,000-pair corpus account (500 items x 250 pages)
  const randKey = new Uint8Array(64).fill(0x52);
  const rEnc = await makeV1Enc(c, randKey);
  const randCorpus = generateRandomCorpus(SEED, 500, 250);
  const randCiphers = [];
  for (const it of randCorpus.savedItems) {
    randCiphers.push({
      id: it.id,
      type: 1,
      name: await rEnc(`Item ${it.id}`),
      login: {
        username: await rEnc(`user-${it.id}@example.test`),
        uris: [{ uri: await rEnc(it.uri), match: it.match }],
      },
      deletedDate: null,
    });
  }
  await makeAccount('random@example.test', 'Random-Pass-1!', randCiphers, { rawKey: randKey });

  // 3. Search + secret markers account (V1)
  const searchKey = new Uint8Array(64).fill(0x53);
  const sEnc = await makeV1Enc(c, searchKey);
  const SECRET_MARKERS = {
    v1Password: 'NK_TEST_PW_V1_' + '99887766',
    v1Notes: 'NK_TEST_NOTE_V1_' + '55443322',
    v1Totp: 'NK_TEST_TOTP_V1_' + '22334455',
    v1FieldName: 'NK_TEST_FNAME_V1_' + '1122',
    v1FieldVal: 'NK_TEST_FVAL_V1_' + '3344',
    v1ChecksumMarker: 'NK_TEST_CSUM_V1_' + '7788',
  };
  const sha256B64 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');
  const searchCiphers = [
    {
      id: 'srch-bangla-1',
      type: 1,
      name: await sEnc('আমার ব্যাংক একাউন্ট'),
      notes: await sEnc(SECRET_MARKERS.v1Notes),
      fields: [{ name: await sEnc(SECRET_MARKERS.v1FieldName), value: await sEnc(SECRET_MARKERS.v1FieldVal), type: 1 }],
      login: {
        username: await sEnc('ব্যাংক-ব্যবহারকারী'),
        password: await sEnc(SECRET_MARKERS.v1Password),
        totp: await sEnc(SECRET_MARKERS.v1Totp),
        uris: [{
          uri: await sEnc('https://bangla-bank.example/'),
          match: 0,
          uriChecksum: await sEnc(sha256B64('https://bangla-bank.example/')),
        }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-accent-nfc',
      type: 1,
      name: await sEnc('Café Résumé'),
      login: {
        username: await sEnc('naïve@example.test'),
        password: await sEnc('PW-ACCENT'),
        uris: [{ uri: await sEnc('https://cafe.example/'), match: 0 }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-accent-nfd',
      type: 1,
      name: await sEnc('Cafe\u0301 Re\u0301sume\u0301'),
      login: {
        username: await sEnc('nfd@example.test'),
        uris: [{ uri: await sEnc('https://cafe-nfd.example/'), match: 0 }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-emoji-1',
      type: 1,
      name: await sEnc('🔐 Vault Key 🏦'),
      login: {
        username: await sEnc('emoji@example.test'),
        uris: [{ uri: await sEnc('https://emoji.example/'), match: 0 }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-emoji-zwj',
      type: 1,
      name: await sEnc('Team 👨‍👩‍👧‍👦 Portal'),
      login: {
        username: await sEnc('family@example.test'),
        uris: [{ uri: await sEnc('https://family.example/'), match: 0 }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-rank-start',
      type: 1,
      name: await sEnc('Alpha Portal'),
      login: { username: await sEnc('u1@example.test'), uris: [{ uri: await sEnc('https://one.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-rank-word',
      type: 1,
      name: await sEnc('My Alpha App'),
      login: { username: await sEnc('u2@example.test'), uris: [{ uri: await sEnc('https://two.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-rank-inside',
      type: 1,
      name: await sEnc('Prealpha Service'),
      login: { username: await sEnc('u3@example.test'), uris: [{ uri: await sEnc('https://three.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-rank-user',
      type: 1,
      name: await sEnc('Zebra Box'),
      login: { username: await sEnc('alpha@example.test'), uris: [{ uri: await sEnc('https://four.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-rank-host',
      type: 1,
      name: await sEnc('Omega Box'),
      login: { username: await sEnc('nobody@example.test'), uris: [{ uri: await sEnc('https://alpha.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-tie-b',
      type: 1,
      name: await sEnc('Same Name'),
      login: { username: await sEnc('tie@example.test'), uris: [{ uri: await sEnc('https://tie-b.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-tie-a',
      type: 1,
      name: await sEnc('Same Name'),
      login: { username: await sEnc('tie@example.test'), uris: [{ uri: await sEnc('https://tie-a.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-multi-words',
      type: 1,
      name: await sEnc('Work Mail'),
      login: { username: await sEnc('alice@corp.example'), uris: [{ uri: await sEnc('https://webmail.corp.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-long-boundary',
      type: 1,
      name: await sEnc('LongMarker ' + 'বাংলা'.repeat(30) + ' END'),
      login: { username: await sEnc('long@example.test'), uris: [{ uri: await sEnc('https://longq.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'srch-bad-csum-marker',
      type: 1,
      name: await sEnc('Checksum Test Item'),
      login: {
        username: await sEnc('csum@example.test'),
        password: await sEnc('PW-CSUM'),
        uris: [{
          uri: await sEnc('https://badcsum.example/'),
          match: 0,
          uriChecksum: await sEnc(SECRET_MARKERS.v1ChecksumMarker),
        }],
      },
      deletedDate: null,
    },
    {
      id: 'srch-binned',
      type: 1,
      name: await sEnc('Binned Alpha'),
      login: { username: await sEnc('bin@example.test'), uris: [{ uri: await sEnc('https://binned.example/'), match: 0 }] },
      deletedDate: '2026-01-01T00:00:00.000Z',
    },
    {
      id: 'srch-failed',
      type: 1,
      name: '2.AAAA|BBBB|CCCC',
      login: { username: await sEnc('fail@example.test'), uris: [{ uri: await sEnc('https://failed.example/'), match: 0 }] },
      deletedDate: null,
    },
  ];
  await makeAccount('search@example.test', 'Search-Pass-1!', searchCiphers, { rawKey: searchKey });

  // 4. V2 secret markers account
  const v2Markers = {
    v2Password: 'NK_TEST_PW_V2_' + '11223344',
    v2Notes: 'NK_TEST_NOTE_V2_' + '55667788',
    v2Totp: 'NK_TEST_TOTP_V2_' + '66778899',
    v2FieldName: 'NK_TEST_FNAME_V2_' + '9900',
    v2FieldVal: 'NK_TEST_FVAL_V2_' + '1234',
  };
  const v2RawKey = (() => {
    const rawCose = c.cborEncode(new Map([[1, 4], [2, new Uint8Array(16).fill(0x31)], [3, -70010], [4, [3, 4, 5, 6]], [-1, new Uint8Array(32).fill(0x41)]]));
    const out = new Uint8Array(69);
    out.set(rawCose);
    out.fill(69 - rawCose.length, rawCose.length);
    return out;
  })();
  let v2Supported = typeof c.sealV2Item === 'function';
  if (v2Supported) {
    try {
      const sealed = await encV2Item(v2RawKey, {
        name: 'V2 Secret Check',
        username: 'v2user@example.test',
        password: v2Markers.v2Password,
        notes: v2Markers.v2Notes,
        totp: v2Markers.v2Totp,
        fields: [{ name: v2Markers.v2FieldName, value: v2Markers.v2FieldVal, type: 1 }],
        uris: [{ uri: 'https://v2secret.example/', match: 0 }],
      });
      await makeAccount(
        'v2secret@example.test',
        'V2Secret-Pass-1!',
        [{ id: 'v2-sec-1', type: 1, data: sealed, deletedDate: null }],
        { v2: true, rawKey: v2RawKey },
      );
    } catch {
      v2Supported = false;
    }
  }

  // 5. Sync mutation account (mutable ciphers list)
  const syncKey = new Uint8Array(64).fill(0x54);
  const syEnc = await makeV1Enc(c, syncKey);
  const syncCiphersInitial = [
    {
      id: 'sync-keep',
      type: 1,
      name: await syEnc('Keep Item'),
      login: { username: await syEnc('keep@example.test'), uris: [{ uri: await syEnc('https://keep.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'sync-remove',
      type: 1,
      name: await syEnc('Old Removed Item'),
      login: { username: await syEnc('old@example.test'), uris: [{ uri: await syEnc('https://old-site.example/'), match: 0 }] },
      deletedDate: null,
    },
    {
      id: 'sync-rename',
      type: 1,
      name: await syEnc('Before Rename'),
      login: { username: await syEnc('ren@example.test'), uris: [{ uri: await syEnc('https://before-move.example/'), match: 0 }] },
      deletedDate: null,
    },
  ];
  await makeAccount('sync@example.test', 'Sync-Pass-1!', syncCiphersInitial, { rawKey: syncKey });

  async function mutateSyncVaultToV2() {
    const acc = accounts.get('sync@example.test');
    acc.ciphers = [
      syncCiphersInitial[0],
      {
        id: 'sync-rename',
        type: 1,
        name: await syEnc('After Rename'),
        login: { username: await syEnc('ren@example.test'), uris: [{ uri: await syEnc('https://after-move.example/'), match: 0 }] },
        deletedDate: null,
      },
      {
        id: 'sync-added',
        type: 1,
        name: await syEnc('Brand New Synced Item'),
        login: { username: await syEnc('new@example.test'), uris: [{ uri: await syEnc('https://new-site.example/'), match: 0 }] },
        deletedDate: null,
      },
    ];
  }

  // 6. Second account for account-switch test
  const swKey = new Uint8Array(64).fill(0x55);
  const swEnc = await makeV1Enc(c, swKey);
  await makeAccount(
    'switch@example.test',
    'Switch-Pass-1!',
    [{
      id: 'switch-item-1',
      type: 1,
      name: await swEnc('Second Account Item'),
      login: { username: await swEnc('second@example.test'), uris: [{ uri: await swEnc('https://second-acc.example/'), match: 0 }] },
      deletedDate: null,
    }],
    { rawKey: swKey },
  );

  // 7. Perf vaults: 1,000 items, 10,000 items, and >10 MB cache (4,500 items)
  const makePerfVault = async (count, prefix, notePad = 0) => {
    const k = new Uint8Array(64).fill(0x56);
    const enc = await makeV1Enc(c, k);
    const ciphers = new Array(count);
    const batch = 250;
    for (let start = 0; start < count; start += batch) {
      const end = Math.min(start + batch, count);
      await Promise.all(
        Array.from({ length: end - start }, async (_, off) => {
          const i = start + off;
          const item = {
            id: `${prefix}-${i}`,
            type: 1,
            name: await enc(`Service ${i}`),
            login: {
              username: await enc(`user${i}@example.test`),
              password: await enc(`MadeUpPw-${i}`),
              uris: [{ uri: await enc(`https://svc${i}.example/login`), match: 0 }],
            },
            deletedDate: null,
          };
          if (notePad > 0) item.notes = await enc(`Note ${i} `.padEnd(notePad, 'x'));
          ciphers[i] = item;
        }),
      );
    }
    return { key: k, ciphers };
  };

  const p1k = await makePerfVault(1000, 'perf1k', 0);
  await makeAccount('perf1k@example.test', 'Perf1k-Pass-1!', p1k.ciphers, { rawKey: p1k.key });

  const p10k = await makePerfVault(10000, 'perf10k', 0);
  // Put unique marker in item 5000 for wipe tests
  {
    const enc10 = await makeV1Enc(c, p10k.key);
    p10k.ciphers[5000] = {
      id: 'perf10k-5000',
      type: 1,
      name: await enc10('NK_WIPE_MARKER_10K_NAME'),
      login: {
        username: await enc10('NK_WIPE_MARKER_10K_USER@example.test'),
        password: await enc10('NK_SECRET_10K_PW'),
        uris: [{ uri: await enc10('https://wipe-marker-10k.example/login'), match: 0 }],
      },
      deletedDate: null,
    };
  }
  await makeAccount('perf10k@example.test', 'Perf10k-Pass-1!', p10k.ciphers, { rawKey: p10k.key });

  if (includeBigVault) {
    const big = await makePerfVault(4500, 'big', 1500);
    await makeAccount('big@example.test', 'Big-Pass-1!', big.ciphers, { rawKey: big.key });
  }

  // HTTP server
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', async () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const sendJson = (status, obj) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      try {
        if (url.pathname === '/api/config') {
          return sendJson(200, { version: '2026.10.1' });
        }
        if (url.pathname === '/identity/accounts/prelogin' && req.method === 'POST') {
          const parsed = JSON.parse(bodyStr || '{}');
          const acc = accounts.get(String(parsed.email || '').toLowerCase());
          if (!acc) return sendJson(404, { error: 'Not found' });
          return sendJson(200, { kdf: acc.kdf.kdf, kdfIterations: acc.kdf.iterations, kdfMemory: acc.kdf.memory ?? null, kdfParallelism: acc.kdf.parallelism ?? null });
        }
        if (url.pathname === '/identity/connect/token' && req.method === 'POST') {
          const form = new URLSearchParams(bodyStr);
          const email = (form.get('username') || '').toLowerCase();
          const pwHash = form.get('password') || '';
          const acc = accounts.get(email);
          if (!acc || acc.loginHash !== pwHash) {
            return sendJson(400, { error: 'invalid_grant', error_description: 'invalid_username_or_password', ErrorModel: { Message: 'Username or password is incorrect. Try again.' } });
          }
          const tok = `tok-${crypto.randomBytes(12).toString('hex')}`;
          tokenToEmail.set(tok, email);
          return sendJson(200, {
            access_token: tok,
            refresh_token: `ref-${crypto.randomBytes(12).toString('hex')}`,
            expires_in: 7200,
            token_type: 'Bearer',
            Key: acc.wrappedUserKey,
            Kdf: acc.kdf.kdf,
            KdfIterations: acc.kdf.iterations,
            KdfMemory: acc.kdf.memory ?? null,
            KdfParallelism: acc.kdf.parallelism ?? null,
            PrivateKey: '',
          });
        }
        if (url.pathname === '/api/sync' && req.method === 'GET') {
          const auth = req.headers.authorization || '';
          const tok = auth.startsWith('Bearer ') ? auth.slice(7) : '';
          const email = tokenToEmail.get(tok);
          const acc = email ? accounts.get(email) : null;
          if (!acc) return sendJson(401, { error: 'unauthorized' });
          state.syncCount++;
          if (state.syncDelayMs > 0) await new Promise((r) => setTimeout(r, state.syncDelayMs));
          return sendJson(200, {
            profile: { email: acc.email, key: acc.wrappedUserKey, version: acc.v2 ? 2 : 1 },
            ciphers: acc.ciphers,
          });
        }
        return sendJson(404, { error: 'unknown route' });
      } catch (err) {
        return sendJson(500, { error: String(err) });
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    server,
    state,
    attackTable,
    randCorpus,
    SECRET_MARKERS,
    v2Markers,
    v2Supported,
    mutateSyncVaultToV2,
    close: () => server.close(),
  };
}
