// Creates a V2 personal login using Notchkey's unmodified sealV2Item + wrapV1KeyWithV2,
// uploads it to throwaway Vaultwarden 1.38.0, then reads it back with official @bitwarden/cli.
import { execFileSync } from 'node:child_process';
import { bytesToBase64 } from '../../src/crypto/bytes.js';
import { sealV2Item, wrapV1KeyWithV2, type CborValue } from '../../src/crypto/cose.js';
import { encryptV1 } from '../../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey, validateKdfParams } from '../../src/crypto/kdf.js';
import { unwrapUserKey } from '../../src/crypto/vault.js';

const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const CA_CERT = process.env.CA_CERT;
const EMAIL = process.env.SPIKE_EMAIL || 'v2-cli-spike@example.test';
const PASSWORD = process.env.SPIKE_PASSWORD || 'ThrowawaySpikePass!2026';

async function main() {
  // 1. Sign in via Notchkey's crypto helpers
  const preRes = await fetch(`${VW_HTTPS}/identity/accounts/prelogin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL }),
  });
  const pre = (await preRes.json()) as Record<string, unknown>;
  const kdf = validateKdfParams({
    kdf: pre.kdf ?? pre.Kdf,
    iterations: pre.kdfIterations ?? pre.KdfIterations,
    memory: pre.kdfMemory ?? pre.KdfMemory,
    parallelism: pre.kdfParallelism ?? pre.KdfParallelism,
  });
  const masterKey = await deriveMasterKey(PASSWORD, EMAIL, kdf);
  const stretched = await stretchMasterKey(masterKey);
  const loginHash = await hashMasterPassword(masterKey, PASSWORD);

  const form = new URLSearchParams({
    grant_type: 'password',
    username: EMAIL,
    password: loginHash,
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: '9',
    deviceIdentifier: crypto.randomUUID(),
    deviceName: 'notchkey-write-test',
  });
  const tokRes = await fetch(`${VW_HTTPS}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Bitwarden-Client-Version': '2026.10.1',
      'Bitwarden-Client-Name': 'browser',
    },
    body: form.toString(),
  });
  if (!tokRes.ok) throw new Error(`token failed: ${tokRes.status}`);
  const tok = (await tokRes.json()) as {
    access_token: string;
    Key?: string;
    UserDecryptionOptions?: { masterPasswordUnlock?: { masterKeyWrappedUserKey?: string } };
  };
  const wrappedUserKey = tok.UserDecryptionOptions?.masterPasswordUnlock?.masterKeyWrappedUserKey || tok.Key;
  if (!wrappedUserKey) throw new Error('Missing wrappedUserKey');
  const userKey = await unwrapUserKey(wrappedUserKey, stretched);

  // 2. Build a V2 sealed login with Notchkey's unmodified sealV2Item
  const typeData = new Map<CborValue, CborValue>([
    ['type', 'login'],
    ['username', 'nk-user@example.test'],
    ['password', 'NotchkeySealed!9'],
    ['passwordRevisionDate', null],
    ['uris', [new Map<CborValue, CborValue>([['uri', 'https://nk.example.test/login'], ['match', 0]])]],
    ['totp', 'JBSWY3DPEHPK3PXP'],
    ['autofillOnPageLoad', null],
    ['httpAuthenticationEnabled', false],
  ]);
  const content = new Map<CborValue, CborValue>([
    ['name', 'Notchkey Sealed Login'],
    ['notes', 'created by sealV2Item'],
    ['typeData', typeData],
    ['fields', [new Map<CborValue, CborValue>([['name', 'pin'], ['value', '4321'], ['type', 1], ['linkedId', null]])]],
    ['passwordHistory', []],
  ]);

  const { envelope, key: cek } = await sealV2Item(content);
  const itemKey64 = crypto.getRandomValues(new Uint8Array(64));
  const wrappedCek = await encryptV1(cek, itemKey64);
  const wrappedItemKey = `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey64, userKey.rawKey))}`;

  const dataJson = JSON.stringify({
    format_version: 1,
    wrapped_cek: wrappedCek,
    envelope: bytesToBase64(envelope),
  });

  const postRes = await fetch(`${VW_HTTPS}/api/ciphers`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${tok.access_token}`,
      'Content-Type': 'application/json',
      'Bitwarden-Client-Version': '2026.10.1',
    },
    body: JSON.stringify({
      type: 1,
      favorite: false,
      reprompt: 0,
      key: wrappedItemKey,
      data: dataJson,
      lastKnownRevisionDate: null,
    }),
  });
  if (!postRes.ok) {
    throw new Error(`POST /api/ciphers failed: ${postRes.status} ${await postRes.text()}`);
  }
  const created = (await postRes.json()) as { id: string };

  // 3. Read it back using official @bitwarden/cli
  const bwEnv = { ...process.env, NODE_EXTRA_CA_CERTS: CA_CERT, BW_NOINTERACTION: 'true' };
  const session = execFileSync('bw', ['login', EMAIL, PASSWORD, '--raw'], { encoding: 'utf8', env: bwEnv }).trim();
  const bwAuth = { ...bwEnv, BW_SESSION: session };
  execFileSync('bw', ['sync'], { encoding: 'utf8', env: bwAuth });
  const item = JSON.parse(execFileSync('bw', ['get', 'item', created.id], { encoding: 'utf8', env: bwAuth }));

  const checks = {
    cipherId: created.id,
    name: item.name === 'Notchkey Sealed Login',
    username: item.login?.username === 'nk-user@example.test',
    password: item.login?.password === 'NotchkeySealed!9',
    totp: item.login?.totp === 'JBSWY3DPEHPK3PXP',
    uri: item.login?.uris?.[0]?.uri === 'https://nk.example.test/login',
    notes: item.notes === 'created by sealV2Item',
    hiddenField: item.fields?.[0]?.name === 'pin' && item.fields?.[0]?.value === '4321' && item.fields?.[0]?.type === 1,
  };
  const allOk =
    checks.name &&
    checks.username &&
    checks.password &&
    checks.totp &&
    checks.uri &&
    checks.notes &&
    checks.hiddenField;

  console.log('notchkey-write-cli-read:', JSON.stringify({ allOk, checks }, null, 2));
  if (!allOk) process.exit(1);
}

main().catch((err) => {
  console.error('test-notchkey-write-cli-read failed:', err);
  process.exit(1);
});
