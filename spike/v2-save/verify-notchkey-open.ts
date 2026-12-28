// Runs Notchkey's real crypto modules (unmodified) against a real V2 personal login
// created by official @bitwarden/cli on Vaultwarden 1.38.0.
import fs from 'node:fs';
import path from 'node:path';
import { base64ToBytes } from '../../src/crypto/bytes.js';
import { decryptV2LegacyKey, isV2Key, openV2Item, type CborValue } from '../../src/crypto/cose.js';
import { decryptV1 } from '../../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, validateKdfParams } from '../../src/crypto/kdf.js';
import {
  decryptLoginDetailMeta,
  decryptLoginSecret,
  decryptLoginTotpKey,
  unwrapUserKey,
  type RawCipher,
} from '../../src/crypto/vault.js';

const VW_HTTPS = (process.env.VW_HTTPS_URL || 'https://localhost:8443').replace(/\/+$/, '');
const OUT_DIR = path.resolve(process.env.OUT_DIR || 'out/v2-save-cli');
const EMAIL = process.env.SPIKE_EMAIL || 'v2-cli-spike@example.test';
const PASSWORD = process.env.SPIKE_PASSWORD || 'ThrowawaySpikePass!2026';
const CIPHER_ID = process.env.SPIKE_CIPHER_ID || '';

const EXPECTED = {
  name: 'CLI Personal Login',
  username: 'cli-user@example.test',
  password: 'CliEditedPassword!2',
  totp: 'JBSWY3DPEHPK3PXP',
  uri: 'https://cli.example.test/signin',
  notes: 'edited cli note',
  hiddenFieldName: 'pin',
  hiddenFieldValue: '5678',
};

function describeCborShape(v: CborValue, depth = 0): unknown {
  if (depth > 5) return typeof v;
  if (v instanceof Map) {
    const out: Record<string, unknown> = {};
    for (const [k, val] of v.entries()) {
      out[String(k)] = describeCborShape(val, depth + 1);
    }
    return out;
  }
  if (Array.isArray(v)) {
    return v.map((item) => describeCborShape(item, depth + 1));
  }
  if (v instanceof Uint8Array) {
    return { _type: 'bytes', length: v.length };
  }
  if (typeof v === 'string') {
    return v.length > 64 ? `str(len=${v.length})` : v;
  }
  return v;
}

async function main() {
  // 1. Prelogin using Notchkey's KDF validation
  const preRes = await fetch(`${VW_HTTPS}/identity/accounts/prelogin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL }),
  });
  if (!preRes.ok) throw new Error(`prelogin failed: ${preRes.status}`);
  const pre = (await preRes.json()) as Record<string, unknown>;
  const kdf = validateKdfParams({
    kdf: pre.kdf ?? pre.Kdf,
    iterations: pre.kdfIterations ?? pre.KdfIterations,
    memory: pre.kdfMemory ?? pre.KdfMemory,
    parallelism: pre.kdfParallelism ?? pre.KdfParallelism,
  });
  const masterKey = await deriveMasterKey(PASSWORD, EMAIL, kdf);
  const loginHash = await hashMasterPassword(masterKey, PASSWORD);

  // 2. Sign in (client version 2026.10.1 = Notchkey's declared version)
  const form = new URLSearchParams({
    grant_type: 'password',
    username: EMAIL,
    password: loginHash,
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: '9',
    deviceIdentifier: crypto.randomUUID(),
    deviceName: 'notchkey-spike',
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
    PrivateKey?: string;
    UserDecryptionOptions?: {
      masterPasswordUnlock?: { masterKeyWrappedUserKey?: string };
    };
  };

  const wrappedUserKey =
    tok.UserDecryptionOptions?.masterPasswordUnlock?.masterKeyWrappedUserKey || tok.Key;
  if (!wrappedUserKey) throw new Error('Missing wrapped user key in token response');
  const userKey = await unwrapUserKey(wrappedUserKey, masterKey);

  // 3. Sync and locate the target CLI-created personal login
  const syncRes = await fetch(`${VW_HTTPS}/api/sync`, {
    headers: {
      Authorization: `Bearer ${tok.access_token}`,
      'Bitwarden-Client-Version': '2026.10.1',
    },
  });
  if (!syncRes.ok) throw new Error(`sync failed: ${syncRes.status}`);
  const sync = (await syncRes.json()) as { ciphers: RawCipher[] };
  const cipher =
    (CIPHER_ID ? sync.ciphers.find((c) => c.id === CIPHER_ID) : undefined) || sync.ciphers[0];
  if (!cipher) throw new Error('No cipher found in sync');

  // 4. Open directly with openV2Item to inspect EVERY key inside the opened CBOR map
  if (!cipher.key || typeof cipher.data !== 'string') {
    throw new Error('Cipher missing key or data');
  }
  const itemKey = isV2Key(userKey.rawKey)
    ? await decryptV2LegacyKey(base64ToBytes(cipher.key.slice(2)), userKey.rawKey)
    : await decryptV1(cipher.key, userKey.rawKey);

  const blob = JSON.parse(cipher.data) as {
    format_version: number;
    wrapped_cek: string;
    envelope: string;
  };
  const cek = await decryptV1(blob.wrapped_cek, itemKey);
  const envBytes = base64ToBytes(blob.envelope);
  const rawContent = await openV2Item(envBytes, cek);
  const openedShape = describeCborShape(rawContent);

  // 5. Open with Notchkey's real vault.ts helpers (calls openV2Content internally)
  const meta = await decryptLoginDetailMeta(cipher, userKey, { reprompt: false, viewPassword: true });
  const revealedPassword = await decryptLoginSecret(cipher, userKey, { kind: 'password' });
  const revealedField = await decryptLoginSecret(cipher, userKey, { kind: 'field', index: 0 });
  const revealedTotp = await decryptLoginTotpKey(cipher, userKey);

  const fieldChecks = {
    name: { got: meta.name, expected: EXPECTED.name, match: meta.name === EXPECTED.name },
    username: { got: meta.username, expected: EXPECTED.username, match: meta.username === EXPECTED.username },
    password: { match: revealedPassword === EXPECTED.password, gotLen: revealedPassword?.length ?? 0 },
    totp: { match: revealedTotp === EXPECTED.totp, gotLen: revealedTotp?.length ?? 0 },
    uri: {
      got: meta.uris[0]?.uri ?? null,
      expected: EXPECTED.uri,
      match: meta.uris[0]?.uri === EXPECTED.uri,
    },
    notes: { got: meta.notes, expected: EXPECTED.notes, match: meta.notes === EXPECTED.notes },
    hiddenField: {
      name: meta.customFields[0]?.name ?? null,
      kind: meta.customFields[0]?.kind ?? null,
      nameMatch: meta.customFields[0]?.name === EXPECTED.hiddenFieldName,
      valueMatch: revealedField === EXPECTED.hiddenFieldValue,
    },
  };

  // List every top-level key and typeData key, highlighting unknown keys Notchkey doesn't handle
  const topKeys = Array.from(rawContent.keys()).map(String);
  const typeDataVal = rawContent.get('typeData');
  const typeDataKeys = typeDataVal instanceof Map ? Array.from(typeDataVal.keys()).map(String) : [];

  const knownTop = new Set(['name', 'notes', 'typeData', 'fields', 'passwordHistory']);
  const knownLogin = new Set([
    'type',
    'username',
    'password',
    'passwordRevisionDate',
    'uris',
    'totp',
    'autofillOnPageLoad',
    'httpAuthenticationEnabled',
    'fido2Credentials',
  ]);
  const unknownTopKeys = topKeys.filter((k) => !knownTop.has(k));
  const unknownLoginKeys = typeDataKeys.filter((k) => !knownLogin.has(k));

  // 6. Tamper test A: flip 1 byte in envelope ciphertext
  const tamperedEnv = envBytes.slice();
  tamperedEnv[tamperedEnv.length - 2] ^= 0x01;
  let envTamperRefusedByOpenV2Item = false;
  try {
    await openV2Item(tamperedEnv, cek);
  } catch {
    envTamperRefusedByOpenV2Item = true;
  }
  const tamperedCipherEnv: RawCipher = {
    ...cipher,
    data: JSON.stringify({
      ...blob,
      envelope: Buffer.from(tamperedEnv).toString('base64'),
    }),
  };
  let envTamperRefusedByVault = false;
  try {
    await decryptLoginDetailMeta(tamperedCipherEnv, userKey, { reprompt: false, viewPassword: true });
  } catch {
    envTamperRefusedByVault = true;
  }

  // 7. Tamper test B: flip 1 byte in wrapped_cek ciphertext
  const cekParts = blob.wrapped_cek.slice(2).split('|');
  const cekCt = Buffer.from(cekParts[1], 'base64');
  cekCt[0] ^= 0x01;
  const tamperedWrappedCek = `2.${cekParts[0]}|${cekCt.toString('base64')}|${cekParts[2]}`;
  let cekTamperRefused = false;
  try {
    await decryptV1(tamperedWrappedCek, itemKey);
  } catch {
    cekTamperRefused = true;
  }

  const result = {
    userKeyVersion: userKey.version,
    cipherId: cipher.id,
    cipherKeyEncType: cipher.key.slice(0, 2),
    blobFormatVersion: blob.format_version,
    allFieldsMatched:
      fieldChecks.name.match &&
      fieldChecks.username.match &&
      fieldChecks.password.match &&
      fieldChecks.totp.match &&
      fieldChecks.uri.match &&
      fieldChecks.notes.match &&
      fieldChecks.hiddenField.nameMatch &&
      fieldChecks.hiddenField.valueMatch,
    fieldChecks,
    openedCborShape: openedShape,
    topKeys,
    typeDataKeys,
    unknownTopKeys,
    unknownLoginKeys,
    tamperTests: {
      envTamperRefusedByOpenV2Item,
      envTamperRefusedByVault,
      cekTamperRefused,
    },
  };

  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(path.join(OUT_DIR, 'notchkey-open-result.json'), JSON.stringify(result, null, 2) + '\n');
  console.log('notchkey-open-result:', JSON.stringify(result, null, 2));

  if (!result.allFieldsMatched) {
    process.exitCode = 1;
  }
  if (!envTamperRefusedByOpenV2Item || !envTamperRefusedByVault || !cekTamperRefused) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('verify-notchkey-open failed:', err);
  process.exit(1);
});
