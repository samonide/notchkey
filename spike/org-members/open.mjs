// Opens every captured sync answer with the product's own src/crypto code.
// Prints shapes and yes/no only. DATA_DIR = captured files, writes proof.json next to them.
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const DIR = path.resolve(process.env.DATA_DIR);
const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'open-')), 'app.mjs');
await esbuild.build({ stdin: { contents: ['bytes', 'kdf', 'enc-v1', 'cose', 'vault'].map((m) => `export * from './src/crypto/${m}.ts';`).join('\n'), resolveDir: ROOT, loader: 'ts' }, bundle: true, format: 'esm', platform: 'node', outfile: out });
const app = await import(pathToFileURL(out));
const read = (n) => JSON.parse(fs.readFileSync(path.join(DIR, n), 'utf8'));
const creds = read('creds.json'); const expected = read('expected.json');
const type = (s) => (s == null ? null : typeof s === 'string' && /^\d+\./.test(s) ? s.split('.')[0] + '.' : typeof s);
const refused = async (fn) => { try { await fn(); return 'OPENED'; } catch (e) { return `refused (${e.message || e.name})`; } };

async function rsa(enc, pkcs8) {
  const hash = { 3: 'SHA-256', 4: 'SHA-1' }[enc.split('.')[0]];
  const k = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash }, false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, k, app.base64ToBytes(enc.slice(2))));
}
const shape = (c) => ({ key: type(c.key), name: type(c.name), username: type(c.login?.username), password: type(c.login?.password), totp: type(c.login?.totp), uri: type(c.login?.uris?.[0]?.uri), uriChecksum: type(c.login?.uris?.[0]?.uriChecksum), dataIsSealed: typeof c.data === 'string' && c.data.includes('envelope'), fields: Object.keys(c).sort().join(','), loginFields: Object.keys(c.login || {}).sort().join(',') });

const proof = {};
for (const f of fs.readdirSync(DIR).filter((n) => /^sync-.*\.json$/.test(n)).sort()) {
  const who = /^sync-((?:owner|member)-(?:old|new))/.exec(f)[1]; const u = creds[who]; const s = read(f); const p = s.profile;
  const r = (proof[f] = { items: [] });
  try {
    const un = s.userDecryption?.masterPasswordUnlock; const k = un?.kdf;
    const kdf = !k || k.kdfType === 0 ? { kdf: 0, iterations: k?.iterations ?? 600000 } : { kdf: 1, iterations: k.iterations, memory: k.memory, parallelism: k.parallelism };
    const user = await app.unwrapUserKey(p.key, await app.stretchMasterKey(await app.deriveMasterKey(u.password, un?.salt || u.email, kdf)));
    r.account = `V${user.version}`; r.userKeyLength = user.rawKey.length; r.privateKey = type(p.privateKey);
    r.accountKeysSame = p.accountKeys ? p.accountKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey === p.privateKey : null;
    r.signed = Boolean(p.accountKeys?.signatureKeyPair); r.securityState = Boolean(p.accountKeys?.securityState);
    const pk = p.privateKey.startsWith('7.') ? await app.decryptV2(app.base64ToBytes(p.privateKey.slice(2)), user.rawKey) : await app.decryptV1(p.privateKey, user.rawKey);
    r.privateKeyOpened = pk.length > 1000;
    const keys = {}; r.orgs = [];
    for (const o of p.organizations) { const e = { status: o.status, enabled: o.enabled, type: o.type, key: type(o.key) }; if (o.key) { keys[o.id] = await rsa(o.key, pk); e.keyLength = keys[o.id].length; } r.orgs.push(e); }
    r.collections = await Promise.all(s.collections.map(async (c) => ({ name: await app.decryptV1String(c.name, keys[c.organizationId]).catch(() => 'CLOSED'), readOnly: c.readOnly, hidePasswords: c.hidePasswords, manage: c.manage })));
    for (const c of s.ciphers) {
      const shared = Boolean(c.organizationId); const key = shared ? { version: 1, rawKey: keys[c.organizationId] } : user; const it = { shared, shape: shape(c) };
      try {
        const m = await app.decryptLoginDetailMeta(c, key, { reprompt: false, viewPassword: c.viewPassword !== false });
        const e = expected[m.name]; const pw = await app.decryptLoginSecret(c, key, { kind: 'password' });
        Object.assign(it, { name: m.name, madeWith: e?.madeWith, nameUserUri: Boolean(e) && m.username === e.username && m.uris[0]?.uri === e.uri, uriChecksumOk: m.omittedUriCount === 0, password: pw === null ? 'not sent' : pw === e?.password ? 'right' : 'WRONG' });
        if (e?.totp) { it.totp = (await app.decryptLoginTotpKey(c, key)) === e.totp; it.hiddenField = (await app.decryptLoginSecret(c, key, { kind: 'field', index: 0 }).catch(() => null)) === e.hidden; }
      } catch (e) { it.error = e.message || e.name; }
      it.rights = { edit: c.edit, viewPassword: c.viewPassword, permissions: c.permissions, collections: c.collectionIds?.length };
      if (shared) {
        it.personalKeyProductPath = await refused(() => app.decryptLoginDetailMeta(c, user, { reprompt: false, viewPassword: true }));
        // Skip the product's version guard and try the raw key material too.
        it.personalKeyRaw = await refused(() => app.decryptV1(c.key || c.name, user.rawKey));
        it.personalKeyRawFirst64 = await refused(() => app.decryptV1(c.key || c.name, user.rawKey.slice(0, 64)));
      } else { const ok = Object.values(keys)[0]; if (ok) it.orgKeyOnPersonal = await refused(() => app.decryptLoginDetailMeta(c, { version: 1, rawKey: ok }, { reprompt: false, viewPassword: true })); }
      r.items.push(it);
    }
  } catch (e) { r.error = e.message || e.name; }
  console.log(`\n${f}: ${r.error ? 'ERROR ' + r.error : ''} account=${r.account} privateKey=${r.privateKey} opened=${r.privateKeyOpened} signed=${r.signed} orgs=${JSON.stringify(r.orgs)}`);
  console.log(`  collections=${JSON.stringify(r.collections)}`);
  for (const i of r.items) { const { fields, loginFields, ...sh } = i.shape; console.log(`  ${i.error ? 'CLOSED ' + i.error : 'OPEN'} ${i.name} [${i.madeWith}] shared=${i.shared} ok=${i.nameUserUri} checksum=${i.uriChecksumOk} pw=${i.password} totp=${i.totp} hidden=${i.hiddenField} rights=${JSON.stringify(i.rights)}\n    shape=${JSON.stringify(sh)}${i.shared ? `\n    personal key: ${i.personalKeyProductPath}; raw: ${i.personalKeyRaw}; raw 64: ${i.personalKeyRawFirst64}` : `\n    org key on personal item: ${i.orgKeyOnPersonal}`}`); }
}
fs.writeFileSync(path.join(DIR, 'proof.json'), JSON.stringify(proof, null, 2) + '\n');
