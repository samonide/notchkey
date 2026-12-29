import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { makePasskey, officialCli, registerRealAccount, startTls } from '../../scripts/qa/real-accounts.mjs';
const URL_ = 'http://127.0.0.1:8080';
await esbuild.build({ stdin: { contents: ['crypto/bytes','crypto/kdf','crypto/enc-v1','crypto/cose','crypto/vault','api/client'].map((m)=>`export * from './src/${m}.ts';`).join('\n')+`\nexport * from './tests/v2-account-keys.ts';`, resolveDir: process.cwd(), loader: 'ts' }, bundle: true, format: 'esm', platform: 'node', packages: 'external', outfile: 'out/cap.mjs' });
const app = await import(process.cwd() + '/out/cap.mjs');
for (let i = 0; i < 60; i++) { try { if ((await fetch(URL_ + '/alive')).ok) break; } catch {} await new Promise((r) => setTimeout(r, 500)); }
let calls = [];
const tls = await startTls(URL_, 8443, (c) => calls.push(c));
const show = (label, v) => console.log(`\n### ${label}\n` + JSON.stringify(v, (k, x) => x instanceof Map ? Object.fromEntries(x) : x, 1));
for (const v2 of [false, true]) {
  const tag = v2 ? 'V2' : 'V1';
  const acct = { email: `cap-${tag.toLowerCase()}@example.test`, password: 'MadeUpCapture!2026', kdf: { kdf: 0, iterations: 600000 }, v2 };
  const { rawUserKey, masterPasswordHash } = await registerRealAccount(app, URL_, acct);
  const cli = await officialCli(tls, acct);
  const pk = await makePasskey('cap.example.test');
  const base = { organizationId: null, folderId: null, type: 1, name: 'Captured', notes: 'line1\nline2', favorite: true, reprompt: 0,
    fields: [{ name: 'pin', value: '1111', type: 1 }, { name: 'yes', value: 'true', type: 2 }, { name: 'link', value: null, type: 3, linkedId: 100 }],
    login: { uris: [{ uri: 'https://a.example.test/x', match: null }, { uri: 'https://b.example.test', match: 1 }], username: 'alice', password: 'old-one', totp: 'JBSWY3DPEHPK3PXP', fido2Credentials: [pk.credential] } };
  calls = [];
  const made = await cli.create(base);
  show(`${tag} CLI create answer`, made);
  const post = calls.find((c) => c.method === 'POST');
  const body = JSON.parse(post.body);
  show(`${tag} POST body`, body);
  console.log(tag, 'passkey kept by CLI:', Boolean(made.login.fido2Credentials?.length));
  const back = await cli.item(made.id);
  if (back.login.fido2Credentials?.length) console.log(tag, 'passkey signs after round trip:', await pk.verify(back.login.fido2Credentials[0]));
  // decode
  const open = async (b) => {
    const user = { version: v2 ? 2 : 1, rawKey: rawUserKey };
    const itemKey = b.key.startsWith('7.') ? await app.decryptV2LegacyKey(app.base64ToBytes(b.key.slice(2)), rawUserKey) : await app.decryptV1(b.key, rawUserKey);
    if (b.data) { const d = JSON.parse(b.data); return app.openV2Item(app.base64ToBytes(d.envelope), await app.decryptV1(d.wrapped_cek, itemKey)); }
    const walk = async (x) => typeof x === 'string' && /^2\./.test(x) ? app.decryptV1String(x, itemKey) : Array.isArray(x) ? Promise.all(x.map(walk)) : x && typeof x === 'object' ? Object.fromEntries(await Promise.all(Object.entries(x).map(async ([k, y]) => [k, k === 'key' ? '(key)' : await walk(y)]))) : x;
    return walk(b);
  };
  show(`${tag} POST opened`, await open(body));
  calls = [];
  let cur = back;
  for (let i = 1; i <= 7; i++) { cur.login.password = `new-${i}`; if (i === 2) cur.fields[0].value = '2222'; cur = await cli.edit(cur); cur = await cli.item(cur.id); }
  const puts = calls.filter((c) => c.method === 'PUT').map((c) => JSON.parse(c.body));
  show(`${tag} PUT 2 opened`, await open(puts[1]));
  show(`${tag} PUT 7 body keys`, Object.keys(puts[6]));
  show(`${tag} PUT 7 opened`, await open(puts[6]));
  // empty parts
  calls = [];
  const bare = await cli.create({ type: 1, name: 'Bare', notes: null, login: { username: null, password: null, totp: null, uris: [] }, fields: [], reprompt: 0 });
  show(`${tag} bare POST opened`, await open(JSON.parse(calls.find((c) => c.method === 'POST').body)));
  fs.writeFileSync('/tmp/att.txt', 'attachment bytes');
  try { await cli.run('create', 'attachment', '--file', '/tmp/att.txt', '--itemid', made.id); console.log(tag, 'attachment made'); } catch (e) { console.log(tag, 'attachment failed', String(e.stderr || e).slice(0, 300)); }
  const tok = await app.requestPasswordToken({ serverUrl: URL_, email: acct.email, passwordHash: masterPasswordHash, deviceId: crypto.randomUUID() });
  const get = async (p) => (await fetch(URL_ + p, { headers: { Authorization: `Bearer ${tok.accessToken}` } })).json();
  const [one, sync, profile] = [await get(`/api/ciphers/${made.id}`), await get('/api/sync'), await get('/api/accounts/profile')];
  const same = sync.ciphers.find((c) => c.id === made.id);
  console.log(tag, 'item GET equals sync item:', JSON.stringify(one) === JSON.stringify(same), Object.keys(one).filter((k) => JSON.stringify(one[k]) !== JSON.stringify(same[k])));
  if (!v2) show('V1 GET raw', one);
  console.log(tag, 'profile = sync profile:', ['id', 'key', 'privateKey', 'accountKeys'].map((k) => [k, Boolean(profile[k]) && JSON.stringify(profile[k]) === JSON.stringify(sync.profile[k])]).join(' '));
  cli.close();
}
tls.close();
