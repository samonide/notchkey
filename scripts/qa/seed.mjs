// Minimal Vaultwarden 1.38.0 helpers used by scripts/test-storage-recovery.mjs.
// Made-up accounts only. Never logs secrets or tokens.
import crypto from 'node:crypto';

export const KDF = {
  pbkdf2: { kdf: 0, iterations: 600000 },
};

function assert(cond, msg) {
  if (!cond) throw new Error('Assertion failed: ' + msg);
}

function fetchT(url, init = {}) {
  return fetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(20000) });
}

function normalizeBase(url) {
  return String(url).replace(/\/+$/, '');
}

export async function waitForServer(url, timeoutMs = 60000) {
  const base = normalizeBase(url);
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetchT(base + '/alive', { signal: AbortSignal.timeout(3000) });
      if (res.ok) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error('Vaultwarden did not become ready');
}

export async function changeMasterPassword(app, vwUrl, acct, newPassword) {
  const base = normalizeBase(vwUrl);
  const prelogin = await app.fetchPrelogin(base, acct.email);
  const oldMk = await app.deriveMasterKey(acct.password, acct.email, prelogin);
  const oldStretched = await app.stretchMasterKey(oldMk);
  const oldLoginHash = await app.hashMasterPassword(oldMk, acct.password);
  const tok = await app.requestPasswordToken({
    serverUrl: base,
    email: acct.email,
    passwordHash: oldLoginHash,
    deviceId: crypto.randomUUID(),
  });
  const userKey = await app.unwrapUserKey(tok.wrappedUserKey, oldStretched);
  const newMk = await app.deriveMasterKey(newPassword, acct.email, prelogin);
  const newStretched = await app.stretchMasterKey(newMk);
  const newLoginHash = await app.hashMasterPassword(newMk, newPassword);
  const newWrappedKey = await app.encryptV1(userKey.rawKey, newStretched);
  const res = await fetchT(base + '/api/accounts/password', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + tok.accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      masterPasswordHash: oldLoginHash,
      newMasterPasswordHash: newLoginHash,
      key: newWrappedKey,
    }),
  });
  assert(res.ok, 'POST /api/accounts/password failed with status ' + res.status);
  return newPassword;
}

export async function adminUser(vwUrl, email, action = null) {
  const base = normalizeBase(vwUrl);
  const res = await fetchT(base + '/admin/users/by-mail/' + encodeURIComponent(email));
  assert(res.ok, 'admin get user failed with status ' + res.status);
  const user = await res.json();
  const id = user.id ?? user.Id;
  assert(id, 'admin user response missing id');
  if (!action) return user;
  const act = await fetchT(base + '/admin/users/' + encodeURIComponent(id) + '/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  assert(act.ok, 'admin ' + action + ' failed with status ' + act.status);
  return true;
}
