import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthError,
  fetchPrelogin,
  fetchSync,
  NetworkError,
  refreshAccessToken,
  requestPasswordToken,
  ServerError,
} from '../src/api/client.js';

const SERVER = 'https://vault.example.test';
const JSON_HEADERS = { 'Content-Type': 'application/json' };
const TOO_SLOW = 'The server didn’t answer in time. Check the address, or your VPN.';

const signIn = (fetchImpl: typeof fetch, twoFactorCode?: string) =>
  requestPasswordToken(
    {
      serverUrl: SERVER,
      email: 'alice@example.test',
      passwordHash: 'hash',
      deviceId: 'dev-1',
      twoFactorCode,
    },
    fetchImpl,
  );

// Moves the fake clock second by second and reports when the promise settled, or null if it never did.
async function settle(p: Promise<unknown>, seconds: number) {
  let outcome: { at: number; error?: unknown; value?: unknown } | null = null;
  let at = 0;
  p.then(
    (value) => (outcome = { at, value }),
    (error: unknown) => (outcome = { at, error }),
  );
  const flush = async () => {
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  };
  await flush();
  while (!outcome && at < seconds) {
    at++;
    mock.timers.tick(1000);
    await flush();
  }
  return outcome as { at: number; error?: unknown; value?: unknown } | null;
}

function dripResponse(text: string, pieces: number, everyMs: number, thenStall = false): Response {
  const bytes = new TextEncoder().encode(text);
  const size = Math.ceil(bytes.length / pieces);
  let sent = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(ctrl) {
      return new Promise<void>((resolve) => {
        if (thenStall && sent > 0) return;
        setTimeout(() => {
          ctrl.enqueue(bytes.slice(sent, sent + size));
          sent += size;
          if (sent >= bytes.length) ctrl.close();
          resolve();
        }, everyMs);
      });
    },
  });
  return new Response(body, { headers: JSON_HEADERS });
}

describe('Every server request has a time limit', () => {
  beforeEach(() => mock.timers.enable({ apis: ['setTimeout'] }));
  afterEach(() => mock.timers.reset());

  const requests: [string, number, (f: typeof fetch) => Promise<unknown>][] = [
    ['prelogin', 15, (f) => fetchPrelogin(SERVER, 'alice@example.test', f)],
    ['sign-in', 25, (f) => signIn(f)],
    ['token refresh', 15, (f) => refreshAccessToken({ serverUrl: SERVER, refreshToken: 'r' }, f)],
    ['sync', 25, (f) => fetchSync(SERVER, 'a', f)],
  ];

  for (const [name, limit, run] of requests) {
    it(`${name}: a server that accepts and never answers ends after ${limit} s`, async () => {
      let signal: AbortSignal | null | undefined;
      const out = await settle(
        run((_url, init) => {
          signal = init?.signal;
          return new Promise<Response>(() => {});
        }),
        120,
      );
      assert.ok(out, `${name} never ended`);
      assert.ok(out.error instanceof NetworkError);
      assert.equal(out.error.message, TOO_SLOW);
      assert.equal(out.at, limit);
      assert.equal(signal?.aborted, true, 'the abandoned request must be cancelled');
    });

    it(`${name}: an answer that starts and then stops also ends`, async () => {
      const out = await settle(
        run(async () => dripResponse('{"some":"json"}', 3, 1000, true)),
        120,
      );
      assert.ok(out, `${name} never ended`);
      assert.ok(out.error instanceof NetworkError);
      assert.equal(out.error.message, TOO_SLOW);
    });
  }

  it('a slow, big sync is not cut off while data still arrives', async () => {
    const json = JSON.stringify({ ciphers: [{ id: 'c1' }] });
    const out = await settle(
      fetchSync(SERVER, 'a', async () => dripResponse(json, 10, 20_000)),
      400,
    );
    assert.ok(out && !out.error, 'sync was cut off');
    assert.ok(out.at >= 100, `expected a sync of 100 s or more, got ${out.at}`);
    assert.deepEqual(out.value, { ciphers: [{ id: 'c1' }] });
  });

  it('a small reply cannot be stretched by sending it bit by bit', async () => {
    const out = await settle(
      fetchPrelogin(SERVER, 'alice@example.test', async () =>
        dripResponse(JSON.stringify({ kdf: 0, kdfIterations: 600000 }), 10, 5_000),
      ),
      120,
    );
    assert.equal(out?.at, 15);
    assert.ok(out.error instanceof NetworkError);
  });
});

describe('Sign-in refusals say what really happened', () => {
  // The JSON shape Vaultwarden 1.38.0 uses for refusals (src/error.rs)
  const refusal = (message: string, status = 400): typeof fetch => async () =>
    new Response(
      JSON.stringify({
        message,
        errorModel: { message, object: 'error' },
        error: '',
        error_description: '',
        object: 'error',
      }),
      { status, headers: JSON_HEADERS },
    );
  // The shape of its version check (src/api/identity.rs)
  const versionRefusal = (error: string, description: string): typeof fetch => async () =>
    new Response(
      JSON.stringify({
        error,
        error_description: description,
        ErrorModel: { Message: description, Object: 'error' },
      }),
      { status: 400, headers: JSON_HEADERS },
    );

  const SSO =
    'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.';
  const VERIFY = 'Verify your email address with your server first, then try again.';
  const VERSION = 'This server needs a newer version of notchkey. Update notchkey, then try again.';
  const DISABLED = 'This account is disabled. Contact whoever runs your server.';
  const WRONG = 'Email or master password is wrong.';
  const UNKNOWN = 'The server refused the sign-in. Contact whoever runs your server.';

  const cases: [string, typeof fetch, typeof AuthError | typeof ServerError, string][] = [
    ['wrong password', refusal('Username or password is incorrect. Try again'), AuthError, WRONG],
    ['wrong password as 401', refusal('Username or password is incorrect. Try again', 401), AuthError, WRONG],
    ['disabled account', refusal('This user has been disabled'), AuthError, DISABLED],
    ['SSO only', refusal('SSO sign-in is required'), ServerError, SSO],
    ['unverified email', refusal('Please verify your email before trying again.'), ServerError, VERIFY],
    [
      'version too old',
      versionRefusal('invalid_client_version', 'Please update your app to continue using Bitwarden'),
      ServerError,
      VERSION,
    ],
    [
      'version missing',
      versionRefusal('version_header_missing', 'No client version header found, required to prevent encryption errors.'),
      ServerError,
      VERSION,
    ],
    ['password login turned off', refusal('Password login is disabled'), ServerError, UNKNOWN],
    ['two-step not enabled', refusal('Two-factor is not enabled'), ServerError, UNKNOWN],
    ['unknown refusal', refusal('Internal rule 42 at 172.18.0.1 said no'), ServerError, UNKNOWN],
    ['refusal without text', async () => new Response('{}', { status: 400, headers: JSON_HEADERS }), ServerError, UNKNOWN],
  ];

  for (const [name, fetchImpl, type, message] of cases) {
    it(name, async () => {
      await assert.rejects(
        () => signIn(fetchImpl),
        (err: unknown) => {
          assert.ok(err instanceof type, `got ${String(err)}`);
          assert.equal(err.message, message);
          return true;
        },
      );
    });
  }

  it('a refusal that is not about the code is not blamed on the code', async () => {
    await assert.rejects(
      () => signIn(refusal('SSO sign-in is required'), '123456'),
      (err: unknown) => err instanceof ServerError && err.message === SSO,
    );
    await assert.rejects(
      () => signIn(refusal('Please verify your email before trying again.'), '123456'),
      (err: unknown) => err instanceof ServerError && err.message === VERIFY,
    );
  });
});
