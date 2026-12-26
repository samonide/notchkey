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
const TOO_SLOW = 'No answer in time. Check the address, or your VPN.';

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

describe('Replies that are too big, too long or redirected', () => {
  beforeEach(() => mock.timers.enable({ apis: ['setTimeout'] }));
  afterEach(() => mock.timers.reset());

  const TOO_BIG = 'The server sent more data than expected, so notchkey stopped.';
  const TOO_LONG = 'Your vault took too long to download. Try again.';
  const MiB = 1024 * 1024;

  // Sends `chunk` again and again, and counts what was taken and whether the reader let go
  function endless(chunk: Uint8Array, everyMs = 0) {
    const seen = { bytes: 0, cancelled: false, signal: undefined as AbortSignal | null | undefined };
    const fetchImpl: typeof fetch = async (_url, init) => {
      seen.signal = init?.signal;
      return new Response(
        new ReadableStream<Uint8Array>(
          {
            async pull(ctrl) {
              if (everyMs) await new Promise((r) => setTimeout(r, everyMs));
              if (seen.cancelled) return;
              seen.bytes += chunk.length;
              ctrl.enqueue(chunk);
            },
            cancel() {
              seen.cancelled = true;
            },
          },
          { highWaterMark: 0 },
        ),
        { headers: JSON_HEADERS },
      );
    };
    return { seen, fetchImpl };
  }

  const requests: [string, number, (f: typeof fetch) => Promise<unknown>][] = [
    ['prelogin', 1, (f) => fetchPrelogin(SERVER, 'alice@example.test', f)],
    ['sign-in', 1, (f) => signIn(f)],
    ['token refresh', 1, (f) => refreshAccessToken({ serverUrl: SERVER, refreshToken: 'r' }, f)],
    ['sync', 64, (f) => fetchSync(SERVER, 'a', f)],
  ];

  for (const [name, capMiB, run] of requests) {
    it(`${name}: stops reading after ${capMiB} MiB`, async () => {
      const chunk = new Uint8Array((capMiB * MiB) / 16);
      const { seen, fetchImpl } = endless(chunk);
      // Without a cap this would go on forever, so the test server gives up at twice the size
      const limited: typeof fetch = async (url, init) => {
        const res = await fetchImpl(url, init);
        const reader = res.body!.getReader();
        return new Response(
          new ReadableStream<Uint8Array>(
            {
              async pull(ctrl) {
                if (seen.bytes >= 2 * capMiB * MiB) return ctrl.close();
                const { value } = await reader.read();
                if (value) ctrl.enqueue(value);
              },
              cancel: () => reader.cancel(),
            },
            { highWaterMark: 0 },
          ),
          { headers: JSON_HEADERS },
        );
      };
      await assert.rejects(run(limited), (err: unknown) => {
        assert.ok(err instanceof ServerError, `got ${String(err)}`);
        assert.equal(err.message, TOO_BIG);
        return true;
      });
      assert.ok(seen.bytes <= capMiB * MiB + chunk.length, `read ${seen.bytes} bytes`);
      assert.equal(seen.cancelled, true, 'the reader was not closed');
      assert.equal(seen.signal?.aborted, true, 'the request was not cancelled');
    });
  }

  it('sync: a server that keeps dripping data is stopped after 4 minutes', async () => {
    const { seen, fetchImpl } = endless(new Uint8Array(1), 20_000);
    const out = await settle(fetchSync(SERVER, 'a', fetchImpl), 600);
    assert.ok(out, 'sync never ended');
    assert.equal(out.at, 240);
    assert.ok(out.error instanceof ServerError, `got ${String(out.error)}`);
    assert.equal(out.error.message, TOO_LONG);
    assert.equal(seen.signal?.aborted, true);
  });

  it('nothing keeps running after a time limit, even if data arrives at that very moment', async () => {
    let cancelled = false;
    let give: (r: { done: false; value: Uint8Array }) => void = () => {};
    let reads = 0;
    const reader = {
      read: () => {
        reads++;
        return new Promise((r) => (give = r));
      },
      cancel: async () => {
        cancelled = true;
      },
    };
    let touched = 0;
    // Ignores the abort signal, like a reader that already has the next piece buffered
    const fetchImpl = (async () => ({
      status: 200,
      type: 'basic',
      headers: new Headers(JSON_HEADERS),
      body: { getReader: () => reader },
    })) as unknown as typeof fetch;
    const out = await settle(fetchSync(SERVER, 'a', fetchImpl, () => touched++), 60);
    assert.ok(out?.error instanceof NetworkError);
    assert.equal(cancelled, true, 'the reader was not closed');

    const timers = mock.method(globalThis, 'setTimeout');
    const before = { reads, touched };
    give({ done: false, value: new Uint8Array(1) });
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    assert.equal(timers.mock.callCount(), 0, 'a new timer was started');
    assert.deepEqual({ reads, touched }, before, 'it kept reading');
    timers.mock.restore();
  });

  const REDIRECTED = 'That address redirects somewhere else. Enter your server’s final address.';
  const targets: [string, string][] = [
    ['another host', 'https://other.example.test/x'],
    ['the same host without encryption', 'http://vault.example.test/x'],
    ['the same host', 'https://vault.example.test/x'],
  ];
  for (const [where, location] of targets) {
    for (const status of [301, 302, 307, 308]) {
      it(`a ${status} to ${where} is never followed`, async () => {
        for (const [name, , run] of requests) {
          const sentTo: string[] = [];
          // Behaves like fetch: follows on its own unless told not to
          const following: typeof fetch = async (input, init) => {
            sentTo.push(String(input));
            if (init?.redirect === 'manual') {
              return new Response(null, { status, headers: { Location: location } });
            }
            sentTo.push(location);
            return new Response('{}', { headers: JSON_HEADERS });
          };
          await assert.rejects(run(following), (err: unknown) => {
            assert.ok(err instanceof ServerError, `${name}: got ${String(err)}`);
            assert.equal(err.message, REDIRECTED);
            return true;
          });
          assert.equal(sentTo.length, 1, `${name}: something was sent to ${sentTo[1]}`);
        }
      });
    }
  }

  it('no request uses the browser cache', async () => {
    for (const [name, , run] of requests) {
      let cache: string | undefined;
      await run(async (_url, init) => {
        cache = init?.cache;
        return new Response('{}', { headers: JSON_HEADERS });
      }).catch(() => {});
      assert.equal(cache, 'no-store', name);
    }
  });

  it('a browser hides where a redirect goes, and it is still recognised', async () => {
    const opaque = { type: 'opaqueredirect', status: 0, headers: new Headers(), body: null };
    await assert.rejects(
      signIn((async () => opaque) as unknown as typeof fetch),
      (err: unknown) => err instanceof ServerError && err.message === REDIRECTED,
    );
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
