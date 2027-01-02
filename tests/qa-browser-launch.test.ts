import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ChildProcess } from 'node:child_process';
import type * as BrowserModule from '../scripts/qa/browser.mjs';

const { CHROME_READY_RE, FIREFOX_READY_RE, launchWithReadyUrl, sanitizeStderrTail } = (await import(
  pathToFileURL(path.resolve(process.cwd(), 'scripts/qa/browser.mjs')).href
)) as typeof BrowserModule;

interface FakeProc extends EventEmitter {
  stdout: PassThrough;
  stderr: PassThrough;
  exitCode: number | null;
  signalCode: NodeJS.Signals | null;
  killedSignals: string[];
  kill: (signal?: NodeJS.Signals) => boolean;
}

function makeFakeProc(onKill?: (proc: FakeProc, signal: NodeJS.Signals) => void): FakeProc {
  const proc = new EventEmitter() as FakeProc;
  proc.stdout = new PassThrough();
  proc.stderr = new PassThrough();
  proc.exitCode = null;
  proc.signalCode = null;
  proc.killedSignals = [];
  proc.kill = (signal: NodeJS.Signals = 'SIGTERM') => {
    proc.killedSignals.push(signal);
    if (onKill) {
      onKill(proc, signal);
    } else {
      proc.signalCode = signal;
      queueMicrotask(() => {
        proc.emit('exit', null, signal);
        proc.stderr.end();
        proc.emit('close', null, signal);
      });
    }
    return true;
  };
  return proc;
}

describe('qa browser launcher hardening', () => {
  it('fails immediately on early exit with exit code and stderr tail instead of hanging until timeout', async () => {
    const start = Date.now();
    await assert.rejects(
      launchWithReadyUrl({
        label: 'Chromium',
        command: 'fake-chrome',
        args: ['--user-data-dir=/tmp/profile'],
        readyRe: CHROME_READY_RE,
        timeoutMs: 20_000,
        maxAttempts: 1,
        spawnFn: () => {
          const proc = makeFakeProc();
          queueMicrotask(() => {
            proc.stderr.write('crash: sandbox init failed\n');
            proc.exitCode = 42;
            proc.emit('exit', 42, null);
            proc.stderr.end();
            proc.emit('close', 42, null);
          });
          return proc as unknown as ChildProcess;
        },
      }),
      (err: Error) => {
        assert.match(err.message, /Chromium did not start/);
        assert.match(err.message, /attempt 1\/1/);
        assert.match(err.message, /exited early \(code=42, signal=null\)/);
        assert.match(err.message, /crash: sandbox init failed/);
        return true;
      },
    );
    assert.ok(Date.now() - start < 2_000, 'must fail promptly instead of waiting for timeoutMs');
  });

  it('captures stderr written just between exit and close', async () => {
    await assert.rejects(
      launchWithReadyUrl({
        label: 'Chromium',
        command: 'fake-chrome',
        args: [],
        readyRe: CHROME_READY_RE,
        timeoutMs: 5_000,
        maxAttempts: 1,
        spawnFn: () => {
          const proc = makeFakeProc();
          queueMicrotask(() => {
            proc.exitCode = 7;
            proc.emit('exit', 7, null);
            setTimeout(() => {
              proc.stderr.write('late stderr line\n');
              proc.stderr.end();
              proc.emit('close', 7, null);
            }, 15);
          });
          return proc as unknown as ChildProcess;
        },
      }),
      /late stderr line/,
    );
  });

  it('does not retry on non-retryable spawn errors like ENOENT', async () => {
    let calls = 0;
    await assert.rejects(
      launchWithReadyUrl({
        label: 'Chromium',
        command: 'missing-chrome',
        args: [],
        readyRe: CHROME_READY_RE,
        timeoutMs: 5_000,
        maxAttempts: 2,
        spawnFn: () => {
          calls++;
          const proc = makeFakeProc();
          queueMicrotask(() => {
            const err = Object.assign(new Error('spawn missing-chrome ENOENT'), { code: 'ENOENT' });
            proc.emit('error', err);
          });
          return proc as unknown as ChildProcess;
        },
      }),
      (err: Error) => {
        assert.match(err.message, /attempt 1\/2/);
        assert.match(err.message, /spawn error ENOENT/);
        return true;
      },
    );
    assert.equal(calls, 1);
  });

  it('kills a timed-out process, waits for exit, and retries once with the same args', async () => {
    const seenArgs: string[][] = [];
    const events: string[] = [];
    let attempt = 0;

    const { wsUrl } = await launchWithReadyUrl({
      label: 'Chromium',
      command: 'fake-chrome',
      args: ['--user-data-dir=/tmp/shared-profile'],
      readyRe: CHROME_READY_RE,
      timeoutMs: 80,
      maxAttempts: 2,
      retryDelayMs: 0,
      spawnFn: (_cmd, args) => {
        attempt++;
        seenArgs.push([...args]);
        events.push(`spawn-${attempt}`);
        if (attempt === 1) {
          return makeFakeProc((proc, signal) => {
            events.push(`kill-1-${signal}`);
            setTimeout(() => {
              proc.signalCode = signal;
              events.push('exit-1');
              proc.emit('exit', null, signal);
              proc.stderr.end();
              proc.emit('close', null, signal);
            }, 25);
          }) as unknown as ChildProcess;
        }
        const proc = makeFakeProc();
        queueMicrotask(() => {
          proc.stderr.write('DevTools listening on ws://127.0.0.1:9222/devtools/browser/ok\n');
        });
        return proc as unknown as ChildProcess;
      },
    });

    assert.equal(wsUrl, 'ws://127.0.0.1:9222/devtools/browser/ok');
    assert.equal(attempt, 2);
    assert.deepEqual(events, ['spawn-1', 'kill-1-SIGKILL', 'exit-1', 'spawn-2']);
    assert.deepEqual(seenArgs, [
      ['--user-data-dir=/tmp/shared-profile'],
      ['--user-data-dir=/tmp/shared-profile'],
    ]);
  });

  it('reports prior attempt reason when retries are exhausted and works for Firefox BiDi output', async () => {
    let attempt = 0;
    await assert.rejects(
      launchWithReadyUrl({
        label: 'Firefox BiDi',
        command: 'fake-firefox',
        args: [],
        readyRe: FIREFOX_READY_RE,
        timeoutMs: 50,
        maxAttempts: 2,
        retryDelayMs: 0,
        spawnFn: () => {
          attempt++;
          const proc = makeFakeProc();
          if (attempt === 2) {
            queueMicrotask(() => {
              proc.stderr.write('ff: profile locked\n');
              proc.exitCode = 1;
              proc.emit('exit', 1, null);
              proc.stderr.end();
              proc.emit('close', 1, null);
            });
          }
          return proc as unknown as ChildProcess;
        },
      }),
      (err: Error) => {
        assert.match(err.message, /Firefox BiDi did not start/);
        assert.match(err.message, /attempt 2\/2/);
        assert.match(err.message, /exited early \(code=1, signal=null\)/);
        assert.match(err.message, /prior attempt timed out after 50ms/);
        assert.match(err.message, /ff: profile locked/);
        return true;
      },
    );

    const ff = await launchWithReadyUrl({
      label: 'Firefox BiDi',
      command: 'fake-firefox',
      args: [],
      readyRe: FIREFOX_READY_RE,
      timeoutMs: 500,
      maxAttempts: 1,
      spawnFn: () => {
        const proc = makeFakeProc();
        queueMicrotask(() => {
          proc.stderr.write('WebDriver BiDi listening on ws://127.0.0.1:9333\n');
        });
        return proc as unknown as ChildProcess;
      },
    });
    assert.equal(ff.wsUrl, 'ws://127.0.0.1:9333');
  });

  it('keeps stdout and stderr flowing after readiness and waits for whitespace on chunk-split URLs', async () => {
    let created: FakeProc | null = null;
    let stderrResumedAfterDetach = 0;
    let detached = false;
    const { proc, wsUrl } = await launchWithReadyUrl({
      label: 'Chromium',
      command: 'fake-chrome',
      args: [],
      readyRe: CHROME_READY_RE,
      timeoutMs: 2_000,
      maxAttempts: 1,
      spawnFn: () => {
        const fake = makeFakeProc();
        const origRemoveListener = fake.stderr.removeListener.bind(fake.stderr);
        fake.stderr.removeListener = (event: string | symbol, listener: (...args: any[]) => void) => {
          if (event === 'data') detached = true;
          return origRemoveListener(event, listener);
        };
        const origResume = fake.stderr.resume.bind(fake.stderr);
        fake.stderr.resume = () => {
          if (detached) stderrResumedAfterDetach++;
          return origResume();
        };
        created = fake;
        queueMicrotask(() => {
          fake.stderr.write('DevTools listening on ws://127.0.0.1:9222');
          setTimeout(() => {
            fake.stderr.write('/devtools/browser/split\n');
          }, 15);
        });
        return fake as unknown as ChildProcess;
      },
    });

    assert.equal(wsUrl, 'ws://127.0.0.1:9222/devtools/browser/split');
    assert.equal(proc, created);
    assert.equal(stderrResumedAfterDetach, 1, 'must resume stderr after detaching startup listener');
    assert.equal(created!.stdout.readableFlowing, true);
    assert.equal(created!.stderr.readableFlowing, true);

    const ffSplit = await launchWithReadyUrl({
      label: 'Firefox BiDi',
      command: 'fake-firefox',
      args: [],
      readyRe: FIREFOX_READY_RE,
      timeoutMs: 2_000,
      maxAttempts: 1,
      spawnFn: () => {
        const fake = makeFakeProc();
        queueMicrotask(() => {
          fake.stderr.write('WebDriver BiDi listening on ws://127.0.0.1:9333');
          setTimeout(() => {
            fake.stderr.write('/session\n');
          }, 15);
        });
        return fake as unknown as ChildProcess;
      },
    });
    assert.equal(ffSplit.wsUrl, 'ws://127.0.0.1:9333/session');
  });

  it('sanitizes secrets, strips control characters, and bounds stderr tail length', () => {
    const raw =
      'head-' +
      'x'.repeat(800) +
      '\x1b\x07 Bearer super-secret-jwt token=abc123 password="my pass" secret=xyz api_key=key99 cookie: sid=1\ntail';
    const cleaned = sanitizeStderrTail(raw, 120);
    assert.ok(cleaned.length <= 120, `expected <= 120 chars, got ${cleaned.length}`);
    assert.equal(cleaned.startsWith('...'), true);
    assert.equal(cleaned.includes('super-secret-jwt'), false);
    assert.equal(cleaned.includes('abc123'), false);
    assert.equal(cleaned.includes('my pass'), false);
    assert.equal(cleaned.includes('xyz'), false);
    assert.equal(cleaned.includes('key99'), false);
    assert.equal(cleaned.includes('sid=1'), false);
    assert.equal(cleaned.includes('\x07'), false);
    assert.equal(cleaned.includes('\x1b'), false);
    assert.match(cleaned, /\[REDACTED\]/);
    assert.match(cleaned, /tail$/);
  });
});
