import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { GeneratorOptions } from '../src/core/generator.js';
import { GeneratorSession } from '../src/popup/generator-session.js';
import {
  mayShowVaultItems,
  resolveCoreLockedAction,
  shouldKeepViewOnSync,
} from '../src/popup/home-helpers.js';
import type { BgGeneratorResponse } from '../src/types/messages.js';

type Answer = BgGeneratorResponse | null;

const good = (value: string): Answer => ({ ok: true, value });
const broken: Answer = { ok: false, reason: 'core_failed', error: 'Generator failed' };
const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

function setup(opts?: { clipboard?: (text: string) => Promise<void> }) {
  const calls: Array<{
    options: GeneratorOptions;
    answer: (a: Answer) => void;
    interrupt: () => void;
  }> = [];
  const clipboard: string[] = [];
  const seen: string[] = [];
  const session: GeneratorSession = new GeneratorSession({
    send: (options) =>
      new Promise<Answer>((resolve, reject) => {
        calls.push({ options, answer: resolve, interrupt: () => reject(new Error('stopped')) });
      }),
    writeClipboard:
      opts?.clipboard ??
      (async (text) => {
        clipboard.push(text);
      }),
    onChange: () => {
      seen.push(session.value);
    },
  });
  return { session, calls, clipboard, seen };
}

describe('Password generator screen', () => {
  it('starts with 20 random characters, and 5 words', async () => {
    const { session, calls } = setup();
    void session.request();
    void session.choose({ kind: 'words' });
    assert.deepEqual(calls.map((c) => c.options), [
      { kind: 'random', length: 20, caps: true, num: true, sym: true },
      { kind: 'words', words: 5, caps: true, num: true },
    ]);
  });

  it('drops a late answer after an option change', async () => {
    const { session, calls, seen } = setup();
    void session.request();
    void session.choose({ length: 32 });
    calls[1]!.answer(good('new-answer'));
    await settle();
    calls[0]!.answer(good('old-answer'));
    await settle();
    assert.equal(session.value, 'new-answer');
    assert.ok(!seen.includes('old-answer'));
  });

  it('a fast slider drag never shows or copies anything but the last result', async () => {
    const { session, calls, clipboard, seen } = setup();
    for (let length = 8; length <= 64; length++) {
      void session.choose({ length });
      assert.equal(session.value, '');
      assert.equal(await session.copy(), 'dropped');
    }
    assert.equal(calls.length, 57);
    for (const [i, call] of calls.entries()) call.answer(good(`result-${i}`));
    await settle();
    assert.equal(session.value, 'result-56');
    assert.deepEqual(new Set(seen.filter(Boolean)), new Set(['result-56']));
    assert.equal(await session.copy(), 'copied');
    assert.deepEqual(clipboard, ['result-56']);
  });

  it('removes the shown result as soon as an option changes', async () => {
    const { session, calls } = setup();
    void session.request();
    calls[0]!.answer(good('first'));
    await settle();
    assert.equal(session.value, 'first');
    void session.choose({ sym: false });
    assert.equal(session.value, '');
    assert.equal(session.status, 'loading');
  });

  it('Back or lock during a request leaves nothing behind, and keeps the options', async () => {
    const { session, calls, seen } = setup();
    void session.choose({ length: 41 });
    session.close();
    calls[0]!.answer(good('too-late'));
    await settle();
    assert.equal(session.status, 'idle');
    assert.equal(session.value, '');
    assert.ok(!seen.includes('too-late'));
    assert.equal(session.choices.length, 41);
  });

  it('shows an engine failure, then Try again makes a new one', async () => {
    const { session, calls } = setup();
    void session.request();
    calls[0]!.answer(good('before'));
    await settle();
    void session.request();
    calls[1]!.answer(broken);
    await settle();
    assert.equal(session.status, 'error');
    assert.equal(session.value, '');
    assert.equal(await session.copy(), 'dropped');
    void session.request();
    calls[2]!.answer(good('after'));
    await settle();
    assert.equal(session.status, 'ready');
    assert.equal(session.value, 'after');
  });

  it('asks once more when the background was stopped, then reports the failure', async () => {
    const { session, calls } = setup();
    void session.request();
    calls[0]!.interrupt();
    await settle();
    assert.equal(calls.length, 2);
    calls[1]!.answer(good('woken'));
    await settle();
    assert.equal(session.value, 'woken');

    void session.request();
    calls[2]!.interrupt();
    await settle();
    calls[3]!.answer(null);
    await settle();
    assert.equal(calls.length, 4);
    assert.equal(session.status, 'error');
  });

  it('does not ask again for a request that is already out of date', async () => {
    const { session, calls } = setup();
    void session.request();
    session.close();
    calls[0]!.interrupt();
    await settle();
    assert.equal(calls.length, 1);
    assert.equal(session.status, 'idle');
  });

  it('treats an empty or odd answer as a failure', async () => {
    const { session, calls } = setup();
    void session.request();
    calls[0]!.answer(good(''));
    await settle();
    assert.equal(session.status, 'error');
  });

  it('reports a refused clipboard and keeps the result', async () => {
    const { session, calls } = setup({ clipboard: () => Promise.reject(new Error('refused')) });
    void session.request();
    calls[0]!.answer(good('still-here'));
    await settle();
    assert.equal(await session.copy(), 'refused');
    assert.equal(session.value, 'still-here');
  });

  it('two copies in a row: the second one refused, the result stays', async () => {
    let writes = 0;
    const { session, calls } = setup({
      clipboard: async () => {
        if (++writes > 1) throw new Error('refused');
      },
    });
    void session.request();
    calls[0]!.answer(good('same-one'));
    await settle();
    assert.equal(await session.copy(), 'copied');
    assert.equal(await session.copy(), 'refused');
    assert.equal(session.value, 'same-one');
    assert.equal(session.status, 'ready');
  });

  it('says nothing about a copy that ends after the result changed', async () => {
    let finish = () => {};
    const { session, calls } = setup({
      clipboard: () => new Promise<void>((resolve) => { finish = resolve; }),
    });
    void session.request();
    calls[0]!.answer(good('one'));
    await settle();
    const copying = session.copy();
    void session.request();
    finish();
    assert.equal(await copying, 'dropped');
  });

  it('counts as an open-vault screen for sync and lock', () => {
    assert.equal(shouldKeepViewOnSync('generator', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('generator', 'locked'), false);
    assert.equal(mayShowVaultItems('generator', undefined, 0), true);
    assert.deepEqual(
      resolveCoreLockedAction({ visitChanged: true, currentView: 'generator', stateScreen: null }),
      { kind: 'failClosed' },
    );
  });
});
