import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { ExtPort } from '../src/platform/ext.js';
import { FillSession } from '../src/popup/fill-session.js';
import { addressText, FILL_DONE, fillMessageHtml, fillPromptHtml, fillWord } from '../src/popup/fill-view.js';
import { hostEnd } from '../src/popup/home-helpers.js';
import type { FillRequest, FillResult } from '../src/types/messages.js';

const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
const HTTP: FillResult = { kind: 'warn', warn: [{ k: 'http' }], again: false, ask: false };

function setup(opened: FillResult = { kind: 'ready' }) {
  const ports: Array<{ sent: FillRequest[]; open: boolean; armed: boolean; answer(result: FillResult, id?: number): void; drop(): void }> = [];
  const fill = new FillSession({
    connect: () => {
      let hear = (_: unknown) => {};
      let gone = () => {};
      const port = {
        sent: [] as FillRequest[],
        open: true,
        armed: false, // Like the background: a second press would be accepted
        answer: (result: FillResult, id = port.sent.at(-1)!.id) => {
          if (result.kind === 'warn') port.armed = true;
          hear({ id, result });
        },
        drop: () => gone(),
      };
      ports.push(port);
      return {
        name: 'fill',
        postMessage: (m: unknown) => {
          const req = m as FillRequest;
          port.sent.push(req);
          if (req.type === 'reset') port.armed = false;
          if (req.type === 'open') queueMicrotask(() => hear({ id: req.id, result: opened }));
        },
        disconnect: () => (port.open = port.armed = false),
        onMessage: { addListener: (cb: typeof hear) => (hear = cb) },
        onDisconnect: { addListener: (cb: typeof gone) => (gone = cb) },
      } as unknown as ExtPort;
    },
    onChange: () => {},
  });
  fill.start();
  const press = async (result: FillResult, id = 'a', masterPassword?: string) => {
    const pressed = fill.press(id, { masterPassword });
    await settle();
    ports.at(-1)!.answer(result);
    return pressed;
  };
  return { fill, ports, press };
}

describe('Fill in the popup', () => {
  it('waits for the first look, then sends one press', async () => {
    const { fill, ports } = setup();
    void fill.press('a');
    void fill.press('a');
    assert.deepEqual(ports[0]!.sent.map((r) => r.type), ['open']);
    assert.equal(fillWord(fill), 'Filling…');
    await settle();
    assert.deepEqual(ports[0]!.sent.map((r) => r.type), ['open', 'press']);
    ports[0]!.answer({ kind: 'done', done: 'userStep' });
    await settle();
    assert.equal(fillWord(fill), 'Username filled');
    assert.equal(await fill.press('a'), null);
  });

  it('keeps the screen when a press does not count', async () => {
    const { fill, press } = setup();
    await press(HTTP);
    await press({ kind: 'ignored' });
    assert.deepEqual(fill.message, HTTP);
    assert.equal(fillWord(fill), 'Fill anyway');
    fill.cancel();
  });

  it('asks for the master password with the warning still there, and again after a wrong one', async () => {
    const { fill, ports, press } = setup();
    await press({ ...HTTP, ask: true });
    assert.equal(fill.asking, true);
    await press({ kind: 'password', reason: 'wrong_password', error: 'No match <b>' }, 'a', 'typed');
    assert.deepEqual(ports[0]!.sent.at(-1), { id: 3, type: 'press', itemId: 'a', repeat: false, masterPassword: 'typed' });
    assert.equal(fill.message?.kind, 'warn');
    const html = fillPromptHtml(fill);
    assert.ok(html.includes('No match &lt;b&gt;') && html.includes('Fill anyway'));
    assert.ok(!JSON.stringify({ ...fill, port: null, timer: null }).includes('typed'));
    fill.cancel();
    assert.deepEqual(ports[0]!.sent.at(-1), { id: 4, type: 'reset' });
    assert.equal(fillPromptHtml(fill), '');
  });

  it('closes the connection when the person does something else during a fill', async () => {
    const { fill, ports } = setup();
    const pressed = fill.press('a');
    await settle();
    fill.cancel();
    assert.equal(ports[0]!.open, false);
    assert.equal(await pressed, null);
    assert.equal(fill.busy, false);
  });

  it('says so when the background stops, and connects again for the next press', async () => {
    const { fill, ports, press } = setup();
    const pressed = fill.press('a');
    await settle();
    ports[0]!.drop();
    await pressed;
    assert.equal(fill.message?.kind, 'error');
    await press({ kind: 'done', done: 'filled' });
    assert.deepEqual(ports[1]!.sent.map((r) => r.type), ['open', 'press']);
    assert.equal(fill.done, 'filled');
  });

  it('tells a page that changed from one that can never be filled', async () => {
    const blocked: FillResult = { kind: 'stop', stop: 'blocked' };
    const worked = setup();
    await worked.press(blocked);
    assert.deepEqual(worked.fill.message, { kind: 'stop', stop: 'changed' });
    const never = setup(blocked);
    await never.press(blocked);
    assert.deepEqual(never.fill.message, blocked);
  });

  it('a sync, another page and another login take back a warning; only a result about this page stays', async () => {
    for (const act of ['onSync', 'onPageChange'] as const) {
      const { fill, press } = setup();
      await press({ ...HTTP, ask: true });
      fill[act]();
      assert.deepEqual([fill.message, fill.asking], [null, false], act);
      await press({ kind: 'stop', stop: 'changed' });
      fill[act]();
      assert.equal(fill.message?.kind, 'stop', act);
    }
    const { fill, press } = setup();
    await press(HTTP);
    await press({ kind: 'ask' }, 'b');
    assert.deepEqual([fill.itemId, fill.message, fill.asking], ['b', null, true]);
    fill.cancel();
  });

  describe('the background accepts a second press only while its warning is on screen', () => {
    type Setup = ReturnType<typeof setup>;
    const pressId = ({ ports }: Setup) => ports[0]!.sent.filter((r) => r.type === 'press').at(-1)!.id;
    const paths: Record<string, (s: Setup) => unknown> = {
      cancel: ({ fill }) => fill.cancel(),
      'a sync': ({ fill }) => fill.onSync(),
      'another page': ({ fill }) => fill.onPageChange(),
      'a lock': ({ fill }) => fill.onLock(),
      'a new start': ({ fill }) => fill.start(),
      'a press on another login': ({ press }) => press({ kind: 'error', reason: 'not_found', error: 'Gone' }, 'b'),
      'a second press that is stopped': ({ press }) => press({ kind: 'stop', stop: 'changed' }),
      'a second press that fails': ({ press }) => press({ kind: 'error', reason: 'failed', error: 'No' }),
      'cancel during the second press': async ({ fill }) => {
        void fill.press('a');
        await settle();
        fill.cancel();
      },
      'another page during the second press': async (s) => {
        void s.fill.press('a');
        await settle();
        s.fill.onPageChange();
        s.ports[0]!.answer({ kind: 'stop', stop: 'changed' }, pressId(s));
      },
    };
    for (const ask of [false, true]) {
      for (const [name, act] of Object.entries(paths)) {
        it(`${name}${ask ? ', with the master password prompt open' : ''}`, async () => {
          const s = setup();
          await s.press({ ...HTTP, ask });
          assert.deepEqual([s.fill.message?.kind, s.fill.asking, s.ports[0]!.armed], ['warn', ask, true]);
          await act(s);
          await settle();
          assert.notEqual(s.fill.message?.kind, 'warn');
          assert.equal(s.ports.some((p) => p.armed), false);
          s.fill.cancel();
        });
      }
    }

    it('a warning that comes too late for the screen', async () => {
      const s = setup();
      void s.fill.press('a');
      await settle();
      s.fill.onLock();
      s.fill.start();
      s.ports[0]!.answer(HTTP, pressId(s));
      await settle();
      assert.deepEqual([s.fill.message, s.ports[0]!.armed], [null, false]);
    });

    it('a press that does not count and a wrong master password keep both', async () => {
      const { fill, ports, press } = setup();
      await press({ ...HTTP, ask: true });
      await press({ kind: 'ignored' });
      await press({ kind: 'password', reason: 'wrong_password', error: 'No match' }, 'a', 'typed');
      assert.deepEqual([fill.message?.kind, ports[0]!.armed], ['warn', true]);
      fill.cancel();
    });
  });

  it('another page and a sync keep a result that did write something', async () => {
    for (const stop of ['half', 'gone'] as const) {
      const { fill, press } = setup();
      await press({ kind: 'stop', stop });
      fill.onPageChange();
      fill.onSync();
      assert.deepEqual(fill.message, { kind: 'stop', stop });
      assert.equal(fill.itemId, 'a');
    }
  });

  it('a lock clears the screen but still hears whether anything was filled', async () => {
    const { fill, ports } = setup();
    const pressed = fill.press('a');
    await settle();
    fill.onLock();
    ports[0]!.answer({ kind: 'stop', stop: 'locked' });
    assert.deepEqual(await pressed, { kind: 'stop', stop: 'locked' });
  });
});

describe('Fill texts', () => {
  const page = 'https://books.site.test/login';
  const place = { host: 'books.site.test', pageUrl: page, canCopy: true };
  const text = (m: FillResult, p = place) =>
    fillMessageHtml(m as Parameters<typeof fillMessageHtml>[0], p).replace(/<svg.*?<\/svg>/g, '').replace(/<\/(b|p|li)>/g, ' ').replace(/<[^>]*>/g, '').trim();

  it('shows port and scheme only when they are the difference', () => {
    assert.equal(addressText('https://id.site.test', page), 'id.site.test');
    assert.equal(addressText('https://id.site.test:8443', page), 'id.site.test:8443');
    assert.equal(addressText('https://books.site.test:8443', page), 'books.site.test:8443');
    assert.equal(addressText('http://books.site.test', page), 'http://books.site.test');
    assert.equal(addressText('https://xn--80ak6aa92e.test', page), 'xn--80ak6aa92e.test');
    assert.equal(addressText('mailto:', page), 'mailto:');
  });

  for (const scheme of ['ftp:', 'ws:', 'wss:']) {
    it(`names a form that sends to ${scheme}`, () => {
      assert.match(text({ kind: 'stop', stop: 'refused', to: scheme }), new RegExp(`^Not filled\\. This form sends to ${scheme} `));
      assert.equal(addressText(scheme, null), scheme);
    });
  }

  it('has a text for every stop, and offers Copy only when it works', () => {
    const stops = ['blocked', 'changed', 'half', 'noform', 'signup', 'several', 'sealed', 'stale', 'gone'] as const;
    for (const stop of stops) {
      assert.match(text({ kind: 'stop', stop }), /filled/i, stop);
      assert.doesNotMatch(text({ kind: 'stop', stop }, { ...place, canCopy: false }), /copy the password/i, stop);
    }
    assert.match(text({ kind: 'stop', stop: 'refused', to: 'https://evil.test' }), /sends to evil\.test That isn’t books\.site\.test\./);
    assert.match(text({ kind: 'stop', stop: 'tohttp', to: 'http://books.site.test' }), /sends to http:\/\/books\.site\.test/);
    assert.match(text({ kind: 'stop', stop: 'unsaved', what: 'username' }), /No username saved/);
    assert.equal(Object.keys(FILL_DONE).length, 5);
  });

  it('writes one warning as a sentence and more as a list', () => {
    assert.match(text(HTTP), /^Not filled yet\. This page isn’t secure\./);
    const all: FillResult = {
      kind: 'warn',
      warn: [{ k: 'http' }, { k: 'saved', to: 'https://shop.site.test' }, { k: 'dest', to: 'http://id.site.test' }],
      again: true,
      ask: false,
    };
    const got = text(all);
    assert.match(got, /^Still not filled\. This changed, check again:/);
    assert.match(got, /This page isn’t secure +Saved for shop\.site\.test +Sends to id\.site\.test$/);
  });

  it('never cuts the part of an address someone owns', () => {
    assert.match(hostEnd('members.rowing-club.co.uk', 'rowing-club.co.uk'), />members<.*>\.rowing-club\.co\.uk</);
    assert.match(hostEnd('10.0.0.12', null), /<span>10\.0\.0\.12</);
  });
});
