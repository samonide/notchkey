import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { EarlyTyping } from '../src/popup/early-typing.js';

describe('EarlyTyping', () => {
  it('keeps plain characters in order and drains once into home #q', () => {
    const et = new EarlyTyping();
    for (const key of ['a', 't', 'l', 'a', 's', '7']) et.onKey({ key });
    assert.equal(et.drain('unlocked', 'q'), 'atlas7');
    assert.equal(et.isActive, false);
    assert.equal(et.drain('unlocked', 'q'), '');
  });

  it('drains once into Locked #mp', () => {
    const et = new EarlyTyping();
    for (const key of ['P', 'a', 's', 's', '!']) et.onKey({ key });
    assert.equal(et.drain('locked', 'mp'), 'Pass!');
    assert.equal(et.drain('locked', 'mp'), '');
  });

  it('ignores Enter, Tab, Escape, arrows, and shortcuts', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'a' });
    et.onKey({ key: 'Enter' });
    et.onKey({ key: 'Tab' });
    et.onKey({ key: 'Escape' });
    et.onKey({ key: 'ArrowDown' });
    et.onKey({ key: 'c', ctrlKey: true });
    et.onKey({ key: 's', metaKey: true });
    et.onKey({ key: 'ArrowDown', altKey: true });
    et.onKey({ key: 'b' });
    assert.equal(et.drain('unlocked', 'q'), 'ab');
  });

  it('handles Backspace including surrogate pairs', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'a' });
    et.onKey({ key: '🔑' });
    et.onKey({ key: 'Backspace' });
    et.onKey({ key: 'x' });
    et.onKey({ key: 'Backspace' });
    et.onKey({ key: 'b' });
    assert.equal(et.drain('locked', 'mp'), 'ab');
  });

  it('drops kept text on IME input', () => {
    for (const imeKey of [
      { key: 'a', isComposing: true },
      { key: 'Process' },
      { key: 'a', keyCode: 229 },
    ]) {
      const et = new EarlyTyping();
      et.onKey({ key: 'x' });
      et.onKey(imeKey);
      et.onKey({ key: 'y' });
      assert.equal(et.isActive, false);
      assert.equal(et.drain('unlocked', 'q'), '');
    }
  });

  it('drops kept text on any screen or field other than unlocked+#q or locked+#mp', () => {
    for (const [view, id] of [
      ['setup', 'srv'],
      ['setup', 'mp'],
      ['2fa', 'totp'],
      ['weak', ''],
      ['syncing', ''],
      ['unreadable', ''],
      ['locked', 'switchAccount'],
      ['unlocked', 'other'],
    ] as const) {
      const et = new EarlyTyping();
      et.onKey({ key: 's' });
      et.onKey({ key: 'e' });
      assert.equal(et.drain(view, id), '');
      assert.equal(et.isActive, false);
    }
  });

  it('drops kept text immediately on drop()', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'a' });
    et.drop();
    et.onKey({ key: 'b' });
    assert.equal(et.drain('unlocked', 'q'), '');
  });

  it('keeps printable AltGr characters even when ctrlKey and altKey are set', () => {
    const et = new EarlyTyping();
    const altGr = (mod: string) => mod === 'AltGraph';
    et.onKey({ key: 'p' });
    et.onKey({ key: '@', ctrlKey: true, altKey: true, getModifierState: altGr });
    et.onKey({ key: '€', ctrlKey: true, altKey: true, getModifierState: altGr });
    et.onKey({ key: '{', ctrlKey: false, altKey: false, getModifierState: altGr });
    et.onKey({ key: 'q' });
    assert.equal(et.drain('locked', 'mp'), 'p@€{q');
  });

  it('drops everything on a printable character with Ctrl+Alt and no AltGraph', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'a' });
    et.onKey({ key: 'q', ctrlKey: true, altKey: true, getModifierState: () => false });
    et.onKey({ key: 'b' });
    assert.equal(et.isActive, false);
    assert.equal(et.drain('locked', 'mp'), '');
  });

  it('drops everything on Dead accent keys', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'p' });
    et.onKey({ key: 'Dead' });
    et.onKey({ key: 'e' });
    assert.equal(et.isActive, false);
    assert.equal(et.drain('locked', 'mp'), '');
  });

  it('drops everything on Alt with a printable character and no AltGraph (Mac Option)', () => {
    const et = new EarlyTyping();
    et.onKey({ key: 'p' });
    et.onKey({ key: '@', altKey: true });
    et.onKey({ key: 'q' });
    assert.equal(et.isActive, false);
    assert.equal(et.drain('locked', 'mp'), '');
  });

  it('drops everything on modified Backspace (Ctrl, Alt, Meta, or AltGraph)', () => {
    for (const mod of [
      { ctrlKey: true },
      { altKey: true },
      { metaKey: true },
      { getModifierState: (k: string) => k === 'AltGraph' },
    ]) {
      const et = new EarlyTyping();
      et.onKey({ key: 'a' });
      et.onKey({ key: 'Backspace', ...mod });
      et.onKey({ key: 'b' });
      assert.equal(et.isActive, false);
      assert.equal(et.drain('locked', 'mp'), '');
    }
  });

  it('drops everything on Ctrl/Cmd + A, V, X, Z and ignores other shortcuts like Ctrl+C', () => {
    for (const k of ['a', 'v', 'x', 'z', 'A', 'V', 'X', 'Z']) {
      for (const mod of [{ ctrlKey: true }, { metaKey: true }]) {
        const et = new EarlyTyping();
        et.onKey({ key: 'p' });
        et.onKey({ key: k, ...mod });
        et.onKey({ key: 'q' });
        assert.equal(et.isActive, false, `expected drop for ${k} with ${JSON.stringify(mod)}`);
        assert.equal(et.drain('unlocked', 'q'), '');
      }
    }
    const et = new EarlyTyping();
    et.onKey({ key: 'p' });
    et.onKey({ key: 'c', ctrlKey: true });
    et.onKey({ key: 'c', metaKey: true });
    et.onKey({ key: 'q' });
    assert.equal(et.drain('unlocked', 'q'), 'pq');
  });

  it('drops everything on ArrowLeft, ArrowRight, Home, End, and Delete; ignores ArrowUp and ArrowDown', () => {
    for (const key of ['ArrowLeft', 'ArrowRight', 'Home', 'End', 'Delete']) {
      const et = new EarlyTyping();
      et.onKey({ key: 'a' });
      et.onKey({ key });
      et.onKey({ key: 'b' });
      assert.equal(et.isActive, false, `expected drop for ${key}`);
      assert.equal(et.drain('locked', 'mp'), '');
    }
    const et = new EarlyTyping();
    et.onKey({ key: 'a' });
    et.onKey({ key: 'ArrowUp' });
    et.onKey({ key: 'ArrowDown' });
    et.onKey({ key: 'b' });
    assert.equal(et.drain('unlocked', 'q'), 'ab');
  });

  it('replays slow-paint BODY keys (238ms < fieldDrawn 264ms) into #q, never leaks into password/other fields, and emits input only for #q', () => {
    const et = new EarlyTyping();
    for (const key of ['a', 't', 'l', 'a', 's', '7']) {
      et.onKey({ key });
    }
    assert.equal(et.drain('unlocked', 'q'), 'atlas7');

    // Never drain buffered keys into non-#q / non-#mp fields (e.g., edit/password/pin inputs).
    for (const [view, fieldId] of [
      ['form', 'e-pw'],
      ['form', 'e-name'],
      ['settings', 'pinf'],
      ['unlocked', 'other'],
      ['locked', 'other'],
    ] as const) {
      const guarded = new EarlyTyping();
      guarded.onKey({ key: 'a' });
      guarded.onKey({ key: '7' });
      assert.equal(guarded.drain(view, fieldId), '', `${view}#${fieldId} must never receive buffered keys`);
      assert.equal(guarded.isActive, false);
    }

    // applyEarlyTyping must notify #q input listeners (without emitting synthetic input events for #mp).
    const popupSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const fnMatch = popupSrc.match(/function applyEarlyTyping\([\s\S]*?\n\}/);
    assert.ok(fnMatch, 'expected applyEarlyTyping in src/popup/index.ts');
    assert.match(fnMatch[0], /target\.dispatchEvent\(new Event\('input',\s*\{\s*bubbles:\s*true\s*\}\)\)/);
    assert.match(fnMatch[0], /ui\.view === 'unlocked' && target\.id === 'q'/);
  });
});
