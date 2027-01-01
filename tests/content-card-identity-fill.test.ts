import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  classifyLiveIdentifierElement,
  collectFormFieldDescriptors,
  FILL_CARD_MSG,
  FILL_IDENTITY_MSG,
  handleCardIdentityFillMessage,
  installCardIdentityFillListener,
  resolveElementIdentifierChoices,
  type MinimalMessageRuntime,
  type MinimalMessageSender,
} from '../src/content/card-identity-fill.js';

interface FakeOpt {
  value: string;
  label?: string;
  textContent?: string;
  disabled?: boolean;
}

interface FakeEl {
  tagName: string;
  type: string;
  id: string;
  name: string;
  autocomplete: string;
  placeholder: string;
  value: string;
  selectedIndex: number;
  maxLength: number;
  disabled: boolean;
  readOnly: boolean;
  hidden: boolean;
  inert: boolean;
  style: { display?: string; visibility?: string };
  attrs: Record<string, string>;
  options?: FakeOpt[];
  parentElement: FakeEl | null;
  events: string[];
  rect: { width: number; height: number } | null;
  getAttribute(name: string): string | null;
  hasAttribute(name: string): boolean;
  getBoundingClientRect(): { width: number; height: number };
  dispatchEvent(ev: Event): boolean;
}

function makeEl(
  tagName: string,
  init: Partial<{
    type: string;
    id: string;
    name: string;
    autocomplete: string;
    placeholder: string;
    maxLength: number;
    disabled: boolean;
    readOnly: boolean;
    hidden: boolean;
    inert: boolean;
    style: { display?: string; visibility?: string };
    attrs: Record<string, string>;
    options: FakeOpt[];
    parentElement: FakeEl | null;
    rect: { width: number; height: number } | null;
  }> = {},
): FakeEl {
  const el: FakeEl = {
    tagName: tagName.toUpperCase(),
    type: init.type ?? (tagName.toLowerCase() === 'input' ? 'text' : ''),
    id: init.id ?? '',
    name: init.name ?? '',
    autocomplete: init.autocomplete ?? '',
    placeholder: init.placeholder ?? '',
    value: '',
    selectedIndex: -1,
    maxLength: init.maxLength ?? -1,
    disabled: Boolean(init.disabled),
    readOnly: Boolean(init.readOnly),
    hidden: Boolean(init.hidden),
    inert: Boolean(init.inert),
    style: init.style ?? {},
    attrs: init.attrs ?? {},
    options: init.options,
    parentElement: init.parentElement ?? null,
    events: [],
    rect: init.rect === undefined ? { width: 180, height: 32 } : init.rect,
    getAttribute(name) {
      return el.attrs[name] ?? null;
    },
    hasAttribute(name) {
      return name in el.attrs;
    },
    getBoundingClientRect() {
      return el.rect ?? { width: 0, height: 0 };
    },
    dispatchEvent(ev) {
      el.events.push(ev.type);
      return true;
    },
  };
  return el;
}

function makeDoc(
  fields: FakeEl[],
  labels: Record<string, string> = {},
  computedStyles: Map<FakeEl, { display: string; visibility: string }> = new Map(),
): Document {
  return {
    defaultView: {
      getComputedStyle: (el: FakeEl) => computedStyles.get(el) ?? { display: 'block', visibility: 'visible' },
    },
    querySelectorAll: (sel: string) => (sel === 'input, select' ? fields : []),
    querySelector: (sel: string) => {
      const m = /^label\[for="([^"]+)"\]$/.exec(sel);
      if (m && m[1] && m[1] in labels) return { textContent: labels[m[1]] };
      return null;
    },
  } as unknown as Document;
}

function makeRuntime(id = 'ext-test-id') {
  const listeners: Array<
    (msg: unknown, sender: MinimalMessageSender, sendResponse: (r?: unknown) => void) => boolean | void
  > = [];
  const runtime: MinimalMessageRuntime = {
    id,
    onMessage: {
      addListener(cb) {
        listeners.push(cb);
      },
      removeListener(cb) {
        const idx = listeners.indexOf(cb);
        if (idx >= 0) listeners.splice(idx, 1);
      },
    },
  };
  const send = (msg: unknown, sender: MinimalMessageSender = { id }) => {
    let replied = false;
    let response: unknown;
    for (const cb of [...listeners]) {
      cb(msg, sender, (r) => {
        replied = true;
        response = r;
      });
    }
    return { replied, response };
  };
  return { runtime, listeners, send };
}

describe('Content-script click-only Card & Identity fill executor', () => {
  it('extracts descriptors respecting labels, aria-hidden, inert, captcha wrapper, zero-rect, and cross-origin iframe', () => {
    const ariaParent = makeEl('div', { attrs: { 'aria-hidden': 'true' } });
    const inertParent = makeEl('div', { attrs: { inert: '' } });
    const captchaParent = makeEl('div', { attrs: { class: 'cf-turnstile-wrap' } });

    const fVisible = makeEl('input', { id: 'card-num', autocomplete: 'cc-number' });
    const fAriaHidden = makeEl('input', { id: 'hidden-aria', parentElement: ariaParent });
    const fInert = makeEl('input', { id: 'inert-inp', parentElement: inertParent });
    const fCaptcha = makeEl('input', { id: 'cap-inp', parentElement: captchaParent });
    const fZero = makeEl('input', { id: 'zero-inp', rect: { width: 0, height: 0 } });

    const doc = makeDoc([fVisible, fAriaHidden, fInert, fCaptcha, fZero], { 'card-num': 'Card number' });
    const collected = collectFormFieldDescriptors(doc);
    assert.equal(collected.length, 5);
    assert.equal(collected[0]!.descriptor.label, 'Card number');
    assert.equal(collected[1]!.descriptor.ariaHidden, true);
    assert.equal(collected[2]!.descriptor.inert, true);
    assert.equal(collected[3]!.descriptor.hasCaptchaWrapper, true);
    assert.equal(collected[4]!.descriptor.display, 'none');

    const crossOrigin = collectFormFieldDescriptors(doc, { inCrossOriginIframe: true });
    assert.equal(crossOrigin[0]!.descriptor.inCrossOriginIframe, true);
  });

  it('fills card fields only on explicit message, matches October select cleanly, gates CVV, and never echoes secrets', () => {
    const ccName = makeEl('input', { id: 'cname', autocomplete: 'cc-name' });
    const ccNum = makeEl('input', { id: 'cnum', autocomplete: 'cc-number' });
    const ccMonth = makeEl('select', {
      id: 'cmonth',
      autocomplete: 'cc-exp-month',
      options: [
        { value: '', label: 'MM' },
        { value: '1', label: '01 - Jan' },
        { value: '10', label: '10 - Oct' },
      ],
    });
    const ccYear = makeEl('select', {
      id: 'cyear',
      autocomplete: 'cc-exp-year',
      options: [
        { value: '2029', label: '2029' },
        { value: '2030', label: '2030' },
      ],
    });
    const ccCvv = makeEl('input', { id: 'cvv', type: 'password', autocomplete: 'cc-csc' });
    const hiddenTrap = makeEl('input', { id: 'trap', hidden: true, autocomplete: 'cc-number' });
    const roField = makeEl('input', { id: 'ro', readOnly: true, autocomplete: 'cc-name' });
    const zeroField = makeEl('input', { id: 'zero', rect: { width: 0, height: 0 }, autocomplete: 'cc-name' });

    const doc = makeDoc([ccName, ccNum, ccMonth, ccYear, ccCvv, hiddenTrap, roField, zeroField]);
    const cardData = {
      cardholderName: 'Ada Example',
      number: '4000 0000 0000 4242',
      expMonth: 10,
      expYear: '30',
      code: '739',
    };

    const { runtime, listeners, send } = makeRuntime();
    const cleanup = installCardIdentityFillListener(runtime, doc);

    // Zero auto-fill on listener registration.
    assert.equal(ccNum.value, '');
    assert.equal(ccName.value, '');

    // Unrelated message is ignored.
    assert.equal(send({ type: 'unrelated:ping' }).replied, false);

    // Mismatched sender ID is ignored.
    assert.equal(
      send({ type: FILL_CARD_MSG, data: cardData }, { id: 'evil-ext-id' }).replied,
      false,
    );
    assert.equal(ccNum.value, '');

    // Explicit fill WITHOUT includeCvv skips CVV + ineligible fields.
    const r1 = send({ type: FILL_CARD_MSG, data: cardData });
    assert.equal(r1.replied, true);
    assert.deepEqual(r1.response, { ok: true, filledCount: 4, skippedCount: 4 });
    assert.equal(ccName.value, 'Ada Example');
    assert.equal(ccNum.value, '4000000000004242');
    assert.equal(ccMonth.value, '10');
    assert.equal(ccMonth.selectedIndex, 2);
    assert.equal(ccYear.value, '2030');
    assert.equal(ccYear.selectedIndex, 1);
    assert.equal(ccCvv.value, '');
    assert.equal(hiddenTrap.value, '');
    assert.equal(roField.value, '');
    assert.equal(zeroField.value, '');
    assert.deepEqual(ccNum.events, ['input', 'change']);
    assert.deepEqual(ccMonth.events, ['input', 'change']);

    // Zero secret echo in response JSON.
    const serialized = JSON.stringify(r1.response);
    assert.doesNotMatch(serialized, /4000|4242|739|Ada/);

    // Explicit opt-in includeCvv fills password-masked cc-csc.
    const r2 = send({ type: FILL_CARD_MSG, data: cardData, includeCvv: true });
    assert.deepEqual(r2.response, { ok: true, filledCount: 5, skippedCount: 3 });
    assert.equal(ccCvv.value, '739');
    assert.doesNotMatch(JSON.stringify(r2.response), /739/);

    // Cleanup removes listener.
    cleanup();
    assert.equal(listeners.length, 0);
  });

  it('fills identity fields on explicit message and gates sensitive government IDs by default', () => {
    const fName = makeEl('input', { id: 'full', autocomplete: 'name' });
    const fEmail = makeEl('input', { id: 'email', type: 'email', autocomplete: 'email' });
    const fPhone = makeEl('input', { id: 'phone', type: 'tel', autocomplete: 'tel' });
    const fAddr = makeEl('input', { id: 'addr', autocomplete: 'address-line1' });
    const fSsn = makeEl('input', { id: 'ssn', name: 'ssn' });

    const doc = makeDoc([fName, fEmail, fPhone, fAddr, fSsn]);
    const idData = {
      firstName: 'Ada',
      lastName: 'Lovelace',
      email: 'ada@example.test',
      phone: '+1-555-0100',
      address1: '10 Analytical Way',
      ssn: '000-00-0000',
    };

    const r1 = handleCardIdentityFillMessage({ type: FILL_IDENTITY_MSG, data: idData }, doc);
    assert.deepEqual(r1, { ok: true, filledCount: 4, skippedCount: 1 });
    assert.equal(fName.value, 'Ada Lovelace');
    assert.equal(fEmail.value, 'ada@example.test');
    assert.equal(fPhone.value, '+1-555-0100');
    assert.equal(fAddr.value, '10 Analytical Way');
    assert.equal(fSsn.value, '');
    assert.doesNotMatch(JSON.stringify(r1), /Ada|example\.test|000-00-0000/);

    const r2 = handleCardIdentityFillMessage(
      { type: FILL_IDENTITY_MSG, data: idData, includeSensitiveGovIds: true },
      doc,
    );
    assert.deepEqual(r2, { ok: true, filledCount: 5, skippedCount: 0 });
    assert.equal(fSsn.value, '000-00-0000');

    // Invalid payload fails closed without echo.
    assert.deepEqual(handleCardIdentityFillMessage({ type: FILL_IDENTITY_MSG, data: 'bad' }, doc), {
      ok: false,
      filledCount: 0,
      skippedCount: 0,
    });
  });

  it('orders F8 email vs username fill choices cleanly and collapses identical values', () => {
    const emailEl = makeEl('input', { id: 'em', type: 'email', autocomplete: 'email' });
    const userEl = makeEl('input', { id: 'usr', name: 'username', autocomplete: 'username' });
    const otpEl = makeEl('input', { id: 'otp', name: 'totp_code' });
    const doc = makeDoc([emailEl, userEl, otpEl]);

    assert.equal(classifyLiveIdentifierElement(emailEl as unknown as Element, doc), 'email');
    assert.equal(classifyLiveIdentifierElement(userEl as unknown as Element, doc), 'username');
    assert.equal(classifyLiveIdentifierElement(otpEl as unknown as Element, doc), null);

    const onEmail = resolveElementIdentifierChoices(emailEl as unknown as Element, doc, {
      username: 'ada_handle',
      emailCandidates: ['ada@example.test'],
    });
    assert.equal(onEmail.targetKind, 'email');
    assert.equal(onEmail.recommended, 'email');
    assert.deepEqual(
      onEmail.choices.map((c) => c.label),
      ['Fill email', 'Fill username'],
    );

    const onUser = resolveElementIdentifierChoices(userEl as unknown as Element, doc, {
      username: 'ada_handle',
      emailCandidates: ['ada@example.test'],
    });
    assert.equal(onUser.targetKind, 'username');
    assert.equal(onUser.recommended, 'username');
    assert.deepEqual(
      onUser.choices.map((c) => c.label),
      ['Fill username', 'Fill email'],
    );

    const identical = resolveElementIdentifierChoices(emailEl as unknown as Element, doc, {
      username: 'ada@example.test',
      emailCandidates: ['ADA@example.test'],
    });
    assert.equal(identical.choices.length, 1);
    assert.equal(identical.choices[0]!.label, 'Fill email');

    const onOtp = resolveElementIdentifierChoices(otpEl as unknown as Element, doc, {
      username: 'ada_handle',
      emailCandidates: ['ada@example.test'],
    });
    assert.equal(onOtp.choices.length, 0);
  });
});
