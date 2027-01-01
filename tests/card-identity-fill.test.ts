import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildIdentifierFillChoices,
  checkFieldEligibility,
  classifyCardField,
  classifyIdentifierField,
  classifyIdentityField,
  formatCardExpiry,
  matchMonthSelectOption,
  matchYearSelectOption,
  planCardFill,
  planIdentityFill,
  type FormFieldDescriptor,
} from '../src/fill/card-identity.js';

const DEMO_CARD = '4000 0000 0000 4242';
const DEMO_CVV = '987';
const DEMO_SSN = '000-00-1234';
const DEMO_PASSPORT = 'DEMO-P0001';
const DEMO_LICENSE = 'DEMO-DL002';

function makeField(overrides: Partial<FormFieldDescriptor>): FormFieldDescriptor {
  return {
    fieldId: 'f1',
    tagName: 'input',
    inputType: 'text',
    ...overrides,
  };
}

describe('strict field eligibility filter', () => {
  it('refuses hidden, display:none, visibility:hidden, ariaHidden, disabled, readonly, inert, cross-origin, search, CAPTCHA, honeypot, and password', () => {
    const cases: Array<[Partial<FormFieldDescriptor>, string]> = [
      [{ tagName: 'textarea' }, 'unsupported_tag'],
      [{ inputType: 'hidden' }, 'hidden'],
      [{ hidden: true }, 'hidden'],
      [{ display: 'none' }, 'display_none'],
      [{ visibility: 'hidden' }, 'visibility_hidden'],
      [{ ariaHidden: true }, 'aria_hidden'],
      [{ disabled: true }, 'disabled'],
      [{ readOnly: true }, 'readonly'],
      [{ inert: true }, 'inert'],
      [{ inCrossOriginIframe: true }, 'cross_origin_iframe'],
      [{ inputType: 'search' }, 'search_type'],
      [{ inputType: 'password' }, 'password_type'],
      [{ hasCaptchaWrapper: true }, 'captcha'],
      [{ name: 'cf-turnstile-response' }, 'captcha'],
      [{ isHoneypot: true }, 'honeypot'],
      [{ name: 'company_honeypot' }, 'honeypot'],
    ];
    for (const [override, expected] of cases) {
      assert.deepEqual(checkFieldEligibility(makeField(override)), {
        eligible: false,
        reason: expected,
      });
    }

    // Allows password-masked CVV ONLY when autocomplete explicitly declares cc-csc.
    assert.deepEqual(
      checkFieldEligibility(makeField({ inputType: 'password', autocomplete: 'cc-csc' }), {
        allowPasswordForCvv: true,
      }),
      { eligible: true },
    );
    assert.equal(
      classifyCardField(makeField({ inputType: 'password', name: 'cvv' })).eligible,
      false,
    );
  });
});

describe('card field classifier & expiry formatting', () => {
  it('formats combined MM/YY, MM/YYYY, YYYY-MM and matches October/January select options accurately', () => {
    assert.equal(formatCardExpiry('10', '2028', { inputType: 'text', maxLength: 5 }), '10/28');
    assert.equal(formatCardExpiry(1, 2028, { inputType: 'text', maxLength: 5 }), '01/28');
    assert.equal(formatCardExpiry('10', '2028', { inputType: 'text', maxLength: 7 }), '10/2028');
    assert.equal(formatCardExpiry('1', '28', { inputType: 'month' }), '2028-01');
    assert.equal(formatCardExpiry('10', '2028', { inputType: 'text', placeholder: 'YYYY-MM' }), '2028-10');
    assert.equal(formatCardExpiry('10', '2028', { inputType: 'text', maxLength: 4 }), '1028');

    const monthOpts = [
      { value: '', label: 'Month', disabled: true },
      { value: '1', label: '01 - January' },
      { value: '10', label: '10 - October' },
      { value: '11', label: '11 - November' },
      { value: '12', label: '12 - December' },
    ];
    assert.deepEqual(matchMonthSelectOption(monthOpts, '1'), { index: 1, value: '1' });
    assert.deepEqual(matchMonthSelectOption(monthOpts, '01'), { index: 1, value: '1' });
    assert.deepEqual(matchMonthSelectOption(monthOpts, '10'), { index: 2, value: '10' });

    const paddedOpts = [
      { value: '01', label: 'Jan' },
      { value: '10', label: 'Oct' },
    ];
    assert.deepEqual(matchMonthSelectOption(paddedOpts, 1), { index: 0, value: '01' });
    assert.deepEqual(matchMonthSelectOption(paddedOpts, 10), { index: 1, value: '10' });

    const yearOpts = [
      { value: '27', label: '2027' },
      { value: '28', label: '2028' },
    ];
    assert.deepEqual(matchYearSelectOption(yearOpts, '2028'), { index: 1, value: '28' });
    assert.deepEqual(matchYearSelectOption(yearOpts, '28'), { index: 1, value: '28' });
  });

  it('skips CVV by default and fills it only when includeCvv=true', () => {
    const fields: FormFieldDescriptor[] = [
      makeField({ fieldId: 'name', autocomplete: 'cc-name' }),
      makeField({ fieldId: 'num', autocomplete: 'cc-number' }),
      makeField({ fieldId: 'exp', autocomplete: 'cc-exp', maxLength: 5 }),
      makeField({ fieldId: 'cvv', inputType: 'password', autocomplete: 'cc-csc' }),
    ];
    const data = {
      cardholderName: 'Ada Example',
      number: DEMO_CARD,
      expMonth: '10',
      expYear: '2028',
      code: DEMO_CVV,
    };

    const defaultPlan = planCardFill(fields, data);
    assert.deepEqual(
      defaultPlan.actions.map((a) => [a.fieldId, a.value]),
      [
        ['name', 'Ada Example'],
        ['num', '4000000000004242'],
        ['exp', '10/28'],
      ],
    );
    assert.deepEqual(defaultPlan.skipped, [{ fieldId: 'cvv', reason: 'cvv_opt_in_required' }]);
    assert.doesNotMatch(JSON.stringify(defaultPlan.skipped), new RegExp(DEMO_CVV));

    const optInPlan = planCardFill(fields, data, { includeCvv: true });
    assert.deepEqual(optInPlan.actions.at(-1), {
      fieldId: 'cvv',
      kind: 'cc-csc',
      target: 'input',
      value: DEMO_CVV,
    });
  });
});

describe('identity field classifier & sensitive gov ID refusal', () => {
  it('classifies identity fields and refuses ssn/passport/license unless opted in', () => {
    const fields: FormFieldDescriptor[] = [
      makeField({ fieldId: 'first', autocomplete: 'given-name' }),
      makeField({ fieldId: 'last', autocomplete: 'family-name' }),
      makeField({ fieldId: 'full', autocomplete: 'name' }),
      makeField({ fieldId: 'email', inputType: 'email', autocomplete: 'email' }),
      makeField({ fieldId: 'country', tagName: 'select', autocomplete: 'country', options: [{ value: 'US', label: 'United States' }] }),
      makeField({ fieldId: 'ssn', name: 'ssn', label: 'Social Security Number' }),
      makeField({ fieldId: 'passport', name: 'passport_number' }),
      makeField({ fieldId: 'license', name: 'drivers_license' }),
    ];
    assert.equal(classifyIdentityField(fields[5]!).eligible, true);
    const data = {
      firstName: 'Ada',
      lastName: 'Example',
      email: 'ada@example.test',
      country: 'United States',
      ssn: DEMO_SSN,
      passportNumber: DEMO_PASSPORT,
      licenseNumber: DEMO_LICENSE,
    };

    const safePlan = planIdentityFill(fields, data);
    assert.deepEqual(
      safePlan.actions.map((a) => [a.fieldId, a.value]),
      [
        ['first', 'Ada'],
        ['last', 'Example'],
        ['full', 'Ada Example'],
        ['email', 'ada@example.test'],
        ['country', 'US'],
      ],
    );
    assert.deepEqual(safePlan.skipped, [
      { fieldId: 'ssn', reason: 'sensitive_gov_id_opt_in_required' },
      { fieldId: 'passport', reason: 'sensitive_gov_id_opt_in_required' },
      { fieldId: 'license', reason: 'sensitive_gov_id_opt_in_required' },
    ]);
    const serialized = JSON.stringify(safePlan.skipped);
    assert.doesNotMatch(serialized, new RegExp(DEMO_SSN));
    assert.doesNotMatch(serialized, new RegExp(DEMO_PASSPORT));
    assert.doesNotMatch(serialized, new RegExp(DEMO_LICENSE));

    const optIn = planIdentityFill(fields, data, { includeSensitiveGovIds: true });
    assert.equal(optIn.actions.length, 8);
    assert.equal(optIn.skipped.length, 0);
  });
});

describe('F8 email vs username fill choice helper', () => {
  it('offers distinct Fill username / Fill email choices ordered by target field, or a single choice when identical', () => {
    const emailField = makeField({ inputType: 'email', autocomplete: 'email' });
    const userField = makeField({ autocomplete: 'username' });
    const eitherField = makeField({ name: 'login', placeholder: 'Email or username' });

    assert.equal(classifyIdentifierField(emailField), 'email');
    assert.equal(classifyIdentifierField(userField), 'username');
    assert.equal(classifyIdentifierField(eitherField), 'either');
    assert.equal(classifyIdentifierField(makeField({ name: 'otp_code' })), null);

    const distinctOnEmail = buildIdentifierFillChoices({
      field: emailField,
      username: 'ada_dev',
      emailCandidates: ['ada@example.test'],
    });
    assert.equal(distinctOnEmail.recommended, 'email');
    assert.deepEqual(
      distinctOnEmail.choices.map((c) => c.label),
      ['Fill email', 'Fill username'],
    );

    const distinctOnUser = buildIdentifierFillChoices({
      field: userField,
      username: 'ada_dev',
      emailCandidates: ['ada@example.test'],
    });
    assert.equal(distinctOnUser.recommended, 'username');
    assert.deepEqual(
      distinctOnUser.choices.map((c) => c.label),
      ['Fill username', 'Fill email'],
    );

    const identical = buildIdentifierFillChoices({
      field: emailField,
      username: 'ada@example.test',
      emailCandidates: ['ADA@example.test'],
    });
    assert.equal(identical.choices.length, 1);
    assert.equal(identical.choices[0]!.label, 'Fill email');
  });
});
