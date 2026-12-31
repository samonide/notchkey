import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildCardCipherPayload,
  buildIdentityCipherPayload,
  buildSecureNoteCipherPayload,
  normalizeExpMonth,
  normalizeExpYear,
} from '../src/crypto/save-items.js';

describe('T1 #9: Secure Note (type 2) payload builder', () => {
  it('creates and edits a secure note while preserving unknown fields, attachments, and fido2Credentials', () => {
    const created = buildSecureNoteCipherPayload({
      name: 'Recovery notes',
      notes: 'Backup details stored locally.',
      folderId: 'folder-1',
      favorite: true,
      reprompt: true,
      fields: [{ name: 'Hint', value: 'Drawer', type: 0, customExtra: 'keep-me' }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    assert.equal(created.payload.type, 2);
    assert.deepEqual(created.payload.secureNote, { type: 0 });
    assert.equal(created.payload.reprompt, 1);
    assert.equal(created.payload.favorite, true);
    assert.equal(created.payload.folderId, 'folder-1');

    const existing = {
      ...created.payload,
      id: 'note-1',
      revisionDate: '2026-12-01T00:00:00Z',
      attachments: [{ id: 'att-1', fileName: 'keys.txt', size: 120 }],
      login: { fido2Credentials: [{ credentialId: 'cred-1' }] },
      unknownTopLevel: { nested: [1, 2, 3] },
      secureNote: { type: 0, vendorNoteMeta: 'preserve-me' },
    };
    const snapshot = structuredClone(existing);

    const edited = buildSecureNoteCipherPayload({ notes: 'Updated note body.' }, existing);
    assert.equal(edited.ok, true);
    if (!edited.ok) return;
    assert.equal(edited.payload.notes, 'Updated note body.');
    assert.equal(edited.payload.name, 'Recovery notes');
    assert.deepEqual(edited.payload.secureNote, { type: 0, vendorNoteMeta: 'preserve-me' });
    assert.deepEqual(edited.payload.attachments, existing.attachments);
    assert.deepEqual(edited.payload.login, existing.login);
    assert.deepEqual(edited.payload.unknownTopLevel, existing.unknownTopLevel);
    // Non-mutation guarantee.
    assert.deepEqual(existing, snapshot);
  });

  it('refuses wrong cipher type, missing name, and invalid secureNoteType', () => {
    assert.deepEqual(buildSecureNoteCipherPayload({ name: 'x' }, { type: 1, name: 'login' }), {
      ok: false,
      reason: 'wrong_type',
    });
    assert.deepEqual(buildSecureNoteCipherPayload({ name: '   ' }), {
      ok: false,
      reason: 'no_name',
    });
    assert.deepEqual(buildSecureNoteCipherPayload({ name: 'Note', secureNoteType: -1 }), {
      ok: false,
      reason: 'invalid_secure_note_type',
    });
  });
});

describe('T1 #9: Credit Card (type 3) payload builder & expiry edge cases', () => {
  it('handles single-digit months and preserves October "10" verbatim (Bitwarden #26067)', () => {
    for (const [input, want] of [
      ['1', '1'],
      ['01', '1'],
      [1, '1'],
      ['9', '9'],
      ['09', '9'],
      ['10', '10'],
      [10, '10'],
      ['11', '11'],
      ['12', '12'],
      ['', null],
      [null, null],
    ] as const) {
      assert.deepEqual(normalizeExpMonth(input), { ok: true, value: want });
    }

    for (const bad of ['0', '00', '13', '-1', '100', '1a', 'Oct', 1.5]) {
      assert.deepEqual(normalizeExpMonth(bad as string | number), {
        ok: false,
        reason: 'invalid_exp_month',
      });
    }
  });

  it('normalizes 2-digit and 4-digit years and rejects invalid years', () => {
    assert.deepEqual(normalizeExpYear('28'), { ok: true, value: '2028' });
    assert.deepEqual(normalizeExpYear('2031'), { ok: true, value: '2031' });
    assert.deepEqual(normalizeExpYear(2029), { ok: true, value: '2029' });
    assert.deepEqual(normalizeExpYear(''), { ok: true, value: null });
    for (const bad of ['9', '999', '1969', '2200', 'abcd']) {
      assert.deepEqual(normalizeExpYear(bad), { ok: false, reason: 'invalid_exp_year' });
    }
  });

  it('creates and edits a card with Luhn warning metadata (never blocks valid test cards) and preserves unknown fields', () => {
    const created = buildCardCipherPayload({
      name: 'Test Card',
      cardholderName: 'Mira Holt',
      brand: 'Visa',
      number: '4000 0000 0000 4242',
      expMonth: '10',
      expYear: '29',
      code: '123',
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    assert.equal(created.payload.type, 3);
    assert.equal(created.payload.card.number, '4000000000004242');
    assert.equal(created.payload.card.expMonth, '10');
    assert.equal(created.payload.card.expYear, '2029');
    assert.equal(created.payload.card.code, '123');
    // 4000000000004242 is a non-Luhn test number -> warns without blocking.
    assert.deepEqual(created.warnings, ['luhn_check_failed']);

    const existing = {
      ...created.payload,
      attachments: [{ id: 'att-card' }],
      extraCardMeta: 'keep',
      card: { ...created.payload.card, issuerHint: 'sandbox' },
    };
    const snapshot = structuredClone(existing);

    const edited = buildCardCipherPayload({ expMonth: '01', code: '9876' }, existing);
    assert.equal(edited.ok, true);
    if (!edited.ok) return;
    assert.equal(edited.payload.card.expMonth, '1');
    assert.equal(edited.payload.card.expYear, '2029');
    assert.equal(edited.payload.card.number, '4000000000004242');
    assert.equal(edited.payload.card.code, '9876');
    assert.equal(edited.payload.card.issuerHint, 'sandbox');
    assert.deepEqual(edited.payload.attachments, existing.attachments);
    assert.equal(edited.payload.extraCardMeta, 'keep');
    assert.deepEqual(existing, snapshot);
  });

  it('rejects bad card number/CVV with zero secret leakage in errors', () => {
    const badNum = '4000-ABCD-0000-4242';
    const numRes = buildCardCipherPayload({ name: 'Bad', number: badNum });
    assert.deepEqual(numRes, { ok: false, reason: 'invalid_card_number' });
    assert.equal(JSON.stringify(numRes).includes('4000'), false);
    assert.equal(JSON.stringify(numRes).includes('4242'), false);

    const badCvv = '99X';
    const cvvRes = buildCardCipherPayload({ name: 'Bad', code: badCvv });
    assert.deepEqual(cvvRes, { ok: false, reason: 'invalid_cvv' });
    assert.equal(JSON.stringify(cvvRes).includes('99X'), false);
  });
});

describe('T1 #9: Identity (type 4) payload builder & prototype-pollution safety', () => {
  it('creates and edits an identity preserving all 18 fields, unknown fields, and attachments', () => {
    const created = buildIdentityCipherPayload({
      name: 'Personal',
      title: 'Ms',
      firstName: 'Mira',
      lastName: 'Holt',
      address1: '10 Test Way',
      city: 'Exampleton',
      postalCode: '00000',
      country: 'XX',
      email: 'mira@example.test',
      phone: '+1-555-0100',
      ssn: '000-00-0000',
      username: 'mira.holt',
      passportNumber: 'TEST00001',
      licenseNumber: 'DL-00001',
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    assert.equal(created.payload.type, 4);
    assert.equal(created.payload.identity.firstName, 'Mira');
    assert.equal(created.payload.identity.middleName, null);
    assert.equal(created.payload.identity.ssn, '000-00-0000');
    assert.equal(created.payload.identity.email, 'mira@example.test');

    const existing = {
      ...created.payload,
      attachments: [{ id: 'att-id' }],
      identity: { ...created.payload.identity, customRegion: 'eu-north' },
    };
    const edited = buildIdentityCipherPayload({ city: 'Newtown', company: 'Example Co' }, existing);
    assert.equal(edited.ok, true);
    if (!edited.ok) return;
    assert.equal(edited.payload.identity.city, 'Newtown');
    assert.equal(edited.payload.identity.company, 'Example Co');
    assert.equal(edited.payload.identity.ssn, '000-00-0000');
    assert.equal(edited.payload.identity.customRegion, 'eu-north');
    assert.deepEqual(edited.payload.attachments, existing.attachments);
  });

  it('strips __proto__, constructor, and prototype keys without polluting Object.prototype', () => {
    const polluted = JSON.parse(
      '{"type":2,"name":"Safe","__proto__":{"polluted":true},"secureNote":{"type":0,"constructor":{"bad":1},"prototype":{"bad":2},"ok":true}}',
    ) as Record<string, unknown>;

    const res = buildSecureNoteCipherPayload({ notes: 'Clean' }, polluted);
    assert.equal(res.ok, true);
    if (!res.ok) return;
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(res.payload, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(res.payload.secureNote, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(res.payload.secureNote, 'prototype'), false);
    assert.equal(res.payload.secureNote.ok, true);
  });
});
