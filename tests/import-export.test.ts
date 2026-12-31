import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  decryptExportJson,
  encryptExportJson,
  ExportError,
  exportPlaintextCsv,
} from '../src/crypto/export.js';
import {
  import1PasswordCsv,
  importBitwardenCsv,
  importBitwardenJson,
  importChromeCsv,
  importLastPassCsv,
  ImportError,
  parseCsv,
  previewImportDuplicates,
  safeParseJson,
} from '../src/core/import-parsers.js';

describe('encrypted JSON export & opt-in plaintext CSV export', () => {
  it('round-trips encrypted JSON preserving unknown fields, attachments, and fido2Credentials', async () => {
    const password = 'Export!Passphrase-9876';
    const payload = {
      encrypted: false,
      folders: [{ id: 'f1', name: 'Work' }],
      items: [
        {
          id: 'i1',
          type: 1,
          name: 'Demo',
          login: {
            username: 'mira@example.test',
            password: 'DemoLoginPw!42',
            fido2Credentials: [{ credentialId: 'cred-1', rpId: 'app.example.test' }],
          },
          attachments: [{ id: 'att-1', fileName: 'recovery.txt' }],
          unknownVendorField: { keep: true, nested: [1, 2, 3] },
        },
      ],
    };

    const env = await encryptExportJson(payload, password);
    assert.equal(env.format, 'notchkey-encrypted-export');
    assert.equal(env.v, 1);
    assert.equal(env.kdf, 'pbkdf2-sha256');
    assert.equal(env.iterations, 600_000);
    assert.doesNotMatch(JSON.stringify(env), /DemoLoginPw!42|mira@example\.test|Export!Passphrase/);

    const decrypted = await decryptExportJson(env, password);
    assert.deepEqual(decrypted, payload);

    // Wrong password fails closed without leaking password.
    await assert.rejects(
      () => decryptExportJson(env, 'Wrong!Passphrase-1234'),
      (err) => err instanceof ExportError && err.code === 'decrypt_failed' && !err.message.includes('Wrong!'),
    );

    // Tampered ciphertext fails closed.
    const ctBuf = Buffer.from(env.ct, 'base64');
    ctBuf[0] = (ctBuf[0] ?? 0) ^ 0xff;
    await assert.rejects(
      () => decryptExportJson({ ...env, ct: ctBuf.toString('base64') }, password),
      (err) => err instanceof ExportError && err.code === 'decrypt_failed',
    );

    // Tampered envelope version/iterations/extra key fails closed.
    await assert.rejects(
      () => decryptExportJson({ ...env, iterations: 100_000 }, password),
      (err) => err instanceof ExportError && err.code === 'envelope_invalid',
    );
    await assert.rejects(
      () => decryptExportJson({ ...env, extra: 'bad' }, password),
      (err) => err instanceof ExportError && err.code === 'envelope_invalid',
    );

    // Short export password rejected.
    await assert.rejects(
      () => encryptExportJson(payload, 'short123'),
      (err) => err instanceof ExportError && err.code === 'password_too_short',
    );
  });

  it('hard-refuses plaintext CSV unless opted in and reports formulaRiskCount without mutating passwords', () => {
    const rows = [
      {
        folder: 'Work',
        favorite: true,
        name: 'SheetRisk',
        username: 'mira@example.test',
        password: '=SUM(A1:A2)',
        uris: ['https://app.example.test/'],
        notes: 'keep, "quoted"\nline2',
      },
    ];
    assert.throws(
      () => exportPlaintextCsv(rows, { allowPlaintextCsv: false }),
      (err) => err instanceof ExportError && err.code === 'plaintext_opt_in_required',
    );
    const out = exportPlaintextCsv(rows, { allowPlaintextCsv: true });
    assert.equal(out.formulaRiskCount, 1);
    assert.ok(out.csv.includes('=SUM(A1:A2)'), 'password must not be silently mutated');
    assert.ok(out.csv.includes('"keep, ""quoted""\nline2"'));
  });
});

describe('RFC 4180 CSV, safe JSON, import parsers, and duplicate preview', () => {
  it('parses RFC 4180 CSV edge cases and rejects malformed or oversized inputs', () => {
    const csv = '\uFEFFa,b,c\r\n"hello, world","say ""hi""","line1\nline2"\r\n';
    assert.deepEqual(parseCsv(csv), [
      ['a', 'b', 'c'],
      ['hello, world', 'say "hi"', 'line1\nline2'],
    ]);
    assert.throws(
      () => parseCsv('a,"unclosed'),
      (err) => err instanceof ImportError && err.code === 'invalid_csv',
    );
    assert.throws(
      () => parseCsv('a,bad"quote'),
      (err) => err instanceof ImportError && err.code === 'invalid_csv',
    );
    assert.throws(
      () => parseCsv('a,b\n1,2\n3,4\n', { maxRows: 2 }),
      (err) => err instanceof ImportError && err.code === 'row_limit_exceeded',
    );
    assert.throws(
      () => parseCsv('1234567890', { maxBytes: 5 }),
      (err) => err instanceof ImportError && err.code === 'size_limit_exceeded',
    );
  });

  it('strips prototype-pollution keys in safeParseJson', () => {
    const parsed = safeParseJson('{"ok":1,"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2}}') as Record<string, unknown>;
    assert.equal(parsed.ok, 1);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, 'prototype'), false);
  });

  it('imports Bitwarden JSON (incl. folders + fido2Credentials) and refuses encrypted JSON', () => {
    const raw = JSON.stringify({
      encrypted: false,
      folders: [{ id: 'f1', name: 'Work' }],
      items: [
        {
          type: 1,
          name: 'Alpha',
          folderId: 'f1',
          favorite: true,
          notes: 'note',
          login: {
            username: 'mira@example.test',
            password: 'Pw!Alpha12345',
            uris: [{ uri: 'https://alpha.example.test/' }],
            totp: 'JBSWY3DPEHPK3PXP',
            fido2Credentials: [{ credentialId: 'pk-1' }],
          },
        },
        { type: 2, name: 'Secure Note' },
        'bad-entry',
      ],
    });
    const res = importBitwardenJson(raw);
    assert.equal(res.format, 'bitwarden-json');
    assert.equal(res.items.length, 1);
    assert.deepEqual(res.folders, ['Work']);
    assert.equal(res.skippedCount, 1);
    assert.equal(res.malformedCount, 1);
    assert.equal(res.items[0]!.folder, 'Work');
    assert.equal(res.items[0]!.favorite, true);
    assert.ok(res.items[0]!.extra?.fido2Credentials);

    assert.throws(
      () => importBitwardenJson(JSON.stringify({ encrypted: true, data: 'abc' })),
      (err) => err instanceof ImportError && err.code === 'encrypted_import_unsupported',
    );
  });

  it('imports Bitwarden CSV, LastPass CSV, Chrome CSV, and 1Password CSV', () => {
    const bw = importBitwardenCsv(
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n' +
        'Personal,1,login,BW Site,hi,,0,https://bw.example.test/,mira@example.test,BwPw!123456,OTP1\r\n' +
        ',,note,Skip Me,,,,,,,,\r\n',
    );
    assert.equal(bw.items.length, 1);
    assert.equal(bw.skippedCount, 1);
    assert.equal(bw.items[0]!.favorite, true);
    assert.equal(bw.items[0]!.totp, 'OTP1');

    const lp = importLastPassCsv(
      'url,username,password,totp,extra,name,grouping,fav\r\n' +
        'https://lp.example.test/,mira@example.test,LpPw!123456,,memo,LP Site,Work,1\r\n' +
        'http://sn,,, ,note,Secure Note,,0\r\n',
    );
    assert.equal(lp.items.length, 1);
    assert.equal(lp.skippedCount, 1);
    assert.equal(lp.items[0]!.folder, 'Work');

    const ch = importChromeCsv(
      'name,url,username,password,note\r\n' +
        'Chrome Site,https://ch.example.test/,mira@example.test,ChPw!123456,c-note\r\n',
    );
    assert.equal(ch.items.length, 1);
    assert.equal(ch.items[0]!.notes, 'c-note');

    const op = import1PasswordCsv(
      'Title,Url,Username,Password,OTPAuth,Notes,Vault,Type\r\n' +
        '1P Site,https://op.example.test/,mira@example.test,OpPw!123456,otpauth://totp/x,o-note,Private,Login\r\n' +
        'Card,,,,,note,Private,Credit Card\r\n',
    );
    assert.equal(op.items.length, 1);
    assert.equal(op.skippedCount, 1);
    assert.equal(op.items[0]!.folder, 'Private');
  });

  it('flags exact URL+username+password duplicates against existing items and within batch', () => {
    const existing = [
      {
        name: 'Existing',
        username: 'mira@example.test',
        password: 'SamePassword!1',
        uris: ['https://dup.example.test/'],
        notes: '',
        totp: null,
        folder: null,
        favorite: false,
      },
    ];
    const incoming = [
      { ...existing[0]!, name: 'Dup of Existing' },
      { ...existing[0]!, name: 'Unique A', password: 'DifferentPassword!2' },
      { ...existing[0]!, name: 'Dup of Batch', password: 'DifferentPassword!2' },
    ];
    const preview = previewImportDuplicates(incoming, existing);
    assert.equal(preview.unique.length, 1);
    assert.equal(preview.unique[0]!.name, 'Unique A');
    assert.equal(preview.duplicateCount, 2);
    assert.equal(preview.duplicates[0]!.source, 'existing');
    assert.equal(preview.duplicates[0]!.matchIndex, 0);
    assert.equal(preview.duplicates[1]!.source, 'batch');
    assert.equal(preview.duplicates[1]!.matchIndex, 1);
  });
});
