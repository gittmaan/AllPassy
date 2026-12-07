import { describe, expect, test } from 'bun:test';
import { createRecord, filterRecords, openVault, parseBackup, sealVault, serializeBackup, validateState } from '../public/src/vault.js';

const sample = { version: 1, records: [{ id: 'one', category: 'login', title: 'Mail', fields: { username: 'ava', password: 'secret' } }] };

 describe('encrypted vault', () => {
  test('criterion 3: encrypts and decrypts complete vault state', async () => {
    const envelope = await sealVault('correct horse battery staple', sample);
    expect(JSON.stringify(envelope)).not.toContain('secret');
    expect(await openVault('correct horse battery staple', envelope)).toEqual(sample);
  });

  test('criterion 4: wrong password and tampering fail without plaintext', async () => {
    const envelope = await sealVault('correct horse battery staple', sample);
    await expect(openVault('wrong password entirely', envelope)).rejects.toThrow('Incorrect master password or damaged vault.');
    const tampered = { ...envelope, ciphertext: envelope.ciphertext.slice(0, -4) + 'AAAA' };
    await expect(openVault('correct horse battery staple', tampered)).rejects.toThrow('Incorrect master password or damaged vault.');
  });

  test('criterion 2: records validate and search across metadata and fields', () => {
    expect(filterRecords(sample.records, 'AVA')[0].title).toBe('Mail');
    expect(filterRecords(sample.records, 'secret', 'login')).toHaveLength(1);
    expect(filterRecords(sample.records, 'missing')).toHaveLength(0);
    expect(() => validateState({ version: 1, records: [{ ...sample.records[0], fields: { password: 1 } }] })).toThrow('Invalid vault field.');
    expect(createRecord({ category: 'note', title: '  Note  ', fields: { body: 42 } }).fields.body).toBe('42');
    expect(() => validateState({ version: 1, records: [{ ...sample.records[0], title: '  ' }] })).toThrow('Invalid vault record.');
    expect(() => validateState({ version: 1, records: [sample.records[0], sample.records[0]] })).toThrow('Invalid vault record.');
    expect(() => validateState({ version: 1, records: [{ ...sample.records[0], fields: { body: 'x'.repeat(2001) } }] })).toThrow('Invalid vault field.');
    expect(() => validateState({ version: 1, records: [{ ...sample.records[0], createdAt: 12 }] })).toThrow('Invalid vault record metadata.');
  });
});

describe('record filtering', () => {
  test('criterion 2: category filters combine with case-insensitive search', () => {
    const records = [
      { id: 'login', category: 'login', title: 'Work mail', fields: { username: 'ava' } },
      { id: 'note', category: 'note', title: 'Travel plan', fields: { body: 'Lisbon' } },
    ];
    expect(filterRecords(records, 'AVA')).toEqual([records[0]]);
    expect(filterRecords(records, 'plan', 'note')).toEqual([records[1]]);
    expect(filterRecords(records, 'mail', 'note')).toEqual([]);
  });
});

describe('encrypted backup data', () => {
  test('criterion 5: exported envelope round-trips without plaintext secrets', async () => {
    const envelope = await sealVault('correct horse battery staple', sample);
    const backup = serializeBackup(envelope);
    expect(backup).not.toContain('secret');
    expect(await openVault('correct horse battery staple', parseBackup(backup))).toEqual(sample);
    expect(() => parseBackup(JSON.stringify({ format: 'allpassy-encrypted-vault', version: 1, kdf: 'PBKDF2-SHA-256', iterations: 1, salt: 'x', iv: 'x', ciphertext: 'x' }))).toThrow('Invalid encrypted backup.');
  });
});
