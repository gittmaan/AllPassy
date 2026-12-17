import { availableStorageBytes, compareAndSaveEnvelope, ensureEnvelopeFits, envelopeSizeBytes, migrateLegacyEnvelope } from '../public/src/storage.js';
import { describe, expect, test } from 'bun:test';
import { createRecord, filterRecords, mergeVaultStates, openVault, parseBackup, removeRecord, restoreBackup, sealVault, serializeBackup, validateState } from '../public/src/vault.js';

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
describe('attachment state', () => {
  test('criterion 3: attachment bytes validate and remain encrypted in vault backups', async () => {
    const state = { version: 2, records: [{ id: 'item', category: 'custom', title: 'Document', fields: {}, attachmentIds: ['file'], sourceData: { categoryUuid: 'unknown' } }], attachments: [{ id: 'file', name: 'file.txt', mimeType: 'text/plain', size: 3, dataBase64: 'AQID' }] };
    validateState(state);
    const envelope = await sealVault('correct horse battery staple', state);
    const backup = serializeBackup(envelope);
    expect(backup).not.toContain('AQID');
    expect(await openVault('correct horse battery staple', parseBackup(backup))).toEqual(state);
    expect(() => validateState({ ...state, records: [{ ...state.records[0], attachmentIds: ['missing'] }] })).toThrow('Missing referenced attachment.');
  });
});
function emptyStorage() { return { items: new Map(), getItem(key) { return this.items.get(key) ?? null; }, removeItem(key) { this.items.delete(key); } }; }

function fakeIndexedDb(initial) {
  const store = { value: initial };
  const database = {
    transaction() {
      const transaction = { error: null, oncomplete: null, onabort: null, onerror: null };
      const fail = () => queueMicrotask(() => transaction.onabort?.());
      transaction.abort = fail;
      transaction.objectStore = () => ({
        get() {
          const request = { result: store.value, error: null, onsuccess: null, onerror: null };
          queueMicrotask(() => request.onsuccess?.());
          return request;
        },
        put(value) {
          store.value = value;
          queueMicrotask(() => transaction.oncomplete?.());
        },
      });
      return transaction;
    },
    close() {},
  };
  return {
    open() {
      const request = { result: database, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => request.onsuccess?.());
      return request;
    },
    stored: () => store.value,
  };
}

describe('backup restore', () => {
  test('criterion 1: restoring a backup never returns or stores the master password in cleartext', async () => {
    const password = 'correct horse battery staple';
    const envelope = await sealVault(password, sample);
    let saved = null;
    const result = await restoreBackup({ envelope, password, currentEnvelope: null, save: async (_expected, sealed) => { saved = sealed; } });
    expect(result).toEqual(sample);
    expect(JSON.stringify(result)).not.toContain(password);
    expect(JSON.stringify(saved)).not.toContain('secret');
  });

  test('criterion 2: a stale backup restore fails and leaves the stored vault unchanged', async () => {
    const staleEnvelope = await sealVault('correct horse battery staple', sample);
    const changed = { version: 1, records: [{ id: 'two', category: 'note', title: 'Newer', fields: { body: 'changed in another tab' } }] };
    const changedEnvelope = await sealVault('correct horse battery staple', changed);
    // store moved on after the file was selected: snapshot differs from storage
    const factory = fakeIndexedDb(changedEnvelope);
    await expect(restoreBackup({ envelope: staleEnvelope, password: 'correct horse battery staple', currentEnvelope: staleEnvelope, save: (expected) => compareAndSaveEnvelope(expected, staleEnvelope, { factory, storage: emptyStorage() }) }))
      .rejects.toThrow('Vault changed in another tab. Reload before importing.');
    expect(factory.stored()).toBe(changedEnvelope);
    // store unchanged since the file was selected: restore proceeds
    const sameFactory = fakeIndexedDb(changedEnvelope);
    const restored = await restoreBackup({ envelope: staleEnvelope, password: 'correct horse battery staple', currentEnvelope: changedEnvelope, save: (expected) => compareAndSaveEnvelope(expected, staleEnvelope, { factory: sameFactory, storage: emptyStorage() }) });
    expect(restored).toEqual(sample);
    expect(sameFactory.stored()).toBe(staleEnvelope);
  });

  test('criterion 1: a wrong backup password fails without writing', async () => {
    const envelope = await sealVault('correct horse battery staple', sample);
    const writes = [];
    await expect(restoreBackup({ envelope, password: 'wrong password entirely', currentEnvelope: null, save: async () => writes.push(1) })).rejects.toThrow('Incorrect master password or damaged vault.');
    expect(writes).toHaveLength(0);
  });

  test('criterion 1: the page has no native prompt and the backup field is masked', async () => {
    const app = await Bun.file(new URL('../public/app.js', import.meta.url)).text();
    const page = await Bun.file(new URL('../public/index.html', import.meta.url)).text();
    expect(app).not.toMatch(/\bprompt\(/);
    expect(page).toMatch(/<input id="backup-password"[^>]*type="password"/);
  });
});
describe('record deletion', () => {
  test('criterion 3: deleting a record through the vault state removes attachments no longer referenced', () => {
    const state = { version: 2, records: [
      { id: 'keep', category: 'custom', title: 'Keep', fields: {}, attachmentIds: ['file-a'] },
      { id: 'drop', category: 'custom', title: 'Drop', fields: {}, attachmentIds: ['file-b'] },
    ], attachments: [
      { id: 'file-a', name: 'a.txt', mimeType: 'text/plain', size: 0, dataBase64: '' },
      { id: 'file-b', name: 'b.txt', mimeType: 'text/plain', size: 0, dataBase64: '' },
    ] };
    const next = removeRecord(state, 'drop');
    expect(next.records.map(({ id }) => id)).toEqual(['keep']);
    expect(next.attachments.map(({ id }) => id)).toEqual(['file-a']);
    expect(next.attachments.length).toBeLessThanOrEqual(state.attachments.length);
    expect(() => validateState(next)).not.toThrow();
  });

  test('criterion 3: deleting from a version-1 vault keeps the vault valid and stores no attachments', () => {
    const state = { version: 1, records: [
      { id: 'one', category: 'note', title: 'One', fields: { body: 'x' } },
      { id: 'two', category: 'note', title: 'Two', fields: { body: 'y' } },
    ] };
    const next = removeRecord(state, 'one');
    expect(next).toEqual({ version: 1, records: [state.records[1]] });
    expect(() => validateState(next)).not.toThrow();
  });
});
describe('1PUX merge behavior', () => {
  test('criterion 4: merging the same source item twice does not duplicate its record or attachment', () => {
    const item = { id: 'random-1', category: 'login', title: 'Imported', fields: {}, attachmentIds: ['file-a'], sourceData: { format: '1PUX', account: 'account', vault: 'vault', item: { uuid: 'item' } } };
    const imported = { version: 2, records: [item], attachments: [{ id: 'file-a', name: 'file.txt', mimeType: 'text/plain', size: 0, dataBase64: '', sourcePath: 'files/file-a___file.txt' }], sourceMetadata: { format: '1PUX' } };
    const once = mergeVaultStates({ version: 1, records: [] }, imported);
    const twice = mergeVaultStates(once, imported);
    expect(twice.records).toHaveLength(1);
    expect(twice.attachments).toHaveLength(1);
    const orphan = { ...imported, records: [{ id: 'random-2', category: 'custom', title: 'Loose file', fields: { sourcePath: 'files/orphan.dat' }, attachmentIds: ['file-b'], sourceData: { format: '1PUX', orphanFile: true } }], attachments: [{ id: 'file-b', name: 'orphan.dat', mimeType: 'application/octet-stream', size: 0, dataBase64: '', sourcePath: 'files/orphan.dat' }] };
    const withOrphan = mergeVaultStates(twice, orphan);
    expect(mergeVaultStates(withOrphan, orphan).records).toHaveLength(2);
    expect(mergeVaultStates(withOrphan, orphan).attachments).toHaveLength(2);
    const anotherOrphan = { ...orphan, records: [{ ...orphan.records[0], id: 'random-3', fields: { sourcePath: 'another/orphan.dat' }, attachmentIds: ['file-c'], sourceData: { format: '1PUX', orphanFile: true, sourcePath: 'another/orphan.dat' } }], attachments: [{ ...orphan.attachments[0], id: 'file-c', sourcePath: 'another/orphan.dat' }] };
    const twoFiles = mergeVaultStates(withOrphan, anotherOrphan);
    expect(twoFiles.records).toHaveLength(3);
    expect(twoFiles.attachments).toHaveLength(3);
  });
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
describe('storage migration', () => {
  test('criterion 3: removes legacy data only after IndexedDB write succeeds', async () => {
    const calls = [];
    const legacy = JSON.stringify({ version: 1, ciphertext: 'encrypted' });
    const migrated = await migrateLegacyEnvelope(legacy, async (value) => calls.push(['save', value]), () => calls.push(['remove']));
    expect(migrated.ciphertext).toBe('encrypted');
    expect(calls.map(([name]) => name)).toEqual(['save', 'remove']);
    const failedCalls = [];
    await expect(migrateLegacyEnvelope(legacy, async () => { throw new Error('disk full'); }, () => failedCalls.push('remove'))).rejects.toThrow('disk full');
    expect(failedCalls).toEqual([]);
  });

  test('criterion 4: quota estimate accounts for current envelope replacement', async () => {
    expect(await availableStorageBytes({ estimate: async () => ({ quota: 1000, usage: 700 }), currentEnvelopeBytes: 120 })).toBe(420);
    expect(envelopeSizeBytes({ ciphertext: 'abc' })).toBeGreaterThan(3);
  });
  test('criterion 4: quota guard rejects before the storage write', () => {
    expect(() => ensureEnvelopeFits({ ciphertext: '12345' }, 100)).not.toThrow();
    expect(() => ensureEnvelopeFits({ ciphertext: '12345' }, 1)).toThrow('The imported vault exceeds available browser storage. Nothing was changed.');
  });
});
