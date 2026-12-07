import { deflateRawSync } from 'node:zlib';
import { describe, expect, test } from 'bun:test';
import { parse1Pux } from '../public/src/onepux.js';

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function zip(entries) {
  const local = [];
  const central = [];
  let offset = 0;
  for (const [name, rawValue] of entries) {
    const nameBytes = Buffer.from(name);
    const raw = Buffer.from(rawValue);
    const compressed = deflateRawSync(raw);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0); header.writeUInt16LE(20, 4); header.writeUInt16LE(8, 8);
    header.writeUInt32LE(crc32(raw), 14); header.writeUInt32LE(compressed.length, 18); header.writeUInt32LE(raw.length, 22); header.writeUInt16LE(nameBytes.length, 26);
    local.push(header, nameBytes, compressed);
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50, 0); directory.writeUInt16LE(20, 4); directory.writeUInt16LE(20, 6); directory.writeUInt16LE(8, 10);
    directory.writeUInt32LE(crc32(raw), 16); directory.writeUInt32LE(compressed.length, 20); directory.writeUInt32LE(raw.length, 24); directory.writeUInt16LE(nameBytes.length, 28); directory.writeUInt32LE(offset, 42);
    central.push(directory, nameBytes);
    offset += header.length + nameBytes.length + compressed.length;
  }
  const directoryBytes = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(directoryBytes.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directoryBytes, end]);
}

const sourceItem = {
  uuid: 'item-login-1', categoryUuid: '001', createdAt: 1710000000, updatedAt: 1710000001,
  overview: { title: 'Work account', urls: [{ label: 'website', url: 'https://example.test' }] },
  details: {
    loginFields: [
      { designation: 'username', value: 'alex@example.test', name: 'username', fieldType: 'E' },
      { designation: 'password', value: 'secret-value', name: 'password', fieldType: 'P' },
    ],
    notesPlain: 'Keep this note',
    documentAttributes: { documentId: 'attachment-1', fileName: 'proof.txt' },
    sections: [],
  },
};
const exportData = { accounts: [{ attrs: { uuid: 'account-1', name: 'Personal' }, vaults: [{ attrs: { uuid: 'vault-1', name: 'Private' }, items: [sourceItem] }] }] };
const attributes = { version: 3, description: '1Password Unencrypted Export', createdAt: 1710000000 };
const entries = [
  ['export.attributes', JSON.stringify(attributes)],
  ['export.data', JSON.stringify(exportData)],
  ['files/attachment-1___proof.txt', Buffer.from('file contents')],
];

describe('1PUX mapper', () => {
  test('criterion 2: maps login fields and preserves original item and attachment bytes', async () => {
    const result = await parse1Pux(zip(entries));
    expect(result.state.version).toBe(2);
    expect(result.state.records).toHaveLength(1);
    expect(result.state.records[0].category).toBe('login');
    expect(result.state.records[0].fields.username).toBe('alex@example.test');
    expect(result.state.records[0].fields.password).toBe('secret-value');
    expect(result.state.records[0].sourceData.item).toEqual(sourceItem);
    expect(result.state.records[0].attachmentIds).toHaveLength(1);
    expect(Buffer.from(result.state.attachments[0].dataBase64, 'base64').toString()).toBe('file contents');
    expect(result.report).toEqual({ importedItems: 1, importedAttachments: 1, skippedItems: 0 });
    expect(sourceItem.details).toBeDefined();
  });

  test('criterion 6: invalid 1PUX metadata fails before producing a vault', async () => {
    await expect(parse1Pux(zip([['export.attributes', '{}'], ['export.data', JSON.stringify(exportData)] ]))).rejects.toThrow('Unsupported 1PUX export attributes.');
  });
  test('criterion 6: rejects invalid item timestamps', async () => {
    const badData = structuredClone(exportData);
    badData.accounts[0].vaults[0].items[0].createdAt = 'not-a-timestamp';
    await expect(parse1Pux(zip([['export.attributes', JSON.stringify(attributes)], ['export.data', JSON.stringify(badData)]]))).rejects.toThrow('Invalid 1PUX item timestamp.');
  });
});
