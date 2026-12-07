import { deflateRawSync } from 'node:zlib';
import { describe, expect, test } from 'bun:test';
import { readZip } from '../public/src/zip.js';

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function zip(entries, method = 0) {
  const local = [];
  const central = [];
  let offset = 0;
  for (const [name, rawValue] of entries) {
    const nameBytes = Buffer.from(name);
    const raw = Buffer.from(rawValue);
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0, 6);
    header.writeUInt16LE(method, 8);
    header.writeUInt32LE(crc32(raw), 14);
    header.writeUInt32LE(compressed.length, 18);
    header.writeUInt32LE(raw.length, 22);
    header.writeUInt16LE(nameBytes.length, 26);
    local.push(header, nameBytes, compressed);
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50, 0);
    directory.writeUInt16LE(20, 4);
    directory.writeUInt16LE(20, 6);
    directory.writeUInt16LE(0, 8);
    directory.writeUInt16LE(method, 10);
    directory.writeUInt32LE(crc32(raw), 16);
    directory.writeUInt32LE(compressed.length, 20);
    directory.writeUInt32LE(raw.length, 24);
    directory.writeUInt16LE(nameBytes.length, 28);
    directory.writeUInt32LE(offset, 42);
    central.push(directory, nameBytes);
    offset += header.length + nameBytes.length + compressed.length;
  }
  const centralBytes = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, centralBytes, end]);
}

describe('1PUX ZIP reader', () => {
  test('criterion 1: reads stored and deflated entries', async () => {
    for (const method of [0, 8]) {
      const entries = await readZip(zip([['export.data', '{"accounts":[]}'], ['files/a.bin', Buffer.from([0, 1, 255])]], method));
      expect(new TextDecoder().decode(entries.get('export.data'))).toBe('{"accounts":[]}');
      expect([...entries.get('files/a.bin')]).toEqual([0, 1, 255]);
    }
  });

  test('criterion 6: rejects traversal, encrypted, and unsupported entries', async () => {
    await expect(readZip(zip([['../outside', 'x']]))).rejects.toThrow('Unsafe ZIP entry path.');
    await expect(readZip(zip([['export.data', 'x']], 12))).rejects.toThrow('Unsupported ZIP compression method.');
    const encrypted = Buffer.from(zip([['export.data', 'x']]));
    encrypted.writeUInt16LE(1, 6);
    encrypted.writeUInt16LE(1, encrypted.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])) + 8);
    await expect(readZip(encrypted)).rejects.toThrow('Encrypted ZIP entries are not supported.');
  });
  test('criterion 6: enforces output limit during deflate and rejects overlapping entries', async () => {
    const bomb = Buffer.from(zip([['files/large.bin', 'x'.repeat(100_000)]], 8));
    const eocd = bomb.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    const centralOffset = bomb.readUInt32LE(eocd + 16);
    bomb.writeUInt32LE(1, centralOffset + 24);
    bomb.writeUInt32LE(1, 22);
    await expect(readZip(bomb, { maxUncompressedBytes: 16 })).rejects.toThrow('ZIP contents exceed available storage.');

    const overlap = Buffer.from(zip([['a.txt', 'first'], ['b.txt', 'second']]));
    const directoryStart = overlap.readUInt32LE(overlap.length - 22 + 16);
    const secondCentral = directoryStart + 46 + Buffer.byteLength('a.txt');
    overlap.writeUInt32LE(0, secondCentral + 42);
    await expect(readZip(overlap)).rejects.toThrow('ZIP local and central entry names differ.');
  });
  test('criterion 6: enforces streamed output and quota-based entry count', async () => {
    const forged = Buffer.from(zip([['files/large.bin', 'x'.repeat(100_000)]], 8));
    const eocd = forged.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    const central = forged.readUInt32LE(eocd + 16);
    forged.writeUInt32LE(1, central + 24);
    forged.writeUInt32LE(1, 22);
    await expect(readZip(forged, { maxUncompressedBytes: 16 })).rejects.toThrow('ZIP contents exceed available storage.');
    await expect(readZip(zip([['a', '1'], ['b', '2']]), { maxEntries: 1 })).rejects.toThrow('ZIP entry count exceeds available storage.');
  });
  test('criterion 6: rejects a central directory that extends beyond EOCD', async () => {
    const malformed = Buffer.from(zip([['a.txt', 'a']]));
    const eocd = malformed.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    const size = malformed.readUInt32LE(eocd + 12);
    malformed.writeUInt32LE(size + 1, eocd + 12);
    await expect(readZip(malformed)).rejects.toThrow('Invalid ZIP central directory bounds.');
  });
});
