const EOCD = 0x06054b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
const MAX_EOCD_SEARCH = 22 + 0xffff;

function u16(view, offset) {
  if (offset + 2 > view.byteLength) throw new Error('Truncated ZIP structure.');
  return view.getUint16(offset, true);
}
function u32(view, offset) {
  if (offset + 4 > view.byteLength) throw new Error('Truncated ZIP structure.');
  return view.getUint32(offset, true);
}
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function entryName(bytes) {
  let name;
  try { name = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('ZIP entry names must be valid UTF-8.'); }
  if (!name || name.includes('\0') || name.startsWith('/') || name.includes('\\') || name.split('/').some((part) => part === '..' || part === '.')) throw new Error('Unsafe ZIP entry path.');
  return name;
}
async function inflateRaw(bytes, maxOutputBytes) {
  if (typeof DecompressionStream !== 'function') throw new Error('This browser does not support ZIP deflate decompression.');
  const source = new ReadableStream({ start(controller) { controller.enqueue(bytes); controller.close(); } });
  const reader = source.pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > maxOutputBytes) {
        await reader.cancel();
        throw new Error('ZIP contents exceed available storage.');
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; }
  return output;
}

export async function readZip(input, { maxUncompressedBytes = Infinity, maxEntries = 65_535 } = {}) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(await input.arrayBuffer());
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const start = Math.max(0, bytes.length - MAX_EOCD_SEARCH);
  let endOffset = -1;
  for (let offset = bytes.length - 22; offset >= start; offset -= 1) {
    if (u32(view, offset) === EOCD) { endOffset = offset; break; }
  }
  if (endOffset < 0) throw new Error('ZIP end-of-central-directory record not found.');
  const disk = u16(view, endOffset + 4);
  const centralDisk = u16(view, endOffset + 6);
  const diskCount = u16(view, endOffset + 8);
  const totalCount = u16(view, endOffset + 10);
  const centralSize = u32(view, endOffset + 12);
  const centralOffset = u32(view, endOffset + 16);
  const commentLength = u16(view, endOffset + 20);
  if (disk || centralDisk || diskCount !== totalCount || endOffset + 22 + commentLength !== bytes.length) throw new Error('Multi-disk or malformed ZIP archives are not supported.');
  if (diskCount === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) throw new Error('ZIP64 archives are not supported.');
  if (centralOffset > endOffset || centralOffset + centralSize > endOffset) throw new Error('Invalid ZIP central directory bounds.');
  if (totalCount > maxEntries) throw new Error('ZIP entry count exceeds available storage.');

  const entries = new Map();
  const ranges = [];
  let offset = centralOffset;
  let totalUncompressed = 0;
  let totalActual = 0;
  for (let index = 0; index < totalCount; index += 1) {
    if (u32(view, offset) !== CENTRAL) throw new Error('Invalid ZIP central directory entry.');
    const flags = u16(view, offset + 8);
    const method = u16(view, offset + 10);
    const expectedCrc = u32(view, offset + 16);
    const compressedSize = u32(view, offset + 20);
    const uncompressedSize = u32(view, offset + 24);
    const nameLength = u16(view, offset + 28);
    const extraLength = u16(view, offset + 30);
    const commentSize = u16(view, offset + 32);
    const diskStart = u16(view, offset + 34);
    const externalAttributes = u32(view, offset + 38);
    const localOffset = u32(view, offset + 42);
    const entryEnd = offset + 46 + nameLength + extraLength + commentSize;
    if (entryEnd > centralOffset + centralSize || diskStart !== 0 || compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) throw new Error('Malformed or ZIP64 entry.');
    if (flags & 1 || flags & 0x40) throw new Error('Encrypted ZIP entries are not supported.');
    if (![0, 8].includes(method)) throw new Error('Unsupported ZIP compression method.');
    if (((externalAttributes >>> 16) & 0xf000) === 0xa000) throw new Error('Symbolic links are not allowed in ZIP files.');
    const name = entryName(bytes.subarray(offset + 46, offset + 46 + nameLength));
    if (entries.has(name)) throw new Error('Duplicate ZIP entry path.');
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > maxUncompressedBytes) throw new Error('ZIP contents exceed available storage.');

    if (localOffset + 30 > centralOffset || u32(view, localOffset) !== LOCAL) throw new Error('Invalid ZIP local file header.');
    const localFlags = u16(view, localOffset + 6);
    const localMethod = u16(view, localOffset + 8);
    const localCrc = u32(view, localOffset + 14);
    const localCompressedSize = u32(view, localOffset + 18);
    const localUncompressedSize = u32(view, localOffset + 22);
    const localNameLength = u16(view, localOffset + 26);
    const localExtraLength = u16(view, localOffset + 28);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const dataEnd = dataStart + compressedSize;
    if (dataStart > centralOffset || dataEnd > centralOffset || localFlags !== flags || localMethod !== method) throw new Error('Inconsistent ZIP local file header.');
    const localName = entryName(bytes.subarray(localOffset + 30, localOffset + 30 + localNameLength));
    if (localName !== name) throw new Error('ZIP local and central entry names differ.');
    let rangeEnd = dataEnd;
    if (flags & 8) {
      let descriptor = dataEnd;
      if (u32(view, descriptor) === 0x08074b50) descriptor += 4;
      if (descriptor + 12 > centralOffset || u32(view, descriptor) !== expectedCrc || u32(view, descriptor + 4) !== compressedSize || u32(view, descriptor + 8) !== uncompressedSize) throw new Error('Invalid ZIP data descriptor.');
      rangeEnd = descriptor + 12;
    } else if (localCrc !== expectedCrc || localCompressedSize !== compressedSize || localUncompressedSize !== uncompressedSize) {
      throw new Error('Inconsistent ZIP local file sizes or checksum.');
    }
    ranges.push([localOffset, rangeEnd]);
    const remaining = maxUncompressedBytes - totalActual;
    const compressed = bytes.subarray(dataStart, dataEnd);
    if (method === 0 && compressed.length > remaining) throw new Error('ZIP contents exceed available storage.');
    if (method === 0 && compressedSize !== uncompressedSize) throw new Error('Stored ZIP entry size mismatch.');
    const content = method === 0 ? compressed.slice() : await inflateRaw(compressed, remaining);
    totalActual += content.length;
    if (totalActual > maxUncompressedBytes) throw new Error('ZIP contents exceed available storage.');
    if (content.length !== uncompressedSize || crc32(content) !== expectedCrc) throw new Error('ZIP entry integrity check failed.');
    entries.set(name, content);
    offset = entryEnd;
  }
  if (offset !== centralOffset + centralSize) throw new Error('Invalid ZIP central directory size.');
  ranges.sort((left, right) => left[0] - right[0]);
  for (let index = 1; index < ranges.length; index += 1) if (ranges[index][0] < ranges[index - 1][1]) throw new Error('Overlapping ZIP entries are not supported.');
  return entries;
}
