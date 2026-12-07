import { readZip } from './zip.js';

const KNOWN_CATEGORIES = { '001': 'login', '002': 'note', '003': 'card', '004': 'identity' };
function text(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('1PUX JSON must be valid UTF-8.'); }
}
function jsonEntry(entries, name) {
  const value = entries.get(name);
  if (!value) throw new Error('1PUX is missing ' + name + '.');
  try { return JSON.parse(text(value)); }
  catch { throw new Error('1PUX contains invalid ' + name + ' JSON.'); }
}
function safeName(value) {
  const name = String(value || 'Imported item').trim().replace(/[\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 120);
  return name || 'Imported item';
}
function fieldText(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (typeof value === 'object') {
    for (const key of ['string', 'concealed', 'email', 'url', 'phone', 'date', 'monthYear', 'menu', 'reference', 'address', 'creditCard', 'totp']) if (value[key] !== undefined) return fieldText(value[key]);
    return JSON.stringify(value);
  }
  return String(value);
}
function unixDate(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new Error('Invalid 1PUX item timestamp.');
  const date = new Date(value * 1000);
  if (!Number.isFinite(date.getTime())) throw new Error('Invalid 1PUX item timestamp.');
  return date.toISOString();
}
function base64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  return btoa(binary);
}
function mimeFromName(name) {
  return ({ pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', txt: 'text/plain', md: 'text/markdown', csv: 'text/csv', json: 'application/json' })[name.split('.').pop().toLowerCase()] ?? 'application/octet-stream';
}
function mappedCategory(item) {
  if (item.details?.loginFields?.length || item.categoryUuid === '001') return 'login';
  if (item.categoryUuid && KNOWN_CATEGORIES[item.categoryUuid]) return KNOWN_CATEGORIES[item.categoryUuid];
  const fieldNames = (item.details?.sections ?? []).flatMap((section) => section.fields ?? []).map((field) => String(field.title ?? field.id ?? '').toLowerCase());
  if (fieldNames.some((name) => /card number|credit card|cvv|security code/.test(name))) return 'card';
  if (fieldNames.some((name) => /passport|social security|ssn/.test(name))) return fieldNames.some((name) => /passport/.test(name)) ? 'passport' : 'ssn';
  if (fieldNames.some((name) => /address|phone|email/.test(name))) return 'identity';
  if (item.details?.notesPlain && !(item.details?.sections?.length)) return 'note';
  return 'custom';
}
function mapFields(item) {
  const fields = {};
  const add = (name, value) => {
    const key = safeName(name).slice(0, 60);
    if (!key || Object.hasOwn(fields, key)) return;
    const valueText = fieldText(value);
    fields[key] = valueText.length > 2000 ? valueText.slice(0, 2000) : valueText;
  };
  const overview = item.overview ?? {};
  if (overview.url) add('website', overview.url);
  if (Array.isArray(overview.urls)) for (const url of overview.urls) add(url.label || 'website', url.url);
  const details = item.details ?? {};
  if (details.notesPlain) add('notes', details.notesPlain);
  for (const field of details.loginFields ?? []) add(field.designation || field.name || 'login field', field.value);
  for (const section of details.sections ?? []) {
    for (const field of section.fields ?? []) add([section.title, field.title || field.id].filter(Boolean).join(' - '), field.value);
  }
  if (!Object.keys(fields).length) add('1Password item data', JSON.stringify(details));
  return fields;
}

export async function parse1Pux(input, { maxUncompressedBytes = Infinity, maxEntries = Math.floor(maxUncompressedBytes / 512) } = {}) {
  const entries = await readZip(input, { maxUncompressedBytes, maxEntries });
  const attributes = jsonEntry(entries, 'export.attributes');
  if (!Number.isInteger(attributes.version) || attributes.version < 1 || attributes.description !== '1Password Unencrypted Export') throw new Error('Unsupported 1PUX export attributes.');
  const exported = jsonEntry(entries, 'export.data');
  if (!exported || !Array.isArray(exported.accounts) || exported.accounts.length === 0) throw new Error('1PUX export has no accounts.');

  const fileEntries = [...entries].filter(([name]) => name.startsWith('files/') && !name.endsWith('/'));
  const filesByDocumentId = new Map();
  const allAttachments = [];
  for (const [path, bytes] of fileEntries) {
    const filename = path.slice('files/'.length).split('/').pop();
    const separator = filename.indexOf('___');
    const documentId = separator > 0 ? filename.slice(0, separator) : null;
    const name = safeName(separator > 0 ? filename.slice(separator + 3) : filename);
    const attachment = { id: crypto.randomUUID(), name, mimeType: mimeFromName(name), size: bytes.length, dataBase64: base64(bytes), sourcePath: path };
    allAttachments.push(attachment);
    if (documentId) filesByDocumentId.set(documentId, [...(filesByDocumentId.get(documentId) ?? []), attachment]);
  }

  const records = [];
  const referenced = new Set();
  const sourceAccounts = [];
  for (const account of exported.accounts) {
    if (!account || !account.attrs || !Array.isArray(account.vaults)) throw new Error('Malformed 1PUX account.');
    sourceAccounts.push({ attrs: account.attrs, vaults: [] });
    const sourceAccount = sourceAccounts[sourceAccounts.length - 1];
    for (const sourceVault of account.vaults) {
      if (!sourceVault || !sourceVault.attrs || !Array.isArray(sourceVault.items)) throw new Error('Malformed 1PUX vault.');
      sourceAccount.vaults.push({ attrs: sourceVault.attrs });
      for (const item of sourceVault.items) {
        if (!item || typeof item.uuid !== 'string' || (item.details !== undefined && (!item.details || typeof item.details !== 'object' || Array.isArray(item.details)))) throw new Error('Malformed 1PUX item.');
        const normalizedItem = item.details ? item : { ...item, details: {} };
        const documentId = normalizedItem.details.documentAttributes?.documentId;
        const attachments = documentId ? filesByDocumentId.get(documentId) ?? [] : [];
        const attachmentIds = attachments.map((attachment) => attachment.id);
        for (const attachment of attachments) referenced.add(attachment.id);
        records.push({
          id: crypto.randomUUID(),
          category: mappedCategory(normalizedItem),
          title: safeName(normalizedItem.overview?.title || normalizedItem.details.documentAttributes?.fileName || 'Imported item'),
          fields: mapFields(normalizedItem),
          ...(unixDate(item.createdAt) ? { createdAt: unixDate(item.createdAt) } : {}),
          ...(unixDate(item.updatedAt ?? item.createdAt) ? { updatedAt: unixDate(item.updatedAt ?? item.createdAt) } : {}),
          sourceData: { format: '1PUX', account: account.attrs.uuid, vault: sourceVault.attrs.uuid, item },
          attachmentIds,
        });
      }
    }
  }

  for (const attachment of allAttachments) {
    if (referenced.has(attachment.id)) continue;
    records.push({
      id: crypto.randomUUID(), category: 'custom', title: attachment.name,
      fields: { importedFile: attachment.name, sourcePath: attachment.sourcePath },
      createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
      sourceData: { format: '1PUX', orphanFile: true, sourcePath: attachment.sourcePath }, attachmentIds: [attachment.id],
    });
  }

  return {
    state: { version: 2, records, attachments: allAttachments, sourceMetadata: { format: '1PUX', attributes, accounts: sourceAccounts } },
    report: { importedItems: exported.accounts.reduce((count, account) => count + account.vaults.reduce((sum, vault) => sum + vault.items.length, 0), 0), importedAttachments: allAttachments.length, skippedItems: 0 },
  };
}
