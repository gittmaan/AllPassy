const encoder = new TextEncoder();
const decoder = new TextDecoder();
const ITERATIONS = 600_000;

function bytesToBase64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function deriveKey(password, salt, iterations = ITERATIONS) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function sealVault(password, state) {
  if (typeof password !== 'string' || password.length < 12) throw new Error('Master password must contain at least 12 characters.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(state)));
  return { version: 1, kdf: 'PBKDF2-SHA-256', iterations: ITERATIONS, salt: bytesToBase64(salt), iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
}

export async function openVault(password, envelope) {
  if (envelope?.version !== 1 || envelope.kdf !== 'PBKDF2-SHA-256' || envelope.iterations !== ITERATIONS) throw new Error('Unsupported vault format.');
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) throw new Error('Invalid vault data.');
  const key = await deriveKey(password, salt, envelope.iterations);
  try {
    return JSON.parse(decoder.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext)));
  } catch {
    throw new Error('Incorrect master password or damaged vault.');
  }
}

export function validateState(state) {
  if (!state || ![1, 2].includes(state.version) || !Array.isArray(state.records)) throw new Error('Invalid vault content.');
  const ids = new Set();
  const attachmentIds = new Set();
  const attachments = state.version === 2 ? state.attachments : [];
  if (state.version === 2 && (!Array.isArray(attachments) || (state.sourceMetadata !== undefined && (!state.sourceMetadata || typeof state.sourceMetadata !== 'object' || Array.isArray(state.sourceMetadata))))) throw new Error('Invalid vault attachments.');
  for (const record of state.records) {
    if (!record || typeof record.id !== 'string' || !record.id || ids.has(record.id) || typeof record.title !== 'string' || !record.title.trim() || typeof record.category !== 'string' || !record.category || !record.fields || typeof record.fields !== 'object' || Array.isArray(record.fields)) throw new Error('Invalid vault record.');
    if (Object.entries(record.fields).some(([key, value]) => !key.trim() || key.length > 60 || typeof value !== 'string' || value.length > 2000)) throw new Error('Invalid vault field.');
    if ((record.createdAt !== undefined && typeof record.createdAt !== 'string') || (record.updatedAt !== undefined && typeof record.updatedAt !== 'string')) throw new Error('Invalid vault record metadata.');
    if (record.sourceData !== undefined && (!record.sourceData || typeof record.sourceData !== 'object' || Array.isArray(record.sourceData))) throw new Error('Invalid source item payload.');
    if (record.attachmentIds !== undefined && (!Array.isArray(record.attachmentIds) || record.attachmentIds.some((id) => typeof id !== 'string'))) throw new Error('Invalid attachment references.');
    ids.add(record.id);
  }
  for (const attachment of attachments) {
    if (!attachment || typeof attachment.id !== 'string' || !attachment.id || attachmentIds.has(attachment.id) || typeof attachment.name !== 'string' || typeof attachment.mimeType !== 'string' || !Number.isSafeInteger(attachment.size) || attachment.size < 0 || typeof attachment.dataBase64 !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(attachment.dataBase64)) throw new Error('Invalid vault attachment.');
    const padding = attachment.dataBase64.endsWith('==') ? 2 : attachment.dataBase64.endsWith('=') ? 1 : 0;
    if (Math.floor(attachment.dataBase64.length * 3 / 4) - padding !== attachment.size) throw new Error('Invalid vault attachment size.');
    attachmentIds.add(attachment.id);
  }
  for (const record of state.records) if (record.attachmentIds?.some((id) => !attachmentIds.has(id))) throw new Error('Missing referenced attachment.');
  return state;
}

function importIdentity(record) {
  if (record.sourceData?.format !== '1PUX') return null;
  const source = record.sourceData;
  return source.orphanFile ? JSON.stringify(['file', source.sourcePath ?? record.fields.sourcePath]) : JSON.stringify(['item', source.account, source.vault, source.item?.uuid]);
}

export function mergeVaultStates(current, incoming) {
  const existing = new Set(current.records.map(importIdentity).filter(Boolean));
  const records = incoming.records.filter((record) => !importIdentity(record) || !existing.has(importIdentity(record)));
  const referenced = new Set(records.flatMap((record) => record.attachmentIds ?? []));
  const attachments = incoming.attachments.filter((attachment) => referenced.has(attachment.id));
  const sources = [...(current.sourceMetadata?.sources ?? (current.sourceMetadata ? [current.sourceMetadata] : []))];
  if (incoming.sourceMetadata) sources.push(incoming.sourceMetadata);
  return {
    version: 2,
    records: [...current.records, ...records],
    attachments: [...(current.attachments ?? []), ...attachments],
    sourceMetadata: { sources },
  };
}

export async function restoreBackup({ envelope, password, currentEnvelope, save }) {
  const state = validateState(await openVault(password, envelope));
  const sealed = await sealVault(password, state);
  await save(currentEnvelope, sealed);
  return state;
}

export function pruneAttachments(state) {
  const referenced = new Set(state.records.flatMap((record) => record.attachmentIds ?? []));
  return (state.attachments ?? []).filter((attachment) => referenced.has(attachment.id));
}

export function removeRecord(state, id) {
  const records = state.records.filter((record) => record.id !== id);
  const attachments = pruneAttachments({ ...state, records });
  return state.attachments === undefined ? { ...state, records } : { ...state, records, attachments };
}

export function serializeBackup(envelope) {
  return JSON.stringify({ format: 'allpassy-encrypted-vault', ...envelope }, null, 2);
}

export function parseBackup(text) {
  const parsed = JSON.parse(text);
  if (!parsed || parsed.format !== 'allpassy-encrypted-vault') throw new Error('This is not an AllPassy encrypted backup.');
  const { format, ...envelope } = parsed;
  if (envelope.version !== 1 || envelope.kdf !== 'PBKDF2-SHA-256' || envelope.iterations !== ITERATIONS || typeof envelope.salt !== 'string' || typeof envelope.iv !== 'string' || typeof envelope.ciphertext !== 'string') throw new Error('Invalid encrypted backup.');
  return envelope;
}

export function filterRecords(records, query, category = 'all') {
  const needle = query.trim().toLocaleLowerCase();
  return records.filter((record) => (category === 'all' || record.category === category)
    && (!needle || [record.title, record.category, ...Object.values(record.fields)].join(' ').toLocaleLowerCase().includes(needle)));
}

export function createRecord({ category, title, fields }) {
  const now = new Date().toISOString();
  return { id: crypto.randomUUID(), category, title: title.trim(), fields: Object.fromEntries(Object.entries(fields).map(([key, value]) => [key, String(value)])), createdAt: now, updatedAt: now };
}

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}:,.?/';
const PASSWORD_MIN = 12;
const PASSWORD_MAX = 64;
const PASSWORD_DEFAULT = 20;

function randomIndex(bound) {
  // rejection sampling over 32-bit draws: never returns a biased index at any bound
  const limit = 4294967296 - (4294967296 % bound);
  const words = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(words);
    if (words[0] < limit) return words[0] % bound;
  }
}

export function generatePassword(length = PASSWORD_DEFAULT) {
  const requested = Math.floor(Number(length));
  const size = Number.isFinite(requested) && requested > 0 ? Math.min(PASSWORD_MAX, Math.max(PASSWORD_MIN, requested)) : PASSWORD_DEFAULT;
  const classes = [LOWER, UPPER, DIGITS, SYMBOLS];
  const alphabet = classes.join('');
  const characters = Array.from({ length: size }, () => alphabet[randomIndex(alphabet.length)]);
  // one guaranteed character per class, then shuffled so none is positional
  classes.forEach((charset, slot) => { characters[slot] = charset[randomIndex(charset.length)]; });
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const swap = randomIndex(index + 1);
    [characters[index], characters[swap]] = [characters[swap], characters[index]];
  }
  return characters.join('');
}
