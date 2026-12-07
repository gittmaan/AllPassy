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
  if (!state || state.version !== 1 || !Array.isArray(state.records)) throw new Error('Invalid vault content.');
  const ids = new Set();
  for (const record of state.records) {
    if (!record || typeof record.id !== 'string' || !record.id || ids.has(record.id) || typeof record.title !== 'string' || !record.title.trim() || typeof record.category !== 'string' || !record.category || !record.fields || typeof record.fields !== 'object' || Array.isArray(record.fields)) throw new Error('Invalid vault record.');
    if (Object.entries(record.fields).some(([key, value]) => !key.trim() || key.length > 60 || typeof value !== 'string' || value.length > 2000)) throw new Error('Invalid vault field.');
    if ((record.createdAt !== undefined && typeof record.createdAt !== 'string') || (record.updatedAt !== undefined && typeof record.updatedAt !== 'string')) throw new Error('Invalid vault record metadata.');
    ids.add(record.id);
  }
  return state;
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
