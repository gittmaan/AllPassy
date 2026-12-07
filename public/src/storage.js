const DB_NAME = 'allpassy-vault';
const DB_VERSION = 1;
const STORE_NAME = 'vault';
const ENVELOPE_KEY = 'encrypted-envelope';
const LEGACY_KEY = 'allpassy.vault.v1';

function openDatabase(factory = indexedDB) {
  return new Promise((resolve, reject) => {
    const request = factory.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Could not open encrypted vault storage.'));
    request.onblocked = () => reject(new Error('Vault storage upgrade is blocked by another open tab.'));
  });
}

export async function putEnvelope(envelope, { factory } = {}) {
  const database = await openDatabase(factory);
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readwrite');
      transaction.objectStore(STORE_NAME).put(envelope, ENVELOPE_KEY);
      transaction.oncomplete = resolve;
      transaction.onabort = transaction.onerror = () => reject(transaction.error ?? new Error('Could not save encrypted vault data.'));
    });
  } finally {
    database.close();
  }
}

export async function compareAndSaveEnvelope(expected, next, options = {}) {
  const database = await openDatabase(options.factory);
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      let stale = false;
      const request = store.get(ENVELOPE_KEY);
      request.onsuccess = () => {
        const current = request.result ?? null;
        if (JSON.stringify(current) !== JSON.stringify(expected)) {
          stale = true;
          transaction.abort();
          return;
        }
        store.put(next, ENVELOPE_KEY);
      };
      request.onerror = () => transaction.abort();
      transaction.oncomplete = resolve;
      transaction.onabort = transaction.onerror = () => reject(stale ? new Error('Vault changed in another tab. Reload before importing.') : transaction.error ?? new Error('Could not save encrypted vault data.'));
    });
    (options.storage ?? localStorage).removeItem(LEGACY_KEY);
  } finally {
    database.close();
  }
}

async function getEnvelopeFromDatabase(factory = indexedDB) {
  const database = await openDatabase(factory);
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readonly');
      const request = transaction.objectStore(STORE_NAME).get(ENVELOPE_KEY);
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error ?? new Error('Could not read encrypted vault data.'));
    });
  } finally {
    database.close();
  }
}

export async function migrateLegacyEnvelope(legacyRaw, saveEnvelope, removeLegacy) {
  if (!legacyRaw) return null;
  let envelope;
  try { envelope = JSON.parse(legacyRaw); }
  catch { throw new Error('Stored vault data is invalid. Import a valid backup or clear browser data.'); }
  await saveEnvelope(envelope);
  removeLegacy();
  return envelope;
}

export async function loadEnvelope({ factory, storage = localStorage } = {}) {
  const saved = await getEnvelopeFromDatabase(factory);
  if (saved) return saved;
  return migrateLegacyEnvelope(storage.getItem(LEGACY_KEY), (envelope) => putEnvelope(envelope, { factory }), () => storage.removeItem(LEGACY_KEY));
}

export async function saveEnvelope(envelope, options = {}) {
  await putEnvelope(envelope, options);
  const storage = options.storage ?? localStorage;
  storage.removeItem(LEGACY_KEY);
}

export async function availableStorageBytes({ estimate = navigator.storage?.estimate?.bind(navigator.storage), currentEnvelopeBytes = 0 } = {}) {
  if (!estimate) throw new Error('This browser cannot estimate available local storage.');
  const { quota, usage } = await estimate();
  if (!Number.isFinite(quota) || !Number.isFinite(usage)) throw new Error('Available storage could not be estimated.');
  return Math.max(0, quota - usage + currentEnvelopeBytes);
}

export function envelopeSizeBytes(envelope) {
  return new TextEncoder().encode(JSON.stringify(envelope)).length;
}

export function ensureEnvelopeFits(envelope, availableBytes) {
  if (!Number.isFinite(availableBytes) || availableBytes < 0 || envelopeSizeBytes(envelope) > availableBytes) throw new Error('The imported vault exceeds available browser storage. Nothing was changed.');
}
