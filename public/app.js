import { createRecord, filterRecords, generatePassword, mergeVaultStates, openVault, parseBackup, removeRecord, restoreBackup, sealVault, serializeBackup, validateState } from './src/vault.js';
import { parse1Pux } from './src/onepux.js';
import { availableStorageBytes, compareAndSaveEnvelope, ensureEnvelopeFits, envelopeSizeBytes, loadEnvelope, saveEnvelope } from './src/storage.js';

const CATEGORIES = {
  login: { label: 'Logins', icon: '⌘', fields: [['username', 'Username', 'text'], ['password', 'Password', 'password'], ['website', 'Website', 'url'], ['notes', 'Notes', 'textarea']] },
  note: { label: 'Secure notes', icon: '▤', fields: [['body', 'Note', 'textarea']] },
  card: { label: 'Payment cards', icon: '▣', fields: [['cardholder', 'Cardholder name', 'text'], ['number', 'Card number', 'text'], ['expiry', 'Expiry date', 'text'], ['securityCode', 'Security code', 'password'], ['notes', 'Notes', 'textarea']] },
  identity: { label: 'Identity', icon: '◉', fields: [['fullName', 'Full name', 'text'], ['email', 'Email', 'email'], ['phone', 'Phone', 'tel'], ['address', 'Address', 'textarea']] },
  ssn: { label: 'Social security', icon: '⌖', fields: [['number', 'Social security number', 'password'], ['issued', 'Issued on', 'date'], ['notes', 'Notes', 'textarea']] },
  passport: { label: 'Passports', icon: '▧', fields: [['fullName', 'Full name', 'text'], ['number', 'Passport number', 'password'], ['country', 'Issuing country', 'text'], ['issued', 'Issue date', 'date'], ['expires', 'Expiry date', 'date']] },
  custom: { label: 'Other', icon: '✳', fields: [['notes', 'Notes', 'textarea']] },
};
const main = document.querySelector('#main');
const dialog = document.querySelector('#record-dialog');
const form = document.querySelector('#record-form');
const categorySelect = document.querySelector('#record-category');
const dynamicFields = document.querySelector('#dynamic-fields');
const customFields = document.querySelector('#custom-fields');
const toast = document.querySelector('#toast');
let unlocked = false;
let vault = null;
let editingId = null;
let selectedRecord = null;
let selectedCategory = 'all';
let searchQuery = '';
let sessionPassword = '';
let pendingImport = null;
let pendingImportEnvelope = null;
let toastTimer;
const SECRET_KEYS = /password|security.?code|ssn|social.?security|passport.?number|card.?number|^number$/i;

function announce(message, isError = false) {
  clearTimeout(toastTimer);
  toast.textContent = message;
  toast.classList.toggle('error', isError);
  toast.classList.add('show');
  toastTimer = setTimeout(() => toast.classList.remove('show'), 3200);
}
function escapeHtml(value = '') {
  return String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}
async function commitState(nextVault) { validateState(nextVault); const envelope = await sealVault(sessionPassword, nextVault); await saveEnvelope(envelope); vault = nextVault; }
async function renderGate() {
  const exists = Boolean(await loadEnvelope());
  main.className = 'gate';
  main.innerHTML = '<section class="unlock-card" aria-labelledby="gate-title"><div class="brand"><div class="brand-mark" aria-hidden="true">a</div><div><div class="brand-name">AllPassy</div><div class="brand-caption">Your private collection</div></div></div><p class="eyebrow">PRIVATE BY DESIGN</p><h1 id="gate-title">' + (exists ? 'Welcome back.' : 'A safer place for everything.') + '</h1><p class="intro">' + (exists ? 'Unlock your encrypted vault to continue.' : 'One calm place for the details you cannot afford to lose.') + '</p><form id="unlock-form"><label for="master-password">' + (exists ? 'Master password' : 'Create a master password') + '<input id="master-password" name="password" type="password" required minlength="12" autocomplete="' + (exists ? 'current-password' : 'new-password') + '" aria-describedby="gate-error" autofocus></label>' + (exists ? '' : '<label for="confirm-password">Confirm master password<input id="confirm-password" name="confirm" type="password" required minlength="12" autocomplete="new-password"></label>') + '<div id="gate-error" class="field-error" role="alert"></div><button class="primary-button wide" type="submit">' + (exists ? 'Unlock vault' : 'Create my vault') + '</button></form><div class="security-note"><span aria-hidden="true">✳</span><div>Your vault is encrypted on this device. Your master password cannot be recovered.</div></div>' + (exists ? '<button id="import-from-gate" class="quiet-button wide" type="button">Import encrypted backup</button><input id="gate-import-file" class="hidden" type="file" accept="application/json,.json">' : '') + '</section>';
  document.querySelector('#unlock-form').addEventListener('submit', unlock);
  document.querySelector('#import-from-gate')?.addEventListener('click', () => document.querySelector('#gate-import-file').click());
  document.querySelector('#gate-import-file')?.addEventListener('change', importBackup);
}
async function unlock(event) {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  const password = data.get('password');
  const error = document.querySelector('#gate-error');
  error.textContent = '';
  let current;
  try { current = await loadEnvelope(); } catch (reason) { error.textContent = reason.message; return; }
  if (!current && password !== data.get('confirm')) { error.textContent = 'Those passwords do not match.'; document.querySelector('#confirm-password').focus(); return; }
  try {
    const nextVault = current ? validateState(await openVault(password, current)) : { version: 1, records: [] };
    sessionPassword = password;
    if (!current) { vault = nextVault; await commitState(nextVault); } else vault = nextVault;
    unlocked = true;
    renderWorkspace();
  } catch (reason) { error.textContent = reason.message || 'The vault could not be opened.'; document.querySelector('#master-password').focus(); }
}
function recordRow(record) {
  const category = CATEGORIES[record.category] ?? CATEGORIES.custom;
  const subtitle = record.category === 'login' ? record.fields.username || record.fields.website || category.label : category.label;
  const selected = selectedRecord?.id === record.id;
  return '<li class="record-row' + (selected ? ' is-selected' : '') + '"><div class="record-icon" aria-hidden="true">' + category.icon + '</div><button class="record-action record-open" data-open-record="' + escapeHtml(record.id) + '"' + (selected ? ' aria-current="true"' : '') + '><div class="record-title">' + escapeHtml(record.title) + '</div><div class="record-subtitle">' + escapeHtml(subtitle) + '</div></button><div class="row-actions"><button class="record-action" data-edit-record="' + escapeHtml(record.id) + '">Edit</button><button class="record-action" data-delete-record="' + escapeHtml(record.id) + '">Delete</button></div></li>';
}
function renderDetails() {
  if (!selectedRecord || !vault.records.some(({ id }) => id === selectedRecord.id)) return '';
  const record = selectedRecord;
  const fields = Object.entries(record.fields).filter(([, value]) => value !== '');
  const attachments = (record.attachmentIds ?? []).map((id) => vault.attachments.find((attachment) => attachment.id === id)).filter(Boolean);
  const updatedAt = Date.parse(record.updatedAt ?? '');
  return '<article class="detail-card" aria-labelledby="detail-title"><div class="detail-heading"><div class="detail-identity"><div class="detail-icon" aria-hidden="true">' + (CATEGORIES[record.category] ?? CATEGORIES.custom).icon + '</div><div><p class="eyebrow">' + escapeHtml(CATEGORIES[record.category]?.label ?? 'Other') + '</p><h2 id="detail-title">' + escapeHtml(record.title) + '</h2></div></div><button class="quiet-button" type="button" data-edit-record="' + escapeHtml(record.id) + '">Edit item</button></div><div class="detail-grid">' + fields.map(([key, value]) => { const secret = SECRET_KEYS.test(key); return '<div class="detail-field"><div class="detail-label">' + escapeHtml(key.replace(/([A-Z])/g, ' $1')) + '</div><div class="detail-value ' + (secret ? 'is-secret' : '') + '" data-secret-value="' + (secret ? escapeHtml(key) : '') + '">' + (secret ? '••••••••••••' : escapeHtml(value)) + '</div>' + (secret ? '<div class="field-actions"><button class="record-action" type="button" data-reveal="' + escapeHtml(key) + '" aria-pressed="false">Reveal</button><button class="record-action" type="button" data-copy="' + escapeHtml(key) + '">Copy</button></div>' : '') + '</div>'; }).join('') + '</div>' + (attachments.length ? '<h3>Attachments</h3><ul class="attachment-list">' + attachments.map((attachment) => '<li><button class="record-action" type="button" data-download-attachment="' + escapeHtml(attachment.id) + '">' + escapeHtml(attachment.name) + ' · ' + attachment.size + ' bytes</button></li>').join('') + '</ul>' : '') + (Number.isFinite(updatedAt) ? '<p class="detail-meta">Last edited <time datetime="' + escapeHtml(record.updatedAt) + '">' + escapeHtml(new Date(updatedAt).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })) + '</time></p>' : '') + '</article>';
}
function renderWorkspace() {
  if (!unlocked) return renderGate();
  main.className = 'workspace';
  const categories = Object.entries(CATEGORIES).map(([id, category]) => [id, category, vault.records.filter((record) => record.category === id).length]);
  const filtered = filterRecords(vault.records, searchQuery, selectedCategory);
  main.innerHTML = '<header class="topbar"><div class="brand"><div class="brand-mark" aria-hidden="true">a</div><div><div class="brand-name">AllPassy</div><div class="brand-caption">Private collection</div></div></div><div class="top-actions"><button class="quiet-button" id="export-button" type="button">Export encrypted backup</button><label class="import-control">Import 1PUX<input id="import-1pux-file" type="file" accept=".1pux,application/octet-stream" aria-label="Choose a 1Password 1PUX export file"></label><button class="lock-button" id="lock-button" type="button">Lock vault</button></div></header><div class="workspace-grid"><nav class="side-nav" aria-label="Vault categories"><p class="side-label">Your vault</p><button class="nav-action" data-category="all" aria-current="' + (selectedCategory === 'all') + '"><span>▦</span>All items<span class="nav-count">' + vault.records.length + '</span></button><div class="category-list">' + categories.map(([id, category, count]) => '<button class="nav-action" data-category="' + id + '" aria-current="' + (selectedCategory === id) + '"><span>' + category.icon + '</span>' + category.label + '<span class="nav-count">' + count + '</span></button>').join('') + '</div></nav><section class="items-panel" aria-labelledby="items-title"><div class="workspace-head"><div><p class="eyebrow">YOUR PRIVATE COLLECTION</p><h1 id="items-title">' + escapeHtml(selectedCategory === 'all' ? 'All items' : CATEGORIES[selectedCategory]?.label ?? 'Other') + '</h1><p>' + (vault.records.length ? vault.records.length + ' carefully kept ' + (vault.records.length === 1 ? 'detail.' : 'details.') : 'Your important details, kept together.') + '</p></div><button class="primary-button" id="new-record" type="button">＋ New item</button></div><search class="search-wrap"><label class="visually-hidden" for="record-search">Search your vault</label><span class="search-icon" aria-hidden="true">⌕</span><input id="record-search" type="search" name="q" placeholder="Search everything…" value="' + escapeHtml(searchQuery) + '" autocomplete="off" autocapitalize="none" spellcheck="false"></search><div class="mobile-categories" aria-label="Vault categories"><button class="category-button" data-category="all" aria-pressed="' + (selectedCategory === 'all') + '">All items</button>' + categories.map(([id, category]) => '<button class="category-button" data-category="' + id + '" aria-pressed="' + (selectedCategory === id) + '">' + category.icon + ' ' + category.label + '</button>').join('') + '</div><div class="list-meta"><span>ITEM</span><span>' + filtered.length + ' ' + (filtered.length === 1 ? 'RESULT' : 'RESULTS') + '</span></div>' + (filtered.length ? '<ul class="record-list">' + filtered.map(recordRow).join('') + '</ul>' + (selectedRecord && filtered.some(({ id }) => id === selectedRecord.id) ? '<div id="selected-record-details">' + renderDetails() + '</div>' : '') : '<div class="empty-state"><div class="empty-mark" aria-hidden="true">' + (searchQuery ? '⌕' : '✳') + '</div><h2>' + (searchQuery ? 'No details found.' : 'A little more peace of mind.') + '</h2><p>' + (searchQuery ? 'Try another search or choose a different category.' : 'Add your first private detail to begin.') + '</p>' + (!searchQuery && vault.records.length === 0 ? '<button class="quiet-button" id="empty-add" type="button">Add your first item</button>' : '') + '</div>') + '</section></div>';
  main.querySelectorAll('[data-category]').forEach((button) => button.addEventListener('click', () => {
    selectedCategory = button.dataset.category;
    renderWorkspace();
    [...main.querySelectorAll('[data-category]')].find((candidate) => candidate.dataset.category === selectedCategory && candidate.offsetParent)?.focus({ preventScroll: true });
  }));
  document.querySelector('#record-search').addEventListener('input', (event) => { const position = event.target.selectionStart; searchQuery = event.target.value; renderWorkspace(); const input = document.querySelector('#record-search'); input.focus(); input.setSelectionRange(position, position); });
  document.querySelector('#new-record').addEventListener('click', () => openRecord());
  document.querySelector('#empty-add')?.addEventListener('click', () => openRecord());
  document.querySelector('#export-button').addEventListener('click', exportBackup);
  document.querySelector('#lock-button').addEventListener('click', lockVault);
  main.querySelectorAll('[data-open-record]').forEach((button) => button.addEventListener('click', () => {
    const id = button.dataset.openRecord;
    selectedRecord = vault.records.find((record) => record.id === id);
    renderWorkspace();
    main.querySelector('[data-open-record="' + CSS.escape(id) + '"]')?.focus({ preventScroll: true });
    document.querySelector('#selected-record-details')?.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }));
  main.querySelectorAll('[data-edit-record]').forEach((button) => button.addEventListener('click', () => openRecord(button.dataset.editRecord)));
  main.querySelectorAll('[data-delete-record]').forEach((button) => button.addEventListener('click', () => deleteRecord(button.dataset.deleteRecord)));
  main.querySelectorAll('[data-reveal]').forEach((button) => button.addEventListener('click', () => revealField(button.dataset.reveal)));
  main.querySelectorAll('[data-copy]').forEach((button) => button.addEventListener('click', () => copyField(button.dataset.copy)));
  main.querySelectorAll('[data-download-attachment]').forEach((button) => button.addEventListener('click', () => downloadAttachment(button.dataset.downloadAttachment)));
  document.querySelector('#import-1pux-file').addEventListener('change', importOnePux);
  document.querySelector('#merge-import').onclick = () => commitOnePuxImport('merge');
  document.querySelector('#replace-import').onclick = () => commitOnePuxImport('replace');
  document.querySelector('#cancel-import').onclick = cancelOnePuxImport;
}
function renderCategoryFields(categoryId, values = {}) {
  const category = CATEGORIES[categoryId] ?? CATEGORIES.custom;
  dynamicFields.innerHTML = category.fields.map(([key, label, type]) => '<label>' + label + (type === 'textarea' ? '<textarea name="field:' + key + '" autocomplete="off" maxlength="2000">' + escapeHtml(values[key] ?? '') + '</textarea>' : '<input name="field:' + key + '" type="' + type + '" value="' + escapeHtml(values[key] ?? '') + '" maxlength="2000" ' + (type === 'password' ? 'autocomplete="new-password"' : '') + ' autocorrect="off" autocapitalize="none" spellcheck="false">' + (key === 'password' ? '<span class="field-tools"><input name="password-length" type="number" min="12" max="64" value="20" aria-label="Generated password length"> <button type="button" class="quiet-button" data-generate="' + key + '">Generate</button></span>' : '')) + '</label>').join('');
}
function addCustomField(key = '', value = '') {
  const row = document.createElement('div');
  row.className = 'custom-row';
  row.innerHTML = '<input name="custom-key" aria-label="Additional field name" placeholder="Field name" value="' + escapeHtml(key) + '" maxlength="60"><input name="custom-value" aria-label="Additional field value" placeholder="Field value" value="' + escapeHtml(value) + '" maxlength="2000"><button type="button" aria-label="Remove additional field">×</button>';
  row.querySelector('button').addEventListener('click', () => row.remove());
  customFields.append(row);
}
function openRecord(id = null) {
  editingId = id;
  const record = id ? vault.records.find((item) => item.id === id) : null;
  document.querySelector('#dialog-title').textContent = record ? 'Edit record' : 'New record';
  categorySelect.innerHTML = Object.entries(CATEGORIES).map(([key, value]) => '<option value="' + key + '" ' + (record?.category === key ? 'selected' : '') + '>' + value.label + '</option>').join('');
  form.elements.title.value = record?.title ?? '';
  customFields.innerHTML = '';
  renderCategoryFields(record?.category ?? 'login', record?.fields ?? {});
  const known = new Set((CATEGORIES[record?.category ?? 'login'] ?? CATEGORIES.custom).fields.map(([key]) => key));
  for (const [key, value] of Object.entries(record?.fields ?? {})) if (!known.has(key)) addCustomField(key, value);
  categorySelect.onchange = () => {
    const previous = Object.fromEntries([...dynamicFields.querySelectorAll('input,textarea')].map((input) => [input.name.slice(6), input.value]));
    const nextFields = new Set(CATEGORIES[categorySelect.value].fields.map(([key]) => key));
    const existing = new Set([...customFields.querySelectorAll('[name="custom-key"]')].map((input) => input.value.trim()));
    renderCategoryFields(categorySelect.value);
    for (const [key, value] of Object.entries(previous)) if (!nextFields.has(key) && !existing.has(key)) addCustomField(key, value);
  };
  dialog.showModal();
  dialog.querySelector('input[name="title"]').focus();
}
async function deleteRecord(id) {
  const record = vault.records.find((item) => item.id === id);
  if (!record) return;
  const confirmation = document.querySelector('#delete-dialog');
  document.querySelector('#delete-description').textContent = '“' + record.title + '” will be permanently removed from this vault.';
  confirmation.showModal();
  const accepted = await new Promise((resolve) => {
    document.querySelector('#cancel-delete').onclick = () => { confirmation.close(); resolve(false); };
    document.querySelector('#confirm-delete').onclick = () => { confirmation.close(); resolve(true); };
    confirmation.addEventListener('cancel', () => resolve(false), { once: true });
  });
  if (!accepted) return;
  try {
    const nextVault = removeRecord(vault, id);
    await commitState(nextVault);
    if (selectedRecord?.id === id) selectedRecord = null;
    renderWorkspace();
    announce('Record deleted.');
  } catch (error) {
    announce(error.message || 'Could not delete the record.', true);
  }
}
function revealField(key) {
  const node = main.querySelector('[data-secret-value="' + CSS.escape(key) + '"]');
  const button = main.querySelector('[data-reveal="' + CSS.escape(key) + '"]');
  if (!node || !selectedRecord) return;
  const showing = button.getAttribute('aria-pressed') === 'true';
  node.textContent = showing ? '••••••••••••' : selectedRecord.fields[key];
  button.textContent = showing ? 'Reveal' : 'Hide';
  button.setAttribute('aria-pressed', String(!showing));
}
async function downloadAttachment(id) {
  const attachment = vault.attachments.find((entry) => entry.id === id);
  if (!attachment) return;
  const bytes = Uint8Array.from(atob(attachment.dataBase64), (character) => character.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: attachment.mimeType }));
  const anchor = Object.assign(document.createElement('a'), { href: url, download: attachment.name });
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
async function copyField(key) {
  try { await navigator.clipboard.writeText(selectedRecord.fields[key]); announce('Copied. Clipboard contents may remain after the vault locks.'); }
  catch { announce('Clipboard access is unavailable in this browser context.', true); }
}
async function exportBackup() {
  const envelope = await loadEnvelope();
  const blob = new Blob([serializeBackup(envelope)], { type: 'application/json' });
  const anchor = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: 'allpassy-backup-' + new Date().toISOString().slice(0, 10) + '.json' });
  anchor.click();
  URL.revokeObjectURL(anchor.href);
  announce('Encrypted backup downloaded. Keep it private and remember your master password.');
}
async function importOnePux(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  if (!file) return;
  try {
    const currentEnvelope = await loadEnvelope();
    const currentBytes = currentEnvelope ? envelopeSizeBytes(currentEnvelope) : 0;
    const available = await availableStorageBytes({ currentEnvelopeBytes: currentBytes });
    if (file.size > available) throw new Error('The selected 1PUX file is larger than the available vault storage.');
    const parsed = await parse1Pux(file, { maxUncompressedBytes: Math.floor(available / 2) });
    pendingImport = parsed.state;
    pendingImportEnvelope = currentEnvelope;
    document.querySelector('#import-summary').textContent = parsed.report.importedItems + ' items and ' + parsed.report.importedAttachments + ' attachments found. Choose whether to merge them or replace this vault.';
    document.querySelector('#import-dialog').showModal();
  } catch (error) { announce(error.message || 'Could not read the 1PUX file.', true); }
  finally { input.value = ''; }
}

async function commitOnePuxImport(mode) {
  if (!pendingImport || !['merge', 'replace'].includes(mode)) return;
  const nextVault = mode === 'replace' ? pendingImport : mergeVaultStates(vault, pendingImport);
  try {
    validateState(nextVault);
    const envelope = await sealVault(sessionPassword, nextVault);
    const currentEnvelope = await loadEnvelope();
    const available = await availableStorageBytes({ currentEnvelopeBytes: currentEnvelope ? envelopeSizeBytes(currentEnvelope) : 0 });
    ensureEnvelopeFits(envelope, available);
    await compareAndSaveEnvelope(pendingImportEnvelope, envelope);
    vault = nextVault;
    selectedRecord = null;
    pendingImport = null;
    pendingImportEnvelope = null;
    document.querySelector('#import-dialog').close();
    renderWorkspace();
    announce('1Password data imported and encrypted in this vault.');
  } catch (error) { announce(error.message || 'Could not store imported data. Existing vault is unchanged.', true); }
}

function cancelOnePuxImport() {
  pendingImport = null;
  pendingImportEnvelope = null;
  document.querySelector('#import-dialog').close();
}

let pendingBackup = null;
let pendingBackupEnvelope = null;
const backupDialog = document.querySelector('#backup-dialog');
const backupForm = document.querySelector('#backup-form');
function requestBackupPassword(envelope, currentEnvelope) {
  pendingBackup = envelope;
  pendingBackupEnvelope = currentEnvelope;
  document.querySelector('#backup-description').textContent = 'Enter the master password of the backup file to replace this vault.';
  document.querySelector('#backup-error').textContent = '';
  backupForm.elements.password.value = '';
  backupDialog.showModal();
  backupForm.elements.password.focus();
}
document.querySelector('#cancel-backup').addEventListener('click', () => { pendingBackup = null; pendingBackupEnvelope = null; backupDialog.close(); });
backupDialog.addEventListener('cancel', () => { pendingBackup = null; pendingBackupEnvelope = null; });
backupForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const envelope = pendingBackup;
  const currentEnvelope = pendingBackupEnvelope;
  const password = new FormData(backupForm).get('password');
  const error = document.querySelector('#backup-error');
  error.textContent = '';
  if (!envelope || typeof password !== 'string') return;
  const submit = backupForm.querySelector('[type=submit]');
  submit.disabled = true;
  try {
    const importedVault = await restoreBackup({
      envelope,
      password,
      currentEnvelope,
      save: async (expected, sealed) => {
        ensureEnvelopeFits(sealed, await availableStorageBytes({ currentEnvelopeBytes: expected ? envelopeSizeBytes(expected) : 0 }));
        await compareAndSaveEnvelope(expected, sealed);
      },
    });
    pendingBackup = null;
    pendingBackupEnvelope = null;
    backupDialog.close();
    vault = importedVault;
    sessionPassword = password;
    unlocked = true;
    selectedRecord = null;
    renderWorkspace();
    announce('Encrypted backup imported.');
  } catch (reason) {
    error.textContent = reason.message || 'Could not import that backup.';
    pendingBackupEnvelope = await loadEnvelope().catch(() => pendingBackupEnvelope);
  } finally { submit.disabled = false; }
});
async function importBackup(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  if (!file) return;
  try {
    const envelope = parseBackup(await file.text());
    requestBackupPassword(envelope, await loadEnvelope());
  } catch (error) {
    announce(error.message || 'Could not import that backup.', true);
  } finally { input.value = ''; }
}
function lockVault() {
  unlocked = false;
  vault = null;
  sessionPassword = '';
  selectedRecord = null;
  void renderGate().catch((error) => { main.innerHTML = '<section class="unlock-card"><h1>Vault unavailable.</h1><p role="alert">' + escapeHtml(error.message) + '</p></section>'; });
}
dynamicFields.addEventListener('click', (event) => {
  const button = event.target.closest('[data-generate]');
  if (!button) return;
  const length = dynamicFields.querySelector('[name="password-length"]')?.value;
  const generated = generatePassword(length);
  dynamicFields.querySelector('[name="field:' + button.dataset.generate + '"]').value = generated;
  announce('Generated a ' + generated.length + '-character password. Save the record to keep it.');
});
document.querySelector('#add-field').addEventListener('click', () => addCustomField());
document.querySelectorAll('[data-close]').forEach((button) => button.addEventListener('click', () => dialog.close()));
dialog.addEventListener('click', (event) => { if (event.target === dialog) dialog.close(); });
form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  const fields = Object.fromEntries([...data.entries()].filter(([key]) => key.startsWith('field:')).map(([key, value]) => [key.slice(6), value]));
  const keys = [...form.querySelectorAll('[name="custom-key"]')];
  const values = [...form.querySelectorAll('[name="custom-value"]')];
  for (let index = 0; index < keys.length; index += 1) { const key = keys[index].value.trim(); if (key && !Object.hasOwn(fields, key)) fields[key] = values[index].value; }
  const title = data.get('title').trim();
  const category = data.get('category');
  if (!title || !CATEGORIES[category]) return announce('Enter a title and choose a supported category.', true);
  const now = new Date().toISOString();
  const previousRecord = editingId ? vault.records.find((item) => item.id === editingId) : null;
  const record = previousRecord ? { ...previousRecord, category, title, fields, updatedAt: now } : createRecord({ category, title, fields });
  const nextVault = { ...vault, records: editingId ? vault.records.map((item) => item.id === editingId ? record : item) : [record, ...vault.records] };
  try { await commitState(nextVault); selectedRecord = record; dialog.close(); renderWorkspace(); announce(editingId ? 'Record updated.' : 'Record saved.'); }
  catch (error) { announce(error.message || 'Could not save your record.', true); }
});
document.querySelector('#record-dialog').addEventListener('close', () => { editingId = null; });
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden' && unlocked) lockVault(); });
void renderGate().catch((error) => { main.innerHTML = '<section class="unlock-card"><h1>Vault unavailable.</h1><p role="alert">' + escapeHtml(error.message) + '</p></section>'; });
