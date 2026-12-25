'use strict';

// Renderer: UI only. Entry metadata comes from the main process; a key
// value is requested only for reveal/edit of that single entry, and is
// dropped from the page on hide, lock, or after 30 seconds revealed.
// All user text is inserted with textContent, never innerHTML.

const $ = id => document.getElementById(id);

let entries = [];
let editingId = null;
let toastTimer = null;
let lastActivityPing = 0;
let forcedPasswordChange = false;
// Bumped on every lock; async results captured under an older
// session are discarded instead of repainting secrets/metadata
// over the locked screen.
let sessionGeneration = 0;
const revealedKeys = new Map(); // entryId -> {entry, keyBox, revealBtn}
const revealTimers = new Map();
// Entry-modal key state. In Edit mode the field starts blank (blank =
// keep stored key); Show fetches the stored key into the field and
// Hide clears it back to blank, so the keep-semantics survive.
// entryKeyFetchedValue distinguishes that fetched value from a
// replacement the user typed (typing over it makes it theirs, and
// Hide then only masks it). entryModalGeneration invalidates an
// in-flight reveal if the modal closes/reopens meanwhile.
let editingKeyHint = '';
let entryKeyFetchedValue = null;
let entryKeyRevealTimer = null;
let entryModalGeneration = 0;

function showScreen(name) {
  for (const screen of ['setup', 'unlock', 'vault']) {
    $(`screen-${screen}`).classList.toggle('hidden', screen !== name);
  }
  $('header-actions').classList.toggle('hidden', name !== 'vault');
}

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3500);
}

function showError(id, message) {
  const el = $(id);
  el.textContent = message || '';
  el.classList.toggle('hidden', !message);
}

// Electron wraps IPC errors; strip the prefix so the user sees the
// message the main process actually wrote.
function cleanError(error) {
  const message = (error && error.message) || String(error);
  return message
    .replace(/^Error invoking remote method '[^']+': /, '')
    .replace(/^(Error|VaultError): /, '');
}

async function withBusy(button, fn) {
  button.disabled = true;
  try {
    return await fn();
  } finally {
    button.disabled = false;
  }
}

function formatDate(timestamp) {
  return new Date(timestamp).toLocaleDateString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric'
  });
}

function renderEntries() {
  const query = $('search').value.trim().toLowerCase();
  const visible = entries.filter(entry =>
    !query ||
    entry.service.toLowerCase().includes(query) ||
    entry.label.toLowerCase().includes(query) ||
    entry.notes.toLowerCase().includes(query)
  );

  const container = $('entries');
  container.replaceChildren();

  for (const entry of visible) {
    const card = document.createElement('article');
    card.className = 'entry';

    const head = document.createElement('div');
    head.className = 'entry-head';
    const title = document.createElement('div');
    const service = document.createElement('span');
    service.className = 'entry-service';
    service.textContent = entry.service;
    title.appendChild(service);
    if (entry.label) {
      const label = document.createElement('span');
      label.className = 'entry-label';
      label.textContent = entry.label;
      title.appendChild(label);
    }
    const updated = document.createElement('span');
    updated.className = 'entry-updated';
    updated.textContent = `updated ${formatDate(entry.updatedAt)}`;
    head.append(title, updated);

    const keyBox = document.createElement('div');
    keyBox.className = 'entry-key';
    keyBox.textContent = entry.keyHint;
    keyBox.dataset.entryId = entry.id;

    card.append(head, keyBox);

    if (entry.notes) {
      const notes = document.createElement('p');
      notes.className = 'entry-notes';
      notes.textContent = entry.notes;
      card.appendChild(notes);
    }

    const actions = document.createElement('div');
    actions.className = 'entry-actions';

    const copyBtn = document.createElement('button');
    copyBtn.className = 'btn btn-primary';
    copyBtn.type = 'button';
    copyBtn.textContent = 'Copy';
    copyBtn.addEventListener('click', async () => {
      const session = sessionGeneration;
      try {
        const result = await window.wallet.copyKey(entry.id);
        if (session !== sessionGeneration) return;
        toast(`Copied. Clipboard clears in ${result.clearSeconds}s.`);
      } catch (error) {
        toast(cleanError(error));
      }
    });

    const revealBtn = document.createElement('button');
    revealBtn.className = 'btn';
    revealBtn.type = 'button';
    revealBtn.textContent = 'Show';
    revealBtn.addEventListener('click', async () => {
      if (keyBox.classList.contains('revealed')) {
        hideKey(entry, keyBox, revealBtn);
        return;
      }
      const session = sessionGeneration;
      try {
        const { key } = await window.wallet.revealKey(entry.id);
        if (session !== sessionGeneration) return;
        // Reveal one at a time, as documented.
        for (const other of [...revealedKeys.values()]) {
          hideKey(other.entry, other.keyBox, other.revealBtn);
        }
        revealedKeys.set(entry.id, { entry, keyBox, revealBtn });
        keyBox.textContent = key;
        keyBox.classList.add('revealed');
        revealBtn.textContent = 'Hide';
        const timer = setTimeout(() => hideKey(entry, keyBox, revealBtn), 30000);
        revealTimers.set(entry.id, timer);
      } catch (error) {
        toast(cleanError(error));
      }
    });

    const editBtn = document.createElement('button');
    editBtn.className = 'btn';
    editBtn.type = 'button';
    editBtn.textContent = 'Edit';
    editBtn.addEventListener('click', () => openEntryModal(entry));

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn btn-danger';
    deleteBtn.type = 'button';
    deleteBtn.textContent = 'Delete';
    deleteBtn.addEventListener('click', async () => {
      const session = sessionGeneration;
      const name = entry.label ? `${entry.service} (${entry.label})` : entry.service;
      if (!window.confirm(`Delete the ${name} key from this vault? This cannot be undone.`)) return;
      try {
        const next = await window.wallet.deleteEntry(entry.id);
        if (session !== sessionGeneration) return;
        entries = next;
        renderEntries();
        toast('Deleted.');
      } catch (error) {
        toast(cleanError(error));
      }
    });

    actions.append(copyBtn, revealBtn, editBtn, deleteBtn);
    card.appendChild(actions);
    container.appendChild(card);
  }

  $('empty-state').classList.toggle('hidden', entries.length !== 0);
  $('vault-meta').textContent = entries.length === 0
    ? ''
    : `${visible.length} of ${entries.length} key${entries.length === 1 ? '' : 's'} · ` +
      'auto-locks after 5 minutes idle · copied keys clear from the clipboard after 30s';
}

function hideKey(entry, keyBox, revealBtn) {
  revealedKeys.delete(entry.id);
  keyBox.textContent = entry.keyHint;
  keyBox.classList.remove('revealed');
  revealBtn.textContent = 'Show';
  const timer = revealTimers.get(entry.id);
  if (timer) {
    clearTimeout(timer);
    revealTimers.delete(entry.id);
  }
}

async function enterVault() {
  const session = sessionGeneration;
  const status = await window.wallet.status();
  if (session !== sessionGeneration) return;
  // During a forced password change the main process refuses even
  // metadata; only fetch the list once the password is the user's.
  const list = status.mustChangePassword ? [] : await window.wallet.listEntries();
  if (session !== sessionGeneration) return;
  entries = list;
  showScreen('vault');
  renderEntries();
  if (status.mustChangePassword) {
    // Imported vault: banner + password modal that cannot be
    // dismissed until the password is changed (or the vault locked).
    forcedPasswordChange = true;
    $('must-change-banner').classList.remove('hidden');
    openPasswordModal();
  } else {
    $('search').focus();
  }
}

function goToLocked() {
  sessionGeneration += 1;
  revealedKeys.clear();
  entries = [];
  for (const timer of revealTimers.values()) clearTimeout(timer);
  revealTimers.clear();
  // Empty the rendered list too: a revealed key or entry metadata must
  // not survive in the hidden DOM after lock.
  $('entries').replaceChildren();
  $('search').value = '';
  $('vault-meta').textContent = '';
  $('must-change-banner').classList.add('hidden');
  forcedPasswordChange = false;
  closeEntryModal();
  closePasswordModal(true);
  closeImportModal();
  $('unlock-password').value = '';
  showError('unlock-error', '');
  showScreen('unlock');
  $('unlock-password').focus();
  refreshRecovery();
}

async function refreshRecovery() {
  try {
    const status = await window.wallet.status();
    $('btn-restore-backup').classList.toggle('hidden', !status.recoveryAvailable);
    $('btn-restore-backup-setup').classList.toggle('hidden', !status.recoveryAvailable);
  } catch {
    $('btn-restore-backup').classList.add('hidden');
    $('btn-restore-backup-setup').classList.add('hidden');
  }
}

// --- Entry modal ---

function openEntryModal(entry) {
  entryModalGeneration += 1;
  editingId = entry ? entry.id : null;
  editingKeyHint = entry ? entry.keyHint : '';
  entryKeyFetchedValue = null;
  if (entryKeyRevealTimer) clearTimeout(entryKeyRevealTimer);
  entryKeyRevealTimer = null;
  $('entry-modal-title').textContent = entry ? 'Edit key' : 'Add key';
  $('entry-service').value = entry ? entry.service : '';
  $('entry-label').value = entry ? entry.label : '';
  $('entry-notes').value = entry ? entry.notes : '';
  $('entry-key').value = '';
  $('entry-key').type = 'password';
  $('entry-key').placeholder = entry ? entry.keyHint : 'Paste the API key';
  $('btn-toggle-entry-key').textContent = 'Show';
  $('entry-key-hint').classList.toggle('hidden', !entry);
  showError('entry-error', '');
  $('modal-entry').classList.remove('hidden');
  $('entry-service').focus();
}

function closeEntryModal() {
  entryModalGeneration += 1;
  if (entryKeyRevealTimer) clearTimeout(entryKeyRevealTimer);
  entryKeyRevealTimer = null;
  entryKeyFetchedValue = null;
  editingKeyHint = '';
  $('modal-entry').classList.add('hidden');
  // Clear every field, not just the key: service/label/notes and the
  // key hint placeholder are entry metadata that must not linger in
  // the hidden DOM after close/lock.
  $('entry-service').value = '';
  $('entry-label').value = '';
  $('entry-notes').value = '';
  $('entry-key').value = '';
  $('entry-key').type = 'password';
  $('entry-key').placeholder = 'Paste the API key';
  $('btn-toggle-entry-key').textContent = 'Show';
  editingId = null;
}

// Hide a stored key fetched into the edit field: back to blank +
// hint placeholder, restoring blank-means-keep. No-op for a key the
// user typed themselves.
function hideFetchedEntryKey() {
  if (entryKeyFetchedValue === null) return;
  if (entryKeyRevealTimer) clearTimeout(entryKeyRevealTimer);
  entryKeyRevealTimer = null;
  entryKeyFetchedValue = null;
  $('entry-key').value = '';
  $('entry-key').type = 'password';
  $('entry-key').placeholder = editingKeyHint;
  $('btn-toggle-entry-key').textContent = 'Show';
}

async function toggleEntryKey() {
  const input = $('entry-key');
  const toggleBtn = $('btn-toggle-entry-key');
  if (input.type === 'text') {
    // Showing: a fetched stored key goes back to blank; a typed
    // key (Add mode, or a replacement) is only masked.
    if (entryKeyFetchedValue !== null && input.value === entryKeyFetchedValue) {
      hideFetchedEntryKey();
    } else {
      entryKeyFetchedValue = null;
      if (entryKeyRevealTimer) clearTimeout(entryKeyRevealTimer);
      entryKeyRevealTimer = null;
      input.type = 'password';
      toggleBtn.textContent = 'Show';
    }
    return;
  }
  if (!editingId || input.value !== '') {
    // Add mode, or Edit with a typed replacement: plain unmask.
    input.type = 'text';
    toggleBtn.textContent = 'Hide';
    return;
  }
  // Edit mode with a blank field: fetch the stored key to show.
  const session = sessionGeneration;
  const modal = entryModalGeneration;
  const id = editingId;
  showError('entry-error', '');
  try {
    const { key } = await withBusy(toggleBtn, () => window.wallet.revealKey(id));
    // Discard if locked, the modal closed/reopened, the entry
    // changed, or the user started typing a replacement meanwhile.
    if (session !== sessionGeneration || modal !== entryModalGeneration ||
        editingId !== id || input.value !== '' ||
        $('modal-entry').classList.contains('hidden')) {
      return;
    }
    // One revealed at a time, as in the list.
    for (const other of [...revealedKeys.values()]) {
      hideKey(other.entry, other.keyBox, other.revealBtn);
    }
    entryKeyFetchedValue = key;
    input.value = key;
    input.type = 'text';
    toggleBtn.textContent = 'Hide';
    // Auto-hide like a list reveal, unless the user edits it first
    // (the input handler then treats it as their typed key).
    entryKeyRevealTimer = setTimeout(() => {
      if ($('entry-key').value === entryKeyFetchedValue) hideFetchedEntryKey();
    }, 30000);
  } catch (error) {
    if (session === sessionGeneration && modal === entryModalGeneration) {
      showError('entry-error', cleanError(error));
    }
  }
}

async function saveEntry() {
  const payload = {
    id: editingId,
    service: $('entry-service').value,
    label: $('entry-label').value,
    key: $('entry-key').value,
    notes: $('entry-notes').value
  };
  const session = sessionGeneration;
  try {
    const next = await window.wallet.saveEntry(payload);
    if (session !== sessionGeneration) return;
    entries = next;
    closeEntryModal();
    renderEntries();
    toast('Saved.');
  } catch (error) {
    showError('entry-error', cleanError(error));
  }
}

// --- Password modal ---

function openPasswordModal() {
  $('btn-password-cancel').classList.toggle('hidden', forcedPasswordChange);
  $('btn-password-lock').classList.toggle('hidden', !forcedPasswordChange);
  $('password-current').value = '';
  $('password-new').value = '';
  $('password-new-confirm').value = '';
  showError('password-error', '');
  $('modal-password').classList.remove('hidden');
  $('password-current').focus();
}

function closePasswordModal(force) {
  if (forcedPasswordChange && !force) return; // must change or lock
  $('modal-password').classList.add('hidden');
  $('password-current').value = '';
  $('password-new').value = '';
  $('password-new-confirm').value = '';
}

async function savePassword() {
  const current = $('password-current').value;
  const next = $('password-new').value;
  if (next.normalize('NFC') !== $('password-new-confirm').value.normalize('NFC')) {
    showError('password-error', 'New passwords do not match.');
    return;
  }
  const session = sessionGeneration;
  try {
    const result = await withBusy($('btn-password-save'), () =>
      window.wallet.changePassword(current, next));
    if (session !== sessionGeneration) return;
    forcedPasswordChange = false;
    $('must-change-banner').classList.add('hidden');
    closePasswordModal(true);
    entries = await window.wallet.listEntries();
    renderEntries();
    toast(result && result.oldBackupCleanupFailed
      ? 'Master password changed, but an old backup file could not be deleted. Re-export your vault backup.'
      : 'Master password changed. Re-export your vault backup.');
  } catch (error) {
    showError('password-error', cleanError(error));
  }
}

// --- Wiring ---

async function init() {
  const status = await window.wallet.status();
  if (!status.exists) {
    showScreen('setup');
    refreshRecovery(); // offer .bak restore when vault.json is gone
    $('setup-password').focus();
  } else if (status.unlocked) {
    await enterVault();
  } else {
    goToLocked(); // also refreshes the recovery button
  }
}

$('btn-create').addEventListener('click', async () => {
  const password = $('setup-password').value;
  if (password.normalize('NFC') !== $('setup-password-confirm').value.normalize('NFC')) {
    showError('setup-error', 'Passwords do not match.');
    return;
  }
  try {
    await withBusy($('btn-create'), () => window.wallet.create(password));
    $('setup-password').value = '';
    $('setup-password-confirm').value = '';
    await enterVault();
    toast('Vault created. Export a backup once you add keys.');
  } catch (error) {
    showError('setup-error', cleanError(error));
  }
});

async function doUnlock() {
  try {
    await withBusy($('btn-unlock'), () => window.wallet.unlock($('unlock-password').value));
    $('unlock-password').value = '';
    showError('unlock-error', '');
    await enterVault();
  } catch (error) {
    showError('unlock-error', cleanError(error));
    $('unlock-password').select();
    // A payload-corrupt vault looks like a wrong password; if a
    // valid backup exists, offer restore instead of a dead end.
    try {
      const status = await window.wallet.status();
      if (status.backupAvailable) $('btn-restore-backup').classList.remove('hidden');
    } catch { /* status unavailable; leave the button as-is */ }
  }
}

$('btn-unlock').addEventListener('click', doUnlock);
$('unlock-password').addEventListener('keydown', event => {
  if (event.key === 'Enter') doUnlock();
});
$('setup-password-confirm').addEventListener('keydown', event => {
  if (event.key === 'Enter') $('btn-create').click();
});

$('btn-lock').addEventListener('click', async () => {
  await window.wallet.lock();
  goToLocked();
});

$('btn-add').addEventListener('click', () => openEntryModal(null));
$('btn-entry-cancel').addEventListener('click', closeEntryModal);
$('btn-entry-save').addEventListener('click', () =>
  withBusy($('btn-entry-save'), saveEntry));
$('btn-toggle-entry-key').addEventListener('click', toggleEntryKey);
$('entry-key').addEventListener('input', () => {
  // Editing a fetched stored key makes the field the user's own
  // typed value: cancel the auto-hide and let Hide only mask it.
  if (entryKeyFetchedValue !== null &&
      $('entry-key').value !== entryKeyFetchedValue) {
    entryKeyFetchedValue = null;
    if (entryKeyRevealTimer) clearTimeout(entryKeyRevealTimer);
    entryKeyRevealTimer = null;
  }
});

$('btn-change-password').addEventListener('click', openPasswordModal);
$('btn-password-cancel').addEventListener('click', closePasswordModal);
$('btn-password-save').addEventListener('click', savePassword);

$('btn-export').addEventListener('click', async () => {
  try {
    const result = await window.wallet.exportVault();
    if (result.exported) toast('Encrypted vault exported. It still needs your master password.');
  } catch (error) {
    toast(cleanError(error));
  }
});

async function doImport() {
  try {
    const result = await window.wallet.importVault();
    if (result.needsPassword) {
      $('import-password').value = '';
      showError('import-error', '');
      $('modal-import').classList.remove('hidden');
      $('import-password').focus();
    }
  } catch (error) {
    toast(cleanError(error));
  }
}

function closeImportModal() {
  $('modal-import').classList.add('hidden');
  $('import-password').value = '';
}

async function confirmImport() {
  try {
    const result = await withBusy($('btn-import-confirm'), () =>
      window.wallet.importConfirm($('import-password').value));
    closeImportModal();
    if (result.imported) {
      goToLocked();
      toast('Vault imported. Unlock with its master password, then change it.');
    }
  } catch (error) {
    showError('import-error', cleanError(error));
    $('import-password').select();
  }
}

$('btn-import').addEventListener('click', doImport);
$('btn-import-setup').addEventListener('click', doImport);
$('btn-import-confirm').addEventListener('click', confirmImport);
$('btn-import-cancel').addEventListener('click', async () => {
  closeImportModal();
  await window.wallet.importCancel().catch(() => {});
});
$('import-password').addEventListener('keydown', event => {
  if (event.key === 'Enter') confirmImport();
});

$('btn-password-lock').addEventListener('click', async () => {
  await window.wallet.lock();
  goToLocked();
});

async function doRestoreBackup() {
  try {
    const result = await window.wallet.restoreBackup();
    if (result.restored) {
      goToLocked();
      toast('Backup restored. Unlock with its master password.');
    }
  } catch (error) {
    toast(cleanError(error));
  }
}
$('btn-restore-backup').addEventListener('click', doRestoreBackup);
$('btn-restore-backup-setup').addEventListener('click', doRestoreBackup);

$('search').addEventListener('input', renderEntries);

// Tell the main process the user is active (throttled) so the 5-minute
// auto-lock measures idle time, not time since unlock.
for (const eventName of ['click', 'keydown']) {
  document.addEventListener(eventName, () => {
    const now = Date.now();
    if (now - lastActivityPing > 30000) {
      lastActivityPing = now;
      window.wallet.activity().catch(() => {});
    }
  });
}

window.wallet.onLocked(() => {
  goToLocked();
  toast('Vault auto-locked.');
});

init().catch(error => {
  document.body.textContent = `Failed to start: ${cleanError(error)}`;
});
