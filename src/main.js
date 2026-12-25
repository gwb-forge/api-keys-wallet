'use strict';

// Electron main process: owns the vault file, the vault key, and the
// clipboard. The renderer only ever sees entry metadata; a key value
// crosses to the renderer only when the user explicitly reveals that
// one entry, and copying happens here so the key need not cross at
// all. The app makes no network requests, and the session actively
// cancels any non-file:// request so that stays true even if the
// renderer is ever compromised.

const { app, BrowserWindow, Menu, clipboard, dialog, ipcMain, powerMonitor, session } =
  require('electron');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vault = require('./vault');

// WebRTC can send UDP/TCP outside the CSP/connect-src net; the UI
// never needs it. The disable-webrtc switch alone does NOT stop
// RTCPeerConnection in Electron 45 (verified by executed review:
// a revealed key left in an ICE username over UDP), so the real
// blocks are setWebRTCIPHandlingPolicy + a dead session proxy below.
// The switch stays as belt-and-braces. Must be set before ready.
app.commandLine.appendSwitch('disable-webrtc');

// A packaged build must never expose a debugging port: whoever can
// launch the app with --remote-debugging-port could read keys out of
// the unlocked renderer. Dev runs (unpackaged) keep it for testing.
const DEBUG_SWITCHES = [
  'remote-debugging-port',
  'remote-debugging-pipe',
  'inspect',
  'inspect-brk',
  'inspect-port'
];
if (
  app.isPackaged &&
  (DEBUG_SWITCHES.some(name => app.commandLine.hasSwitch(name)) ||
    // Belt-and-braces for spellings hasSwitch might miss: Chromium
    // accepts -switch and, on Windows, /switch as well as --switch.
    process.argv.some(arg =>
      /^[-/]{1,2}(remote-debugging-(port|pipe)|inspect(-brk|-port)?)(=|$)/.test(arg)))
) {
  app.exit(1);
}

const AUTO_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const MAX_VAULT_FILE_BYTES = 10 * 1024 * 1024;
const MIN_PASSWORD_LENGTH = vault.MIN_PASSWORD_LENGTH;
const MAX_BACKUPS = 3;

let mainWindow = null;

// Unlocked state. All three are cleared together on lock.
let vaultFile = null; // parsed encrypted file (header + payload)
let vaultKey = null; // Buffer, wiped on lock
let entries = null; // decrypted entries, only while unlocked

let autoLockTimer = null;
let clipboardTimer = null;
let copiedText = null;
// Bumped by every copy and every lock. A clipboard timer/cleanup
// carrying an older generation must not touch ownership (or the
// clipboard) belonging to a newer copy still in flight.
let clipboardGeneration = 0;

// Import is a two-step flow (pick file, then prove its password);
// the structurally-validated file waits here between the steps.
let pendingImport = null;

// Consecutive failed password guesses, for exponential backoff.
// Tracked per guessing surface: unlock, import-confirm, and the
// current-password check in change-password.
let failedUnlocks = 0;
let failedImportConfirms = 0;
let failedChangePasswords = 0;
// Cooldown deadlines per guessing surface. Waiting happens BEFORE
// joining the mutation queue (see handle()), so a backoff sleep can
// never stall unrelated queued operations.
const cooldownUntil = { unlock: 0, importConfirm: 0, changePassword: 0 };
// Set when an unlock of the live vault fails authentication: the
// payload may be corrupt (indistinguishable from a typo), which is
// the one case restore may replace a structurally valid live vault.
let liveVaultUnlockFailed = false;

// Mutating/async IPC handlers run one at a time through this queue,
// and lockGeneration is bumped by every lock (including auto-lock,
// sleep, and screen-lock, which bypass the queue). An async handler
// that sees the generation change across an await must abort instead
// of resurrecting unlocked state.
let mutationQueue = Promise.resolve();
let lockGeneration = 0;

function enqueue(fn) {
  const result = mutationQueue.then(fn);
  mutationQueue = result.catch(() => {});
  return result;
}

function vaultPath() {
  return path.join(app.getPath('userData'), 'vault.json');
}

function backupPath() {
  return `${vaultPath()}.bak`;
}

function vaultExists() {
  return fs.existsSync(vaultPath());
}

function isUnlocked() {
  return vaultKey !== null && entries !== null;
}

function mustChangePassword() {
  return isUnlocked() && vaultFile.mustChangePassword === true;
}

function isSymlink(filePath) {
  try {
    return fs.lstatSync(filePath).isSymbolicLink();
  } catch {
    return false;
  }
}

function assertNotSymlink(filePath, what) {
  if (isSymlink(filePath)) {
    throw new Error(`${what} is a symbolic link; refusing to use it.`);
  }
}

function readVaultFileFrom(filePath) {
  const stat = fs.statSync(filePath);
  if (stat.size > MAX_VAULT_FILE_BYTES) {
    throw new Error('Vault file is too large to be a real vault.');
  }
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  return vault.validateVaultFile(parsed);
}

// Atomic save: write a temp file in the same directory, fsync, then
// rename over the vault. A crash mid-save leaves either the old or
// the new vault, never a half-written one. options.backup:
//   'previous' (default) keep the outgoing vault as vault.json.bak
//   'new'      refresh .bak to the NEW file, so no copy openable with
//              an old/imported password remains
// The .bak refresh happens BEFORE the rename over the vault, via its
// own temp file + rename. If it throws, the live vault is untouched
// and callers correctly keep their old in-memory state; the previous
// order (rename, then copy to .bak) could commit the new file to
// disk, throw, and leave memory holding the old state, so the next
// save silently rolled the disk back (e.g. to the old password).
// Oversized serializations are rejected before anything is written,
// so the app can never save a vault its own reader would refuse.
function saveVaultFile(file, options = {}) {
  const target = vaultPath();
  const serialized = JSON.stringify(file, null, 2);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_VAULT_FILE_BYTES) {
    throw new Error(
      'Vault is too large to save safely (over 10 MB). ' +
      'Delete some entries or shorten notes, then try again.'
    );
  }
  assertNotSymlink(target, 'The vault file');
  assertNotSymlink(backupPath(), 'The vault backup file');

  const tmp = `${target}.tmp-${process.pid}`;
  const backupTmp = `${backupPath()}.tmp-${process.pid}`;
  try {
    try { fs.unlinkSync(tmp); } catch { /* no stale temp file */ }
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, serialized);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    const backupSource = options.backup === 'new' ? tmp : target;
    if (options.backup === 'new' || fs.existsSync(target)) {
      try { fs.unlinkSync(backupTmp); } catch { /* no stale temp file */ }
      fs.copyFileSync(backupSource, backupTmp);
      try { fs.chmodSync(backupTmp, 0o600); } catch { /* best effort */ }
      // 'r+', not 'r': Windows rejects fsync on a read-only handle
      // with EPERM (Linux allows it, which hid this in headless
      // tests — every save after the first failed on Windows).
      const backupFd = fs.openSync(backupTmp, 'r+');
      try { fs.fsyncSync(backupFd); } finally { fs.closeSync(backupFd); }
      fs.renameSync(backupTmp, backupPath());
    }
    fs.renameSync(tmp, target);
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* renamed away or never created */ }
    try { fs.unlinkSync(backupTmp); } catch { /* renamed away or never created */ }
  }
}

// Persist-then-commit: encrypt and save the candidate state first;
// only assign the in-memory state once the file is safely on disk,
// so a failed save never diverges memory from disk.
function persistEntries(nextEntries) {
  const nextFile = vault.encryptEntries(vaultFile, vaultKey, nextEntries);
  saveVaultFile(nextFile);
  vaultFile = nextFile;
  entries = nextEntries;
}

function pruneBackups() {
  const dir = app.getPath('userData');
  let names;
  try {
    names = fs.readdirSync(dir).filter(name => /^vault-backup-.*\.json$/.test(name));
  } catch {
    return;
  }
  const stamped = names
    .map(name => {
      try {
        return { name, mtime: fs.statSync(path.join(dir, name)).mtimeMs };
      } catch {
        return { name, mtime: 0 };
      }
    })
    .sort((a, b) => b.mtime - a.mtime);
  for (const extra of stamped.slice(MAX_BACKUPS)) {
    try { fs.unlinkSync(path.join(dir, extra.name)); } catch { /* already gone */ }
  }
}

// After a password change, copies of THIS vault sealed under the old
// password would keep that password useful, so they are deleted --
// but only copies provably openable with the old password being
// rotated away, and never vault-corrupt-* snapshots (kept files from
// a restore may be the newest copy of the entries). A pre-import
// backup is sealed under the user's own previous password, not the
// imported one, so the mandatory post-import change preserves it;
// the caller also skips cleanup entirely for that forced change.
// Returns { removed, failed, kept }.
async function deleteOldBackups(oldPassword) {
  const dir = app.getPath('userData');
  let removed = 0;
  let kept = 0;
  let failed = false;
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return { removed, kept, failed: true };
  }
  for (const name of names) {
    if (!/^vault-backup-.*\.json$/.test(name)) continue;
    const filePath = path.join(dir, name);
    let openable = false;
    try {
      const { vaultKey: probeKey } = await vault.unlockVault(
        readVaultFileFrom(filePath), oldPassword);
      vault.wipe(probeKey);
      openable = true;
    } catch {
      openable = false; // different password or unreadable: keep it
    }
    if (!openable) {
      kept += 1;
      continue;
    }
    try {
      fs.unlinkSync(filePath);
      removed += 1;
    } catch {
      failed = true;
    }
  }
  return { removed, kept, failed };
}

function pathExistsLstat(filePath) {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch {
    return false;
  }
}

// A .bak is only useful if the UI offers it: report recovery when the
// live vault is missing/unreadable but a structurally valid backup
// exists. An invalid .bak is never offered (restore would just
// replace one unreadable file with another).
function backupValid() {
  if (!fs.existsSync(backupPath()) || isSymlink(backupPath())) return false;
  try {
    readVaultFileFrom(backupPath());
    return true;
  } catch {
    return false;
  }
}

function recoveryAvailable() {
  if (!backupValid()) return false;
  if (vaultExists() && !isSymlink(vaultPath())) {
    try {
      readVaultFileFrom(vaultPath());
      return false; // live vault is structurally fine
    } catch { /* fall through: backup recovery applies */ }
  }
  return true;
}

function resetAutoLock() {
  if (autoLockTimer) clearTimeout(autoLockTimer);
  autoLockTimer = null;
  if (isUnlocked()) {
    autoLockTimer = setTimeout(() => lockVault(true), AUTO_LOCK_MS);
  }
}

// Renderer-reported activity only counts while our window is focused,
// so a scripted/compromised renderer cannot keep the vault unlocked
// forever by pinging from the background.
function noteActivity() {
  if (mainWindow && !mainWindow.isDestroyed() && mainWindow.isFocused()) {
    resetAutoLock();
  }
}

// Electron 45's clipboard read is async, so the 30 s timer can afford
// to check "still ours?" before clearing, but lock/quit cannot wait:
// there, if a copied key may still be on the clipboard, clear it
// unconditionally rather than risk it outliving the lock/process.
async function clearClipboardIfOurs(expectedGeneration) {
  if (expectedGeneration !== undefined &&
      expectedGeneration !== clipboardGeneration) {
    return; // a newer copy owns the clipboard now; touch nothing
  }
  if (clipboardTimer) clearTimeout(clipboardTimer);
  clipboardTimer = null;
  const ours = copiedText;
  if (ours === null) return;
  const generation = clipboardGeneration;
  try {
    if ((await clipboard.readText()) === ours &&
        generation === clipboardGeneration) {
      clipboard.clear();
    }
  } catch {
    // Cannot prove the clipboard no longer holds our key; clearing
    // is the safe failure mode, unless a newer copy took ownership.
    if (generation === clipboardGeneration) clipboard.clear();
  }
  if (generation === clipboardGeneration && copiedText === ours) {
    copiedText = null;
  }
}

function clearClipboardOnLock() {
  clipboardGeneration += 1;
  if (clipboardTimer) clearTimeout(clipboardTimer);
  clipboardTimer = null;
  if (copiedText !== null) clipboard.clear();
  copiedText = null;
}

function lockVault(notifyRenderer) {
  lockGeneration += 1;
  vault.wipe(vaultKey);
  vaultKey = null;
  entries = null;
  vaultFile = null;
  pendingImport = null;
  if (autoLockTimer) clearTimeout(autoLockTimer);
  autoLockTimer = null;
  // A copied key must not outlive the lock (or the process: before-quit
  // and window-all-closed both route through here).
  clearClipboardOnLock();
  if (notifyRenderer && mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('vault:locked');
  }
}

function requireUnlocked() {
  if (!isUnlocked()) {
    throw new Error('Vault is locked.');
  }
}

// After an import the vault stays usable for listing metadata, but no
// key may be revealed/copied/changed until the imported password has
// been replaced with the user's own.
function requirePasswordChanged() {
  requireUnlocked();
  if (mustChangePassword()) {
    throw new Error('Change the imported master password before using keys.');
  }
}

function checkPasswordLength(password) {
  if (typeof password !== 'string' || [...password.normalize('NFC')].length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `Master password must be at least ${MIN_PASSWORD_LENGTH} characters. ` +
      'A passphrase of several words is stronger and easier to remember.'
    );
  }
}

// Metadata only: the key itself stays in the main process. The last-4
// hint is shown only for keys long enough that 4 chars reveal little.
function publicEntry(entry) {
  return {
    id: entry.id,
    service: entry.service,
    label: entry.label,
    notes: entry.notes,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    keyHint: entry.key.length >= 12 ? `••••${entry.key.slice(-4)}` : '••••'
  };
}

function cleanText(value, field, maxLength) {
  if (typeof value !== 'string') {
    throw new Error(`${field} must be text.`);
  }
  const cleaned = value.trim();
  if (cleaned.length > maxLength) {
    throw new Error(`${field} is too long (max ${maxLength} characters).`);
  }
  return cleaned;
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// Exponential backoff after a failed password guess (500 ms doubling,
// capped at 30 s). The mutation queue makes attempts single-flight.
function backoffMs(consecutiveFailures) {
  return Math.min(500 * 2 ** (consecutiveFailures - 1), 30000);
}

function startCooldown(surface, consecutiveFailures) {
  cooldownUntil[surface] = Date.now() + backoffMs(consecutiveFailures);
}

// Inside the queue: a guess that was queued behind others during a
// cooldown is rejected outright instead of deriving immediately.
function assertCooldownElapsed(surface) {
  const remaining = cooldownUntil[surface] - Date.now();
  if (remaining > 50) { // timer granularity tolerance
    throw new Error(
      `Too many failed attempts. Wait ${Math.ceil(remaining / 1000)}s and try again.`);
  }
}

// Import may run before any vault exists (setup screen) or while
// unlocked (replace). It must not run while a vault exists but is
// locked: that would let anyone at the unlocked OS session swap the
// vault without knowing its password.
function requireImportAllowed() {
  if (vaultExists() && !isUnlocked()) {
    throw new Error('Unlock the current vault before importing a replacement.');
  }
  if (!vaultExists() && recoveryAvailable()) {
    // vault.json is gone but a valid .bak remains: importing would
    // overwrite that sole recovery copy. Restore it first.
    throw new Error(
      'A backup of a previous vault exists on this machine. ' +
      'Restore it before importing a replacement.');
  }
}

function registerIpc() {
  const handle = (channel, fn, options = {}) => {
    ipcMain.handle(channel, async (event, payload) => {
      if (
        !mainWindow ||
        event.sender !== mainWindow.webContents ||
        event.senderFrame !== mainWindow.webContents.mainFrame
      ) {
        throw new Error('Unknown sender.');
      }
      if (options.cooldown) {
        const remaining = cooldownUntil[options.cooldown] - Date.now();
        if (remaining > 0) await sleep(remaining + 25);
      }
      if (options.queued) return enqueue(() => fn(payload || {}));
      return fn(payload || {});
    });
  };

  handle('vault:status', () => ({
    exists: vaultExists(),
    unlocked: isUnlocked(),
    mustChangePassword: mustChangePassword(),
    recoveryAvailable: recoveryAvailable(),
    // A structurally valid .bak exists. Offered after a failed
    // unlock too: a payload-corrupt vault passes structural checks
    // but can never unlock, and the .bak is the only way back.
    backupAvailable: backupValid(),
    autoLockMinutes: AUTO_LOCK_MS / 60000,
    clipboardClearSeconds: CLIPBOARD_CLEAR_MS / 1000
  }));

  handle('vault:create', async ({ password }) => {
    if (vaultExists()) {
      throw new Error('A vault already exists on this machine.');
    }
    if (recoveryAvailable()) {
      // vault.json is gone but a valid .bak remains: creating a new
      // vault would eventually overwrite that backup and lose the
      // old entries. Restore it (or move it aside) first.
      throw new Error(
        'A backup of a previous vault exists on this machine. ' +
        'Restore it instead of creating a new vault.'
      );
    }
    checkPasswordLength(password);
    const generation = lockGeneration;
    const created = await vault.createVault(password, []);
    if (generation !== lockGeneration) {
      vault.wipe(created.vaultKey);
      throw new Error('Vault was locked.');
    }
    try {
      saveVaultFile(created.file);
    } catch (error) {
      vault.wipe(created.vaultKey);
      throw error;
    }
    vault.wipe(vaultKey);
    vaultFile = created.file;
    vaultKey = created.vaultKey;
    liveVaultUnlockFailed = false;
    entries = [];
    failedUnlocks = 0;
    resetAutoLock();
    return { unlocked: true, mustChangePassword: false };
  }, { queued: true });

  handle('vault:unlock', async ({ password }) => {
    assertCooldownElapsed('unlock');
    if (!vaultExists()) {
      throw new Error('No vault exists on this machine yet.');
    }
    if (typeof password !== 'string' || password.length === 0) {
      throw new Error('Enter your master password.');
    }
    assertNotSymlink(vaultPath(), 'The vault file');
    const generation = lockGeneration;
    const file = readVaultFileFrom(vaultPath());
    let unlocked;
    try {
      unlocked = await vault.unlockVault(file, password);
    } catch (error) {
      // Exponential backoff on consecutive failures (500 ms doubling,
      // capped at 30 s). The queue makes attempts single-flight.
      failedUnlocks += 1;
      startCooldown('unlock', failedUnlocks);
      if (error && error.code === 'UNLOCK_FAILED') liveVaultUnlockFailed = true;
      throw error;
    }
    if (generation !== lockGeneration) {
      vault.wipe(unlocked.vaultKey);
      throw new Error('Vault was locked.');
    }

    let nextFile = file;
    let nextKey = unlocked.vaultKey;
    let nextEntries = unlocked.entries;

    // Transparently upgrade a vault created/imported with weaker KDF
    // settings: rotate + re-wrap at the component-wise maximum of
    // current and default work factors (never weaken a dimension
    // that is already stronger than the default). The
    // mustChangePassword flag is preserved across the upgrade.
    const upgradeParams = vault.upgradedKdfParams(file.kdf);
    if (upgradeParams) {
      let upgraded;
      try {
        upgraded = await vault.changePassword(file, password, password, upgradeParams, {
          mustChangePassword: file.mustChangePassword === true,
          samePassword: true
        });
      } catch (error) {
        vault.wipe(nextKey);
        throw error;
      }
      if (generation !== lockGeneration) {
        vault.wipe(nextKey);
        vault.wipe(upgraded.vaultKey);
        throw new Error('Vault was locked.');
      }
      try {
        saveVaultFile(upgraded.file, { backup: 'new' });
      } catch (error) {
        vault.wipe(nextKey);
        vault.wipe(upgraded.vaultKey);
        throw error;
      }
      vault.wipe(nextKey);
      nextFile = upgraded.file;
      nextKey = upgraded.vaultKey;
      nextEntries = upgraded.entries;
    }

    if (vaultKey !== nextKey) vault.wipe(vaultKey);
    vaultFile = nextFile;
    vaultKey = nextKey;
    liveVaultUnlockFailed = false;
    entries = nextEntries;
    failedUnlocks = 0;
    resetAutoLock();
    return { unlocked: true, mustChangePassword: mustChangePassword() };
  }, { queued: true, cooldown: 'unlock' });

  // Lock is deliberately NOT queued: it must take effect immediately,
  // even while a dialog or another mutation is pending. In-flight
  // async handlers see the lockGeneration bump and abort.
  handle('vault:lock', () => {
    lockVault(false);
    return { unlocked: false };
  });

  handle('vault:activity', () => {
    noteActivity();
    return { ok: true };
  });

  handle('entries:list', () => {
    // Metadata too: an imported vault reveals nothing, not even
    // service names/notes/hints, until its password is replaced.
    requirePasswordChanged();
    return entries.map(publicEntry);
  });

  handle('entries:reveal', ({ id }) => {
    requirePasswordChanged();
    const entry = entries.find(e => e.id === id);
    if (!entry) throw new Error('Entry not found.');
    noteActivity();
    return { key: entry.key };
  });

  handle('entries:copy', async ({ id }) => {
    requirePasswordChanged();
    const entry = entries.find(e => e.id === id);
    if (!entry) throw new Error('Entry not found.');
    const generation = lockGeneration;
    // Record ownership BEFORE the async write: if a lock lands while
    // writeText is in flight, lock clears the clipboard, but the
    // write can still land afterwards. The generation check below
    // catches that and clears again, so a key never outlives a lock.
    clipboardGeneration += 1;
    const copyGeneration = clipboardGeneration;
    copiedText = entry.key;
    try {
      await clipboard.writeText(entry.key);
    } catch (error) {
      if (copyGeneration === clipboardGeneration && copiedText === entry.key) {
        copiedText = null;
      }
      throw error;
    }
    if (generation !== lockGeneration || !isUnlocked()) {
      // Lock already cleared + bumped the generation; the write may
      // have landed after it. Clear only if clipboard still holds
      // this key, without touching a newer copy's ownership.
      try {
        if ((await clipboard.readText()) === entry.key) clipboard.clear();
      } catch {
        if (copyGeneration === clipboardGeneration) clipboard.clear();
      }
      if (copyGeneration === clipboardGeneration && copiedText === entry.key) {
        copiedText = null;
      }
      throw new Error('Vault was locked.');
    }
    if (clipboardTimer) clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(() => {
      clearClipboardIfOurs(copyGeneration).catch(() => {
        if (copyGeneration === clipboardGeneration) clipboard.clear();
      });
    }, CLIPBOARD_CLEAR_MS);
    noteActivity();
    return { copied: true, clearSeconds: CLIPBOARD_CLEAR_MS / 1000 };
  }, { queued: true });

  handle('entries:save', ({ entry }) => {
    requirePasswordChanged();
    if (!entry || typeof entry !== 'object') {
      throw new Error('Invalid entry.');
    }
    const service = cleanText(entry.service, 'Service', 100);
    const label = cleanText(entry.label || '', 'Label', 100);
    const notes = cleanText(entry.notes || '', 'Notes', 2000);
    if (!service) throw new Error('Service is required (for example: Groq).');

    const now = Date.now();
    let existing = null;
    if (entry.id) {
      existing = entries.find(e => e.id === entry.id) || null;
      if (!existing) throw new Error('Entry not found.');
    }

    let key;
    if (typeof entry.key === 'string' && entry.key.trim().length > 0) {
      key = entry.key.trim();
      if (key.length > 4096) throw new Error('Key is too long (max 4096 characters).');
    } else if (existing) {
      key = existing.key; // blank key field on edit = keep the stored key
    } else {
      throw new Error('Paste the API key.');
    }

    const nextEntries = existing
      ? entries.map(e => (e.id === existing.id
          ? { ...e, service, label, notes, key, updatedAt: now }
          : e))
      : [...entries, {
          id: crypto.randomUUID(),
          service,
          label,
          key,
          notes,
          createdAt: now,
          updatedAt: now
        }];
    persistEntries(nextEntries);
    noteActivity();
    return entries.map(publicEntry);
  }, { queued: true });

  handle('entries:delete', ({ id }) => {
    requirePasswordChanged();
    const nextEntries = entries.filter(e => e.id !== id);
    if (nextEntries.length === entries.length) throw new Error('Entry not found.');
    persistEntries(nextEntries);
    noteActivity();
    return entries.map(publicEntry);
  }, { queued: true });

  handle('vault:change-password', async ({ currentPassword, newPassword }) => {
    requireUnlocked();
    assertCooldownElapsed('changePassword');
    checkPasswordLength(newPassword);
    if (
      typeof currentPassword === 'string' &&
      currentPassword.normalize('NFC') === newPassword.normalize('NFC')
    ) {
      // Especially after an import: "changing" to the same password
      // must not clear mustChangePassword.
      throw new Error('Choose a new password that is different from the current one.');
    }
    const generation = lockGeneration;
    const wasMustChange = mustChangePassword();
    // Rotates the vault key and re-seals the payload (see vault.js);
    // also clears mustChangePassword. KDF settings never weaken:
    // keep any dimension already stronger than the default.
    const kdfParams = vault.upgradedKdfParams(vaultFile.kdf) || {
      memoryKiB: vaultFile.kdf.memoryKiB,
      iterations: vaultFile.kdf.iterations,
      parallelism: vaultFile.kdf.parallelism,
      hashLength: vaultFile.kdf.hashLength
    };
    let changed;
    try {
      changed = await vault.changePassword(vaultFile, currentPassword, newPassword, kdfParams);
    } catch (error) {
      if (error && error.code === 'UNLOCK_FAILED') {
        // Wrong current password: back off like a failed unlock, so
        // this surface cannot be used for fast guessing.
        failedChangePasswords += 1;
        startCooldown('changePassword', failedChangePasswords);
      }
      throw error;
    }
    if (generation !== lockGeneration) {
      vault.wipe(changed.vaultKey);
      throw new Error('Vault was locked.');
    }
    try {
      // .bak is refreshed to the new file: no old-password copy remains.
      saveVaultFile(changed.file, { backup: 'new' });
    } catch (error) {
      vault.wipe(changed.vaultKey);
      throw error;
    }
    vault.wipe(vaultKey);
    vaultFile = changed.file;
    vaultKey = changed.vaultKey;
    entries = changed.entries;
    failedChangePasswords = 0;
    // Timestamped pre-import backups / kept corrupt files are still
    // openable with the old password; remove them now that the
    // password has actually changed.
    // The forced post-import change must not delete the pre-import
    // backup of the replaced vault; other changes delete only
    // timestamped copies openable with the old password.
    const cleanup = wasMustChange
      ? { removed: 0, kept: 0, failed: false }
      : await deleteOldBackups(currentPassword);
    noteActivity();
    return {
      changed: true,
      mustChangePassword: false,
      oldBackupsRemoved: cleanup.removed,
      oldBackupCleanupFailed: cleanup.failed
    };
  }, { queued: true, cooldown: 'changePassword' });

  handle('vault:export', async () => {
    // No export while mustChangePassword: the file is still sealed
    // under the imported password someone else may know.
    requirePasswordChanged();
    const generation = lockGeneration;
    const result = await dialog.showSaveDialog(mainWindow, {
      title: 'Export encrypted vault',
      defaultPath: 'api-keys-wallet-vault.json',
      filters: [{ name: 'Vault file', extensions: ['json'] }]
    });
    if (result.canceled || !result.filePath) return { exported: false };
    if (generation !== lockGeneration) throw new Error('Vault was locked.');
    requirePasswordChanged();

    const target = path.resolve(result.filePath);
    const liveDir = path.dirname(vaultPath());
    const base = path.basename(target);
    if (
      target === path.resolve(vaultPath()) ||
      target === path.resolve(backupPath()) ||
      (path.dirname(target) === liveDir &&
        (base.startsWith('vault.json') ||
          /^vault-(backup|corrupt)-.*\.json$/.test(base)))
    ) {
      throw new Error('Choose a different file: that path is the live vault or its backup.');
    }
    assertNotSymlink(target, 'The export target');
    assertNotSymlink(vaultPath(), 'The vault file');
    // A hardlink (or symlinked-directory alias) to the live vault or
    // its backup passes string checks; compare device+inode.
    try {
      const targetStat = fs.statSync(target);
      for (const protectedPath of [vaultPath(), backupPath()]) {
        try {
          const protectedStat = fs.statSync(protectedPath);
          if (targetStat.dev === protectedStat.dev &&
              targetStat.ino === protectedStat.ino) {
            throw new Error(
              'Choose a different file: that path is the live vault or its backup.');
          }
        } catch (error) {
          if (error.message.startsWith('Choose a different file')) throw error;
        }
      }
    } catch (error) {
      if (error.message.startsWith('Choose a different file')) throw error;
      /* target does not exist yet: fine */
    }
    // Export exactly what is on disk: ciphertext only.
    fs.copyFileSync(vaultPath(), target);
    return { exported: true };
  }, { queued: true });

  // Import step 1: pick + structurally validate. Nothing is replaced
  // until step 2 proves the imported vault's password.
  handle('vault:import', async () => {
    // Any earlier pending import is stale the moment a new import
    // starts: a cancel or error below must not leave the old file
    // confirmable.
    pendingImport = null;
    requireImportAllowed();
    const generation = lockGeneration;
    const result = await dialog.showOpenDialog(mainWindow, {
      title: 'Import encrypted vault',
      properties: ['openFile'],
      filters: [{ name: 'Vault file', extensions: ['json'] }]
    });
    if (result.canceled || result.filePaths.length === 0) return { imported: false };
    if (generation !== lockGeneration) {
      // Locked (sleep/screen-lock/manual) while the dialog was open:
      // the import must not complete over the locked screen.
      pendingImport = null;
      throw new Error('Vault was locked.');
    }
    requireImportAllowed();

    const source = path.resolve(result.filePaths[0]);
    if (source === path.resolve(vaultPath()) || source === path.resolve(backupPath())) {
      throw new Error('That is the vault already on this machine.');
    }
    assertNotSymlink(source, 'The import file');
    // Structural check before touching the current vault. On error
    // pendingImport stays null (cleared above).
    pendingImport = { file: readVaultFileFrom(source), source, pickedAt: Date.now() };
    failedImportConfirms = 0;
    return { needsPassword: true };
  }, { queued: true });

  handle('vault:import-cancel', () => {
    pendingImport = null;
    return { imported: false };
  }, { queued: true });

  // Import step 2: verify the password actually unlocks the imported
  // vault BEFORE replacing anything, then commit it rotated (fresh
  // vault key, default KDF) with mustChangePassword set, so the
  // imported password — which someone else may know — must be
  // replaced before any key can be used.
  handle('vault:import-confirm', async ({ password }) => {
    requireImportAllowed();
    assertCooldownElapsed('importConfirm');
    if (!pendingImport || Date.now() - pendingImport.pickedAt > 5 * 60 * 1000) {
      pendingImport = null;
      throw new Error('No import is waiting. Choose the vault file again.');
    }
    if (typeof password !== 'string' || password.length === 0) {
      throw new Error('Enter the imported vault\'s master password.');
    }
    const { file: imported } = pendingImport;
    const generation = lockGeneration;

    let verified;
    try {
      verified = await vault.unlockVault(imported, password);
    } catch (error) {
      if (error && error.code === 'UNLOCK_FAILED') {
        // Wrong imported password: back off, but keep the pending
        // import so the user can retry without re-picking the file.
        failedImportConfirms += 1;
        startCooldown('importConfirm', failedImportConfirms);
      } else {
        pendingImport = null;
      }
      throw error;
    }
    vault.wipe(verified.vaultKey);
    failedImportConfirms = 0;
    if (generation !== lockGeneration) {
      pendingImport = null;
      throw new Error('Vault was locked.');
    }

    if (vaultExists()) {
      const confirm = await dialog.showMessageBox(mainWindow, {
        type: 'warning',
        buttons: ['Replace current vault', 'Cancel'],
        defaultId: 1,
        cancelId: 1,
        title: 'Replace current vault?',
        message: 'Importing replaces the vault on this machine.',
        detail:
          'A timestamped backup of the current vault is kept first. ' +
          'You will unlock with the imported vault\'s master password, ' +
          'then must change it before using any keys.'
      });
      if (confirm.response !== 0) {
        pendingImport = null;
        return { imported: false };
      }
      if (generation !== lockGeneration) {
        pendingImport = null;
        throw new Error('Vault was locked.');
      }
    }

    // Rotate at the component-wise maximum of imported and default
    // KDF settings: importing must never weaken a stronger vault.
    const kdfParams = vault.upgradedKdfParams(imported.kdf) || {
      memoryKiB: imported.kdf.memoryKiB,
      iterations: imported.kdf.iterations,
      parallelism: imported.kdf.parallelism,
      hashLength: imported.kdf.hashLength
    };
    let rotated;
    try {
      rotated = await vault.changePassword(imported, password, password, kdfParams, {
        mustChangePassword: true,
        samePassword: true
      });
    } catch (error) {
      pendingImport = null;
      throw error;
    }
    vault.wipe(rotated.vaultKey); // user unlocks fresh after import
    if (generation !== lockGeneration) {
      pendingImport = null;
      throw new Error('Vault was locked.');
    }

    requireImportAllowed(); // .bak recovery state may have changed
    try {
      if (vaultExists()) {
        assertNotSymlink(vaultPath(), 'The vault file');
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        fs.copyFileSync(
          vaultPath(),
          path.join(app.getPath('userData'), `vault-backup-${stamp}.json`)
        );
        pruneBackups();
      }
      // .bak becomes the imported file, not the vault it replaced.
      saveVaultFile(rotated.file, { backup: 'new' });
    } catch (error) {
      // No stale pending import after a failed commit: the user
      // re-picks the file rather than confirming an old selection.
      pendingImport = null;
      throw error;
    }
    pendingImport = null;
    liveVaultUnlockFailed = false;
    lockVault(false);
    return { imported: true };
  }, { queued: true, cooldown: 'importConfirm' });

  handle('vault:restore-backup', async () => {
    // Also reachable after a failed unlock (payload-corrupt vault):
    // any structurally valid .bak may be restored, with explicit
    // confirmation; the current file is kept, never deleted.
    if (!backupValid()) {
      throw new Error('No backup recovery is available.');
    }
    if (!recoveryAvailable() && !liveVaultUnlockFailed) {
      // Live vault is structurally fine and has not failed unlock:
      // restore must not replace a working vault with an
      // unauthenticated backup.
      throw new Error('The current vault is readable; backup restore is not needed.');
    }
    if (isUnlocked()) {
      throw new Error('Lock the vault before restoring a backup.');
    }
    const confirm = await dialog.showMessageBox(mainWindow, {
      type: 'warning',
      buttons: ['Restore backup', 'Cancel'],
      defaultId: 1,
      cancelId: 1,
      title: 'Restore vault backup?',
      message: 'Replace the current vault file with its backup?',
      detail:
        'The current file is kept as vault-corrupt-<date>.json and ' +
        'vault.json.bak becomes the vault. You will unlock with the ' +
        'password that backup was saved under. Entries saved after ' +
        'that backup will not be in the restored vault.'
    });
    if (confirm.response !== 0) return { restored: false };

    assertNotSymlink(backupPath(), 'The vault backup file');
    // Structural validation before anything is moved: never replace
    // the live file with a backup that is itself unreadable.
    readVaultFileFrom(backupPath());
    lockVault(false);
    if (pathExistsLstat(vaultPath())) {
      // lstat, not existsSync: a broken symlink at vault.json must
      // be moved aside too, or the copy below would follow it and
      // write through to its (missing) target path.
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      fs.renameSync(
        vaultPath(),
        path.join(app.getPath('userData'), `vault-corrupt-${stamp}.json`)
      );
    }
    const tmp = `${vaultPath()}.tmp-${process.pid}`;
    try {
      try { fs.unlinkSync(tmp); } catch { /* no stale temp file */ }
      fs.copyFileSync(backupPath(), tmp);
      try { fs.chmodSync(tmp, 0o600); } catch { /* best effort */ }
      // Flush before the rename commits it as the live vault.
      // 'r+', not 'r': Windows rejects fsync on a read-only handle.
      const restoreFd = fs.openSync(tmp, 'r+');
      try { fs.fsyncSync(restoreFd); } finally { fs.closeSync(restoreFd); }
      readVaultFileFrom(tmp);
      fs.renameSync(tmp, vaultPath());
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* renamed away or never created */ }
    }
    liveVaultUnlockFailed = false;
    return { restored: true };
  }, { queued: true });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 920,
    height: 680,
    minWidth: 640,
    minHeight: 480,
    title: 'API Keys Wallet',
    backgroundColor: '#0b1220',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
      // No DevTools in packaged builds; in dev it stays available,
      // but opening it locks the vault either way (below).
      devTools: !app.isPackaged
    }
  });

  // The UI is local files only: no navigation, no popups, no permissions.
  mainWindow.webContents.on('will-navigate', event => event.preventDefault());
  mainWindow.webContents.on('will-redirect', event => event.preventDefault());
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('devtools-opened', () => lockVault(true));
  // WebRTC: no non-proxied UDP; the session proxy (dead SOCKS5, set
  // in whenReady) blocks the TCP/TURN path too. Together they stop
  // RTCPeerConnection from sending anything off the machine.
  mainWindow.webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
  let rendererCrashes = 0;
  mainWindow.webContents.on('did-finish-load', () => {
    rendererCrashes = 0; // healthy load resets the crash budget
  });
  mainWindow.webContents.on('render-process-gone', () => {
    lockVault(false);
    rendererCrashes += 1;
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (rendererCrashes <= 2) mainWindow.reload();
      else mainWindow.destroy();
    }
  });

  // A blank window must never be silent: if the local UI fails to
  // load, or the renderer logs an error, say so in a dialog. Only
  // load metadata and renderer console text are shown — never vault
  // contents, passwords, or keys (the renderer never logs those).
  let loadFailureShown = false;
  const showLoadFailure = detail => {
    if (loadFailureShown) return;
    loadFailureShown = true;
    // Non-blocking: showErrorBox would freeze the main process and
    // with it the auto-lock timer while the dialog sits open.
    dialog.showMessageBox(mainWindow, {
      type: 'error',
      title: 'API Keys Wallet could not load its interface',
      message: 'API Keys Wallet could not load its interface',
      detail: `${detail}\n\nYour vault file was not changed. ` +
        'Please report this message exactly as shown.'
    }).catch(() => {});
  };
  mainWindow.webContents.on(
    'did-fail-load',
    (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
      if (!isMainFrame) return;
      showLoadFailure(
        `Load failed (${errorCode}: ${errorDescription}) for ${validatedURL}`
      );
    }
  );
  mainWindow.webContents.on('console-message', event => {
    // Electron 45: event.level is 0 verbose, 1 info, 2 warning, 3 error.
    if (event.level !== 3 && event.level !== 'error') return;
    showLoadFailure(`Interface error: ${event.message}`);
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html')).catch(error => {
    showLoadFailure(`Load failed: ${error.message}`);
  });

  mainWindow.on('closed', () => {
    lockVault(false);
    mainWindow = null;
  });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    if (app.isPackaged) Menu.setApplicationMenu(null);
    // Dead proxy: any network attempt that somehow gets past the
    // request canceller (notably WebRTC TCP/TURN) goes to a SOCKS5
    // port where nothing listens, instead of the real network.
    // file:// loads are unaffected.
    try {
      await session.defaultSession.setProxy({
        proxyRules: 'socks5://127.0.0.1:9',
        proxyBypassRules: '<-loopback>'
      });
    } catch {
      // The request canceller + WebRTC policy still apply; a proxy
      // failure must not leave the app windowless and silent.
    }
    session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
      callback(false);
    });
    session.defaultSession.setPermissionCheckHandler(() => false);
    // Zero-network, enforced: the local UI loads over file:// only.
    session.defaultSession.webRequest.onBeforeRequest(
      { urls: ['<all_urls>'] },
      (details, callback) => {
        callback({ cancel: !details.url.startsWith('file://') });
      }
    );
    // Sleeping or locking the OS must lock the vault too; the idle
    // timer alone does not fire while the laptop is suspended.
    powerMonitor.on('lock-screen', () => lockVault(true));
    powerMonitor.on('suspend', () => lockVault(true));

    registerIpc();
    createWindow();

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on('window-all-closed', () => {
    lockVault(false);
    if (process.platform !== 'darwin') app.quit();
  });

  app.on('before-quit', () => lockVault(false));
}
