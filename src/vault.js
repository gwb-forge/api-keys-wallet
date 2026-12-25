'use strict';

// Vault crypto core. Pure Node + hash-wasm, no Electron, so it can be
// unit-tested directly. Nothing in here logs, and no plaintext ever
// leaves through the serialized file.
//
// Design (Bitwarden-style, zero-knowledge):
//   master password --Argon2id--> key-encryption key (KEK)
//   KEK wraps a random 256-bit vault key (AES-256-GCM)
//   vault key encrypts the entries JSON (AES-256-GCM, fresh nonce per save)
// The file on disk holds only: KDF settings, salt, wrapped vault key,
// and the encrypted entries. There is no password hash to check against;
// a wrong password simply fails GCM authentication.
//
// Format v2: the header (format, version, KDF settings + salt, and the
// mustChangePassword flag) is bound into the AAD of both sealed boxes,
// so editing any header field makes the file fail authentication.
// Changing the password rotates the vault key and re-seals the payload,
// so an old export + old password cannot decrypt entries added later.
// There are no real v1 vaults; v1 files are rejected as wrong version.

const crypto = require('crypto');
const { argon2id } = require('hash-wasm');

const FORMAT = 'api-keys-wallet';
const VERSION = 2;
const MIN_PASSWORD_LENGTH = 12; // Unicode code points, not UTF-16 units

const DEFAULT_KDF = Object.freeze({
  name: 'argon2id',
  memoryKiB: 65536, // 64 MiB
  iterations: 3,
  parallelism: 1,
  hashLength: 32
});

// Bounds for KDF settings read from a file. A crafted/imported vault must
// not be able to make unlock allocate gigabytes or run forever, and must
// not be able to downgrade the work factor below the OWASP Argon2id
// minimum (19 MiB, 2 iterations, parallelism 1).
const KDF_LIMITS = Object.freeze({
  memoryKiB: { min: 19456, max: 262144 },
  iterations: { min: 2, max: 6 },
  parallelism: { min: 1, max: 2 },
  hashLength: { min: 32, max: 32 },
  saltBytes: { min: 16, max: 64 }
});

// Per-entry field caps, enforced in the core so a crafted/imported vault
// cannot smuggle oversized fields past the IPC layer's checks.
const ENTRY_LIMITS = Object.freeze({
  id: 128,
  service: 100,
  label: 100,
  key: 4096,
  notes: 2000
});

class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

function wipe(buffer) {
  if (Buffer.isBuffer(buffer)) buffer.fill(0);
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function b64(buffer) {
  return buffer.toString('base64');
}

function fromB64(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 20 * 1024 * 1024) {
    throw new VaultError('INVALID_FILE', `Vault file field "${field}" is missing or invalid.`);
  }
  const buffer = Buffer.from(value, 'base64');
  // Reject non-canonical base64 instead of silently ignoring characters.
  if (buffer.toString('base64') !== value) {
    throw new VaultError('INVALID_FILE', `Vault file field "${field}" is not valid base64.`);
  }
  return buffer;
}

// Canonical header bound into both boxes' AAD. Field order is fixed by
// construction here, never taken from the file's own key order.
function headerAad(file, kind) {
  const header = {
    format: FORMAT,
    version: VERSION,
    kdf: {
      name: file.kdf.name,
      memoryKiB: file.kdf.memoryKiB,
      iterations: file.kdf.iterations,
      parallelism: file.kdf.parallelism,
      hashLength: file.kdf.hashLength,
      salt: file.kdf.salt
    },
    mustChangePassword: file.mustChangePassword === true
  };
  return Buffer.from(`api-keys-wallet:v2:${kind}:${JSON.stringify(header)}`, 'utf8');
}

function validateKdf(kdf) {
  if (!isPlainObject(kdf) || kdf.name !== 'argon2id') {
    throw new VaultError('INVALID_FILE', 'Vault file uses an unsupported key derivation function.');
  }
  for (const field of ['memoryKiB', 'iterations', 'parallelism', 'hashLength']) {
    const limits = KDF_LIMITS[field];
    if (!Number.isInteger(kdf[field]) || kdf[field] < limits.min || kdf[field] > limits.max) {
      throw new VaultError('INVALID_FILE', `Vault file KDF setting "${field}" is out of range.`);
    }
  }
  const salt = fromB64(kdf.salt, 'kdf.salt');
  if (salt.length < KDF_LIMITS.saltBytes.min || salt.length > KDF_LIMITS.saltBytes.max) {
    throw new VaultError('INVALID_FILE', 'Vault file salt has an invalid length.');
  }
  return salt;
}

function validateSealedBox(box, field) {
  if (!isPlainObject(box)) {
    throw new VaultError('INVALID_FILE', `Vault file field "${field}" is missing.`);
  }
  const nonce = fromB64(box.nonce, `${field}.nonce`);
  const data = fromB64(box.data, `${field}.data`);
  if (nonce.length !== 12) {
    throw new VaultError('INVALID_FILE', `Vault file field "${field}.nonce" has an invalid length.`);
  }
  if (data.length < 17) { // at least 1 byte ciphertext + 16 byte GCM tag
    throw new VaultError('INVALID_FILE', `Vault file field "${field}.data" is too short.`);
  }
  return { nonce, data };
}

// Structural validation only; this does not need (or check) the password.
function validateVaultFile(file) {
  if (!isPlainObject(file) || file.format !== FORMAT) {
    throw new VaultError('INVALID_FILE', 'This is not an API Keys Wallet vault file.');
  }
  if (file.version !== VERSION) {
    throw new VaultError('INVALID_FILE', `Unsupported vault version: ${file.version}`);
  }
  if ('mustChangePassword' in file && typeof file.mustChangePassword !== 'boolean') {
    throw new VaultError('INVALID_FILE', 'Vault file field "mustChangePassword" is invalid.');
  }
  validateKdf(file.kdf);
  validateSealedBox(file.wrappedKey, 'wrappedKey');
  validateSealedBox(file.payload, 'payload');
  return file;
}

function validateEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 10000) {
    throw new VaultError('INVALID_ENTRIES', 'Entries must be an array.');
  }
  const seenIds = new Set();
  for (const entry of entries) {
    if (!isPlainObject(entry)) {
      throw new VaultError('INVALID_ENTRIES', 'Each entry must be an object.');
    }
    for (const field of Object.keys(ENTRY_LIMITS)) {
      if (typeof entry[field] !== 'string') {
        throw new VaultError('INVALID_ENTRIES', `Entry field "${field}" must be text.`);
      }
      if (entry[field].length > ENTRY_LIMITS[field]) {
        throw new VaultError(
          'INVALID_ENTRIES',
          `Entry field "${field}" is too long (max ${ENTRY_LIMITS[field]} characters).`
        );
      }
    }
    if (entry.id.length === 0) {
      throw new VaultError('INVALID_ENTRIES', 'Entry id must not be empty.');
    }
    if (seenIds.has(entry.id)) {
      throw new VaultError('INVALID_ENTRIES', 'Entries contain a duplicate id.');
    }
    seenIds.add(entry.id);
    if (!Number.isFinite(entry.createdAt) || !Number.isFinite(entry.updatedAt)) {
      throw new VaultError('INVALID_ENTRIES', 'Entry timestamps are invalid.');
    }
  }
  return entries;
}

// KDF upgrade must be monotonic: a vault stronger than the default in
// one dimension (e.g. 256 MiB memory, 2 iterations) must not be
// "upgraded" to the default (64 MiB, 3) and lose memory hardness.
// Returns null when nothing is below the default, otherwise the
// component-wise maximum of current and default settings.
function upgradedKdfParams(kdf) {
  const merged = {
    memoryKiB: Math.max(kdf.memoryKiB, DEFAULT_KDF.memoryKiB),
    iterations: Math.max(kdf.iterations, DEFAULT_KDF.iterations),
    parallelism: Math.max(kdf.parallelism, DEFAULT_KDF.parallelism),
    hashLength: DEFAULT_KDF.hashLength
  };
  const weaker =
    kdf.memoryKiB < DEFAULT_KDF.memoryKiB ||
    kdf.iterations < DEFAULT_KDF.iterations ||
    kdf.parallelism < DEFAULT_KDF.parallelism;
  return weaker ? merged : null;
}

function checkNewPassword(password) {
  if (typeof password !== 'string' || [...password.normalize('NFC')].length < MIN_PASSWORD_LENGTH) {
    throw new VaultError(
      'INVALID_PASSWORD',
      `Master password must be at least ${MIN_PASSWORD_LENGTH} characters. ` +
      'A passphrase of several words is stronger and easier to remember.'
    );
  }
}

async function deriveKek(password, salt, kdf) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultError('INVALID_PASSWORD', 'Master password must not be empty.');
  }
  // NFC-normalize at this single choke point so the composed and
  // decomposed spellings of the same password derive the same KEK.
  const derived = await argon2id({
    password: password.normalize('NFC'),
    salt,
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKiB,
    hashLength: kdf.hashLength,
    outputType: 'binary'
  });
  const kek = Buffer.from(derived);
  derived.fill(0); // wipe hash-wasm's copy; only the Buffer survives
  return kek;
}

function seal(key, plaintext, aad) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce: b64(nonce), data: b64(Buffer.concat([ciphertext, tag])) };
}

function unseal(key, box, aad) {
  const { nonce, data } = validateSealedBox(box, 'sealed');
  const ciphertext = data.subarray(0, data.length - 16);
  const tag = data.subarray(data.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function sealPayload(file, vaultKey, entries) {
  validateEntries(entries);
  const plaintext = Buffer.from(JSON.stringify({ entries }), 'utf8');
  try {
    return seal(vaultKey, plaintext, headerAad(file, 'payload'));
  } finally {
    wipe(plaintext);
  }
}

// Re-encrypt entries under the current vault key, preserving the header
// (KDF settings, wrapped key, mustChangePassword flag) exactly.
function encryptEntries(file, vaultKey, entries) {
  const next = {
    format: FORMAT,
    version: VERSION,
    kdf: file.kdf,
    wrappedKey: file.wrappedKey
  };
  if (file.mustChangePassword === true) next.mustChangePassword = true;
  next.payload = sealPayload(next, vaultKey, entries);
  return next;
}

async function createVault(password, entries = [], kdfParams = DEFAULT_KDF) {
  checkNewPassword(password);
  const kdf = { ...DEFAULT_KDF, ...kdfParams, name: 'argon2id' };
  const salt = crypto.randomBytes(16);
  validateKdf({ ...kdf, salt: b64(salt) });

  const vaultKey = crypto.randomBytes(32);
  let kek = null;
  try {
    kek = await deriveKek(password, salt, kdf);
    const header = {
      format: FORMAT,
      version: VERSION,
      kdf: { ...kdf, salt: b64(salt) }
    };
    header.wrappedKey = seal(kek, vaultKey, headerAad(header, 'wrapped-key'));
    header.payload = sealPayload(header, vaultKey, entries);
    return { file: header, vaultKey };
  } catch (error) {
    wipe(vaultKey);
    throw error;
  } finally {
    wipe(kek);
  }
}

async function unlockVault(file, password) {
  validateVaultFile(file);
  const salt = fromB64(file.kdf.salt, 'kdf.salt');
  const kek = await deriveKek(password, salt, file.kdf);
  let vaultKey = null;
  try {
    vaultKey = unseal(kek, file.wrappedKey, headerAad(file, 'wrapped-key'));
    if (vaultKey.length !== 32) {
      throw new Error('wrapped key has wrong length');
    }
    const plaintext = unseal(vaultKey, file.payload, headerAad(file, 'payload'));
    try {
      const parsed = JSON.parse(plaintext.toString('utf8'));
      const entries = validateEntries(parsed && parsed.entries);
      return { vaultKey, entries };
    } finally {
      wipe(plaintext);
    }
  } catch (error) {
    wipe(vaultKey);
    if (error instanceof VaultError && error.code === 'INVALID_ENTRIES') throw error;
    // Wrong password and tampered/corrupt file look identical on purpose.
    throw new VaultError('UNLOCK_FAILED', 'Wrong master password, or the vault file is damaged.');
  } finally {
    wipe(kek);
  }
}

// Change the password AND rotate the vault key: a fresh random key
// re-seals the payload and is wrapped under the new password's KEK.
// Afterwards an old export + old password decrypts only that old copy,
// never entries added later. Clears mustChangePassword unless
// options.mustChangePassword asks to set/keep it (import, KDF upgrade).
async function changePassword(file, currentPassword, newPassword, kdfParams = DEFAULT_KDF, options = {}) {
  // Internal re-wraps that keep the same password (import rotation, KDF
  // upgrade on unlock) must not be blocked by the new-password policy;
  // a genuinely new password always is.
  if (!(options.samePassword === true && newPassword === currentPassword)) {
    checkNewPassword(newPassword);
    if (typeof currentPassword === 'string' &&
        currentPassword.normalize('NFC') === newPassword.normalize('NFC')) {
      // Enforced in the core too, not only at the IPC layer: a
      // same-password "change" must never clear mustChangePassword.
      throw new VaultError(
        'INVALID_PASSWORD',
        'Choose a new password that is different from the current one.');
    }
  }
  const { vaultKey: oldVaultKey, entries } = await unlockVault(file, currentPassword);
  const kdf = { ...DEFAULT_KDF, ...kdfParams, name: 'argon2id' };
  const salt = crypto.randomBytes(16);
  validateKdf({ ...kdf, salt: b64(salt) });

  const vaultKey = crypto.randomBytes(32);
  let kek = null;
  try {
    kek = await deriveKek(newPassword, salt, kdf);
    const next = {
      format: FORMAT,
      version: VERSION,
      kdf: { ...kdf, salt: b64(salt) }
    };
    if (options.mustChangePassword === true) next.mustChangePassword = true;
    next.wrappedKey = seal(kek, vaultKey, headerAad(next, 'wrapped-key'));
    next.payload = sealPayload(next, vaultKey, entries);
    return { file: next, vaultKey, entries };
  } catch (error) {
    wipe(vaultKey);
    throw error;
  } finally {
    wipe(kek);
    wipe(oldVaultKey);
  }
}

module.exports = {
  FORMAT,
  VERSION,
  DEFAULT_KDF,
  KDF_LIMITS,
  ENTRY_LIMITS,
  MIN_PASSWORD_LENGTH,
  VaultError,
  createVault,
  unlockVault,
  encryptEntries,
  changePassword,
  validateVaultFile,
  validateEntries,
  upgradedKdfParams,
  wipe
};
