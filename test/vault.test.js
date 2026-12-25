'use strict';

// Crypto core tests. Fake keys only — never put a real API key or a real
// master password in a test.

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  createVault,
  unlockVault,
  encryptEntries,
  changePassword,
  validateVaultFile,
  validateEntries,
  upgradedKdfParams,
  DEFAULT_KDF
} = require('../src/vault');

// Fast parameters so the suite stays quick. The app itself uses
// DEFAULT_KDF (64 MiB, 3 iterations); the file format is identical.
const FAST_KDF = { memoryKiB: 19456, iterations: 2, parallelism: 1 }; // the accepted floor
const PASSWORD = 'correct horse battery staple (test only)';

function sampleEntries() {
  const now = 1766000000000;
  return [
    {
      id: 'test-1',
      service: 'Groq',
      label: 'muse-agent-group',
      key: 'gsk_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE',
      notes: 'free tier, created 2026-12-22',
      createdAt: now,
      updatedAt: now
    },
    {
      id: 'test-2',
      service: 'Tavily',
      label: 'muse-agent-group',
      key: 'tvly-FAKE-FAKE-FAKE',
      notes: '1000 credits/month',
      createdAt: now,
      updatedAt: now
    }
  ];
}

test('create + unlock roundtrip preserves entries', async () => {
  const entries = sampleEntries();
  const { file } = await createVault(PASSWORD, entries, FAST_KDF);
  const unlocked = await unlockVault(file, PASSWORD);
  assert.deepEqual(unlocked.entries, entries);
  assert.equal(unlocked.vaultKey.length, 32);
});

test('serialized file contains no plaintext key, password, or service name', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const serialized = JSON.stringify(file);
  assert.ok(!serialized.includes('gsk_FAKE'));
  assert.ok(!serialized.includes('tvly-FAKE'));
  assert.ok(!serialized.includes('correct horse'));
  assert.ok(!serialized.includes('Groq'));
  assert.ok(!serialized.includes('Tavily'));
});

test('wrong password fails to unlock', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  await assert.rejects(unlockVault(file, 'wrong password entirely'), /Wrong master password/);
});

test('tampered payload fails to unlock', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const tampered = JSON.parse(JSON.stringify(file));
  const data = Buffer.from(tampered.payload.data, 'base64');
  data[0] ^= 0xff;
  tampered.payload.data = data.toString('base64');
  await assert.rejects(unlockVault(tampered, PASSWORD), /Wrong master password/);
});

test('tampered wrapped key fails to unlock', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const tampered = JSON.parse(JSON.stringify(file));
  const data = Buffer.from(tampered.wrappedKey.data, 'base64');
  data[0] ^= 0xff;
  tampered.wrappedKey.data = data.toString('base64');
  await assert.rejects(unlockVault(tampered, PASSWORD), /Wrong master password/);
});

test('payload and wrapped key cannot be swapped (AAD binding)', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const swapped = JSON.parse(JSON.stringify(file));
  const tmp = swapped.payload;
  swapped.payload = swapped.wrappedKey;
  swapped.wrappedKey = tmp;
  await assert.rejects(unlockVault(swapped, PASSWORD));
});

test('every save uses a fresh nonce and still decrypts', async () => {
  const entries = sampleEntries();
  const { file, vaultKey } = await createVault(PASSWORD, entries, FAST_KDF);
  const saved1 = encryptEntries(file, vaultKey, entries);
  const saved2 = encryptEntries(file, vaultKey, entries);
  assert.notEqual(saved1.payload.nonce, saved2.payload.nonce);
  assert.notEqual(saved1.payload.data, saved2.payload.data);
  const unlocked = await unlockVault(saved2, PASSWORD);
  assert.deepEqual(unlocked.entries, entries);
});

test('change password rotates the vault key and re-seals the payload', async () => {
  const entries = sampleEntries();
  const { file, vaultKey: oldKey } = await createVault(PASSWORD, entries, FAST_KDF);
  const changed = await changePassword(file, PASSWORD, 'a brand new test password', FAST_KDF);
  assert.notDeepEqual(changed.file.payload, file.payload);
  assert.notEqual(changed.file.kdf.salt, file.kdf.salt);
  assert.ok(!changed.vaultKey.equals(oldKey));
  await assert.rejects(unlockVault(changed.file, PASSWORD), /Wrong master password/);
  const unlocked = await unlockVault(changed.file, 'a brand new test password');
  assert.deepEqual(unlocked.entries, entries);
});

test('old export + old password cannot decrypt entries added after a change', async () => {
  const entries = sampleEntries();
  const { file } = await createVault(PASSWORD, entries, FAST_KDF);
  const changed = await changePassword(file, PASSWORD, 'a brand new test password', FAST_KDF);
  const later = encryptEntries(changed.file, changed.vaultKey, [
    ...entries,
    { id: 'test-3', service: 'Later', label: '', key: 'sk-FAKE-AFTER-CHANGE',
      notes: '', createdAt: 1, updatedAt: 1 }
  ]);
  // Splice attack: new payload under the old header/wrapped key.
  const spliced = { ...file, payload: later.payload };
  await assert.rejects(unlockVault(spliced, PASSWORD), /Wrong master password/);
  const unlocked = await unlockVault(later, 'a brand new test password');
  assert.equal(unlocked.entries.length, 3);
});

test('change password with wrong current password fails', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  await assert.rejects(
    changePassword(file, 'not the password', 'a brand new test password', FAST_KDF),
    /Wrong master password/
  );
});

test('absurd KDF settings in a file are rejected before deriving', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const evil = JSON.parse(JSON.stringify(file));
  evil.kdf.memoryKiB = 64 * 1024 * 1024; // 64 GiB allocation attempt
  assert.throws(() => validateVaultFile(evil), /out of range/);
  await assert.rejects(unlockVault(evil, PASSWORD), /out of range/);

  const downgraded = JSON.parse(JSON.stringify(file));
  downgraded.kdf.memoryKiB = 8; // trivial work factor
  assert.throws(() => validateVaultFile(downgraded), /out of range/);
});

test('foreign or malformed files are rejected', async () => {
  assert.throws(() => validateVaultFile({ hello: 'world' }), /not an API Keys Wallet/);
  assert.throws(() => validateVaultFile(null), /not an API Keys Wallet/);
  const { file } = await createVault(PASSWORD, [], FAST_KDF);
  const badVersion = { ...file, version: 99 };
  assert.throws(() => validateVaultFile(badVersion), /Unsupported vault version/);
});

test('empty vault roundtrips', async () => {
  const { file } = await createVault(PASSWORD, [], FAST_KDF);
  const unlocked = await unlockVault(file, PASSWORD);
  assert.deepEqual(unlocked.entries, []);
});

test('KDF bounds: floor and ceiling accepted, outside rejected', async () => {
  const { file } = await createVault(PASSWORD, [], FAST_KDF);
  const withKdf = patch => {
    const copy = JSON.parse(JSON.stringify(file));
    Object.assign(copy.kdf, patch);
    return copy;
  };
  // Floor (19 MiB / 2 / 1) is FAST_KDF itself; ceiling must validate.
  assert.doesNotThrow(() => validateVaultFile(withKdf({ memoryKiB: 262144, iterations: 6, parallelism: 2 })));
  assert.throws(() => validateVaultFile(withKdf({ memoryKiB: 19455 })), /out of range/);
  assert.throws(() => validateVaultFile(withKdf({ memoryKiB: 262145 })), /out of range/);
  assert.throws(() => validateVaultFile(withKdf({ iterations: 1 })), /out of range/);
  assert.throws(() => validateVaultFile(withKdf({ iterations: 7 })), /out of range/);
  assert.throws(() => validateVaultFile(withKdf({ parallelism: 3 })), /out of range/);
  assert.throws(() => validateVaultFile(withKdf({ hashLength: 16 })), /out of range/);
});

test('header tampering fails authentication (AAD binds KDF + flag)', async () => {
  const { file } = await createVault(PASSWORD, sampleEntries(), FAST_KDF);
  const kdfEdit = JSON.parse(JSON.stringify(file));
  kdfEdit.kdf.iterations = 3; // in range, but not what was sealed
  await assert.rejects(unlockVault(kdfEdit, PASSWORD), /Wrong master password/);

  const flagFlip = JSON.parse(JSON.stringify(file));
  flagFlip.mustChangePassword = true;
  await assert.rejects(unlockVault(flagFlip, PASSWORD), /Wrong master password/);

  const saltSwap = JSON.parse(JSON.stringify(file));
  saltSwap.kdf.salt = Buffer.alloc(16, 7).toString('base64');
  await assert.rejects(unlockVault(saltSwap, PASSWORD), /Wrong master password/);
});

test('mustChangePassword is preserved by saves and cleared by change', async () => {
  const entries = sampleEntries();
  const { file } = await createVault(PASSWORD, entries, FAST_KDF);
  const imported = await changePassword(file, PASSWORD, PASSWORD, FAST_KDF, {
    mustChangePassword: true,
    samePassword: true // internal import rotation
  });
  assert.equal(imported.file.mustChangePassword, true);
  const saved = encryptEntries(imported.file, imported.vaultKey, entries);
  assert.equal(saved.mustChangePassword, true);
  const unlocked = await unlockVault(saved, PASSWORD);
  assert.deepEqual(unlocked.entries, entries);

  const changed = await changePassword(saved, PASSWORD, 'a brand new test password', FAST_KDF);
  assert.equal(changed.file.mustChangePassword, undefined);
});

test('NFC: composed and decomposed passwords are the same password', async () => {
  const composed = 'café-password-test'; // é as one code point
  const decomposed = 'café-password-test'; // e + combining accent
  assert.notEqual(composed, decomposed);
  const { file } = await createVault(decomposed, sampleEntries(), FAST_KDF);
  const unlocked = await unlockVault(file, composed);
  assert.equal(unlocked.entries.length, 2);
});

test('duplicate entry ids are rejected', () => {
  const [a, b] = sampleEntries();
  assert.throws(() => validateEntries([a, { ...b, id: a.id }]), /duplicate id/);
  assert.throws(() => validateEntries([{ ...a, id: '' }]), /must not be empty/);
});

test('entry field caps are enforced in the core', async () => {
  const [a] = sampleEntries();
  assert.throws(() => validateEntries([{ ...a, key: 'x'.repeat(4097) }]), /too long/);
  assert.throws(() => validateEntries([{ ...a, notes: 'x'.repeat(2001) }]), /too long/);
  assert.throws(() => validateEntries([{ ...a, service: 'x'.repeat(101) }]), /too long/);
  assert.throws(() => validateEntries([{ ...a, label: 'x'.repeat(101) }]), /too long/);
  assert.throws(() => validateEntries([{ ...a, id: 'x'.repeat(129) }]), /too long/);
  assert.doesNotThrow(() => validateEntries([{ ...a, key: 'x'.repeat(4096) }]));
  // And through the save path, not just the validator:
  const { file, vaultKey } = await createVault(PASSWORD, [], FAST_KDF);
  assert.throws(
    () => encryptEntries(file, vaultKey, [{ ...a, key: 'x'.repeat(5000) }]),
    /too long/
  );
});

test('short new passwords are rejected in create and change (code points)', async () => {
  await assert.rejects(createVault('short', [], FAST_KDF), /at least 12/);
  await assert.rejects(createVault('😀'.repeat(11), [], FAST_KDF), /at least 12/);
  const { file } = await createVault(PASSWORD, [], FAST_KDF);
  await assert.rejects(changePassword(file, PASSWORD, 'short', FAST_KDF), /at least 12/);
  // 12 code points passes even though it is 24 UTF-16 units:
  const ok = await createVault('😀'.repeat(12), [], FAST_KDF);
  assert.ok(ok.file);
});

test('KDF upgrade is monotonic: never weakens a stronger dimension', () => {
  // Already at/above default everywhere: no upgrade.
  assert.equal(upgradedKdfParams({ ...DEFAULT_KDF }), null);
  assert.equal(
    upgradedKdfParams({ memoryKiB: 262144, iterations: 6, parallelism: 2, hashLength: 32 }),
    null
  );
  // Strong memory, weak iterations: keep the memory, raise iterations.
  assert.deepEqual(
    upgradedKdfParams({ memoryKiB: 262144, iterations: 2, parallelism: 1, hashLength: 32 }),
    { memoryKiB: 262144, iterations: DEFAULT_KDF.iterations, parallelism: 1, hashLength: 32 }
  );
  // Weak memory, strong iterations: raise memory, keep iterations.
  assert.deepEqual(
    upgradedKdfParams({ memoryKiB: 19456, iterations: 6, parallelism: 2, hashLength: 32 }),
    { memoryKiB: DEFAULT_KDF.memoryKiB, iterations: 6, parallelism: 2, hashLength: 32 }
  );
  // Floor vault upgrades to exactly the default.
  assert.deepEqual(
    upgradedKdfParams({ memoryKiB: 19456, iterations: 2, parallelism: 1, hashLength: 32 }),
    {
      memoryKiB: DEFAULT_KDF.memoryKiB,
      iterations: DEFAULT_KDF.iterations,
      parallelism: DEFAULT_KDF.parallelism,
      hashLength: 32
    }
  );
});

test('core rejects same-password change without samePassword option', async () => {
  const { file } = await createVault(PASSWORD, [], FAST_KDF);
  await assert.rejects(
    changePassword(file, PASSWORD, PASSWORD, FAST_KDF),
    /different from the current one/);
  // NFC-equal spelling counts as the same password:
  const composed = 'café-password-test';
  const decomposed = 'café-password-test';
  const { file: nfcFile } = await createVault(decomposed, [], FAST_KDF);
  await assert.rejects(
    changePassword(nfcFile, decomposed, composed, FAST_KDF),
    /different from the current one/);
});

test('main.js never fsyncs a read-only handle (Windows EPERM regression)', () => {
  // v0.1.3 opened the backup temp file 'r' and fsynced it. Linux
  // allows that; Windows throws EPERM, so every save after the
  // first (password change, entry edits, import) failed there.
  // Scan the source: every fsyncSync(fd) must use a handle opened
  // in a writable mode.
  const fs = require('node:fs');
  const path = require('node:path');
  const source = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'main.js'), 'utf8');
  const modes = new Map();
  for (const match of source.matchAll(
    /(?:const|let|var)\s+(\w+)\s*=\s*fs\.openSync\([^,]+,\s*'([^']+)'/g)) {
    modes.set(match[1], match[2]);
  }
  const fsynced = [...source.matchAll(/fs\.fsyncSync\((\w+)\)/g)]
    .map(match => match[1]);
  assert.ok(fsynced.length >= 2, 'expected fsync call sites in main.js');
  for (const fd of fsynced) {
    const mode = modes.get(fd);
    assert.ok(mode, `fsyncSync(${fd}) handle mode not found in source`);
    assert.ok(!['r', 'rs'].includes(mode),
      `fsyncSync(${fd}) uses read-only mode '${mode}'; Windows EPERM`);
  }
});
