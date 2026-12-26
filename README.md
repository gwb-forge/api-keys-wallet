# API Keys Wallet

A local, zero-knowledge wallet for API keys. Built because pasting keys
through screenshots is painful and risky.

**Local app, not a website.** A hosted page means typing keys into code
someone else serves. This app runs entirely on your machine and makes
**no network requests at all** — enforced, not just intended: the
session cancels every non-`file://` request, WebRTC is disabled, the
renderer is sandboxed with a strict CSP (`connect-src 'none'`), and
permissions/navigation/popups are denied.

![Demo: unlock, reveal, copy, edit, lock (fake keys)](docs/demo.gif)

| Vault (keys masked) | Edit key (Show reveals the stored key) |
|---|---|
| ![Vault list with masked keys](docs/screenshot-vault.png) | ![Edit key dialog with fake key shown](docs/screenshot-edit.png) |

*All keys in the demo and screenshots are fake.*

## How it works

```
master password ──Argon2id (64 MiB, 3 iterations, random salt)──▶ key-encryption key
key-encryption key ──AES-256-GCM──▶ wraps a random 256-bit vault key (generated locally)
vault key ──AES-256-GCM, fresh nonce per save──▶ encrypts your entries
```

This is the Bitwarden model, minus the server. The vault file on disk
contains only KDF settings, a salt, the wrapped vault key, and the
encrypted entries. There is no password hash stored anywhere: a wrong
password simply fails decryption. No service generates or ever sees any
key — a key created by someone else's server exists on that server, and
"we deleted it" is unverifiable.

The file header (format, version, KDF settings + salt, and the
must-change-password flag) is bound into the AES-GCM additional data
of both sealed boxes, so editing any header field makes the file fail
authentication instead of silently weakening it.

Cloud storage (Drive, a private repo, …) may hold an **exported vault
file** as a backup: it is ciphertext only. The master password is the
only way in.

## Features (v0.1.5)

- Create / unlock / lock, wrong password fails cleanly, with
  exponential backoff on repeated failures (500 ms doubling, 30 s cap)
- Master password at least 12 characters (passphrase recommended),
  Unicode-normalized so composed/decomposed spellings match
- Add, edit, delete, search entries (service, label, key, notes);
  the list shows metadata only — a key crosses to the UI only when you
  explicitly reveal that one entry
- Keys masked by default (last-4 hint only for keys of 12+ chars);
  reveal one at a time, auto-hides after 30 s, and the rendered list
  is emptied from the page on lock
- Copy button copies from the main process; the clipboard auto-clears
  after 30 s, on lock, and on quit (only if it still holds what the
  app put there)
- Auto-lock after 5 minutes idle (focused-window activity only), and
  immediately on OS screen-lock or suspend
- Change master password **rotates the vault key** and re-encrypts
  the entries: an old export + old password then decrypts only that
  old copy, never keys added later
- Export / import the encrypted vault file. Import asks for the
  imported vault's password and verifies it **before** replacing
  anything, keeps a timestamped backup of the replaced vault (newest
  3 kept), rotates the imported vault key, and forces a password
  change before any key can be revealed, copied, or edited (metadata
  listing and export are blocked too, and "changing" to the same
  password does not clear the flag). Import is refused while an
  existing vault is locked, and wrong-password guesses on unlock,
  import-confirm, and change-password all back off exponentially
- Atomic saves (temp file + fsync + rename, size-checked before
  writing) with a `.bak` of the previous vault; after a password
  change or import the `.bak` is refreshed to the new file so no
  old-password copy remains. If `vault.json` becomes unreadable, the
  unlock screen offers restore-from-`.bak` only when the backup
  itself validates (the corrupt file is kept). Changing the master
  password also deletes timestamped backup copies that are provably
  openable with the old password being rotated away; pre-import
  backups of a replaced vault and kept corrupt-file snapshots are
  preserved, since they may be the only copy of those entries
- A vault created/imported with weaker KDF settings is transparently
  upgraded on unlock — monotonically: a dimension already stronger
  than the default (e.g. 256 MiB memory) is never weakened
- Sandboxed renderer, whitelisted IPC bridge with sender + frame
  checks, strict CSP, no DevTools/menu in packaged builds, Electron
  fuses flipped at packaging (no RunAsNode/inspect, ASAR-only loading
  with integrity validation)

## What it does not protect against

- **A compromised machine.** Malware or a keylogger running as you can
  read keys while the vault is unlocked. This is true of every password
  manager, including Bitwarden and KeePass. Key buffers are wiped on
  lock, but JavaScript strings (entry keys, revealed text) cannot be
  reliably zeroized and may linger in process memory until garbage
  collection.
- **Windows clipboard history / cloud clipboard.** Clearing the
  clipboard does not purge Win+V history or synced clipboard copies.
  Turn clipboard history and cross-device sync off in Windows
  Settings, or copy something harmless after pasting a key.
- **A weak master password.** The vault file can be copied and attacked
  offline; Argon2id makes each guess expensive (~0.4 s here), but a
  short password will still fall. Use a passphrase of several words.
- **Forgetting the master password.** There is no recovery, by design.
  Nobody can reset it — not the author, not a server.
- **Old exports and backups.** Changing your master password rotates
  the vault key, so old copies cannot decrypt new entries — but an old
  export still opens its own old entries with the old password.
  Re-export after changing, delete old exports, and rotate the actual
  API keys at their providers if a copy may have leaked.

v1 is for **free-tier keys only**. Keep anything that spends money out
until the app has been used and reviewed for a while. Bitwarden and
KeePass are audited and battle-tested; this is a learning/portfolio
build that follows their design, not a replacement for them yet.

## Run it

```sh
npm install
npm start
```

## Test it

```sh
npm test    # crypto core: roundtrip, rotation, tampering, AAD, KDF bounds
npm run check
```

Tests use fake keys only. Never put a real key or password in a test,
a screenshot, or a chat.

## Package it

```sh
npm run dist:win   # Windows NSIS installer (unsigned; SmartScreen may warn)
npm run dist:mac   # macOS dmg + zip (unsigned; Gatekeeper may warn)
```

Packaging flips Electron fuses via `scripts/after-pack.js`
(`@electron/fuses`): RunAsNode, Node-options env, and CLI inspect
arguments off; only-load-from-ASAR and embedded ASAR integrity
validation on. File-protocol extra privileges stay **on**: the UI is
served from `file://`, and with that fuse off the packaged Windows
build opened to an empty screen (v0.1.1 portable test). Revisit only
if the UI moves to a custom protocol.

## Vault file

Stored in the app's user-data folder as `vault.json`
(on Windows: `%APPDATA%\API Keys Wallet\vault.json`), with the previous
version kept as `vault.json.bak`. Format version 2 (v0.1.0's version 1
files are rejected — no real v1 vaults were ever created):

```json
{
  "format": "api-keys-wallet",
  "version": 2,
  "kdf": { "name": "argon2id", "salt": "…", "memoryKiB": 65536,
           "iterations": 3, "parallelism": 1, "hashLength": 32 },
  "wrappedKey": { "nonce": "…", "data": "…" },
  "payload":    { "nonce": "…", "data": "…" },
  "mustChangePassword": true
}
```

`mustChangePassword` is present only on a freshly imported vault,
until its password is changed. KDF settings read from a file are
range-checked before deriving (memory 19–256 MiB, iterations 2–6,
parallelism 1–2 — floor is the OWASP Argon2id minimum), so a crafted
vault cannot force a huge allocation or a trivial work factor. Saves
are rejected before writing if the serialized vault would exceed
10 MB, the same cap the reader enforces.

## Roadmap ideas

- 1Password-style Secret Key (locally generated, combined with the
  password) as an optional extra factor
- Windows clipboard-history exclusion formats (needs a native helper)
- Encrypted backup reminders / automatic export to a chosen folder
- App icon and signed builds

## Forgot your master password? Starting over

The master password is **not tied to your hardware** — no TPM, no
machine ID, no account. The vault is just an encrypted file, and the
password is the only key to it. That cuts both ways:

- **There is no recovery and no reset.** Nobody can unlock or reset
  your vault for you — not the author, not a server (there is no
  server). If you forget the master password, the keys inside are
  unrecoverable. You will need to create fresh API keys at each
  provider.
- **The same vault file works on another computer.** Copy
  `vault.json` to the other machine's user-data folder (or use
  Export/Import) and the same master password unlocks it there.

To start over from the beginning with an empty vault:

1. Close the app completely.
2. Open the app's user-data folder:
   - Windows: `%APPDATA%\API Keys Wallet\`
   - macOS: `~/Library/Application Support/API Keys Wallet/`
   - Linux: `~/.config/API Keys Wallet/`
3. Delete `vault.json`, `vault.json.bak`, and any
   `vault-backup-*.json` / `vault-corrupt-*.json` files in that
   folder. (Deleting only `vault.json` is not enough — the app will
   offer to restore the backup instead of starting fresh.)
4. Relaunch the app. With no vault files present it shows the
   create-vault screen, exactly like a first install. Choose a new
   master password and add your keys again.

This deletes the vault permanently — there is no undo. If there is
any chance you will remember the password, copy the files somewhere
safe first instead of deleting them.

## License

MIT — see [LICENSE](LICENSE).
