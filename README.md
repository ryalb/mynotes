# EncNote — Password-Encrypted Files for VSCode

Edit password-protected files directly in VSCode. A `.enc` file is **decrypted in
memory when you open it**, shown in the **correct native editor** for its original
type (Markdown preview, JSON syntax highlighting, etc.), and **re-encrypted when you
save**. You can also encrypt any existing text file from the explorer's right-click
menu.

Plaintext is **never written to disk** — decrypted content lives only in memory for
as long as the editor tab is open.

## Features

- **Open to edit** — click a `.enc` file (or *Right-click → EncNote: Open Encrypted File*).
  You're prompted for the password; on success the file opens in its native editor.
- **Correct editor per type** — the original file name (e.g. `notes.md`) is stored
  *inside* the encrypted payload, so VSCode selects the right language mode and editor
  once decrypted. The type is not revealed until the password is entered.
- **Save re-encrypts** — press `Ctrl/Cmd+S` and the file is re-encrypted back to disk.
- **Encrypt any file** — *Right-click a file → EncNote: Encrypt File*. Produces
  `<name>.enc` and optionally moves the original to Trash.
- **Decrypt to disk** — *Right-click a `.enc` → EncNote: Decrypt File to Disk*.
- **Change password** — re-key a container without decrypting to disk.
- **New encrypted note** — *Command Palette → EncNote: New Encrypted Note*.

## Crypto strategy

The goal is authenticated, password-based encryption using only Node's built-in
`crypto` (zero third-party dependencies, nothing to audit for supply-chain risk).

| Concern | Choice | Why |
|---|---|---|
| Key derivation | **scrypt** (`N=32768, r=8, p=1`, configurable) | Memory-hard KDF; far more resistant to GPU/ASIC brute-forcing than PBKDF2. Built into Node. |
| Cipher | **AES-256-GCM** | Authenticated encryption (AEAD): a wrong password or any tampering is *detected* (the GCM tag fails) rather than silently returning garbage. AES-NI hardware acceleration. |
| Nonce | Fresh random 96-bit IV **per encryption** | Reusing an IV with the same key breaks GCM. A new IV is generated on every save. |
| Salt | Random 128-bit, stored in the header | Unique per file so identical passwords derive different keys. Stable across saves so a cached key can re-save without re-running scrypt. |
| Integrity of metadata | Original file name is *inside* the encrypted envelope | The file type stays confidential until decryption. |

### Alternatives considered

- **PBKDF2** — available in Node but weaker per-cost against parallel hardware; scrypt preferred.
- **Argon2id** — the modern first choice for password hashing, but it requires a native
  add-on (not in Node core). scrypt is the strongest *dependency-free* option. Swapping in
  Argon2id later only means adding a KDF id to the container header.
- **AES-CBC + HMAC** — encrypt-then-MAC would also give authentication, but GCM is a single
  standard AEAD primitive with hardware acceleration and less room to misuse.
- **ChaCha20-Poly1305** — an excellent AEAD alternative (better on hardware without AES-NI).
  AES-256-GCM was chosen for ubiquitous hardware acceleration; the format's `version`/`kdfId`
  bytes leave room to add it.

### Container format

```
magic "ENCNT1" | version | kdfId | N | r | p |
len+salt | len+iv | len+tag | ciphertext

ciphertext = AES-256-GCM( key, iv, plaintextEnvelope )
plaintextEnvelope = uint16(nameLen) | name | fileContent
key = scrypt(password, salt, N, r, p) -> 32 bytes
```

See [`src/crypto.ts`](src/crypto.ts) for the full implementation.

## Security notes / limitations

- **Password strength is everything.** A weak password can be brute-forced offline
  regardless of the KDF. Use a long passphrase.
- **VSCode "hot exit" backups.** If you edit a decrypted file and close the window with
  unsaved changes, VSCode may store the *plaintext* in its own backup cache until you save
  or discard. Save or revert before closing if this matters to you.
- **In-memory plaintext.** While a file is open, its decrypted bytes are in the extension
  host's memory (as with any editor). They are dropped when the tab closes.
- The derived key is cached in memory per open file so re-saves don't re-prompt. Disable
  `encnote.rememberPasswordForSession` to require the password on every save instead.

## Settings

- `encnote.scryptCost` — scrypt `N` cost (default `32768`). Higher = slower but more brute-force resistant.
- `encnote.rememberPasswordForSession` — cache the derived key while the file is open (default `true`).

## Develop

```bash
npm install
npm run compile        # tsc -> out/
npm test               # crypto round-trip tests (node:test)
```

Press `F5` in VSCode to launch an Extension Development Host, then open or create a `.enc` file.

## License

MIT
