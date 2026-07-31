# SecureNotes (Tauri)

A minimal macOS desktop app: open a folder of password-encrypted notes, edit
them in the **Monaco editor** (the editor extracted from VSCode), and every save
re-encrypts the file back to disk. Nothing else from VSCode is present — no
command palette, extensions, terminal, git, or settings.

## How it works

- A **folder = a vault**. The first time you open a folder you set a password;
  a hidden `.encvault` sentinel file is written (an encrypted marker).
- On unlock, the password is run through **scrypt once** to derive a 32-byte key.
  That key stays in the Rust backend's memory (zeroized on lock/quit) — the
  plaintext password/key never reach the web layer, and plaintext is never
  written to disk.
- Each `.enc` note is an **AES-256-GCM** authenticated container. Because GCM
  decryption needs only the key + IV + tag, opening/saving notes reuses the
  cached key — scrypt does **not** run again per file.
- The container format is `ENCNT1` — magic + version + scrypt params + salt +
  IV + GCM tag + ciphertext — so any tool implementing it can read these files.

Container layout and rationale: see [`src-tauri/src/crypto.rs`](src-tauri/src/crypto.rs).

## Prerequisites

Tool versions are pinned in [`mise.toml`](mise.toml) and managed by
[mise](https://mise.jdx.dev). With mise installed and activated:

```bash
mise install     # provisions bun, node and the stable rust toolchain
```

That covers:

- **Bun** — package manager + script runner (this repo uses it)
- **Node** — `scripts/copy-icons.mjs` runs under plain node, not bun
- **Rust** (stable) + Cargo — the Tauri backend. Pinning stable here means an
  ambient `rustup default nightly` can't leak into the build.

Not managed by mise, install once yourself:

- Xcode Command Line Tools (`xcode-select --install`)
- Tauri CLI — installed locally via `devDependencies`

> **Blocked upstreams:** if `nodejs.org` / `static.rust-lang.org` are unreachable
> on your network, `mise.toml` has a commented one-liner that points mise and
> rustup at the internal Artifactory mirrors.

> **crates.io access:** the Rust build downloads crates. If `crates.io` is
> blocked on your network, point Cargo at your internal mirror in
> `~/.cargo/config.toml` before building.

## Run (development)

```bash
mise run install
mise run dev
```

`mise tasks` lists them all — `install`, `dev`, `build`, `test`, `icons`. The
underlying commands (`bun install`, `bun run tauri dev`, …) still work directly
if you prefer.

This launches the native window (unsigned — no code-signing needed for local use).

## Verify the crypto (recommended first step)

The Rust unit tests include a fixture produced by an independent Node `crypto`
implementation of the same container. If they pass, the Rust reader matches the
format exactly:

```bash
mise run test      # == cd src-tauri && cargo test
```

Expected: `decrypts_extension_fixture`, `wrong_password_is_rejected`,
`round_trip_with_cached_key`, `empty_content_round_trips` all pass.

## Build a .app bundle

```bash
mise run icons     # regenerate full icon set (once)
mise run build
```

The `.app` lands in `src-tauri/target/release/bundle/macos/`. For personal use
you can run it unsigned (right-click → Open, or
`xattr -dr com.apple.quarantine SecureNotes.app`). Signing + notarization are
only needed to distribute to other Macs.

Add `--bundles app,dmg` for a `.dmg` as well. That step drives Finder over
AppleScript, so it fails with a `-10004` privilege violation in sandboxed or
SSH shells — plain `tauri build` avoids it, which is why `dmg` is not in
`tauri.conf.json`.

## Publish a GitHub release

[`.github/workflows/release.yml`](.github/workflows/release.yml) builds a
universal (Apple Silicon + Intel) bundle and drafts a release:

```bash
git tag v0.1.0
git push origin v0.1.0
```

It runs `cargo test` first and refuses to ship if the crypto tests fail, then
attaches `SecureNotes_<version>_universal.dmg` and a `ditto`-zipped `.app`. The
release is created as a **draft** — review the assets, then publish it manually.

To rebuild an existing tag, run the workflow from the Actions tab and pass the
tag name. Builds are unsigned, so downloaders need the `xattr -dr` step above;
adding signing means an Apple Developer ID plus `APPLE_CERTIFICATE`,
`APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`,
`APPLE_PASSWORD` and `APPLE_TEAM_ID` repo secrets.

## Security features

- **Auto-lock on idle** — the vault re-locks after a configurable idle timeout
  (Off / 1 / 5 / 15 / 30 min, selectable in the footer; default 5 min). Any
  unsaved note is saved first so nothing is lost.
- **Change password** — the key icon in the toolbar re-keys the vault: it derives
  a new key from a fresh salt and re-encrypts every note (and the sentinel).
- **Unsaved-changes guard** — closing the window (red button) or quitting (⌘Q) is
  blocked in Rust while the open note has unsaved edits; you get a Save / Discard /
  Cancel prompt. The frontend mirrors its dirty flag to the backend so the guard
  works even for app-level quit.

## Prototype limitations / next steps

- **Change-password is not transactional.** It decrypts all notes up front (so a
  bad file aborts before any write), but if a write fails partway the vault can be
  left mixed-key. Fine for local single-user use; a journal/rollback would harden it.
- The Monaco bundle ships all language grammars (~3 MB). Trim by importing only
  `editor.api` if size matters.
- Production **CSP** is currently `null` for a frictionless prototype; tighten it
  before distribution.
- Deleting the hidden `.encvault` sentinel makes the vault unrecoverable — it
  holds the salt the key is derived from. It's hidden from the UI on purpose.
