import * as vscode from "vscode";
import * as crypto from "./crypto";
import { promptExistingPassword } from "./passwordPrompt";

export const SCHEME = "encnote";

interface EncEntry {
  /** Absolute disk path of the on-disk `.enc` container. */
  realPath: string;
  /** Original (inner) file name — drives language detection & the tab title. */
  name: string;
  /** Decrypted plaintext, held only in memory. */
  content: Uint8Array;
  /** Non-secret KDF parameters (salt + cost), needed to re-encrypt. */
  params: crypto.KdfParams;
  /** Derived key, cached only when "remember for session" is enabled. */
  key?: Buffer;
  ctime: number;
  mtime: number;
}

/**
 * A virtual filesystem that presents decrypted content of `.enc` containers.
 *
 * The real disk path is encoded into the virtual URI so the provider can
 * lazily re-open a file after a window reload, and the inner file name is the
 * final path segment so VSCode selects the correct language / native editor.
 *
 *   encnote:/<base64url(realPath)>/<originalName>
 */
export class EncryptedFileSystemProvider implements vscode.FileSystemProvider {
  private readonly entries = new Map<string, EncEntry>();

  private readonly emitter = new vscode.EventEmitter<vscode.FileChangeEvent[]>();
  readonly onDidChangeFile = this.emitter.event;

  // ---- URI helpers --------------------------------------------------------

  static virtualUri(realPath: string, name: string): vscode.Uri {
    const encoded = Buffer.from(realPath, "utf8").toString("base64url");
    return vscode.Uri.from({ scheme: SCHEME, path: `/${encoded}/${name}` });
  }

  private realPathFor(uri: vscode.Uri): string {
    const encoded = uri.path.replace(/^\//, "").split("/")[0];
    return Buffer.from(encoded, "base64url").toString("utf8");
  }

  // ---- Public API used by the editor / commands ---------------------------

  /**
   * Read, prompt for a password, decrypt, and register a disk container.
   * Returns the virtual URI to open, or undefined if the user cancels or the
   * password is wrong.
   */
  async prepare(realPath: string): Promise<vscode.Uri | undefined> {
    const uri = vscode.Uri.file(realPath);
    const data = Buffer.from(await vscode.workspace.fs.readFile(uri));
    if (!crypto.isEncNoteContainer(data)) {
      throw new Error("This file is not an EncNote encrypted file.");
    }

    const label = uri.path.split("/").pop() ?? realPath;
    // Retry on wrong password until the user cancels.
    for (;;) {
      const password = await promptExistingPassword(label);
      if (password === undefined) {
        return undefined;
      }
      try {
        const dec = crypto.decrypt(data, password);
        const now = Date.now();
        const virtual = EncryptedFileSystemProvider.virtualUri(realPath, dec.name);
        this.entries.set(virtual.toString(), {
          realPath,
          name: dec.name,
          content: dec.content,
          params: dec.sessionKey.params,
          key: this.remember() ? dec.sessionKey.key : undefined,
          ctime: now,
          mtime: now,
        });
        return virtual;
      } catch (err) {
        if (err instanceof crypto.WrongPasswordError) {
          const retry = await vscode.window.showErrorMessage(
            "Wrong password or corrupted file.",
            "Try Again",
          );
          if (retry !== "Try Again") {
            return undefined;
          }
          continue;
        }
        throw err;
      }
    }
  }

  /** Drop the plaintext and key for a closed document. */
  forget(uri: vscode.Uri): void {
    this.entries.delete(uri.toString());
  }

  private remember(): boolean {
    return vscode.workspace
      .getConfiguration("encnote")
      .get<boolean>("rememberPasswordForSession", true);
  }

  // ---- FileSystemProvider -------------------------------------------------

  watch(): vscode.Disposable {
    // Content only changes through this provider; nothing external to watch.
    return new vscode.Disposable(() => undefined);
  }

  async stat(uri: vscode.Uri): Promise<vscode.FileStat> {
    const entry = await this.resolve(uri);
    return {
      type: vscode.FileType.File,
      ctime: entry.ctime,
      mtime: entry.mtime,
      size: entry.content.byteLength,
    };
  }

  async readFile(uri: vscode.Uri): Promise<Uint8Array> {
    const entry = await this.resolve(uri);
    return entry.content;
  }

  async writeFile(
    uri: vscode.Uri,
    content: Uint8Array,
    _options: { create: boolean; overwrite: boolean },
  ): Promise<void> {
    const entry = await this.resolve(uri);

    let session: crypto.SessionKey;
    if (entry.key) {
      session = { key: entry.key, params: entry.params };
    } else {
      // "Remember" is off: re-authenticate against the current on-disk
      // container so a typo cannot silently re-key the file.
      session = await this.reauthenticate(entry);
    }

    const container = crypto.encryptWithKey(session, entry.name, Buffer.from(content));
    await vscode.workspace.fs.writeFile(vscode.Uri.file(entry.realPath), container);

    entry.content = content;
    entry.params = session.params;
    entry.mtime = Date.now();
    this.emitter.fire([{ type: vscode.FileChangeType.Changed, uri }]);
  }

  readDirectory(): [string, vscode.FileType][] {
    return [];
  }

  createDirectory(): void {
    // no-op: this provider only exposes individual decrypted files.
  }

  delete(): void {
    throw vscode.FileSystemError.NoPermissions(
      "Delete the .enc file from the explorer instead.",
    );
  }

  rename(): void {
    throw vscode.FileSystemError.NoPermissions(
      "Rename the .enc file from the explorer instead.",
    );
  }

  // ---- internals ----------------------------------------------------------

  /** Return the cached entry, lazily reloading from disk if needed. */
  private async resolve(uri: vscode.Uri): Promise<EncEntry> {
    const existing = this.entries.get(uri.toString());
    if (existing) {
      return existing;
    }
    // Restored editor after a reload: reload and re-authenticate from disk.
    const realPath = this.realPathFor(uri);
    const reopened = await this.prepare(realPath);
    if (!reopened) {
      throw vscode.FileSystemError.Unavailable(uri);
    }
    const entry = this.entries.get(reopened.toString());
    if (!entry) {
      throw vscode.FileSystemError.FileNotFound(uri);
    }
    return entry;
  }

  private async reauthenticate(entry: EncEntry): Promise<crypto.SessionKey> {
    const disk = Buffer.from(
      await vscode.workspace.fs.readFile(vscode.Uri.file(entry.realPath)),
    );
    const label = entry.name;
    for (;;) {
      const password = await promptExistingPassword(label);
      if (password === undefined) {
        throw vscode.FileSystemError.NoPermissions("Save cancelled: password required.");
      }
      try {
        return crypto.decrypt(disk, password).sessionKey;
      } catch (err) {
        if (err instanceof crypto.WrongPasswordError) {
          const retry = await vscode.window.showErrorMessage(
            "Wrong password — the file was not saved.",
            "Try Again",
          );
          if (retry !== "Try Again") {
            throw vscode.FileSystemError.NoPermissions("Save cancelled: wrong password.");
          }
          continue;
        }
        throw err;
      }
    }
  }
}
