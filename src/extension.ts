import * as vscode from "vscode";
import { EncryptedFileSystemProvider, SCHEME } from "./encryptedFs";
import { VaultEditorProvider } from "./vaultEditor";
import * as commands from "./commands";

export function activate(context: vscode.ExtensionContext): void {
  const fs = new EncryptedFileSystemProvider();

  context.subscriptions.push(
    vscode.workspace.registerFileSystemProvider(SCHEME, fs, {
      isCaseSensitive: true,
    }),

    vscode.window.registerCustomEditorProvider(
      VaultEditorProvider.viewType,
      new VaultEditorProvider(fs),
      {
        supportsMultipleEditorsPerDocument: false,
        webviewOptions: { retainContextWhenHidden: false },
      },
    ),

    vscode.commands.registerCommand("encnote.encryptFile", commands.encryptFile),
    vscode.commands.registerCommand("encnote.decryptFile", commands.decryptFile),
    vscode.commands.registerCommand("encnote.openEncrypted", commands.openEncrypted),
    vscode.commands.registerCommand("encnote.changePassword", commands.changePassword),
    vscode.commands.registerCommand("encnote.newNote", commands.newNote),

    // Drop decrypted plaintext + cached key from memory when a file is closed.
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.uri.scheme === SCHEME) {
        fs.forget(doc.uri);
      }
    }),
  );
}

export function deactivate(): void {
  // Nothing to persist: all plaintext lives only in memory.
}
