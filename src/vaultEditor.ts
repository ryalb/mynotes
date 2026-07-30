import * as vscode from "vscode";
import { EncryptedFileSystemProvider } from "./encryptedFs";

/**
 * Registered as the default editor for `*.enc`. It never renders a real UI;
 * instead it decrypts the file (prompting for a password) and hands the
 * plaintext to VSCode's normal text editor via the `encnote:` filesystem,
 * using the original file name so the correct language mode / native editor
 * is chosen. The placeholder webview is disposed once the redirect completes.
 */
export class VaultEditorProvider implements vscode.CustomReadonlyEditorProvider {
  public static readonly viewType = "encnote.vaultEditor";

  constructor(private readonly fs: EncryptedFileSystemProvider) {}

  openCustomDocument(uri: vscode.Uri): vscode.CustomDocument {
    return { uri, dispose: () => undefined };
  }

  async resolveCustomEditor(
    document: vscode.CustomDocument,
    webviewPanel: vscode.WebviewPanel,
  ): Promise<void> {
    webviewPanel.webview.options = { enableScripts: false };
    webviewPanel.webview.html = placeholderHtml();

    const targetColumn = webviewPanel.viewColumn ?? vscode.ViewColumn.Active;

    try {
      const virtual = await this.fs.prepare(document.uri.fsPath);
      if (!virtual) {
        // Cancelled or wrong password: just close the placeholder tab.
        webviewPanel.dispose();
        return;
      }

      const doc = await vscode.workspace.openTextDocument(virtual);
      await vscode.window.showTextDocument(doc, {
        viewColumn: targetColumn,
        preview: false,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      void vscode.window.showErrorMessage(`EncNote: ${message}`);
    } finally {
      webviewPanel.dispose();
    }
  }
}

function placeholderHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"></head>
<body style="font-family: var(--vscode-font-family); padding: 2rem; color: var(--vscode-foreground);">
  <p>🔒 Unlocking encrypted file…</p>
</body>
</html>`;
}
