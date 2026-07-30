import * as vscode from "vscode";
import * as path from "path";
import * as crypto from "./crypto";
import { VaultEditorProvider } from "./vaultEditor";
import { promptExistingPassword, promptNewPassword } from "./passwordPrompt";

const ENC_EXT = ".enc";

function scryptCost(): number {
  return vscode.workspace
    .getConfiguration("encnote")
    .get<number>("scryptCost", crypto.DEFAULT_SCRYPT_COST);
}

async function exists(uri: vscode.Uri): Promise<boolean> {
  try {
    await vscode.workspace.fs.stat(uri);
    return true;
  } catch {
    return false;
  }
}

function resolveSource(uri?: vscode.Uri): vscode.Uri | undefined {
  if (uri) {
    return uri;
  }
  const active = vscode.window.activeTextEditor?.document.uri;
  return active?.scheme === "file" ? active : undefined;
}

async function confirmOverwrite(uri: vscode.Uri): Promise<boolean> {
  if (!(await exists(uri))) {
    return true;
  }
  const choice = await vscode.window.showWarningMessage(
    `${path.basename(uri.fsPath)} already exists. Overwrite it?`,
    { modal: true },
    "Overwrite",
  );
  return choice === "Overwrite";
}

/** Encrypt a plaintext file into a sibling `<name>.enc` container. */
export async function encryptFile(uri?: vscode.Uri): Promise<void> {
  const source = resolveSource(uri);
  if (!source) {
    void vscode.window.showErrorMessage("EncNote: no file selected to encrypt.");
    return;
  }
  if (source.fsPath.endsWith(ENC_EXT)) {
    void vscode.window.showInformationMessage("EncNote: this file is already encrypted.");
    return;
  }

  const name = path.basename(source.fsPath);
  const password = await promptNewPassword(name);
  if (password === undefined) {
    return;
  }

  const content = Buffer.from(await vscode.workspace.fs.readFile(source));
  const container = crypto.encrypt(password, name, content, scryptCost());

  const target = vscode.Uri.file(source.fsPath + ENC_EXT);
  if (!(await confirmOverwrite(target))) {
    return;
  }
  await vscode.workspace.fs.writeFile(target, container);

  const deleteChoice = await vscode.window.showWarningMessage(
    `Encrypted to ${path.basename(target.fsPath)}. Delete the original plaintext file?`,
    { modal: true },
    "Delete Original",
    "Keep Original",
  );
  if (deleteChoice === "Delete Original") {
    await vscode.workspace.fs.delete(source, { useTrash: true });
  }

  const open = await vscode.window.showInformationMessage(
    `EncNote: encrypted ${name}.`,
    "Open Encrypted",
  );
  if (open === "Open Encrypted") {
    await openEncrypted(target);
  }
}

/** Open a `.enc` file for editing in its native editor. */
export async function openEncrypted(uri?: vscode.Uri): Promise<void> {
  const target = uri ?? vscode.window.activeTextEditor?.document.uri;
  if (!target) {
    void vscode.window.showErrorMessage("EncNote: no encrypted file selected.");
    return;
  }
  await vscode.commands.executeCommand(
    "vscode.openWith",
    target,
    VaultEditorProvider.viewType,
  );
}

/** Decrypt a `.enc` container back to a plaintext file on disk. */
export async function decryptFile(uri?: vscode.Uri): Promise<void> {
  const target = uri ?? vscode.window.activeTextEditor?.document.uri;
  if (!target || !target.fsPath.endsWith(ENC_EXT)) {
    void vscode.window.showErrorMessage("EncNote: select a .enc file to decrypt.");
    return;
  }

  const data = Buffer.from(await vscode.workspace.fs.readFile(target));
  if (!crypto.isEncNoteContainer(data)) {
    void vscode.window.showErrorMessage("EncNote: not a valid encrypted file.");
    return;
  }

  const decrypted = await decryptWithRetry(data, path.basename(target.fsPath));
  if (!decrypted) {
    return;
  }

  const dir = path.dirname(target.fsPath);
  const outUri = vscode.Uri.file(path.join(dir, decrypted.name));
  if (!(await confirmOverwrite(outUri))) {
    return;
  }
  await vscode.workspace.fs.writeFile(outUri, decrypted.content);

  const open = await vscode.window.showInformationMessage(
    `EncNote: decrypted to ${decrypted.name}.`,
    "Open File",
  );
  if (open === "Open File") {
    const doc = await vscode.workspace.openTextDocument(outUri);
    await vscode.window.showTextDocument(doc);
  }
}

/** Re-encrypt a `.enc` container under a new password. */
export async function changePassword(uri?: vscode.Uri): Promise<void> {
  const target = uri ?? vscode.window.activeTextEditor?.document.uri;
  if (!target || !target.fsPath.endsWith(ENC_EXT)) {
    void vscode.window.showErrorMessage("EncNote: select a .enc file.");
    return;
  }

  const data = Buffer.from(await vscode.workspace.fs.readFile(target));
  const decrypted = await decryptWithRetry(data, path.basename(target.fsPath));
  if (!decrypted) {
    return;
  }

  const newPassword = await promptNewPassword(`new password for ${decrypted.name}`);
  if (newPassword === undefined) {
    return;
  }

  const container = crypto.encrypt(
    newPassword,
    decrypted.name,
    decrypted.content,
    scryptCost(),
  );
  await vscode.workspace.fs.writeFile(target, container);
  void vscode.window.showInformationMessage("EncNote: password changed.");
}

/** Create a new empty encrypted note. */
export async function newNote(): Promise<void> {
  const rawName = await vscode.window.showInputBox({
    title: "New Encrypted Note",
    prompt: "File name (keep the extension so the right editor is used, e.g. secret.md)",
    value: "secret.md",
    ignoreFocusOut: true,
    validateInput: (v) => (v.trim().length === 0 ? "Name required" : undefined),
  });
  if (rawName === undefined) {
    return;
  }
  const innerName = rawName.replace(new RegExp(`${ENC_EXT}$`), "").trim();

  const defaultDir =
    vscode.workspace.workspaceFolders?.[0]?.uri ??
    vscode.Uri.file(process.cwd());
  const target = await vscode.window.showSaveDialog({
    title: "Save Encrypted Note",
    defaultUri: vscode.Uri.joinPath(defaultDir, innerName + ENC_EXT),
    filters: { "Encrypted file": ["enc"] },
  });
  if (!target) {
    return;
  }

  const password = await promptNewPassword(innerName);
  if (password === undefined) {
    return;
  }

  const container = crypto.encrypt(password, innerName, Buffer.alloc(0), scryptCost());
  await vscode.workspace.fs.writeFile(target, container);
  await openEncrypted(target);
}

async function decryptWithRetry(
  data: Buffer,
  label: string,
): Promise<{ name: string; content: Buffer } | undefined> {
  for (;;) {
    const password = await promptExistingPassword(label);
    if (password === undefined) {
      return undefined;
    }
    try {
      const dec = crypto.decrypt(data, password);
      return { name: dec.name, content: dec.content };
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
