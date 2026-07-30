import * as vscode from "vscode";

const MIN_PASSWORD_LENGTH = 4;

/** Prompt for an existing password (single field). */
export async function promptExistingPassword(fileLabel: string): Promise<string | undefined> {
  return vscode.window.showInputBox({
    title: `Unlock ${fileLabel}`,
    prompt: "Enter the password to decrypt this file",
    password: true,
    ignoreFocusOut: true,
  });
}

/**
 * Prompt for a new password twice and require the two entries to match.
 * Returns undefined if the user cancels either step.
 */
export async function promptNewPassword(fileLabel: string): Promise<string | undefined> {
  const password = await vscode.window.showInputBox({
    title: `Set a password for ${fileLabel}`,
    prompt: "Choose a password",
    password: true,
    ignoreFocusOut: true,
    validateInput: (value) =>
      value.length < MIN_PASSWORD_LENGTH
        ? `Password must be at least ${MIN_PASSWORD_LENGTH} characters`
        : undefined,
  });
  if (password === undefined) {
    return undefined;
  }

  const confirm = await vscode.window.showInputBox({
    title: `Confirm password for ${fileLabel}`,
    prompt: "Re-enter the password",
    password: true,
    ignoreFocusOut: true,
    validateInput: (value) =>
      value === password ? undefined : "Passwords do not match",
  });
  if (confirm === undefined) {
    return undefined;
  }

  return password;
}
