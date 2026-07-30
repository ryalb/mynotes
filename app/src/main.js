import { invoke } from "@tauri-apps/api/core";
import { open, ask, message } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import * as monaco from "monaco-editor";
import EditorWorker from "monaco-editor/esm/vs/editor/editor.worker?worker";
import { getIconForFilePath, getIconForDirectoryPath } from "vscode-material-icons";
import MarkdownIt from "markdown-it";

// html:false escapes raw HTML in notes (keeps preview XSS-safe); linkify+breaks
// make it friendlier for note-taking.
const md = new MarkdownIt({ html: false, linkify: true, breaks: true });

// Notes are plaintext/markdown, so only the base editor worker is needed.
self.MonacoEnvironment = { getWorker: () => new EditorWorker() };

// ---- Themes ----
const ICONS_URL = "material-icons"; // copied into public/ by scripts/copy-icons.mjs
const THEMES = {
  dark: { monaco: "vs-dark" },
  light: { monaco: "vs" },
  nord: { monaco: "app-nord" },
  gruvbox: { monaco: "app-gruvbox" },
  solarized: { monaco: "app-solarized" },
};
let currentTheme = localStorage.getItem("theme") || "dark";

// Custom Monaco themes so the editor background matches the app shell.
monaco.editor.defineTheme("app-nord", {
  base: "vs-dark",
  inherit: true,
  rules: [],
  colors: { "editor.background": "#2e3440", "editor.foreground": "#d8dee9" },
});
monaco.editor.defineTheme("app-gruvbox", {
  base: "vs-dark",
  inherit: true,
  rules: [],
  colors: { "editor.background": "#282828", "editor.foreground": "#ebdbb2" },
});
monaco.editor.defineTheme("app-solarized", {
  base: "vs-dark",
  inherit: true,
  rules: [],
  colors: { "editor.background": "#002b36", "editor.foreground": "#93a1a1" },
});

function applyTheme(name) {
  currentTheme = THEMES[name] ? name : "dark";
  document.documentElement.dataset.theme = currentTheme;
  monaco.editor.setTheme(THEMES[currentTheme].monaco);
  localStorage.setItem("theme", currentTheme);
  const sel = document.getElementById("theme-select");
  if (sel) sel.value = currentTheme;
}

// ---- State ----
let selectedFolder = null;
let initialized = false;
let editor = null;
let currentPath = null;
let currentDir = null; // folder that "New note"/"New folder" create into
let dirty = false;
let fontSize = parseInt(localStorage.getItem("editorFontSize"), 10) || 14;
let previewOn = localStorage.getItem("previewOn") === "1";
// Most-recently-used note history for Ctrl+Tab switching (index 0 = current).
let mru = [];
let cycling = false;
let cyclePos = 0;
let cycleList = [];

// ---- Elements ----
const el = (id) => document.getElementById(id);
const lockView = el("lock");
const appView = el("app");
const chooseBtn = el("choose-folder");
const folderPathEl = el("folder-path");
const unlockForm = el("unlock-form");
const pwInput = el("pw");
const pw2Row = el("pw-confirm-row");
const pw2Input = el("pw2");
const pwLabel = el("pw-label");
const unlockBtn = el("unlock-btn");
const lockError = el("lock-error");
const treeEl = el("tree");
const vaultNameEl = el("vault-name");
const saveStatusEl = el("save-status");
const emptyState = el("empty-state");
const previewEl = el("preview");
const footerFileEl = el("footer-file");

// ---- Language detection ----
const LANG_BY_EXT = {
  md: "markdown",
  markdown: "markdown",
  json: "json",
  js: "javascript",
  ts: "typescript",
  py: "python",
  sh: "shell",
  yml: "yaml",
  yaml: "yaml",
  html: "html",
  css: "css",
  txt: "plaintext",
};
function languageForName(name) {
  const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  return LANG_BY_EXT[ext] || "markdown";
}

// Mirror the unsaved-changes flag to the backend so the native close/quit
// handlers (red button, ⌘Q) can block exit.
function setDirty(value) {
  dirty = value;
  invoke("set_dirty", { value }).catch(() => {});
}

function showError(msg) {
  lockError.textContent = msg;
  lockError.hidden = false;
}
function clearError() {
  lockError.hidden = true;
  lockError.textContent = "";
}

// WKWebView doesn't implement window.prompt(), so use a small <dialog> modal.
function textPrompt(title, placeholder = "", initial = "", isPassword = false) {
  return new Promise((resolve) => {
    const dlg = document.createElement("dialog");
    dlg.className = "modal";
    const card = document.createElement("div");
    card.className = "modal-card";
    const label = document.createElement("label");
    label.textContent = title;
    const input = document.createElement("input");
    input.type = isPassword ? "password" : "text";
    input.placeholder = placeholder;
    input.value = initial;
    input.spellcheck = false;
    const actions = document.createElement("div");
    actions.className = "modal-actions";
    const cancel = document.createElement("button");
    cancel.className = "btn";
    cancel.textContent = "Cancel";
    const ok = document.createElement("button");
    ok.className = "btn primary";
    ok.textContent = "OK";
    actions.append(cancel, ok);
    card.append(label, input, actions);
    dlg.append(card);
    document.body.append(dlg);

    const done = (value) => {
      dlg.close();
      dlg.remove();
      resolve(value);
    };
    ok.addEventListener("click", () => done(input.value.trim() || null));
    cancel.addEventListener("click", () => done(null));
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        done(input.value.trim() || null);
      } else if (e.key === "Escape") {
        e.preventDefault();
        done(null);
      }
    });
    dlg.addEventListener("cancel", (e) => {
      e.preventDefault();
      done(null);
    });
    dlg.showModal();
    input.focus();
    input.select();
  });
}

// A modal with arbitrary buttons; resolves to the chosen button's value.
function choiceDialog(text, buttons) {
  return new Promise((resolve) => {
    const dlg = document.createElement("dialog");
    dlg.className = "modal";
    const card = document.createElement("div");
    card.className = "modal-card";
    const label = document.createElement("label");
    label.textContent = text;
    const actions = document.createElement("div");
    actions.className = "modal-actions";
    const done = (value) => {
      dlg.close();
      dlg.remove();
      resolve(value);
    };
    let primaryBtn = null;
    for (const b of buttons) {
      const btn = document.createElement("button");
      btn.className = "btn" + (b.primary ? " primary" : "") + (b.danger ? " danger" : "");
      btn.textContent = b.label;
      btn.addEventListener("click", () => done(b.value));
      if (b.primary) primaryBtn = btn;
      actions.appendChild(btn);
    }
    card.append(label, actions);
    dlg.append(card);
    document.body.append(dlg);
    dlg.addEventListener("cancel", (e) => {
      e.preventDefault();
      done("cancel");
    });
    dlg.showModal();
    // Focus the primary button so it's the default (Enter activates it).
    (primaryBtn || actions.querySelector("button"))?.focus();
  });
}

// Prompt shown when an action would drop unsaved edits.
// Returns "save" | "discard" | "cancel" (Esc = cancel).
function askPersist() {
  return choiceDialog("Persist unsaved changes?", [
    { label: "Yes", value: "save", primary: true },
    { label: "No", value: "discard", danger: true },
  ]);
}

// ---- Context menu ----
let openMenu = null;
function closeContextMenu() {
  if (openMenu) {
    openMenu.remove();
    openMenu = null;
  }
}
function showContextMenu(x, y, items) {
  closeContextMenu();
  const menu = document.createElement("div");
  menu.className = "context-menu";
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "context-item";
    if (item.danger) row.classList.add("danger");
    row.textContent = item.label;
    row.addEventListener("click", () => {
      closeContextMenu();
      item.onClick();
    });
    menu.appendChild(row);
  }
  menu.style.left = x + "px";
  menu.style.top = y + "px";
  document.body.appendChild(menu);
  openMenu = menu;
}
window.addEventListener("click", closeContextMenu);
window.addEventListener("blur", closeContextMenu);
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeContextMenu();
});

async function renameEntry(path, currentName, isDir) {
  const newName = await textPrompt(
    `Rename ${isDir ? "folder" : "note"}:`,
    currentName,
    currentName,
  );
  if (!newName || newName === currentName) return;
  try {
    const newPath = await invoke("rename_entry", { path, newName });
    if (currentPath === path) currentPath = newPath;
    if (currentDir === path) currentDir = newPath;
    await refreshTree();
  } catch (err) {
    await message(String(err), { title: "Rename failed", kind: "error" });
  }
}

async function deleteEntry(path, name, isDir) {
  const ok = await ask(
    `Delete ${isDir ? "folder" : "note"} "${name}"?` + (isDir ? " Everything inside it is removed." : ""),
    { title: "Confirm delete", kind: "warning" },
  );
  if (!ok) return;
  try {
    await invoke("delete_entry", { path });
    if (currentPath === path) {
      currentPath = null;
      editor.setValue("");
      emptyState.hidden = false;
    }
    if (currentDir === path) currentDir = selectedFolder;
    await refreshTree();
  } catch (err) {
    await message(String(err), { title: "Delete failed", kind: "error" });
  }
}

function attachRowMenu(row, node, isDir) {
  row.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if (isDir) setCurrentDir(node.path);
    showContextMenu(e.clientX, e.clientY, [
      { label: "Rename", onClick: () => renameEntry(node.path, node.name, isDir) },
      { label: "Delete", danger: true, onClick: () => deleteEntry(node.path, node.name, isDir) },
    ]);
  });
}

// ---- Lock screen flow ----
async function selectFolder(folder) {
  clearError();
  selectedFolder = folder;
  folderPathEl.textContent = folder;
  folderPathEl.hidden = false;

  initialized = await invoke("is_initialized", { folder });
  unlockForm.hidden = false;
  if (initialized) {
    pwLabel.textContent = "Password";
    pw2Row.hidden = true;
    unlockBtn.textContent = "Unlock";
  } else {
    pwLabel.textContent = "Create a password for this vault";
    pw2Row.hidden = false;
    unlockBtn.textContent = "Create vault";
  }
  pwInput.value = "";
  pw2Input.value = "";
  pwInput.focus();
}

// Re-open the most recently unlocked vault. Only the folder path is remembered
// (in the webview's localStorage) — the password is never stored.
async function restoreLastFolder() {
  const last = localStorage.getItem("lastVaultFolder");
  if (!last) return;
  try {
    if (await invoke("is_initialized", { folder: last })) {
      await selectFolder(last);
    } else {
      localStorage.removeItem("lastVaultFolder"); // moved or no longer a vault
    }
  } catch {
    // ignore — fall back to the plain "Choose folder" screen
  }
}

chooseBtn.addEventListener("click", async () => {
  clearError();
  const folder = await open({ directory: true, multiple: false, title: "Choose notes folder" });
  if (!folder) return;
  await selectFolder(folder);
});

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearError();
  const password = pwInput.value;
  if (!password) return showError("Enter a password.");

  try {
    if (initialized) {
      await invoke("unlock", { folder: selectedFolder, password });
    } else {
      if (password !== pw2Input.value) return showError("Passwords do not match.");
      await invoke("init_vault", { folder: selectedFolder, password });
    }
    await enterApp();
  } catch (err) {
    showError(String(err));
  }
});

// ---- Editor app ----
async function enterApp() {
  localStorage.setItem("lastVaultFolder", selectedFolder);
  currentDir = selectedFolder;
  lockView.hidden = true;
  appView.hidden = false;
  vaultNameEl.textContent = "🔓 " + selectedFolder.split("/").pop();

  if (!editor) {
    editor = monaco.editor.create(el("editor"), {
      value: "",
      language: "markdown",
      theme: THEMES[currentTheme].monaco,
      automaticLayout: true,
      minimap: { enabled: false },
      wordWrap: "on",
      fontSize: fontSize,
    });
    editor.onDidChangeModelContent(() => {
      if (currentPath && !dirty) {
        setDirty(true);
        saveStatusEl.textContent = "● unsaved";
      }
      schedulePreview();
      resetIdleTimer();
    });
    editor.onKeyDown(() => resetIdleTimer());
    editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, saveCurrent);
    editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Equal, () => setFontSize(fontSize + 1));
    editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Minus, () => setFontSize(fontSize - 1));
    editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Digit0, () => setFontSize(14));
  }
  applyPreview();
  await refreshTree();
  resetIdleTimer();
}

async function refreshTree() {
  const root = await invoke("list_tree");
  treeEl.innerHTML = "";

  // Vault root as the top row, so it can be a creation target too.
  const rootRow = makeRow({ name: root.name + "  (vault root)" }, 0, true, getIconForDirectoryPath(root.name));
  rootRow.dataset.dir = root.path;
  rootRow.querySelector(".twist").textContent = "−";
  rootRow.addEventListener("click", () => setCurrentDir(root.path));
  makeDropTarget(rootRow, root.path);
  treeEl.appendChild(rootRow);
  const kids = document.createElement("div");
  kids.className = "tree-children";
  treeEl.appendChild(kids);
  renderChildren(root, kids, 1);

  // Restore highlights after the rebuild.
  if (currentDir) highlightDir(currentDir);
  if (currentPath) {
    const row = treeEl.querySelector(`.row[data-path="${CSS.escape(currentPath)}"]`);
    if (row) row.classList.add("active");
  }
}

function highlightDir(dir) {
  document.querySelectorAll(".tree .row.dir-active").forEach((r) => r.classList.remove("dir-active"));
  const row = treeEl.querySelector(`.row[data-dir="${CSS.escape(dir)}"]`);
  if (row) row.classList.add("dir-active");
}

function setCurrentDir(dir) {
  currentDir = dir;
  highlightDir(dir);
}

function renderChildren(node, container, depth) {
  for (const child of node.children) {
    if (child.is_dir) {
      const row = makeRow(child, depth, true, getIconForDirectoryPath(child.name));
      row.dataset.dir = child.path;
      const kids = document.createElement("div");
      kids.className = "tree-children";
      let open = true;
      const twist = row.querySelector(".twist");
      twist.textContent = "−";
      row.addEventListener("click", () => {
        open = !open;
        kids.hidden = !open;
        twist.textContent = open ? "−" : "+";
        setCurrentDir(child.path);
      });
      attachRowMenu(row, child, true);
      makeDraggable(row, child.path);
      makeDropTarget(row, child.path);
      container.appendChild(row);
      container.appendChild(kids);
      renderChildren(child, kids, depth + 1);
    } else {
      const row = makeRow(child, depth, false, getIconForFilePath(child.name));
      row.dataset.path = child.path;
      row.addEventListener("click", () => openNote(child.path, row));
      attachRowMenu(row, child, false);
      makeDraggable(row, child.path);
      container.appendChild(row);
    }
  }
}

function makeRow(node, depth, isDir, iconName) {
  const row = document.createElement("div");
  row.className = "row";
  const twist = document.createElement("span");
  twist.className = "twist";
  const icon = document.createElement("img");
  icon.className = "icon";
  icon.src = `${ICONS_URL}/${iconName}.svg`;
  icon.alt = "";
  const label = document.createElement("span");
  label.textContent = node.name;
  row.append(twist, icon, label);
  return row;
}

// ---- Drag & drop move ----
let draggedPath = null;
function makeDraggable(row, path) {
  row.draggable = true;
  row.addEventListener("dragstart", (e) => {
    draggedPath = path;
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", path);
    e.stopPropagation();
  });
  row.addEventListener("dragend", () => {
    draggedPath = null;
    document.querySelectorAll(".tree .row.drop-target").forEach((r) => r.classList.remove("drop-target"));
  });
}
function makeDropTarget(row, destDir) {
  row.addEventListener("dragover", (e) => {
    if (!draggedPath) return;
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer.dropEffect = "move";
    row.classList.add("drop-target");
  });
  row.addEventListener("dragleave", (e) => {
    e.stopPropagation();
    row.classList.remove("drop-target");
  });
  row.addEventListener("drop", async (e) => {
    e.preventDefault();
    e.stopPropagation();
    row.classList.remove("drop-target");
    await moveEntry(draggedPath || e.dataTransfer.getData("text/plain"), destDir);
  });
}
async function moveEntry(src, destDir) {
  if (!src) return;
  try {
    const newPath = await invoke("move_entry", { src, destDir });
    if (currentPath === src) currentPath = newPath;
    else if (currentPath && currentPath.startsWith(src + "/")) {
      currentPath = newPath + currentPath.slice(src.length);
    }
    await refreshTree();
  } catch (err) {
    await message(String(err), { title: "Move failed", kind: "error" });
  }
}

function recordMru(path) {
  mru = [path, ...mru.filter((p) => p !== path)];
}

async function openNote(path, row, record = true) {
  if (dirty) {
    const choice = await askPersist();
    if (choice === "save") {
      await saveCurrent();
      if (dirty) return; // save failed — stay on the current note
    } else if (choice !== "discard") {
      return; // Esc / dismissed — stay put
    }
  }
  try {
    const note = await invoke("read_note", { path });
    emptyState.hidden = true;
    monaco.editor.setModelLanguage(editor.getModel(), languageForName(note.name));
    editor.setValue(note.content);
    currentPath = path;
    setCurrentDir(path.slice(0, path.lastIndexOf("/"))); // new notes land beside this one
    setDirty(false);
    saveStatusEl.textContent = "saved";
    const rel = path.startsWith(selectedFolder + "/") ? path.slice(selectedFolder.length + 1) : note.name;
    footerFileEl.textContent = rel.replace(/\.enc$/, "");
    if (previewOn) renderPreview();
    const targetRow = row || treeEl.querySelector(`.row[data-path="${CSS.escape(path)}"]`);
    document.querySelectorAll(".tree .row.active").forEach((r) => r.classList.remove("active"));
    if (targetRow) targetRow.classList.add("active");
    if (record) {
      recordMru(path);
      cycling = false; // a deliberate open ends any Ctrl+Tab cycle
    }
  } catch (err) {
    saveStatusEl.textContent = "error: " + err;
    mru = mru.filter((p) => p !== path); // drop stale/deleted entries
  }
}

async function saveCurrent() {
  if (!currentPath) return;
  try {
    await invoke("save_note", { path: currentPath, content: editor.getValue() });
    setDirty(false);
    saveStatusEl.textContent = "saved";
  } catch (err) {
    saveStatusEl.textContent = "save failed: " + err;
  }
}

function setFontSize(px) {
  fontSize = Math.max(8, Math.min(32, px));
  if (editor) editor.updateOptions({ fontSize });
  localStorage.setItem("editorFontSize", String(fontSize));
}

let previewTimer = null;
function renderPreview() {
  if (editor) previewEl.innerHTML = md.render(editor.getValue());
}
function schedulePreview() {
  if (!previewOn) return;
  clearTimeout(previewTimer);
  previewTimer = setTimeout(renderPreview, 120);
}
function applyPreview() {
  previewEl.hidden = !previewOn;
  el("preview-toggle").classList.toggle("active", previewOn);
  if (previewOn) renderPreview();
  if (editor) editor.layout();
}

// ---- Lock / auto-lock ----
let idleTimer = null;
let autoLockMs = parseInt(localStorage.getItem("autoLockMs"), 10);
if (Number.isNaN(autoLockMs)) autoLockMs = 300000; // default 5 min

function stopIdleTimer() {
  clearTimeout(idleTimer);
  idleTimer = null;
}
function resetIdleTimer() {
  clearTimeout(idleTimer);
  if (autoLockMs > 0 && !appView.hidden) {
    idleTimer = setTimeout(autoLock, autoLockMs);
  }
}
async function doLock() {
  stopIdleTimer();
  await invoke("lock");
  currentPath = null;
  currentDir = null;
  mru = [];
  cycling = false;
  setDirty(false);
  if (editor) editor.setValue("");
  footerFileEl.textContent = "";
  previewEl.innerHTML = "";
  emptyState.hidden = false;
  appView.hidden = true;
  lockView.hidden = false;
  unlockForm.hidden = true;
  folderPathEl.hidden = true;
  clearError();
  await restoreLastFolder();
}
async function autoLock() {
  if (appView.hidden) return; // already locked
  if (dirty && currentPath) {
    try {
      await saveCurrent(); // don't lose unsaved edits on idle
    } catch (e) {
      /* lock anyway */
    }
  }
  await doLock();
}

function dirLabel(dir) {
  const base = dir.split("/").pop();
  return dir === selectedFolder ? `${base} (vault root)` : base;
}

el("new-note").addEventListener("click", async () => {
  const target = currentDir || selectedFolder;
  const name = await textPrompt(`New note in "${dirLabel(target)}":`, "ideas.md");
  if (!name) return;
  try {
    const path = await invoke("create_note", { dir: target, displayName: name });
    await refreshTree();
    const row = treeEl.querySelector(`.row[data-path="${CSS.escape(path)}"]`);
    await openNote(path, row);
  } catch (err) {
    await message(String(err), { title: "Couldn't create note", kind: "error" });
  }
});

el("new-folder").addEventListener("click", async () => {
  const target = currentDir || selectedFolder;
  const name = await textPrompt(`New folder in "${dirLabel(target)}":`, "");
  if (!name) return;
  try {
    await invoke("create_folder", { dir: target, name });
    await refreshTree();
  } catch (err) {
    await message(String(err), { title: "Couldn't create folder", kind: "error" });
  }
});

el("refresh-tree").addEventListener("click", refreshTree);
el("zoom-in").addEventListener("click", () => setFontSize(fontSize + 1));
el("zoom-out").addEventListener("click", () => setFontSize(fontSize - 1));
el("preview-toggle").addEventListener("click", () => {
  previewOn = !previewOn;
  localStorage.setItem("previewOn", previewOn ? "1" : "0");
  applyPreview();
});
el("change-password").addEventListener("click", async () => {
  const p1 = await textPrompt("New vault password:", "", "", true);
  if (!p1) return;
  const p2 = await textPrompt("Confirm new password:", "", "", true);
  if (p2 === null) return;
  if (p1 !== p2) {
    await message("Passwords do not match.", { title: "Change password", kind: "error" });
    return;
  }
  try {
    await invoke("change_password", { newPassword: p1 });
    await message("Password changed — all notes were re-encrypted with the new key.", {
      title: "Change password",
    });
  } catch (err) {
    await message(String(err), { title: "Change password failed", kind: "error" });
  }
});

// Auto-lock: reset the idle countdown on any activity; wire the selector.
["mousemove", "mousedown", "keydown", "wheel", "touchstart"].forEach((ev) =>
  window.addEventListener(ev, resetIdleTimer, { passive: true }),
);
const autolockSelect = el("autolock-select");
autolockSelect.value = String(autoLockMs);
autolockSelect.addEventListener("change", () => {
  autoLockMs = parseInt(autolockSelect.value, 10) || 0;
  localStorage.setItem("autoLockMs", String(autoLockMs));
  resetIdleTimer();
});
// Don't let links in the preview navigate the app window away.
previewEl.addEventListener("click", (e) => {
  if (e.target.closest("a")) e.preventDefault();
});

el("lock-vault").addEventListener("click", async () => {
  if (dirty) {
    const choice = await askPersist();
    if (choice === "save") {
      await saveCurrent();
      if (dirty) return; // save failed — don't lock
    } else if (choice !== "discard") {
      return; // Esc / dismissed — stay unlocked
    }
  }
  await doLock();
});

// Block the browser's native Cmd/Ctrl+S (Monaco's command handles saving).
window.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
    e.preventDefault();
    saveCurrent();
  }
});

// ---- Ctrl+Tab: switch through recently opened notes (MRU) ----
function cycleMru(dir) {
  if (mru.length < 2) return;
  if (!cycling) {
    cycling = true;
    cyclePos = 0;
    cycleList = [...mru]; // freeze order for this hold-Ctrl session
  }
  cyclePos = (cyclePos + dir + cycleList.length) % cycleList.length;
  openNote(cycleList[cyclePos], null, false); // peek: don't reorder MRU
}
window.addEventListener(
  "keydown",
  (e) => {
    if (e.ctrlKey && e.key === "Tab") {
      e.preventDefault();
      e.stopPropagation();
      if (!appView.hidden) cycleMru(e.shiftKey ? -1 : 1);
    }
  },
  true, // capture phase, so it fires even when the editor is focused
);
window.addEventListener("keyup", (e) => {
  if (e.key === "Control" && cycling) {
    cycling = false;
    if (currentPath) recordMru(currentPath); // commit the note you landed on
  }
});

// On launch, pre-fill the last vault so the user only needs their password.
restoreLastFolder();

// Theme: apply the saved choice and wire the manual selector.
el("theme-select").addEventListener("change", (e) => applyTheme(e.target.value));
applyTheme(currentTheme);

// Native close/quit guard: Rust prevents the close (red button or ⌘Q) and emits
// this event whenever the backend dirty flag is set.
listen("guard-close", async () => {
  if (!dirty) {
    await invoke("quit");
    return;
  }
  const choice = await choiceDialog("You have unsaved changes in this note.", [
    { label: "Save & quit", value: "save", primary: true },
    { label: "Discard & quit", value: "discard", danger: true },
    { label: "Cancel", value: "cancel" },
  ]);
  if (choice === "cancel") return;
  if (choice === "save") {
    await saveCurrent();
    if (dirty) {
      await message("Save failed — the app was not closed.", { title: "Quit", kind: "error" });
      return;
    }
  } else {
    setDirty(false);
  }
  await invoke("set_dirty", { value: false });
  await invoke("quit");
});
