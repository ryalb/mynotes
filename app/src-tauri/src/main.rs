#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use zeroize::{Zeroize, Zeroizing};

/// Sentinel file that marks a folder as a vault. It is itself an ENCNT1
/// container encrypting a known marker, so unlocking = decrypting it.
const SENTINEL: &str = ".encvault";
const VAULT_MARKER: &[u8] = b"SECURENOTE_VAULT_V1";

/// The unlocked session. Holds the derived key (fast path for reads/saves) and
/// the password (to open foreign-salt files and re-key). Cleared on lock/quit.
struct Session {
    key: [u8; crypto::KEY_LEN],
    salt: Vec<u8>,
    n: u32,
    r: u32,
    p: u32,
    password: Zeroizing<String>,
    folder: PathBuf,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
        // `password` is zeroized by `Zeroizing`.
    }
}

#[derive(Default)]
struct AppState(Mutex<Option<Session>>);

/// Mirrors the frontend's "unsaved changes" flag so the native close/quit
/// handlers (red button, ⌘Q) can block exit even before JS runs.
struct DirtyFlag(AtomicBool);

#[derive(Serialize)]
struct Node {
    name: String,
    path: String,
    is_dir: bool,
    children: Vec<Node>,
}

#[derive(Serialize)]
struct NoteContent {
    name: String,
    content: String,
    path: String,
}

/// Reject any path that resolves outside the unlocked vault folder.
fn ensure_in_vault(vault: &Path, target: &Path) -> Result<(), String> {
    let vault_c = std::fs::canonicalize(vault).map_err(|e| e.to_string())?;
    let resolved = if target.exists() {
        std::fs::canonicalize(target).map_err(|e| e.to_string())?
    } else {
        let parent = target.parent().ok_or("path has no parent")?;
        let name = target.file_name().ok_or("path has no file name")?;
        std::fs::canonicalize(parent).map_err(|e| e.to_string())?.join(name)
    };
    if resolved.starts_with(&vault_c) {
        Ok(())
    } else {
        Err("Path escapes the vault folder".into())
    }
}

fn build_node(path: &Path) -> std::io::Result<Node> {
    let is_dir = path.is_dir();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut children = Vec::new();
    if is_dir {
        for entry in std::fs::read_dir(path)?.filter_map(|e| e.ok()) {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.starts_with('.') {
                continue; // hide the sentinel and other dotfiles
            }
            if p.is_dir() {
                children.push(build_node(&p)?);
            } else if let Some(stem) = fname.strip_suffix(".enc") {
                children.push(Node {
                    name: stem.to_string(),
                    path: p.to_string_lossy().to_string(),
                    is_dir: false,
                    children: Vec::new(),
                });
            }
        }
        // Folders first, then alphabetical.
        children.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    }
    Ok(Node {
        name,
        path: path.to_string_lossy().to_string(),
        is_dir,
        children,
    })
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap().to_string_lossy()
    ));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

fn collect_enc_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)?.filter_map(|e| e.ok()) {
        let p = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue; // skips the .encvault sentinel and dotfiles
        }
        if p.is_dir() {
            collect_enc_files(&p, out)?;
        } else if name.ends_with(".enc") {
            out.push(p);
        }
    }
    Ok(())
}

#[tauri::command]
fn is_initialized(folder: String) -> bool {
    Path::new(&folder).join(SENTINEL).is_file()
}

#[tauri::command]
fn init_vault(folder: String, password: String, state: State<AppState>) -> Result<(), String> {
    let dir = PathBuf::from(&folder);
    if !dir.is_dir() {
        return Err("Folder does not exist".into());
    }
    if password.is_empty() {
        return Err("Password cannot be empty".into());
    }
    let sentinel = dir.join(SENTINEL);
    if sentinel.exists() {
        return Err("This folder is already a vault".into());
    }
    let salt = crypto::new_salt();
    let key = crypto::derive_key(&password, &salt, crypto::DEFAULT_COST, crypto::SCRYPT_R, crypto::SCRYPT_P)
        .map_err(|e| e.to_string())?;
    let container = crypto::encrypt_with_key(
        &key, &salt, crypto::DEFAULT_COST, crypto::SCRYPT_R, crypto::SCRYPT_P, SENTINEL, VAULT_MARKER,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&sentinel, container).map_err(|e| e.to_string())?;

    *state.0.lock().unwrap() = Some(Session {
        key,
        salt: salt.to_vec(),
        n: crypto::DEFAULT_COST,
        r: crypto::SCRYPT_R,
        p: crypto::SCRYPT_P,
        password: Zeroizing::new(password),
        folder: dir,
    });
    Ok(())
}

#[tauri::command]
fn unlock(folder: String, password: String, state: State<AppState>) -> Result<(), String> {
    let dir = PathBuf::from(&folder);
    let sentinel = dir.join(SENTINEL);
    let data = std::fs::read(&sentinel)
        .map_err(|_| "This folder is not a vault yet. Create one to continue.".to_string())?;
    let decrypted = crypto::decrypt_with_password(&data, &password).map_err(|e| e.to_string())?;
    if decrypted.content != VAULT_MARKER {
        return Err("Vault marker mismatch — file may be corrupt".into());
    }
    *state.0.lock().unwrap() = Some(Session {
        key: decrypted.key,
        salt: decrypted.salt,
        n: decrypted.n,
        r: decrypted.r,
        p: decrypted.p,
        password: Zeroizing::new(password),
        folder: dir,
    });
    Ok(())
}

#[tauri::command]
fn lock(state: State<AppState>) {
    *state.0.lock().unwrap() = None;
}

#[tauri::command]
fn is_unlocked(state: State<AppState>) -> bool {
    state.0.lock().unwrap().is_some()
}

#[tauri::command]
fn list_tree(state: State<AppState>) -> Result<Node, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    build_node(&session.folder).map_err(|e| e.to_string())
}

#[tauri::command]
fn read_note(path: String, state: State<AppState>) -> Result<NoteContent, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let p = PathBuf::from(&path);
    ensure_in_vault(&session.folder, &p)?;
    let data = std::fs::read(&p).map_err(|e| e.to_string())?;
    // Fast path: cached key. Fallback: derive from the file's own salt.
    let decrypted = match crypto::decrypt_with_key(&data, &session.key) {
        Ok(d) => d,
        Err(_) => crypto::decrypt_with_password(&data, &session.password).map_err(|e| e.to_string())?,
    };
    let content = String::from_utf8(decrypted.content)
        .map_err(|_| "This note is not valid UTF-8 text".to_string())?;
    Ok(NoteContent { name: decrypted.name, content, path })
}

#[tauri::command]
fn save_note(path: String, content: String, state: State<AppState>) -> Result<(), String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let p = PathBuf::from(&path);
    ensure_in_vault(&session.folder, &p)?;
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().trim_end_matches(".enc").to_string())
        .unwrap_or_else(|| "note".to_string());
    let container = crypto::encrypt_with_key(
        &session.key, &session.salt, session.n, session.r, session.p, &name, content.as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    // Write to a temp file then rename, so a crash mid-save can't truncate the note.
    write_atomic(&p, &container).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn create_note(dir: String, display_name: String, state: State<AppState>) -> Result<String, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let d = PathBuf::from(&dir);
    ensure_in_vault(&session.folder, &d)?;
    if !d.is_dir() {
        return Err("Target is not a folder".into());
    }
    let clean = display_name.trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') {
        return Err("Invalid note name".into());
    }
    let file = d.join(format!("{clean}.enc"));
    if file.exists() {
        return Err("A note with that name already exists".into());
    }
    let container = crypto::encrypt_with_key(
        &session.key, &session.salt, session.n, session.r, session.p, clean, b"",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&file, container).map_err(|e| e.to_string())?;
    Ok(file.to_string_lossy().to_string())
}

#[tauri::command]
fn create_folder(dir: String, name: String, state: State<AppState>) -> Result<String, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let d = PathBuf::from(&dir);
    ensure_in_vault(&session.folder, &d)?;
    let clean = name.trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.starts_with('.') {
        return Err("Invalid folder name".into());
    }
    let target = d.join(clean);
    if target.exists() {
        return Err("A folder with that name already exists".into());
    }
    std::fs::create_dir(&target).map_err(|e| e.to_string())?;
    Ok(target.to_string_lossy().to_string())
}

#[tauri::command]
fn delete_entry(path: String, state: State<AppState>) -> Result<(), String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let p = PathBuf::from(&path);
    ensure_in_vault(&session.folder, &p)?;
    let vault_c = std::fs::canonicalize(&session.folder).map_err(|e| e.to_string())?;
    if std::fs::canonicalize(&p).map_err(|e| e.to_string())? == vault_c {
        return Err("Refusing to delete the vault root".into());
    }
    if p.is_dir() {
        std::fs::remove_dir_all(&p).map_err(|e| e.to_string())?;
    } else {
        std::fs::remove_file(&p).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn rename_entry(path: String, new_name: String, state: State<AppState>) -> Result<String, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let p = PathBuf::from(&path);
    ensure_in_vault(&session.folder, &p)?;
    let vault_c = std::fs::canonicalize(&session.folder).map_err(|e| e.to_string())?;
    if std::fs::canonicalize(&p).map_err(|e| e.to_string())? == vault_c {
        return Err("Can't rename the vault root".into());
    }
    let clean = new_name.trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.starts_with('.') {
        return Err("Invalid name".into());
    }
    let parent = p.parent().ok_or("path has no parent")?;

    if p.is_dir() {
        let target = parent.join(clean);
        if target.exists() {
            return Err("A folder with that name already exists".into());
        }
        std::fs::rename(&p, &target).map_err(|e| e.to_string())?;
        return Ok(target.to_string_lossy().to_string());
    }

    // File: re-encrypt with the new name inside the envelope so the editor still
    // picks the right language, then drop the old container.
    let target = parent.join(format!("{clean}.enc"));
    if target != p && target.exists() {
        return Err("A note with that name already exists".into());
    }
    let data = std::fs::read(&p).map_err(|e| e.to_string())?;
    let decrypted = match crypto::decrypt_with_key(&data, &session.key) {
        Ok(d) => d,
        Err(_) => crypto::decrypt_with_password(&data, &session.password).map_err(|e| e.to_string())?,
    };
    let container = crypto::encrypt_with_key(
        &session.key, &session.salt, session.n, session.r, session.p, clean, &decrypted.content,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&target, container).map_err(|e| e.to_string())?;
    if target != p {
        std::fs::remove_file(&p).map_err(|e| e.to_string())?;
    }
    Ok(target.to_string_lossy().to_string())
}

#[tauri::command]
fn change_password(new_password: String, state: State<AppState>) -> Result<(), String> {
    if new_password.is_empty() {
        return Err("Password cannot be empty".into());
    }
    let mut guard = state.0.lock().unwrap();
    let session = guard.as_mut().ok_or("Vault is locked")?;

    let old_key = session.key;
    let old_password = session.password.clone();
    let folder = session.folder.clone();

    // 1. Decrypt every note up front, so a file we can't read aborts the whole
    //    operation before anything is written.
    let mut paths = Vec::new();
    collect_enc_files(&folder, &mut paths).map_err(|e| e.to_string())?;
    let mut notes: Vec<(PathBuf, String, Vec<u8>)> = Vec::with_capacity(paths.len());
    for path in paths {
        let data = std::fs::read(&path).map_err(|e| e.to_string())?;
        let decrypted = match crypto::decrypt_with_key(&data, &old_key) {
            Ok(d) => d,
            Err(_) => crypto::decrypt_with_password(&data, &old_password).map_err(|_| {
                format!("Could not decrypt {} with the current password", path.display())
            })?,
        };
        notes.push((path, decrypted.name, decrypted.content));
    }

    // 2. Derive the new key from a fresh salt.
    let new_salt = crypto::new_salt();
    let new_key = crypto::derive_key(
        &new_password, &new_salt, crypto::DEFAULT_COST, crypto::SCRYPT_R, crypto::SCRYPT_P,
    )
    .map_err(|e| e.to_string())?;

    // 3. Re-encrypt every note under the new key, then rewrite the sentinel last.
    for (path, name, content) in &notes {
        let container = crypto::encrypt_with_key(
            &new_key, &new_salt, crypto::DEFAULT_COST, crypto::SCRYPT_R, crypto::SCRYPT_P, name, content,
        )
        .map_err(|e| e.to_string())?;
        write_atomic(path, &container).map_err(|e| e.to_string())?;
    }
    let sentinel = folder.join(SENTINEL);
    let sentinel_container = crypto::encrypt_with_key(
        &new_key, &new_salt, crypto::DEFAULT_COST, crypto::SCRYPT_R, crypto::SCRYPT_P, SENTINEL, VAULT_MARKER,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&sentinel, sentinel_container).map_err(|e| e.to_string())?;

    // 4. Point the live session at the new key/password.
    session.key = new_key;
    session.salt = new_salt.to_vec();
    session.password = Zeroizing::new(new_password);
    Ok(())
}

#[tauri::command]
fn set_dirty(value: bool, dirty: State<DirtyFlag>) {
    dirty.0.store(value, Ordering::Relaxed);
}

#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
fn move_entry(src: String, dest_dir: String, state: State<AppState>) -> Result<String, String> {
    let guard = state.0.lock().unwrap();
    let session = guard.as_ref().ok_or("Vault is locked")?;
    let s = PathBuf::from(&src);
    let d = PathBuf::from(&dest_dir);
    ensure_in_vault(&session.folder, &s)?;
    ensure_in_vault(&session.folder, &d)?;
    if !d.is_dir() {
        return Err("Destination is not a folder".into());
    }
    let src_c = std::fs::canonicalize(&s).map_err(|e| e.to_string())?;
    let dest_c = std::fs::canonicalize(&d).map_err(|e| e.to_string())?;
    let vault_c = std::fs::canonicalize(&session.folder).map_err(|e| e.to_string())?;
    if src_c == vault_c {
        return Err("Can't move the vault root".into());
    }
    // Prevent dropping a folder onto itself or into one of its own descendants.
    if dest_c == src_c || dest_c.starts_with(&src_c) {
        return Err("Can't move a folder into itself".into());
    }
    let name = s.file_name().ok_or("Invalid source path")?;
    let target = dest_c.join(name);
    if target == src_c {
        return Ok(src); // already in that folder — nothing to do
    }
    if target.exists() {
        return Err("An item with that name already exists in the destination".into());
    }
    std::fs::rename(&s, &target).map_err(|e| e.to_string())?;
    Ok(target.to_string_lossy().to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .manage(DirtyFlag(AtomicBool::new(false)))
        .on_window_event(|window, event| {
            // Red close button: block if the frontend reports unsaved changes.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.state::<DirtyFlag>().0.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.app_handle().emit("guard-close", ());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            is_initialized,
            init_vault,
            unlock,
            lock,
            is_unlocked,
            list_tree,
            read_note,
            save_note,
            create_note,
            create_folder,
            delete_entry,
            rename_entry,
            change_password,
            set_dirty,
            quit,
            move_entry
        ])
        .build(tauri::generate_context!())
        .expect("error while building SecureNotes")
        .run(|app_handle, event| {
            // ⌘Q / app-level quit: block the same way.
            if let RunEvent::ExitRequested { api, .. } = event {
                if app_handle.state::<DirtyFlag>().0.load(Ordering::Relaxed) {
                    api.prevent_exit();
                    let _ = app_handle.emit("guard-close", ());
                }
            }
        });
}
