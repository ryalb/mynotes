//! EncNote container format (byte-compatible with the VSCode `encnote` extension).
//!
//! Layout (all multi-byte integers big-endian):
//!
//! ```text
//!   magic      6   "ENCNT1"
//!   version    1   0x01
//!   kdfId      1   0x01 = scrypt
//!   N          4   scrypt cost parameter
//!   r          1   scrypt block size
//!   p          1   scrypt parallelization
//!   saltLen    1
//!   salt       saltLen
//!   ivLen      1
//!   iv         ivLen              (GCM nonce)
//!   tagLen     1
//!   tag        tagLen             (GCM authentication tag)
//!   ciphertext rest
//! ```
//!
//! The plaintext envelope keeps the original file name confidential until
//! decryption:
//!
//! ```text
//!   nameLen    2   utf-8 byte length of the original file name
//!   name       nameLen
//!   content    rest
//! ```
//!
//! Key derivation is scrypt (matches Node's `crypto.scryptSync`), the cipher is
//! AES-256-GCM. Because GCM decryption only needs the derived key + iv + tag,
//! a vault can derive the key once at unlock and reuse it for every file.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use unicode_normalization::UnicodeNormalization;

const MAGIC: &[u8; 6] = b"ENCNT1";
const VERSION: u8 = 0x01;
const KDF_SCRYPT: u8 = 0x01;

pub const KEY_LEN: usize = 32; // AES-256
pub const SALT_LEN: usize = 16;
const IV_LEN: usize = 12; // GCM standard nonce
const TAG_LEN: usize = 16;

pub const DEFAULT_COST: u32 = 32768; // 2^15
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;

#[derive(Debug)]
pub enum CryptoError {
    InvalidContainer(String),
    WrongPassword,
    Kdf(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::InvalidContainer(m) => write!(f, "Not a valid encrypted file: {m}"),
            CryptoError::WrongPassword => write!(f, "Wrong password or corrupted file"),
            CryptoError::Kdf(m) => write!(f, "Key derivation failed: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub struct Decrypted {
    pub name: String,
    pub content: Vec<u8>,
    pub salt: Vec<u8>,
    pub key: [u8; KEY_LEN],
    pub n: u32,
    pub r: u32,
    pub p: u32,
}

/// Generate a fresh random 16-byte salt.
pub fn new_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Derive a 32-byte AES key from a password using scrypt. Matches Node's
/// `scryptSync(password.normalize("NFKC"), salt, 32, { N, r, p })`.
pub fn derive_key(
    password: &str,
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
) -> Result<[u8; KEY_LEN], CryptoError> {
    if !n.is_power_of_two() {
        return Err(CryptoError::Kdf("N must be a power of two".into()));
    }
    let log_n = n.trailing_zeros() as u8;
    let params = scrypt::Params::new(log_n, r, p, KEY_LEN)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let normalized: String = password.nfkc().collect();
    let mut key = [0u8; KEY_LEN];
    scrypt::scrypt(normalized.as_bytes(), salt, &params, &mut key)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(key)
}

fn build_envelope(name: &str, content: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let mut out = Vec::with_capacity(2 + name_bytes.len() + content.len());
    out.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(content);
    out
}

fn parse_envelope(plain: &[u8]) -> Result<(String, Vec<u8>), CryptoError> {
    if plain.len() < 2 {
        return Err(CryptoError::InvalidContainer("truncated envelope".into()));
    }
    let name_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if plain.len() < 2 + name_len {
        return Err(CryptoError::InvalidContainer("truncated name".into()));
    }
    let name = String::from_utf8(plain[2..2 + name_len].to_vec())
        .map_err(|_| CryptoError::InvalidContainer("non-utf8 name".into()))?;
    let content = plain[2 + name_len..].to_vec();
    Ok((name, content))
}

fn push_len_prefixed(out: &mut Vec<u8>, buf: &[u8]) -> Result<(), CryptoError> {
    if buf.len() > 0xff {
        return Err(CryptoError::InvalidContainer("length-prefixed field too large".into()));
    }
    out.push(buf.len() as u8);
    out.extend_from_slice(buf);
    Ok(())
}

/// Encrypt with an already-derived key. A fresh IV is generated per call, so
/// this is safe to call repeatedly for the same file on every save. The `salt`
/// written into the header is the vault salt the `key` was derived from.
pub fn encrypt_with_key(
    key: &[u8; KEY_LEN],
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
    name: &str,
    content: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut iv = [0u8; IV_LEN];
    OsRng.fill_bytes(&mut iv);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let envelope = build_envelope(name, content);
    let mut ct_and_tag = cipher
        .encrypt(Nonce::from_slice(&iv), envelope.as_ref())
        .map_err(|_| CryptoError::Kdf("encryption failed".into()))?;
    // aes-gcm appends the 16-byte tag; the container stores it as its own field.
    let tag = ct_and_tag.split_off(ct_and_tag.len() - TAG_LEN);
    let ciphertext = ct_and_tag;

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(KDF_SCRYPT);
    out.extend_from_slice(&n.to_be_bytes());
    out.push(r as u8);
    out.push(p as u8);
    push_len_prefixed(&mut out, salt)?;
    push_len_prefixed(&mut out, &iv)?;
    push_len_prefixed(&mut out, &tag)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

struct Parsed {
    n: u32,
    r: u32,
    p: u32,
    salt: Vec<u8>,
    iv: Vec<u8>,
    tag: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn take<'a>(data: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], CryptoError> {
    if *cur + n > data.len() {
        return Err(CryptoError::InvalidContainer("unexpected end of container".into()));
    }
    let slice = &data[*cur..*cur + n];
    *cur += n;
    Ok(slice)
}

fn parse_container(data: &[u8]) -> Result<Parsed, CryptoError> {
    let mut cur = 0usize;
    if take(data, &mut cur, MAGIC.len())? != MAGIC {
        return Err(CryptoError::InvalidContainer("bad magic".into()));
    }
    let version = take(data, &mut cur, 1)?[0];
    if version != VERSION {
        return Err(CryptoError::InvalidContainer(format!("unsupported version {version}")));
    }
    let kdf = take(data, &mut cur, 1)?[0];
    if kdf != KDF_SCRYPT {
        return Err(CryptoError::InvalidContainer(format!("unsupported kdf {kdf}")));
    }
    let n = u32::from_be_bytes(take(data, &mut cur, 4)?.try_into().unwrap());
    let r = take(data, &mut cur, 1)?[0] as u32;
    let p = take(data, &mut cur, 1)?[0] as u32;
    let salt_len = take(data, &mut cur, 1)?[0] as usize;
    let salt = take(data, &mut cur, salt_len)?.to_vec();
    let iv_len = take(data, &mut cur, 1)?[0] as usize;
    let iv = take(data, &mut cur, iv_len)?.to_vec();
    let tag_len = take(data, &mut cur, 1)?[0] as usize;
    let tag = take(data, &mut cur, tag_len)?.to_vec();
    let ciphertext = data[cur..].to_vec();
    Ok(Parsed { n, r, p, salt, iv, tag, ciphertext })
}

fn decrypt_parsed(parsed: &Parsed, key: [u8; KEY_LEN]) -> Result<Decrypted, CryptoError> {
    if parsed.iv.len() != IV_LEN {
        return Err(CryptoError::InvalidContainer("bad iv length".into()));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut combined = parsed.ciphertext.clone();
    combined.extend_from_slice(&parsed.tag);
    let plain = cipher
        .decrypt(Nonce::from_slice(&parsed.iv), combined.as_ref())
        .map_err(|_| CryptoError::WrongPassword)?;
    let (name, content) = parse_envelope(&plain)?;
    Ok(Decrypted {
        name,
        content,
        salt: parsed.salt.clone(),
        key,
        n: parsed.n,
        r: parsed.r,
        p: parsed.p,
    })
}

/// Decrypt using an already-derived key (fast path — no scrypt). Fails if the
/// file was encrypted under a different key (e.g. a foreign salt).
pub fn decrypt_with_key(data: &[u8], key: &[u8; KEY_LEN]) -> Result<Decrypted, CryptoError> {
    let parsed = parse_container(data)?;
    decrypt_parsed(&parsed, *key)
}

/// Decrypt by deriving the key from the file's own salt/params. Used at unlock
/// and as a fallback for files whose salt differs from the vault salt.
pub fn decrypt_with_password(data: &[u8], password: &str) -> Result<Decrypted, CryptoError> {
    let parsed = parse_container(data)?;
    let key = derive_key(password, &parsed.salt, parsed.n, parsed.r, parsed.p)?;
    decrypt_parsed(&parsed, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture produced by the VSCode `encnote` extension's own crypto.js.
    // If this decrypts, the Rust format is byte-compatible with the extension.
    const NODE_FIXTURE: &[u8] = include_bytes!("../tests/fixtures/node-encrypted.enc");
    const FIXTURE_PW: &str = "test-password-123";
    const FIXTURE_CONTENT: &str = "# Hello\nSecret notes. café ☕ — unicode ok\n";

    #[test]
    fn decrypts_extension_fixture() {
        let d = decrypt_with_password(NODE_FIXTURE, FIXTURE_PW).expect("should decrypt");
        assert_eq!(d.name, "hello.md");
        assert_eq!(String::from_utf8(d.content).unwrap(), FIXTURE_CONTENT);
    }

    #[test]
    fn wrong_password_is_rejected() {
        assert!(matches!(
            decrypt_with_password(NODE_FIXTURE, "nope"),
            Err(CryptoError::WrongPassword)
        ));
    }

    #[test]
    fn round_trip_with_cached_key() {
        let salt = new_salt();
        let key = derive_key("pw", &salt, DEFAULT_COST, SCRYPT_R, SCRYPT_P).unwrap();
        let ct = encrypt_with_key(&key, &salt, DEFAULT_COST, SCRYPT_R, SCRYPT_P, "n.md", b"body").unwrap();
        let d = decrypt_with_key(&ct, &key).unwrap();
        assert_eq!(d.name, "n.md");
        assert_eq!(d.content, b"body");
    }

    #[test]
    fn empty_content_round_trips() {
        let salt = new_salt();
        let key = derive_key("pw", &salt, DEFAULT_COST, SCRYPT_R, SCRYPT_P).unwrap();
        let ct = encrypt_with_key(&key, &salt, DEFAULT_COST, SCRYPT_R, SCRYPT_P, "empty.txt", b"").unwrap();
        let d = decrypt_with_key(&ct, &key).unwrap();
        assert_eq!(d.content.len(), 0);
    }
}
