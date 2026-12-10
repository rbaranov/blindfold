//! Where the vault key lives.
//!
//! Normally in the macOS Keychain: the item is created by this binary, so only this binary reads
//! it silently; any other program (including `security` from a shell) makes macOS ask the owner.
//! `BLINDFOLD_KEY_FILE` switches to a key in a file. That mode exists for tests: a vault opened
//! with a file key takes scripted answers instead of Touch ID, so it must never hold real secrets.

use crate::Res;
use std::path::PathBuf;

const SERVICE: &str = "Blindfold";
const ACCOUNT: &str = "vault-key";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySource {
    Keychain,
    File(PathBuf),
}

impl KeySource {
    pub fn from_env() -> KeySource {
        match std::env::var_os("BLINDFOLD_KEY_FILE") {
            Some(p) if !p.is_empty() => KeySource::File(PathBuf::from(p)),
            _ => KeySource::Keychain,
        }
    }

    pub fn is_test(&self) -> bool {
        matches!(self, KeySource::File(_))
    }

    pub fn load(&self) -> Res<[u8; 32]> {
        let bytes = match self {
            KeySource::Keychain => security_framework::passwords::get_generic_password(SERVICE, ACCOUNT)
                .map_err(|e| format!("the vault key cannot be read from the Keychain: {e}. A vault is created with `blindfold init`"))?,
            KeySource::File(p) => {
                let text = std::fs::read_to_string(p).map_err(|e| format!("key file {} cannot be read: {e}", p.display()))?;
                unhex(text.trim())?
            }
        };
        bytes
            .try_into()
            .map_err(|_| "the vault key has the wrong length".to_string())
    }

    /// Creates a new key. Refuses if one already exists: replacing the key would lock the vault.
    pub fn create(&self) -> Res<[u8; 32]> {
        let mut key = [0u8; 32];
        crate::random(&mut key)?;
        match self {
            KeySource::Keychain => {
                if security_framework::passwords::get_generic_password(SERVICE, ACCOUNT).is_ok() {
                    return Err("the Keychain already holds a Blindfold key; no new one is made, or the existing vault would not open".into());
                }
                security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, &key)
                    .map_err(|e| format!("the key was not written to the Keychain: {e}"))?;
            }
            KeySource::File(p) => {
                if p.exists() {
                    return Err(format!("key file {} already exists", p.display()));
                }
                write_private(p, hex(&key).as_bytes())?;
            }
        }
        Ok(key)
    }
}

impl KeySource {
    /// Is there a vault key already? A restore must not replace one.
    pub fn exists(&self) -> bool {
        match self {
            KeySource::Keychain => {
                security_framework::passwords::get_generic_password(SERVICE, ACCOUNT).is_ok()
            }
            KeySource::File(p) => p.exists(),
        }
    }

    /// Puts a key from a restored copy in place. Refuses if a key is already there.
    pub fn store(&self, key: &[u8; 32]) -> Res<()> {
        if self.exists() {
            return Err(
                "this computer already has a Blindfold vault key; a restore does not replace it"
                    .into(),
            );
        }
        match self {
            KeySource::Keychain => {
                security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, key)
                    .map_err(|e| format!("the key was not written to the Keychain: {e}"))
            }
            KeySource::File(p) => write_private(p, hex(key).as_bytes()),
        }
    }

    /// Takes back a key `store` has just put in place, when the restore could not finish.
    pub fn take_back(&self) {
        match self {
            KeySource::Keychain => {
                let _ = security_framework::passwords::delete_generic_password(SERVICE, ACCOUNT);
            }
            KeySource::File(p) => {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{} cannot be opened for writing: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{} was not written: {e}", path.display()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Res<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("the key in the file is not a hexadecimal string".into());
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect())
}

/// A second Keychain item used only by the self-test, so the test never touches the real key.
pub mod selftest {
    use crate::Res;
    pub const SERVICE: &str = "Blindfold selftest";
    pub const ACCOUNT: &str = "probe";

    pub fn put(value: &[u8]) -> Res<()> {
        let _ = security_framework::passwords::delete_generic_password(SERVICE, ACCOUNT);
        security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, value)
            .map_err(|e| e.to_string())
    }
    pub fn get() -> Res<Vec<u8>> {
        security_framework::passwords::get_generic_password(SERVICE, ACCOUNT)
            .map_err(|e| e.to_string())
    }
    pub fn remove() {
        let _ = security_framework::passwords::delete_generic_password(SERVICE, ACCOUNT);
    }
}
