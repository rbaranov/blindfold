//! The vault file: one encrypted, authenticated blob. Grants live inside it, so nobody without
//! the key can add or change one.

use crate::Res;
use crate::keys::{KeySource, write_private};
use crate::model::{VERSION, VERSION_PLAIN, VaultData};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use fs2::FileExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"BFV1";

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("BLINDFOLD_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(h);
    }
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("Library/Application Support/Blindfold")
}

pub struct Store {
    dir: PathBuf,
    key: [u8; 32],
}

impl Store {
    pub fn vault_path(dir: &Path) -> PathBuf {
        dir.join("vault.bf")
    }

    /// Creates the key and an empty vault. Refuses to touch an existing vault.
    pub fn init(dir: &Path, source: &KeySource) -> Res<Store> {
        if Self::vault_path(dir).exists() {
            return Err(format!(
                "the vault already exists: {}",
                Self::vault_path(dir).display()
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("folder {} cannot be created: {e}", dir.display()))?;
        set_dir_private(dir);
        let key = source.create()?;
        let store = Store {
            dir: dir.to_path_buf(),
            key,
        };
        let _lock = store.lock(true)?;
        store.write(&VaultData {
            version: VERSION_PLAIN,
            ..Default::default()
        })?;
        Ok(store)
    }

    pub fn open(dir: &Path, source: &KeySource) -> Res<Store> {
        if !Self::vault_path(dir).exists() {
            return Err(format!(
                "there is no vault in {folder}. It is created with `blindfold init`",
                folder = dir.display()
            ));
        }
        let store = Store {
            dir: dir.to_path_buf(),
            key: source.load()?,
        };
        store.read()?; // fail early on a wrong key
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn read(&self) -> Res<VaultData> {
        let _lock = self.lock(false)?;
        self.read_unlocked()
    }

    /// Read, change, write back under an exclusive lock. If `f` fails nothing is written.
    pub fn update<T>(&self, f: impl FnOnce(&mut VaultData) -> Res<T>) -> Res<T> {
        let out = {
            let _lock = self.lock(true)?;
            let mut data = self.read_unlocked()?;
            let out = f(&mut data)?;
            self.write(&data)?;
            out
        };
        // The copy is made after the lock is gone: a slow folder must not hold the vault.
        self.copy_out(false);
        Ok(out)
    }

    /// Brings the copies up to date with the vault file as it is on disk right now. With
    /// `force`, makes a copy even if nothing changed and without waiting out an earlier failure.
    /// Never fails: the outcome is in the copy's status.
    pub fn copy_out(&self, force: bool) {
        crate::backup::copy_out(self, force);
    }

    /// The vault file's bytes and contents as they are on disk, read under the vault's lock.
    pub fn snapshot(&self) -> Res<(Vec<u8>, VaultData)> {
        let _lock = self.lock(false)?;
        let path = Self::vault_path(&self.dir);
        let file = std::fs::read(&path)
            .map_err(|e| format!("{file} cannot be read: {e}", file = path.display()))?;
        let data = Self::decode(&self.key, &file, &path)?;
        Ok((file, data))
    }

    /// A mark of what a copy must carry, keyed with the vault key: it can lie in a plain file
    /// and still let nobody test a guess about a record against it.
    pub fn mark(&self, text: &[u8]) -> String {
        use hmac::{Hmac, KeyInit as _, Mac};
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&self.key).expect("any key length");
        mac.update(text);
        crate::keys::hex(&mac.finalize().into_bytes())
    }

    /// The vault key locked under a recovery code, for the copies.
    pub fn lock_key_under(&self, code: &crate::backup::Code) -> Res<String> {
        code.lock(&self.key)
    }

    /// Puts a vault taken out of a copy in place. Refuses if a vault file or a key is already
    /// there, and leaves nothing half done: a key without its vault is taken back.
    pub fn restore(dir: &Path, source: &KeySource, key: &[u8; 32], vault_file: &[u8]) -> Res<()> {
        let path = Self::vault_path(dir);
        if path.exists() {
            return Err(format!(
                "there is already a vault at {}; a restore does not replace it",
                path.display()
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("folder {} cannot be created: {e}", dir.display()))?;
        set_dir_private(dir);
        source.store(key)?;
        if let Err(e) = write_private(&path, vault_file) {
            source.take_back();
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        Ok(())
    }

    fn lock(&self, exclusive: bool) -> Res<std::fs::File> {
        let path = self.dir.join("vault.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("{} cannot be opened: {e}", path.display()))?;
        let r = if exclusive {
            FileExt::lock_exclusive(&f)
        } else {
            FileExt::lock_shared(&f)
        };
        r.map_err(|e| format!("the vault is held by another process: {e}"))?;
        Ok(f)
    }

    fn read_unlocked(&self) -> Res<VaultData> {
        let path = Self::vault_path(&self.dir);
        let blob =
            std::fs::read(&path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        Self::decode(&self.key, &blob, &path)
    }

    /// The vault's contents from the bytes of a vault file. `path` only names the file in errors.
    pub fn decode(key: &[u8; 32], blob: &[u8], path: &Path) -> Res<VaultData> {
        if blob.len() < 4 + 24 || &blob[..4] != MAGIC {
            return Err(format!(
                "{} does not look like a Blindfold vault; the file is left alone",
                path.display()
            ));
        }
        let cipher = XChaCha20Poly1305::new(key.into());
        let nonce: [u8; 24] = blob[4..28].try_into().unwrap();
        let plain = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &blob[28..],
                    aad: MAGIC,
                },
            )
            .map_err(|_| {
                format!(
                    "{} does not decrypt with this key or is damaged; the file is left alone",
                    path.display()
                )
            })?;
        let data: VaultData = serde_json::from_slice(&plain)
            .map_err(|e| format!("the vault's contents do not parse: {e}"))?;
        if data.version > VERSION {
            return Err(format!(
                "the vault is version {}, newer than this program (version {VERSION})",
                data.version
            ));
        }
        Ok(data)
    }

    /// Writes to a temporary file and renames it over the vault; the previous file is kept as `.bak`.
    fn write(&self, data: &VaultData) -> Res<()> {
        let path = Self::vault_path(&self.dir);
        let plain = serde_json::to_vec(data).map_err(|e| e.to_string())?;
        let mut nonce = [0u8; 24];
        crate::random(&mut nonce)?;
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plain,
                    aad: MAGIC,
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut blob = Vec::with_capacity(28 + ct.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        let tmp = self.dir.join("vault.bf.tmp");
        write_private(&tmp, &blob)?;
        if path.exists() {
            let _ = std::fs::copy(&path, self.dir.join("vault.bf.bak"));
        }
        std::fs::rename(&tmp, &path).map_err(|e| format!("the vault was not updated: {e}"))
    }
}

fn set_dir_private(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Item, Kind};

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bf-store-{name}-{}",
            crate::random_id("t").unwrap()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn item(v: &str) -> Item {
        Item {
            kind: Kind::Secret,
            hidden: true,
            label: String::new(),
            note: String::new(),
            value: v.into(),
            created: 1,
            updated: 1,
        }
    }

    #[test]
    fn round_trip_and_wrong_key() {
        let d = temp("rt");
        let src = KeySource::File(d.join("key"));
        let s = Store::init(&d, &src).unwrap();
        s.update(|v| {
            v.items.insert("a/b".into(), item("s3cret-value"));
            Ok(())
        })
        .unwrap();
        let again = Store::open(&d, &src).unwrap();
        assert_eq!(again.read().unwrap().items["a/b"].value, "s3cret-value");
        // The value is not in the file in the clear.
        let raw = std::fs::read(Store::vault_path(&d)).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"s3cret-value"));
        // A different key does not open it.
        std::fs::write(d.join("key2"), "00".repeat(32)).unwrap();
        assert!(Store::open(&d, &KeySource::File(d.join("key2"))).is_err());
        // Init refuses to replace an existing vault.
        assert!(Store::init(&d, &KeySource::File(d.join("key3"))).is_err());
    }

    #[test]
    fn damaged_file_is_left_alone() {
        let d = temp("dmg");
        let src = KeySource::File(d.join("key"));
        let s = Store::init(&d, &src).unwrap();
        let p = Store::vault_path(&d);
        let mut raw = std::fs::read(&p).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&p, &raw).unwrap();
        assert!(s.read().is_err());
        assert!(
            s.update(|v| {
                v.items.insert("x/y".into(), item("v"));
                Ok(())
            })
            .is_err()
        );
        assert_eq!(
            std::fs::read(&p).unwrap(),
            raw,
            "a damaged vault must not be overwritten"
        );
    }

    #[test]
    fn failed_update_writes_nothing() {
        let d = temp("fail");
        let s = Store::init(&d, &KeySource::File(d.join("key"))).unwrap();
        let before = std::fs::read(Store::vault_path(&d)).unwrap();
        let r: Res<()> = s.update(|v| {
            v.items.insert("x/y".into(), item("v"));
            Err("stop".into())
        });
        assert!(r.is_err());
        assert_eq!(std::fs::read(Store::vault_path(&d)).unwrap(), before);
    }
}
