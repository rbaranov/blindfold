//! A copy of the vault that survives this Mac.
//!
//! The vault file is useless without its key, and the key lives only in this Mac's Keychain. A
//! copy is the encrypted vault plus its key locked under a recovery code. The code is made here
//! at random, shown to the owner once and kept nowhere: neither in the vault, nor in the copy,
//! nor in the log. A copy and the code together restore everything on another Mac.
//!
//! What a copy file holds: `BFC1`, the vault key locked under the code (72 bytes), then the
//! vault file as it is, still encrypted under the vault key.

use crate::Res;
use crate::model::VaultData;
use crate::store::Store;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAGIC: &[u8; 4] = b"BFC1";
/// The vault key locked under the code: a nonce, the key, the authentication tag.
const SLOT_LEN: usize = 24 + 32 + 16;
const FILE_START: &str = "blindfold-copy-";
const FILE_END: &str = ".bfc";
/// How many copies stay in a folder. Older ones made by Blindfold are removed.
pub const KEEP: usize = 20;
/// Besides the newest copies, the newest copy of each of this many days stays.
pub const KEEP_DAYS: usize = 30;
/// After a failed copy the next try waits this long, so a folder that hangs does not slow down
/// every change of the vault.
const RETRY_AFTER_SECS: i64 = 300;
/// A folder in a cloud drive can hang. The vault does not wait for it longer than this.
const FOLDER_WAIT: Duration = Duration::from_secs(8);
/// Letters and digits that are hard to mix up when written down by hand: no I, L, O, U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Where copies go and what opens them. Lives inside the vault, so only Blindfold with the
/// owner's confirmation can change it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Backup {
    pub folders: Vec<String>,
    /// The vault key locked under the recovery code, in hex.
    pub slot: String,
    /// A short name of the current code, so the owner can tell which of his notes is the one.
    pub code_id: String,
    pub created: i64,
}

/// The recovery code: 32 random bytes. It opens the vault key inside a copy.
pub struct Code([u8; 32]);

fn check(bytes: &[u8; 32]) -> [u8; 2] {
    let d = Sha1::digest(bytes);
    [d[0], d[1]]
}

impl Code {
    pub fn new() -> Res<Code> {
        let mut b = [0u8; 32];
        crate::random(&mut b)?;
        Ok(Code(b))
    }

    /// The code as the owner writes it down: groups of four, with two check characters'
    /// worth of bytes at the end that catch a typo.
    pub fn text(&self) -> String {
        let mut bytes = self.0.to_vec();
        bytes.extend_from_slice(&check(&self.0));
        let mut out = String::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        let push = |c: u8, out: &mut String| {
            if !out.is_empty() && (out.len() + 1).is_multiple_of(5) {
                out.push('-');
            }
            out.push(c as char);
        };
        for b in bytes {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                push(ALPHABET[((acc >> bits) & 31) as usize], &mut out);
            }
        }
        if bits > 0 {
            push(ALPHABET[((acc << (5 - bits)) & 31) as usize], &mut out);
        }
        out
    }

    /// Reads a code the owner typed: case, dashes and spaces do not matter.
    pub fn parse(text: &str) -> Res<Code> {
        let typo = || "the recovery code has a typo: check it against your note".to_string();
        let mut bytes = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in text.chars().filter(|c| c.is_ascii_alphanumeric()) {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let v = ALPHABET
                .iter()
                .position(|a| *a as char == c)
                .ok_or_else(typo)?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push(((acc >> bits) & 255) as u8);
            }
        }
        if bytes.len() != 34 {
            return Err(typo());
        }
        let code: [u8; 32] = bytes[..32].try_into().unwrap();
        if check(&code) != bytes[32..] {
            return Err(typo());
        }
        Ok(Code(code))
    }

    pub fn id(&self) -> String {
        let d = Sha1::digest(Sha1::digest(self.0));
        crate::keys::hex(&d[..3]).to_uppercase()
    }

    /// The vault key locked under this code.
    pub fn lock(&self, vault_key: &[u8; 32]) -> Res<String> {
        let mut nonce = [0u8; 24];
        crate::random(&mut nonce)?;
        let ct = XChaCha20Poly1305::new((&self.0).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: vault_key,
                    aad: MAGIC,
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut slot = nonce.to_vec();
        slot.extend_from_slice(&ct);
        Ok(crate::keys::hex(&slot))
    }

    fn open(&self, slot: &[u8]) -> Res<[u8; 32]> {
        let wrong = || "this recovery code does not open this copy".to_string();
        if slot.len() != SLOT_LEN {
            return Err(wrong());
        }
        let nonce: [u8; 24] = slot[..24].try_into().unwrap();
        XChaCha20Poly1305::new((&self.0).into())
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &slot[24..],
                    aad: MAGIC,
                },
            )
            .map_err(|_| wrong())?
            .try_into()
            .map_err(|_| wrong())
    }
}

fn status_path(dir: &Path) -> PathBuf {
    dir.join("backup-status.json")
}

fn read_status(dir: &Path) -> Value {
    std::fs::read_to_string(status_path(dir))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}))
}

/// What a copy must carry: the records, the grants and the copy's own settings. A grant's use
/// counter changes with every use and is left out, or every tool call would make a new copy.
/// The mark is keyed with the vault key: the status file is plain text, and an unkeyed hash of
/// the records would let anyone who reads it test a guess about a short value.
fn fingerprint(store: &Store, data: &VaultData) -> String {
    let mut grants = data.grants.clone();
    for g in &mut grants {
        g.uses = 0;
    }
    let text = serde_json::to_vec(&(&data.items, &grants, &data.backup)).unwrap_or_default();
    store.mark(&text)
}

fn file_name(ts: i64) -> String {
    let stamp: String = crate::model::fmt_time(ts)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    format!("{FILE_START}{stamp}{:02}{FILE_END}", ts.rem_euclid(60))
}

fn is_copy(name: &str) -> bool {
    name.starts_with(FILE_START) && name.ends_with(FILE_END)
}

/// Which copies go: everything but the newest `KEEP` and the newest copy of each of the last
/// `KEEP_DAYS` days. Many changes in one minute then cannot push out last week's state.
fn outdated(newest_first: &[PathBuf]) -> Vec<PathBuf> {
    let day = |p: &PathBuf| -> String {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.chars().skip(FILE_START.len()).take(8).collect()
    };
    let mut days: Vec<String> = Vec::new();
    let mut gone = Vec::new();
    for (i, p) in newest_first.iter().enumerate() {
        let d = day(p);
        let first_of_day = !days.contains(&d);
        if first_of_day {
            days.push(d);
        }
        if i >= KEEP && !(first_of_day && days.len() <= KEEP_DAYS) {
            gone.push(p.clone());
        }
    }
    gone
}

/// Copies in a folder, the newest first. Only files Blindfold named itself.
pub fn copies_in(folder: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(is_copy))
        .collect();
    found.sort();
    found.reverse();
    found
}

fn write_one(folder: &Path, name: &str, bytes: &[u8]) -> Res<PathBuf> {
    if !folder.is_dir() {
        return Err(format!(
            "the copy folder {folder} is not there",
            folder = folder.display()
        ));
    }
    let path = folder.join(name);
    let tmp = folder.join(format!("{name}.tmp"));
    crate::keys::write_private(&tmp, bytes)?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        format!(
            "the copy was not written to {folder}: {e}",
            folder = folder.display()
        )
    })?;
    // Only files with Blindfold's own name are removed.
    for old in outdated(&copies_in(folder)) {
        let _ = std::fs::remove_file(old);
    }
    Ok(path)
}

/// Writes a copy to every folder, each in its own thread: one folder that hangs neither holds
/// the vault nor the other folders. Returns the files written and what went wrong.
fn write_all(backup: &Backup, bytes: Vec<u8>, name: String) -> (Vec<String>, Vec<String>) {
    let (tx, rx) = std::sync::mpsc::channel();
    for folder in &backup.folders {
        let (tx, folder, bytes, name) = (
            tx.clone(),
            PathBuf::from(folder),
            bytes.clone(),
            name.clone(),
        );
        std::thread::spawn(move || {
            let _ = tx.send((folder.clone(), write_one(&folder, &name, &bytes)));
        });
    }
    drop(tx);
    let (mut written, mut failed) = (Vec::new(), Vec::new());
    let deadline = std::time::Instant::now() + FOLDER_WAIT;
    let mut answered = Vec::new();
    while answered.len() < backup.folders.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok((folder, Ok(path))) => {
                answered.push(folder);
                written.push(path.display().to_string());
            }
            Ok((folder, Err(e))) => {
                answered.push(folder);
                failed.push(e);
            }
            Err(_) => break,
        }
    }
    for folder in &backup.folders {
        if !answered.contains(&PathBuf::from(folder)) {
            failed.push(format!(
                "the copy folder {folder} did not answer in {seconds} seconds",
                seconds = FOLDER_WAIT.as_secs()
            ));
        }
    }
    (written, failed)
}

/// Brings the copies up to date with the vault file as it is on disk now. Called after every
/// change of the vault, once its lock is released, and by the window while it runs, so a folder
/// that came back is caught up without a change. Never fails the caller: the outcome goes to a
/// status file the page and `doctor` read.
///
/// One process copies at a time, and each copies what is on disk at that moment: two changes in
/// the same second cannot leave the older one as the newest copy.
pub fn copy_out(store: &Store, force: bool) {
    let dir = store.dir();
    let Ok(lock) = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("backup.lock"))
    else {
        return;
    };
    // Another process is copying: it reads the disk after this one's change, or the next call
    // catches up.
    if fs2::FileExt::try_lock_exclusive(&lock).is_err() {
        return;
    }
    let Ok((vault_file, data)) = store.snapshot() else {
        return;
    };
    let Some(backup) = data.backup.as_ref().filter(|b| !b.folders.is_empty()) else {
        return;
    };
    let print = fingerprint(store, &data);
    let before = read_status(dir);
    let now = crate::now();
    if !force {
        if before["fingerprint"] == print.as_str() && before["error"].is_null() {
            return;
        }
        let tried = before["tried_at"].as_i64().unwrap_or(0);
        if !before["error"].is_null() && now - tried < RETRY_AFTER_SECS {
            return;
        }
    }
    let Ok(slot) = crate::keys::unhex(&backup.slot) else {
        return;
    };
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&slot);
    bytes.extend_from_slice(&vault_file);
    let (written, failed) = write_all(backup, bytes, file_name(now));
    let mut status = json!({"tried_at": now, "files": written});
    if failed.is_empty() {
        status["fingerprint"] = json!(print);
        status["ok_at"] = json!(now);
    } else {
        // What was good before stays known, so the page can say how old the last copy is.
        status["fingerprint"] = before["fingerprint"].clone();
        status["ok_at"] = before["ok_at"].clone();
        status["error"] = json!(failed.join("; "));
    }
    let _ = std::fs::write(
        status_path(dir),
        serde_json::to_string_pretty(&status).unwrap_or_default(),
    );
}

/// What the owner sees about the copy: on the page, in `doctor`, in `backup status`.
pub fn status(store: &Store, data: &VaultData) -> Value {
    let Some(b) = data.backup.as_ref().filter(|b| !b.folders.is_empty()) else {
        return json!({"configured": false});
    };
    let s = read_status(store.dir());
    json!({
        "configured": true,
        "folders": b.folders,
        "code_id": b.code_id,
        "ok_at": s["ok_at"],
        "error": s["error"],
        "current": s["fingerprint"] == fingerprint(store, data).as_str() && s["error"].is_null(),
    })
}

/// Opens a copy with the recovery code: the vault key and the vault file inside it. Changes
/// nothing on disk.
pub fn open_copy(file: &Path, code: &Code) -> Res<([u8; 32], Vec<u8>, VaultData)> {
    let bytes = std::fs::read(file)
        .map_err(|e| format!("{file} cannot be read: {e}", file = file.display()))?;
    if bytes.len() < 4 + SLOT_LEN + 28 || &bytes[..4] != MAGIC {
        return Err(format!(
            "{} is not a copy of a Blindfold vault",
            file.display()
        ));
    }
    let key = code.open(&bytes[4..4 + SLOT_LEN])?;
    let vault = bytes[4 + SLOT_LEN..].to_vec();
    let data = Store::decode(&key, &vault, file)?;
    Ok((key, vault, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_survives_being_written_down_and_typed_back() {
        let code = Code::new().unwrap();
        let text = code.text();
        // 34 bytes in groups of four: 55 characters and 13 dashes.
        assert_eq!(text.len(), 55 + 13, "{text}");
        assert!(text.split('-').all(|g| g.len() <= 4 && !g.is_empty()));
        assert!(!text.contains(['I', 'L', 'O', 'U']));
        let back = Code::parse(&text.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(back.0, code.0);
        assert_eq!(back.id(), code.id());
        assert_eq!(code.id().len(), 6);
        // One wrong character is a typo, not another code.
        let mut wrong: Vec<char> = text.chars().collect();
        wrong[0] = if wrong[0] == '7' { '8' } else { '7' };
        let e = Code::parse(&wrong.iter().collect::<String>())
            .err()
            .unwrap();
        assert!(e.contains("typo"), "{e}");
        assert!(Code::parse("ABCD-1234").is_err());
        // The name of a code says nothing a copy could be opened with.
        assert!(!text.replace('-', "").contains(&code.id()));
    }

    #[test]
    fn only_the_code_that_locked_the_key_opens_it() {
        let (code, other) = (Code::new().unwrap(), Code::new().unwrap());
        let key = [7u8; 32];
        let slot = crate::keys::unhex(&code.lock(&key).unwrap()).unwrap();
        assert_eq!(slot.len(), SLOT_LEN);
        assert_eq!(code.open(&slot).unwrap(), key);
        assert!(other.open(&slot).is_err());
        let mut damaged = slot.clone();
        damaged[30] ^= 1;
        assert!(code.open(&damaged).is_err());
        assert!(
            !slot.windows(8).any(|w| w == [7u8; 8]),
            "the key is not in the clear"
        );
    }

    #[test]
    fn many_copies_in_one_day_do_not_push_out_earlier_days() {
        let name = |day: u32, n: u32| {
            PathBuf::from(format!("{FILE_START}202612{day:02}0000{n:02}{FILE_END}"))
        };
        // Forty copies today, one on each of the five days before, newest first.
        let mut all: Vec<PathBuf> = (0..40).rev().map(|n| name(7, n)).collect();
        all.extend((2..=6).rev().map(|d| name(d, 0)));
        let gone = outdated(&all);
        assert_eq!(gone.len(), 40 - KEEP);
        assert!(
            gone.iter()
                .all(|p| p.to_str().unwrap().contains("20261207"))
        );
        assert!(!gone.contains(&name(2, 0)));
    }

    #[test]
    fn copies_are_named_so_the_newest_sorts_first() {
        let a = file_name(1_796_473_050);
        let b = file_name(1_796_473_051);
        let c = file_name(1_796_473_050 + 86_400);
        assert!(a < b && b < c, "{a} {b} {c}");
        assert!(is_copy(&a) && !is_copy("notes.txt") && !is_copy("blindfold-copy-1.bfc.tmp"));
    }
}
