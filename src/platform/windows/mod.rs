//! Windows. The vault is held by the Blindfold service (`service.rs`), which runs as
//! `LocalSystem`: no program of the owner's account reads its key or its memory. The owner's
//! processes (`blindfold mcp`, the commands) reach it over a named pipe (`pipe.rs`). The parts
//! that do not differ from the fallback (program lookup, paths, the clock) are `other.rs`'s.

pub use super::other::*;

mod acl;
mod dpapi;
mod elevate;
mod hello;
mod pipe;
pub mod service;
mod spawn;
mod wide;

pub use acl::{current_user, sddl_of};

use crate::Res;
use std::sync::OnceLock;

/// How the owner confirms, as the messages name it.
pub const PRESENCE: &str = "Windows Hello";

pub const KEY_STORE: &str = "the Blindfold service's protected key";

/// Set once in the service process, before it opens the vault.
static IN_SERVICE: OnceLock<std::path::PathBuf> = OnceLock::new();

fn key_file(service: &str, account: &str) -> Res<std::path::PathBuf> {
    let dir = IN_SERVICE.get().ok_or(
        "on Windows the vault is held by the Blindfold service, and only the service opens its key",
    )?;
    Ok(dir.join(format!("{service}.{account}.dpapi")))
}

/// The key lies in the service's folder, protected with DPAPI under `LocalSystem`: only the
/// service's account decrypts it.
pub fn secret_get(service: &str, account: &str) -> Res<Vec<u8>> {
    let blob =
        std::fs::read(key_file(service, account)?).map_err(|e| format!("there is no key: {e}"))?;
    dpapi::unprotect(&blob)
}

pub fn secret_set(service: &str, account: &str, value: &[u8]) -> Res<()> {
    let path = key_file(service, account)?;
    crate::keys::write_private(&path, &dpapi::protect(value)?)
}

pub fn secret_delete(service: &str, account: &str) {
    if let Ok(p) = key_file(service, account) {
        let _ = std::fs::remove_file(p);
    }
}

/// The service, unless the vault is a test one with its key in a file: that one is opened here.
pub fn holder() -> Option<Box<dyn crate::holder::Transport>> {
    if crate::keys::KeySource::from_env().is_test() {
        return None;
    }
    Some(Box::new(pipe_transport(&service_name())))
}

/// The service the owner's processes go to: `Blindfold`, or a test service named in
/// BLINDFOLD_SERVICE, which the client checks like the real one.
pub fn service_name() -> String {
    std::env::var("BLINDFOLD_SERVICE")
        .ok()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| service::NAME.to_string())
}

/// What signs the owner's approvals: his Windows Hello key. A test service also takes a test
/// key whose private half is in the file named in BLINDFOLD_OWNER_SIGNING_KEY.
pub fn owner_signer() -> Res<Box<dyn crate::proof::Signer>> {
    let name = service_name();
    if let Some(f) = std::env::var_os("BLINDFOLD_OWNER_SIGNING_KEY").filter(|f| !f.is_empty()) {
        if name == service::NAME {
            return Err("the service named Blindfold takes only Windows Hello approvals".into());
        }
        return Ok(Box::new(crate::proof::EcdsaSigner::load(
            std::path::Path::new(&f),
        )?));
    }
    Ok(Box::new(hello::HelloSigner { name }))
}

/// A client of the service with this name.
pub fn pipe_transport(service_name: &str) -> pipe::Client {
    pipe::Client::new(service_name)
}

/// `cmd`'s and `.bat` files' own rules for reading arguments make a granted argument line mean
/// something else; the service does not start them.
pub fn batch_file(program: &str) -> bool {
    let p = program.to_ascii_lowercase();
    p.ends_with(".cmd") || p.ends_with(".bat")
}
