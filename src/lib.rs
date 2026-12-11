//! Blindfold: secrets and personal data are used on the owner's behalf under grants the owner
//! approved in advance. A value marked hidden never appears in anything the model reads.

pub mod audit;
pub mod backup;
pub mod broker;
pub mod desk;
pub mod holder;
pub mod http;
pub mod keys;
pub mod lang;
pub mod mail;
pub mod mcp;
pub mod model;
pub mod otp;
pub mod owner;
pub mod platform;
pub mod policy;
pub mod proof;
pub mod redact;
pub mod run;
pub mod scan;
pub mod store;
pub mod tray;
pub mod ui;
pub mod web;

pub type Res<T> = Result<T, String>;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Random bytes from the OS.
pub fn random(buf: &mut [u8]) -> Res<()> {
    getrandom::fill(buf).map_err(|e| format!("the system gave no random numbers: {e}"))
}

pub fn random_id(prefix: &str) -> Res<String> {
    let mut b = [0u8; 5];
    random(&mut b)?;
    Ok(format!(
        "{prefix}-{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}
