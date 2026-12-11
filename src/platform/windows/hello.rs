//! Windows Hello: the owner's approval key. It is made at installation in the owner's account,
//! and its private half never leaves the TPM or the Hello container; the service keeps the
//! public half and checks every approval itself. A signature takes the owner's PIN, face or
//! finger in the system's own window.
//!
//! The key is RSA 2048, signs the data with PKCS#1 v1.5 over SHA-256, and gives its public
//! half as an X.509 SubjectPublicKeyInfo: all three as Chromium's `user_verifying_key_win.cc`
//! uses them, along with the window class it brings to the front. The window is the same for every key and does not
//! say what is signed: the approval starts in Blindfold, which shows the request first.

use crate::Res;
use crate::proof::{OwnerKey, Signer};
use windows::Security::Credentials::{
    KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::Core::CryptographicPublicKeyBlobType;
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
use windows::core::{Array, HSTRING, w};

fn status_text(s: KeyCredentialStatus) -> String {
    match s {
        KeyCredentialStatus::UserCanceled => {
            "the Windows Hello window was cancelled; nothing was approved".into()
        }
        KeyCredentialStatus::NotFound => {
            "there is no Windows Hello key for Blindfold; the installation is repeated with `blindfold service install`".into()
        }
        KeyCredentialStatus::UserPrefersPassword => {
            "Windows Hello was declined in favour of a password; Blindfold takes only Windows Hello".into()
        }
        KeyCredentialStatus::SecurityDeviceLocked => {
            "the security device is locked after wrong attempts; Windows unlocks it after a while".into()
        }
        other => format!("Windows Hello did not sign (status {})", other.0),
    }
}

/// Windows shows the Hello window of a console program under other windows; this brings it up
/// while the owner is expected to answer.
fn bring_window_up() {
    std::thread::spawn(|| {
        for _ in 0..50 {
            // SAFETY: plain lookups of a top-level window by its class.
            if let Ok(h) = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), None) } {
                let _ = unsafe { SetForegroundWindow(h) };
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    });
}

fn bytes(buf: &windows::Storage::Streams::IBuffer) -> Res<Vec<u8>> {
    let mut out = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(buf, &mut out).map_err(|e| e.to_string())?;
    Ok(out.to_vec())
}

fn supported() -> Res<()> {
    let ok = KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.get())
        .map_err(|e| format!("Windows Hello did not answer: {e}"))?;
    if ok {
        Ok(())
    } else {
        Err("Windows Hello is not set up on this computer: Settings → Accounts → Sign-in options, a PIN at least".into())
    }
}

/// Makes the key (replacing an older one of the same name) and gives its public half. The
/// owner confirms with Windows Hello.
pub fn create(name: &str) -> Res<OwnerKey> {
    supported()?;
    bring_window_up();
    let r = KeyCredentialManager::RequestCreateAsync(
        &HSTRING::from(name),
        KeyCredentialCreationOption::ReplaceExisting,
    )
    .and_then(|op| op.get())
    .map_err(|e| format!("Windows Hello did not make the key: {e}"))?;
    let status = r.Status().map_err(|e| e.to_string())?;
    if status != KeyCredentialStatus::Success {
        return Err(status_text(status));
    }
    let public = r
        .Credential()
        .and_then(|c| {
            c.RetrievePublicKeyWithBlobType(
                CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo,
            )
        })
        .map_err(|e| format!("the public half of the Windows Hello key is unknown: {e}"))?;
    OwnerKey::rsa_from_spki(&bytes(&public)?)
}

/// Signs with the owner's Hello key of this name.
pub struct HelloSigner {
    pub name: String,
}

impl Signer for HelloSigner {
    fn sign(&self, msg: &[u8]) -> Res<Vec<u8>> {
        let open = KeyCredentialManager::OpenAsync(&HSTRING::from(self.name.as_str()))
            .and_then(|op| op.get())
            .map_err(|e| format!("Windows Hello did not answer: {e}"))?;
        let status = open.Status().map_err(|e| e.to_string())?;
        if status != KeyCredentialStatus::Success {
            return Err(status_text(status));
        }
        let data = CryptographicBuffer::CreateFromByteArray(msg).map_err(|e| e.to_string())?;
        bring_window_up();
        let r = open
            .Credential()
            .and_then(|c| c.RequestSignAsync(&data))
            .and_then(|op| op.get())
            .map_err(|e| format!("Windows Hello did not sign: {e}"))?;
        let status = r.Status().map_err(|e| e.to_string())?;
        if status != KeyCredentialStatus::Success {
            return Err(status_text(status));
        }
        bytes(&r.Result().map_err(|e| e.to_string())?)
    }
}
