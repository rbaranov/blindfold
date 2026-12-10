//! DPAPI under the account the process runs as. In the service that is `LocalSystem`, and the
//! machine-wide flag is not set: with it every account of the computer could decrypt.

use crate::Res;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::w;

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// SAFETY: `out` was filled by a CryptProtect call.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe { LocalFree(Some(HLOCAL(out.pbData as _))) };
    v
}

pub fn protect(data: &[u8]) -> Res<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input outlives the call; the output is freed in `take`.
    unsafe {
        CryptProtectData(
            &blob(data),
            w!("Blindfold vault key"),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| format!("the key was not protected: {e}"))?;
        Ok(take(out))
    }
}

pub fn unprotect(data: &[u8]) -> Res<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as above.
    unsafe {
        CryptUnprotectData(
            &blob(data),
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| format!("the key does not open under this account: {e}"))?;
        Ok(take(out))
    }
}
