//! Who may open the service's folder and its pipe, written as SDDL and checked as SDDL.

use super::wide::{take_local, wide};
use crate::Res;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

/// The service's folder: `SYSTEM` and administrators, nobody else, and nothing inherited from
/// `ProgramData`, where every account may create folders.
pub const DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The pipe: the service may do everything; the owner may read and write, and nothing more. In
/// particular not FILE_CREATE_PIPE_INSTANCE (which GENERIC_WRITE would include): another
/// program of his account cannot open a second instance of the pipe and wait for clients.
pub fn pipe_sddl(owner_sid: &str) -> String {
    format!("O:SYD:P(A;;FA;;;SY)(A;;0x0012008B;;;{owner_sid})")
}

/// A security descriptor made from SDDL, freed on drop.
pub struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn new(sddl: &str) -> Res<Descriptor> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let text = wide(sddl);
        // SAFETY: the text is zero-terminated; the descriptor is freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(text.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| format!("access list {sddl} is malformed: {e}"))?;
        Ok(Descriptor(sd))
    }

    /// Attributes for a call that creates an object with this descriptor. Valid while `self`.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }

    fn dacl(&self) -> Res<*mut ACL> {
        let (mut present, mut defaulted) = (false.into(), false.into());
        let mut acl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is valid while self.
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted) }
            .map_err(|e| e.to_string())?;
        Ok(acl)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// SAFETY: `sid` points to a valid SID.
unsafe fn sid_text(sid: PSID) -> Res<String> {
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(|e| e.to_string())?;
    Ok(unsafe { take_local(text) })
}

/// The account a token belongs to, as `S-1-5-…`.
pub fn token_user(token: HANDLE) -> Res<String> {
    let mut len = 0u32;
    // SAFETY: the first call only asks for the size.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
    let mut buf = vec![0u8; len as usize];
    // SAFETY: the buffer has the size the system asked for.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        )
    }
    .map_err(|e| format!("the account of a token is unknown: {e}"))?;
    // SAFETY: the buffer holds a TOKEN_USER.
    unsafe { sid_text((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid) }
}

/// The account this process runs as.
pub fn current_user() -> Res<String> {
    let mut token = HANDLE::default();
    // SAFETY: the token is closed by `own`.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| e.to_string())?;
    let token = unsafe { super::wide::own(token) };
    token_user(super::wide::raw(&token))
}

pub const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// The owner and the access list of a file or folder, as SDDL.
pub fn sddl_of(path: &std::path::Path) -> Res<String> {
    let name = wide(path);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the descriptor is freed below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
    };
    if err.is_err() {
        return Err(format!("the access list of {} is unknown", path.display()));
    }
    let mut text = PWSTR::null();
    let r = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    r.map_err(|e| e.to_string())?;
    Ok(unsafe { take_local(text) })
}

/// The owner of an open object. Only `SYSTEM` and holders of the restore privilege can make
/// an object owned by `SYSTEM`; an ordinary program of the owner's account cannot.
pub fn owner_of_handle(h: HANDLE) -> Res<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into `sd`, which is freed after the SID is read.
    let err = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    if err.is_err() {
        return Err("the owner of the pipe is unknown".into());
    }
    let text = unsafe { sid_text(owner) };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    text
}

fn owner_of(path: &std::path::Path) -> Res<String> {
    let name = wide(path);
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into `sd`, which is freed after the SID is read.
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if err.is_err() {
        return Err(format!("the owner of {} is unknown", path.display()));
    }
    let text = unsafe { sid_text(owner) };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    text
}

/// Makes the service's folder, or takes over one that `SYSTEM` or administrators already own.
/// A folder another account made (anyone may create folders in `ProgramData`) is refused: its
/// maker could have prepared what is inside.
pub fn private_dir(path: &std::path::Path) -> Res<()> {
    let d = Descriptor::new(DIR_SDDL)?;
    if !path.exists() {
        let sa = d.attributes();
        let name = wide(path);
        // SAFETY: the attributes live until the call returns.
        return unsafe {
            windows::Win32::Storage::FileSystem::CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&sa))
        }
        .map_err(|e| format!("folder {} was not made: {e}", path.display()));
    }
    let owner = owner_of(path)?;
    if owner != SYSTEM && owner != ADMINISTRATORS {
        return Err(format!(
            "folder {} already exists and belongs to another account ({owner}); Blindfold does not use it. An administrator deletes it, and the installation is repeated",
            path.display()
        ));
    }
    let name = wide(path);
    // SAFETY: the access list lives in `d` until the call returns.
    let err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(d.dacl()?),
            None,
        )
    };
    if err.is_err() {
        return Err(format!(
            "the access list of folder {} was not set",
            path.display()
        ));
    }
    Ok(())
}
