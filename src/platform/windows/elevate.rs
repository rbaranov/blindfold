//! Starting this program again as an administrator (UAC) and waiting for it.

use super::spawn::quote;
use super::wide::{own, raw, wide};
use crate::Res;
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, w};

/// The exit code of `blindfold <args>` run elevated.
pub fn run_elevated(args: &[String]) -> Res<u32> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(&exe);
    let params = wide(args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: the strings outlive the call; the process handle is owned right after.
    unsafe { ShellExecuteExW(&mut info) }
        .map_err(|e| format!("the administrator's confirmation was not given: {e}"))?;
    if info.hProcess.is_invalid() {
        return Err("the elevated step did not start".into());
    }
    let process = unsafe { own(info.hProcess) };
    let mut code = 1u32;
    unsafe {
        WaitForSingleObject(raw(&process), INFINITE);
        GetExitCodeProcess(raw(&process), &mut code).map_err(|e| e.to_string())?;
    }
    Ok(code)
}
