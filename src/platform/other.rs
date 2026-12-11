//! A system without its own implementation yet. The vault, grants, commands and HTTPS requests
//! work; everything that needs the owner's presence, a system key store, a dialog, the front
//! application or the browser refuses with a plain sentence. A refusal sends a request to the
//! queue or stops the act: nothing is guessed.

use crate::Res;
use crate::desk::Desktop;
use crate::lang::Lang;
use crate::owner::{Decision, Owner};
use crate::web::{Browser, Tab};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(not(windows))]
pub const KEY_STORE: &str = "the system key store";

const NOT_HERE: &str = "Blindfold cannot do this on this operating system yet";

#[cfg(not(windows))]
pub fn secret_get(_service: &str, _account: &str) -> Res<Vec<u8>> {
    Err(format!(
        "{NOT_HERE}: there is no key store. A test vault takes its key from the file named in BLINDFOLD_KEY_FILE"
    ))
}

#[cfg(not(windows))]
pub fn secret_set(service: &str, account: &str, _value: &[u8]) -> Res<()> {
    secret_get(service, account).map(|_| ())
}

#[cfg(not(windows))]
pub fn secret_delete(_service: &str, _account: &str) {}

pub fn home_dir() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .iter()
        .filter_map(std::env::var_os)
        .find(|h| !h.is_empty())
        .map(PathBuf::from)
}

pub fn data_dir() -> PathBuf {
    if cfg!(windows)
        && let Some(d) = std::env::var_os("APPDATA").filter(|d| !d.is_empty())
    {
        return PathBuf::from(d).join("Blindfold");
    }
    if let Some(d) = std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(d).join("blindfold");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/blindfold")
}

/// `LANGUAGE`, `LC_ALL`, `LC_MESSAGES`, `LANG`: `ru_RU.UTF-8` gives `ru-RU`.
pub fn ui_languages() -> Vec<String> {
    ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .flat_map(|v| {
            v.split(':')
                .map(|p| p.split('.').next().unwrap_or("").replace('_', "-"))
                .collect::<Vec<_>>()
        })
        .filter(|p| !p.is_empty() && p != "C" && p != "POSIX")
        .collect()
}

pub fn open_url(url: &str) {
    #[cfg(windows)]
    let _ = Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .status();
    #[cfg(not(windows))]
    let _ = Command::new("xdg-open").arg(url).status();
}

/// Hours and minutes in UTC: without a date library the local zone is not known here.
pub fn local_hhmm(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    format!("{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

pub fn names_a_path(name: &str) -> bool {
    name.contains('/') || cfg!(windows) && name.contains('\\')
}

#[cfg(unix)]
pub fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn executable(p: &Path) -> bool {
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    p.is_file() && path_exts().iter().any(|x| x.eq_ignore_ascii_case(&ext))
}

#[cfg(not(unix))]
fn path_exts() -> Vec<String> {
    std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
        .split(';')
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// The file names a bare program name may have on disk: on Windows `gh` is `gh.exe`.
pub fn program_names(name: &str) -> Vec<String> {
    #[cfg(not(unix))]
    if Path::new(name).extension().is_none() {
        return path_exts().iter().map(|x| format!("{name}{x}")).collect();
    }
    vec![name.to_string()]
}

/// Windows file names do not depend on case, so `C:\Tools\gh.exe` and `c:\tools\GH.EXE` are one
/// program. Elsewhere only equal paths are.
pub fn same_program(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

pub fn own_group(c: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = c;
}

pub fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    let _ = Command::new("kill")
        .args(["-KILL", &format!("-{}", child.id())])
        .status();
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &child.id().to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = child.kill();
}

pub fn private_file(o: &mut std::fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = o;
}

pub fn private_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub fn autostart(_mode: &str) -> Res<()> {
    Err(format!("{NOT_HERE}: autostart of the window"))
}

/// Nobody can be asked here: every request goes to the queue, every confirmation fails.
pub struct SystemOwner;

impl Owner for SystemOwner {
    fn decide(&self, _lang: Lang, _text: &str) -> Decision {
        Decision::NoAnswer
    }
    fn presence(&self, _reason: &str) -> bool {
        false
    }
    fn ask_value(&self, _lang: Lang, _prompt: &str, _hidden: bool) -> Option<String> {
        None
    }
    fn show_secret(&self, _lang: Lang, _text: &str, _secret: &str) -> bool {
        false
    }
    fn idle_secs(&self) -> u64 {
        // Unknown counts as away, so no dialog is promised to an empty screen.
        u64::MAX
    }
    fn notify(&self, _text: &str) {}
}

pub fn presence_available() -> bool {
    false
}

pub struct SystemDesktop;

impl Desktop for SystemDesktop {
    fn frontmost(&self) -> Res<String> {
        Err(format!("{NOT_HERE}: the application in front is not known"))
    }
    fn paste(&self, _app: &str, _value: &str) -> Res<()> {
        Err(format!("{NOT_HERE}: pasting into an application window"))
    }
}

struct NoBrowser;

impl Browser for NoBrowser {
    fn tabs(&self) -> Res<Vec<Tab>> {
        Err(format!(
            "{NOT_HERE}: the browser's tabs cannot be read, so a page's address cannot be checked"
        ))
    }
    fn exec(&self, _tab: &Tab, _js: &str) -> Res<String> {
        self.tabs().map(|_| String::new())
    }
    fn paste(&self, _tab: &Tab, _value: &str) -> Res<()> {
        self.tabs().map(|_| ())
    }
    fn take_clipboard(&self) -> Res<String> {
        Err(format!("{NOT_HERE}: reading the clipboard"))
    }
    fn open(&self, _url: &str) -> Res<()> {
        self.tabs().map(|_| ())
    }
}

pub fn system_browser() -> Box<dyn Browser> {
    Box::new(NoBrowser)
}

/// The process that holds the vault, when it is not this one. Here this process opens the
/// vault itself.
/// How the owner confirms, as the messages name it.
#[cfg(not(windows))]
pub const PRESENCE: &str = "the owner's confirmation";

#[cfg(not(windows))]
pub fn holder() -> Option<Box<dyn crate::holder::Transport>> {
    None
}

/// What signs the owner's approvals for a holder in another process. Here there is none: the
/// vault is opened in this process and the owner confirms with the system's own prompt.
#[cfg(not(windows))]
pub fn owner_signer() -> crate::Res<Box<dyn crate::proof::Signer>> {
    Err("the owner's approvals are signed only for the Windows service".into())
}
