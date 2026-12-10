//! Everything that differs between operating systems sits behind this module. The rest of
//! Blindfold (the vault, grants, the broker, the MCP server, the page) is the same everywhere.
//!
//! Each system has its own file with the same set of items:
//!
//! | Item | What it is |
//! |---|---|
//! | `KEY_STORE` | How errors name the place where the vault key lives |
//! | `secret_get`, `secret_set`, `secret_delete` | That place: one item per service and account |
//! | `SystemOwner`, `presence_available` | Dialogs, proof of the owner's presence, idle time |
//! | `SystemDesktop` | The application in front and a paste into its focused field |
//! | `system_browser` | The owner's browser for `web_fill`, `web_capture`, `mail_code` |
//! | `home_dir`, `data_dir` | The owner's home folder and where the vault lives |
//! | `ui_languages` | The languages the owner set the system to, most preferred first |
//! | `open_url`, `local_hhmm` | Opening the window in the browser; a time on the owner's clock |
//! | `names_a_path`, `executable`, `program_names`, `same_program` | How a program is found the way a shell finds it, and when two paths name one program |
//! | `own_group`, `kill_tree` | A command and everything it started, stopped together |
//! | `private_file`, `private_dir` | Files only the owner's account reads |
//! | `autostart` | Starting the window at login |
//! | `holder` | The process that holds the vault when it is not this one (`holder.rs`) |
//!
//! A system without an implementation of an item refuses with a plain sentence instead of
//! guessing: no value goes anywhere Blindfold cannot establish.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(not(target_os = "macos"))]
mod other;
#[cfg(not(any(target_os = "macos", windows)))]
pub use other::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;

use std::path::PathBuf;

/// The folders a bare program name is looked for in: the given `PATH`, absolute folders only.
pub fn path_dirs(path: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    path.map(|p| {
        std::env::split_paths(p)
            .filter(|d| d.is_absolute())
            .collect()
    })
    .unwrap_or_default()
}
