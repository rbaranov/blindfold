//! Finds files that hold keys, so the owner can move them into the vault. It reports what a file
//! is and which names it holds, never a value.

use crate::broker::parse_env;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Found {
    /// `NAME=value` lines.
    Env { path: PathBuf, names: Vec<String> },
    /// One value: a token on a single line, or a key in PEM form.
    Single { path: PathBuf, chars: usize },
}

const SKIP_DIRS: [&str; 10] = [
    "node_modules",
    ".git",
    "target",
    "Library",
    ".Trash",
    ".cargo",
    ".rustup",
    ".npm",
    "Caches",
    "dist",
];
const MAX_BYTES: u64 = 262_144;
const MAX_DEPTH: usize = 4;

fn env_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == ".env"
        || n.starts_with(".env.")
        || n.ends_with(".env")
        || n.contains(".env.")
        || n.contains(".env-")
}

fn key_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let ext = n.rsplit('.').next().unwrap_or("");
    ["key", "token", "pem", "secret", "agekey"].contains(&ext)
        || ["token", "secret", "apikey", "api-key", "api_key"]
            .iter()
            .any(|w| n.contains(w))
}

fn classify(path: &Path) -> Option<Found> {
    let name = path.file_name()?.to_str()?;
    let (as_env, as_key) = (env_name(name), key_name(name));
    if !as_env && !as_key {
        return None;
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.iter().take(4096).any(|b| *b == 0) {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    if as_env {
        let names: Vec<String> = parse_env(&text).into_iter().map(|(k, _)| k).collect();
        if !names.is_empty() {
            return Some(Found::Env {
                path: path.to_path_buf(),
                names,
            });
        }
    }
    let value = text.trim();
    let one_line = !value.contains(char::is_whitespace) && value.chars().count() >= 12;
    if as_key && (one_line || value.starts_with("-----BEGIN")) {
        return Some(Found::Single {
            path: path.to_path_buf(),
            chars: value.chars().count(),
        });
    }
    None
}

fn walk(path: &Path, depth: usize, out: &mut Vec<Found>, closed: &mut Vec<PathBuf>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_file() {
        out.extend(classify(path));
    } else if meta.is_dir() && depth <= MAX_DEPTH {
        let Ok(entries) = std::fs::read_dir(path) else {
            closed.push(path.to_path_buf());
            return;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let skip = child
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| SKIP_DIRS.contains(&n));
            if !(skip && child.is_dir()) {
                walk(&child, depth + 1, out, closed);
            }
        }
    }
}

/// Files with keys under the named files and folders, four levels deep at most.
pub fn scan(paths: &[PathBuf]) -> Vec<Found> {
    scan_report(paths).0
}

/// The same search, plus the folders that could not be opened: macOS keeps Downloads, Documents
/// and Desktop closed to a program until the owner allows it, and «nothing found» there would be
/// a false answer.
pub fn scan_report(paths: &[PathBuf]) -> (Vec<Found>, Vec<PathBuf>) {
    let (mut out, mut closed) = (Vec::new(), Vec::new());
    for p in paths {
        walk(p, 0, &mut out, &mut closed);
    }
    (out, closed)
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim_start_matches('.').to_ascii_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// A reference to offer for a file: its folder as the section, its name as the item.
pub fn suggest(path: &Path) -> (String, String) {
    let folder = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(slug)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "keys".into());
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(slug)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "value".into());
    (folder, name)
}

/// The section to offer for an environment file: what its name says before «env»
/// (`app.env` → `app`), and the folder when the name says nothing (`.env`).
pub fn suggest_env_section(path: &Path) -> String {
    let (folder, name) = suggest(path);
    let stem = name.split("env").next().unwrap_or("").trim_matches('-');
    if stem.is_empty() {
        folder
    } else {
        stem.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_env_file_is_filed_under_what_its_name_says() {
        let s = |p: &str| suggest_env_section(Path::new(p));
        assert_eq!(s("/u/Downloads/app.env"), "app");
        assert_eq!(
            s("/u/Downloads/acme-prod-app.env-02.12.2026.txt"),
            "acme-prod-app"
        );
        assert_eq!(s("/u/Sources/acme-server/.env"), "acme-server");
        assert_eq!(
            s("/u/Sources/acme-server/.env.production"),
            "acme-server"
        );
    }

    #[test]
    fn names_and_references() {
        for n in [
            ".env",
            ".env.production",
            "app.env",
            "acme-prod-app.env-02.12.2026.txt",
        ] {
            assert!(env_name(n), "{n}");
        }
        assert!(!env_name("environment.md") && !env_name("notes.txt"));
        for n in [
            "admin.token",
            "updater.key",
            "backup.agekey",
            "coinglass.key",
            "bot_token.txt",
        ] {
            assert!(key_name(n), "{n}");
        }
        assert!(!key_name("README.md"));
        assert_eq!(
            suggest(Path::new("/Users/x/.acme/admin.token")),
            ("acme".into(), "admin-token".into())
        );
        assert_eq!(
            suggest(Path::new("/srv/app/.env.production")),
            ("app".into(), "env-production".into())
        );
    }
}
