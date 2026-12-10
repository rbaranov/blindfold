//! Runs a command with values placed in its environment or on its standard input.

use crate::Res;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct RunSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<String>,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
}

pub struct RunOut {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// The absolute path the name resolves to, the way a shell would find it. Grants are tied to
/// this path, so a program of the same name earlier in a different PATH does not inherit them.
pub fn resolve_program(name: &str, cwd: Option<&Path>) -> Res<String> {
    let is_exec = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        let p = if p.is_absolute() {
            p
        } else {
            cwd.map(Path::to_path_buf)
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_default()
                .join(p)
        };
        let p = normalize(&p);
        return if is_exec(&p) {
            Ok(p.display().to_string())
        } else {
            Err(format!(
                "program {} is not found or not executable",
                p.display()
            ))
        };
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':').filter(|d| d.starts_with('/')) {
        let p = Path::new(dir).join(name);
        if is_exec(&p) {
            return Ok(p.display().to_string());
        }
    }
    Err(format!("program «{name}» is not found in PATH"))
}

/// Removes `.` and `..` without touching the disk, so symlinks stay as the owner approved them.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub fn valid_env_name(name: &str) -> bool {
    let mut ch = name.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

const KEEP_HEAD: usize = 16 * 1024;
const KEEP_TAIL: usize = 48 * 1024;

fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = r.read_to_end(&mut all);
        all
    })
}

fn shorten(bytes: Vec<u8>) -> String {
    let text = String::from_utf8_lossy(&bytes).to_string();
    if text.len() <= KEEP_HEAD + KEEP_TAIL {
        return text;
    }
    let mut head = KEEP_HEAD;
    while !text.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = text.len() - KEEP_TAIL;
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!(
        "{}\n… [{} bytes skipped] …\n{}",
        &text[..head],
        tail - head,
        &text[tail..]
    )
}

pub fn run(spec: RunSpec) -> Res<RunOut> {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(&spec.program);
    c.args(&spec.args)
        .envs(&spec.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    c.stdin(if spec.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    if let Some(d) = &spec.cwd {
        c.current_dir(d);
    }
    let mut child = c
        .spawn()
        .map_err(|e| format!("the command did not start: {e}"))?;
    if let (Some(text), Some(mut pipe)) = (spec.stdin, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let out = drain(child.stdout.take().unwrap());
    let err = drain(child.stderr.take().unwrap());
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed() >= spec.timeout => {
                timed_out = true;
                // The child leads its own process group; stop the whole group.
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", &format!("-{}", child.id())])
                    .status();
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break None,
        }
    };
    Ok(RunOut {
        exit_code: status.and_then(|s| s.code()),
        stdout: shorten(out.join().unwrap_or_default()),
        stderr: shorten(err.join().unwrap_or_default()),
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_and_stdin_reach_the_command() {
        let out = run(RunSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "printf '%s|' \"$TOKEN\"; cat".into()],
            env: [("TOKEN".to_string(), "from-env".to_string())].into(),
            stdin: Some("from-stdin".into()),
            cwd: None,
            timeout: Duration::from_secs(10),
        })
        .unwrap();
        assert_eq!(out.stdout, "from-env|from-stdin");
        assert_eq!(out.exit_code, Some(0));
    }

    #[test]
    fn timeout_stops_the_command() {
        let out = run(RunSpec {
            program: "/bin/sleep".into(),
            args: vec!["30".into()],
            env: Default::default(),
            stdin: None,
            cwd: None,
            timeout: Duration::from_millis(300),
        })
        .unwrap();
        assert!(out.timed_out);
    }

    #[test]
    fn programs_resolve_to_absolute_paths() {
        assert_eq!(resolve_program("/bin/sh", None).unwrap(), "/bin/sh");
        assert!(resolve_program("sh", None).unwrap().ends_with("/sh"));
        assert_eq!(
            resolve_program("./sh", Some(Path::new("/bin"))).unwrap(),
            "/bin/sh"
        );
        assert!(resolve_program("no-such-program-bf", None).is_err());
        assert!(
            valid_env_name("HUBSPOT_PERSONAL_ACCESS_KEY")
                && !valid_env_name("1X")
                && !valid_env_name("A-B")
        );
    }
}
