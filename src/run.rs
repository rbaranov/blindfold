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

/// Finds and starts the program of a `run`. The broker uses the one it was given: in the owner's
/// own process that is `LocalRunner`; a holder serving other processes (`holder.rs`) gives each
/// call a runner made from the calling client's environment.
pub trait Runner {
    fn resolve(&self, name: &str, cwd: Option<&Path>) -> Res<String>;
    fn run(&self, spec: RunSpec) -> Res<RunOut>;
}

/// This process's own environment and `PATH`.
pub struct LocalRunner;

impl Runner for LocalRunner {
    fn resolve(&self, name: &str, cwd: Option<&Path>) -> Res<String> {
        resolve_program(name, cwd)
    }
    fn run(&self, spec: RunSpec) -> Res<RunOut> {
        run(spec)
    }
}

/// The environment and `PATH` a client sent: the command starts with them instead of the
/// holder's own, and the granted values are put over them.
pub struct ClientRunner {
    pub env: BTreeMap<String, String>,
}

impl ClientRunner {
    fn path(&self) -> Option<std::ffi::OsString> {
        self.env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.into())
    }
}

impl Runner for ClientRunner {
    fn resolve(&self, name: &str, cwd: Option<&Path>) -> Res<String> {
        resolve_program_in(name, cwd, self.path().as_deref())
    }
    fn run(&self, spec: RunSpec) -> Res<RunOut> {
        run_with(spec, Some(&self.env))
    }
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
    resolve_program_in(name, cwd, std::env::var_os("PATH").as_deref())
}

/// The same, with the `PATH` given instead of this process's.
pub fn resolve_program_in(
    name: &str,
    cwd: Option<&Path>,
    path: Option<&std::ffi::OsStr>,
) -> Res<String> {
    use crate::platform::{executable as is_exec, names_a_path, path_dirs, program_names};
    if let Some(d) = cwd
        && !d.is_dir()
    {
        return Err(format!("there is no folder {}", d.display()));
    }
    if names_a_path(name) {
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
    for dir in path_dirs(path) {
        for file in program_names(name) {
            let p = dir.join(file);
            if is_exec(&p) {
                return Ok(p.display().to_string());
            }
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

pub(crate) fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = r.read_to_end(&mut all);
        all
    })
}

pub(crate) fn shorten(bytes: Vec<u8>) -> String {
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
    run_with(spec, None)
}

/// `base` replaces this process's environment when given; the values of `spec.env` go over it,
/// so a client's variable of the same name never wins over a granted value.
fn run_with(spec: RunSpec, base: Option<&BTreeMap<String, String>>) -> Res<RunOut> {
    let mut c = Command::new(&spec.program);
    if let Some(base) = base {
        c.env_clear().envs(base);
    }
    c.args(&spec.args)
        .envs(&spec.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::own_group(&mut c);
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
                // Stop everything the command started, not only the command.
                crate::platform::kill_tree(&mut child);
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(windows)]
    fn windows_cmd(line: &str, timeout: Duration) -> RunOut {
        run(RunSpec {
            program: resolve_program("cmd", None).unwrap(),
            args: vec!["/d".into(), "/c".into(), line.into()],
            env: [("TOKEN".to_string(), "from-env".to_string())].into(),
            stdin: None,
            cwd: None,
            timeout,
        })
        .unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn env_reaches_the_command_on_windows() {
        let out = windows_cmd("echo %TOKEN%", Duration::from_secs(20));
        assert_eq!(out.stdout.trim(), "from-env");
        assert_eq!(out.exit_code, Some(0));
    }

    /// `ping` is a grandchild of Blindfold here and holds the output pipe. If only `cmd` were
    /// stopped, reading the output would wait the whole 30 seconds for `ping` to finish.
    #[cfg(windows)]
    #[test]
    fn timeout_stops_the_command_and_its_children_on_windows() {
        let started = Instant::now();
        let out = windows_cmd("ping -n 30 127.0.0.1", Duration::from_millis(500));
        assert!(out.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the child of the command was left running: {:?}",
            started.elapsed()
        );
    }

    #[cfg(windows)]
    #[test]
    fn programs_resolve_with_their_extension_on_windows() {
        let cmd = resolve_program("cmd", None).unwrap();
        assert!(cmd.to_lowercase().ends_with("\\cmd.exe"), "{cmd}");
        assert!(Path::new(&cmd).is_absolute());
        let dir = Path::new(&cmd).parent().unwrap().to_path_buf();
        assert!(
            resolve_program(".\\CMD.EXE", Some(&dir))
                .unwrap()
                .eq_ignore_ascii_case(&cmd)
        );
        assert!(crate::platform::same_program(&cmd, &cmd.to_uppercase()));
        assert!(!crate::platform::same_program(
            &cmd,
            "C:\\Windows\\System32\\cmd2.exe"
        ));
        assert!(resolve_program("no-such-program-bf", None).is_err());
        // A file that is not a program by its extension is not run.
        let text = std::env::temp_dir().join("blindfold-not-a-program.txt");
        std::fs::write(&text, "x").unwrap();
        assert!(resolve_program(text.to_str().unwrap(), None).is_err());
        let _ = std::fs::remove_file(text);
    }
}
